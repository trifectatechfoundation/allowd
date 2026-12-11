//! The authentication agents that are registered, each for a process or a session, and the
//! authentications that they have in progress.

use crate::{cookie::Cookie, id::Uid, subject::Process};
use std::{
    mem::ManuallyDrop,
    sync::{Mutex, MutexGuard, PoisonError},
};
use zbus::{ObjectPath, names::UniqueName};
use zbus_polkit::policykit1::{AuthenticationAgentProxy, Error, Identity};

/// The registered agents, at most one for each scope, and their authentications in progress.
#[derive(Default)]
pub struct Agents {
    registry: Mutex<Registry>,
}

impl Agents {
    /// Registers for `scope` the agent at `path` of the connection with the unique name `owner`,
    /// which `proxy` calls.
    ///
    /// `uid` is the uid of the user that the agent is for, and `fallback` whether the agent is only
    /// to authenticate where no other agent is registered. Fails if an agent is registered for
    /// `scope` already, and otherwise returns the registration, which [`Agents::withdraw`] takes.
    pub fn register(
        &self,
        scope: Scope,
        owner: UniqueName<'static>,
        path: ObjectPath<'static>,
        uid: Uid,
        fallback: bool,
        proxy: AuthenticationAgentProxy<'static>,
    ) -> Result<Registration, Error> {
        // Under one lock, so that of two registrations for a scope, one fails.
        let mut registry = self.lock();
        registry.ensure_vacant(&scope)?;
        registry.serial += 1;
        let registration = Registration(registry.serial);
        registry.agents.push(Registered {
            registration,
            scope,
            owner,
            path,
            uid,
            fallback,
            proxy,
        });

        Ok(registration)
    }

    /// Fails as [`Agents::register`] does if an agent is registered for `scope` already.
    pub fn ensure_vacant(&self, scope: &Scope) -> Result<(), Error> {
        self.lock().ensure_vacant(scope)
    }

    /// Withdraws `registration`, if its agent is still registered, and ends its authentications
    /// in progress (see [`Agents::unregister`]).
    ///
    /// A later registration for the same scope stays, even one of the same connection.
    pub fn withdraw(&self, registration: Registration) {
        let mut registry = self.lock();
        registry
            .agents
            .retain(|agent| agent.registration != registration);
        let _ = registry.abandon(registration);
    }

    /// Unregisters the agent for `scope`, which must be at `path` of the connection with the
    /// unique name `owner`.
    ///
    /// Its authentications in progress end: they take no more responses, and don't succeed,
    /// even if they took one before. They're handed back, for the caller to have the agent
    /// cancel them: this sends nothing to the agent.
    pub fn unregister(
        &self,
        scope: &Scope,
        owner: &UniqueName<'_>,
        path: &str,
    ) -> Result<Vec<Asked>, Error> {
        let mut guard = self.lock();
        let registry = &mut *guard;
        let registered = &mut registry.agents;
        let Some(index) = registered.iter().position(|agent| agent.scope == *scope) else {
            return Err(Error::Failed("No such agent registered".into()));
        };
        let agent = &registered[index];
        if agent.owner != *owner {
            return Err(Error::Failed("System bus names do not match".into()));
        }
        // A path that isn't valid is one that doesn't match, as for polkitd:
        // https://github.com/polkit-org/polkit/blob/128/src/polkitbackend/polkitbackendinteractiveauthority.c#L3043-L3050.
        if agent.path.as_str() != path {
            return Err(Error::Failed("Object paths do not match".into()));
        }
        let Registered {
            proxy,
            registration,
            ..
        } = registered.swap_remove(index);
        let asked = registry
            .abandon(registration)
            .into_iter()
            .map(|cookie| Asked {
                proxy: proxy.clone(),
                cookie,
            })
            .collect();

        Ok(asked)
    }

    /// Forgets the agents of the connection with the unique name `owner`, which has left the bus,
    /// ending their authentications in progress (see [`Agents::unregister`]), and returns whether
    /// it had any.
    pub fn forget(&self, owner: &UniqueName<'_>) -> bool {
        let mut registry = self.lock();
        let departed: Vec<_> = registry
            .agents
            .iter()
            .filter(|agent| agent.owner == *owner)
            .map(|agent| agent.registration)
            .collect();
        registry.agents.retain(|agent| agent.owner != *owner);
        for &registration in &departed {
            let _ = registry.abandon(registration);
        }

        !departed.is_empty()
    }

    /// The agent registered for `process`.
    pub fn for_process(&self, process: &Process) -> Option<Agent> {
        self.picked(|scope| matches!(scope, Scope::Process(own) if own == process))
    }

    /// The agent registered for the session with the object path `session`.
    pub fn for_session(&self, session: &ObjectPath<'_>) -> Option<Agent> {
        self.picked(
            |scope| matches!(scope, Scope::Session(own) if own.as_str() == session.as_str()),
        )
    }

    /// Begins an authentication with `cookie` through `agent`, for any of the users with the uids
    /// `identities` to authenticate as.
    ///
    /// Fails if the agent isn't registered any more, and if another authentication in progress
    /// has `cookie`, for the caller to make another.
    pub fn begin(
        &self,
        cookie: Cookie,
        agent: &Agent,
        identities: &[Uid],
    ) -> Result<Authentication<'_>, NotBegun> {
        let mut guard = self.lock();
        let registry = &mut *guard;
        // It can have unregistered or left the bus since it was picked.
        let gone = !registry
            .agents
            .iter()
            .any(|registered| registered.registration == agent.registration);
        if gone {
            return Err(NotBegun::AgentGone);
        }
        let authentications = &mut registry.authentications;
        if authentications
            .iter()
            .any(|authentication| authentication.cookie == cookie)
        {
            return Err(NotBegun::CookieTaken);
        }
        authentications.push(InProgress {
            cookie,
            agent: agent.registration,
            agent_uid: agent.uid,
            identities: identities.into(),
            state: State::Waiting,
        });

        Ok(Authentication {
            agents: self,
            cookie,
        })
    }

    /// Accepts the response of polkit's helper that the user of an agent authenticated as
    /// `identity` for the authentication with `cookie`, which has then succeeded (see
    /// [`Authentication::succeeded`]).
    ///
    /// `uid`, where the helper passes one, must be that of the agent's user. Fails with polkitd's
    /// errors, in its order: "No session for cookie" without an authentication in progress with
    /// `cookie` (and an agent of `uid`'s user) that hasn't ended with its agent's registration, and
    /// "The authenticated identity is wrong" if `identity` isn't one of the users that it offered.
    // polkitd's errors:
    // https://github.com/polkit-org/polkit/blob/128/src/polkitbackend/polkitbackendinteractiveauthority.c#L3142-L3169.
    pub fn respond(
        &self,
        cookie: &str,
        uid: Option<Uid>,
        identity: &Identity<'_>,
    ) -> Result<(), Error> {
        let mut registry = self.lock();
        // A uid that isn't the agent's fails like an unknown cookie, as in polkitd:
        // https://github.com/polkit-org/polkit/blob/128/src/polkitbackend/polkitbackendinteractiveauthority.c#L1999-L2003.
        let Some(authentication) = registry.authentications.iter_mut().find(|authentication| {
            authentication.state != State::Abandoned
                && authentication.cookie == *cookie
                && uid.is_none_or(|uid| uid == authentication.agent_uid)
        }) else {
            return Err(Error::Failed("No session for cookie".into()));
        };
        // Users alone are offered, so an identity of another kind is wrong, whatever its number.
        let offered = identity
            .uid()
            .is_some_and(|uid| authentication.identities.contains(&Uid::new(uid)));
        if !offered {
            return Err(Error::Failed("The authenticated identity is wrong".into()));
        }
        authentication.state = State::Succeeded;

        Ok(())
    }

    /// The agent registered for the scope that `is_scope` holds for.
    fn picked<F>(&self, is_scope: F) -> Option<Agent>
    where
        F: Fn(&Scope) -> bool,
    {
        let registry = self.lock();
        let agent = registry
            .agents
            .iter()
            .find(|agent| is_scope(&agent.scope))?;

        Some(Agent {
            proxy: agent.proxy.clone(),
            uid: agent.uid,
            fallback: agent.fallback,
            registration: agent.registration,
        })
    }

    /// Ends the authentication with `cookie`, and returns whether it succeeded.
    fn end(&self, cookie: &Cookie) -> bool {
        let mut registry = self.lock();
        let authentications = &mut registry.authentications;
        let Some(index) = authentications
            .iter()
            .position(|authentication| authentication.cookie == *cookie)
        else {
            return false;
        };

        authentications.swap_remove(index).state == State::Succeeded
    }

    fn lock(&self) -> MutexGuard<'_, Registry> {
        // Nothing panics while it's locked, so a panic can't have left it half-changed.
        self.registry.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What an agent is registered for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    /// A process, distinguished from those that had its pid before it or get it after it.
    Process(Process),
    /// A session, by its object path in logind.
    Session(ObjectPath<'static>),
}

/// A registered agent, to authenticate through.
pub struct Agent {
    /// The agent, at the connection and path that it registered.
    proxy: AuthenticationAgentProxy<'static>,
    /// The uid of the user that the agent is for: the user of the subject that it registered for.
    uid: Uid,
    /// Whether the agent is only to authenticate where no other agent is registered.
    fallback: bool,
    /// The registration of the agent, which its authentications are kept under.
    registration: Registration,
}

impl Agent {
    /// The agent, at the connection and path that it registered.
    pub fn proxy(&self) -> &AuthenticationAgentProxy<'static> {
        &self.proxy
    }

    /// The uid of the user that the agent is for: the user of the subject that it registered for.
    #[cfg(test)]
    pub fn uid(&self) -> Uid {
        self.uid
    }

    /// Whether the agent is only to authenticate where no other agent is registered.
    pub fn is_fallback(&self) -> bool {
        self.fallback
    }
}

/// An authentication that an agent was asked for, which the agent can be asked to cancel.
pub struct Asked {
    /// The agent, at the connection and path that it registered.
    proxy: AuthenticationAgentProxy<'static>,
    cookie: Cookie,
}

impl Asked {
    /// The authentication with `cookie`, which `agent` is asked for.
    pub fn new(agent: &Agent, cookie: Cookie) -> Self {
        Self {
            proxy: agent.proxy.clone(),
            cookie,
        }
    }

    /// Has the agent cancel the authentication, without waiting for it to answer.
    ///
    /// The agent can be waiting itself for the call that has it cancel, as one that unregisters
    /// with a blocking call is.
    pub async fn cancel(&self) -> zbus::Result<()> {
        self.proxy
            .inner()
            .call_noreply("CancelAuthentication", &(self.cookie.as_str(),))
            .await
    }
}

/// An authentication in progress, which takes responses until it ends: when it's asked whether
/// it succeeded, or dropped.
pub struct Authentication<'a> {
    agents: &'a Agents,
    cookie: Cookie,
}

impl Authentication<'_> {
    /// The cookie of the authentication, for its agent to get.
    pub fn cookie(&self) -> &Cookie {
        &self.cookie
    }

    /// Ends the authentication, and returns whether it succeeded: whether [`Agents::respond`] took
    /// a response for it, and its agent's registration hasn't ended. Any response after that is
    /// refused, as one for an unknown cookie.
    pub fn succeeded(self) -> bool {
        // Ended here, under the lock that reads the outcome, rather than as it's dropped.
        let authentication = ManuallyDrop::new(self);

        authentication.agents.end(&authentication.cookie)
    }
}

impl Drop for Authentication<'_> {
    fn drop(&mut self) {
        self.agents.end(&self.cookie);
    }
}

/// Why [`Agents::begin`] didn't begin an authentication.
#[derive(Debug, PartialEq, Eq)]
pub enum NotBegun {
    /// The agent isn't registered any more: it unregistered or left the bus since it was picked.
    AgentGone,
    /// Another authentication in progress has the cookie.
    CookieTaken,
}

/// The registration of an agent, distinct from any other, even from a later registration of the
/// same connection for the same scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registration(u64);

/// The registered agents, their authentications in progress, and the serial of the latest
/// registration.
#[derive(Default)]
struct Registry {
    agents: Vec<Registered>,
    authentications: Vec<InProgress>,
    serial: u64,
}

impl Registry {
    /// Fails with polkitd's error if an agent is registered for `scope`.
    // polkitd's error:
    // https://github.com/polkit-org/polkit/blob/128/src/polkitbackend/polkitbackendinteractiveauthority.c#L2849-L2857.
    fn ensure_vacant(&self, scope: &Scope) -> Result<(), Error> {
        if self.agents.iter().any(|agent| agent.scope == *scope) {
            return Err(Error::Failed(
                "An authentication agent already exists for the given subject".into(),
            ));
        }

        Ok(())
    }

    /// Ends the authentications in progress through the agent with `registration`, whose
    /// registration has ended, and returns their cookies.
    ///
    /// They're done with once their checks end, which keeps their cookies their own until then.
    fn abandon(&mut self, registration: Registration) -> Vec<Cookie> {
        self.authentications
            .iter_mut()
            .filter(|authentication| authentication.agent == registration)
            .map(|authentication| {
                authentication.state = State::Abandoned;

                authentication.cookie
            })
            .collect()
    }
}

/// What the registry holds of a registered agent.
struct Registered {
    registration: Registration,
    scope: Scope,
    /// The unique name of the agent's connection.
    owner: UniqueName<'static>,
    /// The object path of the agent on its connection.
    path: ObjectPath<'static>,
    /// The uid of the user that the agent is for.
    uid: Uid,
    /// Whether the agent is only to authenticate where no other agent is registered.
    fallback: bool,
    proxy: AuthenticationAgentProxy<'static>,
}

/// An authentication in progress.
struct InProgress {
    cookie: Cookie,
    /// The registration of the agent that it's through.
    agent: Registration,
    /// The uid of the agent's user, which a response that passes a uid must pass.
    agent_uid: Uid,
    /// The uids of the users that the agent offered to authenticate as.
    identities: Box<[Uid]>,
    state: State,
}

/// How far an authentication in progress has come.
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// It waits for a response.
    Waiting,
    /// A response has been taken.
    Succeeded,
    /// Its agent's registration has ended: it takes no response, and doesn't succeed.
    Abandoned,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::Pid;
    use zbus::Connection;

    #[tokio::test(flavor = "local")]
    async fn agents_are_picked_by_their_scope() {
        let connection = Connection::session().await.unwrap();
        let agents = Agents::default();
        let process = Process::new(PID, START_TIME);
        let session = session_path("c1");
        register(&agents, &connection, Scope::Process(process), true).await;
        register(&agents, &connection, Scope::Session(session.clone()), false).await;

        let by_process = agents.for_process(&process).unwrap();
        let by_session = agents.for_session(&session).unwrap();

        assert_eq!((by_process.uid, by_process.fallback), (UID, true));
        assert_eq!((by_session.uid, by_session.fallback), (UID, false));
        for picked in [by_process, by_session] {
            assert_eq!(*picked.proxy.inner().path(), PATH);
        }
        // Not for another process with the pid, nor for another session.
        let replaced = Process::new(PID, START_TIME + 1);
        assert!(agents.for_process(&replaced).is_none());
        assert!(agents.for_session(&session_path("c2")).is_none());
    }

    #[tokio::test(flavor = "local")]
    async fn an_unregistered_agent_is_handed_back() {
        let connection = Connection::session().await.unwrap();
        let agents = Agents::default();
        let scope = Scope::Session(session_path("c1"));
        let agent = picked(&agents, &connection, scope.clone()).await;
        let other = picked(&agents, &connection, Scope::Session(session_path("c2"))).await;
        let cookie = Cookie::new().unwrap();
        let _authentication = agents.begin(cookie, &agent, &[ROOT]).unwrap();
        let _other = agents
            .begin(Cookie::new().unwrap(), &other, &[ROOT])
            .unwrap();
        let owner = connection.unique_name().unwrap();

        let asked = agents.unregister(&scope, owner, PATH.as_str()).unwrap();

        // Those of its own authentications in progress alone.
        let [asked] = &asked[..] else {
            panic!("{} authentications asked for", asked.len());
        };
        assert_eq!(*asked.proxy.inner().path(), PATH);
        assert_eq!(asked.cookie, cookie);
        assert!(agents.for_session(&session_path("c1")).is_none());
    }

    #[tokio::test(flavor = "local")]
    async fn an_agent_has_the_authentications_of_its_own_registration() {
        let leaving = Connection::session().await.unwrap();
        let staying = Connection::session().await.unwrap();
        let agents = Agents::default();
        let scope = Scope::Session(session_path("c1"));
        let left = picked(&agents, &leaving, scope.clone()).await;
        let _authentication = agents
            .begin(Cookie::new().unwrap(), &left, &[ROOT])
            .unwrap();
        // Its connection leaves while it authenticates, and another registers for its scope.
        assert!(agents.forget(leaving.unique_name().unwrap()));
        register(&agents, &staying, scope.clone(), false).await;
        let owner = staying.unique_name().unwrap();

        let asked = agents.unregister(&scope, owner, PATH.as_str()).unwrap();

        assert!(asked.is_empty());
    }

    #[tokio::test(flavor = "local")]
    async fn a_response_needs_the_agents_uid() {
        let connection = Connection::session().await.unwrap();
        let agents = Agents::default();
        let agent = picked(&agents, &connection, Scope::Session(session_path("c1"))).await;
        let cookie = Cookie::new().unwrap();
        let authentication = agents.begin(cookie, &agent, &[ROOT]).unwrap();

        // Another user's, root's, and the one that polkitd takes for none:
        // https://github.com/polkit-org/polkit/blob/128/src/polkitbackend/polkitbackendinteractiveauthority.c#L1993-L1999.
        for uid in [Uid::new(u32::from(UID) + 1), ROOT, Uid::new(u32::MAX)] {
            let result = agents.respond(cookie.as_str(), Some(uid), &root());

            assert_eq!(result, Err(no_session()), "{uid}");
        }
        assert!(!authentication.succeeded());
    }

    #[tokio::test(flavor = "local")]
    async fn a_response_with_the_agents_uid_or_none_succeeds() {
        let connection = Connection::session().await.unwrap();
        let agents = Agents::default();
        let agent = picked(&agents, &connection, Scope::Session(session_path("c1"))).await;

        for uid in [Some(UID), None] {
            let cookie = Cookie::new().unwrap();
            let authentication = agents.begin(cookie, &agent, &[ROOT, UID]).unwrap();

            let result = agents.respond(cookie.as_str(), uid, &root());

            assert_eq!(result, Ok(()), "{uid:?}");
            assert!(authentication.succeeded(), "{uid:?}");
        }
    }

    #[tokio::test(flavor = "local")]
    async fn a_response_needs_an_identity_offered() {
        let connection = Connection::session().await.unwrap();
        let agents = Agents::default();
        let agent = picked(&agents, &connection, Scope::Session(session_path("c1"))).await;
        let cookie = Cookie::new().unwrap();
        let authentication = agents.begin(cookie, &agent, &[ROOT, UID]).unwrap();
        // Another user, and identities of other kinds that have the numbers of those offered.
        let identities = [
            Identity::new_for_unix_user(u32::from(UID) + 1),
            Identity::new_for_unix_group(0),
            Identity::new_for_unix_group(u32::from(UID)),
            Identity::new_for_unix_netgroup("wheel"),
        ];

        for identity in &identities {
            let result = agents.respond(cookie.as_str(), Some(UID), identity);

            assert_eq!(result, Err(wrong_identity()), "{identity:?}");
        }
        assert!(!authentication.succeeded());
    }

    #[tokio::test(flavor = "local")]
    async fn a_response_needs_the_whole_cookie() {
        let connection = Connection::session().await.unwrap();
        let agents = Agents::default();
        let agent = picked(&agents, &connection, Scope::Session(session_path("c1"))).await;
        let cookie = Cookie::new().unwrap();
        let authentication = agents.begin(cookie, &agent, &[ROOT]).unwrap();
        let digits = cookie.as_str();
        let other = Cookie::new().unwrap();
        let wrong = ["", &digits[..31], &format!("{digits}0"), other.as_str()];

        for wrong in wrong {
            let result = agents.respond(wrong, Some(UID), &root());

            assert_eq!(result, Err(no_session()), "{wrong}");
        }
        assert!(!authentication.succeeded());
    }

    #[tokio::test(flavor = "local")]
    async fn responses_keep_to_their_cookies() {
        let connection = Connection::session().await.unwrap();
        let agents = Agents::default();
        let agent = picked(&agents, &connection, Scope::Session(session_path("c1"))).await;
        let (first, second) = (Cookie::new().unwrap(), Cookie::new().unwrap());
        let first = agents.begin(first, &agent, &[ROOT]).unwrap();
        let second_authentication = agents.begin(second, &agent, &[ROOT]).unwrap();

        agents.respond(second.as_str(), Some(UID), &root()).unwrap();

        assert!(!first.succeeded());
        assert!(second_authentication.succeeded());
    }

    #[tokio::test(flavor = "local")]
    async fn an_ended_authentication_takes_no_responses() {
        let connection = Connection::session().await.unwrap();
        let agents = Agents::default();
        let agent = picked(&agents, &connection, Scope::Session(session_path("c1"))).await;
        // One that ended as it was asked whether it succeeded, and one that was dropped.
        let (ended, dropped) = (Cookie::new().unwrap(), Cookie::new().unwrap());
        assert!(!agents.begin(ended, &agent, &[ROOT]).unwrap().succeeded());
        let _ = agents.begin(dropped, &agent, &[ROOT]).unwrap();

        for cookie in [ended, dropped] {
            let result = agents.respond(cookie.as_str(), Some(UID), &root());

            assert_eq!(result, Err(no_session()));
        }
    }

    #[tokio::test(flavor = "local")]
    async fn a_cookie_in_use_is_not_taken_again() {
        let connection = Connection::session().await.unwrap();
        let agents = Agents::default();
        let agent = picked(&agents, &connection, Scope::Session(session_path("c1"))).await;
        let cookie = Cookie::new().unwrap();
        let first = agents.begin(cookie, &agent, &[ROOT]).unwrap();

        let again = agents.begin(cookie, &agent, &[ROOT]);

        assert!(matches!(again, Err(NotBegun::CookieTaken)));

        // The first authentication still takes responses, and the cookie is free once it ends.
        agents.respond(cookie.as_str(), Some(UID), &root()).unwrap();
        assert!(first.succeeded());
        assert!(agents.begin(cookie, &agent, &[ROOT]).is_ok());
    }

    #[tokio::test(flavor = "local")]
    async fn authentications_end_with_their_agents_registration() {
        // Whether the agent unregisters, leaves the bus, or has its registration withdrawn.
        for ending in [Ending::Unregistered, Ending::Forgotten, Ending::Withdrawn] {
            let connection = Connection::session().await.unwrap();
            let staying = Connection::session().await.unwrap();
            let agents = Agents::default();
            let scope = Scope::Session(session_path("c1"));
            let registration = register(&agents, &connection, scope.clone(), false).await;
            let agent = agents.for_session(&session_path("c1")).unwrap();
            let other = picked(&agents, &staying, Scope::Session(session_path("c2"))).await;
            let cookie = Cookie::new().unwrap();
            let authentication = agents.begin(cookie, &agent, &[ROOT]).unwrap();
            agents.respond(cookie.as_str(), Some(UID), &root()).unwrap();
            let owner = connection.unique_name().unwrap();

            match ending {
                Ending::Unregistered => {
                    let asked = agents.unregister(&scope, owner, PATH.as_str()).unwrap();
                    let cookies: Vec<_> = asked.iter().map(|asked| asked.cookie).collect();
                    assert_eq!(cookies, [cookie]);
                }
                Ending::Forgotten => assert!(agents.forget(owner)),
                Ending::Withdrawn => agents.withdraw(registration),
            }

            // It takes no more responses, and doesn't succeed, though it took one before.
            let result = agents.respond(cookie.as_str(), Some(UID), &root());
            assert_eq!(result, Err(no_session()), "{ending:?}");
            // Its agent begins no other.
            let another = agents.begin(Cookie::new().unwrap(), &agent, &[ROOT]);
            assert!(matches!(another, Err(NotBegun::AgentGone)), "{ending:?}");
            // Its cookie is its own until it's done with.
            let again = agents.begin(cookie, &other, &[ROOT]);
            assert!(matches!(again, Err(NotBegun::CookieTaken)), "{ending:?}");
            assert!(!authentication.succeeded(), "{ending:?}");
            assert!(agents.begin(cookie, &other, &[ROOT]).is_ok(), "{ending:?}");
        }
    }

    #[tokio::test(flavor = "local")]
    async fn withdrawing_a_registration_leaves_a_newer_one() {
        let leaving = Connection::session().await.unwrap();
        let staying = Connection::session().await.unwrap();
        let agents = Agents::default();
        let scope = Scope::Session(session_path("c1"));
        let first = register(&agents, &leaving, scope.clone(), false).await;
        // Its connection's departure is handled, and another connection registers for the scope.
        assert!(agents.forget(leaving.unique_name().unwrap()));
        let second = register(&agents, &staying, scope, true).await;

        agents.withdraw(first);

        assert!(agents.for_session(&session_path("c1")).unwrap().fallback);
        agents.withdraw(second);
        assert!(agents.for_session(&session_path("c1")).is_none());
    }

    #[tokio::test(flavor = "local")]
    async fn forgetting_a_connection_forgets_its_agents_alone() {
        let leaving = Connection::session().await.unwrap();
        let staying = Connection::session().await.unwrap();
        let agents = Agents::default();
        let process = |pid| Process::new(pid, START_TIME);
        let other_pid = Pid::new(u32::from(PID) + 1);
        register(&agents, &leaving, Scope::Process(process(PID)), false).await;
        let session = Scope::Session(session_path("c1"));
        register(&agents, &leaving, session, false).await;
        register(&agents, &staying, Scope::Process(process(other_pid)), false).await;
        let name = leaving.unique_name().unwrap();

        assert!(agents.forget(name));

        assert!(agents.for_process(&process(PID)).is_none());
        assert!(agents.for_session(&session_path("c1")).is_none());
        assert!(agents.for_process(&process(other_pid)).is_some());
        // Nothing is left to forget of it.
        assert!(!agents.forget(name));
    }

    /// Registers an agent for [`UID`] at [`PATH`] of `connection` for `scope`, and picks it.
    async fn picked(agents: &Agents, connection: &Connection, scope: Scope) -> Agent {
        register(agents, connection, scope.clone(), false).await;

        match scope {
            Scope::Process(process) => agents.for_process(&process),
            Scope::Session(session) => agents.for_session(&session),
        }
        .unwrap()
    }

    /// Registers an agent for [`UID`] at [`PATH`] of `connection` for `scope`.
    async fn register(
        agents: &Agents,
        connection: &Connection,
        scope: Scope,
        fallback: bool,
    ) -> Registration {
        let owner = connection.unique_name().unwrap().inner().clone();
        let proxy = AuthenticationAgentProxy::builder(connection)
            .destination(owner.clone())
            .path(PATH)
            .build()
            .await
            .unwrap();
        let path = PATH;

        agents
            .register(scope, owner, path, UID, fallback, proxy)
            .unwrap()
    }

    /// The object path of the logind session with the ID.
    fn session_path(id: &str) -> ObjectPath<'static> {
        ObjectPath::try_from(format!("/org/freedesktop/login1/session/{id}")).unwrap()
    }

    /// How the registration of an agent ends.
    #[derive(Clone, Copy, Debug)]
    enum Ending {
        Unregistered,
        Forgotten,
        Withdrawn,
    }

    /// The identity of root, which the tests offer.
    fn root() -> Identity<'static> {
        Identity::new_for_unix_user(0)
    }

    /// [polkitd's error] for a response without an authentication in progress for its cookie and
    /// uid.
    ///
    /// [polkitd's error]: https://github.com/polkit-org/polkit/blob/128/src/polkitbackend/polkitbackendinteractiveauthority.c#L3144-L3151
    fn no_session() -> Error {
        Error::Failed("No session for cookie".into())
    }

    /// [polkitd's error] for a response with an identity that wasn't offered.
    ///
    /// [polkitd's error]: https://github.com/polkit-org/polkit/blob/128/src/polkitbackend/polkitbackendinteractiveauthority.c#L3162-L3169
    fn wrong_identity() -> Error {
        Error::Failed("The authenticated identity is wrong".into())
    }

    /// The path that the agents of the tests are at.
    const PATH: ObjectPath<'static> =
        ObjectPath::from_static_str_unchecked("/org/freedesktop/PolicyKit1/AuthenticationAgent");

    /// The pid of the process that the tests register an agent for.
    const PID: Pid = Pid::new(4321);

    /// The start time of the process that the tests register an agent for.
    const START_TIME: u64 = 1234;

    /// The uid of the user of the tests' agents.
    const UID: Uid = Uid::new(1000);

    /// The uid of root, which the tests offer.
    const ROOT: Uid = Uid::new(0);
}
