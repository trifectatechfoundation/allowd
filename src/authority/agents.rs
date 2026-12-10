//! The authentication agents that are registered, each for a process or a session.

use crate::{id::Uid, subject::Process};
use std::sync::{Mutex, MutexGuard, PoisonError};
use zbus::{ObjectPath, names::UniqueName};
use zbus_polkit::policykit1::{AuthenticationAgentProxy, Error};

/// The registered agents, at most one for each scope.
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

    /// Withdraws `registration`, if its agent is still registered.
    ///
    /// A later registration for the same scope stays, even one of the same connection.
    pub fn withdraw(&self, registration: Registration) {
        self.lock()
            .agents
            .retain(|agent| agent.registration != registration);
    }

    /// Unregisters the agent for `scope`, which must be at `path` of the connection with the
    /// unique name `owner`.
    pub fn unregister(
        &self,
        scope: &Scope,
        owner: &UniqueName<'_>,
        path: &str,
    ) -> Result<(), Error> {
        let mut registry = self.lock();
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
        registered.swap_remove(index);

        Ok(())
    }

    /// Forgets the agents of the connection with the unique name `owner`, which has left the bus,
    /// and returns whether it had any.
    pub fn forget(&self, owner: &UniqueName<'_>) -> bool {
        let mut registry = self.lock();
        let registered = &mut registry.agents;
        let count = registered.len();
        registered.retain(|agent| agent.owner != *owner);

        registered.len() != count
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
        })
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

/// The registration of an agent, distinct from any other, even from a later registration of the
/// same connection for the same scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registration(u64);

/// The registered agents, and the serial of the latest registration.
#[derive(Default)]
struct Registry {
    agents: Vec<Registered>,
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
    async fn an_agent_is_unregistered() {
        let connection = Connection::session().await.unwrap();
        let agents = Agents::default();
        let scope = Scope::Session(session_path("c1"));
        register(&agents, &connection, scope.clone(), false).await;
        let owner = connection.unique_name().unwrap();

        agents.unregister(&scope, owner, PATH.as_str()).unwrap();

        assert!(agents.for_session(&session_path("c1")).is_none());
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

    /// The path that the agents of the tests are at.
    const PATH: ObjectPath<'static> =
        ObjectPath::from_static_str_unchecked("/org/freedesktop/PolicyKit1/AuthenticationAgent");

    /// The pid of the process that the tests register an agent for.
    const PID: Pid = Pid::new(4321);

    /// The start time of the process that the tests register an agent for.
    const START_TIME: u64 = 1234;

    /// The uid of the user of the tests' agents.
    const UID: Uid = Uid::new(1000);
}
