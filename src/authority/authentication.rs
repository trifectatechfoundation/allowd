//! Authentication through agents: the agent that a subject authenticates through, what it's
//! asked, and what the check makes of its answer.

use super::{
    Authority,
    agents::{Agent, Asked, NotBegun},
    challenge, result_details,
};
use crate::{
    cookie::Cookie,
    id::Uid,
    rules,
    subject::{Caller, Resolved},
};
use std::{collections::HashMap, sync::Once};
use zbus::{Connection, Str};
use zbus_polkit::policykit1::{AuthorizationResult, Error, Identity};

impl Authority {
    /// Picks the agent that `subject` authenticates through, as polkitd does: the agent registered
    /// for the subject's process, unless it's a fallback agent; else the agent registered for the
    /// subject's session; else that fallback agent.
    ///
    /// A `unix-session` subject's session is itself. Any other subject's is that of its process, as
    /// logind reports it, and none where logind doesn't know it. Fails if the process has gone, or
    /// another process has its pid, after logind looked it up.
    // polkitd's code:
    // https://github.com/polkit-org/polkit/blob/128/src/polkitbackend/polkitbackendinteractiveauthority.c#L1898-L1965.
    pub(super) async fn agent_for(
        &self,
        connection: &Connection,
        subject: &Resolved,
    ) -> Result<Option<Agent>, Error> {
        let process_agent = subject
            .process()
            .and_then(|process| self.agents.for_process(&process));
        let fallback = match process_agent {
            Some(agent) if !agent.is_fallback() => return Ok(Some(agent)),
            fallback => fallback,
        };
        let session = match (subject.session(), subject.process()) {
            (Some(session), _) => Some(session.clone()),
            (None, Some(process)) => {
                let session = self
                    .logind(connection)
                    .session_of_process(process.pid())
                    .await;
                // logind looked the session up by the pid, which another process can have taken
                // since the subject was resolved, and that process's session isn't the subject's.
                process.ensure_unchanged()?;

                session.ok().flatten()
            }
            (None, None) => None,
        };

        // polkitd asks no agent for a subject without a session:
        // https://github.com/polkit-org/polkit/blob/128/src/polkitbackend/polkitbackendinteractiveauthority.c#L1951-L1952.
        // The fallback agent is asked for one here, as is proposed for polkitd too:
        // https://github.com/polkit-org/polkit/pull/716.
        Ok(session
            .and_then(|session| self.agents.for_session(&session))
            .or(fallback))
    }

    /// Has `agent` authenticate one of the administrators for the check of `subject`, by `caller`
    /// with `details`, for the action with `action_id`, and returns the check's result.
    ///
    /// The subject is authorized if polkit's helper responded for the authentication (see
    /// [`Agents::respond`](super::agents::Agents::respond)) before the agent was done with it, and
    /// the agent reports that it succeeded. A dismissal by the agent's user is reported in the
    /// result's details. An agent that isn't registered any more, as it unregistered or left the
    /// bus since it was picked, is no agent: the subject is a challenge.
    ///
    /// `asked` holds the authentication while the agent is asked for it, so that the agent can be
    /// asked to cancel it, should the check be cancelled before the agent answers. An agent whose
    /// answer crosses the cancellation may get that request too, for a cookie that it no longer
    /// knows.
    pub(super) async fn authenticate(
        &self,
        agent: Agent,
        caller: &Caller,
        subject: &Resolved,
        action_id: &str,
        details: &HashMap<&str, &str>,
        asked: &mut Option<Asked>,
    ) -> Result<AuthorizationResult<'static>, Error> {
        let administrators = self.administrators(subject).await?;
        let identities: Vec<_> = administrators
            .iter()
            .map(|&uid| Identity::new_for_unix_user(u32::from(uid)))
            .collect();
        // TODO: Fall back on the action's message and icon from its policy file, once the authority
        // reads them, as polkitd does:
        // https://github.com/polkit-org/polkit/blob/128/src/polkitbackend/polkitbackendinteractiveauthority.c#L2317-L2325.
        let message = message(action_id, details);
        let icon_name = details.get("polkit.icon_name").copied().unwrap_or_default();
        // The pids of the caller's and the subject's processes, where they're known, and nothing of
        // the caller's details, as from polkitd:
        // https://github.com/polkit-org/polkit/blob/128/src/polkitbackend/polkitbackendinteractiveauthority.c#L2675-L2678.
        let caller_pid = caller.process().map(|process| process.pid().to_string());
        let subject_pid = subject.process().map(|process| process.pid().to_string());
        let pids = [
            ("polkit.caller-pid", &caller_pid),
            ("polkit.subject-pid", &subject_pid),
        ];
        let agent_details: HashMap<Str<'_>, Str<'_>> = pids
            .into_iter()
            .filter_map(|(key, pid)| Some((key.into(), pid.as_deref()?.into())))
            .collect();
        let authentication = loop {
            // No authentication without a cookie of its own.
            let cookie = Cookie::new().map_err(|e| {
                Error::Failed(format!("Cannot make a cookie for the authentication: {e}").into())
            })?;
            match self.agents.begin(cookie, &agent, &administrators) {
                Ok(authentication) => break authentication,
                Err(NotBegun::AgentGone) => return Ok(challenge(details)),
                // Another authentication in progress has it, so another is made.
                Err(NotBegun::CookieTaken) => (),
            }
        };
        *asked = Some(Asked::new(&agent, *authentication.cookie()));
        let answer = agent
            .proxy()
            .begin_authentication(
                action_id,
                &message,
                icon_name,
                &agent_details,
                authentication.cookie().as_str(),
                &identities,
            )
            .await;
        // The agent has answered, so it isn't to be asked to cancel from here on.
        *asked = None;
        // A response either came before the authentication ends here, or is refused.
        let succeeded = authentication.succeeded();

        let mut details = result_details(details);
        let is_authorized = match answer {
            Ok(()) => succeeded,
            Err(Error::Cancelled(_)) => {
                details.insert("polkit.dismissed".into(), "true".into());

                false
            }
            // Any other error, such as the bus's for an agent that left it.
            Err(_) => false,
        };

        Ok(AuthorizationResult {
            is_authorized,
            is_challenge: false,
            details,
        })
    }

    /// Looks up the uids of the administrators that `subject` may authenticate as (see
    /// [`rules::administrators`]).
    ///
    /// Where userdb doesn't run, root is the only one, and the first time, a warning is printed.
    async fn administrators(&self, subject: &Resolved) -> Result<Vec<Uid>, Error> {
        match rules::administrators(self.userdb(), subject.uid()).await {
            Ok(administrators) => Ok(administrators),
            Err(e) if e.is_not_running() => {
                static WARNED: Once = Once::new();
                WARNED.call_once(|| {
                    eprintln!(
                        "allowd: systemd-userdbd isn't running ({e}), so only root can \
                         authenticate as an administrator"
                    );
                });

                Ok(vec![rules::ROOT])
            }
            Err(e) => Err(Error::Failed(
                format!("Cannot look the administrators of the system up: {e}").into(),
            )),
        }
    }
}

/// The message for an agent to show for the action with `action_id`: the `polkit.message` of
/// `details`, expanded (see [`expand`]), else one that names the action.
fn message(action_id: &str, details: &HashMap<&str, &str>) -> String {
    match details.get("polkit.message") {
        Some(message) => expand(message, details),
        None => format!("Authentication is required for {action_id}"),
    }
}

/// `message`, with each `$(key)` in it replaced by the value of `key` in `details`.
///
/// A key runs to the first `)` after its `$(`. A `$(key)` whose key isn't in `details` is kept as
/// it is, and so is a `$(` without a `)` after it. Values aren't expanded in turn.
fn expand(message: &str, details: &HashMap<&str, &str>) -> String {
    let mut expanded = String::with_capacity(message.len());
    let mut rest = message;
    while let Some((before, after)) = rest.split_once("$(") {
        let Some((key, after)) = after.split_once(')') else {
            break;
        };
        expanded.push_str(before);
        match details.get(key) {
            Some(value) => expanded.push_str(value),
            None => {
                expanded.push_str("$(");
                expanded.push_str(key);
                expanded.push(')');
            }
        }
        rest = after;
    }
    expanded.push_str(rest);

    expanded
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logind;
    use std::env;

    #[tokio::test(flavor = "local")]
    async fn root_alone_is_an_administrator_without_userdb() {
        let userdb = env::temp_dir().join("allowd-no-such-dir/io.systemd.Multiplexer");
        let authority = Authority::for_tests(rules::ROOT, logind::NAME, userdb);
        let subject = Resolved::new(Uid::new(1000), true, None, None);

        let administrators = authority.administrators(&subject).await;

        assert_eq!(administrators, Ok(vec![rules::ROOT]));
    }

    #[test]
    fn keys_are_expanded() {
        let details = HashMap::from([("program", "id"), ("user", "root"), ("empty", "")]);
        let cases = [
            ("Run $(program)", "Run id"),
            ("$(program) as $(user)$(empty)!", "id as root!"),
            ("No keys", "No keys"),
            ("", ""),
        ];

        for (message, expected) in cases {
            assert_eq!(expand(message, &details), expected, "{message}");
        }
    }

    #[test]
    fn what_is_not_a_known_key_is_kept() {
        let details = HashMap::from([("program", "id"), ("$(program", "the key")]);
        let cases = [
            "Run $(command)",
            "Run $()",
            "Run $program",
            "Run $ (program)",
            "Run $(program",
            "Run (program)",
        ];

        for message in cases {
            assert_eq!(expand(message, &details), message);
        }
        // A key runs to the first `)`.
        assert_eq!(expand("Run $($(program))", &details), "Run the key)");
    }

    #[test]
    fn values_are_not_expanded_in_turn() {
        let details = HashMap::from([("program", "$(user)"), ("user", "root")]);

        assert_eq!(expand("Run $(program)", &details), "Run $(user)");
    }

    #[test]
    fn the_message_names_the_action_without_polkit_message() {
        let details = HashMap::from([("program", "id")]);

        assert_eq!(
            message("org.example.run", &details),
            "Authentication is required for org.example.run"
        );
        let details = HashMap::from([("polkit.message", "Run $(program)"), ("program", "id")]);
        assert_eq!(message("org.example.run", &details), "Run id");
    }
}
