//! The subjects that the callers of the authority ask about, resolved.

use super::{GETTING_SUBJECT, Process, process, unknown_kind};
use crate::logind::Logind;
use std::{fmt, os::fd::BorrowedFd};
use zbus::{
    Connection, ObjectPath,
    fdo::{ConnectionCredentials, DBusProxy},
    names::UniqueName,
};
use zbus_polkit::policykit1::{Error, Subject};

/// A resolved subject.
pub struct Resolved {
    uid: u32,
    uid_matches: bool,
    process: Option<Process>,
    session: Option<ObjectPath<'static>>,
}

impl Resolved {
    /// `subject`, resolved through `/proc`, the bus or logind.
    ///
    /// A `unix-session` subject is resolved through `logind`.
    pub async fn of(
        connection: &Connection,
        logind: &Logind,
        subject: &Subject<'_>,
    ) -> Result<Self, Error> {
        // A subject of a known kind whose details don't decode as those of its kind has none of
        // them.
        match subject.kind() {
            "unix-process" => Self::unix_process(&mut process::Live, subject),
            "system-bus-name" => {
                let Some(name) = subject.bus_name() else {
                    return Err(malformed(subject));
                };
                // polkitd fails to parse a name that isn't unique, with an error of getting the
                // subject.
                if !name.starts_with(':') {
                    return Err(Error::Failed(
                        format!("{GETTING_SUBJECT}{}", not_unique(name)).into(),
                    ));
                }

                Self::system_bus_name(connection, name).await
            }
            "unix-session" => {
                let Some(id) = subject.session_id() else {
                    return Err(malformed(subject));
                };

                Self::unix_session(logind, id).await
            }
            kind => Err(unknown_kind(kind)),
        }
    }

    /// The uid of the subject's user.
    ///
    /// For a `unix-process` subject, that's the uid that it came with, as in polkitd, whatever the
    /// uid of its process is now: taking that instead would authorize as root a process that,
    /// since its client vouched for it, has run a setuid-root program which then set its real uid
    /// to 0 (with `setuid(0)`, for instance).
    pub fn uid(&self) -> u32 {
        self.uid
    }

    /// Whether [`Self::uid`] is the current real uid of the subject's process.
    ///
    /// Only a `unix-process` subject comes with a uid, so the others always match.
    pub fn uid_matches(&self) -> bool {
        self.uid_matches
    }

    /// The subject's process: that of a `unix-process` subject, or that of the connection of a
    /// `system-bus-name` subject, where the bus tells it, and it hasn't gone.
    pub fn process(&self) -> Option<Process> {
        self.process
    }

    /// The session of a `unix-session` subject.
    pub fn session(&self) -> Option<&ObjectPath<'static>> {
        self.session.as_ref()
    }

    /// The subject with the given uid, whether it matches, process and session.
    #[cfg(test)]
    pub fn new(
        uid: u32,
        uid_matches: bool,
        process: Option<Process>,
        session: Option<ObjectPath<'static>>,
    ) -> Self {
        Self {
            uid,
            uid_matches,
            process,
            session,
        }
    }

    /// Resolves the `system-bus-name` subject of the given name, through the bus.
    ///
    /// Only the unique names of connections are subjects: the bus would answer for whatever owns
    /// any other name, itself included for `org.freedesktop.DBus`, which zbus takes for a unique
    /// name too, as the bus sends its own messages as it.
    pub(super) async fn system_bus_name(
        connection: &Connection,
        name: &UniqueName<'_>,
    ) -> Result<Self, Error> {
        // As polkitd takes a unique name: one that starts with `:`.
        if !name.starts_with(':') {
            return Err(Error::Failed(not_unique(name).into()));
        }
        let credentials = DBusProxy::new(connection)
            .await?
            .get_connection_credentials(name.into())
            .await
            // The bus's own error, such as for a name that has left it, is passed on, as by
            // polkitd.
            .map_err(zbus::Error::from)?;

        Self::by_credentials(&mut process::Live, name, &credentials)
    }

    /// Resolves a `unix-process` subject, through `/proc`.
    fn unix_process<P>(procfs: &mut P, subject: &Subject<'_>) -> Result<Self, Error>
    where
        P: process::Procfs,
    {
        // Its pidfd names the process, whatever pid or start time comes with it, as in polkitd.
        let named_by = match (subject.pidfd(), subject.pid()) {
            (Some(pidfd), _) => NamedBy::Pidfd(pidfd),
            (None, Some(pid)) => NamedBy::Pid(pid),
            // Neither came, or the details didn't decode as those of a `unix-process` subject.
            (None, None) => return Err(malformed(subject)),
        };
        // polkit's clients send -1 for a uid that they couldn't look up. polkitd looks a missing or
        // -1 uid up in `/proc` for a pid, where allowd refuses the subject: the uid that its
        // process has then is no word of a client's, but whatever a setuid program may have set it
        // to since.
        let Some(uid) = subject.uid().and_then(|uid| u32::try_from(uid).ok()) else {
            return Err(Error::Failed(
                "Unix process subject does not have uid set".into(),
            ));
        };
        let (process, real_uid) = match named_by {
            NamedBy::Pidfd(pidfd) => Process::by_pidfd(procfs, pidfd, P::real_uid)?,
            NamedBy::Pid(pid) => {
                // And 0 for a start time that they couldn't look up, which polkitd then looks up
                // itself.
                let start_time = subject.start_time().filter(|&start_time| start_time != 0);

                Process::by_pid(procfs, pid, start_time, P::real_uid)?
            }
        };

        Ok(Self {
            uid,
            uid_matches: real_uid == uid,
            process: Some(process),
            session: None,
        })
    }

    /// The connection with the given name, resolved by the credentials that the bus tells for it.
    fn by_credentials<P>(
        procfs: &mut P,
        name: &UniqueName<'_>,
        credentials: &ConnectionCredentials,
    ) -> Result<Self, Error>
    where
        P: process::Procfs,
    {
        let Some(uid) = credentials.unix_user_id() else {
            return Err(Error::Failed(
                format!("No UnixUserID in the credentials of {name}").into(),
            ));
        };

        Ok(Self {
            uid,
            uid_matches: true,
            process: Process::of_credentials(procfs, credentials)?,
            session: None,
        })
    }

    /// Resolves a `unix-session` subject with the given ID, through logind.
    async fn unix_session(logind: &Logind, id: &str) -> Result<Self, Error> {
        // logind takes these for sessions of its own caller, which is allowd, not the subject.
        if matches!(id, "" | "self" | "auto") {
            return Err(session_error(format_args!(
                "logind resolves `{id}' relative to its caller"
            )));
        }
        let session = logind.session(id).await.map_err(session_error)?;
        let uid = logind.session_uid(&session).await.map_err(session_error)?;

        Ok(Self {
            uid,
            uid_matches: true,
            process: None,
            session: Some(session),
        })
    }
}

/// What names the process of a `unix-process` subject.
enum NamedBy<'a> {
    Pidfd(BorrowedFd<'a>),
    Pid(u32),
}

/// The error for a subject of a known kind without the details of its kind.
fn malformed(subject: &Subject<'_>) -> Error {
    Error::Failed(format!("{GETTING_SUBJECT}Error parsing {} subject", subject.kind()).into())
}

/// polkitd's message for a `system-bus-name` subject whose name isn't the unique name of a
/// connection.
fn not_unique(name: &UniqueName<'_>) -> String {
    format!("Error parsing system-bus-name subject: `{name}' is not a valid unique name")
}

/// The error for a session that logind couldn't tell the user of, for `cause`.
fn session_error<C>(cause: C) -> Error
where
    C: fmt::Display,
{
    Error::Failed(format!("Error getting uid for session: {cause}").into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        proc::ProcessEntry,
        subject::tests::{
            Call, PID, START_TIME, Scripted, UID, failed, not_a_pidfd, process_with,
            scripted_process,
        },
        tests::{OTHER_UID, Root, Setup, bus_name_subject, bus_pidfd, own_uid},
    };
    use futures_util::StreamExt;
    use std::{collections::HashMap, fs::File, io, os::fd::AsRawFd, pin::pin, process};
    use zbus::{
        DBusError, Fd, Variant,
        wire::{LE, serialized, to_bytes},
    };

    #[tokio::test]
    async fn a_process_by_pid_resolves() {
        let setup = Setup::new(Root::Me).await;
        let subject = Subject::new_for_pid(process::id(), None, None).unwrap();

        let resolved = Resolved::of(&setup.client, &logind(&setup), &subject)
            .await
            .unwrap();

        assert_eq!(resolved.uid, own_uid());
        assert!(resolved.uid_matches);
        assert_eq!(resolved.process, Some(process_with(process::id())));
        assert_eq!(resolved.session, None);
    }

    #[tokio::test]
    async fn a_process_without_start_time_resolves() {
        let setup = Setup::new(Root::Me).await;
        let (pid, uid) = (process::id(), own_uid().cast_signed());
        // Without a start time, and with 0, which polkit's clients send for one that they couldn't
        // look up.
        let subjects = [
            received(
                "unix-process",
                [("pid", Variant::from(pid)), ("uid", Variant::from(uid))],
            ),
            Subject::new_for_pid(pid, Some(0), Some(uid)).unwrap(),
        ];

        for subject in &subjects {
            let resolved = Resolved::of(&setup.client, &logind(&setup), subject)
                .await
                .unwrap();

            assert_eq!(resolved.uid, own_uid());
            assert!(resolved.uid_matches);
            assert_eq!(resolved.process, Some(process_with(pid)));
            assert_eq!(resolved.session, None);
        }
    }

    #[tokio::test]
    async fn a_process_with_another_uid_does_not_match() {
        let setup = Setup::new(Root::Me).await;
        let subject =
            Subject::new_for_pid(process::id(), None, Some(OTHER_UID.cast_signed())).unwrap();

        let resolved = Resolved::of(&setup.client, &logind(&setup), &subject)
            .await
            .unwrap();

        assert_eq!(resolved.uid, OTHER_UID);
        assert!(!resolved.uid_matches);
        assert_eq!(resolved.process, Some(process_with(process::id())));
        assert_eq!(resolved.session, None);
    }

    #[tokio::test]
    async fn a_replaced_process_fails() {
        let setup = Setup::new(Root::Me).await;
        let pid = process::id();
        // Any start time but this process's.
        let start_time = ProcessEntry::new(pid).start_time().unwrap() + 1;
        let subject =
            Subject::new_for_pid(pid, Some(start_time), Some(own_uid().cast_signed())).unwrap();

        let error = Resolved::of(&setup.client, &logind(&setup), &subject)
            .await
            .err();

        assert_eq!(
            error,
            Some(failed(&format!("process with PID {pid} has been replaced")))
        );
    }

    #[tokio::test]
    async fn a_gone_process_fails() {
        let setup = Setup::new(Root::Me).await;
        let pid = u32::MAX;
        // With a start time and a uid, the subject is made without a look at `/proc`.
        let subject = Subject::new_for_pid(pid, Some(1), Some(own_uid().cast_signed())).unwrap();

        let error = Resolved::of(&setup.client, &logind(&setup), &subject)
            .await
            .err();

        assert_eq!(
            error,
            Some(failed(&format!("Process with PID {pid} not found")))
        );
    }

    #[tokio::test]
    async fn a_process_without_uid_fails() {
        let setup = Setup::new(Root::Me).await;
        let pid = process::id();
        let start_time = ProcessEntry::new(pid).start_time().unwrap();
        // Without a uid, with -1, which polkit's clients send for one they couldn't look up, and
        // with other negative ones.
        let subjects = [
            received(
                "unix-process",
                [
                    ("pid", Variant::from(pid)),
                    ("start-time", Variant::from(start_time)),
                ],
            ),
            Subject::new_for_pid(pid, Some(start_time), Some(-1)).unwrap(),
            Subject::new_for_pid(pid, Some(start_time), Some(-2)).unwrap(),
            Subject::new_for_pid(pid, Some(start_time), Some(i32::MIN)).unwrap(),
        ];

        for subject in &subjects {
            let error = Resolved::of(&setup.client, &logind(&setup), subject)
                .await
                .err();

            assert_eq!(
                error,
                Some(failed("Unix process subject does not have uid set"))
            );
        }
    }

    #[tokio::test]
    async fn a_process_without_pid_or_pidfd_fails() {
        let setup = Setup::new(Root::Me).await;
        let uid = own_uid().cast_signed();
        // With a uid alone, and with a pid that doesn't decode as one, which leaves the subject
        // without any of its details, its uid included.
        let subjects = [
            received("unix-process", [("uid", Variant::from(uid))]),
            received(
                "unix-process",
                [("pid", Variant::from("1")), ("uid", Variant::from(uid))],
            ),
        ];

        for subject in &subjects {
            let error = Resolved::of(&setup.client, &logind(&setup), subject)
                .await
                .err();

            assert_eq!(
                error,
                Some(failed(
                    "Error getting subject: Error parsing unix-process subject"
                ))
            );
        }
    }

    #[tokio::test]
    async fn a_process_by_pidfd_resolves() {
        let setup = Setup::new(Root::Me).await;
        let (pidfd, pid) = bus_pidfd(&setup.client).await;
        let subject = Subject::new_for_owner(pidfd, own_uid().cast_signed());

        let resolved = Resolved::of(&setup.client, &logind(&setup), &subject)
            .await
            .unwrap();

        assert_eq!(resolved.uid, own_uid());
        assert!(resolved.uid_matches);
        assert_eq!(resolved.process, Some(process_with(pid)));
        assert_eq!(resolved.session, None);
    }

    #[tokio::test]
    async fn a_start_time_passed_with_a_pidfd_is_ignored() {
        let setup = Setup::new(Root::Me).await;
        let (pidfd, pid) = bus_pidfd(&setup.client).await;
        // As a client in a time namespace may see it.
        let start_time = ProcessEntry::new(pid).start_time().unwrap() + 1;
        let subject = received(
            "unix-process",
            [
                ("pidfd", Variant::from(Fd::from(&pidfd))),
                ("start-time", Variant::from(start_time)),
                ("uid", Variant::from(own_uid().cast_signed())),
            ],
        );

        let resolved = Resolved::of(&setup.client, &logind(&setup), &subject)
            .await
            .unwrap();

        assert_eq!(resolved.uid, own_uid());
        assert!(resolved.uid_matches);
        assert_eq!(resolved.process, Some(process_with(pid)));
        assert_eq!(resolved.session, None);
    }

    #[tokio::test]
    async fn a_file_cannot_pass_for_a_pidfd() {
        let setup = Setup::new(Root::Me).await;
        let file = File::open("/dev/null").unwrap();
        // With the pid of this process, which mustn't stand in for the pidfd's.
        let subject = received(
            "unix-process",
            [
                ("pidfd", Variant::from(Fd::from(&file))),
                ("pid", Variant::from(process::id())),
                ("uid", Variant::from(own_uid().cast_signed())),
            ],
        );

        let error = Resolved::of(&setup.client, &logind(&setup), &subject)
            .await
            .err();

        assert_eq!(error, Some(failed("Cannot read the pidfd: not a pidfd")));
    }

    #[tokio::test]
    async fn a_bus_name_resolves_through_the_bus() {
        let setup = Setup::new(Root::Me).await;
        let subject = bus_name_subject(&setup.client);

        let resolved = Resolved::of(&setup.client, &logind(&setup), &subject)
            .await
            .unwrap();

        assert_eq!(resolved.uid, own_uid());
        assert!(resolved.uid_matches);
        assert_eq!(resolved.process, Some(process_with(process::id())));
        assert_eq!(resolved.session, None);
    }

    #[tokio::test]
    async fn a_bus_name_must_be_unique() {
        let setup = Setup::new(Root::Me).await;
        // The bus tells the credentials of a well-known name's owner too, and its own for its own
        // name, which zbus takes for a unique one, as the sender of the bus's messages.
        let cases = [
            (
                "org.freedesktop.login1",
                "Error getting subject: Error parsing system-bus-name subject",
            ),
            (
                "org.freedesktop.DBus",
                "Error getting subject: Error parsing system-bus-name subject: \
                 `org.freedesktop.DBus' is not a valid unique name",
            ),
        ];

        for (name, message) in cases {
            let subject = received("system-bus-name", [("name", Variant::from(name))]);

            let error = Resolved::of(&setup.client, &logind(&setup), &subject)
                .await
                .err();

            assert_eq!(error, Some(failed(message)), "{name}");
        }
    }

    #[tokio::test]
    async fn a_bus_name_that_has_left_fails() {
        let setup = Setup::new(Root::Me).await;
        let leaving = setup.connect().await;
        let name = leaving.unique_name().unwrap().clone();
        let subject = bus_name_subject(&leaving);
        let dbus = DBusProxy::new(&setup.client).await.unwrap();
        let mut left = pin!(
            dbus.receive_name_owner_changed_with_args(&[(0, name.as_str()), (2, "")])
                .await
                .unwrap()
        );
        leaving.close().await.unwrap();
        // Once the bus has let the name go.
        left.next().await.unwrap();

        let error = Resolved::of(&setup.client, &logind(&setup), &subject)
            .await
            .err()
            .unwrap();

        // The bus's own error, passed on.
        assert_eq!(error.name(), "org.freedesktop.DBus.Error.NameHasNoOwner");
    }

    #[test]
    fn credentials_without_a_uid_fail() {
        let name = UniqueName::try_from(":1.42").unwrap();
        let credentials = ConnectionCredentials::default().set_process_id(process::id());

        let error = Resolved::by_credentials(&mut super::process::Live, &name, &credentials).err();

        assert_eq!(
            error,
            Some(failed("No UnixUserID in the credentials of :1.42"))
        );
    }

    #[tokio::test]
    async fn a_session_resolves_through_logind() {
        let setup = Setup::new(Root::Me).await;
        let subject = Subject::new_for_unix_session("c2");

        let resolved = Resolved::of(&setup.client, &logind(&setup), &subject)
            .await
            .unwrap();

        assert_eq!(resolved.uid, OTHER_UID);
        assert!(resolved.uid_matches);
        assert_eq!(resolved.process, None);
        assert_eq!(
            resolved.session.unwrap().as_str(),
            "/org/freedesktop/login1/session/c2"
        );
    }

    #[tokio::test]
    async fn an_unknown_session_fails() {
        let setup = Setup::new(Root::Me).await;
        let subject = Subject::new_for_unix_session("c9");

        let error = Resolved::of(&setup.client, &logind(&setup), &subject)
            .await
            .err();

        let Some(Error::Failed(message)) = error else {
            panic!("expected a failure, got {error:?}");
        };
        assert!(
            message.starts_with("Error getting uid for session"),
            "{message}"
        );
    }

    #[tokio::test]
    async fn a_session_without_id_fails() {
        let setup = Setup::new(Root::Me).await;
        let subject = received("unix-session", []);

        let error = Resolved::of(&setup.client, &logind(&setup), &subject)
            .await
            .err();

        assert_eq!(
            error,
            Some(failed(
                "Error getting subject: Error parsing unix-session subject"
            ))
        );
    }

    #[tokio::test]
    async fn sessions_relative_to_the_caller_are_refused() {
        let setup = Setup::new(Root::Me).await;

        // As logind does, the fake one takes them for sessions of its own caller, and finds the
        // test's.
        for id in ["", "self", "auto"] {
            let subject = Subject::new_for_unix_session(id);

            let error = Resolved::of(&setup.client, &logind(&setup), &subject)
                .await
                .err();

            let message = format!(
                "Error getting uid for session: logind resolves `{id}' relative to its caller"
            );
            assert_eq!(error, Some(failed(&message)), "{id}");
        }
    }

    #[tokio::test]
    async fn an_unknown_kind_fails() {
        let setup = Setup::new(Root::Me).await;
        // The kind of an identity, not of a subject.
        let subject = received("unix-user", [("uid", Variant::from(0u32))]);

        let error = Resolved::of(&setup.client, &logind(&setup), &subject)
            .await
            .err();

        assert_eq!(
            error,
            Some(failed(
                "Error getting subject: Unknown subject of kind `unix-user'"
            ))
        );
    }

    #[test]
    fn a_subject_whose_process_goes_fails() {
        let file = File::open("/dev/null").unwrap();
        let subject = Subject::new_for_owner(&file, UID.cast_signed());

        for (mut procfs, message) in goings() {
            let error = Resolved::unix_process(&mut procfs, &subject).err();

            assert_eq!(error, Some(failed(&message)));
        }
    }

    #[test]
    fn a_connection_whose_process_goes_has_none() {
        let name = UniqueName::try_from(":1.42").unwrap();

        for (mut procfs, _) in goings() {
            // With the pid of this process, which mustn't stand in for the `ProcessFD`'s.
            let credentials = ConnectionCredentials::default()
                .set_unix_user_id(UID)
                .set_process_fd(not_a_pidfd())
                .set_process_id(process::id());

            let resolved = Resolved::by_credentials(&mut procfs, &name, &credentials).unwrap();

            assert_eq!(resolved.uid, UID);
            assert!(resolved.uid_matches);
            assert_eq!(resolved.process, None);
            assert_eq!(resolved.session, None);
        }
    }

    #[test]
    fn a_pidfd_subject_is_read_in_order() {
        let file = File::open("/dev/null").unwrap();
        let subject = Subject::new_for_owner(&file, UID.cast_signed());
        let mut procfs = Scripted::new(
            vec![Some(PID), Some(PID)],
            usize::MAX,
            io::ErrorKind::NotFound,
        );

        let resolved = Resolved::unix_process(&mut procfs, &subject).unwrap();

        assert_eq!(resolved.process, Some(scripted_process()));
        // The pidfd gives the pid before the reads of `/proc` and still after them, and the
        // start time is read before and after the uid.
        let pidfd = file.as_raw_fd();
        assert_eq!(
            procfs.calls,
            [
                Call::PidfdPid(pidfd),
                Call::StartTime(PID),
                Call::RealUid(PID),
                Call::StartTime(PID),
                Call::PidfdPid(pidfd),
            ]
        );
    }

    #[test]
    fn a_pid_subject_is_read_in_order() {
        let cases = [
            // Without a start time, which is read before the uid then, as well as after it.
            (
                0,
                vec![
                    Call::StartTime(PID),
                    Call::RealUid(PID),
                    Call::StartTime(PID),
                ],
            ),
            // With one from the client, which stands in for the read before the uid.
            (START_TIME, vec![Call::RealUid(PID), Call::StartTime(PID)]),
        ];

        for (start_time, calls) in cases {
            let subject =
                Subject::new_for_pid(PID, Some(start_time), Some(UID.cast_signed())).unwrap();
            let mut procfs = Scripted::new(Vec::new(), usize::MAX, io::ErrorKind::NotFound);

            let resolved = Resolved::unix_process(&mut procfs, &subject).unwrap();

            assert_eq!(resolved.process, Some(scripted_process()));
            assert_eq!(procfs.calls, calls, "{start_time}");
        }
    }

    /// The ways that the process of a pidfd goes while it's read, each as `/proc` shows it, and
    /// with the error that a subject fails with for it.
    fn goings() -> [(Scripted, String); 3] {
        let gone = io::ErrorKind::NotFound;

        [
            // Before the first look at its pidfd.
            (
                Scripted::new(vec![None], usize::MAX, gone),
                "Process not found".to_owned(),
            ),
            // Between the reads of `/proc` and the last look at its pidfd.
            (
                Scripted::new(vec![Some(PID), None], usize::MAX, gone),
                format!("Process with PID {PID} not found"),
            ),
            // Between the reads of `/proc`, once its start time is read.
            (
                Scripted::new(vec![Some(PID), Some(PID)], 1, gone),
                format!("Process with PID {PID} not found"),
            ),
        ]
    }

    /// The subject of the given kind and details, as a call brings it.
    fn received<const N: usize>(kind: &str, details: [(&str, Variant<'_>); N]) -> Subject<'static> {
        let encoded = to_bytes(
            serialized::Context::new(LE, 0),
            &(kind, HashMap::from(details)),
        )
        .unwrap();
        let (subject, _): (Subject<'_>, _) = encoded.deserialize().unwrap();

        subject.try_into_owned().unwrap()
    }

    /// A client of the fake logind, on the test's client connection.
    fn logind(setup: &Setup) -> Logind {
        Logind::with_name(&setup.client, setup.logind.clone())
    }
}
