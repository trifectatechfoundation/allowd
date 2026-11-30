//! The subjects that the callers of the authority ask about, resolved.

use super::{GETTING_SUBJECT, Process, process, unknown_kind};
use crate::{
    id::{Pid, Uid},
    logind::Logind,
};
use std::{fmt, os::fd::BorrowedFd};
use zbus::{
    Connection, ObjectPath,
    fdo::{ConnectionCredentials, DBusProxy},
    names::UniqueName,
};
use zbus_polkit::policykit1::{Error, Subject};

/// A resolved subject.
pub struct Resolved {
    uid: Uid,
    uid_matches: bool,
    process: Option<Process>,
    session: Option<ObjectPath<'static>>,
}

impl Resolved {
    /// Resolves `subject`, through pidfds and `/proc`, the bus or logind.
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
                // `Self::system_bus_name` refuses the bus's name too, but this check comes first,
                // so that the error starts as polkitd's errors for subjects that it can't parse do.
                if name.is_bus() {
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
    /// For a `unix-process` subject, that's the uid that it came with, whatever the uid of its
    /// process is now.
    pub fn uid(&self) -> Uid {
        self.uid
    }

    /// Whether [`Self::uid`] is the current real uid of the subject's process.
    ///
    /// Only a `unix-process` subject comes with a uid, so the others always match.
    pub fn uid_matches(&self) -> bool {
        self.uid_matches
    }

    /// The subject's process: that of a `unix-process` subject, or that of the connection of a
    /// `system-bus-name` subject, if the bus gave a pidfd for it and it still existed when the
    /// subject was resolved.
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
        uid: Uid,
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
    /// Fails for the bus's own name, `org.freedesktop.DBus`, which is no connection's.
    pub(super) async fn system_bus_name(
        connection: &Connection,
        name: &UniqueName<'_>,
    ) -> Result<Self, Error> {
        // The bus answers for its own name with its own credentials, which can be root's.
        if name.is_bus() {
            return Err(Error::Failed(not_unique(name).into()));
        }
        let credentials = DBusProxy::new(connection)
            .await?
            .get_connection_credentials(name.into())
            .await
            // The bus's own error, such as for a name that has left it, is passed on, as polkitd
            // passes it on:
            // https://github.com/polkit-org/polkit/blob/128/src/polkit/polkitsystembusname.c#L592-L593.
            .map_err(zbus::Error::from)?;

        Self::by_credentials(&mut process::Live, name, &credentials)
    }

    /// Resolves a `unix-process` subject, through pidfds and `/proc`.
    fn unix_process<P>(procfs: &mut P, subject: &Subject<'_>) -> Result<Self, Error>
    where
        P: process::Procfs,
    {
        // Its pidfd names the process, whatever pid or start time comes with it, as in polkitd:
        // https://github.com/polkit-org/polkit/blob/128/src/polkit/polkitsubject.c#L435-L459.
        let named_by = match (subject.pidfd(), subject.pid()) {
            (Some(pidfd), _) => NamedBy::Pidfd(pidfd),
            // Only its start time distinguishes the process from those that had its pid before it
            // or get it after it. polkit's clients send 0 for a start time that they couldn't look
            // up in `/proc`, which polkitd then looks up itself, taking whichever process has the
            // pid by then:
            // https://github.com/polkit-org/polkit/blob/128/src/polkit/polkitunixprocess.c#L431-L432.
            // allowd refuses the subject instead, so that it never checks on another process than
            // the one that the client meant.
            (None, Some(pid)) => match subject.start_time() {
                Some(start_time) if start_time != 0 => NamedBy::Pid(Pid::new(pid), start_time),
                _ => {
                    return Err(Error::Failed(
                        "Unix process subject does not have pidfd or start-time set".into(),
                    ));
                }
            },
            // Neither came, or the details didn't decode as those of a `unix-process` subject.
            (None, None) => return Err(malformed(subject)),
        };
        // Where its caller passes no uid, polkit's client library looks the process's uid up in
        // `/proc`, and sends -1 if it can't, as for a process that has exited, or one that the
        // client's `/proc` hides. polkitd takes a missing uid for -1 too. For a process named by
        // its pid, polkitd then takes the uid that the process has in `/proc` when the subject is
        // resolved. allowd refuses the subject instead: the process may have run a setuid program
        // since its client sent it, which may have changed its uid, so the uid that it has then
        // needn't be that of the user that the client meant. polkitd's code:
        // https://github.com/polkit-org/polkit/blob/128/src/polkit/polkitsubject.c#L424-L433 and
        // https://github.com/polkit-org/polkit/blob/128/src/polkit/polkitunixprocess.c#L434-L443.
        let Some(uid) = subject
            .uid()
            .and_then(|uid| u32::try_from(uid).ok())
            .map(Uid::new)
        else {
            return Err(Error::Failed(
                "Unix process subject does not have uid set".into(),
            ));
        };
        let (process, real_uid) = match named_by {
            NamedBy::Pidfd(pidfd) => Process::by_pidfd(procfs, pidfd)?,
            NamedBy::Pid(pid, start_time) => Process::by_pid(procfs, pid, start_time)?,
        };

        // The uid that the subject came with, rather than the real uid of its process, as in
        // polkitd: since its client vouched for it, the process may have run a setuid-root program,
        // which then set its real uid to 0 (with `setuid(0)`, for instance), and taking that uid
        // would authorize the process as root. polkitd's code:
        // https://github.com/polkit-org/polkit/blob/128/src/polkitbackend/polkitbackendsessionmonitor-systemd.c#L279-L301.
        Ok(Self {
            uid,
            uid_matches: real_uid == uid,
            process: Some(process),
            session: None,
        })
    }

    /// Resolves the connection with the given name, by the credentials that the bus returns for it.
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
            uid: Uid::new(uid),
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
    /// A pid, and the start time of its process.
    Pid(Pid, u64),
}

/// The error for a subject of a known kind without the details of its kind.
fn malformed(subject: &Subject<'_>) -> Error {
    Error::Failed(format!("{GETTING_SUBJECT}Error parsing {} subject", subject.kind()).into())
}

/// polkitd's message for a `system-bus-name` subject whose name isn't the unique name of a
/// connection.
// polkitd's message:
// https://github.com/polkit-org/polkit/blob/128/src/polkit/polkitsubject.c#L511-L519.
fn not_unique(name: &UniqueName<'_>) -> String {
    format!("Error parsing system-bus-name subject: `{name}' is not a valid unique name")
}

/// The error for a session whose user logind couldn't return, for `cause`.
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
        tests::{
            OTHER_UID, Root, Setup, bus_name_subject, bus_pidfd, own_uid,
            subject::{
                Call, PID, START_TIME, Scripted, UID, failed, not_a_pidfd, process_with,
                scripted_process,
            },
        },
    };
    use futures_util::StreamExt;
    use std::{collections::HashMap, fs::File, io, os::fd::AsRawFd, pin::pin, process};
    use zbus::{
        DBusError, Fd, Variant,
        wire::{LE, serialized, to_bytes},
    };

    #[tokio::test(flavor = "local")]
    async fn a_process_by_pid_resolves() {
        let setup = Setup::new(Root::Me).await;
        let subject = Subject::new_for_pid(process::id(), None, None).unwrap();

        let resolved = Resolved::of(&setup.client, &logind(&setup), &subject)
            .await
            .unwrap();

        assert_eq!(resolved.uid, Uid::new(own_uid()));
        assert!(resolved.uid_matches);
        assert_eq!(
            resolved.process,
            Some(process_with(Pid::new(process::id())))
        );
        assert_eq!(resolved.session, None);
    }

    #[tokio::test(flavor = "local")]
    async fn a_process_by_pid_without_start_time_is_refused() {
        let setup = Setup::new(Root::Me).await;
        let (pid, uid) = (process::id(), own_uid().cast_signed());
        // Without a start time, and with 0, which polkit's clients send for one that they couldn't
        // look up, the pid could be another process's by now.
        let subjects = [
            received(
                "unix-process",
                [("pid", Variant::from(pid)), ("uid", Variant::from(uid))],
            ),
            Subject::new_for_pid(pid, Some(0), Some(uid)).unwrap(),
        ];

        for subject in &subjects {
            let error = Resolved::of(&setup.client, &logind(&setup), subject)
                .await
                .err();

            assert_eq!(
                error,
                Some(failed(
                    "Unix process subject does not have pidfd or start-time set"
                ))
            );
        }
    }

    #[tokio::test(flavor = "local")]
    async fn a_process_with_another_uid_does_not_match() {
        let setup = Setup::new(Root::Me).await;
        let subject =
            Subject::new_for_pid(process::id(), None, Some(OTHER_UID.cast_signed())).unwrap();

        let resolved = Resolved::of(&setup.client, &logind(&setup), &subject)
            .await
            .unwrap();

        assert_eq!(resolved.uid, Uid::new(OTHER_UID));
        assert!(!resolved.uid_matches);
        assert_eq!(
            resolved.process,
            Some(process_with(Pid::new(process::id())))
        );
        assert_eq!(resolved.session, None);
    }

    #[tokio::test(flavor = "local")]
    async fn a_replaced_process_fails() {
        let setup = Setup::new(Root::Me).await;
        let pid = process::id();
        // Any start time but this process's.
        let start_time = ProcessEntry::new(Pid::new(pid)).start_time().unwrap() + 1;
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

    #[tokio::test(flavor = "local")]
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

    #[tokio::test(flavor = "local")]
    async fn a_process_without_uid_fails() {
        let setup = Setup::new(Root::Me).await;
        let pid = process::id();
        let start_time = ProcessEntry::new(Pid::new(pid)).start_time().unwrap();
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

    #[tokio::test(flavor = "local")]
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

    #[tokio::test(flavor = "local")]
    async fn a_process_by_pidfd_resolves() {
        let setup = Setup::new(Root::Me).await;
        let (pidfd, pid) = bus_pidfd(&setup.client).await;
        let subject = Subject::new_for_owner(pidfd, own_uid().cast_signed());

        let resolved = Resolved::of(&setup.client, &logind(&setup), &subject)
            .await
            .unwrap();

        assert_eq!(resolved.uid, Uid::new(own_uid()));
        assert!(resolved.uid_matches);
        assert_eq!(resolved.process, Some(process_with(Pid::new(pid))));
        assert_eq!(resolved.session, None);
    }

    #[tokio::test(flavor = "local")]
    async fn a_start_time_passed_with_a_pidfd_is_ignored() {
        let setup = Setup::new(Root::Me).await;
        let (pidfd, pid) = bus_pidfd(&setup.client).await;
        // As a client in a time namespace may see it.
        let start_time = ProcessEntry::new(Pid::new(pid)).start_time().unwrap() + 1;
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

        assert_eq!(resolved.uid, Uid::new(own_uid()));
        assert!(resolved.uid_matches);
        assert_eq!(resolved.process, Some(process_with(Pid::new(pid))));
        assert_eq!(resolved.session, None);
    }

    #[tokio::test(flavor = "local")]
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

    #[tokio::test(flavor = "local")]
    async fn a_bus_name_resolves_through_the_bus() {
        let setup = Setup::new(Root::Me).await;
        let subject = bus_name_subject(&setup.client);

        let resolved = Resolved::of(&setup.client, &logind(&setup), &subject)
            .await
            .unwrap();

        assert_eq!(resolved.uid, Uid::new(own_uid()));
        assert!(resolved.uid_matches);
        assert_eq!(
            resolved.process,
            Some(process_with(Pid::new(process::id())))
        );
        assert_eq!(resolved.session, None);
    }

    #[tokio::test(flavor = "local")]
    async fn a_bus_name_must_be_unique() {
        let setup = Setup::new(Root::Me).await;
        // The bus returns the credentials of a well-known name's owner too, and its own for its own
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

    #[tokio::test(flavor = "local")]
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

    #[tokio::test(flavor = "local")]
    async fn a_session_resolves_through_logind() {
        let setup = Setup::new(Root::Me).await;
        let subject = Subject::new_for_unix_session("c2");

        let resolved = Resolved::of(&setup.client, &logind(&setup), &subject)
            .await
            .unwrap();

        assert_eq!(resolved.uid, Uid::new(OTHER_UID));
        assert!(resolved.uid_matches);
        assert_eq!(resolved.process, None);
        assert_eq!(
            resolved.session.unwrap().as_str(),
            "/org/freedesktop/login1/session/c2"
        );
    }

    #[tokio::test(flavor = "local")]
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

    #[tokio::test(flavor = "local")]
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

    #[tokio::test(flavor = "local")]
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

    #[tokio::test(flavor = "local")]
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
        let subject = Subject::new_for_owner(&file, u32::from(UID).cast_signed());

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
                .set_unix_user_id(u32::from(UID))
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
        let subject = Subject::new_for_owner(&file, u32::from(UID).cast_signed());
        let mut procfs = Scripted::new(
            vec![Some(PID), Some(PID)],
            usize::MAX,
            io::ErrorKind::NotFound,
        );

        let resolved = Resolved::unix_process(&mut procfs, &subject).unwrap();

        assert_eq!(resolved.process, Some(scripted_process()));
        // The pidfd gives the pid before the read of the start time and still after it, and the
        // uid with it then.
        let pidfd = file.as_raw_fd();
        assert_eq!(
            procfs.calls,
            [
                Call::PidfdInfo(pidfd),
                Call::StartTime(PID),
                Call::PidfdInfo(pidfd),
            ]
        );
    }

    #[test]
    fn a_pid_subject_is_read_in_order() {
        let subject = Subject::new_for_pid(
            u32::from(PID),
            Some(START_TIME),
            Some(u32::from(UID).cast_signed()),
        )
        .unwrap();
        let mut procfs = Scripted::new(
            vec![Some(PID), Some(PID)],
            usize::MAX,
            io::ErrorKind::NotFound,
        );

        let resolved = Resolved::unix_process(&mut procfs, &subject).unwrap();

        assert_eq!(resolved.process, Some(scripted_process()));
        // Through a pidfd of the process that has the pid, as for a subject's pidfd.
        let pidfd = procfs.opened.unwrap();
        assert_eq!(
            procfs.calls,
            [
                Call::OpenPidfd(PID),
                Call::PidfdInfo(pidfd),
                Call::StartTime(PID),
                Call::PidfdInfo(pidfd),
            ]
        );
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
            // Between the read of its start time and the last look at its pidfd.
            (
                Scripted::new(vec![Some(PID), None], usize::MAX, gone),
                format!("Process with PID {PID} not found"),
            ),
            // Between the first look at its pidfd and the read of its start time.
            (
                Scripted::new(vec![Some(PID), Some(PID)], 0, gone),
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
