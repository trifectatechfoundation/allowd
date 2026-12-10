//! The processes of callers and subjects.

use crate::{
    id::{Pid, Uid},
    proc::{self, PidfdInfo, ProcessEntry},
};
use std::{
    io,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
};
use zbus::fdo::ConnectionCredentials;
use zbus_polkit::policykit1::Error;

/// A process, distinguished by its start time from those that had its pid before it or get it after
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Process {
    pid: Pid,
    /// In clock ticks since boot.
    start_time: u64,
}

impl Process {
    /// The process's pid.
    pub fn pid(&self) -> Pid {
        self.pid
    }

    /// The process with the given pid and start time.
    #[cfg(test)]
    pub fn new(pid: Pid, start_time: u64) -> Self {
        Self { pid, start_time }
    }

    /// Fails if the process has exited, or if its pid now belongs to another process. The error is
    /// the one that resolving a subject of the process fails with.
    ///
    /// Call it after looking something up by the process's pid, such as its session. If the pid
    /// still belongs to the process afterwards, it did throughout the lookup, since a pid stays
    /// with its process until the process is reaped.
    pub fn ensure_unchanged(&self) -> Result<(), Error> {
        let start_time = ProcessEntry::new(self.pid)
            .start_time()
            .map_err(|e| Unread::of_pid(self.pid, e))?;
        if start_time != self.start_time {
            return Err(replaced(self.pid));
        }

        Ok(())
    }

    /// Identifies the process of the connection with the given credentials, by their `ProcessFD`.
    /// Their `ProcessID` isn't used: by the time it's read, another process can have the pid.
    ///
    /// `None` is returned if the credentials have no `ProcessFD`, or if the process has exited.
    /// Neither is an error: a connection can outlive the process that opened it, for example when
    /// the process passed it on to a child, and the bus gives no `ProcessFD` for a process that
    /// had exited by the time the bus asked for one.
    pub(super) fn of_credentials<P>(
        procfs: &mut P,
        credentials: &ConnectionCredentials,
    ) -> Result<Option<Self>, Error>
    where
        P: Procfs,
    {
        let Some(pidfd) = credentials.process_fd() else {
            return Ok(None);
        };

        // Its uid is the one that the bus reports.
        match Self::by_pidfd(procfs, pidfd.as_fd()) {
            Ok((process, _)) => Ok(Some(process)),
            Err(Unread::Gone(_)) => Ok(None),
            Err(Unread::Failed(e)) => Err(e),
        }
    }

    /// Identifies the process that `pidfd` refers to, and the real uid of its user.
    ///
    /// The start time is read from `/proc`, by the pid that the pidfd gives, which the pidfd must
    /// still give after the read: the process had the pid throughout then, so the read was of it,
    /// as a pid can't go to another process before its process is reaped.
    pub(super) fn by_pidfd<P>(procfs: &mut P, pidfd: BorrowedFd<'_>) -> Result<(Self, Uid), Unread>
    where
        P: Procfs,
    {
        // The process has been reaped, or is outside allowd's pid namespace.
        let Some(info) = procfs.pidfd_info(pidfd).map_err(Unread::of_pidfd)? else {
            return Err(Unread::Gone(None));
        };
        let pid = info.pid();
        let start_time = procfs.start_time(pid).map_err(|e| Unread::of_pid(pid, e))?;
        let Some(info) = procfs.pidfd_info(pidfd).map_err(Unread::of_pidfd)? else {
            return Err(Unread::Gone(Some(pid)));
        };

        Ok((Self { pid, start_time }, info.real_uid()))
    }

    /// Identifies the process with the given pid that started at `start_time`, and the real uid
    /// of its user.
    pub(super) fn by_pid<P>(
        procfs: &mut P,
        pid: Pid,
        start_time: u64,
    ) -> Result<(Self, Uid), Unread>
    where
        P: Procfs,
    {
        // The pidfd sticks to the process that has the pid now, while the pid may go to another
        // one once this one is reaped.
        let pidfd = procfs.open_pidfd(pid).map_err(|e| Unread::of_pid(pid, e))?;
        let (process, real_uid) = match Self::by_pidfd(procfs, pidfd.as_fd()) {
            Err(Unread::Gone(None)) => return Err(Unread::Gone(Some(pid))),
            result => result?,
        };
        if process.start_time != start_time {
            return Err(Unread::Failed(replaced(pid)));
        }

        Ok((process, real_uid))
    }
}

/// Where the pid, start time and real uid of processes are read from.
///
/// [`Live`] reads them from Linux, through pidfds and `/proc`. Tests use a fake instead, whose
/// results they set in advance, to cover a process that exits or is replaced between two reads.
pub trait Procfs {
    /// Opens a pidfd of the process with the given pid, as [`proc::open_pidfd`] does.
    fn open_pidfd(&mut self, pid: Pid) -> io::Result<OwnedFd>;

    /// Asks Linux about the process that `pidfd` refers to, as [`PidfdInfo::of`] does.
    fn pidfd_info(&mut self, pidfd: BorrowedFd<'_>) -> io::Result<Option<PidfdInfo>>;

    /// Reads the start time of the process with the given pid, as [`ProcessEntry::start_time`]
    /// does.
    fn start_time(&mut self, pid: Pid) -> io::Result<u64>;
}

/// `/proc` itself.
pub(super) struct Live;

impl Procfs for Live {
    fn open_pidfd(&mut self, pid: Pid) -> io::Result<OwnedFd> {
        proc::open_pidfd(pid)
    }

    fn pidfd_info(&mut self, pidfd: BorrowedFd<'_>) -> io::Result<Option<PidfdInfo>> {
        PidfdInfo::of(pidfd)
    }

    fn start_time(&mut self, pid: Pid) -> io::Result<u64> {
        ProcessEntry::new(pid).start_time()
    }
}

/// Why a process couldn't be read.
pub(super) enum Unread {
    /// The process has gone, with the pid that it had, where that's known.
    Gone(Option<Pid>),
    /// Anything else, as the error that it is.
    Failed(Error),
}

impl Unread {
    /// Why reading the process with the given pid in `/proc` failed with `e`.
    fn of_pid(pid: Pid, e: io::Error) -> Self {
        match e.kind() {
            // `/proc` shows a process until it's reaped, a zombie included.
            io::ErrorKind::NotFound => Self::Gone(Some(pid)),
            _ => Self::Failed(Error::Failed(
                format!("Cannot read process with PID {pid}: {e}").into(),
            )),
        }
    }

    /// Why reading a pidfd failed with `e`.
    fn of_pidfd(e: io::Error) -> Self {
        Self::Failed(Error::Failed(format!("Cannot read the pidfd: {e}").into()))
    }
}

impl From<Unread> for Error {
    /// The error for a subject whose process couldn't be read: unlike for a connection, a process
    /// that has gone is an error too, as the subject is nothing but the process.
    fn from(unread: Unread) -> Self {
        match unread {
            Unread::Gone(None) => Error::Failed("Process not found".into()),
            Unread::Gone(Some(pid)) => {
                Error::Failed(format!("Process with PID {pid} not found").into())
            }
            Unread::Failed(e) => e,
        }
    }
}

/// polkitd's error for a pid whose process doesn't have the start time that it should.
// polkitd's error:
// https://github.com/polkit-org/polkit/blob/128/src/polkit/polkitunixprocess.c#L1921-L1926.
fn replaced(pid: Pid) -> Error {
    Error::Failed(format!("process with PID {pid} has been replaced").into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{
        bus_pidfd,
        subject::{Call, PID, Scripted, failed, not_a_pidfd, process_with, scripted_process},
    };
    use std::{os::fd::AsRawFd, process};
    use zbus::Connection;

    #[tokio::test(flavor = "local")]
    async fn a_process_is_that_of_the_process_fd() {
        let connection = Connection::session().await.unwrap();
        let (pidfd, pid) = bus_pidfd(&connection).await;
        // With the pid of this process, which mustn't stand in for the `ProcessFD`'s.
        let credentials = ConnectionCredentials::default()
            .set_process_fd(pidfd.into())
            .set_process_id(process::id());

        assert_eq!(
            Process::of_credentials(&mut Live, &credentials).unwrap(),
            Some(process_with(Pid::new(pid)))
        );
    }

    #[test]
    fn a_process_id_alone_gives_no_process() {
        // The pid of this process, which is there.
        let credentials = ConnectionCredentials::default().set_process_id(process::id());

        assert_eq!(
            Process::of_credentials(&mut Live, &credentials).unwrap(),
            None
        );
    }

    #[test]
    fn a_process_fd_that_fails_does_not_fall_back() {
        // With the pid of this process, which mustn't stand in for the `ProcessFD`'s.
        let credentials = ConnectionCredentials::default()
            .set_process_fd(not_a_pidfd())
            .set_process_id(process::id());

        let error = Process::of_credentials(&mut Live, &credentials).err();

        assert_eq!(error, Some(failed("Cannot read the pidfd: not a pidfd")));
    }

    #[test]
    fn a_process_that_is_still_there_is_unchanged() {
        assert_eq!(
            process_with(Pid::new(process::id())).ensure_unchanged(),
            Ok(())
        );
    }

    #[test]
    fn a_process_whose_pid_has_another_start_time_has_been_replaced() {
        let pid = Pid::new(process::id());
        let process = Process::new(pid, ProcessEntry::new(pid).start_time().unwrap() + 1);

        assert_eq!(
            process.ensure_unchanged(),
            Err(failed(&format!("process with PID {pid} has been replaced")))
        );
    }

    #[test]
    fn a_process_that_has_gone_is_not_found() {
        let pid = Pid::new(u32::MAX);
        let process = Process::new(pid, 1);

        assert_eq!(
            process.ensure_unchanged(),
            Err(failed(&format!("Process with PID {pid} not found")))
        );
    }

    #[test]
    fn a_connection_whose_process_reads_malformed_fails() {
        // Its start time doesn't parse.
        let mut procfs = Scripted::new(vec![Some(PID), Some(PID)], 0, io::ErrorKind::InvalidData);
        let credentials = ConnectionCredentials::default().set_process_fd(not_a_pidfd());

        let error = Process::of_credentials(&mut procfs, &credentials).err();

        let message = format!("Cannot read process with PID {PID}: invalid data");
        assert_eq!(error, Some(failed(&message)));
    }

    #[test]
    fn a_process_fd_is_read_in_order() {
        let credentials = ConnectionCredentials::default().set_process_fd(not_a_pidfd());
        let pidfd = credentials.process_fd().unwrap().as_fd().as_raw_fd();
        let mut procfs = Scripted::new(
            vec![Some(PID), Some(PID)],
            usize::MAX,
            io::ErrorKind::NotFound,
        );

        let process = Process::of_credentials(&mut procfs, &credentials).unwrap();

        assert_eq!(process, Some(scripted_process()));
        // As for a subject's pidfd.
        assert_eq!(
            procfs.calls,
            [
                Call::PidfdInfo(pidfd),
                Call::StartTime(PID),
                Call::PidfdInfo(pidfd),
            ]
        );
    }
}
