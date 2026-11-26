//! The processes of callers and subjects.

use crate::proc::ProcessEntry;
use std::{
    io,
    os::fd::{AsFd, BorrowedFd},
};
use zbus::fdo::ConnectionCredentials;
use zbus_polkit::policykit1::Error;

/// A process, told apart by its start time from those that had its pid before it or get it after
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Process {
    pid: u32,
    /// In clock ticks since boot.
    start_time: u64,
}

impl Process {
    /// The process's pid.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// The process of the connection with the given credentials: that of their `ProcessFD`, where
    /// the bus gives one, else that of their `ProcessID`, else none.
    ///
    /// A connection whose process has gone has none either, rather than failing: a connection can
    /// outlive the process that opened it, which passed it on to a child, and the bus still tells
    /// its uid.
    pub(super) fn of_credentials<P>(
        procfs: &mut P,
        credentials: &ConnectionCredentials,
    ) -> Result<Option<Self>, Error>
    where
        P: Procfs,
    {
        let process = match (credentials.process_fd(), credentials.process_id()) {
            // Nothing else to read of the process: its uid is the one that the bus tells.
            (Some(pidfd), _) => {
                Self::by_pidfd(procfs, pidfd.as_fd(), |_, _| Ok(())).map(|(process, ())| process)
            }
            // Whichever process has the pid by now, as in polkitd: a bus that gives no pidfd gives
            // nothing better.
            (None, Some(pid)) => procfs
                .start_time(pid)
                .map(|start_time| Self { pid, start_time })
                .map_err(|e| Unread::of_pid(pid, e)),
            (None, None) => return Ok(None),
        };

        match process {
            Ok(process) => Ok(Some(process)),
            Err(Unread::Gone(_)) => Ok(None),
            Err(Unread::Failed(e)) => Err(e),
        }
    }

    /// The process that `pidfd` refers to, and what `read` reads of it.
    ///
    /// `/proc` is read by the pid that the pidfd gives, which the pidfd must still give after the
    /// reads: the process had the pid throughout then, so the reads were of it, as a pid can't go
    /// to another process before its process is reaped.
    pub(super) fn by_pidfd<P, T, F>(
        procfs: &mut P,
        pidfd: BorrowedFd<'_>,
        read: F,
    ) -> Result<(Self, T), Unread>
    where
        P: Procfs,
        F: FnOnce(&mut P, u32) -> io::Result<T>,
    {
        // The process has been reaped, or is outside allowd's pid namespace.
        let Some(pid) = procfs.pidfd_pid(pidfd).map_err(Unread::of_pidfd)? else {
            return Err(Unread::Gone(None));
        };
        let start_time = procfs.start_time(pid).map_err(|e| Unread::of_pid(pid, e))?;
        let process = Self { pid, start_time };
        let read = process.bracketed(procfs, read)?;
        if procfs.pidfd_pid(pidfd).map_err(Unread::of_pidfd)? != Some(pid) {
            return Err(Unread::Gone(Some(pid)));
        }

        Ok((process, read))
    }

    /// The process with the given pid, and what `read` reads of it.
    ///
    /// With a `start_time`, the process must have started then. Without, it's the process that has
    /// the pid as the reads begin.
    pub(super) fn by_pid<P, T, F>(
        procfs: &mut P,
        pid: u32,
        start_time: Option<u64>,
        read: F,
    ) -> Result<(Self, T), Unread>
    where
        P: Procfs,
        F: FnOnce(&mut P, u32) -> io::Result<T>,
    {
        let start_time = match start_time {
            Some(start_time) => start_time,
            None => procfs.start_time(pid).map_err(|e| Unread::of_pid(pid, e))?,
        };
        let process = Self { pid, start_time };
        let read = process.bracketed(procfs, read)?;

        Ok((process, read))
    }

    /// The process with the given pid and start time.
    #[cfg(test)]
    pub(super) fn new(pid: u32, start_time: u64) -> Self {
        Self { pid, start_time }
    }

    /// What `read` reads of the process.
    ///
    /// Its start time must have been read before the call, or come from the subject's client, which
    /// stands in for that read in polkitd too. `read` reads whichever process has the pid at the
    /// time, so the pid's start time is read again after it, as in polkitd, and must still be the
    /// process's: a process that took the pid over in between would have a later one.
    fn bracketed<P, T, F>(&self, procfs: &mut P, read: F) -> Result<T, Unread>
    where
        P: Procfs,
        F: FnOnce(&mut P, u32) -> io::Result<T>,
    {
        let Self { pid, start_time } = *self;
        let read = read(procfs, pid).map_err(|e| Unread::of_pid(pid, e))?;
        if procfs.start_time(pid).map_err(|e| Unread::of_pid(pid, e))? != start_time {
            return Err(Unread::Failed(replaced(pid)));
        }

        Ok(read)
    }
}

/// The reads of `/proc` that tell a process, which tests script.
pub(super) trait Procfs {
    /// The pid of the process that `pidfd` refers to, as [`ProcessEntry::of_pidfd`] tells it.
    fn pidfd_pid(&mut self, pidfd: BorrowedFd<'_>) -> io::Result<Option<u32>>;

    /// The start time of the process with the given pid, as [`ProcessEntry::start_time`] tells
    /// it.
    fn start_time(&mut self, pid: u32) -> io::Result<u64>;

    /// The real uid of the process with the given pid, as [`ProcessEntry::real_uid`] tells it.
    fn real_uid(&mut self, pid: u32) -> io::Result<u32>;
}

/// `/proc` itself.
pub(super) struct Live;

impl Procfs for Live {
    fn pidfd_pid(&mut self, pidfd: BorrowedFd<'_>) -> io::Result<Option<u32>> {
        let process = ProcessEntry::of_pidfd(pidfd)?;

        Ok(process.map(|process| process.pid()))
    }

    fn start_time(&mut self, pid: u32) -> io::Result<u64> {
        ProcessEntry::new(pid).start_time()
    }

    fn real_uid(&mut self, pid: u32) -> io::Result<u32> {
        ProcessEntry::new(pid).real_uid()
    }
}

/// Why a process couldn't be read.
pub(super) enum Unread {
    /// The process has gone, with the pid that it had, where that's known.
    Gone(Option<u32>),
    /// Anything else, as the error that it is.
    Failed(Error),
}

impl Unread {
    /// Why reading the process with the given pid in `/proc` failed with `e`.
    fn of_pid(pid: u32, e: io::Error) -> Self {
        match e.kind() {
            // `/proc` shows a process until it's reaped, a zombie included.
            io::ErrorKind::NotFound => Self::Gone(Some(pid)),
            _ => Self::Failed(Error::Failed(
                format!("Cannot read process with PID {pid}: {e}").into(),
            )),
        }
    }

    /// Why reading a pidfd in `/proc` failed with `e`.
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
fn replaced(pid: u32) -> Error {
    Error::Failed(format!("process with PID {pid} has been replaced").into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        subject::tests::{
            Call, PID, Scripted, failed, not_a_pidfd, process_with, scripted_process,
        },
        tests::bus_pidfd,
    };
    use std::{os::fd::AsRawFd, process};
    use zbus::Connection;

    #[tokio::test]
    async fn a_process_fd_comes_before_the_process_id() {
        let connection = Connection::session().await.unwrap();
        let (pidfd, pid) = bus_pidfd(&connection).await;
        let credentials = ConnectionCredentials::default()
            .set_process_fd(pidfd.into())
            .set_process_id(process::id());

        assert_eq!(
            Process::of_credentials(&mut Live, &credentials).unwrap(),
            Some(process_with(pid))
        );
    }

    #[test]
    fn a_process_id_will_do() {
        let credentials = ConnectionCredentials::default().set_process_id(process::id());

        assert_eq!(
            Process::of_credentials(&mut Live, &credentials).unwrap(),
            Some(process_with(process::id()))
        );
    }

    #[test]
    fn a_process_id_that_has_gone_gives_no_process() {
        let credentials = ConnectionCredentials::default().set_process_id(u32::MAX);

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
    fn a_connection_whose_process_reads_malformed_fails() {
        // Its start time reads, and then a file that doesn't parse.
        let mut procfs = Scripted::new(vec![Some(PID), Some(PID)], 1, io::ErrorKind::InvalidData);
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
        // As for a subject's pidfd, without the read of the uid, which the bus tells.
        assert_eq!(
            procfs.calls,
            [
                Call::PidfdPid(pidfd),
                Call::StartTime(PID),
                Call::StartTime(PID),
                Call::PidfdPid(pidfd),
            ]
        );
    }
}
