//! What the tests of callers, subjects and their processes share.

use super::{Process, process};
use crate::proc::ProcessEntry;
use std::{
    fs::File,
    io,
    os::fd::{AsRawFd, BorrowedFd, RawFd},
    vec,
};
use zbus_polkit::policykit1::Error;

/// A `Failed` error with the given message.
pub(super) fn failed(message: &str) -> Error {
    Error::Failed(message.into())
}

/// The process that has the pid now.
pub(super) fn process_with(pid: u32) -> Process {
    Process::new(pid, ProcessEntry::new(pid).start_time().unwrap())
}

/// The process that [`Scripted`] shows.
pub(super) fn scripted_process() -> Process {
    Process::new(PID, START_TIME)
}

/// A file that a test passes for a pidfd.
pub(super) fn not_a_pidfd() -> zbus::OwnedFd {
    std::os::fd::OwnedFd::from(File::open("/dev/null").unwrap()).into()
}

/// A `/proc` that a test scripts: each look at a pidfd gives the next of the pids given, and
/// the process with [`PID`] can be read as many times as given, and fails with an error of the
/// given kind after that.
pub(super) struct Scripted {
    looks: vec::IntoIter<Option<u32>>,
    reads: usize,
    then: io::ErrorKind,
    /// The calls that it got, in order.
    pub(super) calls: Vec<Call>,
}

impl Scripted {
    pub(super) fn new(looks: Vec<Option<u32>>, reads: usize, then: io::ErrorKind) -> Self {
        Self {
            looks: looks.into_iter(),
            reads,
            then,
            calls: Vec::new(),
        }
    }

    /// A read of the process with the given pid, which must be [`PID`].
    fn read(&mut self, pid: u32) -> io::Result<()> {
        assert_eq!(pid, PID, "a read of another process");
        let Some(reads) = self.reads.checked_sub(1) else {
            return Err(self.then.into());
        };
        self.reads = reads;

        Ok(())
    }
}

impl process::Procfs for Scripted {
    fn pidfd_pid(&mut self, pidfd: BorrowedFd<'_>) -> io::Result<Option<u32>> {
        self.calls.push(Call::PidfdPid(pidfd.as_raw_fd()));

        Ok(self.looks.next().expect("a look at the pidfd too many"))
    }

    fn start_time(&mut self, pid: u32) -> io::Result<u64> {
        self.calls.push(Call::StartTime(pid));

        self.read(pid).map(|()| START_TIME)
    }

    fn real_uid(&mut self, pid: u32) -> io::Result<u32> {
        self.calls.push(Call::RealUid(pid));

        self.read(pid).map(|()| UID)
    }
}

/// A call that [`Scripted`] got, with the pidfd or the pid that it was for.
#[derive(Debug, PartialEq)]
pub(super) enum Call {
    PidfdPid(RawFd),
    StartTime(u32),
    RealUid(u32),
}

/// The pid of the process that [`Scripted`] shows.
pub(super) const PID: u32 = 4321;

/// The start time of the process that [`Scripted`] shows.
pub(super) const START_TIME: u64 = 1234;

/// The uid of the process that [`Scripted`] shows, and of the subjects that tests make of it.
pub(super) const UID: u32 = 1000;
