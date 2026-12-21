//! What the tests of callers, subjects and their processes share.

use crate::{
    id::{Pid, Uid},
    proc::{PidfdInfo, ProcessEntry},
    subject::{Process, Procfs},
};
use std::{
    fs::File,
    io,
    os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd},
    vec,
};
use zbus_polkit::policykit1::Error;

/// A `Failed` error with the given message.
pub fn failed(message: &str) -> Error {
    Error::Failed(message.into())
}

/// The process that has the pid now.
pub fn process_with(pid: Pid) -> Process {
    Process::new(pid, ProcessEntry::new(pid).start_time().unwrap())
}

/// The process that [`Scripted`] shows.
pub fn scripted_process() -> Process {
    Process::new(PID, START_TIME)
}

/// A file that a test passes for a pidfd.
pub fn not_a_pidfd() -> zbus::OwnedFd {
    std::os::fd::OwnedFd::from(File::open("/dev/null").unwrap()).into()
}

/// A fake [`Procfs`], whose results a test sets in advance:
///
/// - Each look at a pidfd gives the next of `looks`: a pid, with [`UID`] as its real uid, or `None`
///   for a process that has gone.
/// - The start time of the process with [`PID`] can be read `reads` times. After that, reading it
///   fails with an error of kind `then`.
/// - The pidfds that it opens are of `/dev/null`.
pub struct Scripted {
    looks: vec::IntoIter<Option<Pid>>,
    reads: usize,
    then: io::ErrorKind,
    /// The calls that it got, in order.
    pub calls: Vec<Call>,
    /// The pidfd that it opened last.
    pub opened: Option<RawFd>,
}

impl Scripted {
    pub fn new(looks: Vec<Option<Pid>>, reads: usize, then: io::ErrorKind) -> Self {
        Self {
            looks: looks.into_iter(),
            reads,
            then,
            calls: Vec::new(),
            opened: None,
        }
    }
}

impl Procfs for Scripted {
    fn open_pidfd(&mut self, pid: Pid) -> io::Result<OwnedFd> {
        self.calls.push(Call::OpenPidfd(pid));
        let pidfd = OwnedFd::from(File::open("/dev/null")?);
        self.opened = Some(pidfd.as_raw_fd());

        Ok(pidfd)
    }

    fn pidfd_info(&mut self, pidfd: BorrowedFd<'_>) -> io::Result<Option<PidfdInfo>> {
        self.calls.push(Call::PidfdInfo(pidfd.as_raw_fd()));
        let pid = self.looks.next().expect("a look at the pidfd too many");

        Ok(pid.map(|pid| PidfdInfo::new(pid, UID)))
    }

    fn start_time(&mut self, pid: Pid) -> io::Result<u64> {
        self.calls.push(Call::StartTime(pid));
        assert_eq!(pid, PID, "a read of another process");
        let Some(reads) = self.reads.checked_sub(1) else {
            return Err(self.then.into());
        };
        self.reads = reads;

        Ok(START_TIME)
    }
}

/// A call that [`Scripted`] got, with the pidfd or the pid that it was for.
#[derive(Debug, PartialEq)]
pub enum Call {
    OpenPidfd(Pid),
    PidfdInfo(RawFd),
    StartTime(Pid),
}

/// The pid of the process that [`Scripted`] shows.
pub const PID: Pid = Pid::new(4321);

/// The start time of the process that [`Scripted`] shows.
pub const START_TIME: u64 = 1234;

/// The uid of the process that [`Scripted`] shows, and of the subjects that tests make of it.
pub const UID: Uid = Uid::new(1000);
