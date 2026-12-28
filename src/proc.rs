//! Processes, as Linux describes them: through pidfds, and through `/proc` for their start times.
//!
//! The pidfds are read with the `PIDFD_GET_INFO` ioctl, which Linux has from 6.13 on. The files of
//! `/proc` are parsed as Linux writes them, down to their separators: anything else is
//! [`io::ErrorKind::InvalidData`].

use crate::id::{Pid, Uid};
use std::{
    ffi::OsStr,
    fmt,
    fs::File,
    io::{self, Read, Write},
    mem::{self, MaybeUninit},
    os::{
        fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd},
        unix::ffi::OsStrExt,
    },
    path::Path,
    str::{self, FromStr},
};

/// The entry of a process in `/proc`, by its pid. Its methods read whichever process has the pid
/// during the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessEntry(Pid);

impl ProcessEntry {
    /// The entry of the process with the given pid.
    pub fn new(pid: Pid) -> Self {
        Self(pid)
    }

    /// Reads the start time of the process with this pid, in clock ticks since boot.
    ///
    /// Fails with [`io::ErrorKind::NotFound`] if there's no such process, also if it goes during
    /// the call.
    pub fn start_time(&self) -> io::Result<u64> {
        let pid = self.0;
        // The main thread's, which is the process's: `/proc/<pid>/stat` sums some of its fields
        // over all the threads, whose cost grows with the number of threads.
        let stat = with_path(format_args!("/proc/{pid}/task/{pid}/stat"), |path| {
            File::open(path)
        })?;
        let mut buf = [0; 1024];

        start_time_in(read(stat, &mut buf)?)
    }
}

/// What Linux reports about the process that a pidfd refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PidfdInfo {
    pid: Pid,
    real_uid: Uid,
}

impl PidfdInfo {
    /// Asks Linux about the process that `pidfd` refers to, through its `PIDFD_GET_INFO` ioctl. The
    /// answer describes the process as it is during the call.
    ///
    /// `None` once the process has been reaped, and if it's outside allowd's pid namespace. Fails
    /// with [`io::ErrorKind::InvalidInput`] if `pidfd` is no pidfd.
    ///
    /// Linux gives the pid in allowd's pid namespace, whichever namespace `/proc` is mounted for.
    /// allowd assumes that `/proc` is mounted for its own namespace, as it reads processes there by
    /// these pids.
    pub fn of(pidfd: BorrowedFd<'_>) -> io::Result<Option<Self>> {
        // First, as another kind of fd can take the ioctl's number for another request. A file of a
        // FUSE filesystem, for one, has the filesystem's server answer it:
        // https://github.com/torvalds/linux/blob/v6.13/fs/fuse/ioctl.c#L412-L430.
        ensure_pidfd(pidfd)?;
        // SAFETY: `pidfd_info` is made of integers alone, which zeroes are valid values of. Its
        // `mask` of 0 asks for nothing more than what Linux always reports, the pid and the uids:
        // https://github.com/torvalds/linux/blob/v6.13/include/uapi/linux/pidfd.h#L27-L66.
        let mut info: libc::pidfd_info = unsafe { mem::zeroed() };
        // SAFETY: The ioctl writes no more than the size that its number holds, that of `info`:
        // https://github.com/torvalds/linux/blob/v6.13/fs/pidfs.c#L181-L188.
        let ret = unsafe { libc::ioctl(pidfd.as_raw_fd(), libc::PIDFD_GET_INFO, &raw mut info) };
        if ret == -1 {
            let e = io::Error::last_os_error();

            // `ESRCH` means that the process has been reaped, or is outside allowd's pid namespace:
            // https://github.com/torvalds/linux/blob/v6.13/fs/pidfs.c#L164-L179 and
            // https://github.com/torvalds/linux/blob/v6.13/fs/pidfs.c#L201-L207.
            return match e.raw_os_error() {
                Some(libc::ESRCH) => Ok(None),
                _ => Err(e),
            };
        }
        let reported = u64::from(libc::PIDFD_INFO_PID | libc::PIDFD_INFO_CREDS);
        if info.mask & reported != reported {
            return Err(invalid_data("no pid or uids in the info of the pidfd"));
        }

        Ok(Some(Self {
            pid: Pid::new(info.pid),
            real_uid: Uid::new(info.ruid),
        }))
    }

    /// The pid of the process in allowd's pid namespace, which `/proc` is assumed to be mounted
    /// for too.
    pub fn pid(&self) -> Pid {
        self.pid
    }

    /// The real uid of the process: that of the user who runs it, also when it runs a setuid
    /// program.
    pub fn real_uid(&self) -> Uid {
        self.real_uid
    }

    /// The info of a process with the given pid and real uid.
    #[cfg(test)]
    pub fn new(pid: Pid, real_uid: Uid) -> Self {
        Self { pid, real_uid }
    }
}

/// Opens a pidfd of the process with the given pid.
///
/// Fails with [`io::ErrorKind::NotFound`] if there's no such process. The pid of a thread other
/// than its process's main thread is no process's.
pub fn open_pidfd(pid: Pid) -> io::Result<OwnedFd> {
    let Ok(pid) = libc::pid_t::try_from(u32::from(pid)) else {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no such process"));
    };
    // SAFETY: `pidfd_open` takes a pid and flags, and returns a new fd, or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd == -1 {
        let e = io::Error::last_os_error();

        // std takes neither of these for `NotFound`. `ESRCH` is for a pid that nothing has, and
        // `EINVAL`, without flags, for pid 0:
        // https://github.com/torvalds/linux/blob/v6.13/kernel/pid.c#L626-L645.
        //
        // Before 6.16, `EINVAL` is also for the pid of a thread other than its process's main one:
        // https://github.com/torvalds/linux/blob/v6.13/kernel/fork.c#L2078-L2079.
        // From 6.16 on, that's `ENOENT`, which std does take for `NotFound`:
        // https://github.com/torvalds/linux/blob/v6.16/kernel/fork.c#L1836-L1837.
        return Err(match e.raw_os_error() {
            Some(libc::ESRCH | libc::EINVAL) => io::Error::new(io::ErrorKind::NotFound, e),
            _ => e,
        });
    }

    // SAFETY: The fd is new, and no one else's. The syscall returns it in a `c_long`, but it's an
    // `int` in the kernel, so it fits in a `RawFd`.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// Fails with [`io::ErrorKind::InvalidInput`] unless `fd` is a pidfd: a file of pidfs, the
/// filesystem of pidfds.
fn ensure_pidfd(fd: BorrowedFd<'_>) -> io::Result<()> {
    let mut stat = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `fstatfs` writes a `statfs` where the pointer points, which has room for one, or
    // fails.
    if unsafe { libc::fstatfs(fd.as_raw_fd(), stat.as_mut_ptr()) } == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstatfs` succeeded, so it wrote the `statfs`.
    let stat = unsafe { stat.assume_init() };
    // The type of `f_type` differs between architectures.
    if u64::try_from(stat.f_type).ok() != Some(PIDFS_MAGIC) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a pidfd"));
    }

    Ok(())
}

/// The magic number of pidfs, which `fstatfs` returns as the type of its files' filesystem.
// Linux's definition of the magic number:
// https://github.com/torvalds/linux/blob/v6.13/include/uapi/linux/magic.h#L105.
const PIDFS_MAGIC: u64 = 0x5049_4446;

/// Calls `f` with the path that `path` formats.
fn with_path<T, F>(path: fmt::Arguments<'_>, f: F) -> io::Result<T>
where
    F: FnOnce(&Path) -> io::Result<T>,
{
    // Room for `/proc/<pid>/task/<pid>/stat` with the 10 digits of the largest pid, twice, the
    // longest path, on the stack. std's file functions copy a path that short to the stack too, to
    // make a C string of it.
    let mut buf = [0; 40];
    let capacity = buf.len();
    let mut unwritten = &mut buf[..];
    unwritten.write_fmt(path)?;
    let len = capacity - unwritten.len();

    f(Path::new(OsStr::from_bytes(&buf[..len])))
}

/// Reads `file` into `buf`, up to its end or as much of it as fits, and returns what it read.
fn read(mut file: File, buf: &mut [u8]) -> io::Result<&[u8]> {
    let mut len = 0;
    while len < buf.len() {
        match read_some(&mut file, &mut buf[len..])? {
            0 => break,
            count => len += count,
        }
    }

    Ok(&buf[..len])
}

/// The start time in `stat`, the contents of `/proc/<pid>/stat`, in clock ticks since boot.
fn start_time_in(stat: &[u8]) -> io::Result<u64> {
    let stat = whole(stat);
    // The command name, in parentheses, may hold any byte but NUL, `)` and spaces included, while
    // none of the fields after it holds a `)`. The first of these, after a space, is the `state`
    // field.
    let start_time = stat
        .iter()
        .rposition(|&byte| byte == b')')
        .and_then(|name_end| stat[name_end + 1..].strip_prefix(b" "))
        .and_then(|fields| {
            fields
                .split(|&byte| byte == b' ')
                .nth(START_TIME_FIELD - STATE_FIELD)
        })
        .and_then(number);

    start_time.ok_or_else(|| invalid_data("no start time in the stat of the process"))
}

/// The number of the `state` field of `/proc/<pid>/stat`, the first after the command name, as
/// [proc_pid_stat(5)] numbers the fields.
///
/// [proc_pid_stat(5)]: https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html
const STATE_FIELD: usize = 3;

/// The number of the `starttime` field of `/proc/<pid>/stat`, as [proc_pid_stat(5)] numbers the
/// fields.
///
/// [proc_pid_stat(5)]: https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html
const START_TIME_FIELD: usize = 22;

/// Reads from `reader` into `buf`, as [`Read::read`] does, but tries again where a signal
/// interrupts the read, and fails with [`io::ErrorKind::NotFound`] where the process whose `/proc`
/// file `reader` reads has gone since the file was opened.
fn read_some<R>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize>
where
    R: Read,
{
    loop {
        match reader.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            // `ESRCH`, which std doesn't take for `NotFound`.
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {
                return Err(io::Error::new(io::ErrorKind::NotFound, e));
            }
            result => return result,
        }
    }
}

/// `content` up to its last whitespace.
///
/// Where `content` filled its buffer, the file may go on, and the field that `content` ends in be
/// cut short. Only a field that whitespace ends is whole.
fn whole(content: &[u8]) -> &[u8] {
    let end = content
        .iter()
        .rposition(u8::is_ascii_whitespace)
        .map_or(0, |last| last + 1);

    &content[..end]
}

/// The number that `digits` spell, if they're ASCII digits alone, and the number fits in a `T`.
fn number<T>(digits: &[u8]) -> Option<T>
where
    T: FromStr,
{
    // `parse` alone would take a `+` as well.
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }

    str::from_utf8(digits).ok()?.parse().ok()
}

/// An [`io::ErrorKind::InvalidData`] error, with the given message.
fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{bus_pidfd, own_uid};
    use std::{
        env, fs,
        os::{
            fd::AsFd,
            unix::{fs::symlink, process::CommandExt},
        },
        path::PathBuf,
        process::{self, Child, Command},
        sync::mpsc,
        thread,
        time::{Duration, Instant},
    };
    use zbus::Connection;

    #[test]
    fn start_time_is_field_22() {
        assert_eq!(start_time_in(STAT.as_bytes()).unwrap(), 226271767);
    }

    #[test]
    fn start_time_counts_from_the_last_parenthesis() {
        assert_eq!(start_time_in(&stat_named(b"a) b (c")).unwrap(), 226271767);
    }

    #[test]
    fn a_command_name_may_hold_any_byte_but_nul() {
        assert_eq!(
            start_time_in(&stat_named(b"\n) 1 2 \xff\t(")).unwrap(),
            226271767
        );
    }

    #[test]
    fn a_stat_cut_short_has_a_whole_start_time_or_none() {
        let stat = STAT.as_bytes();
        // The space after the start time.
        let end = STAT.find(" 226271767 ").unwrap() + " 226271767".len();

        assert_eq!(start_time_in(&stat[..=end]).unwrap(), 226271767);
        for cut in [end, end - 1] {
            assert_eq!(
                kind(start_time_in(&stat[..cut])),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn a_start_time_is_digits_that_fit_in_64_bits() {
        let stat = |start_time| STAT.replace(" 226271767 ", &format!(" {start_time} "));

        assert_eq!(
            start_time_in(stat("18446744073709551615").as_bytes()).unwrap(),
            u64::MAX
        );
        for start_time in ["18446744073709551616", "+226271767", "-1", ""] {
            assert_eq!(
                kind(start_time_in(stat(start_time).as_bytes())),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn a_stat_without_a_start_time_is_malformed() {
        for stat in ["", "2349773 cat R 2349733\n", "2349773 (cat) R 2349733\n"] {
            assert_eq!(
                kind(start_time_in(stat.as_bytes())),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn this_process_has_a_start_time_and_our_uid() {
        let pid = Pid::new(process::id());
        let pidfd = open_pidfd(pid).unwrap();

        assert!(ProcessEntry::new(pid).start_time().unwrap() > 0);
        assert_eq!(
            PidfdInfo::of(pidfd.as_fd()).unwrap(),
            Some(PidfdInfo::new(pid, Uid::new(own_uid())))
        );
    }

    #[test]
    fn a_command_name_does_not_fool_the_parser() {
        // A process's command name is the name of the file that it runs, cut to 15 bytes.
        let name = "\n) ( 1 2";
        let dir = TempDir::new();
        symlink(sleep(), dir.0.join(name)).unwrap();
        let mut sleepers = Sleepers::default();

        let sibling = sleepers.start(&sleep());
        // Long enough for the child to start at least a clock tick after its sibling.
        thread::sleep(Duration::from_millis(20));
        let child = sleepers.start(&dir.0.join(name));
        // `spawn` can return before the exec that renames the child.
        assert_eq!(comm_once_named(child, name), format!("{name}\n").as_bytes());

        // Ours, the sibling's and the child's, in clock ticks of 10 ms at most.
        let [own_start, sibling_start, child_start] = [Pid::new(process::id()), sibling, child]
            .map(|pid| ProcessEntry::new(pid).start_time().unwrap());
        assert!(own_start <= sibling_start);
        assert!(sibling_start < child_start && child_start <= sibling_start + 1000);
    }

    #[test]
    fn a_process_gone_while_read_is_not_found() {
        let mut sleepers = Sleepers::default();
        let pid = sleepers.start(&sleep());
        let stat = File::open(format!("/proc/{pid}/task/{pid}/stat")).unwrap();
        sleepers.reap();

        assert_eq!(kind(read(stat, &mut [0; 1024])), io::ErrorKind::NotFound);
    }

    #[tokio::test(flavor = "local")]
    async fn a_pidfd_names_its_process() {
        let connection = Connection::session().await.unwrap();
        let (pidfd, pid) = bus_pidfd(&connection).await;
        let pid = Pid::new(pid);

        assert_eq!(
            PidfdInfo::of(pidfd.as_fd()).unwrap(),
            Some(PidfdInfo::new(pid, Uid::new(own_uid())))
        );
    }

    #[test]
    fn a_reaped_process_has_no_info() {
        let mut sleepers = Sleepers::default();
        let pid = sleepers.start(&sleep());
        let pidfd = open_pidfd(pid).unwrap();
        assert_eq!(
            PidfdInfo::of(pidfd.as_fd()).unwrap(),
            Some(PidfdInfo::new(pid, Uid::new(own_uid())))
        );

        sleepers.reap();

        assert_eq!(PidfdInfo::of(pidfd.as_fd()).unwrap(), None);
    }

    #[test]
    fn a_file_is_no_pidfd() {
        let file = File::open("/proc/self/stat").unwrap();

        assert_eq!(
            kind(PidfdInfo::of(file.as_fd())),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn a_pipe_is_no_pidfd() {
        let (reader, _writer) = io::pipe().unwrap();

        assert_eq!(
            kind(PidfdInfo::of(reader.as_fd())),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn a_thread_has_no_pidfd() {
        let (tid_sender, tid) = mpsc::channel();
        let (done, wait) = mpsc::channel::<()>();
        let thread = thread::spawn(move || {
            // SAFETY: `gettid` only returns the thread's id.
            tid_sender.send(unsafe { libc::gettid() }).unwrap();
            let _ = wait.recv();
        });
        let tid = u32::try_from(tid.recv().unwrap()).unwrap();

        let result = open_pidfd(Pid::new(tid));
        let _ = done.send(());
        thread.join().unwrap();

        assert_eq!(kind(result), io::ErrorKind::NotFound);
    }

    #[test]
    fn no_process_is_an_error() {
        assert_eq!(
            kind(ProcessEntry::new(Pid::new(u32::MAX)).start_time()),
            io::ErrorKind::NotFound
        );
        // Pid 0, a pid that no pid can be, and one that's free, as Linux makes no pid that high.
        for pid in [0, u32::MAX, i32::MAX.cast_unsigned()] {
            assert_eq!(kind(open_pidfd(Pid::new(pid))), io::ErrorKind::NotFound);
        }
    }

    #[test]
    fn a_file_may_be_longer_than_its_buffer() {
        let mut buf = [0; 16];
        let status = read(File::open("/proc/self/status").unwrap(), &mut buf).unwrap();

        assert_eq!(status.len(), 16);
        assert!(status.starts_with(b"Name:\t"));
    }

    /// [`STAT`], with the given command name.
    fn stat_named(name: &[u8]) -> Vec<u8> {
        let (_, fields) = STAT.split_once(')').unwrap();

        [b"2349773 (".as_slice(), name, b")", fields.as_bytes()].concat()
    }

    /// What `/proc/<pid>/comm` holds once it's `name` and a newline, or once it has had a second
    /// to become that.
    fn comm_once_named(pid: Pid, name: &str) -> Vec<u8> {
        let named = format!("{name}\n");
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let comm = fs::read(format!("/proc/{pid}/comm")).unwrap();
            if comm == named.as_bytes() || Instant::now() >= deadline {
                return comm;
            }
            thread::sleep(Duration::from_millis(2));
        }
    }

    /// The kind of the error that `result` holds.
    fn kind<T>(result: io::Result<T>) -> io::ErrorKind
    where
        T: fmt::Debug,
    {
        result.unwrap_err().kind()
    }

    /// The path of the `sleep` program, as `PATH` finds it.
    fn sleep() -> PathBuf {
        let paths = env::var_os("PATH").expect("no PATH");

        env::split_paths(&paths)
            .map(|dir| dir.join("sleep"))
            .find(|path| path.is_file())
            .expect("no sleep in PATH")
    }

    /// Processes that sleep for 5 s, killed and reaped when dropped, also when a test fails.
    #[derive(Default)]
    struct Sleepers(Vec<Child>);

    impl Sleepers {
        /// Starts another, running `program`, and returns its pid. Its `argv[0]` is `sleep`, for a
        /// `program` that is a multi-call binary, which `sleep` can be.
        fn start(&mut self, program: &Path) -> Pid {
            let child = Command::new(program)
                .arg0("sleep")
                .arg("5")
                .spawn()
                .unwrap();
            let pid = Pid::new(child.id());
            self.0.push(child);

            pid
        }

        /// Kills and reaps them.
        fn reap(&mut self) {
            for child in &mut self.0 {
                // Neither does anything to a child that's already reaped.
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    impl Drop for Sleepers {
        fn drop(&mut self) {
            self.reap();
        }
    }

    /// The directory `allowd-proc-<pid>` in the temporary directory, removed with what it holds
    /// when dropped, also when a test fails.
    struct TempDir(PathBuf);

    impl TempDir {
        /// Creates it, empty.
        fn new() -> Self {
            let dir = env::temp_dir().join(format!("allowd-proc-{}", process::id()));
            // A test process that was killed can have left it behind.
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir(&dir).unwrap();

            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// The `stat` of a `cat` process, as Linux 7.2 writes it, with its start time of 226271767.
    const STAT: &str = "2349773 (cat) R 2349733 2349733 2349733 0 -1 4194304 90 0 0 0 0 0 0 0 20 0 \
        1 0 226271767 236331008 493 18446744073709551615 94547557883904 94547557905185 \
        140726786719088 0 0 0 0 0 0 0 0 0 17 12 0 0 0 0 0 94547557923312 94547557924968 \
        94548227166208 140726786724323 140726786724343 140726786724343 140726786727915 0\n";
}
