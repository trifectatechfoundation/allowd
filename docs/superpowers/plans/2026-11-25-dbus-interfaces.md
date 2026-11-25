# D-Bus Interfaces Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development
> (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use
> checkbox (`- [ ]`) syntax for tracking.

**Goal:** allowd serves polkit's `org.freedesktop.PolicyKit1.Authority` interface on the system
bus with hard-coded rules, well enough that `pkexec id` works through the desktop's agent or
pkexec's own.

**Architecture:** allowd has its own `#[zbus::interface]` struct built on zbus_polkit's types and
agent proxy. It resolves callers and subjects through `/proc`, the bus daemon and logind, picks
agents as polkitd does, and validates the helper's responses. Two small additions to
zbus_polkit come first; allowd builds on them. allowd's end-to-end tests run on the session bus,
which they expect to be there, as zbus's do.

**Tech Stack:** Rust 2024 (MSRV 1.100), tokio (current-thread), zbus 6.6, zbus_polkit 7.1, with
Part A's additions; a session bus for the tests (`dbus-run-session` in CI).

**Spec:** `docs/superpowers/specs/2026-11-25-dbus-interfaces-design.md`

## Global Constraints

- allowd: MSRV 1.100, edition 2024; `zbus` with `default-features = false` and
  `["tokio", "service", "proxy"]`; `zbus_polkit` with `default-features = false` and `["tokio"]`.
  `futures-util` with `default-features = false`, for `futures_util::StreamExt`. Dev-only:
  zbus_polkit `agent`. No other crates: `zbus_polkit`, `static_assertions`, `futures-util` and
  `futures-task` are the only new ones.
- The tests use the session bus (`Connection::session()`) and never start one. They share it with
  each other and with whatever else is on it, so they own no well-known names and address each
  other by unique name. Their pidfds come from `tests::bus_pidfd()` (Task 4).
- Every interface method takes `&self`; state is behind `std::sync::Mutex`, never held across an
  `.await`; no `#[interface(spawn = false)]`; nothing calls `InterfaceRef::get_mut()` on the
  authority (`main` uses `get()`), as a queued writer would hold up every later call.
- Errors are `zbus_polkit::policykit1::Error` variants, with the messages the spec quotes.
- Arguments borrow from the message (`Subject<'_>`, `Identity<'_>`, `&str`,
  `HashMap<&str, &str>`); `/proc` is read into stack buffers; no `String` where a `&str` does.
- Code follows `CONTRIBUTING.md` (top-down order) and Zeeshan's Rust rules: `pub` items first, no
  `test_` prefixes, `let … else` for early exits, bounds in `where` clauses, comments and docs
  end with a period, 100 columns.
- Before each commit: `cargo +nightly fmt --all`, `cargo clippy --all-targets -- -D warnings`
  and `cargo test` pass in the repository being changed.
- Commits are authored by Zeeshan Ali Khan (`git config author.name`/`author.email` set in each
  repository), unsigned (`git -c commit.gpgsign=false commit`) and concise. They end with an
  `Assisted-by: <model name> (<model ID>)` trailer per model that wrote or reviewed the commit,
  and `Claude-Session: https://claude.ai/code/session_01QqGs5NEkX2MC4u15caRoxo`.
  - allowd: Conventional Commits in lowercase.
  - zbus_polkit: as its `CONTRIBUTING.md` asks, atomic commits with a gimoji prefix (copied byte
    for byte from gimoji's `emojis.json`) and a body on what the commit changes.
- The security-critical commits (Tasks 6, 8, 9, 10, 11 and 12) carry nothing else, so that the
  pull request can list them for human review.

## Review Focus

- A `unix-process` subject replaced or gone between lookups (pid reuse): never authorized;
  `Failed` naming the process. A bus name whose process has gone keeps its uid, without a
  process. Tests in Task 8.
- An agent that never answers `BeginAuthentication`: `CancelCheckAuthorization` still ends the
  check, and its cancellation ID is free again afterwards. Test in Task 13.
- Two checks waiting on the same agent at once: each response completes only the check of its
  own cookie. Test in Task 12.
- `/proc/<pid>/stat` whose command name holds spaces and parentheses: the start time is still
  field 22 counted after the last `)`. Test in Task 6.
- An agent that leaves the bus: its registration goes, so the same subject can register a new
  agent, and no other agent's goes, though on a shared bus names leave all the time. Test in
  Task 10.

---

## Part A: zbus_polkit

Repository: zbus_polkit, branch `for-allowd` from `origin/main`.

### Task 1: `CheckAuthorizationFlags::ALWAYS_CHECK`

Model: haiku.

**Files:**
- Modify: `src/policykit1/mod.rs` (the `bitflags!` block of `CheckAuthorizationFlags`, and its
  `Debug` impl if that lists the flags)

**Interfaces:**
- Produces: `CheckAuthorizationFlags::ALWAYS_CHECK` with the value `0x02`, documented as polkit
  documents it: check the authorization even for a root subject, which the authority otherwise
  authorizes without checking.

- [ ] **Step 1: Write the failing test** `always_check_is_polkits_second_flag`:
  `CheckAuthorizationFlags::ALWAYS_CHECK.bits() == 2`, and the `Debug` output of
  `ALLOW_USER_INTERACTION | ALWAYS_CHECK` names both.
- [ ] **Step 2: Run** `cargo test always_check`; it fails to compile.
- [ ] **Step 3: Add the flag.**
- [ ] **Step 4: Run** the test and the suite; all pass.
- [ ] **Step 5: Commit** `✨ Add CheckAuthorizationFlags::ALWAYS_CHECK`.

### Task 2: `AuthorityProxy::authentication_agent_response3`

Model: sonnet.

**Files:**
- Modify: `src/policykit1/mod.rs` (the `Authority` proxy, after `authentication_agent_response2`)
- Test: `tests/service.rs` (the mock `Authority` and `helper_responses_arrive_with_their_identity`)

**Interfaces:**
- Produces: `fn authentication_agent_response3(&self, cookie: &str, identity: &Identity<'_>,
  subject: &Subject<'_>) -> zbus::Result<()>`, documented as the method polkit's
  socket-activated helper calls since polkit 127, the subject being the agent's process (with a
  pidfd).

- [ ] **Step 1: Extend the mock** with `authentication_agent_response3`, recording the subject's
  uid with the cookie and identity.
- [ ] **Step 2: Write the failing test**
  `a_socket_activated_helper_responds_with_its_agents_process`: a response with
  `Subject::new_for_owner(pidfd, uid)`, the pidfd of the test process from rustix's `pidfd_open`
  (already a dev-dependency of zbus_polkit), arrives with that uid, the cookie and the identity.
- [ ] **Step 3: Run** it; it fails to compile.
- [ ] **Step 4: Add the proxy method.**
- [ ] **Step 5: Run** the test and the suite; all pass.
- [ ] **Step 6: Commit** `✨ Add AuthorityProxy::authentication_agent_response3`.

**Hand-off after Part A:** Zeeshan signs, pushes and merges the branch (and releases when he
likes). Meanwhile allowd builds against the local branch through an untracked
`.cargo/config.toml` (`[patch.crates-io]` with a `path`, listed in `.git/info/exclude`).

---

## Part B: allowd

Repository: allowd, branch `dbus-interfaces` (already created from `origin/main`).

### Task 3: The design and the plan

Model: none (the session itself).

**Files:**
- Create: `docs/superpowers/specs/2026-11-25-dbus-interfaces-design.md`,
  `docs/superpowers/plans/2026-11-25-dbus-interfaces.md` (both exist, uncommitted)
- Modify: `Cargo.toml` (`exclude` gains `"docs/"`)

- [ ] **Step 1: Check** `cargo package --list --allow-dirty | grep docs` prints nothing.
- [ ] **Step 2: Commit** `chore: add the design and plan of the D-Bus interfaces`.

### Task 4: Serve the interface, with its static parts

Model: sonnet.

**Files:**
- Modify: `Cargo.toml`, `Cargo.lock`, `src/main.rs`, `.github/workflows/ci.yml`,
  `CONTRIBUTING.md` ("Running the test suite"), `AGENTS.md` ("Development commands")
- Create: `src/authority/mod.rs`, `src/tests/mod.rs`, `src/tests/properties.rs`,
  `.github/dbus-session.conf`

**Interfaces:**
- Produces:
  - `authority::PATH: &str = "/org/freedesktop/PolicyKit1/Authority"`,
    `authority::NAME: &str = "org.freedesktop.PolicyKit1"`.
  - `pub struct Authority`, `pub fn Authority::new(root: u32) -> Self`: `root` is the uid trusted
    as root (0 outside tests). The methods that look things up do so on their call's
    `#[zbus(connection)]`, the bus.
  - `#[zbus::interface(name = "org.freedesktop.PolicyKit1.Authority")]` with, for now:
    `enumerate_actions(&self, locale: &str) -> Vec<ActionDescription<'static>>` (polkit's
    `org.freedesktop.policykit.exec` alone), `enumerate_temporary_authorizations(&self,
    subject: Subject<'_>) -> Vec<TemporaryAuthorization<'static>>` (empty),
    `revoke_temporary_authorizations(&self, subject: Subject<'_>)`,
    `revoke_temporary_authorization_by_id(&self, id: &str)`, the
    properties `backend_name -> &str` (`"allowd"`), `backend_version -> &str`
    (`env!("CARGO_PKG_VERSION")`), `backend_features -> AuthorityFeatures` (empty), and the
    signal `changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>`.
  - `tests::Fixture::new(root: Root) -> Fixture` (async): serves `Authority::new(..)` at `PATH`
    on a session bus connection of its own, without requesting `NAME`, and connects the test's
    client to the session bus. `Root::{Me, Nobody}`: the test's own uid, or `u32::MAX`, which no
    process has. `Fixture::proxy(&self) -> AuthorityProxy<'_>` on the client, addressed to the
    authority's unique name; `Fixture::client: Connection`, `Fixture::authority:
    InterfaceRef<Authority>`, and `async fn Fixture::connect(&self) -> Connection`, another
    session bus connection of the test's.
  - `tests::own_uid() -> u32`: the owner of `/proc/self`.
  - `tests::bus_pidfd(connection: &Connection) -> (OwnedFd, u32)` (async): a pidfd and the pid of
    the process at the bus's end of the connection, from `connection.peer_creds()` (the pidfd
    duplicated): the bus daemon, or systemd where it listens for the bus. It asserts that the
    process is the test's user's, as the tests that use it expect.

- [ ] **Step 1: Update the dependencies** with `cargo add`: zbus `6.6` with the features above,
  zbus_polkit `7.1`, `futures-util` with `--no-default-features`, and the dev-only zbus_polkit
  `agent`.
- [ ] **Step 2: Write the failing tests** in `src/tests/properties.rs`:
  `backend_is_allowd` (`backend_name() == "allowd"`, `backend_version() ==
  env!("CARGO_PKG_VERSION")`, `backend_features() == AuthorityFeatures::empty()`),
  `polkits_exec_action_alone_is_known` (`enumerate_actions("")` lists
  `org.freedesktop.policykit.exec` alone, `auth_admin` throughout),
  `no_temporary_authorizations_are_kept` (enumerating for a session is empty; both revokes
  succeed).
- [ ] **Step 3: Run** `cargo test`; they fail to compile.
- [ ] **Step 4: Implement `Authority`** and the fixture. `CONTRIBUTING.md` and `AGENTS.md` say
  that the tests need a session bus, and that `dbus-run-session -- cargo test` starts one for
  them where there's none.
- [ ] **Step 5: Rewrite `main`**: `--replace` is the one option (anything else: a usage message
  on stderr, exit code 2). Connect to the system bus, serve `Authority::new(0)` at `PATH`, request
  `NAME` with `AllowReplacement`, `DoNotQueue` and, with `--replace`, `ReplaceExisting`; if not
  the primary owner, say the name is taken and that `--replace` takes it over, exit code 1.
  Return once `NameLost` arrives for `NAME` (read signal streams through
  `futures_util::StreamExt`).
- [ ] **Step 6: Run** the tests and `cargo build`; all pass.
- [ ] **Step 7: Run the tests on a session bus in CI**, as zbus's CI does.
  `.github/dbus-session.conf` is a session bus (`<type>session</type>`) listening on
  `unix:tmpdir=/tmp` with `EXTERNAL` authentication, whose default policy lets anyone send,
  receive and own anything, with no service directories. In the `test` and `msrv` jobs of
  `.github/workflows/ci.yml`, a step before the tests runs `sudo apt-get update`, `sudo apt-get
  install -y dbus` (the package zbus's CI installs, which brings `dbus-daemon` and
  `dbus-run-session`) and `dbus-daemon --version` (which tells whether the runner's bus reports
  `ProcessFD`, from 1.16), and the tests run as `dbus-run-session --config-file
  .github/dbus-session.conf -- cargo --locked test`. Commit it alone, first: `ci: run the tests
  on a session bus`.
- [ ] **Step 8: Commit** the rest: `feat: serve polkit's authority interface`.

### Task 5: The hard-coded rules

Model: sonnet.

**Files:**
- Create: `src/rules.rs`

**Interfaces:**
- Produces:
  - `#[derive(Debug, PartialEq, Eq)] pub enum Verdict { Authorized, AdministratorAuthentication }`.
  - `pub fn verdict(subject_uid: u32, root: u32, flags: CheckAuthorizationFlags) -> Verdict`:
    `Authorized` for `root` without `ALWAYS_CHECK`.
  - `pub fn administrators() -> io::Result<Vec<u32>>`: from `/etc/group` and `/etc/passwd`,
    through `fn administrators_in(group: &str, passwd: &str) -> Vec<u32>`: `0` first, then the
    uids of the members of `wheel`, then of `sudo`, in their order, without duplicates; members
    without a passwd entry skipped; without either group, `[0]`.

- [ ] **Step 1: Write the failing tests**: `root_is_authorized`,
  `root_is_checked_when_asked_to` (`ALWAYS_CHECK` → `AdministratorAuthentication`),
  `everyone_else_authenticates_as_an_administrator`,
  `administrators_are_root_and_the_admin_groups` (`wheel:x:10:alice,root` and
  `sudo:x:27:bob,alice`, with alice 1000 and bob 1001 → `[0, 1000, 1001]`),
  `administrators_without_admin_groups_are_root`, `unknown_members_are_skipped`,
  `administrators_of_this_system_include_root` (`administrators()?[0] == 0`).
- [ ] **Step 2: Run** `cargo test rules`; they fail to compile.
- [ ] **Step 3: Implement it.**
- [ ] **Step 4: Run** the tests; all pass.
- [ ] **Step 5: Commit** `feat: decide by hard-coded rules`.

### Task 6: Processes, from `/proc` (security-critical)

Model: opus.

**Files:**
- Create: `src/proc.rs`

**Interfaces:**
- Produces:
  - `pub fn start_time(pid: u32) -> io::Result<u64>`: field 22 of `/proc/<pid>/stat`, counted
    after the last `)`.
  - `pub fn real_uid(pid: u32) -> io::Result<u32>`: the first field of `Uid:` in
    `/proc/<pid>/status`.
  - `pub fn pidfd_pid(pidfd: BorrowedFd<'_>) -> io::Result<Option<u32>>`: `Pid:` in
    `/proc/self/fdinfo/<fd>`, `None` once the process is gone (`-1` or `0`), `InvalidInput` if
    the fd is no pidfd (no `Pid:` line).
  - Paths are formatted into a stack buffer and files read into one (1 KiB for `stat` and
    `fdinfo`, 4 KiB for `status`); malformed content is `InvalidData`.

- [ ] **Step 1: Write the failing tests**: parsers on fixtures, including
  `start_time_counts_from_the_last_parenthesis` (a command name `a) b (c` with spaces);
  `this_process_has_a_start_time_and_our_uid` (`real_uid(std::process::id()) ==
  tests::own_uid()`, `start_time` > 0); `a_pidfd_names_its_process` (for a session bus
  connection, `pidfd_pid` of the pidfd `tests::bus_pidfd` gives is `Some` of the pid it gives);
  `a_gone_process_has_no_pid` (the `fdinfo` parser on a `Pid:\t-1` fixture gives `None`);
  `no_process_is_an_error` (`start_time(u32::MAX)` is `NotFound`).
- [ ] **Step 2: Run** `cargo test proc`; they fail to compile.
- [ ] **Step 3: Implement it.**
- [ ] **Step 4: Run** the tests; all pass.
- [ ] **Step 5: Commit** `feat: read processes from /proc`.

### Task 7: Sessions, from logind

Model: sonnet.

**Files:**
- Create: `src/logind.rs`, `src/tests/fake_logind.rs`
- Modify: `src/tests/mod.rs` (the fixture serves the fake on a session bus connection of its own,
  which owns no name)

**Interfaces:**
- Produces:
  - `pub const NAME: BusName<'static>`: `org.freedesktop.login1`, logind's name, through the
    `const fn` `WellKnownName::from_static_str_unchecked`.
  - `pub async fn session(connection: &Connection, logind: &BusName<'_>, id: &str) ->
    zbus::Result<OwnedObjectPath>` (`GetSession`).
  - `pub async fn session_uid(connection: &Connection, logind: &BusName<'_>, session:
    &ObjectPath<'_>) -> zbus::Result<u32>` (the session's `User`).
  - `pub async fn session_of_process(connection: &Connection, logind: &BusName<'_>, pid: u32)
    -> zbus::Result<Option<OwnedObjectPath>>`: `GetSessionByPID`, else (on `NoSessionForPID`)
    the `Display` of the user that `GetUserByPID` gives, else `None` (`NoUserForPID`, or a
    display path of `/`).
  - `logind` is the name the calls go to: `NAME`, except in tests. Private `#[zbus::proxy]`
    traits for `org.freedesktop.login1.Manager`, `.Session` and `.User`, built with
    `CacheProperties::No` and that destination.
  - `Fixture::logind: BusName<'static>`, the fake's unique name.
  - `tests::OTHER_UID: u32 = 4242`, a user other than the test's (the fixture asserts that the
    test doesn't run as it).
  - `tests::FakeLogind`, served at `/org/freedesktop/login1` (and its session and user objects)
    with a table of sessions (`id`, path, uid, member pids) and users (uid, display session), set
    up by the fixture with sessions `c1` (the test's uid, holding the test process) and `c2`
    (`OTHER_UID`, holding nothing), and users for the test's uid (display `c1`) and `OTHER_UID`
    (no display).

- [ ] **Step 1: Write the failing tests**, calling the fake at `Fixture::logind`:
  `a_session_is_found_by_id`, `a_session_knows_its_user` (`c2` → 4242),
  `a_process_is_in_its_session`
  (`session_of_process(test pid, ..)` is `c1`'s path),
  `a_process_outside_sessions_is_in_its_users_display_session` (an unknown pid of the test's uid
  → `c1`), `a_user_without_display_has_no_session` (an unknown pid of 4242 → `None`).
- [ ] **Step 2: Run** `cargo test logind`; they fail to compile.
- [ ] **Step 3: Implement** the client and the fake.
- [ ] **Step 4: Run** the tests; all pass.
- [ ] **Step 5: Commit** `feat: look sessions up in logind`.

### Task 8: Callers and subjects (security-critical)

Model: opus.

**Files:**
- Create: `src/subject.rs`

**Interfaces:**
- Consumes: `proc::{start_time, real_uid, pidfd_pid}`, `logind::{session, session_uid}`,
  `zbus::fdo::DBusProxy::get_connection_credentials`, `Fixture::logind`.
- Produces:
  - `#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct Process { pub pid: u32, pub
    start_time: u64 }`.
  - `pub struct Caller { pub uid: u32, pub process: Option<Process>, pub name: OwnedUniqueName }`
    and `pub async fn caller(connection: &Connection, header: &Header<'_>) -> Result<Caller,
    Error>`: the sender, resolved as a bus name (a call without a sender is `Failed`, though the
    bus always sets one).
  - `pub struct Resolved { pub uid: u32, pub uid_matches: bool, pub process: Option<Process>,
    pub session: Option<OwnedObjectPath> }` (`session` only for `unix-session` subjects) and
    `pub async fn resolve(connection: &Connection, logind: &BusName<'_>, subject: &Subject<'_>)
    -> Result<Resolved, Error>`, as the spec's "Credentials and subjects" describes, with
    polkitd's messages: "Unix process subject does not have uid set", "process with PID {pid}
    has been replaced", "Unknown subject of kind `{kind}'".
  - `fn process_of(credentials: &ConnectionCredentials) -> Result<Option<Process>, Error>`: the
    process of `process_fd()` where there is one (as for a pidfd subject), else of
    `process_id()`, else `None`.
  - `tests::bus_name_subject(connection: &Connection) -> Subject<'static>`: a `system-bus-name`
    subject for the connection's unique name, through `Subject::new_for_message_header` of a
    message built with that name as its sender, made owned.

- [ ] **Step 1: Write the failing tests**: `the_caller_is_the_sender` (the test's uid and
  process); `a_process_by_pid_resolves` (`new_for_pid(own pid, None, None)` → our uid, matches);
  `a_process_with_another_uid_does_not_match` (own pid with `OTHER_UID` → `uid == OTHER_UID`,
  `uid_matches == false`); `a_replaced_process_fails` (own pid with a wrong start time →
  `Failed` with "has been replaced"); `a_process_without_uid_fails`;
  `a_process_by_pidfd_resolves` (`bus_pidfd`'s pidfd → its pid, our uid);
  `a_bus_name_resolves_through_the_bus` (`bus_name_subject` of the
  client → our uid and process); `a_session_resolves_through_logind` (`c2` → 4242, its path);
  `an_unknown_kind_fails`. And unit tests of `process_of` for both kinds of answer a bus gives:
  `a_process_fd_comes_before_the_process_id` (credentials with `bus_pidfd`'s pidfd and our pid
  → the process of the pidfd) and `a_process_id_will_do` (credentials with our pid alone → our
  process).
- [ ] **Step 2: Run** `cargo test subject`; they fail to compile.
- [ ] **Step 3: Implement it**; for a pidfd, check after reading `/proc` that `pidfd_pid` still
  gives the same pid.
- [ ] **Step 4: Run** the tests; all pass.
- [ ] **Step 5: Commit** `feat: resolve callers and subjects`.

### Task 9: Checks without interaction (security-critical)

Model: opus.

**Files:**
- Modify: `src/authority/mod.rs`, `src/main.rs`, `src/tests/mod.rs`
- Create: `src/tests/checks.rs`

**Interfaces:**
- Consumes: `subject::{caller, resolve}`, `rules::{verdict, Verdict}`, `logind::NAME`,
  `Fixture::logind`.
- Produces:
  - `pub fn Authority::new(root: u32, logind: BusName<'static>) -> Self`: `logind` is the name
    the authority reaches logind at; `main` passes `logind::NAME`, and the fixture its fake's
    unique name.
  - `async fn check_authorization(&self, #[zbus(header)] header: Header<'_>,
    #[zbus(connection)] connection: &Connection, subject: Subject<'_>, action_id: &str, details:
    HashMap<&str, &str>, flags: CheckAuthorizationFlags, cancellation_id: &str) ->
    Result<AuthorizationResult<'static>, Error>`, steps 2 to 5 of the spec (an agent never
    exists yet, so step 5 always gives the challenge; the cancellation ID is accepted unused).
  - `fn may_check(caller_uid: u32, subject: &Resolved, has_details: bool, root: u32) -> bool`.

- [ ] **Step 1: Write the failing unit tests** of `may_check`, one per row: root may do anything;
  same uid, matching, no details may; same uid with details may not; same uid not matching may
  not; another uid may not.
- [ ] **Step 2: Write the failing end-to-end tests** in `src/tests/checks.rs`:
  `root_is_authorized` (`Root::Me`, own process → `(true, false, {})`);
  `root_is_checked_when_asked_to` (`Root::Me`, own process with `ALWAYS_CHECK` →
  `(false, true, {})`); `the_passed_uid_is_the_subjects_user` (`Root::Me`, own process passed
  with `OTHER_UID` → `(false, true, {})`); `others_are_challenged` (`Root::Me`, session `c2` →
  `(false, true, {})`);
  `others_are_challenged_even_with_interaction_when_no_agent_is_there`;
  `a_user_may_check_itself` (`Root::Nobody`, own process → challenge);
  `a_user_may_not_pass_details` (`Root::Nobody`, own process with `{"a": "b"}` →
  `NotAuthorized`); `a_user_may_not_check_others` (`Root::Nobody`, session `c2` →
  `NotAuthorized`).
- [ ] **Step 3: Run** `cargo test check`; they fail.
- [ ] **Step 4: Implement it.**
- [ ] **Step 5: Run** the tests; all pass.
- [ ] **Step 6: Commit** `feat: check authorizations without user interaction`.

### Task 10: Agent registration (security-critical)

Model: opus.

**Files:**
- Create: `src/authority/agents.rs`, `src/tests/agents.rs`
- Modify: `src/authority/mod.rs`, `src/main.rs`, `src/tests/mod.rs` (the fixture spawns
  `forget_departed`)

**Interfaces:**
- Consumes: `subject::{caller, resolve, Process}`, `logind::{session, session_of_process}`.
- Produces:
  - `pub enum Scope { Process(Process), Session(OwnedObjectPath) }`.
  - `pub struct Agents` (`Default`), with:
    - `fn register(&self, scope: Scope, owner: OwnedUniqueName, path: OwnedObjectPath, uid: u32,
      fallback: bool, proxy: AuthenticationAgentProxy<'static>) -> Result<(), Error>`;
    - `fn unregister(&self, scope: &Scope, owner: &UniqueName<'_>, path: &ObjectPath<'_>) ->
      Result<Unregistered, Error>`, `Unregistered` carrying the agent's proxy and the cookies of
      its authentications in progress (empty until Task 12);
    - `fn forget(&self, owner: &UniqueName<'_>) -> bool`, whether it had any agent;
    - `fn for_process(&self, process: &Process) -> Option<Picked>` and `fn for_session(&self,
      session: &ObjectPath<'_>) -> Option<Picked>`, `Picked { proxy, uid, fallback }`.
  - The interface's `register_authentication_agent`, `…_with_options` (`options:
    HashMap<&str, Variant<'_>>`, `fallback` read as a boolean) and
    `unregister_authentication_agent`, with the spec's checks and messages, emitting `Changed`.
    The caller's own session is that of its process; a caller without one is refused.
  - The agent's proxy is built at registration, addressed to its sender.
  - `pub fn Authority::forget(&self, name: &UniqueName<'_>) -> bool`, and `pub async fn
    authority::forget_departed(connection: &Connection, authority: &InterfaceRef<Authority>) ->
    zbus::Result<()>`: for each `NameOwnerChanged` whose new owner is empty, `forget`, and emit
    `Changed` when it's true; it returns when the signal stream ends. The stream matches on the
    empty new owner (`receive_name_owner_changed_with_args(&[(2, "")])`), so that the bus only
    sends the names that leave. `main` runs it until
    `NameLost` arrives (`tokio::select!`, as tokio's `macros` feature is on already); the fixture
    spawns it.

- [ ] **Step 1: Write the failing tests** in `src/tests/agents.rs`:
  `an_agent_registers_for_its_session` (`Root::Nobody`, `c1` → `Changed` arrives);
  `an_agent_registers_for_a_process`; `fallback_is_an_option`;
  `a_second_agent_for_a_subject_is_refused`; `a_user_may_not_register_for_another_users_session`
  (`Root::Nobody`, `c2` → "User of caller and user of subject differs.");
  `an_agent_registers_only_for_its_own_session` (`Root::Me`, `c2`, which the test isn't in →
  "Passed session and the session the caller is in differs. They must be equal for now.");
  `a_bus_name_cannot_register` ("Only unix-process and unix-session subjects can be used for
  authentication agents."); `an_invalid_path_is_refused`; `an_agent_unregisters`;
  `unregistering_needs_the_same_path`; `an_agent_that_leaves_the_bus_is_forgotten` (the client
  registers an agent for the test process, then an agent for `c1` is registered from
  `Fixture::connect()`'s connection, which then closes (`Connection::close`): `Changed`
  arrives, the client registers an agent for `c1`, and another for the test process is still
  refused).
- [ ] **Step 2: Run** `cargo test agents`; they fail.
- [ ] **Step 3: Implement it.**
- [ ] **Step 4: Run** the tests; all pass.
- [ ] **Step 5: Commit** `feat: register authentication agents`.

### Task 11: Cookies (security-critical)

Model: opus.

**Files:**
- Create: `src/cookie.rs`

**Interfaces:**
- Produces: `#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct Cookie([u8; 32])`, `pub fn
  Cookie::new() -> io::Result<Cookie>` (16 bytes of `/dev/urandom` as lowercase hex),
  `pub fn as_str(&self) -> &str`.

- [ ] **Step 1: Write the failing tests**: `a_cookie_is_32_hex_digits`,
  `cookies_differ` (a thousand are all distinct).
- [ ] **Step 2: Run** `cargo test cookie`; they fail to compile.
- [ ] **Step 3: Implement it.**
- [ ] **Step 4: Run** the tests; all pass.
- [ ] **Step 5: Commit** `feat: make authentication cookies`.

### Task 12: Authentication through agents (security-critical)

Model: opus.

**Files:**
- Modify: `src/authority/agents.rs`, `src/authority/mod.rs`
- Create: `src/tests/authentication.rs` (with a `TestAgent`: zbus_polkit's `Handler`, recording
  requests and then responding with a given method, uid and identity, dismissing, failing, or
  waiting until cancelled; each agent a test registers is served at a path of its own with a
  handler of its own, so a test can tell which one was asked)

**Interfaces:**
- Consumes: `Cookie`, `rules::administrators`, `Agents::{for_process, for_session}`,
  `logind::session_of_process`.
- Produces:
  - `fn Agents::begin(&self, cookie: Cookie, agent_uid: u32, identities: Vec<u32>) ->
    Authentication<'_>` (tracked until dropped; a colliding cookie is made again by the caller),
    `fn Authentication::succeeded(&self) -> bool`.
  - `fn Agents::respond(&self, cookie: &str, uid: Option<u32>, identity: &Identity<'_>) ->
    Result<(), Error>` with "No session for cookie" (also for a uid that isn't the agent's) and
    "The authenticated identity is wrong".
  - The interface's `authentication_agent_response`, `…2` and `…3` (root callers only: "Only uid
    0 may invoke this method."; `…3`'s subject resolved through `subject::resolve`, its uid, the
    one the root helper passed, as the uid).
  - `check_authorization` steps 5 to 7 of the spec: agent choice, `BeginAuthentication` (message
    from `polkit.message` with `$(key)` expanded from the details, else `Authentication is
    required for {action_id}`; icon from `polkit.icon_name`; details `polkit.caller-pid` and
    `polkit.subject-pid`; the administrators as `unix-user` identities), the result.
  - `Unregistered::cookies` filled; `unregister_authentication_agent` sends
    `CancelAuthentication` for each.

- [ ] **Step 1: Write the failing tests**. With `Root::Me`, a round trip checks the test's own
  process with `ALWAYS_CHECK | ALLOW_USER_INTERACTION`, as root would be authorized outright
  otherwise:
  `a_session_agent_authenticates` (an agent for `c1` responds with `…2(own uid, cookie,
  unix-user:0)` → `(true, false, {})`, and its request has the action ID, `unix-user:0` among the
  identities, and both pid details, the test's pid);
  `a_process_agent_comes_before_the_session_agent`; `a_fallback_agent_comes_after_it`;
  `each_response_method_authenticates` (`…`, `…2`, and `…3` with `bus_pidfd`'s pidfd as the
  subject, a process of the agent's user); `a_dismissed_authentication_says_so` (`Cancelled` →
  `(false, false, {"polkit.dismissed": "true"})`); `a_failed_authentication_is_not_authorized`
  (another error, or `Ok` with no response → `(false, false, {})`); `only_root_responds`
  (`Root::Nobody`, checking its own process with `ALLOW_USER_INTERACTION` alone → "Only uid 0 may
  invoke this method.");
  `an_unknown_cookie_is_refused`; `a_wrong_uid_is_refused` (`…2` with `OTHER_UID`; and, as the
  tests have no process of another user for `…3`, a unit test of `Agents::respond` with a uid
  that isn't the agent's, the check both share); `a_wrong_identity_is_refused`;
  `concurrent_authentications_keep_to_their_cookies` (two checks at once; the second's response
  doesn't complete the first); `polkit_message_is_expanded` (`{"polkit.message": "Run
  $(program)", "program": "id"}` → message `Run id`).
- [ ] **Step 2: Run** `cargo test authentication`; they fail.
- [ ] **Step 3: Implement it.**
- [ ] **Step 4: Run** the tests; all pass.
- [ ] **Step 5: Commit** `feat: authenticate through agents`.

### Task 13: Cancellation

Model: sonnet.

**Files:**
- Create: `src/authority/cancellations.rs`, `src/tests/cancellation.rs`
- Modify: `src/authority/mod.rs`

**Interfaces:**
- Produces:
  - `pub struct Cancellations` (`Default`), `fn begin<'a>(&'a self, sender: &UniqueName<'_>, id:
    &'a str) -> Result<Tracked<'a>, Error>` (`CancellationIdNotUnique`: "Given cancellation_id
    {id} is already in use for name {sender}"), `fn cancel(&self, sender: &UniqueName<'_>, id:
    &str) -> Result<(), Error>` (`Failed`: "No such cancellation_id `{id}' for name {sender}"),
    `async fn Tracked::cancelled(&self)`.
  - `check_authorization` step 1, racing the check against its cancellation through
    `futures_util::future::select`, the cancellation winning a tie: a cancelled check
    sends `CancelAuthentication` to its agent and fails with `Cancelled` ("The authorization
    check was cancelled"). The interface's `cancel_check_authorization(&self, header,
    cancellation_id: &str) -> Result<(), Error>`.

- [ ] **Step 1: Write the failing tests**: `a_check_is_cancelled` (an agent that waits; cancel →
  the check fails with `Cancelled`, and the agent saw `CancelAuthentication`);
  `a_cancellation_id_is_unique_while_in_use`; `a_cancellation_id_is_free_again_after_cancelling`;
  `cancelling_nothing_fails`; `an_empty_cancellation_id_is_no_cancellation_id`.
- [ ] **Step 2: Run** `cargo test cancel`; they fail.
- [ ] **Step 3: Implement it.**
- [ ] **Step 4: Run** the tests; all pass.
- [ ] **Step 5: Commit** `feat: cancel authorization checks`.

### Task 14: Trying it out, and zbus_polkit's revision

Model: sonnet, except for Step 3 (the session itself, with Zeeshan).

**Files:**
- Modify: `README.md` (a "Trying it out" section), `AGENTS.md` (the project overview: the
  modules, and how the tests share the session bus), `Cargo.toml`, `Cargo.lock`

- [ ] **Step 1: Write "Trying it out"**: test machines only; `cargo build --release`; `sudo
  install -m 755 target/release/allowd /usr/local/libexec/allowd`; `sudo -u polkitd
  /usr/local/libexec/allowd --replace`; `pkexec id` from a desktop terminal (the desktop's agent
  asks) or over SSH (pkexec's own agent asks); polkitd comes back through D-Bus activation once
  allowd exits.
- [ ] **Step 2: Commit** `docs: explain how to try allowd out`.
- [ ] **Step 3: Run the demo** as the README says, from a desktop terminal and over SSH, only
  with Zeeshan's OK, on a machine and at a time he picks. The pull request says how it went.
- [ ] **Step 4: Once Part A is merged**, replace the local patch with a `[patch.crates-io]` git
  revision of the merged commit (or the released version), as a fixup of Task 4's `feat` commit.
- [ ] **Step 5: Check every commit**: `git rebase -x 'cargo test && cargo clippy --all-targets
  -- -D warnings' origin/main` passes, and `commitlint` is happy.

allowd isn't to be released while `Cargo.toml` carries `[patch.crates-io]`: a crates.io build
would get zbus_polkit 7.0, which lacks what allowd uses. The release workflow only runs by hand or
on a `CHANGELOG.md` change, so this is for whoever releases.

---

## Execution

Subagent-driven: per task, one implementer on the model named, a spec reviewer and a code
reviewer (sonnet, or opus for the security-critical tasks), then fixes. The advisor is asked
before Task 4 starts and before the hand-off. At the end, a whole-branch review per repository on
the most capable model. The pull request lists Tasks 6, 8, 9, 10, 11 and 12, and the `root`
and `logind` parameters of `Authority::new` (Tasks 4 and 9), for human review.
