# AGENTS.md

This file provides guidance to AI coding agents when working with code in this repository.

Follow [`CONTRIBUTING.md`](CONTRIBUTING.md) for the contribution conventions, and
[`AI_POLICY.md`](AI_POLICY.md) for the rules on the use of AI, which apply to agents as much as to
the humans they work for. Above all:

- **Never write code for `polkit-agent-helper`**: the AI policy rules it out.
- **Keep commit messages concise**: a precise summary line and, where it isn't obvious, a short
  body on what changed and why. The human author rewords most of them, so leave out long
  explanations, and lists of the files or items that changed.
- **Commit messages follow the Conventional Commits**, with the description in lowercase, as
  `CONTRIBUTING.md` describes. Use `feat(internal)` for features that users don't see, such as a
  module that other modules build on, which keeps them out of the changelog.
- **Never add AI-workflow artifacts, such as design docs and implementation plans, to the
  repository**: the sessions that the pull requests link to already record them.
- **Make changes to the security-critical parts (see [below](#project-overview)) in commits of
  their own**, and list those commits in the pull request's description, for a human to review.
- **Disclose the AI's help in every commit**, with this trailer and no `Co-Authored-By`:

  ```
  Assisted-by: <model name> (<model ID>)
  ```

  For example, `Assisted-by: Claude Opus 5.5 (claude-opus-5-5)`. Link the sessions from the pull
  request's description, not from the commits. The project's funder, NLnet, requires the sessions
  to be publicly visible.

## Project overview

allowd is an authorization daemon for Linux, a reimplementation of [polkit] in Rust. It's to serve
polkit's D-Bus interfaces, so that it works with polkit's existing clients and authentication
agents, but evaluate requests against declarative rules, rather than polkit's JavaScript ones.
allowd is never capitalized.

The crate is a single binary, `allowd` (`src/main.rs`), for now; polkit's helper binaries will
follow. It runs on [tokio], and talks D-Bus through [zbus], with its tokio backend.

The modules:

- `authority`: the `org.freedesktop.PolicyKit1.Authority` interface, with `agents` (registered
  authentication agents), `authentication` (authenticating through them) and `cancellations`
  (checks that can be cancelled).
- `subject`: callers and subjects, resolved to users and processes, with `caller` (the callers of
  the authority), `resolved` (the subjects that they ask about) and `process` (their processes).
- `proc`: reads processes, through pidfds and `/proc`.
- `logind`: a minimal client of logind.
- `userdb`: a minimal client of userdb, systemd's user and group database, over Varlink.
- `rules`: the hard-coded rules that decide whether a subject is authorized.
- `cookie`: the cookies of authentications.

The tests run on the session bus, share it with each other and own no well-known names: they reach
the authority and a fake logind at their unique names, and fake userdbs at sockets of their own.
`src/tests` holds the end-to-end tests, their shared setup and the fakes; the modules have tests
of their own too. The tests that only need records that every system has, such as root's, use the
real userdb, unless the `ALLOWD_FAKE_USERDB` environment variable has them use a fake; without
userdbd, they fail unless it's set. CI runs the tests both ways, on the current Linux, systemd and
D-Bus, and in a VM on the oldest that allowd supports (see the README's requirements).

Take care when changing the security-critical parts: the resolution of subjects and callers
(`/proc`, pidfds, bus credentials, logind), the rule on who may check on behalf of whom, the
registration of agents, the validation of agents' responses, cookies, the lookup of the
administrators, and the uid that allowd trusts as root, the bus name that it reaches logind at and
the socket that it reaches userdb at (0, `org.freedesktop.login1` and
`/run/systemd/userdb/io.systemd.Multiplexer`, which only tests change, through
`Authority::for_tests`).

[polkit]: https://github.com/polkit-org/polkit
[tokio]: https://tokio.rs
[zbus]: https://github.com/z-galaxy/zbus

## Development commands

```bash
# Build
cargo build
cargo build --release

# Test (needs a D-Bus session bus; `dbus-run-session -- cargo test` starts one where there's none)
# and systemd-userdbd, unless `ALLOWD_FAKE_USERDB=1` has the tests use a fake userdb instead
cargo test

# Format (nightly rustfmt) and lint
cargo +nightly fmt --all
cargo clippy --all-targets -- -D warnings
```
