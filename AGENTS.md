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

The `authority` module serves the `org.freedesktop.PolicyKit1.Authority` interface, with stubs for
its checks and its authentication agents for now.

The tests run on the session bus, share it with each other and own no well-known names: they reach
the authority at its unique name. `src/tests` holds the end-to-end tests and their shared setup.
CI runs the tests on the current Linux, systemd and D-Bus, and in a VM on the oldest that allowd
supports (see the README's requirements).

[polkit]: https://github.com/polkit-org/polkit
[tokio]: https://tokio.rs
[zbus]: https://github.com/z-galaxy/zbus

## Development commands

```bash
# Build
cargo build
cargo build --release

# Test (needs a D-Bus session bus; `dbus-run-session -- cargo test` starts one where there's none)
cargo test

# Format (nightly rustfmt) and lint
cargo +nightly fmt --all
cargo clippy --all-targets -- -D warnings
```
