//! The callers of the authority, and the subjects that they ask about, resolved to the uids of
//! their users and, where there's one, their processes.

mod caller;
mod process;
mod resolved;

pub use caller::Caller;
pub use process::Process;
#[cfg(test)]
pub use process::Procfs;
pub use resolved::Resolved;

use zbus_polkit::policykit1::Error;

/// polkitd's error for a subject of a kind that it doesn't know.
// polkitd's error:
// https://github.com/polkit-org/polkit/blob/128/src/polkit/polkitsubject.c#L523-L530.
pub fn unknown_kind(kind: &str) -> Error {
    Error::Failed(format!("{GETTING_SUBJECT}Unknown subject of kind `{kind}'").into())
}

/// What polkitd's errors for subjects that it can't parse start with.
// polkitd's errors:
// https://github.com/polkit-org/polkit/blob/128/src/polkitbackend/polkitbackendauthority.c#L806-L809.
const GETTING_SUBJECT: &str = "Error getting subject: ";
