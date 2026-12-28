//! The IDs of users, groups and processes, each of a type of its own, so that none can be taken for
//! another.
//!
//! On the wire, on D-Bus and in userdb's Varlink, each is encoded as the number that it is.

use serde::{Deserialize, Serialize};
use std::fmt;
use zbus::wire::Type;

/// Defines an ID type, `$name`, of a `u32`.
macro_rules! id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Type)]
        #[serde(transparent)]
        pub struct $name(u32);

        impl $name {
            /// The ID with the number `id`.
            pub const fn new(id: u32) -> Self {
                Self(id)
            }
        }

        impl From<$name> for u32 {
            fn from(id: $name) -> Self {
                id.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }
    };
}

id! {
    /// The ID of a user, its uid.
    Uid
}

id! {
    /// The ID of a group, its gid.
    Gid
}

id! {
    /// The ID of a process, its pid, in allowd's pid namespace.
    Pid
}
