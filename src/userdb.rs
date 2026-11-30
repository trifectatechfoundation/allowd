//! A minimal client of systemd's user and group database, userdb: the `io.systemd.UserDatabase`
//! Varlink interface, which <https://systemd.io/USER_GROUP_API/> describes.
//!
//! userdbd's multiplexer answers for every database of the system: `/etc/passwd` and `/etc/group`,
//! systemd-homed, and those that NSS reaches, such as LDAP.

use futures_util::{Stream, StreamExt};
use serde::Deserialize;
use std::{fmt, io, path::Path, pin::pin};
use zlink::{ReplyError, proxy, tokio::unix};

/// A connection to a userdb service.
pub struct Userdb {
    connection: unix::Connection,
    /// The name of the service, which each call names: that of its socket.
    service: String,
}

impl Userdb {
    /// A connection to the userdb service at `socket`, whose file name is the service's name.
    ///
    /// Fails with `Error::Call(zlink::Error::Io(_))` if connecting to the socket fails, as it does
    /// where the service doesn't run.
    pub async fn connect(socket: &Path) -> Result<Self, Error> {
        let service = socket
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let connection = unix::connect(socket).await.map_err(Error::Call)?;

        Ok(Self {
            connection,
            service,
        })
    }

    /// The user with `uid`, if there's one.
    pub async fn user_by_uid(&mut self, uid: u32) -> Result<Option<User>, Error> {
        let reply = self
            .connection
            .get_user_record(Some(uid), None, &self.service)
            .await;

        record_from_reply(reply)
    }

    /// The user named `name`, if there's one.
    pub async fn user_by_name(&mut self, name: &str) -> Result<Option<User>, Error> {
        let reply = self
            .connection
            .get_user_record(None, Some(name), &self.service)
            .await;

        record_from_reply(reply)
    }

    /// The group named `name`, if there's one.
    pub async fn group_by_name(&mut self, name: &str) -> Result<Option<Group>, Error> {
        let reply = self
            .connection
            .get_group_record(None, Some(name), &self.service)
            .await;

        record_from_reply(reply)
    }

    /// The names of the members of the group named `name`: the users that the group lists, and
    /// the users that list the group, but not the users whose primary group it is.
    pub async fn members(&mut self, name: &str) -> Result<Vec<String>, Error> {
        let replies = self
            .connection
            .get_memberships(name, &self.service)
            .await
            .map_err(Error::Call)?;
        let mut replies = pin!(replies);
        let mut members = Vec::new();
        while let Some(reply) = replies.next().await {
            match reply.map_err(Error::Call)? {
                Ok(membership) => members.push(membership.user_name),
                // userdb replies `NoRecordFound` both for a group without members and for one that
                // doesn't exist.
                Err(UserdbError::NoRecordFound) => break,
                Err(e) => return Err(Error::Reply(e)),
            }
        }

        Ok(members)
    }
}

/// A user, as userdb records it.
#[derive(Debug, Deserialize)]
pub struct User {
    uid: u32,
    /// The gid of the user's primary group, if the record has one.
    gid: Option<u32>,
}

impl User {
    /// The user's uid.
    pub fn uid(&self) -> u32 {
        self.uid
    }

    /// The gid of the user's primary group, which is the uid where the record has none.
    pub fn gid(&self) -> u32 {
        self.gid.unwrap_or(self.uid)
    }
}

/// A group, as userdb records it.
#[derive(Debug, Deserialize)]
pub struct Group {
    gid: u32,
}

impl Group {
    /// The group's gid.
    pub fn gid(&self) -> u32 {
        self.gid
    }
}

/// An error of a call to userdb.
#[derive(Debug)]
pub enum Error {
    /// The call failed, or didn't reach the service.
    Call(zlink::Error),
    /// The service replied with an error.
    Reply(UserdbError),
}

impl Error {
    /// Whether this is the error of a connection to a userdb service that doesn't run.
    pub fn is_not_running(&self) -> bool {
        let Self::Call(zlink::Error::Io(e)) = self else {
            return false;
        };

        matches!(
            e.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
        )
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Call(e) => write!(f, "{e}"),
            Self::Reply(e) => write!(f, "{e:?}"),
        }
    }
}

impl std::error::Error for Error {}

/// The socket of userdbd's multiplexer.
pub const SOCKET: &str = "/run/systemd/userdb/io.systemd.Multiplexer";

/// The record of `reply`, `None` if userdb has no such record.
fn record_from_reply<T>(
    reply: zlink::Result<Result<RecordReply<T>, UserdbError>>,
) -> Result<Option<T>, Error> {
    match reply.map_err(Error::Call)? {
        Ok(reply) => Ok(Some(reply.record)),
        Err(UserdbError::NoRecordFound) => Ok(None),
        Err(e) => Err(Error::Reply(e)),
    }
}

/// The methods of the `io.systemd.UserDatabase` interface that allowd calls.
#[proxy("io.systemd.UserDatabase")]
trait UserDatabase {
    async fn get_user_record(
        &mut self,
        uid: Option<u32>,
        #[zlink(rename = "userName")] user_name: Option<&str>,
        service: &str,
    ) -> zlink::Result<Result<RecordReply<User>, UserdbError>>;

    async fn get_group_record(
        &mut self,
        gid: Option<u32>,
        #[zlink(rename = "groupName")] group_name: Option<&str>,
        service: &str,
    ) -> zlink::Result<Result<RecordReply<Group>, UserdbError>>;

    #[zlink(more)]
    async fn get_memberships(
        &mut self,
        #[zlink(rename = "groupName")] group_name: &str,
        service: &str,
    ) -> zlink::Result<impl Stream<Item = zlink::Result<Result<Membership, UserdbError>>>>;
}

/// The reply to a call for a record.
#[derive(Debug, Deserialize)]
struct RecordReply<T> {
    record: T,
}

/// A reply to `GetMemberships`: a user that is a member of a group.
#[derive(Debug, Deserialize)]
struct Membership {
    #[serde(rename = "userName")]
    user_name: String,
}

/// The errors of the `io.systemd.UserDatabase` interface.
#[derive(Debug, PartialEq, ReplyError)]
#[zlink(interface = "io.systemd.UserDatabase")]
pub enum UserdbError {
    NoRecordFound,
    BadService,
    ServiceNotAvailable,
    ConflictingRecordFound,
    EnumerationNotSupported,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::fake_userdb::{self, GroupRecord, UserRecord};
    use std::env;

    #[tokio::test]
    async fn users_are_found_by_uid_and_by_name() {
        let mut userdb = connect().await;

        let by_uid = userdb.user_by_uid(1000).await.unwrap().unwrap();
        let by_name = userdb.user_by_name("alice").await.unwrap().unwrap();

        for alice in [by_uid, by_name] {
            assert_eq!((alice.uid(), alice.gid()), (1000, 100));
        }
    }

    #[tokio::test]
    async fn groups_are_found_by_name() {
        let mut userdb = connect().await;

        let wheel = userdb.group_by_name("wheel").await.unwrap().unwrap();

        assert_eq!(wheel.gid(), 10);
    }

    #[tokio::test]
    async fn what_is_not_there_is_none() {
        let mut userdb = connect().await;

        assert!(userdb.user_by_uid(4242).await.unwrap().is_none());
        assert!(userdb.user_by_name("mallory").await.unwrap().is_none());
        assert!(userdb.group_by_name("sudo").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn members_are_all_listed() {
        let mut userdb = connect().await;

        assert_eq!(userdb.members("wheel").await.unwrap(), ["alice", "bob"]);
        // A group without members, and one that isn't there.
        for group in ["users", "sudo"] {
            assert!(userdb.members(group).await.unwrap().is_empty(), "{group}");
        }
    }

    #[test]
    fn a_users_primary_group_is_its_own_without_a_gid() {
        let user = User {
            uid: 1000,
            gid: None,
        };

        assert_eq!(user.gid(), 1000);
    }

    #[tokio::test]
    async fn a_userdb_that_does_not_run_cannot_be_connected_to() {
        let socket = env::temp_dir().join("allowd-no-such-dir/io.systemd.Multiplexer");

        let result = Userdb::connect(&socket).await;

        let Err(Error::Call(zlink::Error::Io(e))) = result else {
            panic!("connected, or failed otherwise");
        };
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
    }

    /// A connection to a fake userdb with Alice and Bob, in `wheel`, and an empty `users` group.
    async fn connect() -> Userdb {
        let users = vec![
            UserRecord {
                name: "alice",
                uid: 1000,
                gid: 100,
            },
            UserRecord {
                name: "bob",
                uid: 1001,
                gid: 100,
            },
        ];
        let groups = vec![
            GroupRecord {
                name: "wheel",
                gid: 10,
                members: vec!["alice", "bob"],
            },
            GroupRecord {
                name: "users",
                gid: 100,
                members: vec![],
            },
        ];
        let socket = fake_userdb::serve(users, groups);

        Userdb::connect(&socket).await.unwrap()
    }
}
