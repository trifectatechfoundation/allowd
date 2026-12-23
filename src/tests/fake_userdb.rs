//! A fake userdb, for the tests that need users and groups.

use crate::userdb;
use futures_util::Stream;
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    path::{Path, PathBuf},
    process,
    sync::atomic::{AtomicUsize, Ordering},
};
use tokio::task;
use zlink::{
    ReplyError,
    idl::{Parameter, Type},
    introspect,
    names::TypeName,
    tokio::unix,
    varlink_service::{InterfaceDescription, Proxy},
};

/// The socket of the real userdb, userdbd's multiplexer, unless the `ALLOWD_FAKE_USERDB`
/// environment variable is set.
///
/// The tests that only need records that every system has, such as root's, run against userdbd,
/// unless the variable has them run against a fake. CI runs the tests both with and without the
/// variable, so that both are covered.
///
/// Panics if userdbd doesn't run and the variable isn't set, rather than have the tests use a fake
/// that nobody asked for.
pub fn userdbd() -> Option<&'static Path> {
    if env::var_os(FAKE_USERDB).is_some() {
        return None;
    }
    let socket = Path::new(userdb::SOCKET);
    assert!(
        socket.exists(),
        "userdbd doesn't run: start it, or set {FAKE_USERDB} to use a fake userdb instead",
    );

    Some(socket)
}

/// Serves a fake userdb of `users` and `groups` on a socket of its own, until the test ends, and
/// returns the socket's path.
///
/// The socket's file name, and so the name of its service, is that of userdbd's multiplexer.
///
/// Panics outside a local runtime (`#[tokio::test(flavor = "local")]`), as the server's future
/// isn't `Send`.
pub fn serve(users: Vec<UserRecord>, groups: Vec<GroupRecord>) -> PathBuf {
    let dir = SocketDir::new();
    let socket = dir.0.join(SERVICE);
    let listener = unix::bind(&socket).unwrap();
    let service = FakeUserdbService(FakeUserdb { users, groups });
    task::spawn_local(async move {
        // Removed with the task, which the test's runtime drops as the test ends.
        let _dir = dir;

        zlink::Server::new(listener, service).run().await.unwrap();
    });

    socket
}

/// A user of a fake userdb.
#[derive(Clone, Debug, Serialize, introspect::CustomType)]
pub struct UserRecord {
    #[serde(rename = "userName")]
    #[zlink(rename = "userName")]
    pub name: &'static str,
    pub uid: u32,
    /// The gid of the user's primary group.
    pub gid: u32,
}

/// A group of a fake userdb.
#[derive(Clone, Debug, Serialize, introspect::CustomType)]
pub struct GroupRecord {
    #[serde(rename = "groupName")]
    #[zlink(rename = "groupName")]
    pub name: &'static str,
    pub gid: u32,
    /// The names of the users that the group lists as its members.
    pub members: Vec<&'static str>,
}

/// The directory of a fake userdb's socket, in the system's directory for temporary files, removed
/// with the socket when dropped.
struct SocketDir(PathBuf);

impl SocketDir {
    /// Creates one, empty.
    fn new() -> Self {
        static CREATED: AtomicUsize = AtomicUsize::new(0);
        let number = CREATED.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!("allowd-tests-{}-{number}", process::id()));
        // A test process that had the same pid, and was killed, can have left it behind.
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();

        Self(dir)
    }
}

impl Drop for SocketDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The service of a fake userdb.
#[derive(zlink::Service)]
struct FakeUserdbService(FakeUserdb);

/// The `io.systemd.UserDatabase` interface of a fake userdb, with the methods that allowd calls, as
/// <https://systemd.io/USER_GROUP_API/> describes them.
struct FakeUserdb {
    users: Vec<UserRecord>,
    groups: Vec<GroupRecord>,
}

#[zlink::interface(interface = "io.systemd.UserDatabase", types = [UserRecord, GroupRecord])]
impl FakeUserdb {
    /// Looks up the user with `uid` and `user_name`, where they're given.
    ///
    /// Replies [`UserdbError::NoRecordFound`] if no user has both. userdbd replies
    /// `ConflictingRecordFound` where only one of the two is a user's, but the fake doesn't: allowd
    /// looks users up by one of the two alone, and systemd 257's userdbd doesn't declare that error
    /// in its interface, which the fake's must be a part of.
    async fn get_user_record(
        &self,
        uid: Option<u32>,
        #[zlink(rename = "userName")] user_name: Option<String>,
        service: String,
    ) -> Result<UserReply, UserdbError> {
        ensure_service(&service)?;
        let user = find(&self.users, |user| {
            (
                uid.map(|uid| user.uid == uid),
                user_name.as_ref().map(|name| user.name == name),
            )
        })?;

        Ok(UserReply {
            record: user.clone(),
            incomplete: false,
        })
    }

    /// Looks up the group with `gid` and `group_name`, where they're given, as
    /// [`Self::get_user_record`] looks up a user.
    async fn get_group_record(
        &self,
        gid: Option<u32>,
        #[zlink(rename = "groupName")] group_name: Option<String>,
        service: String,
    ) -> Result<GroupReply, UserdbError> {
        ensure_service(&service)?;
        let group = find(&self.groups, |group| {
            (
                gid.map(|gid| group.gid == gid),
                group_name.as_ref().map(|name| group.name == name),
            )
        })?;

        Ok(GroupReply {
            record: group.clone(),
            incomplete: false,
        })
    }

    /// Lists the members of the groups: those of the group named `group_name` alone, and the user
    /// named `user_name` alone, where they're given.
    ///
    /// Replies [`UserdbError::NoRecordFound`] if there are none, both for a group without members
    /// and for one that doesn't exist.
    #[zlink(more)]
    async fn get_memberships(
        &self,
        more: bool,
        #[zlink(rename = "userName")] user_name: Option<String>,
        #[zlink(rename = "groupName")] group_name: Option<String>,
        service: String,
    ) -> impl Stream<Item = Result<zlink::Reply<Membership>, UserdbError>> + Unpin {
        if let Err(e) = ensure_service(&service) {
            return futures_util::stream::iter(vec![Err(e)]);
        }
        let memberships: Vec<_> = self
            .groups
            .iter()
            .filter(|group| group_name.as_ref().is_none_or(|name| group.name == name))
            .flat_map(|group| {
                group.members.iter().map(|member| Membership {
                    user_name: member.to_string(),
                    group_name: group.name.to_owned(),
                })
            })
            .filter(|membership| {
                user_name
                    .as_ref()
                    .is_none_or(|name| &membership.user_name == name)
            })
            .collect();
        if memberships.is_empty() {
            return futures_util::stream::iter(vec![Err(UserdbError::NoRecordFound)]);
        }
        // Without `more`, the first membership alone.
        let count = if more { memberships.len() } else { 1 };
        let replies = memberships
            .into_iter()
            .take(count)
            .enumerate()
            .map(|(index, membership)| {
                Ok(zlink::Reply::new(Some(membership)).set_continues(Some(index + 1 < count)))
            })
            .collect::<Vec<_>>();

        futures_util::stream::iter(replies)
    }
}

/// The reply to `GetUserRecord`.
#[derive(Debug, Serialize, introspect::Type)]
struct UserReply {
    record: UserRecord,
    incomplete: bool,
}

/// The reply to `GetGroupRecord`.
#[derive(Debug, Serialize, introspect::Type)]
struct GroupReply {
    record: GroupRecord,
    incomplete: bool,
}

/// A reply to `GetMemberships`: a user that is a member of a group.
#[derive(Clone, Debug, Serialize, Deserialize, introspect::Type)]
struct Membership {
    #[serde(rename = "userName")]
    #[zlink(rename = "userName")]
    user_name: String,
    #[serde(rename = "groupName")]
    #[zlink(rename = "groupName")]
    group_name: String,
}

/// The errors of the `io.systemd.UserDatabase` interface that a fake userdb replies with.
#[derive(Debug, Clone, ReplyError, introspect::ReplyError)]
#[zlink(interface = "io.systemd.UserDatabase")]
enum UserdbError {
    NoRecordFound,
    BadService,
}

/// Finds the record that has the ID and the name looked up. `matches` returns whether a record has
/// each, `None` for one that isn't looked up.
fn find<T, F>(records: &[T], matches: F) -> Result<&T, UserdbError>
where
    F: Fn(&T) -> (Option<bool>, Option<bool>),
{
    let has_both = |record: &&T| {
        let (id, name) = matches(record);

        id != Some(false) && name != Some(false)
    };

    records
        .iter()
        .find(has_both)
        .ok_or(UserdbError::NoRecordFound)
}

/// Fails, as userdbd does, unless a call names the service that it reaches.
fn ensure_service(service: &str) -> Result<(), UserdbError> {
    if service != SERVICE {
        return Err(UserdbError::BadService);
    }

    Ok(())
}

/// The name of a fake userdb's service, and of its socket.
const SERVICE: &str = "io.systemd.Multiplexer";

/// The environment variable that makes the tests use a fake userdb even where userdbd runs.
const FAKE_USERDB: &str = "ALLOWD_FAKE_USERDB";

/// Whatever the fake has, userdbd has too, and whatever else userdbd's methods take is optional: a
/// client that works with the fake can talk to userdbd.
///
/// The test compares the fake's interface with the one that userdbd describes, so it checks
/// nothing where `ALLOWD_FAKE_USERDB` asks for the fake alone (see [`userdbd`]).
#[tokio::test(flavor = "local")]
async fn the_fake_has_a_part_of_userdbs_interface() {
    let Some(userdbd) = userdbd() else {
        return;
    };
    let real = interface_description(userdbd).await;
    let real = real.parse().unwrap();
    let fake = interface_description(&serve(vec![], vec![])).await;
    let fake = fake.parse().unwrap();

    for method in fake.methods() {
        let name = method.name();
        let real = real
            .methods()
            .find(|real| real.name() == name)
            .unwrap_or_else(|| panic!("userdb has no {name}"));
        for input in method.inputs() {
            assert_in(input, real.inputs(), name);
        }
        for output in method.outputs() {
            assert_in(output, real.outputs(), name);
        }
        for input in real.inputs() {
            assert!(
                input.ty().as_optional().is_some()
                    || method.inputs().any(|fake| fake.name() == input.name()),
                "{name} needs {}",
                input.name()
            );
        }
    }
    for error in fake.errors() {
        assert!(
            real.errors().any(|real| real.name() == error.name()),
            "userdb has no {}",
            error.name()
        );
    }
}

/// The description of the `io.systemd.UserDatabase` interface that the userdb service at `socket`
/// gives.
async fn interface_description(socket: &Path) -> InterfaceDescription<'static> {
    let mut connection = unix::connect(socket).await.unwrap();
    let name = "io.systemd.UserDatabase".try_into().unwrap();

    connection
        .get_interface_description(name)
        .await
        .unwrap()
        .unwrap()
}

/// Fails unless `parameter` of the fake's `method` is one of the `real` ones, of the same type.
///
/// A record is an `object` to userdb, and a type of its own to the fake. What userdb may leave out
/// of a reply, the fake always has.
fn assert_in<'a, I>(parameter: &Parameter<'_>, real: I, method: &TypeName<'_>)
where
    I: IntoIterator<Item = &'a Parameter<'a>>,
{
    let name = parameter.name();
    let real = real
        .into_iter()
        .find(|real| real.name() == name)
        .unwrap_or_else(|| panic!("{method} has no {name}"));
    let same = match (parameter.ty(), real.ty()) {
        (Type::Custom(_), Type::ForeignObject) => true,
        (fake, real) if fake.as_optional().is_none() => {
            fake == real || real.as_optional().is_some_and(|real| fake == real.inner())
        }
        (fake, real) => fake == real,
    };
    assert!(same, "{name} of {method} is {}", real.ty());
}
