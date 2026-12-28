//! The rules that decide whether a subject is authorized.
//!
//! TODO: Replace the hard-coded rules with configured ones.

use crate::{
    id::Uid,
    userdb::{self, Userdb},
};
use std::path::Path;
use zbus_polkit::policykit1::CheckAuthorizationFlags;

/// The outcome of the rules for a subject.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The subject is authorized as is.
    Authorized,
    /// The subject must authenticate as an administrator.
    AdministratorAuthentication,
}

impl Verdict {
    /// The verdict for the subject with the given user ID.
    ///
    /// `root` is the user ID of the superuser. It's authorized, unless `flags` contain
    /// `ALWAYS_CHECK`.
    pub fn for_subject(subject_uid: Uid, root: Uid, flags: CheckAuthorizationFlags) -> Self {
        if subject_uid == root && !flags.contains(CheckAuthorizationFlags::ALWAYS_CHECK) {
            Self::Authorized
        } else {
            Self::AdministratorAuthentication
        }
    }
}

/// Looks up, in userdb at `userdb`, the uids of the administrators that the subject of the user
/// with `subject_uid` may authenticate as.
///
/// As in polkit's `get_users_in_group`, the administrators are the members of the administrators'
/// group (see [`ADMIN_GROUP`]), except root. If the group is the primary group of the subject's
/// user, and that user isn't root, the user comes first.
///
/// If there are no administrators, root is the only one, as in polkit. Fails if userdb can't be
/// asked, also where it doesn't run (see [`userdb::Error::is_not_running`]).
// polkit's `get_users_in_group`:
// https://github.com/polkit-org/polkit/blob/128/src/polkitbackend/polkitbackendinteractiveauthority.c#L2409-L2468.
// polkit's fallback to root:
// https://github.com/polkit-org/polkit/blob/128/src/polkitbackend/polkitbackendinteractiveauthority.c#L2610-L2612.
pub async fn administrators(userdb: &Path, subject_uid: Uid) -> Result<Vec<Uid>, userdb::Error> {
    let mut userdb = Userdb::connect(userdb).await?;
    let mut uids = Vec::new();
    if let Some(group) = userdb.group_by_name(ADMIN_GROUP).await? {
        // userdb, like `/etc/group`, doesn't list the users whose primary group this is among its
        // members. As in polkit, the subject's user counts too where it's one of them, and comes
        // first.
        if subject_uid != ROOT {
            let user = userdb.user_by_uid(subject_uid).await?;
            if user.is_some_and(|user| user.gid() == group.gid()) {
                uids.push(subject_uid);
            }
        }
        // Then come the group's members, without root and without duplicates.
        for member in userdb.members(ADMIN_GROUP).await? {
            if member == "root" {
                continue;
            }
            // A member that isn't a user is skipped, as polkit skips it.
            let Some(user) = userdb.user_by_name(&member).await? else {
                continue;
            };
            if !uids.contains(&user.uid()) {
                uids.push(user.uid());
            }
        }
    }
    // Without any other administrator, root is the one to authenticate as.
    if uids.is_empty() {
        uids.push(ROOT);
    }

    Ok(uids)
}

/// The uid of root.
pub const ROOT: Uid = Uid::new(0);

/// The name of the administrators' group. polkit's default rules have one too, whose name is set as
/// polkit is built: `wheel`, unless a distribution picks another.
// polkit's default rules:
// https://github.com/polkit-org/polkit/blob/128/src/polkitbackend/50-default.rules.in.
const ADMIN_GROUP: &str = "wheel";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        id::Gid,
        tests::fake_userdb::{self, GroupRecord, UserRecord},
    };
    use std::env;

    #[test]
    fn root_is_authorized() {
        assert_eq!(
            Verdict::for_subject(ROOT, ROOT, CheckAuthorizationFlags::empty()),
            Verdict::Authorized
        );
    }

    #[test]
    fn root_is_checked_when_asked_to() {
        assert_eq!(
            Verdict::for_subject(ROOT, ROOT, CheckAuthorizationFlags::ALWAYS_CHECK),
            Verdict::AdministratorAuthentication
        );
    }

    #[test]
    fn everyone_else_authenticates_as_an_administrator() {
        assert_eq!(
            Verdict::for_subject(ALICE, ROOT, CheckAuthorizationFlags::empty()),
            Verdict::AdministratorAuthentication
        );
    }

    #[tokio::test(flavor = "local")]
    async fn administrators_are_the_admin_groups_members() {
        let other = GroupRecord {
            name: "users",
            gid: USERS.into(),
            members: vec!["carol"],
        };
        // userdb may name a member more than once, as when both the group's record and the user's
        // list the membership.
        let userdb = fake_userdb::serve(users(), vec![other, wheel(&["bob", "alice", "bob"])]);

        assert_eq!(administrators(&userdb, ALICE).await.unwrap(), [BOB, ALICE]);
    }

    #[tokio::test(flavor = "local")]
    async fn root_counts_only_without_other_administrators() {
        let cases = [
            vec![],
            vec![wheel(&[])],
            // Root, and those who aren't users, don't count as members.
            vec![wheel(&["root", "mallory"])],
        ];

        for groups in cases {
            let userdb = fake_userdb::serve(users(), groups);

            assert_eq!(administrators(&userdb, ALICE).await.unwrap(), [ROOT]);
        }
    }

    #[tokio::test(flavor = "local")]
    async fn the_subjects_user_comes_first_where_the_group_is_its_primary_one() {
        // Dave's primary group is `wheel`, which lists Bob alone, and Dave too in the second case.
        for members in [&["bob"][..], &["bob", "dave"]] {
            let userdb = fake_userdb::serve(users(), vec![wheel(members)]);

            assert_eq!(administrators(&userdb, DAVE).await.unwrap(), [DAVE, BOB]);
        }
        // But not for another subject.
        let userdb = fake_userdb::serve(users(), vec![wheel(&["bob"])]);
        assert_eq!(administrators(&userdb, ALICE).await.unwrap(), [BOB]);
    }

    #[tokio::test(flavor = "local")]
    async fn root_does_not_count_as_a_member_by_its_primary_group() {
        let mut users = users();
        users.push(UserRecord {
            name: "root",
            uid: ROOT.into(),
            gid: WHEEL.into(),
        });
        let userdb = fake_userdb::serve(users, vec![wheel(&["bob"])]);

        assert_eq!(administrators(&userdb, ROOT).await.unwrap(), [BOB]);
    }

    #[tokio::test(flavor = "local")]
    async fn administrators_are_not_found_without_userdb() {
        let userdb = env::temp_dir().join("allowd-no-such-dir/io.systemd.Multiplexer");

        let error = administrators(&userdb, ALICE).await.unwrap_err();

        assert!(error.is_not_running(), "{error}");
    }

    /// The users of the fake userdbs: Alice, Bob, Carol, and Dave, whose primary group is `wheel`.
    fn users() -> Vec<UserRecord> {
        let user = |name, uid: Uid, gid: Gid| UserRecord {
            name,
            uid: uid.into(),
            gid: gid.into(),
        };

        vec![
            user("alice", ALICE, USERS),
            user("bob", BOB, USERS),
            user("carol", CAROL, USERS),
            user("dave", DAVE, WHEEL),
        ]
    }

    /// The `wheel` group, with `members`.
    fn wheel(members: &[&'static str]) -> GroupRecord {
        GroupRecord {
            name: "wheel",
            gid: WHEEL.into(),
            members: members.to_vec(),
        }
    }

    // The uids differ from the gids, so that the tests can't mistake one for the other.
    const ALICE: Uid = Uid::new(1000);
    const BOB: Uid = Uid::new(1001);
    const CAROL: Uid = Uid::new(1002);
    const DAVE: Uid = Uid::new(1003);
    const USERS: Gid = Gid::new(100);
    const WHEEL: Gid = Gid::new(10);
}
