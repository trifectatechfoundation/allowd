//! A minimal client of logind, systemd's login manager: of its D-Bus API, which
//! <https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.login1.html> describes.

use crate::id::{Pid, Uid};
use zbus::{
    Connection, ObjectPath, OwnedObjectPath,
    names::{BusName, ErrorName, WellKnownName},
    proxy::CacheProperties,
};

/// A client of logind.
///
/// It caches nothing, and so is cheap to make: make one where it's needed, rather than keep one.
#[derive(Clone, Debug)]
pub struct Logind {
    /// The connection to the bus that logind is on.
    connection: Connection,
    /// The name that logind owns on the bus.
    name: BusName<'static>,
}

impl Logind {
    /// Makes a client of the logind of the system bus, which `connection` is a connection to.
    pub fn new(connection: &Connection) -> Self {
        Self {
            connection: connection.clone(),
            name: NAME,
        }
    }

    /// Makes a client of the logind that owns `name` on the bus of `connection`.
    #[cfg(test)]
    pub fn with_name(connection: &Connection, name: BusName<'static>) -> Self {
        Self {
            connection: connection.clone(),
            name,
        }
    }

    /// Looks up the session with the given ID.
    pub async fn session(&self, id: &str) -> zbus::Result<ObjectPath<'static>> {
        let session = self.manager().await?.get_session(id).await?;

        Ok(session.into_inner())
    }

    /// Looks up the uid of the user of the session.
    pub async fn session_uid(&self, session: &ObjectPath<'_>) -> zbus::Result<Uid> {
        let (uid, _) = SessionProxy::builder(&self.connection)
            .destination(self.name.clone())
            .cache_properties(CacheProperties::No)
            .path(session)
            .build()
            .await?
            .user()
            .await?;

        Ok(uid)
    }

    /// Looks up the session of the process with the given pid.
    ///
    /// That's the session that the process is in. For a process in no session, it's the display
    /// session of the user that logind counts the process as running for: the user whose session or
    /// user manager the process runs under, whatever the process's own uid. `None` if logind counts
    /// the process as running for no user, or the user has no display session.
    ///
    /// The session is looked up for whichever process has the pid during the call. pid 0, which
    /// logind would take for the caller's own pid, gives `None`.
    pub async fn session_of_process(&self, pid: Pid) -> zbus::Result<Option<ObjectPath<'static>>> {
        if pid == Pid::new(0) {
            return Ok(None);
        }
        let manager = self.manager().await?;
        match manager.get_session_by_pid(pid).await {
            Ok(session) => return Ok(Some(session.into_inner())),
            Err(zbus::Error::MethodError(name, ..)) if name == NO_SESSION_FOR_PID => (),
            Err(e) => return Err(e),
        }

        let user = match manager.get_user_by_pid(pid).await {
            Ok(user) => user,
            Err(zbus::Error::MethodError(name, ..)) if name == NO_USER_FOR_PID => return Ok(None),
            Err(e) => return Err(e),
        };
        let (_, display) = UserProxy::builder(&self.connection)
            .destination(self.name.clone())
            .cache_properties(CacheProperties::No)
            .path(user)
            .build()
            .await?
            .display()
            .await?;

        Ok((display.as_str() != "/").then(|| display.into_inner()))
    }

    /// Builds the proxy of logind's manager.
    async fn manager(&self) -> zbus::Result<ManagerProxy<'_>> {
        ManagerProxy::builder(&self.connection)
            .destination(self.name.clone())
            .cache_properties(CacheProperties::No)
            .build()
            .await
    }
}

/// The well-known name that logind owns on the system bus.
pub const NAME: BusName<'static> = BusName::WellKnown(WellKnownName::from_static_str_unchecked(
    "org.freedesktop.login1",
));

#[zbus::proxy(
    interface = "org.freedesktop.login1.Manager",
    default_path = "/org/freedesktop/login1"
)]
trait Manager {
    fn get_session(&self, id: &str) -> zbus::Result<OwnedObjectPath>;

    #[zbus(name = "GetSessionByPID")]
    fn get_session_by_pid(&self, pid: Pid) -> zbus::Result<OwnedObjectPath>;

    #[zbus(name = "GetUserByPID")]
    fn get_user_by_pid(&self, pid: Pid) -> zbus::Result<OwnedObjectPath>;
}

#[zbus::proxy(interface = "org.freedesktop.login1.Session")]
trait Session {
    #[zbus(property(emits_changed_signal = "const"))]
    fn user(&self) -> zbus::Result<(Uid, OwnedObjectPath)>;
}

#[zbus::proxy(interface = "org.freedesktop.login1.User")]
trait User {
    #[zbus(property)]
    fn display(&self) -> zbus::Result<(String, OwnedObjectPath)>;
}

/// The error that logind replies with to `GetSessionByPID`, for a process in no session.
const NO_SESSION_FOR_PID: ErrorName<'static> =
    ErrorName::from_static_str_unchecked("org.freedesktop.login1.NoSessionForPID");

/// The error that logind replies with to `GetUserByPID`, for a process under no session or user
/// manager.
const NO_USER_FOR_PID: ErrorName<'static> =
    ErrorName::from_static_str_unchecked("org.freedesktop.login1.NoUserForPID");

#[cfg(test)]
mod tests {
    use super::{Logind, NAME, Pid, Uid};
    use crate::tests::{
        OTHER_UID, PID_IN_C2, PID_OF_OTHER_USER, PID_OF_OWN_USER, Root, Setup, own_uid,
    };
    use std::process;
    use zbus::{Connection, ObjectPath};

    #[tokio::test(flavor = "local")]
    async fn a_session_is_found_by_id() {
        let setup = Setup::new(Root::Me).await;

        let found = logind(&setup).session("c1").await.unwrap();

        assert_eq!(found, C1);
    }

    #[tokio::test(flavor = "local")]
    async fn a_session_knows_its_user() {
        let setup = Setup::new(Root::Me).await;
        let c2 = logind(&setup).session("c2").await.unwrap();

        let uid = logind(&setup).session_uid(&c2).await.unwrap();

        assert_eq!(uid, Uid::new(OTHER_UID));
        let uid = logind(&setup).session_uid(&C1).await.unwrap();
        assert_eq!(uid, Uid::new(own_uid()));
    }

    #[tokio::test(flavor = "local")]
    async fn a_process_is_in_its_session() {
        let setup = Setup::new(Root::Me).await;

        let found = logind(&setup)
            .session_of_process(Pid::new(process::id()))
            .await
            .unwrap();
        assert_eq!(found, Some(C1));
        // Not its user's display session, which the test's process is in too.
        let found = logind(&setup)
            .session_of_process(Pid::new(PID_IN_C2))
            .await
            .unwrap();
        assert_eq!(found, Some(C2));
    }

    #[tokio::test(flavor = "local")]
    async fn a_process_outside_sessions_is_in_its_users_display_session() {
        let setup = Setup::new(Root::Me).await;

        let found = logind(&setup)
            .session_of_process(Pid::new(PID_OF_OWN_USER))
            .await
            .unwrap();

        assert_eq!(found, Some(C1));
    }

    #[tokio::test(flavor = "local")]
    async fn a_user_without_display_has_no_session() {
        let setup = Setup::new(Root::Me).await;

        let found = logind(&setup)
            .session_of_process(Pid::new(PID_OF_OTHER_USER))
            .await
            .unwrap();

        assert!(found.is_none());
    }

    #[tokio::test(flavor = "local")]
    async fn a_process_of_no_user_has_no_session() {
        let setup = Setup::new(Root::Me).await;

        let found = logind(&setup)
            .session_of_process(Pid::new(u32::MAX))
            .await
            .unwrap();

        assert!(found.is_none());
    }

    #[tokio::test(flavor = "local")]
    async fn pid_0_has_no_session() {
        let setup = Setup::new(Root::Me).await;

        let found = logind(&setup)
            .session_of_process(Pid::new(0))
            .await
            .unwrap();

        assert!(found.is_none());
    }

    #[tokio::test(flavor = "local")]
    async fn a_client_reaches_the_systems_logind() {
        let connection = Connection::session().await.unwrap();

        let logind = Logind::new(&connection);

        assert_eq!(logind.name, NAME);
    }

    /// A client of the fake logind, on the test's client connection.
    fn logind(setup: &Setup) -> Logind {
        Logind::with_name(&setup.client, setup.logind.clone())
    }

    const C1: ObjectPath<'static> =
        ObjectPath::from_static_str_unchecked("/org/freedesktop/login1/session/c1");
    const C2: ObjectPath<'static> =
        ObjectPath::from_static_str_unchecked("/org/freedesktop/login1/session/c2");
}
