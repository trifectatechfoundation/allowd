//! The `org.freedesktop.PolicyKit1.Authority` interface.

use crate::{
    id::Uid,
    logind::Logind,
    rules::Verdict,
    subject::{Caller, Resolved},
};
use std::collections::HashMap;
use zbus::{
    Connection, ObjectPath, Str, Variant, message::Header, names::WellKnownName,
    object_server::SignalEmitter,
};
use zbus_polkit::policykit1::{
    ActionDescription, AuthorityFeatures, AuthorizationResult, CheckAuthorizationFlags, Error,
    Identity, ImplicitAuthorization, Subject, TemporaryAuthorization,
};

/// The authority, as polkit's clients see it.
pub struct Authority {
    /// The uid that is trusted as root.
    #[cfg(test)]
    root: Uid,
    /// The name that logind is reached at.
    #[cfg(test)]
    logind: zbus::names::BusName<'static>,
}

impl Authority {
    /// The authority of the system: it trusts uid 0 as root, and reaches logind at
    /// [`logind::NAME`](crate::logind::NAME).
    pub fn new() -> Self {
        Self {
            #[cfg(test)]
            root: Uid::new(0),
            #[cfg(test)]
            logind: crate::logind::NAME,
        }
    }

    /// An authority that trusts `root` as the uid of root, and reaches logind at `logind`.
    #[cfg(test)]
    pub fn for_tests(root: Uid, logind: zbus::names::BusName<'static>) -> Self {
        Self { root, logind }
    }
}

#[zbus::interface(name = "org.freedesktop.PolicyKit1.Authority")]
impl Authority {
    /// The actions that the authority knows of, with their descriptions in `locale`.
    #[zbus(out_args("action_descriptions"))]
    async fn enumerate_actions(&self, locale: &str) -> Vec<ActionDescription<'static>> {
        // TODO: Read the actions from polkit's policy files, rather than know of pkexec's alone,
        // and translate their descriptions into `locale`.
        let _ = locale;

        let auth_admin = ImplicitAuthorization::AdministratorAuthenticationRequired;
        let exec = ActionDescription {
            action_id: EXEC_ACTION_ID,
            description: EXEC_DESCRIPTION,
            message: EXEC_MESSAGE,
            vendor_name: VENDOR_NAME,
            vendor_url: VENDOR_URL,
            icon_name: Str::default(),
            implicit_any: auth_admin,
            implicit_inactive: auth_admin,
            implicit_active: auth_admin,
            annotations: HashMap::new(),
        };

        // An empty list would crash pkexec: libpolkit hands it over as `NULL`, which pkexec takes
        // for a failure, and then reads the error that it expects with one, which isn't there.
        vec![exec]
    }

    /// Checks whether `subject` is authorized for the action with the ID `action_id`.
    ///
    /// Root may check for any subject, and pass details. Anyone else may only check for a subject
    /// of its own user, and pass none; a process must still run as the uid passed with it.
    ///
    /// The rules decide whether the subject is authorized, or has to authenticate, which makes the
    /// check a challenge.
    //
    // In a 1-tuple, for zbus to send the result as one argument, a structure, as polkit declares
    // it, and libpolkit reads it: zbus sends a structure on its own as its fields.
    #[zbus(out_args("result"))]
    #[expect(
        clippy::too_many_arguments,
        reason = "polkit's interface fixes five of them, and zbus passes the header and connection"
    )]
    async fn check_authorization(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
        subject: Subject<'_>,
        action_id: &str,
        details: HashMap<&str, &str>,
        flags: CheckAuthorizationFlags,
        cancellation_id: &str,
    ) -> Result<(AuthorizationResult<'static>,), Error> {
        // Any action is checked alike, as the rules know of none.
        let _ = action_id;
        // Checks can't be cancelled, so the ID to cancel this one by goes unused.
        let _ = cancellation_id;

        let caller = Caller::of(connection, &header).await?;
        let subject = Resolved::of(connection, &self.logind(connection), &subject).await?;
        let has_details = !details.is_empty();
        if !self.may_check(&caller, &subject, has_details) {
            return Err(not_authorized(has_details));
        }

        let result = match Verdict::for_subject(subject.uid(), self.root(), flags) {
            Verdict::Authorized => AuthorizationResult {
                is_authorized: true,
                is_challenge: false,
                details: HashMap::new(),
            },
            // TODO: Authenticate the subject through an agent, rather than answer with a challenge.
            Verdict::AdministratorAuthentication => AuthorizationResult {
                is_authorized: false,
                is_challenge: true,
                details: result_details(&details),
            },
        };

        Ok((result,))
    }

    /// Cancels the caller's check with `cancellation_id`.
    async fn cancel_check_authorization(
        &self,
        #[zbus(header)] header: Header<'_>,
        cancellation_id: &str,
    ) -> Result<(), Error> {
        // TODO: Cancel checks, once they can wait for an authentication. Until then, each ends
        // before its call returns, and so there's none to cancel.
        let sender = header.sender().map(|sender| sender.as_str());

        Err(Error::Failed(
            format!(
                "No such cancellation_id `{cancellation_id}' for name {}",
                sender.unwrap_or_default()
            )
            .into(),
        ))
    }

    /// The temporary authorizations of `subject`.
    #[zbus(out_args("temporary_authorizations"))]
    async fn enumerate_temporary_authorizations(
        &self,
        subject: Subject<'_>,
    ) -> Vec<TemporaryAuthorization<'static>> {
        // TODO: Keep temporary authorizations.
        let _ = subject;

        Vec::new()
    }

    /// Revokes the temporary authorizations of `subject`.
    async fn revoke_temporary_authorizations(&self, subject: Subject<'_>) {
        let _ = subject;
    }

    /// Revokes the temporary authorization with the ID `id`.
    async fn revoke_temporary_authorization_by_id(&self, id: &str) {
        let _ = id;
    }

    /// Registers the caller's authentication agent, at `object_path`, for `subject`.
    async fn register_authentication_agent(
        &self,
        subject: Subject<'_>,
        locale: &str,
        object_path: &str,
    ) {
        // TODO: Register agents, and authenticate subjects through them.
        let _ = (subject, locale, object_path);
    }

    /// Same as `RegisterAuthenticationAgent`, with `options`.
    async fn register_authentication_agent_with_options(
        &self,
        subject: Subject<'_>,
        locale: &str,
        object_path: &str,
        options: HashMap<&str, Variant<'_>>,
    ) {
        let _ = (subject, locale, object_path, options);
    }

    /// Unregisters the caller's authentication agent at `object_path` for `subject`.
    async fn unregister_authentication_agent(&self, subject: Subject<'_>, object_path: &str) {
        // TODO: Unregister agents, once they can be registered.
        let _ = (subject, object_path);
    }

    /// Takes the word of polkit's helper that the user of an authentication agent authenticated
    /// as `identity` for the authentication with `cookie`.
    async fn authentication_agent_response(
        &self,
        cookie: &str,
        identity: Identity<'_>,
    ) -> Result<(), Error> {
        // TODO: Take the responses for authentications through agents. Until there are any, no
        // cookie is known.
        let _ = (cookie, identity);

        Err(no_session_for_cookie())
    }

    /// Same as `AuthenticationAgentResponse`, for an authentication through an agent of the user
    /// with `uid`.
    async fn authentication_agent_response2(
        &self,
        uid: u32,
        cookie: &str,
        identity: Identity<'_>,
    ) -> Result<(), Error> {
        let _ = (uid, cookie, identity);

        Err(no_session_for_cookie())
    }

    /// Same as `AuthenticationAgentResponse2`, with the agent's process as `subject`.
    async fn authentication_agent_response3(
        &self,
        cookie: &str,
        identity: Identity<'_>,
        subject: Subject<'_>,
    ) -> Result<(), Error> {
        let _ = (cookie, identity, subject);

        Err(no_session_for_cookie())
    }

    #[zbus(property)]
    fn backend_name(&self) -> &str {
        "allowd"
    }

    #[zbus(property)]
    fn backend_version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }

    #[zbus(property)]
    fn backend_features(&self) -> AuthorityFeatures {
        AuthorityFeatures::empty()
    }

    /// Emitted when the actions or the authorizations change.
    #[zbus(signal)]
    pub async fn changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
}

/// The object path that the authority is served at.
pub const PATH: ObjectPath<'static> =
    ObjectPath::from_static_str_unchecked("/org/freedesktop/PolicyKit1/Authority");

/// The well-known name that the authority owns on the system bus.
pub const NAME: WellKnownName<'static> =
    WellKnownName::from_static_str_unchecked("org.freedesktop.PolicyKit1");

impl Authority {
    /// Whether `caller` may check for `subject`, passing details if `has_details`.
    ///
    /// Root may check for any subject, and pass details. Anyone else may only check for a subject
    /// of its own user whose uid matches, as a process's uid is the caller's word, and pass no
    /// details, which could spoof the authentication dialog.
    fn may_check(&self, caller: &Caller, subject: &Resolved, has_details: bool) -> bool {
        caller.uid() == self.root()
            || (subject.uid() == caller.uid() && subject.uid_matches() && !has_details)
    }

    /// The uid that is trusted as root.
    #[cfg(not(test))]
    fn root(&self) -> Uid {
        Uid::new(0)
    }

    /// The uid that is trusted as root.
    #[cfg(test)]
    fn root(&self) -> Uid {
        self.root
    }

    /// A client of logind, on `connection`.
    #[cfg(not(test))]
    fn logind(&self, connection: &Connection) -> Logind {
        Logind::new(connection)
    }

    /// A client of logind, on `connection`.
    #[cfg(test)]
    fn logind(&self, connection: &Connection) -> Logind {
        Logind::with_name(connection, self.logind.clone())
    }
}

/// polkitd's error for a caller that may not check for a subject, passing details if `has_details`.
// polkitd's error:
// https://github.com/polkit-org/polkit/blob/128/src/polkitbackend/polkitbackendinteractiveauthority.c#L1125-L1140.
fn not_authorized(has_details: bool) -> Error {
    let message = if has_details {
        "Only trusted callers (e.g. uid 0 or an action owner) can use CheckAuthorization() and \
         pass details"
    } else {
        "Only trusted callers (e.g. uid 0 or an action owner) can use CheckAuthorization() for \
         subjects belonging to other identities"
    };

    Error::NotAuthorized(message.into())
}

/// The details of the result of a check with `details`, for a subject that has to authenticate as
/// an administrator, as polkitd returns them: the check's, and what the rules come to, as
/// `polkit.result`.
// polkitd's code:
// https://github.com/polkit-org/polkit/blob/128/src/polkitbackend/polkitbackendinteractiveauthority.c#L1444.
fn result_details(details: &HashMap<&str, &str>) -> HashMap<Str<'static>, Str<'static>> {
    let mut result: HashMap<_, _> = details
        .iter()
        .map(|(&key, &value)| (Str::from(key.to_owned()), Str::from(value.to_owned())))
        .collect();
    result.insert("polkit.result".into(), "auth_admin".into());

    result
}

/// polkitd's error for a response for an authentication with a cookie that it doesn't know.
fn no_session_for_cookie() -> Error {
    Error::Failed("No session for cookie".into())
}

/// The ID of pkexec's action, for running a program as another user.
const EXEC_ACTION_ID: Str<'static> = Str::from_static("org.freedesktop.policykit.exec");

/// The description of pkexec's action.
const EXEC_DESCRIPTION: Str<'static> = Str::from_static("Run a program as another user");

/// The message that authentication agents show for pkexec's action.
const EXEC_MESSAGE: Str<'static> =
    Str::from_static("Authentication is required to run a program as another user");

/// The vendor of pkexec's action, polkit.
const VENDOR_NAME: Str<'static> = Str::from_static("The polkit project");

/// The URL of the vendor of pkexec's action.
const VENDOR_URL: Str<'static> =
    Str::from_static("http://www.freedesktop.org/wiki/Software/polkit/");

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{Root, Setup, own_uid};
    use std::process;
    use zbus::{Message, names::UniqueName};

    #[tokio::test(flavor = "local")]
    async fn a_check_without_a_sender_fails() {
        let setup = Setup::new(Root::Me).await;
        let authority = Authority::for_tests(Uid::new(own_uid()), setup.logind.clone());
        // The bus sets the sender of each call that it passes on, so this one bypasses it.
        let call = Message::method_call(PATH, "CheckAuthorization")
            .build(&())
            .unwrap();
        // Root's process, which a caller taken for root would be authorized for.
        let subject = Subject::new_for_pid(process::id(), None, None).unwrap();

        let result = authority
            .check_authorization(
                call.header(),
                &setup.client,
                subject,
                "org.freedesktop.policykit.exec",
                HashMap::new(),
                CheckAuthorizationFlags::empty(),
                "",
            )
            .await;

        assert_eq!(result, Err(Error::Failed("The call has no sender".into())));
    }

    #[test]
    fn root_may_check_for_anyone() {
        // For another user's subject, which doesn't match, with details.
        assert!(authority().may_check(&caller(ROOT), &subject(UID, false), true));
    }

    #[test]
    fn a_user_may_check_for_itself() {
        assert!(authority().may_check(&caller(UID), &subject(UID, true), false));
    }

    #[test]
    fn a_user_may_not_check_with_details() {
        assert!(!authority().may_check(&caller(UID), &subject(UID, true), true));
    }

    #[test]
    fn a_user_may_not_check_for_a_subject_that_does_not_match() {
        assert!(!authority().may_check(&caller(UID), &subject(UID, false), false));
    }

    #[test]
    fn a_user_may_not_check_for_another_user() {
        // Root, whom a mix-up of the caller with the subject would let anyone check for.
        assert!(!authority().may_check(&caller(UID), &subject(ROOT, true), false));
    }

    /// An authority that trusts [`ROOT`] as root.
    fn authority() -> Authority {
        Authority::new()
    }

    /// A caller of the user with the given uid.
    fn caller(uid: Uid) -> Caller {
        Caller::new(uid, None, UniqueName::from_static_str_unchecked(":1.1"))
    }

    /// A subject of the user with the given uid, which matches if `uid_matches`.
    fn subject(uid: Uid, uid_matches: bool) -> Resolved {
        Resolved::new(uid, uid_matches, None, None)
    }

    /// The uid trusted as root.
    const ROOT: Uid = Uid::new(0);

    /// The uid of a user other than root.
    const UID: Uid = Uid::new(1000);
}
