//! The `org.freedesktop.PolicyKit1.Authority` interface.

use std::collections::HashMap;
use zbus::{
    ObjectPath, Str, Variant, message::Header, names::WellKnownName, object_server::SignalEmitter,
};
use zbus_polkit::policykit1::{
    ActionDescription, AuthorityFeatures, AuthorizationResult, CheckAuthorizationFlags, Error,
    Identity, ImplicitAuthorization, Subject, TemporaryAuthorization,
};

/// The authority, as polkit's clients see it.
pub struct Authority;

#[zbus::interface(name = "org.freedesktop.PolicyKit1.Authority")]
impl Authority {
    /// The actions that the authority knows of: polkit's own `org.freedesktop.policykit.exec`,
    /// for running a program as another user, which takes an administrator's authentication.
    /// Their descriptions are in English, whatever the locale.
    #[zbus(out_args("action_descriptions"))]
    async fn enumerate_actions(&self, locale: &str) -> Vec<ActionDescription<'static>> {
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

        // Never empty: libpolkit gives pkexec an empty list as `NULL`, which pkexec takes for a
        // failure, and then crashes on reading the error that it expects with it.
        vec![exec]
    }

    /// Checks whether `subject` is authorized for the action with the ID `action_id`: no subject
    /// is, for any action.
    //
    // In a 1-tuple, for zbus to send the result as one argument, a structure, as polkit declares
    // it, and libpolkit reads it: zbus sends a structure on its own as its fields.
    #[zbus(out_args("result"))]
    async fn check_authorization(
        &self,
        subject: Subject<'_>,
        action_id: &str,
        details: HashMap<&str, &str>,
        flags: CheckAuthorizationFlags,
        cancellation_id: &str,
    ) -> (AuthorizationResult<'static>,) {
        let _ = (subject, action_id, details, flags, cancellation_id);

        let result = AuthorizationResult {
            is_authorized: false,
            is_challenge: false,
            details: HashMap::new(),
        };

        (result,)
    }

    /// Cancels the caller's check with `cancellation_id`: fails, as each check ends before its
    /// call returns, and so has none to be cancelled by.
    async fn cancel_check_authorization(
        &self,
        #[zbus(header)] header: Header<'_>,
        cancellation_id: &str,
    ) -> Result<(), Error> {
        let sender = header.sender().map(|sender| sender.as_str());

        Err(Error::Failed(
            format!(
                "No such cancellation_id `{cancellation_id}' for name {}",
                sender.unwrap_or_default()
            )
            .into(),
        ))
    }

    /// The temporary authorizations that apply to the subject: none are kept.
    #[zbus(out_args("temporary_authorizations"))]
    async fn enumerate_temporary_authorizations(
        &self,
        subject: Subject<'_>,
    ) -> Vec<TemporaryAuthorization<'static>> {
        let _ = subject;

        Vec::new()
    }

    /// Revokes the temporary authorizations of the subject: none are kept.
    async fn revoke_temporary_authorizations(&self, subject: Subject<'_>) {
        let _ = subject;
    }

    /// Revokes the temporary authorization of the ID: none are kept.
    async fn revoke_temporary_authorization_by_id(&self, id: &str) {
        let _ = id;
    }

    /// Registers the caller's authentication agent, at `object_path`, for `subject`: any
    /// registration is accepted, and no agent is ever asked to authenticate anyone.
    async fn register_authentication_agent(
        &self,
        subject: Subject<'_>,
        locale: &str,
        object_path: &str,
    ) {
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

    /// Unregisters the caller's authentication agent at `object_path` for `subject`: any
    /// unregistration is accepted, as any registration is.
    async fn unregister_authentication_agent(&self, subject: Subject<'_>, object_path: &str) {
        let _ = (subject, object_path);
    }

    /// Takes the word of polkit's helper that the user of an authentication agent authenticated
    /// as `identity` for the authentication with `cookie`: fails, as no agent is asked to
    /// authenticate anyone, so no cookie is known.
    async fn authentication_agent_response(
        &self,
        cookie: &str,
        identity: Identity<'_>,
    ) -> Result<(), Error> {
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
