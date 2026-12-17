//! Tests of the methods that allowd only stubs for now: checks, their cancellation, and
//! authentication agents.

use super::Setup;
use std::{collections::HashMap, process};
use zbus::{ObjectPath, Variant};
use zbus_polkit::policykit1::{CheckAuthorizationFlags, Error, Identity, Subject};

#[tokio::test(flavor = "local")]
async fn no_subject_is_authorized() {
    let setup = Setup::new().await;
    let proxy = setup.proxy().await;
    let subject = Subject::new_for_pid(process::id(), None, None).unwrap();
    let details = HashMap::new();

    for flags in [
        CheckAuthorizationFlags::empty(),
        CheckAuthorizationFlags::ALLOW_USER_INTERACTION,
    ] {
        let result = proxy
            .check_authorization(
                &subject,
                "org.freedesktop.policykit.exec",
                &details,
                flags,
                "",
            )
            .await
            .unwrap();

        assert!(!result.is_authorized, "{flags:?}");
        assert!(!result.is_challenge, "{flags:?}");
        assert!(result.details.is_empty(), "{flags:?}");
    }
}

#[tokio::test(flavor = "local")]
async fn no_check_can_be_cancelled() {
    let setup = Setup::new().await;

    let result = setup
        .proxy()
        .await
        .cancel_check_authorization("cancel-me")
        .await
        .map_err(Error::from);

    let name = setup.client.unique_name().unwrap();
    let message = format!("No such cancellation_id `cancel-me' for name {name}");
    assert_eq!(result, Err(Error::Failed(message.into())));
}

#[tokio::test(flavor = "local")]
async fn agents_register_and_unregister() {
    let setup = Setup::new().await;
    let proxy = setup.proxy().await;
    let subject = Subject::new_for_pid(process::id(), None, None).unwrap();
    let options = HashMap::from([("fallback", Variant::from(true))]);

    proxy
        .register_authentication_agent(&subject, "", AGENT_PATH.as_str())
        .await
        .unwrap();
    proxy
        .register_authentication_agent_with_options(&subject, "", AGENT_PATH.as_str(), &options)
        .await
        .unwrap();
    proxy
        .unregister_authentication_agent(&subject, AGENT_PATH.as_str())
        .await
        .unwrap();
}

#[tokio::test(flavor = "local")]
async fn no_response_has_a_known_cookie() {
    let setup = Setup::new().await;
    let proxy = setup.proxy().await;
    let root = Identity::new_for_unix_user(0);
    let subject = Subject::new_for_pid(process::id(), None, None).unwrap();

    let results = [
        proxy.authentication_agent_response("cookie", &root).await,
        proxy
            .authentication_agent_response2(0, "cookie", &root)
            .await,
        proxy
            .authentication_agent_response3("cookie", &root, &subject)
            .await,
    ];

    for result in results {
        let unknown = Error::Failed("No session for cookie".into());
        assert_eq!(result.map_err(Error::from), Err(unknown));
    }
}

/// The path of the agents that the tests register, which nothing serves.
const AGENT_PATH: ObjectPath<'static> =
    ObjectPath::from_static_str_unchecked("/org/freedesktop/PolicyKit1/AuthenticationAgent");
