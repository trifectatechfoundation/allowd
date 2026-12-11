//! Tests of the cancellation of checks: `CancelCheckAuthorization`, and the cancellation IDs that
//! checks are made with, which belong to the connection that makes them.
//!
//! As in the tests of authentication, the test process plays every part, so a check that its
//! agent keeps waiting stays under way until the test cancels it.

use super::{
    Root, Setup,
    authentication::{
        self, ACTION_ID, AGENT, FLAGS, NO_SESSION, TestAgent, authorized, challenge, failed,
        respond, response, unauthorized,
    },
    bus_name_subject, calls, next_now, own_process, own_session, own_uid, while_checking,
};
use futures_util::StreamExt;
use std::{collections::HashMap, pin::pin};
use zbus::{message, names::UniqueName};
use zbus_polkit::policykit1::{
    AuthorityProxy, AuthorizationResult, CheckAuthorizationFlags, Error, Identity, Subject,
};

#[tokio::test(flavor = "local")]
async fn a_check_is_cancelled() {
    let setup = Setup::new(Root::Me).await;
    let agent = TestAgent::register(&setup, &setup.client, AGENT, &own_session(), waiting()).await;
    let mut cancellations = pin!(calls(&setup.client, "CancelAuthentication").await);
    let proxy = setup.proxy().await;
    let mut check = pin!(check(&proxy, ID));
    while_checking(check.as_mut(), agent.asked(1)).await;

    proxy.cancel_check_authorization(ID).await.unwrap();

    assert_eq!(check.await, Err(cancelled()));
    // Sent before the check's reply, to the agent's connection, which is the checker's, so it's
    // there already. For the request's cookie, and expecting no answer, as to an agent that
    // unregisters.
    let cancellation = next_now(cancellations.as_mut())
        .expect("the agent wasn't asked to cancel before the check's reply")
        .unwrap();
    assert_eq!(cancellation.header().path(), Some(&AGENT));
    let body = cancellation.body();
    assert_eq!(
        agent.requests()[0].cookie,
        body.deserialize::<&str>().unwrap()
    );
    let flags = cancellation.primary_header().flags();
    assert!(
        flags.contains(message::Flags::NO_REPLY_EXPECTED),
        "{flags:?}"
    );
}

#[tokio::test(flavor = "local")]
async fn a_cancellation_id_is_unique_while_in_use() {
    let setup = Setup::new(Root::Me).await;
    let agent = TestAgent::register(&setup, &setup.client, AGENT, &own_session(), waiting()).await;
    let proxy = setup.proxy().await;
    let mut check = pin!(check(&proxy, ID));
    while_checking(check.as_mut(), agent.asked(1)).await;

    // Before anything else is looked at, such as this subject, which has gone.
    let again = check_with(&proxy, &gone(), CheckAuthorizationFlags::empty(), ID).await;

    assert_eq!(again, Err(in_use(ID, client_name(&setup))));
    // Another ID of the connection is another, and so is the same ID of another connection.
    assert_eq!(check_at_once(&proxy, OTHER_ID).await, Ok(challenge()));
    let other = setup.proxy_on(&setup.connect().await).await;
    assert_eq!(check_at_once(&other, ID).await, Ok(challenge()));
    // The check that has it can still be cancelled by it.
    proxy.cancel_check_authorization(ID).await.unwrap();
    assert_eq!(check.await, Err(cancelled()));
}

#[tokio::test(flavor = "local")]
async fn a_cancellation_id_is_free_again_after_cancelling() {
    let setup = Setup::new(Root::Me).await;
    // An agent that never answers the first request, not even once it's asked to cancel it, and
    // authenticates the next.
    let mut replies = waiting();
    replies.push(respond(authentication::Method::Response2));
    let agent = TestAgent::register_deaf(&setup, AGENT, &own_session(), replies).await;
    let proxy = setup.proxy().await;
    let mut first = pin!(check(&proxy, ID));
    while_checking(first.as_mut(), agent.asked(1)).await;

    proxy.cancel_check_authorization(ID).await.unwrap();

    assert_eq!(first.await, Err(cancelled()));
    // Another check takes the ID, and isn't cancelled by the first one's cancellation.
    assert_eq!(check(&proxy, ID).await, Ok(authorized()));
    assert_eq!(agent.requests().len(), 2);
}

#[tokio::test(flavor = "local")]
async fn a_response_does_not_save_a_cancelled_check() {
    let setup = Setup::new(Root::Me).await;
    // An agent that ignores the cancellation, and succeeds after a response that is accepted, once
    // the test releases it.
    let replies = vec![authentication::Reply {
        responses: vec![response(authentication::Method::Response2)],
        answer: authentication::Answer::DoneOnRelease,
    }];
    let agent = TestAgent::register_deaf(&setup, AGENT, &own_session(), replies).await;
    let proxy = setup.proxy().await;
    let mut check = pin!(check(&proxy, ID));
    while_checking(check.as_mut(), agent.responded(1)).await;

    proxy.cancel_check_authorization(ID).await.unwrap();

    assert_eq!(check.await, Err(cancelled()));
    assert_eq!(agent.responses(), [Ok(())]);
    // Its authentication takes no more responses.
    let cookie = agent.requests()[0].cookie.clone();
    let late = proxy
        .authentication_agent_response2(own_uid(), &cookie, &Identity::new_for_unix_user(0))
        .await
        .map_err(Error::from);
    assert_eq!(late, Err(failed(NO_SESSION)));
    agent.release();
}

#[tokio::test(flavor = "local")]
async fn a_check_is_cancelled_before_its_agent_is_asked() {
    let setup = Setup::new(Root::Me).await;
    // A fallback agent of the test's process, after which the check looks the process's session
    // up, during which the test cancels the check.
    let replies = vec![respond(authentication::Method::Response2)];
    let agent = TestAgent::register_fallback(&setup, AGENT, &own_process(), replies).await;
    let mut cancellations = pin!(calls(&setup.client, "CancelAuthentication").await);
    let proxy = setup.proxy().await;
    // Whatever comes of it: the check fails with `Cancelled` only if the cancellation succeeded.
    let canceller = setup.proxy_on(&setup.client).await;
    setup.logind_stall.arm(async move {
        let _ = canceller.cancel_check_authorization(ID).await;
    });

    let result = check(&proxy, ID).await;

    assert_eq!(result, Err(cancelled()));
    assert!(agent.requests().is_empty());
    // Nor does the agent get a cancellation for a request that it never got.
    assert!(next_now(cancellations.as_mut()).is_none());
}

#[tokio::test(flavor = "local")]
async fn a_cancellation_id_is_free_again_once_its_check_ends() {
    let setup = Setup::new(Root::Me).await;
    let proxy = setup.proxy().await;
    let name = client_name(&setup);
    let gone_error = failed(&format!("Process with PID {} not found", u32::MAX));

    // Once a check with it has a result, and once one has failed, it's taken again, and nothing
    // can be cancelled by it in between.
    assert_eq!(check_at_once(&proxy, ID).await, Ok(challenge()));
    assert_eq!(cancel(&proxy, ID).await, Err(no_such(ID, name)));
    let empty = CheckAuthorizationFlags::empty();
    assert_eq!(
        check_with(&proxy, &gone(), empty, ID).await,
        Err(gone_error)
    );
    assert_eq!(cancel(&proxy, ID).await, Err(no_such(ID, name)));
    assert_eq!(check_at_once(&proxy, ID).await, Ok(challenge()));
}

#[tokio::test(flavor = "local")]
async fn cancelling_nothing_fails() {
    let setup = Setup::new(Root::Me).await;
    let agent = TestAgent::register(&setup, &setup.client, AGENT, &own_session(), waiting()).await;
    let proxy = setup.proxy().await;
    let name = client_name(&setup);

    let result = cancel(&proxy, ID).await;

    assert_eq!(result, Err(no_such(ID, name)));
    // Nor does cancelling another connection's check with the ID, while it's under way.
    let other = setup.proxy_on(&setup.connect().await).await;
    let mut check = pin!(check(&other, ID));
    while_checking(check.as_mut(), agent.asked(1)).await;
    assert_eq!(cancel(&proxy, ID).await, Err(no_such(ID, name)));
    other.cancel_check_authorization(ID).await.unwrap();
    assert_eq!(check.await, Err(cancelled()));
}

#[tokio::test(flavor = "local")]
async fn an_empty_cancellation_id_is_no_cancellation_id() {
    let setup = Setup::new(Root::Me).await;
    let replies = vec![authentication::Reply {
        responses: Vec::new(),
        answer: authentication::Answer::DoneOnRelease,
    }];
    let agent = TestAgent::register(&setup, &setup.client, AGENT, &own_session(), replies).await;
    let proxy = setup.proxy().await;
    let mut first = pin!(check(&proxy, ""));
    while_checking(first.as_mut(), agent.asked(1)).await;

    let second = check_at_once(&proxy, "").await;
    let cancelled = cancel(&proxy, "").await;

    assert_eq!(second, Ok(challenge()));
    assert_eq!(cancelled, Err(no_such("", client_name(&setup))));
    // The first check goes on, until the agent answers.
    agent.release();
    assert_eq!(first.await, Ok(unauthorized()));
}

#[tokio::test(flavor = "local")]
async fn a_check_is_cancelled_as_its_caller_leaves() {
    let setup = Setup::new(Root::Me).await;
    let caller = setup.connect().await;
    // On a connection of its own, which stays, as a desktop's agent does.
    let agent = TestAgent::register(&setup, &setup.client, AGENT, &own_session(), waiting()).await;
    let mut cancellations = pin!(calls(&setup.client, "CancelAuthentication").await);
    let proxy = setup.proxy_on(&caller).await;
    {
        // Without an ID, as pkexec checks.
        let mut check = pin!(check(&proxy, ""));
        while_checking(check.as_mut(), agent.asked(1)).await;
    }

    caller.close().await.unwrap();

    let cancellation = cancellations.next().await.unwrap().unwrap();
    assert_eq!(cancellation.header().path(), Some(&AGENT));
    assert_eq!(
        agent.requests()[0].cookie,
        cancellation.body().deserialize::<&str>().unwrap()
    );
}

#[tokio::test(flavor = "local")]
async fn a_check_is_cancelled_as_its_subject_leaves() {
    let setup = Setup::new(Root::Me).await;
    let leaving = setup.connect().await;
    let subject = bus_name_subject(&leaving);
    let agent_connection = setup.connect().await;
    let agent =
        TestAgent::register(&setup, &agent_connection, AGENT, &own_session(), waiting()).await;
    let mut cancellations = pin!(calls(&agent_connection, "CancelAuthentication").await);
    let proxy = setup.proxy().await;
    let mut check = pin!(check_with(&proxy, &subject, FLAGS, ""));
    while_checking(check.as_mut(), agent.asked(1)).await;

    leaving.close().await.unwrap();

    // Rather than authorized, should the agent's user authenticate after all.
    assert_eq!(check.await, Err(cancelled()));
    // On the agent's connection, which needn't have read it by the time that the reply is in.
    let cancellation = cancellations.next().await.unwrap().unwrap();
    assert_eq!(
        agent.requests()[0].cookie,
        cancellation.body().deserialize::<&str>().unwrap()
    );
}

/// The replies of an agent that keeps its request waiting: until the authority cancels it, or its
/// connection closes.
fn waiting() -> Vec<authentication::Reply> {
    vec![authentication::Reply {
        responses: Vec::new(),
        answer: authentication::Answer::Never,
    }]
}

/// Checks whether the test's process is authorized for [`ACTION_ID`], with [`FLAGS`], through
/// `proxy`, with `cancellation_id`.
async fn check(
    proxy: &AuthorityProxy<'_>,
    cancellation_id: &str,
) -> Result<AuthorizationResult<'static>, Error> {
    check_with(proxy, &own_process(), FLAGS, cancellation_id).await
}

/// Same as [`check`], without user interaction, so that the check ends at once, in a challenge.
async fn check_at_once(
    proxy: &AuthorityProxy<'_>,
    cancellation_id: &str,
) -> Result<AuthorizationResult<'static>, Error> {
    let flags = CheckAuthorizationFlags::ALWAYS_CHECK;

    check_with(proxy, &own_process(), flags, cancellation_id).await
}

/// Checks whether `subject` is authorized for [`ACTION_ID`], without details and with `flags`,
/// through `proxy`, with `cancellation_id`.
async fn check_with(
    proxy: &AuthorityProxy<'_>,
    subject: &Subject<'_>,
    flags: CheckAuthorizationFlags,
    cancellation_id: &str,
) -> Result<AuthorizationResult<'static>, Error> {
    proxy
        .check_authorization(subject, ACTION_ID, &HashMap::new(), flags, cancellation_id)
        .await
        .map_err(Error::from)
}

/// Cancels the check with `cancellation_id` through `proxy`.
async fn cancel(proxy: &AuthorityProxy<'_>, cancellation_id: &str) -> Result<(), Error> {
    proxy
        .cancel_check_authorization(cancellation_id)
        .await
        .map_err(Error::from)
}

/// The unique name of the setup's client.
fn client_name(setup: &Setup) -> &UniqueName<'static> {
    setup.client.unique_name().unwrap()
}

/// A `unix-process` subject for a process that has gone, which fails to resolve.
fn gone() -> Subject<'static> {
    Subject::new_for_pid(u32::MAX, Some(1), Some(own_uid().cast_signed())).unwrap()
}

/// The error of a check that was cancelled.
fn cancelled() -> Error {
    Error::Cancelled("The authorization check was cancelled".into())
}

/// [polkitd's error] for a check whose cancellation ID its sender uses for another check.
///
/// [polkitd's error]: https://github.com/polkit-org/polkit/blob/128/src/polkitbackend/polkitbackendauthority.c#L830-L843
fn in_use(id: &str, sender: &UniqueName<'_>) -> Error {
    let message = format!("Given cancellation_id {id} is already in use for name {sender}");

    Error::CancellationIdNotUnique(message.into())
}

/// [polkitd's error] for a cancellation ID that its sender has no check under.
///
/// [polkitd's error]: https://github.com/polkit-org/polkit/blob/128/src/polkitbackend/polkitbackendauthority.c#L890-L900
fn no_such(id: &str, sender: &UniqueName<'_>) -> Error {
    Error::Failed(format!("No such cancellation_id `{id}' for name {sender}").into())
}

/// The cancellation ID that the tests check with.
const ID: &str = "cancel-me";

/// Another cancellation ID.
const OTHER_ID: &str = "cancel-me-too";
