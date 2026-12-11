//! The checks that can be cancelled: those made with a cancellation ID, by which the connection
//! that makes one can cancel it.

use futures_util::future::select;
use std::{
    pin::pin,
    sync::{Mutex, MutexGuard, PoisonError},
};
use tokio_util::sync::CancellationToken;
use zbus::names::UniqueName;
use zbus_polkit::policykit1::Error;

/// The checks in progress that can be cancelled, each by its sender and cancellation ID.
#[derive(Default)]
pub struct Cancellations {
    state: Mutex<State>,
}

impl Cancellations {
    /// Tracks a check that the connection with the unique name `sender` makes with the
    /// cancellation ID `id`, for [`Cancellations::cancel`] to cancel.
    ///
    /// Fails with polkitd's error if a check of `sender` with `id` is tracked already. The same ID
    /// of another sender is another ID.
    pub fn begin(&self, sender: &UniqueName<'_>, id: &str) -> Result<Tracked<'_>, Error> {
        // Under one lock, so that of two checks of a sender with an ID, one fails.
        let mut state = self.lock();
        if state.checks.iter().any(|check| check.is(sender, id)) {
            return Err(Error::CancellationIdNotUnique(
                format!("Given cancellation_id {id} is already in use for name {sender}").into(),
            ));
        }
        state.serial += 1;
        let serial = state.serial;
        let token = CancellationToken::new();
        state.checks.push(Check {
            serial,
            sender: sender.to_owned(),
            id: id.into(),
            token: token.clone(),
        });

        Ok(Tracked {
            cancellations: self,
            serial,
            token,
        })
    }

    /// Cancels the check that the connection with the unique name `sender` makes with the
    /// cancellation ID `id`.
    ///
    /// Fails with polkitd's error if no such check is tracked.
    // polkitd's error:
    // https://github.com/polkit-org/polkit/blob/128/src/polkitbackend/polkitbackendauthority.c#L890-L900.
    pub fn cancel(&self, sender: &UniqueName<'_>, id: &str) -> Result<(), Error> {
        let state = self.lock();
        let Some(check) = state.checks.iter().find(|check| check.is(sender, id)) else {
            return Err(Error::Failed(
                format!("No such cancellation_id `{id}' for name {sender}").into(),
            ));
        };
        check.token.cancel();

        Ok(())
    }

    /// Ends the tracking of the check with `serial`, and returns whether it was cancelled.
    fn end(&self, serial: u64) -> bool {
        let mut state = self.lock();
        // A check is tracked until it ends, and ends once. Were it not tracked, it would count as
        // cancelled, which fails it.
        let Some(index) = state.checks.iter().position(|check| check.serial == serial) else {
            return true;
        };

        state.checks.swap_remove(index).token.is_cancelled()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // Nothing panics while it's locked, so a panic can't have left it half-changed.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A check that can be cancelled, tracked until it has run (see [`Tracked::run`]), or is dropped.
pub struct Tracked<'a> {
    cancellations: &'a Cancellations,
    serial: u64,
    /// Cancelled as the check is.
    token: CancellationToken,
}

impl Tracked<'_> {
    /// Runs the check, `check`, unless it's cancelled, and then ends its tracking.
    ///
    /// Gives the check's output, or `None` if the check was cancelled before its tracking ended,
    /// even if it had its output by then: a check cancelled while it waits is dropped, and the
    /// output of one cancelled as it finishes is thrown away. A cancellation after the tracking
    /// ends fails, as for a check that isn't tracked.
    pub async fn run<F>(self, check: F) -> Option<F::Output>
    where
        F: Future,
    {
        // The cancellation wins a tie, as `select` polls it first, so that a cancelled check takes
        // no further step, such as asking its agent. Both are dropped before the tracking ends.
        let checked = {
            let cancellation = pin!(async {
                self.token.cancelled().await;

                None
            });
            let check = pin!(async { Some(check.await) });

            select(cancellation, check).await.factor_first().0
        };
        // Under the lock that cancellations take, so that a cancellation either comes before this,
        // and the check counts as cancelled, whatever it came to, or after, and fails.
        let cancelled = self.end();

        checked.filter(|_| !cancelled)
    }

    /// Ends the check's tracking, and returns whether it was cancelled before then. A cancellation
    /// after that fails, as for a check that isn't tracked.
    fn end(self) -> bool {
        // Ended here, under the lock that reads whether it was cancelled. Dropped then, it finds
        // its tracking ended, as no other check has its serial.
        self.cancellations.end(self.serial)
    }
}

impl Drop for Tracked<'_> {
    fn drop(&mut self) {
        let _ = self.cancellations.end(self.serial);
    }
}

/// The checks that are tracked, and the serial of the latest.
#[derive(Default)]
struct State {
    checks: Vec<Check>,
    serial: u64,
}

/// A check that is tracked.
struct Check {
    /// Tells it apart from any other, even a later one of its sender with its ID.
    serial: u64,
    /// The unique name of the connection that makes it.
    sender: UniqueName<'static>,
    /// Its cancellation ID.
    id: Box<str>,
    /// Cancelled as the check is.
    token: CancellationToken,
}

impl Check {
    /// Whether it's the check that the connection with the unique name `sender` makes with the
    /// cancellation ID `id`.
    fn is(&self, sender: &UniqueName<'_>, id: &str) -> bool {
        self.sender == *sender && *self.id == *id
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;
    use std::{
        future::{pending, poll_fn, ready},
        task::Poll,
    };

    #[test]
    fn an_id_is_unique_for_its_sender_while_tracked() {
        let cancellations = Cancellations::default();
        let tracked = cancellations.begin(&SENDER, ID).unwrap();

        let again = cancellations.begin(&SENDER, ID);

        let message = format!("Given cancellation_id {ID} is already in use for name {SENDER}");
        let in_use = Error::CancellationIdNotUnique(message.into());
        assert_eq!(again.err(), Some(in_use));
        // The same ID of another sender is another ID, and so is another ID of the sender.
        let _other_sender = cancellations.begin(&OTHER_SENDER, ID).unwrap();
        let _other_id = cancellations.begin(&SENDER, OTHER_ID).unwrap();
        // The check refused left the first one tracked.
        cancellations.cancel(&SENDER, ID).unwrap();
        assert!(tracked.end());
    }

    #[test]
    fn an_id_is_free_again_once_its_check_ends() {
        let cancellations = Cancellations::default();

        // Whether the check is dropped, or ended.
        let _ = cancellations.begin(&SENDER, ID).unwrap();
        let tracked = cancellations.begin(&SENDER, ID).unwrap();
        assert!(!tracked.end());

        let tracked = cancellations.begin(&SENDER, ID).unwrap();
        cancellations.cancel(&SENDER, ID).unwrap();
        assert!(tracked.end());
        assert!(cancellations.begin(&SENDER, ID).is_ok());
    }

    #[test]
    fn a_check_that_ended_cannot_be_cancelled() {
        let cancellations = Cancellations::default();
        // Whether it was cancelled or not, and whether it ended or was dropped.
        let _ = cancellations.begin(&SENDER, ID).unwrap();
        let tracked = cancellations.begin(&SENDER, OTHER_ID).unwrap();
        cancellations.cancel(&SENDER, OTHER_ID).unwrap();
        assert!(tracked.end());

        for id in [ID, OTHER_ID] {
            let result = cancellations.cancel(&SENDER, id);

            assert_eq!(result, Err(no_such(id, &SENDER)), "{id}");
        }
    }

    #[test]
    fn only_the_senders_own_check_is_cancelled() {
        let cancellations = Cancellations::default();
        let tracked = cancellations.begin(&SENDER, ID).unwrap();

        let by_another_sender = cancellations.cancel(&OTHER_SENDER, ID);
        let by_another_id = cancellations.cancel(&SENDER, OTHER_ID);

        assert_eq!(by_another_sender, Err(no_such(ID, &OTHER_SENDER)));
        assert_eq!(by_another_id, Err(no_such(OTHER_ID, &SENDER)));
        assert!(!tracked.end());
    }

    #[test]
    fn a_cancellation_leaves_the_other_checks_alone() {
        let cancellations = Cancellations::default();
        // Another check of the sender, and the same ID of another sender, on either side.
        let before = cancellations.begin(&SENDER, OTHER_ID).unwrap();
        let tracked = cancellations.begin(&SENDER, ID).unwrap();
        let after = cancellations.begin(&OTHER_SENDER, ID).unwrap();
        {
            let mut cancelled = pin!(tracked.token.cancelled());
            let mut before_cancelled = pin!(before.token.cancelled());
            let mut after_cancelled = pin!(after.token.cancelled());
            assert!(cancelled.as_mut().now_or_never().is_none());
            assert!(before_cancelled.as_mut().now_or_never().is_none());
            assert!(after_cancelled.as_mut().now_or_never().is_none());

            cancellations.cancel(&SENDER, ID).unwrap();

            assert!(cancelled.as_mut().now_or_never().is_some());
            assert!(before_cancelled.as_mut().now_or_never().is_none());
            assert!(after_cancelled.as_mut().now_or_never().is_none());
        }
        assert!(tracked.end());
        assert!(!before.end());
        assert!(!after.end());
    }

    #[test]
    fn a_check_can_be_cancelled_again_until_it_ends() {
        let cancellations = Cancellations::default();
        let tracked = cancellations.begin(&SENDER, ID).unwrap();

        // Cancelling it again changes nothing.
        cancellations.cancel(&SENDER, ID).unwrap();
        cancellations.cancel(&SENDER, ID).unwrap();

        assert!(tracked.end());
    }

    #[test]
    fn a_check_cancelled_before_it_waits_is_cancelled_at_once() {
        let cancellations = Cancellations::default();
        let tracked = cancellations.begin(&SENDER, ID).unwrap();

        cancellations.cancel(&SENDER, ID).unwrap();

        let mut cancelled = pin!(tracked.token.cancelled());
        assert!(cancelled.as_mut().now_or_never().is_some());
    }

    #[test]
    fn a_check_that_is_not_cancelled_comes_to_its_result() {
        let cancellations = Cancellations::default();
        let tracked = cancellations.begin(&SENDER, ID).unwrap();

        let mut run = pin!(tracked.run(ready(1)));

        assert_eq!(run.as_mut().now_or_never(), Some(Some(1)));
        assert!(cancellations.begin(&SENDER, ID).is_ok());
    }

    #[test]
    fn a_check_cancelled_as_it_waits_comes_to_nothing() {
        let cancellations = Cancellations::default();
        let tracked = cancellations.begin(&SENDER, ID).unwrap();
        let mut run = pin!(tracked.run(pending::<u32>()));
        assert!(run.as_mut().now_or_never().is_none());

        cancellations.cancel(&SENDER, ID).unwrap();

        assert_eq!(run.as_mut().now_or_never(), Some(None));
        assert!(cancellations.begin(&SENDER, ID).is_ok());
    }

    #[test]
    fn a_check_cancelled_as_it_comes_to_its_result_comes_to_nothing() {
        let cancellations = Cancellations::default();
        let tracked = cancellations.begin(&SENDER, ID).unwrap();
        // Cancelled in the poll that it's done in, after its cancellation was polled.
        let check = poll_fn(|_| {
            cancellations.cancel(&SENDER, ID).unwrap();

            Poll::Ready(1)
        });

        let mut run = pin!(tracked.run(check));

        assert_eq!(run.as_mut().now_or_never(), Some(None));
    }

    #[test]
    fn a_cancelled_check_takes_no_further_step() {
        let cancellations = Cancellations::default();
        let tracked = cancellations.begin(&SENDER, ID).unwrap();
        // One that would be done in its next step.
        let mut steps = 0;
        let check = poll_fn(|_| {
            steps += 1;

            Poll::Ready(1)
        });
        cancellations.cancel(&SENDER, ID).unwrap();

        let result = {
            let mut run = pin!(tracked.run(check));

            run.as_mut().now_or_never()
        };

        assert_eq!(result, Some(None));
        assert_eq!(steps, 0);
    }

    /// [polkitd's error] for a cancellation ID that `sender` has no check under.
    ///
    /// [polkitd's error]: https://github.com/polkit-org/polkit/blob/128/src/polkitbackend/polkitbackendauthority.c#L890-L900
    fn no_such(id: &str, sender: &UniqueName<'_>) -> Error {
        Error::Failed(format!("No such cancellation_id `{id}' for name {sender}").into())
    }

    /// The unique name of the sender of the checks.
    const SENDER: UniqueName<'static> = UniqueName::from_static_str_unchecked(":1.42");

    /// The unique name of another sender.
    const OTHER_SENDER: UniqueName<'static> = UniqueName::from_static_str_unchecked(":1.43");

    /// The cancellation ID of the checks.
    const ID: &str = "cancel-me";

    /// Another cancellation ID.
    const OTHER_ID: &str = "cancel-me-too";
}
