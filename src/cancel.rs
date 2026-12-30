//! Cooperative cancellation and pause controls.
//!
//! [`ControlToken`] is a cloneable handle backed by a Tokio watch channel.
//! Clones share one state, and waiting tasks observe the latest state.
//!
//! # Concurrency
//!
//! State transitions are serialized by the watch channel:
//!
//! - `pause` changes `Running` to `Paused`.
//! - `resume` changes `Paused` to `Running`.
//! - `cancel` changes any state to `Cancelled`.
//! - `Cancelled` is terminal, so later `pause` or `resume` calls do nothing.
//!
//! If calls race, their effects are ordered by the channel's internal lock.
//! Once `cancel` returns, the state cannot leave `Cancelled`. Every call
//! notifies all subscribers, including idempotent calls. Waiters observe the
//! latest state, so multiple transitions that occur before a waiter polls may
//! be coalesced.

use std::fmt;

use tokio::sync::watch;

use crate::error::{DownloadError, DownloadErrorKind};

/// Stable reason code used for cancellation errors.
pub const OPERATION_CANCELLED: &str = "operation_cancelled";

/// Current cooperative control state for a download operation.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ControlState {
    /// Work may proceed.
    #[default]
    Running,
    /// Work must wait until the state changes.
    Paused,
    /// Work must stop. This state is terminal.
    Cancelled,
}

/// Cloneable cooperative control handle.
///
/// Clones share one state. See the [module documentation](self) for state
/// transition and notification semantics.
#[derive(Clone)]
pub struct ControlToken {
    state: watch::Sender<ControlState>,
}

impl ControlToken {
    /// Creates a token in the [`ControlState::Running`] state.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: watch::Sender::new(ControlState::Running),
        }
    }

    /// Returns the current state.
    #[must_use]
    pub fn state(&self) -> ControlState {
        *self.state.borrow()
    }

    /// Returns `true` when the state is [`ControlState::Running`].
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.state() == ControlState::Running
    }

    /// Returns `true` when the state is [`ControlState::Paused`].
    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.state() == ControlState::Paused
    }

    /// Returns `true` when the state is [`ControlState::Cancelled`].
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.state() == ControlState::Cancelled
    }

    /// Pauses running work.
    ///
    /// Returns `true` if this call changed the state. A paused or cancelled
    /// token is unchanged. Every call notifies all subscribers.
    pub fn pause(&self) -> bool {
        let mut changed = false;
        self.state.send_modify(|state| {
            if *state == ControlState::Running {
                *state = ControlState::Paused;
                changed = true;
            }
        });
        changed
    }

    /// Resumes paused work.
    ///
    /// Returns `true` if this call changed the state. A running or cancelled
    /// token is unchanged. Every call notifies all subscribers.
    pub fn resume(&self) -> bool {
        let mut changed = false;
        self.state.send_modify(|state| {
            if *state == ControlState::Paused {
                *state = ControlState::Running;
                changed = true;
            }
        });
        changed
    }

    /// Cancels the operation permanently.
    ///
    /// Returns `true` if this call changed the state. Cancellation overrides
    /// every other state and cannot be undone. Every call notifies all
    /// subscribers.
    pub fn cancel(&self) -> bool {
        let mut changed = false;
        self.state.send_modify(|state| {
            if *state != ControlState::Cancelled {
                *state = ControlState::Cancelled;
                changed = true;
            }
        });
        changed
    }

    /// Subscribes to state changes.
    ///
    /// The receiver exposes the current state immediately. It wakes after
    /// every state operation, although multiple transitions may be coalesced
    /// to the latest state before the receiver is polled.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<ControlState> {
        self.state.subscribe()
    }

    /// Waits until work may run again.
    ///
    /// Returns immediately with `Ok(())` when running. While paused, waits for
    /// a resume or cancellation. Cancellation returns a
    /// [`DownloadErrorKind::Cancelled`] error with reason code
    /// [`OPERATION_CANCELLED`].
    ///
    /// The check is point-in-time. A caller that must react to cancellation
    /// while doing work should also inspect the token at safe points or use
    /// [`Self::wait_until_cancelled`] in a `select!`.
    pub async fn wait_until_running(&self) -> Result<(), DownloadError> {
        let mut receiver = self.subscribe();
        loop {
            let state = *receiver.borrow_and_update();
            match state {
                ControlState::Running => return Ok(()),
                ControlState::Cancelled => return Err(operation_cancelled()),
                ControlState::Paused => {
                    if receiver.changed().await.is_err() {
                        return Err(control_channel_closed());
                    }
                }
            }
        }
    }

    /// Waits until the token is cancelled.
    ///
    /// Returns immediately when already cancelled. Pause and resume operations
    /// wake the waiter but do not end the wait.
    pub async fn wait_until_cancelled(&self) {
        let mut receiver = self.subscribe();
        loop {
            let state = *receiver.borrow_and_update();
            if state == ControlState::Cancelled {
                return;
            }
            if receiver.changed().await.is_err() {
                return;
            }
        }
    }
}

impl Default for ControlToken {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for ControlToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ControlToken")
            .field("state", &self.state())
            .finish()
    }
}

fn operation_cancelled() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Cancelled, OPERATION_CANCELLED)
}

fn control_channel_closed() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Internal, "control_channel_closed")
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::sync::watch;
    use tokio::task::JoinHandle;
    use tokio::time::timeout;

    use super::*;

    const WAIT: Duration = Duration::from_secs(2);

    fn assert_send_sync_clone<T: Send + Sync + Clone>() {}

    async fn wait_for_change(receiver: &mut watch::Receiver<ControlState>) {
        timeout(WAIT, receiver.changed())
            .await
            .expect("timed out waiting for a state notification")
            .expect("control channel closed unexpectedly");
    }

    async fn finish_waiter(handle: JoinHandle<Result<(), DownloadError>>) -> DownloadError {
        timeout(WAIT, handle)
            .await
            .expect("timed out waiting for the waiter")
            .expect("waiter task panicked")
            .expect_err("waiter should have been cancelled")
    }

    #[test]
    fn new_token_is_running() {
        assert_send_sync_clone::<ControlToken>();

        let token = ControlToken::new();
        assert_eq!(token.state(), ControlState::Running);
        assert_eq!(ControlToken::default().state(), ControlState::Running);
        assert!(token.is_running());
        assert!(!token.is_paused());
        assert!(!token.is_cancelled());
    }

    #[test]
    fn transitions_are_idempotent() {
        let token = ControlToken::new();

        assert!(!token.resume());
        assert!(token.pause());
        assert!(!token.pause());
        assert_eq!(token.state(), ControlState::Paused);
        assert!(token.is_paused());

        assert!(token.resume());
        assert!(!token.resume());
        assert_eq!(token.state(), ControlState::Running);

        assert!(token.cancel());
        assert!(!token.cancel());
        assert!(!token.pause());
        assert!(!token.resume());
        assert_eq!(token.state(), ControlState::Cancelled);
        assert!(token.is_cancelled());
    }

    #[test]
    fn clones_share_state() {
        let token = ControlToken::new();
        let clone = token.clone();

        assert!(clone.pause());
        assert_eq!(token.state(), ControlState::Paused);

        assert!(token.cancel());
        assert_eq!(clone.state(), ControlState::Cancelled);
    }

    #[tokio::test]
    async fn subscribers_wake_for_every_operation() {
        let token = ControlToken::new();
        let mut first = token.subscribe();
        let mut second = token.subscribe();

        token.pause();
        wait_for_change(&mut first).await;
        wait_for_change(&mut second).await;
        assert_eq!(*first.borrow(), ControlState::Paused);
        assert_eq!(*second.borrow(), ControlState::Paused);

        token.pause();
        wait_for_change(&mut first).await;
        wait_for_change(&mut second).await;

        token.resume();
        wait_for_change(&mut first).await;
        wait_for_change(&mut second).await;
        assert_eq!(*first.borrow(), ControlState::Running);
        assert_eq!(*second.borrow(), ControlState::Running);

        token.resume();
        wait_for_change(&mut first).await;
        wait_for_change(&mut second).await;

        token.cancel();
        wait_for_change(&mut first).await;
        wait_for_change(&mut second).await;
        assert_eq!(*first.borrow(), ControlState::Cancelled);
        assert_eq!(*second.borrow(), ControlState::Cancelled);

        token.cancel();
        wait_for_change(&mut first).await;
        wait_for_change(&mut second).await;
    }

    #[tokio::test]
    async fn running_token_returns_immediately() {
        let token = ControlToken::new();
        timeout(WAIT, token.wait_until_running())
            .await
            .expect("running check should not block")
            .expect("running token should not fail");
    }

    #[tokio::test]
    async fn pause_blocks_and_resume_wakes_wait_until_running() {
        let token = ControlToken::new();
        assert!(token.pause());

        let handle = {
            let token = token.clone();
            tokio::spawn(async move { token.wait_until_running().await })
        };
        tokio::task::yield_now().await;
        assert!(!handle.is_finished());

        assert!(token.resume());
        timeout(WAIT, handle)
            .await
            .expect("resume should wake the waiter")
            .expect("waiter task panicked")
            .expect("resumed token should be running");
    }

    #[tokio::test]
    async fn cancellation_wakes_paused_waiter_with_stable_error() {
        let token = ControlToken::new();
        assert!(token.pause());

        let handle = {
            let token = token.clone();
            tokio::spawn(async move { token.wait_until_running().await })
        };
        tokio::task::yield_now().await;
        assert!(!handle.is_finished());

        assert!(token.cancel());
        let error = finish_waiter(handle).await;
        assert_eq!(error.kind(), DownloadErrorKind::Cancelled);
        assert_eq!(error.reason_code(), OPERATION_CANCELLED);
        assert_eq!(error.to_string(), "cancelled: operation_cancelled");
    }

    #[tokio::test]
    async fn cancel_overrides_pause_and_cannot_be_resumed() {
        let token = ControlToken::new();
        assert!(token.pause());
        assert!(token.cancel());
        assert!(!token.resume());
        assert!(!token.pause());

        let error = token
            .wait_until_running()
            .await
            .expect_err("cancelled token must not become runnable");
        assert_eq!(error.kind(), DownloadErrorKind::Cancelled);
        assert_eq!(error.reason_code(), OPERATION_CANCELLED);
        assert_eq!(token.state(), ControlState::Cancelled);
    }

    #[tokio::test]
    async fn cancel_wakes_all_waiters() {
        let token = ControlToken::new();
        assert!(token.pause());

        let handles: Vec<_> = (0..4)
            .map(|_| {
                let token = token.clone();
                tokio::spawn(async move { token.wait_until_running().await })
            })
            .collect();

        tokio::task::yield_now().await;
        assert!(handles.iter().all(|handle| !handle.is_finished()));

        assert!(token.cancel());
        for handle in handles {
            let error = finish_waiter(handle).await;
            assert_eq!(error.kind(), DownloadErrorKind::Cancelled);
            assert_eq!(error.reason_code(), OPERATION_CANCELLED);
        }
    }

    #[tokio::test]
    async fn wait_until_cancelled_ignores_pause_and_resume() {
        let token = ControlToken::new();
        assert!(token.pause());

        let handle = {
            let token = token.clone();
            tokio::spawn(async move { token.wait_until_cancelled().await })
        };
        tokio::task::yield_now().await;
        assert!(!handle.is_finished());

        assert!(token.resume());
        tokio::task::yield_now().await;
        assert!(!handle.is_finished());

        assert!(token.pause());
        tokio::task::yield_now().await;
        assert!(!handle.is_finished());

        assert!(token.cancel());
        timeout(WAIT, handle)
            .await
            .expect("cancel should wake wait_until_cancelled")
            .expect("waiter task panicked");
    }

    #[tokio::test]
    async fn wait_until_cancelled_returns_immediately_when_cancelled() {
        let token = ControlToken::new();
        assert!(token.cancel());

        timeout(WAIT, token.wait_until_cancelled())
            .await
            .expect("already cancelled token should not block");
    }
}
