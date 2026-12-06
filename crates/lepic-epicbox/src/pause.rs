// SPDX-License-Identifier: Apache-2.0
//! A switch the app turns to hold every relay connection of a wallet closed for a while, or to
//! make them all dial again.

use std::fmt;
use std::sync::Arc;

use tokio::sync::watch;

/// Whether the app has paused the network. Every clone is the same switch: the settings of each
/// relay client carry one ([`crate::ClientSettings::pause`]), so one call reaches every session.
///
/// While paused, the mux/1 sessions and the 3.0.0 listener close their sockets cleanly and do
/// not dial again; their mailboxes, claims and subscriptions stay, and they connect at once when
/// the network is resumed. A post or a one-shot call does not look at it.
#[derive(Clone)]
pub struct NetworkPause(Arc<watch::Sender<bool>>);

impl NetworkPause {
    /// A switch that is not paused.
    pub fn new() -> Self {
        Self(Arc::new(watch::Sender::new(false)))
    }

    /// Pauses. Returns whether it was running.
    pub fn pause(&self) -> bool {
        self.0
            .send_if_modified(|paused| !std::mem::replace(paused, true))
    }

    /// Resumes. Returns whether it was paused.
    pub fn resume(&self) -> bool {
        self.0
            .send_if_modified(|paused| std::mem::replace(paused, false))
    }

    /// Makes every session that is not paused close its socket and dial again at once. Does
    /// nothing while paused. Returns whether it was running.
    pub fn reconnect(&self) -> bool {
        self.0.send_if_modified(|paused| !*paused)
    }

    /// Whether it is paused now.
    pub fn is_paused(&self) -> bool {
        *self.0.borrow()
    }

    /// A view of the switch for one task, such as a session or the app's delivery loop.
    pub fn watch(&self) -> PauseWatch {
        PauseWatch(self.0.subscribe())
    }
}

impl Default for NetworkPause {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for NetworkPause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("NetworkPause")
            .field(&self.is_paused())
            .finish()
    }
}

/// Two switches are equal when they are the same switch.
impl PartialEq for NetworkPause {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for NetworkPause {}

/// What a session saw of the switch when it last looked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Switch {
    /// The sockets may connect.
    Running,
    /// The sockets stay closed.
    Paused,
}

impl Switch {
    fn from_paused(paused: bool) -> Self {
        if paused { Self::Paused } else { Self::Running }
    }
}

/// A session keeps one for its life. The watch's version is the switch's generation: every
/// pause, resume and reconnect is a new one, so a pause and a resume that both happen between
/// two looks are still seen as a change.
#[derive(Debug)]
pub struct PauseWatch(watch::Receiver<bool>);

impl PauseWatch {
    /// The switch now, which counts as seen.
    pub fn look(&mut self) -> Switch {
        Switch::from_paused(*self.0.borrow_and_update())
    }

    /// The switch now, which does not count as seen: a change it shows still ends the next
    /// [`PauseWatch::switched`].
    pub fn peek(&self) -> Switch {
        Switch::from_paused(*self.0.borrow())
    }

    /// Ends once the switch changed since the last look: a pause, a resume or a reconnect.
    /// Cancel safe.
    pub async fn switched(&mut self) {
        if self.0.changed().await.is_err() {
            // A dropped switch never changes again.
            std::future::pending::<()>().await;
        }
    }

    /// Ends once the switch is running: at once when it is, else at the resume.
    pub async fn resumed(&mut self) {
        while self.look() == Switch::Paused {
            self.switched().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn pause_and_resume_say_whether_they_changed_it() {
        let pause = NetworkPause::new();
        assert!(!pause.resume());
        assert!(pause.pause());
        assert!(!pause.pause());
        assert!(pause.clone().is_paused());
        assert!(pause.resume());
        assert!(!pause.is_paused());
    }

    #[tokio::test(start_paused = true)]
    async fn a_pause_and_resume_between_looks_is_seen() {
        let pause = NetworkPause::new();
        let mut watch = pause.watch();
        assert_eq!(watch.look(), Switch::Running);
        pause.pause();
        pause.resume();
        watch.switched().await;
        assert_eq!(watch.look(), Switch::Running);
    }

    #[tokio::test(start_paused = true)]
    async fn a_reconnect_is_seen_only_while_running() {
        let pause = NetworkPause::new();
        let mut watch = pause.watch();
        watch.look();
        assert!(pause.reconnect());
        watch.switched().await;
        pause.pause();
        assert_eq!(watch.look(), Switch::Paused);
        assert!(!pause.reconnect());
        let unchanged = tokio::time::timeout(Duration::from_secs(1), watch.switched()).await;
        assert!(unchanged.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_peek_leaves_the_change_to_switched() {
        let pause = NetworkPause::new();
        let mut watch = pause.watch();
        pause.pause();
        pause.resume();
        assert_eq!(watch.peek(), Switch::Running);
        watch.switched().await;
    }

    #[tokio::test(start_paused = true)]
    async fn resumed_ends_at_the_resume() {
        let pause = NetworkPause::new();
        let mut watch = pause.watch();
        watch.resumed().await;
        pause.pause();
        let held = tokio::time::timeout(Duration::from_secs(1), watch.resumed()).await;
        assert!(held.is_err());
        pause.resume();
        watch.resumed().await;
    }
}
