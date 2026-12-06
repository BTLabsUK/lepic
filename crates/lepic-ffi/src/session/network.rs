// SPDX-License-Identifier: Apache-2.0
//! The app's pause of the relay sockets while nothing waits on them, the resume that connects
//! them again at once, and the reconnect after a change of network.

use lepic_epicbox::MuxState;
use tracing::info;

use super::Session;

impl Session {
    /// Closes every relay socket of the wallet and keeps them closed until
    /// [`Session::resume_network`]: the mux/1 sessions of payments and contacts, and the 3.0.0
    /// listener. The sessions, their claims and the listener's subscription stay, and the
    /// delivery loop starts no network work; a tick already running finishes. Does nothing when
    /// already paused or locked.
    pub(crate) fn pause_network(&self) {
        if self.ensure_unlocked().is_err() {
            info!(reason = "locked", "network pause ignored");
            return;
        }
        let (sockets, sessions) = self.epicbox.as_ref().map_or((0, Vec::new()), |slot| {
            let epicbox = slot.current();
            let pushed = epicbox.pushed();
            (pushed.attached(), pushed.infos())
        });
        if !self.net_pause.pause() {
            info!(reason = "already_paused", "network pause ignored");
            return;
        }
        info!(sockets, count = sessions.len(), "network paused");
        // One line per relay session, with what the pause cut short.
        for session in sessions {
            info!(
                mailbox_host = %session.relay,
                group = %session.group,
                state = state_name(session.state),
                "network paused a mailbox session"
            );
        }
    }

    /// Ends [`Session::pause_network`]: every session connects at once, from a first attempt
    /// and with no rest, and a delivery tick follows. A mailbox another socket of the wallet
    /// took over keeps its hold-off. Does nothing when not paused or locked.
    pub(crate) fn resume_network(&self) {
        if self.ensure_unlocked().is_err() {
            info!(reason = "locked", "network resume ignored");
            return;
        }
        if self.net_pause.resume() {
            info!("network resumed");
        } else {
            info!(reason = "not_paused", "network resume ignored");
        }
    }

    /// Makes every relay socket that is not paused close and dial again at once, as after a
    /// change of network. Does nothing while paused or locked.
    pub(crate) fn reconnect_network(&self) {
        if self.ensure_unlocked().is_err() {
            info!(reason = "locked", "network reconnect ignored");
            return;
        }
        if self.net_pause.reconnect() {
            info!("network reconnect");
        } else {
            info!(reason = "paused", "network reconnect ignored");
        }
    }

    /// Whether the app paused the network.
    pub(crate) fn network_paused(&self) -> bool {
        self.net_pause.is_paused()
    }
}

/// A session's state as a short code for the log.
fn state_name(state: MuxState) -> &'static str {
    match state {
        MuxState::Connecting { .. } => "connecting",
        MuxState::Attached => "attached",
        MuxState::Waiting { .. } => "waiting",
        MuxState::NotOffered => "not_offered",
        MuxState::Stopped => "stopped",
        MuxState::Paused => "paused",
        _ => "other",
    }
}
