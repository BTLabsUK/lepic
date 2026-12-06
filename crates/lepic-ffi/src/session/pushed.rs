// SPDX-License-Identifier: Apache-2.0
//! Push sessions (mux/1) as the host sees them: the listener's choice to read through one and
//! the view of the sessions. The delivery loop sets the contacts' sessions.

use std::time::Duration;

use lepic_epicbox::sessions::SessionEvent;
use lepic_epicbox::{MuxOptions, MuxState};
use lepic_methods::epicbox::Epicbox;
use tracing::info;

use super::{Mutex, Session, invalid};
use crate::api::error::WalletError;
use crate::api::types::{
    EpicboxSessionEvent, EpicboxSessionEventKind, EpicboxSessionState, EpicboxSessionView,
    ListenVia, ListenerEvent, ListenerEventKind,
};

/// The longest group name taken from the app.
const MAX_GROUP: usize = 64;
/// The longest interval of the waiting check, in seconds: a day.
const MAX_WAITING_EVERY_S: u32 = 86_400;

/// What the app chose for push sessions that the session keeps.
pub(crate) struct Choices {
    /// How the listener reads the relay, when the app chose a push session.
    pub(crate) listen_via: Mutex<Option<Via>>,
    /// Counts each relay switch, so a watch of the sessions moves to the new relay.
    pub(crate) epoch: tokio::sync::watch::Sender<u64>,
}

impl Default for Choices {
    fn default() -> Self {
        Self {
            listen_via: Mutex::default(),
            epoch: tokio::sync::watch::channel(0).0,
        }
    }
}

/// The listener's info lines: where it reads, through what, and each change of state.
pub(crate) struct ListenerLog {
    mailbox_host: String,
    group: Option<String>,
}

impl ListenerLog {
    pub(crate) fn new(epicbox: &Epicbox, via: Option<&Via>) -> Self {
        let endpoint = &epicbox.settings().endpoint;
        let log = Self {
            mailbox_host: format!("{}:{}", endpoint.domain(), endpoint.port()),
            group: via.map(|via| via.group.clone()),
        };
        info!(
            mailbox_host = %log.mailbox_host,
            group = log.group.as_deref(),
            via = if via.is_some() { "mux" } else { "legacy" },
            state = "starting",
            "epicbox listener starting"
        );
        log
    }

    /// Logs a subscribe or a lost relay from `event`. `via` is `mux` when a push session of the
    /// group runs on the relay, `legacy` when the listener holds its own socket.
    pub(crate) fn note(&self, epicbox: &Epicbox, event: &ListenerEvent) {
        let (state, message) = match event.kind {
            ListenerEventKind::Connected => ("subscribed", "epicbox listener subscribed"),
            ListenerEventKind::Disconnected => ("lost", "epicbox listener lost its relay"),
            ListenerEventKind::Paused => ("paused", "epicbox listener paused"),
            _ => return,
        };
        let pushed = self.group.as_ref().is_some_and(|group| {
            epicbox.pushed().infos().iter().any(|info| {
                info.relay == self.mailbox_host
                    && &info.group == group
                    && !matches!(info.state, MuxState::NotOffered | MuxState::Stopped)
            })
        });
        info!(
            mailbox_host = %self.mailbox_host,
            group = self.group.as_deref(),
            via = if pushed { "mux" } else { "legacy" },
            state,
            retry_in_ms = event.retry_in_ms,
            "{message}"
        );
    }
}

/// A checked [`ListenVia`]: the group to join and how its sessions are paced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Via {
    pub(crate) group: String,
    pub(crate) options: MuxOptions,
}

impl Via {
    /// Checks `via`: a group of 1 to 64 characters without control characters, and a waiting
    /// check every 1 to 86,400 seconds if given. Fails with `InvalidArgument` otherwise.
    pub(crate) fn new(via: ListenVia) -> Result<Self, WalletError> {
        if via.group.is_empty()
            || via.group.len() > MAX_GROUP
            || via.group.chars().any(char::is_control)
        {
            return Err(invalid("the session group must be 1 to 64 characters"));
        }
        if via
            .waiting_every_s
            .is_some_and(|seconds| seconds == 0 || seconds > MAX_WAITING_EVERY_S)
        {
            return Err(invalid("waiting_every_s must be between 1 and 86400"));
        }
        Ok(Self {
            group: via.group,
            options: MuxOptions {
                waiting_every: via
                    .waiting_every_s
                    .map(|seconds| Duration::from_secs(u64::from(seconds))),
                // The listener's claim keeps it from resting; the contacts, sharing its
                // sessions, rest once it leaves them.
                rest_unreachable: true,
                ..MuxOptions::default()
            },
        })
    }
}

/// The state the app sees for a session's `state`.
pub(super) fn session_state(state: MuxState) -> EpicboxSessionState {
    match state {
        MuxState::Connecting { .. } => EpicboxSessionState::Connecting,
        MuxState::Attached => EpicboxSessionState::Attached,
        MuxState::NotOffered => EpicboxSessionState::NotOffered,
        MuxState::Stopped => EpicboxSessionState::Stopped,
        MuxState::Paused => EpicboxSessionState::Paused,
        // Waiting, and any state added later: a session that is not attached and retries.
        _ => EpicboxSessionState::Reconnecting,
    }
}

/// The event the app hears for a session `event`; `None` for one it has no kind for.
fn session_event(event: SessionEvent) -> Option<EpicboxSessionEvent> {
    match event {
        SessionEvent::State {
            relay,
            group,
            state: now,
        } => Some(EpicboxSessionEvent {
            kind: EpicboxSessionEventKind::State,
            relay,
            group,
            state: Some(session_state(now)),
        }),
        SessionEvent::MailQueued { relay, group } => Some(EpicboxSessionEvent {
            kind: EpicboxSessionEventKind::MailQueued,
            relay,
            group,
            state: None,
        }),
        SessionEvent::NoneReachable => Some(EpicboxSessionEvent {
            kind: EpicboxSessionEventKind::NoneReachable,
            relay: String::new(),
            group: String::new(),
            state: None,
        }),
        SessionEvent::MailboxBack { relay } => Some(EpicboxSessionEvent {
            kind: EpicboxSessionEventKind::MailboxBack,
            relay,
            group: String::new(),
            state: None,
        }),
        _ => None,
    }
}

impl Session {
    /// The sessions of the relay in use; none when the wallet has no relay.
    pub(crate) fn epicbox_sessions(&self) -> Vec<EpicboxSessionView> {
        let Ok(epicbox) = self.epicbox() else {
            return Vec::new();
        };
        epicbox
            .pushed()
            .infos()
            .into_iter()
            .map(|info| EpicboxSessionView {
                relay: info.relay,
                group: info.group,
                state: session_state(info.state),
                sockets_opened: info.counters.sockets_opened,
                attaches: info.counters.attaches,
                resumes: info.counters.resumes,
                mails: info.counters.mails,
                duplicates: info.counters.duplicates,
                stall_reconnects: info.counters.stall_reconnects,
            })
            .collect()
    }

    /// Reports the sessions of the relay in use and follows a relay switch.
    pub(crate) async fn watch_epicbox_sessions(
        &self,
        report: impl Fn(EpicboxSessionEvent) + Clone + Send + Sync + 'static,
    ) -> Result<(), WalletError> {
        let mut switched = self.pushed.epoch.subscribe();
        loop {
            let epicbox = self.epicbox()?;
            switched.borrow_and_update();
            let report = report.clone();
            tokio::select! {
                () = epicbox.pushed().watch(move |found| {
                    if let Some(found) = session_event(found) {
                        report(found);
                    }
                }) => return Ok(()),
                changed = switched.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                }
            }
        }
    }
}
