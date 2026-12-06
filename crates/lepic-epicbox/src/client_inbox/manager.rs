// SPDX-License-Identifier: Apache-2.0
//! The task that owns a subscription: it connects, reconnects with backoff in `listen` mode,
//! and records how the subscription ended.

use std::pin::pin;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use lepic_primitives::error_chain::ErrorChain;
use tokio::sync::{mpsc, oneshot};
use tokio::time::sleep;
use tracing::{info, warn};

use crate::client::{CancelToken, ClientContext, ClientError};
use crate::frame::{EpicboxTxId, RelayMessageId};
use crate::pause::{PauseWatch, Switch};
use crate::session::{Connection, Greeting};

use super::inbox::Shared;
use super::session::Session;
use super::{Carry, ConnectionState, Disconnect, Mode};

/// What the handle asks the task to do on the connection.
pub(super) enum Command {
    /// Acknowledge a message with `Made`.
    Made {
        msg_id: RelayMessageId,
        reply: oneshot::Sender<Result<(), ClientError>>,
    },
    /// Acknowledge a cancellation by subscribing again.
    AckCancel {
        txid: EpicboxTxId,
        reply: oneshot::Sender<Result<(), ClientError>>,
    },
}

impl Command {
    pub(super) fn fail(self, error: ClientError) {
        let (Self::Made { reply, .. } | Self::AckCancel { reply, .. }) = self;
        let _ = reply.send(Err(error));
    }
}

/// How a subscription ended without an error.
pub(super) enum End {
    Stopped,
    Drained,
    /// A listener's session closed for the app's network switch; the connect loop holds or
    /// dials again.
    Switched,
}

/// How a wait without a connection ended.
enum Waited {
    Due,
    /// The app paused, resumed or asked for a reconnect.
    Switched,
    Stopped,
}

pub(super) struct Manager {
    pub(super) context: Arc<ClientContext>,
    pub(super) shared: Arc<Shared>,
    pub(super) commands: mpsc::UnboundedReceiver<Command>,
    pub(super) mode: Mode,
    /// A listener moves to a fresh socket after this many rounds with a message held. `None`
    /// keeps the socket. Never applies to a drain.
    pub(super) held_rounds: Option<u32>,
    /// A listener leaves a socket that sent no challenge for this many challenge intervals.
    /// `None` keeps the socket. Never applies to a drain.
    pub(super) challenge_rounds: Option<u32>,
    /// Set for a drain that hands its connection on.
    pub(super) carry: Option<Carry>,
    pub(super) cancel: CancelToken,
    /// Whether the subscription asks for 3.1.0 transaction cancel when the relay has it.
    pub(super) txcancel: bool,
}

impl Manager {
    pub(super) async fn run(mut self) -> Result<(), ClientError> {
        let outcome = self.connect_loop().await;
        self.commands.close();
        while let Ok(command) = self.commands.try_recv() {
            command.fail(ClientError::Ended);
        }
        let state = match &outcome {
            // `connect_loop` dials again after a switch, so it never ends with one.
            Ok(End::Stopped | End::Switched) => ConnectionState::Stopped,
            Ok(End::Drained) => ConnectionState::Drained,
            Err(_) => ConnectionState::Failed,
        };
        self.shared.update(|inbox| inbox.expecting = false);
        self.shared.set_state(state);
        match outcome {
            Ok(End::Stopped | End::Switched) => {
                info!("epicbox stopped");
                Ok(())
            }
            Ok(End::Drained) => {
                info!("epicbox drained");
                Ok(())
            }
            Err(error) => {
                warn!(error = %ErrorChain(&error), "epicbox subscription failed");
                Err(error)
            }
        }
    }

    pub(super) async fn connect_loop(&mut self) -> Result<End, ClientError> {
        let mut attempt: u32 = 0;
        // Only a listener follows the switch: a drain is one short pass the app asked for.
        let mut pause = self.context.settings.pause.watch();
        let listening = self.mode == Mode::Listen;
        loop {
            if listening && pause.look() == Switch::Paused {
                if self.hold(&mut pause).await {
                    return Ok(End::Stopped);
                }
                attempt = 0;
            }
            attempt = attempt.saturating_add(1);
            info!(
                attempt,
                relay = %self.context.settings.endpoint.domain(),
                "epicbox connecting"
            );
            self.shared
                .set_state(ConnectionState::Connecting { attempt });
            let cancel = self.cancel.clone();
            let opened = tokio::select! {
                biased;
                () = cancel.cancelled() => return Ok(End::Stopped),
                opened = self.open(&mut pause) => opened,
            };
            let failure = match opened {
                Ok(None) => {
                    attempt = 0;
                    continue;
                }
                Ok(Some((connection, greeting))) => {
                    let session = Session::new(self, connection, greeting);
                    match session.run(&mut attempt, &mut pause).await {
                        Ok(End::Switched) => {
                            attempt = 0;
                            continue;
                        }
                        Ok(end) => return Ok(end),
                        Err(error) => error,
                    }
                }
                Err(error) => error,
            };
            self.shared.update(|inbox| inbox.expecting = false);
            if self.mode == Mode::Drain {
                return Err(failure);
            }
            let delay = self
                .context
                .settings
                .backoff
                .delay(attempt.max(1), getrandom::u32().unwrap_or(u32::MAX));
            let reason = ErrorChain(&failure).to_string();
            let retry_in_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
            warn!(attempt, retry_in_ms, error = %reason, "epicbox disconnected, retrying");
            *self
                .shared
                .disconnect
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(Disconnect {
                reason,
                retry_in: delay,
            });
            self.shared
                .set_state(ConnectionState::Waiting { attempt, delay });
            match self.wait(delay, &mut pause).await {
                Waited::Due => {}
                Waited::Switched => attempt = 0,
                Waited::Stopped => return Ok(End::Stopped),
            }
        }
    }

    /// Opens a connection and greets the relay. `None` when a listener saw the app's network
    /// switch first; a connection already open is closed.
    async fn open(
        &mut self,
        pause: &mut PauseWatch,
    ) -> Result<Option<(Connection, Greeting)>, ClientError> {
        if let Some(handed) = self.carry.as_mut().and_then(|carry| carry.incoming.take()) {
            self.shared
                .update(|inbox| inbox.relay_version = handed.greeting.version);
            return Ok(Some((handed.connection, handed.greeting)));
        }
        let listening = self.mode == Mode::Listen;
        let settings = &self.context.settings;
        let mut connection = tokio::select! {
            biased;
            () = pause.switched(), if listening => return Ok(None),
            opened = Connection::open(
                self.context.connector.as_ref(),
                &settings.endpoint,
                settings.connect_timeout,
            ) => opened?,
        };
        let greeting = tokio::select! {
            biased;
            () = pause.switched(), if listening => {
                connection.close().await;
                return Ok(None);
            }
            greeted = connection.greet(self.mode.wallet_mode(), settings) => greeted?,
        };
        self.shared
            .update(|inbox| inbox.relay_version = greeting.version);
        Ok(Some((connection, greeting)))
    }

    /// Sleeps for `delay` while refusing acknowledgements, which need a connection. The app's
    /// network switch ends a listener's wait.
    async fn wait(&mut self, delay: Duration, pause: &mut PauseWatch) -> Waited {
        let mut nap = pin!(sleep(delay));
        let listening = self.mode == Mode::Listen;
        loop {
            tokio::select! {
                biased;
                () = self.cancel.cancelled() => return Waited::Stopped,
                () = pause.switched(), if listening => return Waited::Switched,
                () = &mut nap => return Waited::Due,
                Some(command) = self.commands.recv() => command.fail(ClientError::NotConnected),
            }
        }
    }

    /// Holds without a connection while the network is paused, refusing acknowledgements.
    /// Returns whether the subscription was stopped.
    async fn hold(&mut self, pause: &mut PauseWatch) -> bool {
        self.shared.update(|inbox| inbox.expecting = false);
        *self
            .shared
            .disconnect
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        self.shared.set_state(ConnectionState::Paused);
        loop {
            tokio::select! {
                biased;
                () = self.cancel.cancelled() => return true,
                () = pause.resumed() => return false,
                Some(command) = self.commands.recv() => command.fail(ClientError::NotConnected),
            }
        }
    }
}
