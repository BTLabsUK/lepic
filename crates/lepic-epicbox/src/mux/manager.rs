// SPDX-License-Identifier: Apache-2.0
//! The task that owns the socket: it reconnects, resumes or attaches, and serves the socket
//! until it is lost or the session is stopped.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime};

use lepic_primitives::error_chain::ErrorChain;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, MissedTickBehavior, interval_at, sleep_until, timeout};
use tracing::{debug, info, warn};

use crate::client::{Awaiting, CancelToken, ClientError, ClientSettings, Identity};
use crate::frame::{CancelSignature, EpicboxTxId, RelayMessageId, signed};
use crate::mailbox::Handled;
use crate::mux_frame::{
    AttachEntry, MAX_ATTACH_PER_FRAME, MAX_MAILBOXES_PER_SOCKET, MuxClientFrame, RelayTxId,
    ResumeToken, attach_text,
};
use crate::pause::{PauseWatch, Switch};
use crate::session::{Connection, Connector, deadline_after};

use super::budget::WaitingBudget;
use super::claims::Entry;
use super::counters::bump;
use super::link::{Link, Lost, PendingKind, PostReply, StoredIds, sleep_until_opt, tick_opt};
use super::negotiate::Refusal;
use super::{
    Command, Delivery, End, HealthNote, MuxCancelOutcome, MuxError, MuxEvent, MuxOptions,
    MuxPostError, MuxPostNotSent, MuxState, MuxWaiting, Post, REST_FIRST, REST_MAX, Shared,
};
use crate::sessions::Owner;

/// Greetings left unanswered, one after another, before a relay that never offered mux/1 is taken
/// as not offering it.
const MAX_GREETING_TIMEOUTS: u32 = 3;

/// How long leaving a socket may take.
const LEAVE_GRACE: Duration = Duration::from_millis(500);

/// How a wait before the next attempt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WaitEnd {
    /// The wait ran out, or a read asked for the attempt now.
    Due,
    /// [`Command::Wake`] or the app's network switch ended it.
    Woken,
    /// The session was stopped.
    Stopped,
}

enum Wake {
    Cancel,
    Command(Option<Command>),
    Text(Result<String, ClientError>),
    AckDue,
    Expired,
    Ping,
    Probe,
    Route,
    Reclaim,
    RetryAttach,
    Switched,
}

pub(super) struct Manager {
    pub(super) settings: ClientSettings,
    pub(super) connector: Arc<dyn Connector>,
    pub(super) options: MuxOptions,
    /// An inline handler is in a `Mutex` only so that `&Manager` is `Send`: it is not `Sync`, and
    /// is always reached through `&mut`.
    pub(super) delivery: Delivery,
    /// The session's mailboxes by index. Indexes are never reused.
    pub(super) entries: BTreeMap<usize, Entry>,
    pub(super) keys: HashMap<String, usize>,
    /// What each owner wants attached. The session's mailboxes are the union of the claims.
    pub(super) claims: BTreeMap<String, Vec<Identity>>,
    /// Keys of mailboxes another socket took over, with when to attach each again. They stay in
    /// the session, so that indexes do not move (see [`MuxEvent::Replaced`]).
    pub(super) replaced: HashMap<String, Instant>,
    /// How many mailboxes the session may hold: the smaller of the relay's limit and
    /// [`MAX_MAILBOXES_PER_SOCKET`], as far as the relay has said.
    pub(super) mailbox_cap: usize,
    /// A relay has offered mux/1 to this session at least once.
    pub(super) offered: bool,
    /// Greetings in a row that got no answer.
    pub(super) greeting_timeouts: u32,
    pub(super) next_index: usize,
    /// The token of the last `Attached`. In memory only.
    pub(super) token: Option<ResumeToken>,
    pub(super) stored: StoredIds,
    pub(super) commands: mpsc::UnboundedReceiver<Command>,
    pub(super) cancel: CancelToken,
    pub(super) shared: Arc<Shared>,
    /// The `Waiting` requests left to send, kept across sockets.
    pub(super) waiting: WaitingBudget,
    /// When the current socket opened; `None` until it does.
    pub(super) opened_at: Option<Instant>,
    /// Sockets in a row that could not reach the relay.
    pub(super) connect_failures: u32,
    pub(super) pause: PauseWatch,
}

impl Manager {
    fn set_state(&self, state: MuxState) {
        self.shared.state.send_replace(state);
    }

    pub(super) fn emit(&self, event: MuxEvent) {
        // No receiver is not a problem.
        let _ = self.shared.events.send(event);
    }

    pub(super) async fn run(mut self) -> End {
        let ping_every = self.settings.ping_interval;
        let mut attempt: u32 = 1;
        loop {
            if self.pause.look() == Switch::Paused {
                if self.hold_paused().await == WaitEnd::Stopped {
                    self.set_state(MuxState::Stopped);
                    return End::Stopped;
                }
                attempt = 1;
            }
            self.set_state(MuxState::Connecting { attempt });
            let started = Instant::now();
            let lost = match self.session().await {
                Ok(end) => {
                    self.set_state(match end {
                        End::Stopped => MuxState::Stopped,
                        End::NotOffered => MuxState::NotOffered,
                    });
                    return end;
                }
                Err(lost) => lost,
            };
            let up_s = self
                .opened_at
                .take()
                .map(|opened| opened.elapsed().as_secs());
            if let Lost::Paused | Lost::Reconnect = lost {
                // Closed on purpose: no loss to count and no wait; the top of the loop holds or
                // dials.
                debug!(
                    loss = lost.code(),
                    mailbox_host = %self.mailbox_host(),
                    group = self.shared.group(),
                    owner = self.owners(),
                    up_s,
                    "epicbox mux session closed by the app"
                );
                attempt = 1;
                self.connect_failures = 0;
                continue;
            }
            self.shared.lost_socket(&lost.to_string());
            let stayed_up = started.elapsed() >= ping_every;
            if stayed_up {
                attempt = 0;
            }
            attempt = attempt.saturating_add(1);
            let unreachable = matches!(lost, Lost::Connect(_));
            self.connect_failures = if unreachable {
                self.connect_failures.saturating_add(1)
            } else {
                0
            };
            self.shared
                .unreachable
                .store(unreachable, Ordering::Relaxed);
            let backoff = self.retry_delay(&lost, attempt, stayed_up);
            let rest = self.rest();
            let delay = rest.map_or(backoff, |rest| backoff.max(rest));
            self.log_lost(&lost, up_s, attempt, delay, rest.is_some());
            self.set_state(MuxState::Waiting { attempt, delay });
            if rest.is_some() {
                self.shared
                    .note(HealthNote::Resting(SystemTime::now().checked_add(delay)));
            }
            let fallback = rest.map(|_| (attempt, backoff));
            let ended = self.wait(delay, fallback).await;
            if rest.is_some() {
                self.shared.note(HealthNote::Resting(None));
            }
            match ended {
                WaitEnd::Stopped => {
                    self.set_state(MuxState::Stopped);
                    return End::Stopped;
                }
                WaitEnd::Woken => {
                    attempt = 1;
                    self.connect_failures = 0;
                }
                WaitEnd::Due => {}
            }
        }
    }

    /// Holds without a socket while the network is paused, still taking commands. Every
    /// rest and backoff ends with it; a mailbox another socket took over keeps its hold-off.
    /// Returns [`WaitEnd::Woken`] on the resume.
    async fn hold_paused(&mut self) -> WaitEnd {
        self.set_state(MuxState::Paused);
        self.connect_failures = 0;
        self.shared.unreachable.store(false, Ordering::Relaxed);
        loop {
            tokio::select! {
                biased;
                () = self.cancel.cancelled() => return WaitEnd::Stopped,
                command = self.commands.recv() => match command {
                    Some(command) => self.apply_offline(command),
                    None => return WaitEnd::Stopped,
                },
                () = self.pause.resumed() => return WaitEnd::Woken,
            }
        }
    }

    /// The rest after this socket, when the session rests: the relay could not be reached,
    /// [`MuxOptions::rest_unreachable`] is set and the payments listener claims no mailbox
    /// here.
    fn rest(&self) -> Option<Duration> {
        let payments = self
            .claims
            .get(Owner::Payments.as_str())
            .is_some_and(|claim| !claim.is_empty());
        if self.connect_failures == 0 || !self.options.rest_unreachable || payments {
            return None;
        }
        let factor = 1_u32
            .checked_shl(self.connect_failures.saturating_sub(1))
            .unwrap_or(u32::MAX);
        Some(REST_FIRST.saturating_mul(factor).min(REST_MAX))
    }

    /// Logs a lost socket: a warning, but for a rest that goes on, which is told once when it
    /// starts.
    fn log_lost(&self, lost: &Lost, up_s: Option<u64>, attempt: u32, delay: Duration, rest: bool) {
        let retry_in_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
        let (loss, mailbox_host, group, owner) = (
            lost.code(),
            self.mailbox_host(),
            self.shared.group(),
            self.owners(),
        );
        if !rest {
            warn!(
                loss,
                %mailbox_host,
                group,
                owner,
                up_s,
                attempt,
                retry_in_ms,
                reason = %lost,
                "epicbox mux session lost, retrying"
            );
            return;
        }
        let rest_s = delay.as_secs();
        if self.connect_failures <= 1 {
            warn!(
                loss,
                %mailbox_host,
                group,
                owner,
                rest_s,
                attempt,
                retry_in_ms,
                reason = %lost,
                "epicbox mailbox unreachable, resting"
            );
        } else {
            debug!(
                loss,
                %mailbox_host,
                group,
                owner,
                rest_s,
                attempt,
                retry_in_ms,
                reason = %lost,
                "epicbox mailbox still unreachable, resting"
            );
        }
    }

    fn retry_delay(&self, lost: &Lost, attempt: u32, stayed_up: bool) -> Duration {
        let random = getrandom::u32().unwrap_or(u32::MAX);
        let backoff = if stayed_up {
            self.first_reconnect(random)
        } else {
            self.settings.backoff.delay(attempt.max(1), random)
        };
        match lost {
            Lost::Rerouted => Duration::ZERO,
            Lost::RateLimited { retry_after } => backoff.max(*retry_after),
            _ => backoff,
        }
    }

    /// The relay as dialled, `domain:port`, for the log lines.
    pub(super) fn mailbox_host(&self) -> String {
        let endpoint = &self.settings.endpoint;
        format!("{}:{}", endpoint.domain(), endpoint.port())
    }

    /// The owners that claim mailboxes here, joined by `+`; `None` when none does.
    pub(super) fn owners(&self) -> Option<String> {
        let owners: Vec<&str> = self
            .claims
            .iter()
            .filter(|(_, claim)| !claim.is_empty())
            .map(|(owner, _)| owner.as_str())
            .collect();
        (!owners.is_empty()).then(|| owners.join("+"))
    }

    /// A wait between [`MuxOptions::first_reconnect_from`] and
    /// [`MuxOptions::first_reconnect_to`], placed by `random`.
    fn first_reconnect(&self, random: u32) -> Duration {
        let from = self.options.first_reconnect_from;
        let span = self.options.first_reconnect_to.saturating_sub(from);
        let span = u128::from(u64::try_from(span.as_nanos()).unwrap_or(u64::MAX));
        let offset = span
            .checked_mul(u128::from(random))
            .and_then(|scaled| scaled.checked_div(u128::from(u32::MAX)))
            .and_then(|nanos| u64::try_from(nanos).ok())
            .unwrap_or_default();
        from.saturating_add(Duration::from_nanos(offset))
    }

    /// Sleeps for `delay` while still taking commands. A read's [`Command::Retry`] ends it only
    /// when the relay was reached, [`Command::Wake`] and the app's network switch always.
    ///
    /// `rest` is `Some((attempt, backoff))` when the wait is a rest. A command that makes the
    /// session stop resting (a payments claim arrived) shortens the wait to `backoff`, counted
    /// from its start: the session then waits as one that never rests.
    pub(super) async fn wait(&mut self, delay: Duration, rest: Option<(u32, Duration)>) -> WaitEnd {
        let started = Instant::now();
        let mut until = deadline_after(delay);
        let mut resting = rest;
        loop {
            tokio::select! {
                biased;
                () = self.cancel.cancelled() => return WaitEnd::Stopped,
                () = self.pause.switched() => return WaitEnd::Woken,
                command = self.commands.recv() => match command {
                    Some(Command::Retry) if self.connect_failures == 0 => return WaitEnd::Due,
                    Some(Command::Wake) => {
                        if resting.is_some() {
                            info!(
                                group = self.shared.group(),
                                mailbox_host = %self.mailbox_host(),
                                reason = "woken",
                                "epicbox mailbox rest ended early"
                            );
                        }
                        return WaitEnd::Woken;
                    }
                    Some(command) => {
                        self.apply_offline(command);
                        if let Some((attempt, backoff)) = resting
                            && self.rest().is_none()
                        {
                            resting = None;
                            self.shared.note(HealthNote::Resting(None));
                            debug!(
                                group = self.shared.group(),
                                owner = self.owners(),
                                "epicbox mailbox claimed by payments, rest ends"
                            );
                            self.set_state(MuxState::Waiting { attempt, delay: backoff });
                            until = until.min(started.checked_add(backoff).unwrap_or(until));
                        }
                    }
                    None => return WaitEnd::Stopped,
                },
                () = sleep_until(until) => return WaitEnd::Due,
            }
        }
    }

    /// An answer that was settled while no socket owned the message. A stored message is
    /// remembered, so that the relay's redelivery is acknowledged without being handled again.
    fn settle_offline(&mut self, id: &RelayMessageId, handled: Handled) {
        if handled == Handled::Stored {
            self.stored.insert(id.clone());
        }
    }

    fn apply_offline(&mut self, command: Command) {
        match command {
            Command::Set {
                owner,
                merge,
                identities,
                reply,
            } => {
                let _ = reply.send(
                    self.reconcile(owner, merge, identities)
                        .map(|done| done.claimed()),
                );
            }
            Command::Settle { id, handled } => self.settle_offline(&id, handled),
            Command::Add { identity, reply } => {
                let _ = reply.send(self.add_claimed(identity));
            }
            Command::Remove { key, reply } => {
                let _ = reply.send(self.remove_claimed(&key).is_some());
            }
            Command::Cancel { reply, .. } => {
                let _ = reply.send(Err(MuxError::NotConnected));
            }
            // The relay pushes the cancellation again on the next attach or resume.
            Command::CancelAck { .. } => {}
            Command::Post { reply, .. } => {
                let _ = reply.send(Err(MuxPostNotSent::NoSocket.into()));
            }
            Command::Waiting { reply, .. } => {
                let _ = reply.send(Err(MuxError::NotConnected));
            }
            Command::Retry | Command::Wake => {}
            Command::TakeBack => {
                self.reclaim(None);
            }
        }
    }

    pub(super) async fn session(&mut self) -> Result<End, Lost> {
        let endpoint = self.settings.endpoint.clone();
        let connect_timeout = self.settings.connect_timeout;
        let mut connection = tokio::select! {
            biased;
            () = self.cancel.cancelled() => return Ok(End::Stopped),
            () = self.pause.switched() => return Err(self.switch_loss()),
            opened = Connection::open(self.connector.as_ref(), &endpoint, connect_timeout) => {
                opened.map_err(Lost::Connect)?
            }
        };
        self.opened_at = Some(Instant::now());
        self.connect_failures = 0;
        self.shared.unreachable.store(false, Ordering::Relaxed);
        bump(&self.shared.counters.sockets_opened);
        let negotiated = tokio::select! {
            biased;
            () = self.cancel.cancelled() => {
                connection.close().await;
                return Ok(End::Stopped);
            }
            () = self.pause.switched() => {
                connection.close().await;
                return Err(self.switch_loss());
            }
            negotiated = Self::negotiate(&self.settings, &mut connection) => negotiated,
        };
        let negotiated = match negotiated {
            Ok(negotiated) => negotiated,
            Err(Refusal::NotOffered) => {
                info!("epicbox relay does not offer mux/1");
                self.shared.greeted(false);
                connection.close().await;
                return Ok(End::NotOffered);
            }
            Err(Refusal::Rejected(error)) if !self.offered => {
                // A relay that has never offered mux/1 and answers the greeting with an error
                // will not carry the session; the caller has the 3.0.0 listener for it.
                info!(error = %ErrorChain(&error), "epicbox relay answered the mux/1 greeting with an error");
                self.shared.greeted(false);
                connection.close().await;
                return Ok(End::NotOffered);
            }
            Err(Refusal::Silent(error)) if !self.offered => {
                self.greeting_timeouts = self.greeting_timeouts.saturating_add(1);
                connection.close().await;
                if self.greeting_timeouts >= MAX_GREETING_TIMEOUTS {
                    info!("epicbox relay does not answer the mux/1 greeting");
                    self.shared.greeted(false);
                    return Ok(End::NotOffered);
                }
                return Err(Lost::Handshake(error));
            }
            Err(Refusal::Rejected(error) | Refusal::Silent(error) | Refusal::Failed(error)) => {
                connection.close().await;
                return Err(Lost::Handshake(error));
            }
        };
        self.offered = true;
        self.shared.greeted(true);
        self.greeting_timeouts = 0;
        self.mailbox_cap = negotiated
            .limits
            .mailboxes_per_socket
            .clamp(1, MAX_MAILBOXES_PER_SOCKET);
        self.publish_layout();
        debug!(
            attach_per_frame = negotiated.limits.attach_per_frame,
            mailboxes_per_socket = negotiated.limits.mailboxes_per_socket,
            inflight_per_socket = negotiated.limits.inflight_per_socket,
            "epicbox mux negotiated"
        );
        let mut link = Link::new(connection, negotiated, self.settings.response_timeout);
        let result = self.run_link(&mut link).await;
        link.connection.close().await;
        // The relay offers unsettled mail again on the next socket.
        self.shared.purge(None);
        result.map(|()| End::Stopped)
    }

    async fn run_link(&mut self, link: &mut Link) -> Result<(), Lost> {
        self.begin(link).await?;
        self.serve(link).await
    }

    /// Resumes with the token, or attaches every mailbox with signatures. A mailbox another
    /// socket took over stays with it until its hold-off ends: a reconnect is no reason to take
    /// it back, or two installs would trade it on every lost socket.
    async fn begin(&mut self, link: &mut Link) -> Result<(), Lost> {
        let now = Instant::now();
        self.reclaim(Some(now));
        if let Some(until) = self.replaced.values().max() {
            info!(
                group = self.shared.group(),
                mailbox_host = %self.mailbox_host(),
                mailboxes = self.replaced.len(),
                hold_s = until.saturating_duration_since(now).as_secs(),
                "epicbox mux mailboxes still held off for another socket"
            );
        }
        if self
            .entries
            .values()
            .all(|entry| self.replaced.contains_key(&entry.key))
        {
            self.token = None;
            self.mark_ready(link);
            return Ok(());
        }
        // A token is single use: the relay has spent it once the frame is sent, so it is not
        // kept. A reply that never arrives is answered by a signed attach on the next socket.
        if let Some(token) = self.token.take() {
            bump(&self.shared.counters.resumes);
            link.resume_pending = true;
            link.send(
                |reference| MuxClientFrame::Resume { reference, token },
                PendingKind::Resume,
            )
            .await
        } else {
            let all = self.unattached(link);
            self.attach(link, all).await
        }
    }

    /// Forgets the takeovers whose hold-off ended by `now`, or all of them for `None`, so that
    /// [`Manager::unattached`] lists those mailboxes again. Returns whether one was forgotten.
    fn reclaim(&mut self, now: Option<Instant>) -> bool {
        let before = self.replaced.len();
        self.replaced
            .retain(|_, until| now.is_some_and(|now| *until > now));
        if self.replaced.len() == before {
            return false;
        }
        info!(
            group = self.shared.group(),
            mailbox_host = %self.mailbox_host(),
            mailboxes = before.saturating_sub(self.replaced.len()),
            reason = if now.is_some() { "expired" } else { "taken_back" },
            "epicbox mux hold-off ended"
        );
        let kept: std::collections::BTreeSet<String> = self.replaced.keys().cloned().collect();
        self.shared.layout().replaced = kept;
        true
    }

    /// Attaches again the mailboxes whose takeover was forgotten, unless a resume in flight will.
    async fn attach_reclaimed(
        &mut self,
        link: &mut Link,
        now: Option<Instant>,
    ) -> Result<(), Lost> {
        if self.reclaim(now) && !link.resume_pending {
            info!("epicbox mux attaching again the mailboxes another socket took over");
            let all = self.unattached(link);
            self.attach(link, all).await?;
        }
        Ok(())
    }

    /// Attaches again, on the same socket, the mailboxes whose `internal` back-off ended. A
    /// resume in flight attaches them once it is answered, as they are no longer waiting.
    async fn retry_attach(&mut self, link: &mut Link) -> Result<(), Lost> {
        let due = link.take_due_retries(Instant::now());
        if link.resume_pending {
            return Ok(());
        }
        let again: Vec<usize> = due
            .into_iter()
            .filter(|index| {
                !link.attached.contains(index)
                    && self
                        .entries
                        .get(index)
                        .is_some_and(|entry| !self.replaced.contains_key(&entry.key))
            })
            .collect();
        if again.is_empty() {
            return Ok(());
        }
        debug!(
            mailboxes = again.len(),
            "epicbox mux attaching again after an internal error"
        );
        self.attach(link, again).await
    }

    pub(super) fn mark_ready(&self, link: &mut Link) {
        if !link.ready {
            link.ready = true;
            *self.shared.last_error() = None;
            self.shared.note(HealthNote::Attached);
            self.set_state(MuxState::Attached);
        }
    }

    /// Attaches the mailboxes `indexes` with signatures over the socket challenge, in frames of
    /// at most the relay's limit. On a socket that negotiated the host-bound form each signature
    /// covers `epicbox-attach/1:<host>:<challenge>` and the entry names the host.
    pub(super) async fn attach(&self, link: &mut Link, indexes: Vec<usize>) -> Result<(), Lost> {
        let per_frame = link.limits.attach_per_frame.clamp(1, MAX_ATTACH_PER_FRAME);
        for chunk in indexes.chunks(per_frame) {
            let mut mailboxes = Vec::with_capacity(chunk.len());
            let mut sent = Vec::with_capacity(chunk.len());
            let bound = link.attach_host.is_some();
            for index in chunk {
                let Some(entry) = self.entries.get(index) else {
                    continue;
                };
                let host = link.attach_host.clone();
                let text = attach_text(host.as_deref(), link.challenge.as_str());
                let signature = signed(&text, entry.identity.secret())
                    .map_err(|error| Lost::Client(ClientError::Frame(error)))?;
                bump(&self.shared.counters.signatures);
                mailboxes.push(AttachEntry {
                    address: entry.key.clone(),
                    signature,
                    host,
                });
                sent.push(*index);
                link.asked.insert(*index);
            }
            if mailboxes.is_empty() {
                continue;
            }
            bump(&self.shared.counters.attaches);
            link.send(
                |reference| MuxClientFrame::Attach {
                    reference,
                    mailboxes,
                },
                PendingKind::Attach {
                    indexes: sent,
                    bound,
                },
            )
            .await?;
        }
        if link.pending.is_empty() {
            self.mark_ready(link);
        }
        Ok(())
    }

    pub(super) async fn serve(&mut self, link: &mut Link) -> Result<(), Lost> {
        let ping_every = self.settings.ping_interval;
        let silence_limit = ping_every.saturating_mul(2);
        let response_timeout = self.settings.response_timeout;
        let route = link.connection.route;
        let mut pings = interval_at(deadline_after(ping_every), ping_every);
        pings.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut probes = self.options.waiting_every.map(|every| {
            let mut probes = interval_at(deadline_after(every), every);
            probes.set_missed_tick_behavior(MissedTickBehavior::Delay);
            probes
        });
        loop {
            let ack_due = link.ack_due;
            let expiry = link.next_expiry();
            let reclaim_at = self.replaced.values().min().copied();
            let retry_at = link.next_attach_retry();
            let wake = tokio::select! {
                biased;
                () = self.cancel.cancelled() => Wake::Cancel,
                () = self.pause.switched() => Wake::Switched,
                command = self.commands.recv() => Wake::Command(command),
                text = link.connection.receive_text() => Wake::Text(text),
                () = sleep_until_opt(ack_due) => Wake::AckDue,
                () = sleep_until_opt(expiry) => Wake::Expired,
                _ = pings.tick() => Wake::Ping,
                () = tick_opt(&mut probes) => Wake::Probe,
                () = self.connector.route_changed(&self.settings.endpoint, route) => Wake::Route,
                () = sleep_until_opt(reclaim_at) => Wake::Reclaim,
                () = sleep_until_opt(retry_at) => Wake::RetryAttach,
            };
            match wake {
                Wake::Cancel | Wake::Command(None) => {
                    self.leave(link).await;
                    return Ok(());
                }
                Wake::Command(Some(command)) => self.apply_online(link, command).await?,
                Wake::Text(text) => {
                    self.handle_text(link, &text?).await?;
                    if std::mem::take(&mut link.fallback_attach) {
                        let all = self.unattached(link);
                        self.attach(link, all).await?;
                    }
                }
                Wake::AckDue => self.flush_acks(link).await?,
                Wake::Expired => {
                    let now = Instant::now();
                    if link.pending.values().any(|pending| pending.deadline <= now) {
                        return Err(Lost::Client(ClientError::Timeout {
                            awaiting: Awaiting::Answer,
                        }));
                    }
                }
                Wake::Ping => {
                    if link.connection.idle_for() > silence_limit {
                        return Err(Lost::Client(ClientError::Timeout {
                            awaiting: Awaiting::Traffic,
                        }));
                    }
                    timeout(response_timeout, link.connection.ping())
                        .await
                        .map_err(|_| {
                            Lost::Client(ClientError::Timeout {
                                awaiting: Awaiting::Traffic,
                            })
                        })??;
                }
                Wake::Probe => self.probe(link).await?,
                Wake::Reclaim => self.attach_reclaimed(link, Some(Instant::now())).await?,
                Wake::RetryAttach => self.retry_attach(link).await?,
                Wake::Route => {
                    info!("epicbox relay route changed, reconnecting");
                    self.leave(link).await;
                    return Err(Lost::Rerouted);
                }
                Wake::Switched => {
                    self.leave(link).await;
                    return Err(self.switch_loss());
                }
            }
        }
    }

    /// Why the app's switch ends the socket: a pause, or a reconnect while running.
    fn switch_loss(&mut self) -> Lost {
        match self.pause.look() {
            Switch::Paused => Lost::Paused,
            Switch::Running => Lost::Reconnect,
        }
    }

    /// Sends the acknowledgements still queued, without waiting for their answers.
    async fn leave(&self, link: &mut Link) {
        let _ = timeout(LEAVE_GRACE, self.flush_acks(link)).await;
    }

    pub(super) async fn probe(&mut self, link: &mut Link) -> Result<(), Lost> {
        if !link.ready || link.probe_outstanding || link.attached.is_empty() {
            return Ok(());
        }
        if let Err(next_in) = self.waiting.take(Instant::now()) {
            debug!(
                retry_in_ms = u64::try_from(next_in.as_millis()).unwrap_or(u64::MAX),
                "epicbox mux waiting check skipped by its pace"
            );
            return Ok(());
        }
        bump(&self.shared.counters.waiting_probes);
        link.probe_outstanding = true;
        link.send(
            |reference| MuxClientFrame::Waiting { reference },
            PendingKind::Waiting,
        )
        .await
    }

    async fn apply_online(&mut self, link: &mut Link, command: Command) -> Result<(), Lost> {
        match command {
            Command::Set {
                owner,
                merge,
                identities,
                reply,
            } => match self.reconcile(owner, merge, identities) {
                Ok(done) => {
                    let _ = reply.send(Ok(done.claimed()));
                    for (index, key) in done.removed {
                        link.drop_mailbox(index, key).await?;
                    }
                    // A resume in flight attaches what it missed once it is answered.
                    if !link.resume_pending && !done.added.is_empty() {
                        self.attach(link, done.added).await?;
                    }
                }
                Err(error) => {
                    let _ = reply.send(Err(error));
                }
            },
            Command::Settle { id, handled } => {
                if handled == Handled::Stored {
                    self.stored.insert(id.clone());
                }
                if link.inflight.contains_key(&id) {
                    match handled {
                        Handled::Stored => self.queue_ack(link, id).await?,
                        Handled::Later => self.hold(link, id).await?,
                    }
                }
            }
            Command::Add { identity, reply } => match self.add_claimed(identity) {
                Ok(index) => {
                    let _ = reply.send(Ok(index));
                    // A resume in flight attaches what it missed once it is answered.
                    if !link.resume_pending {
                        self.attach(link, vec![index]).await?;
                    }
                }
                Err(error) => {
                    let _ = reply.send(Err(error));
                }
            },
            Command::Remove { key, reply } => {
                let removed = self.remove_claimed(&key);
                let _ = reply.send(removed.is_some());
                if let Some(index) = removed {
                    link.drop_mailbox(index, key).await?;
                }
            }
            Command::Cancel {
                identity,
                txid,
                reply,
            } => self.send_cancel(link, &identity, txid, reply).await?,
            Command::CancelAck { mailbox, txid } => {
                self.send_cancel_ack(link, mailbox, txid).await?;
            }
            Command::Post { post, reply } => self.send_post(link, post, reply).await?,
            Command::Waiting { socket, reply } => self.ask_waiting(link, socket, reply).await?,
            Command::Retry | Command::Wake => {}
            Command::TakeBack => self.attach_reclaimed(link, None).await?,
        }
        Ok(())
    }

    /// Sends `Waiting` for [`MuxSession::waiting`]. Commands are applied one at a time and an
    /// `Attach` is written before the next one is read, so a claim the caller made earlier is
    /// on the wire ahead of this frame. Acknowledgements still gathered for the ack window go
    /// out first, so mail the caller settled as stored is not counted in the answer. A question
    /// asked while an earlier socket was up, or before this one is ready, is answered as not
    /// connected. Past the session's `Waiting` budget, or while the relay's `rate_limited` pause
    /// lasts, it is answered as paced and nothing is sent.
    async fn ask_waiting(
        &mut self,
        link: &mut Link,
        socket: u64,
        reply: oneshot::Sender<Result<MuxWaiting, MuxError>>,
    ) -> Result<(), Lost> {
        if socket != self.shared.counters.sockets_opened.load(Ordering::Relaxed)
            || !link.ready
            || link.pending_full()
        {
            let _ = reply.send(Err(MuxError::NotConnected));
            return Ok(());
        }
        self.flush_acks(link).await?;
        if link.pending_full() {
            let _ = reply.send(Err(MuxError::NotConnected));
            return Ok(());
        }
        if let Err(retry_after) = self.waiting.take(Instant::now()) {
            let _ = reply.send(Err(MuxError::Paced { retry_after }));
            return Ok(());
        }
        bump(&self.shared.counters.waiting_probes);
        link.send(
            |reference| MuxClientFrame::Waiting { reference },
            PendingKind::Asked { reply },
        )
        .await
    }

    /// Sends `PostSlate` on the socket the caller saw attached, with the post's txid only when
    /// the socket negotiated `txcancel/1`. A post made while an earlier socket was up, or one the
    /// pending table has no room for, is answered as not sent.
    async fn send_post(
        &self,
        link: &mut Link,
        post: Post,
        reply: oneshot::Sender<Result<(), MuxPostError>>,
    ) -> Result<(), Lost> {
        if post.socket != self.shared.counters.sockets_opened.load(Ordering::Relaxed) {
            let _ = reply.send(Err(MuxPostNotSent::NoSocket.into()));
            return Ok(());
        }
        if link.pending_full() {
            let _ = reply.send(Err(MuxPostNotSent::Busy.into()));
            return Ok(());
        }
        let Post {
            from,
            to,
            message,
            txid,
            ..
        } = post;
        let (epicboxtxid, epicboxtxidsig) = match txid.filter(|_| link.cancel) {
            Some((txid, signature)) => (Some(txid), Some(signature)),
            None => (None, None),
        };
        let reply = PostReply::new(reply);
        link.send(
            |reference| MuxClientFrame::PostSlate {
                reference,
                from,
                to,
                str: message.str,
                signature: message.signature.to_der_hex(),
                epicboxtxid,
                epicboxtxidsig,
            },
            PendingKind::Post { reply },
        )
        .await
    }

    /// Sends `CancelTx` when the socket negotiated `txcancel/1`, and answers `Unsupported`
    /// without sending anything when it did not.
    async fn send_cancel(
        &self,
        link: &mut Link,
        identity: &Identity,
        txid: EpicboxTxId,
        reply: oneshot::Sender<Result<MuxCancelOutcome, MuxError>>,
    ) -> Result<(), Lost> {
        if !link.cancel {
            let _ = reply.send(Ok(MuxCancelOutcome::Unsupported));
            return Ok(());
        }
        let form = CancelSignature::negotiated(link.cancel_form);
        let signature = match form.sign(&txid, identity.secret()) {
            Ok(signature) => signature,
            Err(error) => {
                let _ = reply.send(Err(MuxError::Client(ClientError::Frame(error))));
                return Ok(());
            }
        };
        let address = identity.address().key_text();
        let sent = txid.clone();
        link.send(
            |reference| MuxClientFrame::CancelTx {
                reference,
                address,
                epicboxtxid: sent,
                signature,
            },
            PendingKind::Cancel { reply },
        )
        .await
    }

    /// Sends `CancelAck` for a mailbox attached on a socket that negotiated `txcancel/1`.
    pub(super) async fn send_cancel_ack(
        &self,
        link: &mut Link,
        mailbox: usize,
        txid: RelayTxId,
    ) -> Result<(), Lost> {
        if !link.cancel || !link.attached.contains(&mailbox) {
            return Ok(());
        }
        let Some(entry) = self.entries.get(&mailbox) else {
            return Ok(());
        };
        let key = entry.key.clone();
        link.send(
            |reference| MuxClientFrame::CancelAck {
                reference,
                mailbox: key,
                epicboxtxid: txid,
            },
            PendingKind::CancelAck,
        )
        .await
    }
}
