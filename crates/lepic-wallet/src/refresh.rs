// SPDX-License-Identifier: Apache-2.0
// Portions Copyright 2019 The Epic Developers
// Ported from EpicCash/epic-wallet libwallet/src/api_impl/owner.rs,
// libwallet/src/internal/updater.rs (Apache-2.0); see NOTICE and upstream.toml.

//! Refresh: bring stored outputs and transactions in line with the node's UTXO set and kernels,
//! as `epic-wallet`'s `update_wallet_state` does before its scan. The algorithm is in
//! `docs/compat/node-api.md` (refresh), the state mapping in `docs/compat/states.md`.
//!
//! A refresh runs in steps, each stored in its own store transaction: outputs, then kernel
//! confirmations, then received payments another transaction superseded, then finalized or
//! posted transactions whose inputs were spent elsewhere, then TTL expiry, then the watch of
//! transactions that ended unconfirmed ([`crate::release`]). Every step re-reads what it
//! changes inside its transaction, so dropping the future between steps, or a send running at
//! the same time, leaves a consistent store that the next refresh completes.
//!
//! Upstream's update also rescans the last blocks for outputs it does not know; in LEPIC that is
//! a separate [`Wallet::scan`] with [`crate::scan::ScanOptions::update`], run after a refresh.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use jiff::Timestamp;
use lepic_crypto::Commitment;
use lepic_node::{NodeApi, NodeError, OutputLocation};
use lepic_primitives::amount::{Amount, ArithmeticError, Height};
use lepic_primitives::error_chain::ErrorChain;
use lepic_slate::codec::{MediaType, WireSlate};
use lepic_slate::model::Slate;
use lepic_slate::registry::CodecRegistry;
use lepic_store::{
    AccountIndex, OutputRecord, OutputStatus, Recovery, Repositories, SlateStage, StoreError,
    StoredTransaction, TransactionEntry, TxDirection, TxId, TxState, WalletStore,
};
use thiserror::Error;
use tracing::{debug, info, instrument, warn};
use uuid::Uuid;

use crate::cancel::{
    cancel_partner, drop_holdings, pool_kernels, self_send_partner, signed_invoice_payment,
};
use crate::chain::{self, ChainPosition, ImplausibleNodeData};
use crate::codecs;
use crate::error::WalletError;
use crate::event::{Balance, Event, PostedInvoice, SlateId, SupersededReceive};
use crate::finalize::answered_excess;
use crate::finished::forget_given_out;
use crate::invoice::earliest_cutoff;
use crate::lifecycle::Session;
use crate::other_wallet;
use crate::ports::{SecretVault, StoreOpener};
use crate::post_record::in_stem_window;
use crate::recover::{
    kept_for_recovery, open_recoveries, open_recovery, recovering, recovery_entries,
};
use crate::relay_cancel::{RelayCancelResult, RelayEnd};
use crate::release::{RELEASED_WATCH_BLOCKS, lapsed_receipt, record_watch};
use crate::reorg_marks;
use crate::selection::SelectionRequest;
use crate::self_send::SELF;
use crate::send_limit::effective_cutoff;
use crate::state::{StateChange, apply_transition, is_final, reopen_confirmed, state_name};
use crate::wallet::Wallet;

/// Confirmations an unspent output needs to count as spendable, and to be selected for a send,
/// in a wallet that has not set its own ([`Wallet::set_minimum_confirmations`]), when the host
/// chose no other ([`crate::WalletPolicy::default_minimum_confirmations`]): 6. The old GUI
/// wallet counted 3 and `epic-wallet` defaults to 10; ADR 0027 gives the reasons.
pub const DEFAULT_MINIMUM_CONFIRMATIONS: u64 = 6;

pub(crate) const MINIMUM_CONFIRMATIONS_SETTING: &str = "wallet.minimum_confirmations";

/// Blocks after a refresh first saw a received payment with no TTL that its sender has not
/// finalized, after which a refresh ends it: a week of blocks, as long as a released send is
/// watched.
pub const UNFINALIZED_RECEIVE_BLOCKS: u64 = RELEASED_WATCH_BLOCKS;

/// Confirmations up to which a refresh checks that the chain still holds a confirmed
/// transaction: 1,440, a day of blocks, the most a service may require before it counts a
/// payment as final. Within them, a transaction none of whose own outputs the node holds has its
/// kernel looked up on every refresh; one whose kernel is gone too, which a reorganisation took
/// off the chain, is no longer confirmed ([`Wallet::refresh`]). Older confirmations cost no
/// lookup.
pub const CONFIRMATION_RECHECK_BLOCKS: u64 = 1_440;

pub(crate) const LAST_CONFIRMED_SETTING: &str = "refresh.last_confirmed_height";

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RefreshError {
    /// The wallet is locked, or the database failed.
    #[error("wallet operation failed")]
    Wallet(#[from] WalletError),
    /// The node could not be reached or gave an answer that failed validation. Steps already
    /// stored are kept.
    #[error("node request failed")]
    Node(#[from] NodeError),
    /// The node's answer cannot be true. Steps already stored are kept; nothing derived from
    /// the answer is.
    #[error("node data rejected")]
    Implausible(#[from] ImplausibleNodeData),
    #[error("balance out of range")]
    Balance(#[from] ArithmeticError),
}

impl From<StoreError> for RefreshError {
    fn from(error: StoreError) -> Self {
        Self::Wallet(WalletError::Store(error))
    }
}

/// What a refresh did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshOutcome {
    Refreshed(RefreshSummary),
    /// The node's tip is below the height of the last refresh, so it is syncing or on another
    /// fork. Nothing was changed; refresh again once the node has caught up.
    NodeBehind {
        tip: Height,
        last_confirmed: Height,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RefreshSummary {
    /// The node's tip. It raises the last confirmed height as [`Wallet::refresh`] describes.
    pub height: Height,
    /// Unconfirmed outputs found on chain, now unspent.
    pub confirmed_outputs: u64,
    /// Unspent and locked outputs missing from the UTXO set, now spent.
    pub spent_outputs: u64,
    /// Transactions confirmed by one of their outputs or by their kernel.
    pub confirmed_transactions: u64,
    /// Transactions now expired: those past their cutoff that this wallet did not sign as a
    /// payment, and sends whose inputs a reorganisation took for too long.
    pub expired_transactions: u64,
    /// Open or recently confirmed payments left as they are because a node lookup for them
    /// failed or gave an implausible answer; a later refresh decides them. Above zero, the
    /// refresh was partial.
    pub skipped_payments: u64,
}

impl RefreshSummary {
    /// Whether some payments were left for a later refresh ([`Self::skipped_payments`]).
    pub fn is_partial(&self) -> bool {
        self.skipped_payments > 0
    }
}

#[derive(Debug, Default)]
struct StepOutcome {
    confirmed_outputs: u64,
    spent_outputs: u64,
    changes: Vec<StateChange>,
}

/// What a refresh knows of the chain when it applies the node's answers.
#[derive(Debug, Clone, Copy)]
struct ChainSeen {
    tip: Height,
    /// The tip of the refresh before, at which every output still tracked was on chain.
    last_confirmed: Option<Height>,
    coinbase_maturity: u64,
}

/// The tip a refresh counts at, and what [`Wallet::cover`] needs to read it once more.
#[derive(Debug, Clone, Copy)]
struct RefreshTip {
    height: Height,
    position: ChainPosition,
    now: Timestamp,
    read_again: bool,
}

/// A kernel excess and the height below which the kernel cannot be on chain.
pub(crate) type KernelAt = (Commitment, Height);

/// What the chain says of one open payment ([`Wallet::resolve_payment`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Resolved {
    /// The chain holds its kernel. It is confirmed, unless the node is behind the last
    /// refresh; a later refresh then confirms it.
    OnChain,
    /// An input it spends is gone and neither the pool nor the chain holds its kernel, so it
    /// can never be mined: it was closed now.
    SpentElsewhere,
    /// The node's pool holds its kernel, so it may still be mined.
    InPool,
    /// Neither: still open. `watch` is its kernel, when it has one, with the floor and the
    /// tip it was looked up between.
    Open {
        watch: Option<(Commitment, Height, Height)>,
    },
}

/// How [`Wallet::cancel`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CancelOutcome {
    /// Cancelled now: its inputs are spendable again.
    Cancelled,
    /// It was cancelled already; nothing changed.
    AlreadyCancelled,
    /// Another wallet on the phrase spent an input of it, so it can never be mined: it was
    /// closed as cancelled, and that input stays spent.
    SpentElsewhere,
}

/// How [`Wallet::recover`] ended.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecoverOutcome {
    /// The recovery was built and pushed; it is as the push left it.
    Recovering(Recovery),
    /// Another wallet on the phrase spent an input of the payment, so it can never be mined
    /// and nothing is left to recover: it was closed as cancelled.
    SpentElsewhere,
}

/// The [`WalletError`] a caller outside the refresh returns for `error`.
pub(crate) fn wallet_error(error: RefreshError) -> WalletError {
    match error {
        RefreshError::Wallet(error) => error,
        RefreshError::Node(error) => WalletError::Node(error),
        RefreshError::Implausible(error) => WalletError::Implausible(error),
        RefreshError::Balance(error) => WalletError::Balance(error),
    }
}

/// What a refresh found out about received payments waiting for their sender.
struct ReceiveOutcome {
    /// Payments whose inputs a refresh saw all unspent for the first time.
    seen_unspent: Vec<TxId>,
    /// Payments whose kernel the chain holds, with its height.
    confirmed: Vec<(TxId, Height)>,
    /// Payments one of whose inputs another transaction spent, with the kernel to watch.
    superseded: Vec<(TxId, Uuid, KernelAt)>,
}

/// A received payment waiting for its sender: the inputs its slate spends, the unconfirmed
/// outputs it would create here, and the kernel the sender would finalize it to.
#[derive(Debug, Clone)]
struct WaitingReceive {
    tx_id: TxId,
    slate_id: Uuid,
    inputs: Vec<Commitment>,
    outputs: Vec<Commitment>,
    kernel: Option<KernelAt>,
    /// A refresh found every input unspent before.
    inputs_seen: bool,
}

/// An open send, or a finalized or posted transaction: the inputs its slate spends, this
/// wallet's and for a final slate the other party's, the height the slate was made at, and its
/// kernel once known ([`pending_kernel`]; a send nobody answered has none).
#[derive(Debug, Clone)]
struct PendingPost {
    tx_id: TxId,
    inputs: Vec<Commitment>,
    /// The inputs this wallet holds, with the height it stored each at.
    own: BTreeMap<Commitment, Height>,
    height: Height,
    kernel: Option<KernelAt>,
}

impl PendingPost {
    /// Whether a node whose tip is `tip` and which no longer holds `input` unspent shows it spent.
    /// The other party's inputs were confirmed at or below the height the slate was made at, so
    /// a node whose tip is not past it, one still syncing, may simply not have them. This
    /// wallet's own count once the tip reaches the height it stored each at ([`tip_reaches`]),
    /// whatever the slate's height.
    fn shows_spent(&self, input: &Commitment, tip: Height) -> bool {
        self.own
            .get(input)
            .map_or(tip > self.height, |stored| tip_reaches(*stored, tip))
    }
}

/// A pending post that can never be mined, as [`Wallet::end_spent_posts`] ends it.
#[derive(Debug, Clone)]
struct SpentPost {
    tx_id: TxId,
    /// The kernel to keep watching, from the floor it was looked up from, once known.
    watch: Option<KernelAt>,
    /// Inputs this wallet held that another wallet spent; empty when no input of this wallet
    /// is gone or a transaction of its own spent them.
    lost: Vec<Commitment>,
}

/// What became of the gone inputs of a pending post, as [`Wallet::end_spent_posts`] tells.
#[derive(Debug, Clone)]
enum Lost {
    /// Gone for good: these inputs this wallet held another wallet spent, none when a
    /// transaction of its own did or no input of this wallet is gone.
    Spent(Vec<Commitment>),
    /// These inputs this wallet held left the chain with the blocks of their makers.
    Reorged(Vec<Commitment>),
    /// Not known yet: the node refused a lookup.
    Wait,
}

/// An open transaction whose kernel can confirm it: one with no change output.
#[derive(Debug, Clone, Copy)]
struct KernelLookup {
    tx_id: TxId,
    excess: Commitment,
    min_height: Height,
}

impl<N, S, V> Wallet<N, S, V>
where
    N: NodeApi + 'static,
    S: StoreOpener + 'static,
    V: SecretVault + 'static,
{
    /// Refreshes every account against the node: asks it for every output not stored as spent,
    /// checks that the chain still holds each transaction confirmed within the last
    /// [`CONFIRMATION_RECHECK_BLOCKS`], by one of its outputs or else its kernel, and reopens
    /// one it no longer holds (`confirmed` back to `posted`, `received` or `sent`, its
    /// confirmation height cleared), marks the outputs it holds unspent and confirms their
    /// transactions, marks unspent and locked ones it does not hold spent once a second
    /// request misses them too, confirms open
    /// transactions with no change output by their kernel, and expires transactions at or past
    /// their TTL cutoff, or a send at or past its local cutoff
    /// ([`crate::send::SendRequest::local_ttl_blocks`]), releasing their inputs. A payment this
    /// wallet signed, finalized, posted or of an invoice, is never expired at a cutoff, since it
    /// may still be mined: it keeps its inputs until it confirms, is cancelled or is recovered
    /// ([`Wallet::recover`]). An invoice this wallet issued expires at the cutoff from which
    /// [`Wallet::post`] no longer posts it.
    /// One that can never be mined, because an input it spends is gone from the chain while
    /// neither the node's pool nor its chain holds its kernel, is cancelled. Either stays
    /// watched as below. Then it records where each finalized or posted
    /// transaction this wallet may post stands at the node, and pushes none of them: a posted
    /// one that neither the pool nor the chain holds is told by [`Event::NotPosted`] and is
    /// posted again only by [`Wallet::post`]. Last, it looks for each transaction that was
    /// released, cancelled or expired although its peer may still complete it: by its kernel
    /// for [`crate::release::RELEASED_WATCH_BLOCKS`] after a send ended and
    /// [`crate::release::ENDED_RECEIVE_WATCH_BLOCKS`] after a received payment ended, then by
    /// its outputs, with no end. A received payment its sender's TTL ended with nothing
    /// posted is not looked for. One found moves from `cancelled` or `expired` to `confirmed`
    /// and has its outputs stored as unspent.
    ///
    /// Unspent outputs gone from the chain that no transaction here spent were spent by another
    /// wallet on the same recovery phrase: they become one confirmed outgoing entry per account
    /// of origin `OtherWallet` ([`crate::legacy_history::TxOrigin`]), raised as
    /// [`Event::Transaction`]; [`Wallet::refresh_scan`] after the refresh finds their change.
    /// Until a completed scan covers its blocks, such an entry rests on the node's answers
    /// alone and its details say it is unverified.
    ///
    /// The tip must be plausible: below the bounds [`crate::chain`] describes. Output and
    /// kernel heights must not be above the tip. An output or confirming kernel above it has
    /// the tip asked for once more, and a second tip that reaches it, is plausible and agrees
    /// with the first replaces the first. Before expiring anything the tip is asked for
    /// again, unless it already was, and the two must agree. When the tip expired nothing, it
    /// raises the last confirmed height if it is at most [`crate::chain::TIP_STEP_BLOCKS`]
    /// above it; a tip further ahead is held until a later refresh or scan sees the chain at
    /// or above it.
    ///
    /// Marks a send over stock Epicbox that a day has left unanswered, once, and raises
    /// [`Event::DeliveryChanged`] as uncertain for it: such a receiver cannot say that it
    /// refused the payment. The send stays `sent`.
    ///
    /// Emits [`Event::Transaction`] for every state change and one [`Event::Balance`] per
    /// account, computed as [`Wallet::balance`] computes it, at the highest confirmed tip
    /// rather than a tip held as pending. Returns [`RefreshOutcome::NodeBehind`], changing nothing, when the node's tip
    /// is below the last refresh's height.
    ///
    /// Fails with [`RefreshError::Node`], [`RefreshError::Implausible`], or
    /// [`WalletError::Locked`] inside [`RefreshError::Wallet`]. Steps stored before a failure
    /// are kept.
    #[instrument(skip_all, fields(wallet = %self.config().name))]
    pub async fn refresh(&self) -> Result<RefreshOutcome, RefreshError> {
        let session = self.session()?;
        let node = &self.ports().node;
        let tip = node.get_tip().await?;
        self.watch_chain(&session, &tip).await;
        let now = self.ports().clock.now();
        let known_tip = tip.height;
        let known = {
            let session = Arc::clone(&session);
            let height = tip.height;
            self.blocking(move |_, _| Ok(session.store.read(|repos| known_state(repos, height))))
                .await??
        };
        chain::check_tip(self.config().network, &known.position, tip.height, now)?;
        if let Some(last_confirmed) = known.last_confirmed
            && tip.height < last_confirmed
        {
            warn!(height = %tip.height, "refresh skipped behind the last confirmed height");
            return Ok(RefreshOutcome::NodeBehind {
                tip: tip.height,
                last_confirmed,
            });
        }
        let mut tip = RefreshTip {
            height: tip.height,
            position: known.position,
            now,
            read_again: false,
        };
        let mut tracked = known.tracked;
        let mut found = self.locate(&tracked, &mut tip).await?;
        let candidates = self
            .check_candidates(&session.coinbase_blocks, &known.candidates, known_tip)
            .await?;
        for location in candidates.found {
            // A candidate or an orphan is unconfirmed, at the height of the block checked.
            tracked.push(ReadOutput {
                commitment: location.commitment,
                status: OutputStatus::Unconfirmed,
                height: location.height,
            });
            found.insert(location.commitment, location);
        }
        let expired = candidates.expired;
        let found_outputs: BTreeSet<Commitment> = found.keys().copied().collect();
        let mut summary = RefreshSummary::default();
        let mut skips = Skips::default();
        self.recheck_confirmed(
            &session,
            &found_outputs,
            &mut tip,
            now,
            &mut skips,
            &mut summary,
        )
        .await?;

        let seen = ChainSeen {
            tip: tip.height,
            last_confirmed: known.last_confirmed,
            coinbase_maturity: self.config().network.params().coinbase_maturity(),
        };
        let outcome = {
            let session = Arc::clone(&session);
            self.blocking(move |_, config| {
                let codecs = codecs::legacy(config.network.params().default_base_fee());
                Ok(session.store.write(|repos| {
                    apply_outputs(repos, &codecs, &tracked, &found, &expired, seen, now)
                }))
            })
            .await??
        };
        session.coinbase_blocks.replace(candidates.checked);

        summary.confirmed_outputs = outcome.confirmed_outputs;
        summary.spent_outputs = outcome.spent_outputs;
        self.record_changes(&mut summary, outcome.changes, "outputs_on_chain");

        self.decide_payments(
            &session,
            &mut tip,
            now,
            &found_outputs,
            &mut skips,
            &mut summary,
        )
        .await?;

        self.emit_balances(&session).await?;
        summary.skipped_payments = skips.count();
        info!(
            height = %tip.height,
            skipped = summary.skipped_payments,
            "refresh completed"
        );
        Ok(RefreshOutcome::Refreshed(summary))
    }

    /// Where the chain holds the kernel with `excess`, or `None` when the node knows none at or
    /// above `min_height` (any height when `None`), up to its current tip. Reads the node alone
    /// and changes nothing in the wallet.
    ///
    /// Fails with [`WalletError::Node`], which is [`NodeError::Offline`] in an offline session.
    pub async fn kernel_on_chain(
        &self,
        excess: &Commitment,
        min_height: Option<Height>,
    ) -> Result<Option<KernelLocation>, WalletError> {
        if self.config().offline {
            return Err(WalletError::Node(NodeError::Offline));
        }
        debug!(excess = %excess.to_hex(), "kernel lookup");
        let located = self
            .ports()
            .node
            .get_kernel(excess, min_height, None)
            .await
            .map_err(WalletError::Node)?;
        Ok(located.map(|kernel| KernelLocation {
            height: kernel.height,
            mmr_index: kernel.mmr_index,
        }))
    }

    /// The steps of a refresh after its outputs are applied: every open payment is decided from
    /// the chain, released sends are watched, recoveries settle and posts are looked up at the
    /// node. A payment a node answer failed for is left in `skips` for the next refresh.
    #[allow(clippy::too_many_arguments)]
    async fn decide_payments(
        &self,
        session: &Arc<Session<S::Store>>,
        tip: &mut RefreshTip,
        now: Timestamp,
        found_outputs: &BTreeSet<Commitment>,
        skips: &mut Skips,
        summary: &mut RefreshSummary,
    ) -> Result<(), RefreshError> {
        self.confirm_kernels(session, tip, now, skips, summary)
            .await?;
        self.report_pooled_invoices(session, skips).await?;
        self.end_superseded(session, found_outputs, tip, now, skips, summary)
            .await?;
        self.end_spent_posts(session, tip, |_| true, now, skips, summary)
            .await?;

        summary.height = tip.height;
        self.expire_unheld(session, found_outputs, tip, now, skips, summary)
            .await?;
        self.mark_unanswered(session, now).await?;
        self.sweep_reorg_marks(session).await?;
        // Before the recoveries settle: a payment mined first ends its own recovery.
        let changes = self.watch_released(session, tip.height, now, skips).await?;
        self.record_changes(summary, changes, "kernel_on_chain");
        let changes = self
            .settle_recoveries(session, tip.height, now, skips)
            .await?;
        self.record_changes(summary, changes, "recovery_settled");
        self.watch_posts(session, tip.height, now, skips).await;
        Ok(())
    }

    /// Looks up the kernels of the transactions waiting to confirm and confirms those the
    /// chain holds. Returns the transactions whose kernel the node did not find. A failed
    /// lookup leaves its transaction to a later refresh ([`Skips`]).
    async fn confirm_kernels(
        &self,
        session: &Arc<Session<S::Store>>,
        tip: &mut RefreshTip,
        now: Timestamp,
        skips: &mut Skips,
        summary: &mut RefreshSummary,
    ) -> Result<(), RefreshError> {
        let codecs = codecs::legacy(self.config().network.params().default_base_fee());
        let lookups = {
            let session = Arc::clone(session);
            self.blocking(move |_, _| {
                Ok(session.store.read(|repos| kernel_lookups(repos, &codecs)))
            })
            .await??
        };
        let mut mined = Vec::new();
        for lookup in lookups {
            let answer = self
                .chain_kernel(tip, (lookup.excess, lookup.min_height), true)
                .await;
            if let Some((Some(height), _)) = skips.answer([lookup.tx_id], "kernel", answer)? {
                mined.push((lookup.tx_id, height));
            }
        }
        let ids: Vec<TxId> = mined.iter().map(|(tx_id, _)| *tx_id).collect();
        let changes = self
            .confirm_mined(session, mined, (tip.height, OutputRead::Required), now)
            .await;
        if let Some(changes) = skips.answer(ids, "inputs", changes)? {
            self.record_changes(summary, changes, "kernel_on_chain");
        }
        Ok(())
    }

    /// Looks `kernel` up on chain as [`find_kernel`] does. A kernel found above the
    /// tip has the tip read once more ([`Self::cover`]), and its height must then lie between
    /// the floor and the tip. Returns the height of the block that holds it, if any, and the
    /// floor.
    async fn chain_kernel(
        &self,
        tip: &mut RefreshTip,
        kernel: KernelAt,
        to_tip: bool,
    ) -> Result<(Option<Height>, Height), RefreshError> {
        let node = &self.ports().node;
        let (found, floor) = find_kernel(node, kernel, tip.height, to_tip).await?;
        let Some(height) = found else {
            return Ok((None, floor));
        };
        self.cover(tip, height).await?;
        chain::check_kernel_height(height, floor, tip.height)?;
        Ok((Some(height), floor))
    }

    /// Confirms each of `mined`, open payments whose kernel the chain holds in the block at
    /// the height given, and settles their own outputs in the same store write: each
    /// unconfirmed output (their change) the node holds is unspent at its height, and each
    /// unconfirmed output and locked input that the node misses in two answers is spent; one
    /// missed once stays as it is for a refresh. Change gone that way was spent by another wallet on the phrase and is
    /// recorded as its spend ([`other_wallet::record`]) unless a restore scan is still to run,
    /// as for any output of this wallet that another wallet spent. An open recovery's pair is
    /// left to the recovery. `tip` is a tip of the node; below the height the wallet last
    /// refreshed at, the node may lack outputs that are on chain, so nothing is written and a
    /// later refresh confirms them. The confirmation and the settling go together, so the
    /// balance never loses the change of a confirmed payment. With [`OutputRead::Optional`],
    /// for one payment decided outside a refresh, a failed output read is logged and the
    /// payment confirmed all the same, since its kernel is on chain: its outputs are left to
    /// the next refresh and count as pending meanwhile. Returns the state changes.
    pub(crate) async fn confirm_mined(
        &self,
        session: &Arc<Session<S::Store>>,
        mined: Vec<(TxId, Height)>,
        (tip, outputs): (Height, OutputRead),
        now: Timestamp,
    ) -> Result<Vec<StateChange>, RefreshError> {
        if mined.is_empty() {
            return Ok(Vec::new());
        }
        let (held, refreshed) = {
            let session = Arc::clone(session);
            let ids: Vec<TxId> = mined.iter().map(|(tx_id, _)| *tx_id).collect();
            self.blocking(move |_, _| {
                Ok(session.store.read(|repos| {
                    let mut held = Vec::new();
                    for tx_id in ids {
                        held.extend(
                            repos
                                .outputs_of_transaction(tx_id)?
                                .into_iter()
                                .filter(|output| {
                                    matches!(
                                        output.status,
                                        OutputStatus::Unconfirmed | OutputStatus::Locked
                                    )
                                })
                                .map(|output| output.id.commitment),
                        );
                    }
                    Ok::<_, StoreError>((held, last_confirmed(repos)?))
                }))
            })
            .await??
        };
        if refreshed.is_some_and(|refreshed| tip < refreshed) {
            debug!(tip = %tip, "payments on chain left for a refresh: the node is behind");
            return Ok(Vec::new());
        }
        let read = if held.is_empty() {
            Ok(OutputsRead::default())
        } else {
            self.read_twice(&held).await
        };
        let read = match (read, outputs) {
            (Ok(read), _) => read,
            (Err(error), OutputRead::Optional) => {
                for (tx_id, _) in &mined {
                    warn!(
                        tx_id = %tx_id,
                        error = %ErrorChain(&error),
                        "outputs of a payment on chain left for the next refresh"
                    );
                }
                OutputsRead::default()
            }
            (Err(error), OutputRead::Required) => return Err(error),
        };
        let session = Arc::clone(session);
        self.blocking(move |_, _| {
            Ok(session
                .store
                .write(|repos| settle_mined(repos, &mined, &read, tip, now)))
        })
        .await?
    }

    /// Confirms the open payment `tx_id`, whose kernel a node answer outside a refresh found
    /// at `height`, looked up from `floor`, as a refresh does ([`Self::confirm_mined`]), at
    /// the node's tip read now. Returns the state changes, already announced.
    pub(crate) async fn confirm_on_chain(
        &self,
        session: &Arc<Session<S::Store>>,
        tx_id: TxId,
        (height, floor): (Height, Height),
    ) -> Result<Vec<StateChange>, RefreshError> {
        let tip = self.ports().node.get_tip().await?.height;
        chain::check_kernel_height(height, floor, tip)?;
        let now = self.ports().clock.now();
        let changes = self
            .confirm_mined(
                session,
                vec![(tx_id, height)],
                (tip, OutputRead::Optional),
                now,
            )
            .await?;
        self.record_changes(
            &mut RefreshSummary::default(),
            changes.clone(),
            "kernel_on_chain",
        );
        Ok(changes)
    }

    /// Raises [`Event::InvoicePosted`] for each paid invoice in `unposted` whose kernel the
    /// node's pool holds: the issuer finalized and posted it, and may not say so (a vendor
    /// checkout's shop sends no notice). Once per payment per open wallet. The pool is asked
    /// only when one is not reported yet; a failed lookup is logged and left to the next
    /// refresh, since nothing is stored.
    async fn report_pooled_invoices(
        &self,
        session: &Arc<Session<S::Store>>,
        skips: &mut Skips,
    ) -> Result<(), RefreshError> {
        let codecs = codecs::legacy(self.config().network.params().default_base_fee());
        let unposted = {
            let session = Arc::clone(session);
            self.blocking(move |_, _| {
                Ok(session
                    .store
                    .read(|repos| unposted_payments(repos, &codecs)))
            })
            .await??
        };
        let unposted: Vec<_> = {
            let reported = self.pool_posted();
            unposted
                .into_iter()
                .filter(|(tx_id, _, _)| !reported.contains(tx_id))
                .collect()
        };
        if unposted.is_empty() {
            return Ok(());
        }
        let Some(pool) = skips.pool(pool_kernels(&self.ports().node).await)? else {
            return Ok(());
        };
        for (tx_id, slate_id, excess) in unposted {
            if !pool.contains(&excess) || !self.pool_posted().insert(tx_id) {
                continue;
            }
            debug!(tx_id = %tx_id, "paid invoice found in the node pool");
            self.emit(Event::InvoicePosted(PostedInvoice {
                tx_id,
                slate_id,
                excess,
            }));
        }
        Ok(())
    }

    /// Checks that the chain still holds the transactions confirmed within the last
    /// [`CONFIRMATION_RECHECK_BLOCKS`]: one of its own outputs among those `found`, or else its
    /// kernel. A kernel mined again at another height moves the confirmation height; a kernel
    /// the chain no longer holds reopens the transaction ([`reopen`]).
    async fn recheck_confirmed(
        &self,
        session: &Arc<Session<S::Store>>,
        found: &BTreeSet<Commitment>,
        tip: &mut RefreshTip,
        now: Timestamp,
        skips: &mut Skips,
        summary: &mut RefreshSummary,
    ) -> Result<(), RefreshError> {
        let base_fee = self.config().network.params().default_base_fee();
        let rechecks = {
            let session = Arc::clone(session);
            let found = found.clone();
            let height = tip.height;
            self.blocking(move |_, _| {
                let codecs = codecs::legacy(base_fee);
                Ok(session
                    .store
                    .read(|repos| confirmed_rechecks(repos, &codecs, height, &found)))
            })
            .await??
        };
        let mut moved = Vec::new();
        let mut gone = Vec::new();
        for recheck in rechecks {
            let answer = self
                .chain_kernel(tip, (recheck.excess, recheck.min_height), true)
                .await;
            match skips.answer([recheck.tx_id], "recheck", answer)? {
                Some((Some(height), _)) if height != recheck.confirmed => {
                    moved.push((recheck.tx_id, height));
                }
                Some((Some(_), _)) | None => {}
                Some((None, _)) => gone.push(recheck.tx_id),
            }
        }
        if moved.is_empty() && gone.is_empty() {
            return Ok(());
        }
        if !gone.is_empty() {
            session.chain_watch.replaced(tip.height);
        }
        let session = Arc::clone(session);
        let height = tip.height;
        let changes = self
            .blocking(move |_, _| {
                let codecs = codecs::legacy(base_fee);
                Ok(session.store.write(|repos| {
                    for (tx_id, height) in &moved {
                        repos.set_confirmed_height(*tx_id, *height)?;
                        debug!(tx_id = %tx_id, height = %height, "confirmation height moved");
                    }
                    let mut changes = Vec::new();
                    for tx_id in &gone {
                        changes.extend(reopen_replaced(repos, &codecs, *tx_id, height, now)?);
                    }
                    Ok::<_, RefreshError>(changes)
                }))
            })
            .await??;
        self.record_changes(summary, changes, "block_replaced");
        Ok(())
    }

    /// Expires the transactions past their cutoff whose kernel neither the pool nor the chain
    /// holds, and that were not pushed within the stem window ([`in_stem_window`]), once a
    /// second tip agrees with the first, and records the receives seen and the
    /// confirmed tip. A send waiting for inputs a reorganisation took gives those not among
    /// `found` back to their makers. Transactions `skips` holds wait for a later refresh.
    async fn expire_unheld(
        &self,
        session: &Arc<Session<S::Store>>,
        found: &BTreeSet<Commitment>,
        tip: &mut RefreshTip,
        now: Timestamp,
        skips: &mut Skips,
        summary: &mut RefreshSummary,
    ) -> Result<(), RefreshError> {
        let node = &self.ports().node;
        let codecs = codecs::legacy(self.config().network.params().default_base_fee());
        let candidates = {
            let session = Arc::clone(session);
            let height = tip.height;
            let skipped = skips.skipped.clone();
            self.blocking(move |_, _| {
                Ok(session.store.read(|repos| {
                    let mut candidates = Vec::new();
                    for (stored, kernel) in expiring(repos, &codecs, height)? {
                        // A push the stempool may hold is not unheld yet.
                        if !skipped.contains(&stored.id)
                            && !in_stem_window(repos, stored.id, now, height)?
                        {
                            candidates.push((stored.id, kernel));
                        }
                    }
                    Ok::<_, RefreshError>(candidates)
                }))
            })
            .await??
        };
        let due = !candidates.is_empty();
        // A tip read again already agreed with the first.
        if due && !tip.read_again {
            let second = node.get_tip().await?;
            chain::check_agreement(tip.height, second.height)?;
        }
        let cleared = self.not_held(&candidates, tip, skips).await?;
        let codecs = codecs::legacy(self.config().network.params().default_base_fee());
        // A push holds the turn until its outcome is recorded, so the write below sees a push
        // made meanwhile and leaves that send to the stem window.
        let posting = if due {
            Some(self.posting_turn().await)
        } else {
            None
        };
        let changes = {
            let session = Arc::clone(session);
            let height = tip.height;
            let found = found.clone();
            self.blocking(move |_, _| {
                Ok(session.store.write(|repos| {
                    // Only a tip that was confirmed by a second one expires anything.
                    let changes = if due {
                        expire_all(repos, &codecs, height, &cleared, &found, now)?
                    } else {
                        Vec::new()
                    };
                    record_receives_seen(repos, height)?;
                    // A tip that expired transactions is not trusted as a reference until a
                    // later refresh sees the chain there without expiring anything.
                    if changes.is_empty() {
                        record_confirmed(repos, height, now)?;
                    }
                    Ok::<_, RefreshError>(changes)
                }))
            })
            .await??
        };
        drop(posting);
        let expired: Vec<TxId> = changes
            .iter()
            .filter(|change| change.to == TxState::Expired)
            .map(|change| change.tx_id)
            .collect();
        self.record_changes(summary, changes, "cutoff_passed");
        self.end_expired_on_relay(expired).await;
        Ok(())
    }

    /// Remembers `tip` for the session, and whether a block the last tip read was in has been
    /// replaced since: the tip is lower, or the block at the last tip's height has another
    /// hash. Best effort: a header the node cannot give is logged and the check skipped.
    async fn watch_chain(&self, session: &Arc<Session<S::Store>>, tip: &lepic_node::Tip) {
        let watch = &session.chain_watch;
        if let Some((height, hash)) = watch.last_tip()
            && (height, hash) != (tip.height, tip.last_block_pushed)
        {
            // Not higher, yet another block: the one the last tip read was replaced.
            if tip.height <= height {
                watch.replaced(tip.height);
            } else {
                match self.ports().node.get_header(height).await {
                    Ok(Some(header)) if header.hash != hash => watch.replaced(tip.height),
                    Ok(_) => {}
                    Err(error) => {
                        debug!(error = %ErrorChain(&error), "header for the last tip not read");
                    }
                }
            }
        }
        watch.saw_tip(tip.height, tip.last_block_pushed);
    }

    /// Deletes the reorganisation marks whose transaction is gone or ended in a way they do not
    /// explain ([`reorg_marks::sweep`]). Reads first, and opens a write only when there is
    /// something to delete.
    async fn sweep_reorg_marks(
        &self,
        session: &Arc<Session<S::Store>>,
    ) -> Result<(), RefreshError> {
        let session = Arc::clone(session);
        self.blocking(move |_, _| {
            if session.store.read(reorg_marks::sweep_due)?.is_empty() {
                return Ok(Ok(()));
            }
            Ok(session.store.write(reorg_marks::sweep))
        })
        .await?
        .map_err(RefreshError::from)
    }

    /// Marks the sends over stock Epicbox left unanswered for a day and raises
    /// [`Event::DeliveryChanged`] as uncertain for each, once, and deletes the marks of sends
    /// that left `sent` ([`crate::unanswered`]). Reads first, and opens a write only when
    /// there is something to change.
    async fn mark_unanswered(
        &self,
        session: &Arc<Session<S::Store>>,
        now: Timestamp,
    ) -> Result<(), RefreshError> {
        let marked = {
            let session = Arc::clone(session);
            self.blocking(move |_, _| {
                match session
                    .store
                    .read(|repos| crate::unanswered::due(repos, now))
                {
                    Ok(due) if due.is_empty() => return Ok(Ok(Vec::new())),
                    Ok(_) => {}
                    Err(error) => return Ok(Err(error)),
                }
                Ok(session
                    .store
                    .write(|repos| crate::unanswered::mark_unanswered(repos, now)))
            })
            .await??
        };
        for send in marked {
            info!(slate_id = %send.slate_id, "send marked unanswered");
            self.emit(Event::DeliveryChanged(crate::event::DeliveryNews {
                slate_id: send.slate_id,
                state: lepic_store::OutboxState::Uncertain,
                route: send.route,
            }));
        }
        Ok(())
    }

    /// Asks the relay to cancel each transaction in `expired`, in turn, after the write that
    /// expired them, with no store transaction open. Expired is final, so each is asked about
    /// at most once.
    ///
    /// Stops at the first transaction whose relay could not be asked or cannot cancel, so many
    /// payments expiring together cost one relay timeout, or one connection, and not one per
    /// payment. The ones left are not asked, now or later.
    async fn end_expired_on_relay(&self, expired: Vec<TxId>) {
        let mut left = expired.into_iter();
        while let Some(tx_id) = left.next() {
            match self.end_on_relay(tx_id).await {
                RelayEnd::Failed => {
                    let count = left.len();
                    if count > 0 {
                        warn!(
                            count,
                            "relay cancellation not asked for the rest: the relay could not be asked"
                        );
                    }
                    return;
                }
                RelayEnd::Answered(RelayCancelResult::Unsupported) => {
                    let count = left.len();
                    if count > 0 {
                        debug!(
                            count,
                            "relay cancellation not asked for the rest: the relay cannot cancel"
                        );
                    }
                    return;
                }
                RelayEnd::NotAsked | RelayEnd::Answered(_) => {}
            }
        }
    }

    /// Raises a balance event per account.
    async fn emit_balances(&self, session: &Arc<Session<S::Store>>) -> Result<(), RefreshError> {
        let session = Arc::clone(session);
        let balances = self
            .blocking(move |_, config| {
                Ok(session
                    .store
                    .read(|repos| balances(repos, config.policy.default_minimum_confirmations)))
            })
            .await??;
        for balance in balances {
            self.emit(Event::Balance(balance));
        }
        Ok(())
    }

    /// Ends every received payment waiting for its sender that can never be mined: one whose
    /// kernel is not on chain, whose own outputs are not on chain, and one of whose inputs the
    /// node no longer holds unspent, as two of its answers agree, after an earlier refresh
    /// found them all unspent and once the tip is above the height its slate was made at. A
    /// refresh that finds them all unspent records that for the payment. Its sender completed another
    /// transaction with those inputs, as when another install of the wallet on the same
    /// recovery phrase answered the same S1 and the sender finalized that answer. It ends as a
    /// cancel ends it: its unconfirmed outputs are dropped, its kernel stays watched, and
    /// [`Event::ReceiveSuperseded`] follows its state change. A kernel found confirms it; an
    /// output found, which a twin may have created with the same key, already confirmed it in
    /// the outputs step. The node is asked only when a payment waits for its sender: once for every
    /// input together, again for the ones missing, then for the kernels of the payments with
    /// an input spent.
    async fn end_superseded(
        &self,
        session: &Arc<Session<S::Store>>,
        found_outputs: &BTreeSet<Commitment>,
        tip: &mut RefreshTip,
        now: Timestamp,
        skips: &mut Skips,
        summary: &mut RefreshSummary,
    ) -> Result<(), RefreshError> {
        let codecs = codecs::legacy(self.config().network.params().default_base_fee());
        let mut waiting = {
            let session = Arc::clone(session);
            self.blocking(move |_, _| {
                Ok(session.store.read(|repos| waiting_receives(repos, &codecs)))
            })
            .await??
        };
        waiting.retain(|receive| {
            !skips.contains(receive.tx_id)
                && !receive.inputs.is_empty()
                && !receive
                    .outputs
                    .iter()
                    .any(|output| found_outputs.contains(output))
        });
        if waiting.is_empty() {
            return Ok(());
        }
        let inputs: Vec<Commitment> = waiting
            .iter()
            .flat_map(|receive| receive.inputs.iter().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let ids: Vec<TxId> = waiting.iter().map(|receive| receive.tx_id).collect();
        let answer = self.missing_twice(&inputs).await;
        let Some(spent) = skips.answer(ids, "inputs", answer)? else {
            return Ok(());
        };
        let mut confirmed = Vec::new();
        let mut superseded = Vec::new();
        let mut seen_unspent = Vec::new();
        for receive in waiting {
            if !receive.inputs.iter().any(|input| spent.contains(input)) {
                if !receive.inputs_seen {
                    seen_unspent.push(receive.tx_id);
                }
                continue;
            }
            // Inputs never seen unspent may never have been on chain at all, as in a slate
            // nobody could complete; such a payment ends by its TTL or the unfinalized bound.
            if !receive.inputs_seen {
                continue;
            }
            // The inputs were confirmed at or below the height the slate was made at, so a node
            // whose tip is not past it, one still syncing, may simply not have them.
            let Some((excess, min_height)) = receive.kernel else {
                continue;
            };
            if tip.height <= min_height {
                continue;
            }
            let answer = self.chain_kernel(tip, (excess, min_height), true).await;
            match skips.answer([receive.tx_id], "kernel", answer)? {
                Some((Some(height), _)) => confirmed.push((receive.tx_id, height)),
                Some((None, floor)) => {
                    superseded.push((receive.tx_id, receive.slate_id, (excess, floor)));
                }
                None => {}
            }
        }
        if confirmed.is_empty() && superseded.is_empty() && seen_unspent.is_empty() {
            return Ok(());
        }
        let outcome = ReceiveOutcome {
            seen_unspent,
            confirmed,
            superseded,
        };
        self.store_receive_outcome(session, outcome, tip.height, now, summary)
            .await
    }

    /// Ends every open transaction ([`pending_posts`]) that can never be mined: one of the
    /// inputs its slate spends, this wallet's or for a final slate the other party's, is missing from the
    /// node's UTXO set in two answers, once the tip is above the height its slate was made at,
    /// and the chain does not hold its kernel. Its inputs went into another
    /// transaction: the other party's, after it cancelled; this wallet's own, such as a
    /// cancelled payment mined before the move of its coins back to the wallet; or another
    /// wallet's on the same recovery phrase. It ends as a superseded receive does: cancelled,
    /// its unconfirmed outputs dropped and its kernel watched, so a refresh still confirms it
    /// if it is mined after all, and a send to the wallet itself takes its other entry along.
    /// Inputs of this wallet that no kernel of its own spent are recorded as another wallet's
    /// spend, as a refused post records them. A transaction whose kernel is found is confirmed
    /// at its height ([`Wallet::confirm_mined`]). The node is asked only while such a
    /// transaction waits: once
    /// for every input together, again for the ones missing, then for the kernels of the
    /// transactions with an input gone; the pool, which drops a transaction whose input is
    /// spent, is not asked. Only transactions `keep` accepts and `skips` holds no failed
    /// lookup for are looked at; a failed lookup leaves its transaction as it is.
    async fn end_spent_posts(
        &self,
        session: &Arc<Session<S::Store>>,
        tip: &mut RefreshTip,
        keep: impl Fn(TxId) -> bool,
        now: Timestamp,
        skips: &mut Skips,
        summary: &mut RefreshSummary,
    ) -> Result<(), RefreshError> {
        let codecs = codecs::legacy(self.config().network.params().default_base_fee());
        let posts = {
            let session = Arc::clone(session);
            self.blocking(move |_, _| Ok(session.store.read(|repos| pending_posts(repos, &codecs))))
                .await??
        };
        let posts: Vec<PendingPost> = posts
            .into_iter()
            .filter(|post| keep(post.tx_id) && !skips.contains(post.tx_id))
            .collect();
        if posts.is_empty() {
            return Ok(());
        }
        let inputs: Vec<Commitment> = posts
            .iter()
            .flat_map(|post| post.inputs.iter().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let ids: Vec<TxId> = posts.iter().map(|post| post.tx_id).collect();
        let answer = self.missing_twice(&inputs).await;
        let Some(gone) = skips.answer(ids, "inputs", answer)? else {
            return Ok(());
        };
        let candidates: Vec<PendingPost> = posts
            .into_iter()
            .filter(|post| {
                post.inputs
                    .iter()
                    .any(|input| gone.contains(input) && post.shows_spent(input, tip.height))
            })
            .collect();
        let (mut spent, mut reorged, mut mined) = (Vec::new(), Vec::new(), Vec::new());
        for post in candidates {
            // A transaction whose input another one spent on chain can only be mined by its
            // kernel being on chain already: the pool, which drops it, decides nothing.
            let watch = match post.kernel {
                // Up to the node's own tip, so a block mined since the refresh read it counts.
                Some(kernel) => {
                    let answer = self.chain_kernel(tip, kernel, false).await;
                    match skips.answer([post.tx_id], "kernel", answer)? {
                        Some((Some(height), _)) => {
                            mined.push((post.tx_id, height));
                            continue;
                        }
                        Some((None, floor)) => Some((kernel.0, floor)),
                        None => continue,
                    }
                }
                None => None,
            };
            let inputs = post.inputs.iter().copied();
            let inputs = inputs.filter(|input| gone.contains(input)).collect();
            let answer = self
                .lost_inputs(session, post.tx_id, inputs, tip.height)
                .await;
            let (lost, ends) = match skips.answer([post.tx_id], "inputs", answer)? {
                Some(Lost::Spent(lost)) => (lost, &mut spent),
                Some(Lost::Reorged(lost)) => (lost, &mut reorged),
                Some(Lost::Wait) | None => continue,
            };
            ends.push(SpentPost {
                tx_id: post.tx_id,
                watch,
                lost,
            });
        }
        let ids: Vec<TxId> = mined.iter().map(|(tx_id, _)| *tx_id).collect();
        let outputs = if skips.strict {
            OutputRead::Optional
        } else {
            OutputRead::Required
        };
        let changes = self
            .confirm_mined(session, mined, (tip.height, outputs), now)
            .await;
        if let Some(changes) = skips.answer(ids, "inputs", changes)? {
            self.record_changes(summary, changes, "kernel_on_chain");
        }
        let changes = self
            .wait_reorged_posts(session, reorged, tip.height, now)
            .await?;
        self.record_changes(summary, changes, "inputs_reorged");
        if spent.is_empty() {
            return Ok(());
        }
        let session = Arc::clone(session);
        let ended_at = tip.height;
        let changes = self
            .blocking(move |_, _| {
                Ok(session.store.write(|repos| {
                    let mut changes = Vec::new();
                    for post in &spent {
                        changes.extend(end_spent_post(repos, post, ended_at, now)?);
                    }
                    Ok::<_, RefreshError>(changes)
                }))
            })
            .await??;
        self.record_changes(summary, changes, "inputs_spent");
        Ok(())
    }

    /// Decides the open payment `tx_id` from the chain as a refresh does: closed when an input
    /// it spends is gone and the chain does not hold its kernel ([`Self::end_spent_posts`]),
    /// confirmed when the chain holds its kernel ([`Self::confirm_mined`]), else left open.
    /// The pool is asked before the tip is read, so a payment that leaves the pool for a block
    /// is found on chain up to that tip. One pushed within the stem window that neither the chain
    /// nor an end by its inputs decides counts as in the pool ([`in_stem_window`]). Unlike a
    /// refresh, any failed lookup fails the call: a pool the node did not answer for is
    /// [`WalletError::PoolUnread`], since the payment may sit in it. While the node's tip is below the last refresh's height, missing inputs
    /// decide nothing, and a kernel on chain fails the call with
    /// [`ImplausibleNodeData::TipChanged`]: the payment stays as it is for a refresh to confirm.
    /// Announces the state changes.
    pub(crate) async fn resolve_payment(&self, tx_id: TxId) -> Result<Resolved, RefreshError> {
        let session = self.session()?;
        let codecs = codecs::legacy(self.config().network.params().default_base_fee());
        let asked_at = self.ports().clock.now();
        let (kernel, stem) = {
            let session = Arc::clone(&session);
            self.blocking(move |_, _| {
                Ok(session.store.read(|repos| {
                    let Some(entry) = repos.transaction(tx_id)? else {
                        return Ok::<_, StoreError>((None, false));
                    };
                    let stored = StoredTransaction { id: tx_id, entry };
                    // The last refresh's height stands for the chain: the tip is read after.
                    let height = last_confirmed(repos)?.unwrap_or(Height::new(0));
                    Ok((
                        pending_kernel(repos, &codecs, &stored)?,
                        in_stem_window(repos, tx_id, asked_at, height)?,
                    ))
                }))
            })
            .await??
        };
        if let Some(kernel) = kernel
            && pool_kernels(&self.ports().node)
                .await
                .map_err(|error| WalletError::PoolUnread { tx_id, error })?
                .contains(&kernel.0)
        {
            info!(tx_id = %tx_id, "kernel found in the node pool");
            return Ok(Resolved::InPool);
        }
        let height = self.ports().node.get_tip().await?.height;
        let now = self.ports().clock.now();
        let (refreshed, position, before) = {
            let session = Arc::clone(&session);
            self.blocking(move |_, _| {
                Ok(session.store.read(|repos| {
                    let state = repos.transaction(tx_id)?.map(|entry| entry.state);
                    Ok::<_, StoreError>((last_confirmed(repos)?, chain::position(repos)?, state))
                }))
            })
            .await??
        };
        chain::check_tip(self.config().network, &position, height, now)?;
        let mut tip = RefreshTip {
            height,
            position,
            now,
            read_again: false,
        };
        let mut summary = RefreshSummary::default();
        if !refreshed.is_some_and(|refreshed| height < refreshed) {
            let mut skips = Skips::strict();
            self.end_spent_posts(
                &session,
                &mut tip,
                |id| id == tx_id,
                now,
                &mut skips,
                &mut summary,
            )
            .await?;
        }
        let state = self.stored_state(&session, tx_id).await?;
        if state != before {
            match state {
                Some(TxState::Confirmed) => return Ok(Resolved::OnChain),
                Some(TxState::Cancelled) => return Ok(Resolved::SpentElsewhere),
                _ => {}
            }
        }
        let Some(kernel) = kernel else {
            return Ok(Resolved::Open { watch: None });
        };
        let (mined, floor) = self.chain_kernel(&mut tip, kernel, true).await?;
        let Some(mined) = mined else {
            // The stempool is not listed: a push within its window counts as held.
            if stem {
                return Ok(Resolved::InPool);
            }
            return Ok(Resolved::Open {
                watch: Some((kernel.0, floor, tip.height)),
            });
        };
        not_behind(refreshed, tip.height)?;
        let changes = self
            .confirm_mined(
                &session,
                vec![(tx_id, mined)],
                (tip.height, OutputRead::Optional),
                now,
            )
            .await?;
        self.record_changes(&mut summary, changes, "kernel_on_chain");
        Ok(Resolved::OnChain)
    }

    /// The stored state of `tx_id`, none when the wallet holds no such transaction.
    async fn stored_state(
        &self,
        session: &Arc<Session<S::Store>>,
        tx_id: TxId,
    ) -> Result<Option<TxState>, RefreshError> {
        let session = Arc::clone(session);
        Ok(self
            .blocking(move |_, _| {
                Ok(session.store.read(|repos| {
                    Ok::<_, StoreError>(repos.transaction(tx_id)?.map(|entry| entry.state))
                }))
            })
            .await??)
    }

    /// What became of the inputs of `post` among `gone` that this wallet held: another wallet
    /// spent them (none when a transaction of its own did), a reorganisation took their makers,
    /// or the node refused the kernel lookup, so the post is left for the next refresh.
    async fn lost_inputs(
        &self,
        session: &Arc<Session<S::Store>>,
        tx_id: TxId,
        gone: Vec<Commitment>,
        tip: Height,
    ) -> Result<Lost, RefreshError> {
        let held = {
            let session = Arc::clone(session);
            self.blocking(move |_, _| {
                Ok(session.store.read(|repos| {
                    let mut held = Vec::new();
                    for commitment in gone {
                        if repos.output(commitment.as_bytes())?.is_some() {
                            held.push(commitment);
                        }
                    }
                    Ok::<_, StoreError>(held)
                }))
            })
            .await??
        };
        if held.is_empty() {
            return Ok(Lost::Spent(held));
        }
        let looked_up = match self.own_spender(session, tx_id, held.clone(), tip).await {
            Ok(Some(_)) => return Ok(Lost::Spent(Vec::new())),
            Ok(None) => self.inputs_reorged(session, tx_id, held.clone(), tip).await,
            Err(error) => Err(error),
        };
        match looked_up {
            // The inputs come back with the blocks that made them, for a while (ADR 0071).
            Ok(true) => Ok(Lost::Reorged(held)),
            Ok(false) => Ok(Lost::Spent(held)),
            Err(RefreshError::Node(error @ NodeError::Rejected { .. })) => {
                warn!(tx_id = %tx_id, error = %ErrorChain(&error), "kernel lookup refused");
                Ok(Lost::Wait)
            }
            Err(error) => Err(error),
        }
    }

    /// Whether an input among `held`, what the payment `tx_id` locks with the height each is
    /// stored at, was spent for good by another transaction the chain holds at `tip`.
    pub(crate) async fn locked_inputs_spent(
        &self,
        session: &Arc<Session<S::Store>>,
        tx_id: TxId,
        held: &[(Commitment, Height)],
        tip: Height,
    ) -> Result<bool, RefreshError> {
        let shown: Vec<Commitment> = held
            .iter()
            .filter(|(_, stored)| tip_reaches(*stored, tip))
            .map(|(commitment, _)| *commitment)
            .collect();
        let gone = self.missing_twice(&shown).await?;
        if gone.is_empty() {
            return Ok(false);
        }
        let gone = gone.into_iter().collect();
        let lost = self.lost_inputs(session, tx_id, gone, tip).await?;
        Ok(matches!(lost, Lost::Spent(_)))
    }

    /// Marks each of `reorged`, sends waiting for inputs a reorganisation took, with the tip it
    /// was first seen waiting at, and ends those that waited
    /// [`reorg_marks::REORG_WAIT_BLOCKS`] in vain ([`end_reorged_post`]).
    async fn wait_reorged_posts(
        &self,
        session: &Arc<Session<S::Store>>,
        reorged: Vec<SpentPost>,
        tip: Height,
        now: Timestamp,
    ) -> Result<Vec<StateChange>, RefreshError> {
        if reorged.is_empty() {
            return Ok(Vec::new());
        }
        let session = Arc::clone(session);
        self.blocking(move |_, config| {
            let codecs = codecs::legacy(config.network.params().default_base_fee());
            Ok(session.store.write(|repos| {
                let mut changes = Vec::new();
                for post in &reorged {
                    let Some(entry) = repos.transaction(post.tx_id)? else {
                        continue;
                    };
                    let Some(slate_id) = entry.slate_id else {
                        continue;
                    };
                    let marked = reorg_marks::mark_inputs_reorged(repos, slate_id, tip)?;
                    if !reorg_marks::waited_out(marked, tip) {
                        warn!(tx_id = %post.tx_id, inputs = post.lost.len(), "inputs reorged, waiting");
                        continue;
                    }
                    changes.extend(end_reorged_post(repos, &codecs, post, tip, now)?);
                }
                Ok::<_, RefreshError>(changes)
            }))
        })
        .await?
    }

    /// Of `commitments`, those the node holds in neither of two answers: the second asks only
    /// for the ones the first left out.
    pub(crate) async fn missing_twice(
        &self,
        commitments: &[Commitment],
    ) -> Result<BTreeSet<Commitment>, RefreshError> {
        Ok(self.read_twice(commitments).await?.missing)
    }

    /// Where the node holds each of `commitments`, and those it holds in neither of two
    /// answers: the second asks only for the ones the first left out.
    async fn read_twice(&self, commitments: &[Commitment]) -> Result<OutputsRead, RefreshError> {
        let node = &self.ports().node;
        let mut read = OutputsRead {
            found: BTreeMap::new(),
            missing: commitments.iter().copied().collect(),
        };
        for location in node.get_outputs(commitments).await? {
            read.missing.remove(&location.commitment);
            read.found.insert(location.commitment, location);
        }
        if !read.missing.is_empty() {
            let again: Vec<Commitment> = read.missing.iter().copied().collect();
            for location in node.get_outputs(&again).await? {
                read.missing.remove(&location.commitment);
                read.found.insert(location.commitment, location);
            }
        }
        Ok(read)
    }

    /// Stores what [`Self::end_superseded`] found in one store transaction, at a tip of
    /// `ended_at`, and raises the events that follow.
    async fn store_receive_outcome(
        &self,
        session: &Arc<Session<S::Store>>,
        outcome: ReceiveOutcome,
        ended_at: Height,
        now: Timestamp,
        summary: &mut RefreshSummary,
    ) -> Result<(), RefreshError> {
        let ReceiveOutcome {
            seen_unspent,
            confirmed,
            superseded,
        } = outcome;
        let session = Arc::clone(session);
        let (changes, ended) = self
            .blocking(move |_, _| {
                Ok(session.store.write(|repos| {
                    for &tx_id in &seen_unspent {
                        if repos.transaction(tx_id)?.is_some() {
                            let mut marks = repos.tx_marks(tx_id)?;
                            marks.receive_inputs_unspent = true;
                            repos.put_tx_marks(tx_id, &marks)?;
                        }
                    }
                    let mut changes = confirm_all(repos, &confirmed, now)?;
                    let mut ended = Vec::new();
                    for &(tx_id, slate_id, watch) in &superseded {
                        if let Some(change) = supersede(repos, tx_id, watch, ended_at, now)? {
                            changes.push(change);
                            ended.push((tx_id, slate_id));
                        }
                    }
                    Ok::<_, RefreshError>((changes, ended))
                }))
            })
            .await??;
        self.record_changes(summary, changes, "superseded");
        for (tx_id, slate_id) in ended {
            info!(tx_id = %tx_id, slate_id = %slate_id, "received payment superseded");
            self.emit(Event::ReceiveSuperseded(SupersededReceive {
                tx_id,
                slate_id: SlateId::from_bytes(*slate_id.as_bytes()),
            }));
        }
        Ok(())
    }

    /// The transactions due to expire whose kernel, if one is known, neither the node's pool
    /// nor its chain up to the tip holds: the peer may have completed one that it does hold.
    /// The pool is asked once, before the chain, so a transaction that leaves it for a block
    /// between the lookups is found on chain. A pool the node did not answer for is unknown
    /// and holds nothing: the kernel lookup decides. A transaction whose kernel lookup fails
    /// is left to a later refresh ([`Skips`]).
    async fn not_held(
        &self,
        candidates: &[(TxId, Option<KernelAt>)],
        tip: &mut RefreshTip,
        skips: &mut Skips,
    ) -> Result<BTreeSet<TxId>, RefreshError> {
        let node = &self.ports().node;
        let mut pool = None;
        let mut cleared = BTreeSet::new();
        for &(tx_id, kernel) in candidates {
            if let Some(kernel) = kernel {
                let pool = match &mut pool {
                    Some(pool) => pool,
                    None => pool.insert(skips.pool(pool_kernels(node).await)?),
                };
                if pool.as_ref().is_some_and(|pool| pool.contains(&kernel.0)) {
                    info!(tx_id = %tx_id, "kernel found in the node pool");
                    continue;
                }
                let answer = self.chain_kernel(tip, kernel, true).await;
                match skips.answer([tx_id], "kernel", answer)? {
                    Some((Some(height), _)) => {
                        info!(tx_id = %tx_id, height = %height, "kernel found on chain");
                        continue;
                    }
                    Some((None, _)) => {}
                    None => continue,
                }
            }
            cleared.insert(tx_id);
        }
        Ok(cleared)
    }

    /// Where the node holds the tracked outputs. An unspent or locked output missing from the
    /// first answer is asked for again, and counts as missing only when the second answer
    /// misses it too.
    async fn locate(
        &self,
        tracked: &[ReadOutput],
        tip: &mut RefreshTip,
    ) -> Result<BTreeMap<Commitment, OutputLocation>, RefreshError> {
        if tracked.is_empty() {
            return Ok(BTreeMap::new());
        }
        let node = &self.ports().node;
        let commitments: Vec<Commitment> = tracked.iter().map(|read| read.commitment).collect();
        let mut found = BTreeMap::new();
        for location in node.get_outputs(&commitments).await? {
            self.cover(tip, location.height).await?;
            chain::check_output_height(location.height, tip.height)?;
            found.insert(location.commitment, location);
        }
        let missing: Vec<Commitment> = tracked
            .iter()
            .filter(|read| {
                matches!(read.status, OutputStatus::Unspent | OutputStatus::Locked)
                    && !found.contains_key(&read.commitment)
            })
            .map(|read| read.commitment)
            .collect();
        if !missing.is_empty() {
            for location in node.get_outputs(&missing).await? {
                self.cover(tip, location.height).await?;
                chain::check_output_height(location.height, tip.height)?;
                debug!(height = %location.height, "output found on the second request");
                found.insert(location.commitment, location);
            }
        }
        Ok(found)
    }

    /// Reads the tip once more when `height`, of an output or kernel the node reported, is
    /// above it, since a block may have been mined after the tip was read. The second tip
    /// replaces the first only when it reaches `height`; it must then be plausible and agree
    /// with the first, as the tip read before expiry must. Reads at most once per refresh, so
    /// the caller's height check fails as before when the tip still does not reach `height`.
    async fn cover(&self, tip: &mut RefreshTip, height: Height) -> Result<(), RefreshError> {
        if height <= tip.height || tip.read_again {
            return Ok(());
        }
        tip.read_again = true;
        let second = self.ports().node.get_tip().await?.height;
        if second < height {
            return Ok(());
        }
        chain::check_tip(self.config().network, &tip.position, second, tip.now)?;
        chain::check_agreement(tip.height, second)?;
        debug!(height = %second, "tip advanced during refresh");
        tip.height = second;
        Ok(())
    }

    /// The node's tip at the last refresh that applied, or `None` before the first one. Fails
    /// with [`WalletError::Locked`].
    #[instrument(skip_all, fields(wallet = %self.config().name))]
    pub fn last_confirmed_height(&self) -> Result<Option<Height>, WalletError> {
        let session = self.session()?;
        session.store.read(|repos| Ok(last_confirmed(repos)?))
    }

    /// The balance of `account` from the stored outputs, at the highest tip a refresh or scan
    /// confirmed, without asking the node, so it is available offline. Before any tip is
    /// confirmed it is computed at height zero, where no output has a confirmation yet.
    ///
    /// Fails with [`WalletError::Locked`], or an [`crate::AccountError::UnknownAccount`].
    #[instrument(skip_all, fields(wallet = %self.config().name))]
    pub fn balance(&self, account: AccountIndex) -> Result<Balance, WalletError> {
        let session = self.session()?;
        session.store.read(|repos| {
            if repos.account(account)?.is_none() {
                return Err(crate::AccountError::UnknownAccount(account).into());
            }
            let outputs = repos.outputs(account, None)?;
            let apart = counted_apart(repos, &outputs)?;
            balance(
                account,
                &outputs,
                balance_height(repos)?,
                minimum_confirmations(repos, self.default_minimum())?,
                &apart,
            )
            .map_err(WalletError::Balance)
        })
    }

    /// The confirmations an output needs to count as spendable in [`Wallet::balance`] and to be
    /// selected for a send: the stored setting, or the policy's default
    /// ([`DEFAULT_MINIMUM_CONFIRMATIONS`] unless the host chose another) for a wallet that never
    /// set one. Reads only the store.
    ///
    /// Fails with [`WalletError::Locked`].
    #[instrument(skip_all, fields(wallet = %self.config().name))]
    pub fn minimum_confirmations(&self) -> Result<u64, WalletError> {
        let session = self.session()?;
        session
            .store
            .read(|repos| Ok(minimum_confirmations(repos, self.default_minimum())?))
    }

    fn default_minimum(&self) -> u64 {
        self.config().policy.default_minimum_confirmations
    }

    /// Stores the wallet's minimum confirmations, then re-splits the balance of every account
    /// at the stored tip and emits one [`Event::Balance`] for each, without asking the node.
    ///
    /// Fails with [`WalletError::MinimumConfirmationsOutOfRange`] for 0, which would spend
    /// unconfirmed outputs, or [`WalletError::Locked`]. There is no upper bound: the host
    /// decides how deep it lets its users ask, and a count above what the chain has makes
    /// nothing spendable.
    #[instrument(skip_all, fields(wallet = %self.config().name))]
    pub fn set_minimum_confirmations(&self, count: u64) -> Result<(), WalletError> {
        if count == 0 {
            return Err(WalletError::MinimumConfirmationsOutOfRange { count });
        }
        let session = self.session()?;
        session
            .store
            .write(|repos| repos.put_setting(MINIMUM_CONFIRMATIONS_SETTING, &count.to_string()))?;
        let default = self.default_minimum();
        let balances = session
            .store
            .read(|repos| account_balances(repos, default))?;
        for balance in balances {
            self.emit(Event::Balance(balance));
        }
        Ok(())
    }

    /// Every stored output of `account`, spent ones included, ordered by commitment, at the
    /// height [`Wallet::balance`] uses, so the outputs of each category add up to the balance.
    /// Reads only the store.
    ///
    /// Fails with [`WalletError::Locked`], or an [`crate::AccountError::UnknownAccount`].
    #[instrument(skip_all, fields(wallet = %self.config().name))]
    pub fn outputs(&self, account: AccountIndex) -> Result<Vec<OutputDetails>, WalletError> {
        let session = self.session()?;
        session.store.read(|repos| {
            if repos.account(account)?.is_none() {
                return Err(crate::AccountError::UnknownAccount(account).into());
            }
            let height = balance_height(repos)?;
            let minimum = minimum_confirmations(repos, self.default_minimum())?;
            let outputs = repos.outputs(account, None)?;
            let apart = counted_apart(repos, &outputs)?;
            Ok(outputs
                .into_iter()
                .map(|output| OutputDetails {
                    confirmations: if output.status == OutputStatus::Unconfirmed {
                        0
                    } else {
                        confirmations(&output, height)
                    },
                    category: balance_category(&output, height, minimum, &apart),
                    output,
                })
                .collect())
        })
    }

    /// The short update scan to run after each [`Wallet::refresh`]: it finds what another
    /// wallet on the same recovery phrase received, stored as incoming entries of origin
    /// `OtherWallet`, and the change of spends such a wallet made, credited to them. It scans
    /// from [`crate::scan::UPDATE_RESCAN_BLOCKS`] behind the last completed scan, or from the
    /// lowest block such a spend can lie in when that is lower. It does nothing before a scan
    /// from genesis or a restore scan completed, or while a restore scan waits, so it never
    /// scans the whole chain.
    /// It then dates each spend by another wallet whose change it knows by the block of that
    /// change.
    /// Emits what [`Wallet::scan`] emits.
    ///
    /// Fails as [`Wallet::scan`] does.
    #[instrument(skip_all, fields(wallet = %self.config().name))]
    pub async fn refresh_scan(&self) -> Result<(), crate::scan::ScanError> {
        let session = self.session()?;
        let state = {
            let session = Arc::clone(&session);
            self.blocking(move |_, _| {
                Ok(session.store.read(|repos| {
                    let ready = crate::scan::covered_from(repos)?.is_some()
                        && !crate::lifecycle::restore_scan_pending(repos)?;
                    Ok::<_, StoreError>((ready, other_wallet::change_window(repos)?))
                }))
            })
            .await?
        }?;
        let (true, window) = state else {
            return Ok(());
        };
        let start = match (window, self.last_scanned_block()?) {
            (Some(after), Some(last)) => {
                let update = last
                    .height
                    .value()
                    .saturating_sub(crate::scan::UPDATE_RESCAN_BLOCKS);
                crate::scan::ScanStart::Height(Height::new(
                    after.value().saturating_add(1).min(update),
                ))
            }
            _ => crate::scan::ScanStart::LastScanned,
        };
        let options = crate::scan::ScanOptions {
            start,
            ..crate::scan::ScanOptions::update(self.config().network)
        };
        self.scan(options, &crate::scan::ScanCancel::new()).await?;
        self.redate_other_wallet_spends(&session).await
    }

    /// Dates the entries of another wallet's spend that do not hold the block of their change
    /// by that block ([`other_wallet::misdated`]): those stored at the tip and time of the
    /// refresh that recorded them, and those whose change a scan found with no block time. A
    /// block the node gives no time for is left for the next refresh. Emits
    /// [`Event::Transaction`] for each entry it dates.
    async fn redate_other_wallet_spends(
        &self,
        session: &Arc<Session<S::Store>>,
    ) -> Result<(), crate::scan::ScanError> {
        let misdated = {
            let session = Arc::clone(session);
            self.blocking(move |_, _| Ok(session.store.read(other_wallet::misdated)))
                .await?
        }?;
        if misdated.is_empty() {
            return Ok(());
        }
        let heights = misdated.iter().map(|(_, height)| *height).collect();
        let times = crate::legacy_history::block_times(&self.ports().node, heights).await;
        let session = Arc::clone(session);
        let redated = self
            .blocking(move |_, _| {
                Ok(session.store.write(|repos| {
                    let mut redated = Vec::new();
                    for (tx_id, height) in misdated {
                        if let Some(time) = times.get(&height) {
                            other_wallet::redate(repos, tx_id, height, *time)?;
                            redated.push(tx_id);
                        }
                    }
                    Ok::<_, StoreError>(redated)
                }))
            })
            .await??;
        for tx_id in redated {
            self.emit(
                StateChange {
                    tx_id,
                    from: TxState::Confirmed,
                    to: TxState::Confirmed,
                }
                .into(),
            );
        }
        Ok(())
    }

    /// Counts, logs and announces `changes`, each with the chain verdict that made it, `reason`.
    fn record_changes(
        &self,
        summary: &mut RefreshSummary,
        changes: Vec<StateChange>,
        reason: &'static str,
    ) {
        for change in changes {
            match change.to {
                TxState::Confirmed => {
                    summary.confirmed_transactions =
                        summary.confirmed_transactions.saturating_add(1);
                }
                TxState::Expired => {
                    summary.expired_transactions = summary.expired_transactions.saturating_add(1);
                }
                _ => {}
            }
            if change.from != change.to {
                info!(
                    tx_id = %change.tx_id,
                    state = state_name(change.to),
                    reason,
                    "transaction state changed"
                );
            }
            self.emit(change.into());
        }
    }
}

/// The wallet's minimum confirmations; an absent or unreadable setting reads as `default`.
pub(crate) fn minimum_confirmations(
    repos: &dyn Repositories,
    default: u64,
) -> Result<u64, StoreError> {
    Ok(repos
        .setting(MINIMUM_CONFIRMATIONS_SETTING)?
        .and_then(|text| text.parse().ok())
        .filter(|count| *count >= 1)
        .unwrap_or(default))
}

/// `request` as a spend from this wallet runs it: never with fewer confirmations than the
/// minimum the user stored (ADR 0027), whatever the caller asked for, and never with none, so
/// an unconfirmed output is never spent.
pub(crate) fn with_spend_confirmations(
    repos: &dyn Repositories,
    mut request: SelectionRequest,
) -> Result<SelectionRequest, StoreError> {
    let stored = repos
        .setting(MINIMUM_CONFIRMATIONS_SETTING)?
        .and_then(|text| text.parse().ok())
        .filter(|count| *count >= 1);
    request.minimum_confirmations = request
        .minimum_confirmations
        .max(stored.unwrap_or(1))
        .max(1);
    Ok(request)
}

/// A stored height that does not parse is ignored: the next refresh applies whatever the node
/// says, as on a new wallet.
pub(crate) fn last_confirmed(repos: &dyn Repositories) -> Result<Option<Height>, StoreError> {
    Ok(match repos.setting(LAST_CONFIRMED_SETTING)? {
        Some(text) => {
            let height = text.parse().ok().map(Height::new);
            if height.is_none() {
                warn!("last confirmed height unreadable");
            }
            height
        }
        None => None,
    })
}

/// Raises the last confirmed height to what `tip` confirms, as [`chain::observe_tip`] decides.
/// A scan confirms tips in the chain position only, so a confirmed position at or below `tip`
/// raises it too: otherwise a tip held by one refresh and confirmed by the update scan after it
/// would never reach the last confirmed height.
fn record_confirmed(
    repos: &mut dyn Repositories,
    tip: Height,
    now: Timestamp,
) -> Result<(), StoreError> {
    let stored = last_confirmed(repos)?;
    chain::observe_tip(repos, stored, tip, now)?;
    if let Some(height) = chain::position(repos)?
        .confirmed_height()
        .filter(|confirmed| *confirmed <= tip)
        && stored.is_none_or(|stored| height > stored)
    {
        repos.put_setting(LAST_CONFIRMED_SETTING, &height.value().to_string())?;
    }
    Ok(())
}

/// An output as a refresh read it. Its output write ([`apply_outputs`]) leaves the output to
/// the next refresh when another writer changed its status or height since.
#[derive(Debug, Clone, Copy)]
struct ReadOutput {
    commitment: Commitment,
    status: OutputStatus,
    height: Height,
}

/// What a refresh starts from.
struct KnownState {
    last_confirmed: Option<Height>,
    position: ChainPosition,
    /// Every output the node is asked about, in every account: all those not stored as spent,
    /// those a recent refresh took for another wallet's spend, the spent inputs of open sends,
    /// which a reorganisation may bring back (ADR 0071), and those of ended sends still watched
    /// for, apart from candidates.
    tracked: Vec<ReadOutput>,
    /// The coinbase candidates, by the height they were built for, and the orphaned block
    /// rewards within [`CONFIRMATION_RECHECK_BLOCKS`] of the tip, by their height: their blocks
    /// are checked instead ([`Wallet::check_candidates`]).
    candidates: BTreeMap<Height, BTreeSet<Commitment>>,
}

fn known_state(repos: &dyn Repositories, tip: Height) -> Result<KnownState, RefreshError> {
    let recently_spent = other_wallet::recently_spent(repos, tip)?;
    let open_sends = open_sends(repos)?;
    // A coin such a send released, once gone from the chain, is stored as spent with no entry,
    // as the send may have been mined after all: only asking again brings it back.
    let watched: BTreeSet<TxId> = repos
        .tx_watches()?
        .into_iter()
        .map(|(tx_id, _)| tx_id)
        .collect();
    let mut tracked = Vec::new();
    let mut candidates: BTreeMap<Height, BTreeSet<Commitment>> = BTreeMap::new();
    for account in repos.accounts()? {
        for output in repos.outputs(account.index, None)? {
            if crate::coinbase::is_candidate(&output) {
                candidates
                    .entry(output.height)
                    .or_default()
                    .insert(output.id.commitment);
            } else if crate::coinbase::is_orphaned(&output) {
                // Asked about by commitment, it would be a miss in the node's log on every
                // refresh. Its block is checked instead, for as long as a confirmed payment is
                // looked at again, so a lagging node's false orphan heals; past that, only a
                // scan finds it again.
                if output
                    .height
                    .value()
                    .saturating_add(CONFIRMATION_RECHECK_BLOCKS)
                    >= tip.value()
                {
                    candidates
                        .entry(output.height)
                        .or_default()
                        .insert(output.id.commitment);
                }
            } else if output.status != OutputStatus::Spent
                || recently_spent.contains(&output.id.commitment)
                || output
                    .tx
                    .is_some_and(|tx_id| open_sends.contains(&tx_id) || watched.contains(&tx_id))
            {
                tracked.push(ReadOutput {
                    commitment: output.id.commitment,
                    status: output.status,
                    height: output.height,
                });
            }
        }
    }
    Ok(KnownState {
        last_confirmed: last_confirmed(repos)?,
        position: chain::position(repos)?,
        tracked,
        candidates,
    })
}

/// The open transaction that made `stored`, for a coin a send holds (`held`) or one released
/// and missing from `found`: a reorganisation may have reopened its maker. `makers` caches the
/// open makers, read the first time a coin needs them.
fn reopened_maker(
    repos: &dyn Repositories,
    codecs: &CodecRegistry,
    makers: &mut Option<BTreeMap<Commitment, TxId>>,
    stored: &OutputRecord,
    held: bool,
    found: &BTreeMap<Commitment, OutputLocation>,
) -> Result<Option<TxId>, RefreshError> {
    let commitment = &stored.id.commitment;
    let wanted = match stored.status {
        OutputStatus::Locked => held,
        OutputStatus::Unspent => !found.contains_key(commitment),
        _ => false,
    };
    if !wanted {
        return Ok(None);
    }
    let makers = match makers {
        Some(makers) => makers,
        None => makers.insert(crate::origin::open_makers(repos, codecs)?),
    };
    Ok(makers.get(commitment).copied())
}

/// Whether a refresh that read the node's tip `tip` may judge what the wallet stored at
/// `stored`: a refresh judges nothing the wallet stored above the tip it read. A confirm outside
/// the refresh ([`settle_mined`]) records the height of the block it found, which a lagging
/// node, another node or a reorganisation in progress may not show yet; a miss there is no
/// answer. What is left waits for a refresh whose tip reaches it.
fn tip_reaches(stored: Height, tip: Height) -> bool {
    stored <= tip
}

/// The `tracked` outputs [`apply_outputs`] acts on: those whose stored record still has the
/// status and height the refresh read, and, of those the node did not find, those stored at or
/// below its tip ([`tip_reaches`]). One another writer changed or deleted since, or one stored
/// above the tip, is left for the next refresh, and a debug line counts them. A found output is
/// judged whatever its stored height: the node holds it at a height within its tip. Read before
/// any write of `apply_outputs`, which may itself change other tracked outputs.
fn judged_outputs(
    repos: &dyn Repositories,
    tracked: &[ReadOutput],
    found: &BTreeMap<Commitment, OutputLocation>,
    tip: Height,
) -> Result<Vec<Commitment>, RefreshError> {
    let mut judged = Vec::with_capacity(tracked.len());
    for read in tracked {
        // A concurrent cancel may have deleted it since it was read.
        if let Some(stored) = repos.output(read.commitment.as_bytes())?
            && stored.status == read.status
            && stored.height == read.height
            && (found.contains_key(&read.commitment) || tip_reaches(stored.height, tip))
        {
            judged.push(read.commitment);
        }
    }
    let left = tracked.len().saturating_sub(judged.len());
    if left > 0 {
        debug!(
            outputs = left,
            "outputs changed or removed since the refresh read them, or stored above its tip, left for the next refresh"
        );
    }
    Ok(judged)
}

/// Upstream's `apply_api_outputs`: what the node holds becomes unspent and confirms its
/// transaction, what it does not hold is spent unless it was never confirmed. Unspent outputs
/// no transaction here spent are recorded as spent by another wallet
/// ([`crate::other_wallet`]), unless the database still waits for its restore scan.
///
/// The node's answer holds for the outputs as `tracked` read them. One whose status or height
/// another writer changed since, a confirm or cancel outside the refresh or this refresh's
/// reopen, is left as it is now, as is one the node did not find that is stored above its tip
/// ([`judged_outputs`]): the next refresh asks the node about it again.
fn apply_outputs(
    repos: &mut dyn Repositories,
    codecs: &CodecRegistry,
    tracked: &[ReadOutput],
    found: &BTreeMap<Commitment, OutputLocation>,
    expired: &BTreeSet<Commitment>,
    seen: ChainSeen,
    now: Timestamp,
) -> Result<StepOutcome, RefreshError> {
    let mut outcome = StepOutcome::default();
    let mut elsewhere = Vec::new();
    let recoveries = open_recoveries(repos)?;
    let sends = open_sends(repos)?;
    // The open makers of locked coins, read once a locked coin needs them.
    let mut makers: Option<BTreeMap<Commitment, TxId>> = None;
    for commitment in &judged_outputs(repos, tracked, found, seen.tip)? {
        let Some(stored) = repos.output(commitment.as_bytes())? else {
            continue;
        };
        // Its recovery settles it at the count: a block below it may still be replaced.
        if kept_for_recovery(&stored, &recoveries) {
            continue;
        }
        let held = stored.tx.is_some_and(|tx_id| sends.contains(&tx_id));
        let maker = reopened_maker(repos, codecs, &mut makers, &stored, held, found)?;
        let updated = match found.get(commitment) {
            // A send still open holds it: a reorganisation took the block that spent it, or
            // the send was never mined. It stays the send's, locked (ADR 0071).
            Some(location) if stored.status == OutputStatus::Spent && held => {
                debug!(height = %location.height, "spent input of an open send found again");
                OutputRecord {
                    status: OutputStatus::Locked,
                    height: location.height,
                    mmr_index: Some(location.mmr_index),
                    ..stored.clone()
                }
            }
            // Any other spent output is tracked for another wallet's spend, or for a send that
            // ended and may still be mined. The node holds it unspent after all, so it counts
            // again.
            Some(location) if stored.status == OutputStatus::Spent => {
                other_wallet::revived(repos, &stored)?;
                debug!(height = %location.height, "output taken for spent found again");
                OutputRecord {
                    status: OutputStatus::Unspent,
                    height: location.height,
                    mmr_index: Some(location.mmr_index),
                    ..stored.clone()
                }
            }
            Some(location) => {
                // The coin's maker, reopened after a reorganisation, is mined again.
                if let Some(maker) = maker {
                    outcome
                        .changes
                        .extend(confirm(repos, maker, location.height, now)?);
                }
                on_chain(
                    repos,
                    stored.clone(),
                    location,
                    seen.coinbase_maturity,
                    now,
                    &mut outcome,
                )?
            }
            // A reorganisation took the block of its maker, which a refresh reopened: the coin
            // comes back when the maker is mined again, so the send holding it keeps it, and one
            // released goes back to the maker, unconfirmed, as the reopen left its other outputs.
            None if let Some(maker) = maker => {
                debug!(height = %stored.height, "coin off chain with its maker");
                match stored.status {
                    OutputStatus::Locked => OutputRecord {
                        mmr_index: None,
                        ..stored.clone()
                    },
                    _ => OutputRecord {
                        status: OutputStatus::Unconfirmed,
                        mmr_index: None,
                        tx: Some(maker),
                        ..stored.clone()
                    },
                }
            }
            // A send that ended while it waited for the coin, which a reorganisation took,
            // gives it back to its maker (ADR 0071).
            None if maker.is_none()
                && let Some(spender) = crate::origin::reorged_spender(repos, &stored)?
                && let Some(changes) =
                    crate::origin::release_to_maker(repos, codecs, commitment, spender, now)? =>
            {
                outcome.changes.extend(changes);
                continue;
            }
            None => {
                if other_wallet::spent_elsewhere(repos, &stored, seen.tip, seen.coinbase_maturity)?
                {
                    elsewhere.push(stored.clone());
                }
                missing(stored.clone(), &mut outcome)
            }
        };
        if updated != stored {
            repos.put_output(&updated)?;
        }
    }
    if !elsewhere.is_empty() && !crate::lifecycle::restore_scan_pending(repos)? {
        let highest = elsewhere
            .iter()
            .map(|output| output.height)
            .max()
            .unwrap_or(seen.tip);
        // The spend lies above the last tip that saw every output, and in or above the block of
        // the newest one.
        let after = seen
            .last_confirmed
            .unwrap_or(Height::ZERO)
            .max(Height::new(highest.value().saturating_sub(1)));
        outcome.changes.extend(other_wallet::record(
            repos, &elsewhere, after, seen.tip, now,
        )?);
    }
    crate::coinbase::delete_stale(repos, seen.tip, expired)?;
    Ok(outcome)
}

fn on_chain(
    repos: &mut dyn Repositories,
    mut output: OutputRecord,
    location: &OutputLocation,
    coinbase_maturity: u64,
    now: Timestamp,
    outcome: &mut StepOutcome,
) -> Result<OutputRecord, RefreshError> {
    if crate::coinbase::is_orphaned(&output) {
        outcome.confirmed_outputs = outcome.confirmed_outputs.saturating_add(1);
        let lock_height = location.height.checked_add_blocks(coinbase_maturity)?;
        outcome.changes.extend(crate::coinbase::confirm_again(
            repos,
            &mut output,
            location.height,
            lock_height,
            now,
        )?);
    } else if crate::coinbase::is_candidate(&output) {
        outcome.confirmed_outputs = outcome.confirmed_outputs.saturating_add(1);
        let lock_height = location.height.checked_add_blocks(coinbase_maturity)?;
        outcome.changes.push(crate::coinbase::confirm(
            repos,
            &mut output,
            location.height,
            lock_height,
            now,
        )?);
    } else if output.status == OutputStatus::Unconfirmed {
        output.status = OutputStatus::Unspent;
        outcome.confirmed_outputs = outcome.confirmed_outputs.saturating_add(1);
        debug!(height = %location.height, "output confirmed");
        // One output on chain is enough to confirm the transaction that created it.
        if let Some(tx_id) = output.tx {
            outcome
                .changes
                .extend(confirm(repos, tx_id, location.height, now)?);
        }
    } else if let Some(tx_id) = output.tx
        && location.height != output.height
    {
        follow_confirmation(repos, tx_id, output.height, location.height)?;
    }
    output.height = location.height;
    output.mmr_index = Some(location.mmr_index);
    Ok(output)
}

/// Moves a transaction's confirmation height with the output that confirmed it, which a
/// reorganisation mined again at another height. The confirming output is the one whose stored
/// height is the transaction's: an input it spent was mined earlier, below it.
fn follow_confirmation(
    repos: &mut dyn Repositories,
    tx_id: TxId,
    stored: Height,
    found: Height,
) -> Result<(), StoreError> {
    if repos.confirmed_height(tx_id)? == Some(stored) {
        repos.set_confirmed_height(tx_id, found)?;
        debug!(tx_id = %tx_id, height = %found, "confirmation height moved");
    }
    Ok(())
}

fn missing(mut output: OutputRecord, outcome: &mut StepOutcome) -> OutputRecord {
    if matches!(output.status, OutputStatus::Unspent | OutputStatus::Locked) {
        output.status = OutputStatus::Spent;
        outcome.spent_outputs = outcome.spent_outputs.saturating_add(1);
        debug!(height = %output.height, "output spent");
    }
    output
}

/// Confirms an open transaction at `height`, the height of the output or kernel that confirmed
/// it. A cancelled or expired one stays as it is: the user ended it here, even though the peer
/// completed it; its outputs still count once found.
pub(crate) fn confirm(
    repos: &mut dyn Repositories,
    tx_id: TxId,
    height: Height,
    now: Timestamp,
) -> Result<Option<StateChange>, RefreshError> {
    let Some(entry) = repos.transaction(tx_id)? else {
        return Ok(None);
    };
    if is_final(entry.state) {
        if entry.state != TxState::Confirmed {
            debug!(tx_id = %tx_id, "ended transaction found on chain");
        }
        return Ok(None);
    }
    let change = apply_transition(repos, tx_id, TxState::Confirmed, now)?;
    repos.set_confirmed_height(tx_id, height)?;
    forget_receive_seen(repos, tx_id)?;
    forget_given_out(repos, tx_id)?;
    Ok(change)
}

/// Whether [`Wallet::confirm_mined`] needs the node's answer for the payments' own outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutputRead {
    /// In a refresh: a failed read leaves the payments to the next refresh ([`Skips`]).
    Required,
    /// For one payment decided outside a refresh: a failed read is logged and the payment
    /// confirmed by its kernel all the same.
    Optional,
}

/// What [`Wallet::read_twice`] found out for a set of outputs.
#[derive(Debug, Default)]
struct OutputsRead {
    /// Where the node holds the outputs it answered for, in either answer.
    found: BTreeMap<Commitment, OutputLocation>,
    /// The outputs missing from both answers.
    missing: BTreeSet<Commitment>,
}

/// The store write of [`Wallet::confirm_mined`]: confirms each of `mined` at its height,
/// marks unspent at their height its unconfirmed outputs the node holds at or below `tip`, and
/// marks spent its unconfirmed outputs and locked inputs missing from both answers.
fn settle_mined(
    repos: &mut dyn Repositories,
    mined: &[(TxId, Height)],
    read: &OutputsRead,
    tip: Height,
    now: Timestamp,
) -> Result<Vec<StateChange>, RefreshError> {
    let gone = &read.missing;
    let pairs: BTreeSet<TxId> = open_recoveries(repos)?
        .into_iter()
        .flat_map(|recovery| [recovery.sent_tx, recovery.received_tx])
        .collect();
    let mut changes = Vec::new();
    let mut elsewhere = Vec::new();
    let mut after: Option<Height> = None;
    for &(tx_id, height) in mined {
        // A recovery's pair is confirmed when the recovery settles, at the count.
        if pairs.contains(&tx_id) {
            continue;
        }
        let Some(change) = confirm(repos, tx_id, height, now)? else {
            continue;
        };
        info!(tx_id = %tx_id, height = %height, "kernel found on chain");
        changes.push(change);
        for mut output in repos.outputs_of_transaction(tx_id)? {
            if let Some(location) = read.found.get(&output.id.commitment) {
                // The change, held on chain: the refresh's output step would find it there.
                if output.status == OutputStatus::Unconfirmed
                    && !output.id.features.is_coinbase()
                    && location.features == output.id.features
                    && location.height <= tip
                {
                    output.status = OutputStatus::Unspent;
                    output.height = location.height;
                    output.mmr_index = Some(location.mmr_index);
                    repos.put_output(&output)?;
                    debug!(height = %location.height, "output confirmed");
                }
                continue;
            }
            if !gone.contains(&output.id.commitment) {
                continue;
            }
            match output.status {
                OutputStatus::Unconfirmed => {
                    output.status = OutputStatus::Spent;
                    repos.put_output(&output)?;
                    // Made in the payment's block, it was spent in that block or above.
                    let made = Height::new(height.value().saturating_sub(1));
                    after = Some(after.map_or(made, |after| after.min(made)));
                    elsewhere.push(output);
                }
                OutputStatus::Locked => {
                    output.status = OutputStatus::Spent;
                    repos.put_output(&output)?;
                }
                _ => {}
            }
        }
    }
    if let Some(after) = after
        && !crate::lifecycle::restore_scan_pending(repos)?
    {
        changes.extend(other_wallet::record(repos, &elsewhere, after, tip, now)?);
    }
    Ok(changes)
}

fn confirm_all(
    repos: &mut dyn Repositories,
    confirmed: &[(TxId, Height)],
    now: Timestamp,
) -> Result<Vec<StateChange>, RefreshError> {
    let mut changes = Vec::new();
    for &(tx_id, height) in confirmed {
        changes.extend(confirm(repos, tx_id, height, now)?);
    }
    Ok(changes)
}

/// A confirmed transaction whose kernel a refresh looks up again.
pub(crate) struct ConfirmedRecheck {
    pub(crate) tx_id: TxId,
    /// The stored confirmation height.
    confirmed: Height,
    pub(crate) excess: Commitment,
    /// The height of the slate the kernel comes from, below which it cannot be.
    pub(crate) min_height: Height,
}

/// The transactions confirmed within the last [`CONFIRMATION_RECHECK_BLOCKS`] of `tip` none of
/// whose own outputs is among those `found`, with the kernel that shows them on chain. A block
/// reward's kernel follows from its output ([`crate::coinbase::reward_kernel`]). Those whose
/// kernel the wallet does not know are left out: another entry with no slate (a scan's find of a
/// plain output, another wallet's spend) or one with no final slate stored. So are the two
/// entries of an open recovery, which settles them itself, and those confirmed above `tip`
/// ([`tip_reaches`]).
pub(crate) fn confirmed_rechecks(
    repos: &dyn Repositories,
    codecs: &CodecRegistry,
    tip: Height,
    found: &BTreeSet<Commitment>,
) -> Result<Vec<ConfirmedRecheck>, StoreError> {
    let from = Height::new(
        tip.value()
            .saturating_sub(CONFIRMATION_RECHECK_BLOCKS.saturating_sub(1)),
    );
    let pairs: BTreeSet<TxId> = open_recoveries(repos)?
        .into_iter()
        .flat_map(|recovery| [recovery.sent_tx, recovery.received_tx])
        .collect();
    let mut rechecks = Vec::new();
    for (tx_id, confirmed) in repos.confirmed_from(from)? {
        if pairs.contains(&tx_id) || !tip_reaches(confirmed, tip) {
            continue;
        }
        let Some(entry) = repos.transaction(tx_id)? else {
            continue;
        };
        let outputs = repos.outputs_of_transaction(tx_id)?;
        let shown = |output: &&OutputRecord| {
            made_by(output, confirmed) && found.contains(&output.id.commitment)
        };
        // The slate is read only when an output may show the transaction on chain.
        let on_chain = outputs.iter().any(|output| shown(&output)) && {
            let inputs = inputs_of_send(repos, codecs, tx_id, &entry)?;
            outputs
                .iter()
                .filter(shown)
                .any(|output| !inputs.contains(&output.id.commitment))
        };
        if on_chain {
            continue;
        }
        let kernel = match entry.slate_id {
            Some(slate_id) => confirmed_kernel(repos, codecs, tx_id, &entry, slate_id)?,
            None => crate::coinbase::reward_kernel(&entry, &outputs, confirmed)
                .map(|excess| (excess, confirmed)),
        };
        if let Some((excess, min_height)) = kernel {
            rechecks.push(ConfirmedRecheck {
                tx_id,
                confirmed,
                excess,
                min_height,
            });
        }
    }
    Ok(rechecks)
}

/// Whether `output`, linked to a transaction confirmed at `confirmed`, may be one the
/// transaction made rather than an input it spent. An input was mined earlier, below it, or in
/// the same block, where only the slate tells the two apart ([`inputs_of_send`]).
fn made_by(output: &OutputRecord, confirmed: Height) -> bool {
    output.status == OutputStatus::Unconfirmed || output.height >= confirmed
}

/// The inputs a send spends, by its slate; none for an incoming entry, which in a send to the
/// wallet itself shares the slate of the outgoing one.
fn inputs_of_send(
    repos: &dyn Repositories,
    codecs: &CodecRegistry,
    tx_id: TxId,
    entry: &TransactionEntry,
) -> Result<Vec<Commitment>, StoreError> {
    match entry.direction {
        TxDirection::Outgoing => crate::origin::spent_inputs(repos, codecs, tx_id, entry),
        TxDirection::Incoming => Ok(Vec::new()),
    }
}

/// The kernel of a confirmed transaction and the height below which it cannot be: that of its
/// final slate ([`final_kernel`]), or for a payment received, the one its S2 answered to.
pub(crate) fn confirmed_kernel(
    repos: &dyn Repositories,
    codecs: &CodecRegistry,
    tx_id: TxId,
    entry: &TransactionEntry,
    slate_id: Uuid,
) -> Result<Option<(Commitment, Height)>, StoreError> {
    if let Some(kernel) = final_kernel(repos, codecs, tx_id, slate_id)? {
        return Ok(Some(kernel));
    }
    if entry.direction != TxDirection::Incoming {
        return Ok(None);
    }
    let reply = stored_slate(repos, codecs, tx_id, slate_id, SlateStage::Standard2)?;
    Ok(reply.and_then(|slate| {
        answered_excess(&slate)
            .ok()
            .map(|excess| (excess, slate.height()))
    }))
}

/// Reopens a confirmed transaction whose outputs and kernel the chain no longer holds: a
/// reorganisation took the block that confirmed it. It waits again in the state it held before:
/// `posted` when this wallet holds the final transaction, which [`Wallet::post`] pushes again;
/// otherwise `received` for a payment received and `sent` for an invoice paid, for the peer to
/// post. The outputs it made are unconfirmed again, any record of another wallet's spend of
/// them is undone, and the inputs it spent are locked again, also one a scan found unspent
/// before this. Its confirmation height is cleared. A block reward, which has no slate, expires
/// instead ([`crate::coinbase::orphan`]).
pub(crate) fn reopen(
    repos: &mut dyn Repositories,
    codecs: &CodecRegistry,
    tx_id: TxId,
    now: Timestamp,
) -> Result<Option<StateChange>, RefreshError> {
    let Some(entry) = repos.transaction(tx_id)? else {
        return Ok(None);
    };
    if entry.slate_id.is_none() {
        return Ok(crate::coinbase::orphan(repos, tx_id, now)?);
    }
    let (TxState::Confirmed, Some(slate_id), Some(confirmed)) =
        (entry.state, entry.slate_id, repos.confirmed_height(tx_id)?)
    else {
        return Ok(None);
    };
    let holds_final = match entry.direction {
        TxDirection::Outgoing => {
            stored_slate(repos, codecs, tx_id, slate_id, SlateStage::Standard3)?.is_some()
        }
        TxDirection::Incoming => {
            entry.transport.as_deref() != Some(SELF.as_str())
                && stored_slate(repos, codecs, tx_id, slate_id, SlateStage::Invoice3)?.is_some()
        }
    };
    let to = match (holds_final, entry.direction) {
        (true, _) => TxState::Posted,
        (false, TxDirection::Outgoing) => TxState::Sent,
        (false, TxDirection::Incoming) => TxState::Received,
    };
    let inputs = inputs_of_send(repos, codecs, tx_id, &entry)?;
    for input in &inputs {
        let Some(mut coin) = repos.output(input.as_bytes())? else {
            continue;
        };
        // A scan that found a coin the store had dropped links it to the payment that made it.
        if coin.tx == Some(tx_id) || coin.status == OutputStatus::Unspent {
            coin.status = OutputStatus::Locked;
            coin.tx = Some(tx_id);
            repos.put_output(&coin)?;
        }
    }
    for mut output in repos.outputs_of_transaction(tx_id)? {
        if inputs.contains(&output.id.commitment) {
            continue;
        }
        if made_by(&output, confirmed) {
            if output.status == OutputStatus::Spent {
                other_wallet::revived(repos, &output)?;
            }
            output.status = OutputStatus::Unconfirmed;
            output.mmr_index = None;
        } else if output.status == OutputStatus::Spent {
            output.status = OutputStatus::Locked;
        } else {
            continue;
        }
        repos.put_output(&output)?;
    }
    let change = reopen_confirmed(repos, tx_id, to, now)?;
    repos.clear_confirmed_height(tx_id)?;
    warn!(tx_id = %tx_id, height = %confirmed, "confirmed transaction no longer on chain");
    Ok(change)
}

/// Reopens a confirmed transaction ([`reopen`]) whose kernel a lookup up to `tip` did not find,
/// and records that a reorganisation reopened it.
pub(crate) fn reopen_replaced(
    repos: &mut dyn Repositories,
    codecs: &CodecRegistry,
    tx_id: TxId,
    tip: Height,
    now: Timestamp,
) -> Result<Option<StateChange>, RefreshError> {
    let change = reopen(repos, codecs, tx_id, now)?;
    if let Some(slate_id) = repos.transaction(tx_id)?.and_then(|entry| entry.slate_id) {
        reorg_marks::mark_reopened(repos, slate_id, tip)?;
    }
    Ok(change)
}

/// Looks the kernel `(excess, min_height)` up on chain from the floor [`chain::kernel_floor`]
/// gives, up to `tip` when `to_tip`, else up to the node's own tip, so a block mined since the
/// tip was read counts. Returns the height the node gives for it, not yet checked, if any, and
/// the floor.
pub(crate) async fn find_kernel(
    node: &impl NodeApi,
    (excess, min_height): KernelAt,
    tip: Height,
    to_tip: bool,
) -> Result<(Option<Height>, Height), NodeError> {
    let floor = chain::kernel_floor(min_height, tip);
    let kernel = node
        .get_kernel(&excess, Some(floor), to_tip.then_some(tip))
        .await?;
    Ok((kernel.map(|kernel| kernel.height), floor))
}

/// Where a kernel sits on chain: the height of its block and its index in the kernel MMR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelLocation {
    pub height: Height,
    pub mmr_index: u64,
}

/// The payments a refresh leaves as they are because a node lookup for them failed or gave an
/// answer that fails a plausibility check. One payment's failed lookup never stops the others:
/// each later step of the refresh leaves a skipped payment alone, and the refresh counts them
/// ([`RefreshSummary::skipped_payments`]). A failure that is not about one payment, such as
/// a session that is offline or moving to another node, a node that refuses the api secret,
/// or a store error, still fails the refresh.
#[derive(Debug, Default)]
pub(crate) struct Skips {
    strict: bool,
    skipped: BTreeSet<TxId>,
    pool_warned: bool,
}

impl Skips {
    /// For one payment decided outside a refresh, by a cancel or a spend back: there every
    /// failure fails the call, since the payment cannot be left for later.
    pub(crate) fn strict() -> Self {
        Self {
            strict: true,
            ..Self::default()
        }
    }

    /// How many payments this refresh left as they are.
    pub(crate) fn count(&self) -> u64 {
        u64::try_from(self.skipped.len()).unwrap_or(u64::MAX)
    }

    /// Whether a step of this refresh left `tx_id` as it is.
    pub(crate) fn contains(&self, tx_id: TxId) -> bool {
        self.skipped.contains(&tx_id)
    }

    /// What `step` found out for the payments `tx_ids`, or `None` when the lookup failed for
    /// them alone: each is then logged once and left to a later refresh.
    pub(crate) fn answer<T>(
        &mut self,
        tx_ids: impl IntoIterator<Item = TxId>,
        step: &'static str,
        answer: Result<T, RefreshError>,
    ) -> Result<Option<T>, RefreshError> {
        match answer {
            Ok(answer) => Ok(Some(answer)),
            Err(error) if !self.strict && per_payment(&error) => {
                for tx_id in tx_ids {
                    if self.skipped.insert(tx_id) {
                        warn!(
                            tx_id = %tx_id,
                            reason = step,
                            error = %ErrorChain(&error),
                            "payment left for the next refresh"
                        );
                    }
                }
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// The kernels in the node's pool, or `None` when the pool could not be read: the pool is
    /// then unknown, which never counts as holding a payment, and the kernel lookup decides.
    /// Logged once per refresh.
    pub(crate) fn pool(
        &mut self,
        answer: Result<BTreeSet<Commitment>, NodeError>,
    ) -> Result<Option<BTreeSet<Commitment>>, RefreshError> {
        match answer.map_err(RefreshError::Node) {
            Ok(pool) => Ok(Some(pool)),
            Err(error) if !self.strict && per_payment(&error) => {
                if !std::mem::replace(&mut self.pool_warned, true) {
                    warn!(error = %ErrorChain(&error), "pool unknown for this refresh");
                }
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}

/// Whether `error` is about the lookup that failed rather than the session or the wallet: a
/// node that did not answer, answered with an error, or gave an implausible answer.
fn per_payment(error: &RefreshError) -> bool {
    match error {
        RefreshError::Implausible(_) => true,
        RefreshError::Node(error) => !matches!(
            error,
            NodeError::Offline
                | NodeError::Switched
                | NodeError::Unauthorized
                | NodeError::InvalidUrl
                | NodeError::PlainHttpToRemoteHost
                | NodeError::InvalidApiSecret
                | NodeError::TlsConfig(_)
        ),
        RefreshError::Wallet(_) | RefreshError::Balance(_) => false,
    }
}

/// Open transactions whose kernel is known ([`pending_kernel`]): the chain decides each of
/// them by its kernel, whatever its outputs show, so a payment whose change another wallet on
/// the phrase spent is confirmed all the same. An open recovery's pair is left out.
fn kernel_lookups(
    repos: &dyn Repositories,
    codecs: &CodecRegistry,
) -> Result<Vec<KernelLookup>, RefreshError> {
    let pairs: BTreeSet<TxId> = open_recoveries(repos)?
        .into_iter()
        .flat_map(|recovery| [recovery.sent_tx, recovery.received_tx])
        .collect();
    let mut lookups = Vec::new();
    for stored in open_transactions(repos)? {
        // A recovery's pair is confirmed when the recovery settles, at the count.
        if pairs.contains(&stored.id) {
            continue;
        }
        if let Some((excess, min_height)) = pending_kernel(repos, codecs, &stored)? {
            lookups.push(KernelLookup {
                tx_id: stored.id,
                excess,
                min_height,
            });
        }
    }
    Ok(lookups)
}

/// The open sends, which hold their inputs locked until they are mined or end.
fn open_sends(repos: &dyn Repositories) -> Result<BTreeSet<TxId>, RefreshError> {
    Ok(open_transactions(repos)?
        .into_iter()
        .filter(|stored| stored.entry.direction == TxDirection::Outgoing)
        .map(|stored| stored.id)
        .collect())
}

/// The kernel excess of the final slate stored for a transaction, and the height the slate was
/// created at, below which the kernel cannot be. An invoice payer never receives the I3, so its
/// excess is taken from the stored I2, which holds both parties' public excesses.
///
/// Slates are stored by slate id and stage alone, and one slate id may name an outgoing and an
/// incoming transaction, so only the stages of the transaction's own side are read: the S3 for
/// a send (and for the incoming entry of a send to the wallet itself), the I3 for an invoice
/// this wallet issued, the I2 for an invoice this wallet paid. A payment received with an S2
/// has none: its own output confirms it, never the kernel of another payment under its id.
pub(crate) fn final_kernel(
    repos: &dyn Repositories,
    codecs: &CodecRegistry,
    tx_id: TxId,
    slate_id: Uuid,
) -> Result<Option<(Commitment, Height)>, StoreError> {
    let Some(entry) = repos.transaction(tx_id)? else {
        return Ok(None);
    };
    let to_self = entry.transport.as_deref() == Some(SELF.as_str());
    let final_stages: &[SlateStage] = match entry.direction {
        TxDirection::Outgoing => &[SlateStage::Standard3],
        TxDirection::Incoming if to_self => &[SlateStage::Standard3, SlateStage::Invoice3],
        TxDirection::Incoming => &[SlateStage::Invoice3],
    };
    let final_slate = final_stages
        .iter()
        .find_map(|stage| stored_slate(repos, codecs, tx_id, slate_id, *stage).transpose())
        .transpose()?;
    if let Some(slate) = final_slate {
        return Ok(slate.kernel().map(|kernel| (kernel.excess, slate.height())));
    }
    if entry.direction != TxDirection::Outgoing {
        return Ok(None);
    }
    let payment = stored_slate(repos, codecs, tx_id, slate_id, SlateStage::Invoice2)?;
    Ok(payment.and_then(|slate| {
        answered_excess(&slate)
            .ok()
            .map(|excess| (excess, slate.height()))
    }))
}

/// A node whose tip is below the last refresh's height is not trusted to confirm
/// ([`Wallet::confirm_mined`] leaves the payment), so a kernel it holds on chain decides
/// nothing either: [`ImplausibleNodeData::TipChanged`].
fn not_behind(refreshed: Option<Height>, tip: Height) -> Result<(), ImplausibleNodeData> {
    match refreshed {
        Some(refreshed) if tip < refreshed => Err(ImplausibleNodeData::TipChanged {
            first: refreshed,
            second: tip,
        }),
        _ => Ok(()),
    }
}

/// The kernel of a transaction the peer may still complete without this wallet, and the height
/// below which it cannot be: one finalized here, an invoice payment once its I2 exists, and a
/// received payment once its S2 exists. The S2 holds both parties' public excesses, so the
/// excess the sender finalizes to is taken from it, as for the I2.
pub(crate) fn pending_kernel(
    repos: &dyn Repositories,
    codecs: &CodecRegistry,
    stored: &StoredTransaction,
) -> Result<Option<KernelAt>, StoreError> {
    let entry = &stored.entry;
    let Some(slate_id) = entry.slate_id else {
        return Ok(None);
    };
    match (entry.direction, entry.state) {
        (_, TxState::Finalized | TxState::Posted) | (TxDirection::Outgoing, TxState::Sent) => {
            final_kernel(repos, codecs, stored.id, slate_id)
        }
        (TxDirection::Incoming, TxState::Received) => {
            let reply = stored_slate(repos, codecs, stored.id, slate_id, SlateStage::Standard2)?;
            Ok(reply.and_then(|slate| {
                answered_excess(&slate)
                    .ok()
                    .map(|excess| (excess, slate.height()))
            }))
        }
        _ => Ok(None),
    }
}

/// Whether `entry` is a payment this wallet signed, or the incoming entry of one it signed to
/// itself: finalized, posted, or an invoice payment its issuer can post
/// ([`signed_invoice_payment`]). A transaction on chain carries no TTL, so it may be mined past
/// its cutoff, and only a confirmation, a cancel or a recovery ends it.
fn may_still_be_mined(
    repos: &dyn Repositories,
    entry: &TransactionEntry,
) -> Result<bool, StoreError> {
    let signed = |entry: &TransactionEntry| {
        Ok(entry.direction == TxDirection::Outgoing
            && matches!(entry.state, TxState::Finalized | TxState::Posted)
            || signed_invoice_payment(repos, entry)?)
    };
    if entry.direction == TxDirection::Outgoing {
        return signed(entry);
    }
    self_send_partner(repos, entry)?.map_or(Ok(false), |send| signed(&send.entry))
}

/// Open transactions that end at `tip`: those at or past their TTL cutoff, or a send's local
/// cutoff ([`crate::send::SendRequest::local_ttl_blocks`]) when that is earlier, and a received
/// payment with no TTL, answered with an S2, once [`UNFINALIZED_RECEIVE_BLOCKS`] have passed
/// since a refresh first saw it. An invoice this wallet issued ends once the earlier of its
/// I3's cutoff and the one it was issued with passes. A payment this wallet signed never ends
/// here ([`may_still_be_mined`]). Each comes with the kernel it may still be mined with, which
/// is looked up before it ends and stays watched after, so a payment mined later is restored
/// ([`crate::release`]).
fn expiring(
    repos: &dyn Repositories,
    codecs: &CodecRegistry,
    tip: Height,
) -> Result<Vec<(StoredTransaction, Option<KernelAt>)>, RefreshError> {
    let recovering = recovery_entries(repos)?;
    let mut expiring = Vec::new();
    for stored in open_transactions(repos)? {
        // Its recovery ends it at the count, or fails and leaves it to this check again.
        if recovering.contains(&stored.id) || may_still_be_mined(repos, &stored.entry)? {
            continue;
        }
        if let Some((cutoff, kernel)) = issued_post_cutoff(repos, codecs, &stored)? {
            if tip >= cutoff {
                expiring.push((stored, kernel));
            }
            continue;
        }
        let Some(slate_id) = stored.entry.slate_id else {
            continue;
        };
        let slate_ttl = ttl_cutoff(repos, codecs, stored.id, slate_id)?;
        let cutoff = match effective_cutoff(repos, stored.id, slate_ttl)? {
            None => unfinalized_receive_cutoff(repos, codecs, &stored)?,
            cutoff => cutoff,
        };
        if cutoff.is_some_and(|cutoff| tip >= cutoff) {
            let kernel = pending_kernel(repos, codecs, &stored)?;
            expiring.push((stored, kernel));
        }
    }
    Ok(expiring)
}

/// The cutoff of an invoice this wallet issued and finalized, if it has one, and its kernel:
/// for an incoming finalized or posted transaction with its I3 stored, the earliest of the
/// I3's TTL cutoff, the one it was issued with and its local cutoff, as [`Wallet::post`]
/// counts it.
fn issued_post_cutoff(
    repos: &dyn Repositories,
    codecs: &CodecRegistry,
    stored: &StoredTransaction,
) -> Result<Option<(Height, Option<KernelAt>)>, StoreError> {
    let entry = &stored.entry;
    let issued_post = entry.direction == TxDirection::Incoming
        && matches!(entry.state, TxState::Finalized | TxState::Posted);
    let Some(slate_id) = entry.slate_id.filter(|_| issued_post) else {
        return Ok(None);
    };
    let Some(finalized) = stored_slate(repos, codecs, stored.id, slate_id, SlateStage::Invoice3)?
    else {
        return Ok(None);
    };
    let issued = stored_slate(repos, codecs, stored.id, slate_id, SlateStage::Invoice1)?;
    let slates = earliest_cutoff(
        finalized.ttl_cutoff_height(),
        issued.and_then(|slate| slate.ttl_cutoff_height()),
    );
    let cutoff = effective_cutoff(repos, stored.id, slates)?;
    let kernel = finalized
        .kernel()
        .map(|kernel| (kernel.excess, finalized.height()));
    Ok(cutoff.map(|cutoff| (cutoff, kernel)))
}

/// Every incoming payment in state `received` that this wallet answered with an S2, other than
/// the incoming entry of a send to the wallet itself, with what [`WaitingReceive`] holds. The
/// inputs are read from the stored S2, which carries the S1's inputs unchanged.
fn waiting_receives(
    repos: &dyn Repositories,
    codecs: &CodecRegistry,
) -> Result<Vec<WaitingReceive>, RefreshError> {
    let mut waiting = Vec::new();
    for stored in open_transactions(repos)? {
        let entry = &stored.entry;
        if entry.direction != TxDirection::Incoming
            || entry.state != TxState::Received
            || entry.transport.as_deref() == Some(SELF.as_str())
        {
            continue;
        }
        let Some(slate_id) = entry.slate_id else {
            continue;
        };
        let Some(reply) = stored_slate(repos, codecs, stored.id, slate_id, SlateStage::Standard2)?
        else {
            continue;
        };
        let outputs = repos
            .outputs_of_transaction(stored.id)?
            .into_iter()
            .filter(|output| output.status == OutputStatus::Unconfirmed)
            .map(|output| output.id.commitment)
            .collect();
        waiting.push(WaitingReceive {
            tx_id: stored.id,
            slate_id,
            inputs: reply
                .inputs()
                .iter()
                .map(|input| input.commitment)
                .collect(),
            outputs,
            kernel: pending_kernel(repos, codecs, &stored)?,
            inputs_seen: repos.tx_marks(stored.id)?.receive_inputs_unspent,
        });
    }
    Ok(waiting)
}

/// Whether `entry` is one [`pending_posts`] lists: finalized or posted, or a send still waiting
/// for its answer.
fn pending_post_state(entry: &TransactionEntry) -> bool {
    matches!(
        (entry.direction, entry.state),
        (_, TxState::Finalized | TxState::Posted) | (TxDirection::Outgoing, TxState::Sent)
    )
}

/// Every open transaction that spends inputs and has the slate that lists them stored: the S3 a
/// sender or a send to the wallet itself finalized, the I3 an invoice issuer finalized, and for
/// a send still waiting for its answer the S1 it sent or the I2 that paid an invoice.
fn pending_posts(
    repos: &dyn Repositories,
    codecs: &CodecRegistry,
) -> Result<Vec<PendingPost>, RefreshError> {
    let recovering = recovery_entries(repos)?;
    let mut posts = Vec::new();
    for stored in open_transactions(repos)? {
        // Its recovery spends its inputs: that ends it at the count, not as spent elsewhere.
        if recovering.contains(&stored.id) {
            continue;
        }
        let entry = &stored.entry;
        let Some(slate_id) = entry.slate_id.filter(|_| pending_post_state(entry)) else {
            continue;
        };
        let stages: &[SlateStage] = match (entry.direction, entry.state) {
            (TxDirection::Outgoing, TxState::Sent) => {
                &[SlateStage::Standard1, SlateStage::Invoice2]
            }
            (TxDirection::Outgoing, _) => &[SlateStage::Standard3],
            (TxDirection::Incoming, _) => &[SlateStage::Invoice3],
        };
        let slate = stages
            .iter()
            .find_map(|stage| stored_slate(repos, codecs, stored.id, slate_id, *stage).transpose())
            .transpose()?;
        let Some(slate) = slate.filter(|slate| !slate.inputs().is_empty()) else {
            continue;
        };
        let kernel = pending_kernel(repos, codecs, &stored)?;
        // A final slate without a kernel cannot be mined as it is: nothing to wait for.
        if kernel.is_none() && entry.state != TxState::Sent {
            continue;
        }
        let inputs: Vec<Commitment> = slate
            .inputs()
            .iter()
            .map(|input| input.commitment)
            .collect();
        let mut own = BTreeMap::new();
        for commitment in &inputs {
            if let Some(stored) = repos.output(commitment.as_bytes())? {
                own.insert(*commitment, stored.height);
            }
        }
        posts.push(PendingPost {
            tx_id: stored.id,
            inputs,
            own,
            height: slate.height(),
            kernel,
        });
    }
    Ok(posts)
}

/// Ends a pending post that can never be mined, if it is still finalized or posted and no
/// recovery is open for it, as [`supersede`] ends a receive, with its self-send partner, and
/// records its `lost` inputs as another wallet's spend.
fn end_spent_post(
    repos: &mut dyn Repositories,
    post: &SpentPost,
    ended_at: Height,
    now: Timestamp,
) -> Result<Vec<StateChange>, RefreshError> {
    let tx_id = post.tx_id;
    let Some(entry) = repos.transaction(tx_id)? else {
        return Ok(Vec::new());
    };
    // A recovery stored since the posts were read settles the payment ([`recovery_entries`]).
    if !pending_post_state(&entry) || open_recovery(repos, tx_id)?.is_some() {
        return Ok(Vec::new());
    }
    let partner = self_send_partner(repos, &entry)?;
    let mut lost = Vec::new();
    for commitment in &post.lost {
        let Some(output) = repos.output(commitment.as_bytes())? else {
            continue;
        };
        // Spent before its transaction releases what it holds, so the cancel does not make it
        // spendable again.
        let output = OutputRecord {
            status: OutputStatus::Spent,
            ..output
        };
        repos.put_output(&output)?;
        lost.push(output);
    }
    if let Some((excess, floor)) = post.watch {
        record_watch(repos, tx_id, excess, floor, ended_at)?;
    }
    drop_holdings(repos, tx_id, &entry)?;
    let mut changes: Vec<StateChange> = apply_transition(repos, tx_id, TxState::Cancelled, now)?
        .into_iter()
        .collect();
    if let Some(partner) = partner {
        let watch = post.watch.map(|(excess, floor)| (excess, floor, ended_at));
        changes.extend(cancel_partner(repos, &partner, watch, now)?);
    }
    if !lost.is_empty() && !crate::lifecycle::restore_scan_pending(repos)? {
        other_wallet::mark_inputs_lost(repos, tx_id)?;
        let highest = lost
            .iter()
            .map(|output| output.height)
            .max()
            .unwrap_or(ended_at);
        let after = last_confirmed(repos)?
            .unwrap_or(Height::ZERO)
            .max(Height::new(highest.value().saturating_sub(1)));
        changes.extend(other_wallet::record(repos, &lost, after, ended_at, now)?);
    }
    info!(tx_id = %tx_id, "transaction that can never be mined ended");
    Ok(changes)
}

/// Ends a pending post that waited [`reorg_marks::REORG_WAIT_BLOCKS`] for the inputs a
/// reorganisation took, if it is still finalized or posted and no recovery is open for it:
/// `expired`, its kernel watched, its holdings released as a cancel releases them, and each of
/// its gone inputs, `post.lost`, given back to its maker
/// ([`crate::origin::release_to_maker`]), with its self-send partner. Nothing
/// is recorded as another wallet's spend.
fn end_reorged_post(
    repos: &mut dyn Repositories,
    codecs: &CodecRegistry,
    post: &SpentPost,
    ended_at: Height,
    now: Timestamp,
) -> Result<Vec<StateChange>, RefreshError> {
    let tx_id = post.tx_id;
    let Some(entry) = repos.transaction(tx_id)? else {
        return Ok(Vec::new());
    };
    // A recovery stored since the posts were read settles the payment ([`recovery_entries`]).
    if !pending_post_state(&entry) || open_recovery(repos, tx_id)?.is_some() {
        return Ok(Vec::new());
    }
    let partner = self_send_partner(repos, &entry)?;
    if let Some((excess, floor)) = post.watch {
        record_watch(repos, tx_id, excess, floor, ended_at)?;
    }
    drop_holdings(repos, tx_id, &entry)?;
    let mut changes = Vec::new();
    for commitment in &post.lost {
        changes.extend(
            crate::origin::release_to_maker(repos, codecs, commitment, tx_id, now)?
                .unwrap_or_default(),
        );
    }
    changes.extend(apply_transition(repos, tx_id, TxState::Expired, now)?);
    if let Some(partner) = partner {
        let watch = post.watch.map(|(excess, floor)| (excess, floor, ended_at));
        changes.extend(cancel_partner(repos, &partner, watch, now)?);
    }
    warn!(tx_id = %tx_id, inputs = post.lost.len(), "inputs reorged, expired");
    Ok(changes)
}

/// Ends a superseded received payment as a cancel does, if it still waits for its sender, and
/// keeps watching its kernel `watch` from `ended_at`.
fn supersede(
    repos: &mut dyn Repositories,
    tx_id: TxId,
    watch: KernelAt,
    ended_at: Height,
    now: Timestamp,
) -> Result<Option<StateChange>, RefreshError> {
    let Some(entry) = repos.transaction(tx_id)? else {
        return Ok(None);
    };
    if entry.direction != TxDirection::Incoming || entry.state != TxState::Received {
        return Ok(None);
    }
    let (excess, min_height) = watch;
    record_watch(repos, tx_id, excess, min_height, ended_at)?;
    drop_holdings(repos, tx_id, &entry)?;
    Ok(apply_transition(repos, tx_id, TxState::Cancelled, now)?)
}

/// The height a received payment with no TTL ends at, if it is one: an incoming `received`
/// transaction this wallet answered with an S2. The window counts from the tip it was received
/// at, or for one received before that was recorded, from the first refresh that saw it; never
/// from the slate's height, which the sender chose.
fn unfinalized_receive_cutoff(
    repos: &dyn Repositories,
    codecs: &CodecRegistry,
    stored: &StoredTransaction,
) -> Result<Option<Height>, StoreError> {
    if !awaits_finalization(repos, codecs, stored)? {
        return Ok(None);
    }
    let Some(seen) = receive_seen_at(repos, stored.id)? else {
        return Ok(None);
    };
    // A height that overflows is never reached, so the payment never ends by itself.
    Ok(Some(
        seen.checked_add_blocks(UNFINALIZED_RECEIVE_BLOCKS)
            .unwrap_or(Height::new(u64::MAX)),
    ))
}

/// Whether `stored` is a received payment with no TTL that waits for its sender to finalize.
fn awaits_finalization(
    repos: &dyn Repositories,
    codecs: &CodecRegistry,
    stored: &StoredTransaction,
) -> Result<bool, StoreError> {
    let Some(slate_id) = answered_receipt(repos, stored)? else {
        return Ok(false);
    };
    Ok(ttl_cutoff(repos, codecs, stored.id, slate_id)?.is_none())
}

/// The slate id of `stored` when it is a received payment that waits for its sender to
/// finalize: incoming, `received`, answered with an S2.
fn answered_receipt(
    repos: &dyn Repositories,
    stored: &StoredTransaction,
) -> Result<Option<Uuid>, StoreError> {
    let entry = &stored.entry;
    let Some(slate_id) = entry
        .slate_id
        .filter(|_| entry.direction == TxDirection::Incoming && entry.state == TxState::Received)
    else {
        return Ok(None);
    };
    Ok(repos
        .slate(slate_id, SlateStage::Standard2)?
        .map(|_| slate_id))
}

fn receive_seen_at(repos: &dyn Repositories, tx_id: TxId) -> Result<Option<Height>, StoreError> {
    Ok(repos.tx_marks(tx_id)?.receive_seen_at)
}

/// Forgets when a refresh first saw a received payment. Run it when the payment ends.
pub(crate) fn forget_receive_seen(
    repos: &mut dyn Repositories,
    tx_id: TxId,
) -> Result<(), StoreError> {
    let mut marks = repos.tx_marks(tx_id)?;
    marks.receive_seen_at = None;
    marks.receive_inputs_unspent = false;
    repos.put_tx_marks(tx_id, &marks)
}

/// Records `tip` as the height the payment `tx_id` was received at, unless one is recorded.
pub(crate) fn record_receive_seen(
    repos: &mut dyn Repositories,
    tx_id: TxId,
    tip: Height,
) -> Result<(), StoreError> {
    let mut marks = repos.tx_marks(tx_id)?;
    if marks.receive_seen_at.is_none() {
        marks.receive_seen_at = Some(tip);
        repos.put_tx_marks(tx_id, &marks)?;
    }
    Ok(())
}

/// Records `tip` as the height a refresh first saw each received payment that waits for its
/// sender and has none recorded: one received before receives recorded their tip.
fn record_receives_seen(repos: &mut dyn Repositories, tip: Height) -> Result<(), RefreshError> {
    for stored in open_transactions(repos)? {
        if answered_receipt(repos, &stored)?.is_some() {
            record_receive_seen(repos, stored.id, tip)?;
        }
    }
    Ok(())
}

/// Expires every transaction [`expiring`] lists that is in `cleared`, the ones whose kernel
/// the node's pool and chain were found not to hold, as upstream cancels it, unless it is
/// within the stem window ([`in_stem_window`]) by now. One whose kernel
/// is known stays watched, so it is confirmed if the peer still completes it, unless it is a
/// payment its sender's TTL ended with nothing posted ([`lapsed_receipt`]). The other entry of
/// a self-send ends with it under the same watch, as a cancel ends it ([`cancel_partner`]), so
/// the pair ends at the earlier of their cutoffs.
fn expire_all(
    repos: &mut dyn Repositories,
    codecs: &CodecRegistry,
    tip: Height,
    cleared: &BTreeSet<TxId>,
    found: &BTreeSet<Commitment>,
    now: Timestamp,
) -> Result<Vec<StateChange>, RefreshError> {
    let mut changes = Vec::new();
    for (stored, kernel) in expiring(repos, codecs, tip)? {
        // A self-send partner expired earlier in this loop ended it already.
        let ended = repos
            .transaction(stored.id)?
            .is_none_or(|entry| is_final(entry.state));
        // A push made after the candidates were read holds the send as the read's filter does:
        // this write runs under the posting turn, so it sees that push's stamp.
        if ended || !cleared.contains(&stored.id) || in_stem_window(repos, stored.id, now, tip)? {
            continue;
        }
        // Its kernel is in neither the pool nor the chain: a payment its sender's TTL ended
        // with nothing posted is not watched for after all.
        let watch = match kernel {
            Some((excess, min_height))
                if !lapsed_receipt(repos, codecs, stored.id, &stored.entry, tip)? =>
            {
                Some((excess, chain::kernel_floor(min_height, tip), tip))
            }
            _ => None,
        };
        if let Some((excess, floor, ended_at)) = watch {
            record_watch(repos, stored.id, excess, floor, ended_at)?;
        }
        changes.extend(expire(repos, codecs, &stored, found, now)?);
        if let Some(partner) = self_send_partner(repos, &stored.entry)? {
            changes.extend(cancel_partner(repos, &partner, watch, now)?);
        }
    }
    Ok(changes)
}

/// This wallet's invoice payments still `sent`, with their kernel excess taken from the stored
/// I2: the issuer finalizes and posts them, and the payer learns of the post only from a notice
/// or the node's pool.
fn unposted_payments(
    repos: &dyn Repositories,
    codecs: &CodecRegistry,
) -> Result<Vec<(TxId, SlateId, Commitment)>, RefreshError> {
    let mut unposted = Vec::new();
    for stored in open_transactions(repos)? {
        let Some(slate_id) = stored.entry.slate_id else {
            continue;
        };
        if stored.entry.state != TxState::Sent || !invoice_payment(repos, &stored, slate_id)? {
            continue;
        }
        if let Some((excess, _)) = final_kernel(repos, codecs, stored.id, slate_id)? {
            unposted.push((stored.id, SlateId::from_bytes(*slate_id.as_bytes()), excess));
        }
    }
    Ok(unposted)
}

/// Whether `stored` is this wallet's payment of an invoice: outgoing, answered with an I2.
fn invoice_payment(
    repos: &dyn Repositories,
    stored: &StoredTransaction,
    slate_id: Uuid,
) -> Result<bool, StoreError> {
    Ok(stored.entry.direction == TxDirection::Outgoing
        && repos.slate(slate_id, SlateStage::Invoice2)?.is_some())
}

/// The TTL cutoff every stage of a slate carries, read from the first stage stored.
pub(crate) fn ttl_cutoff(
    repos: &dyn Repositories,
    codecs: &CodecRegistry,
    tx_id: TxId,
    slate_id: Uuid,
) -> Result<Option<Height>, StoreError> {
    for stored in repos.slates(slate_id)? {
        if let Some(slate) = decode_stored(codecs, tx_id, &stored.bytes) {
            return Ok(slate.ttl_cutoff_height());
        }
    }
    Ok(None)
}

/// Releases what the transaction holds, as the owner's cancel does, and marks it expired. A
/// send waiting for inputs a reorganisation took gives each it held that is not among `found`
/// back to its maker ([`crate::origin::release_to_maker`]).
///
/// This is outside [`tip_reaches`]: the send ends here, and no later refresh tracks a spent input
/// of an ended send, so one left would stay spent; given back, it is confirmed when found.
fn expire(
    repos: &mut dyn Repositories,
    codecs: &CodecRegistry,
    stored: &StoredTransaction,
    found: &BTreeSet<Commitment>,
    now: Timestamp,
) -> Result<Vec<StateChange>, RefreshError> {
    let reorged: Vec<Commitment> = if reorg_marks::inputs_reorged_at(repos, &stored.entry)?
        .is_some()
    {
        repos
            .outputs_of_transaction(stored.id)?
            .into_iter()
            .filter(|output| matches!(output.status, OutputStatus::Locked | OutputStatus::Spent))
            .map(|output| output.id.commitment)
            .filter(|commitment| !found.contains(commitment))
            .collect()
    } else {
        Vec::new()
    };
    drop_holdings(repos, stored.id, &stored.entry)?;
    let mut changes = Vec::new();
    for commitment in &reorged {
        changes.extend(
            crate::origin::release_to_maker(repos, codecs, commitment, stored.id, now)?
                .unwrap_or_default(),
        );
    }
    changes.extend(apply_transition(repos, stored.id, TxState::Expired, now)?);
    Ok(changes)
}

pub(crate) fn open_transactions(
    repos: &dyn Repositories,
) -> Result<Vec<StoredTransaction>, StoreError> {
    let mut open = Vec::new();
    for account in repos.accounts()? {
        open.extend(
            repos
                .transactions(account.index)?
                .into_iter()
                .filter(|stored| !is_final(stored.entry.state)),
        );
    }
    Ok(open)
}

pub(crate) fn stored_slate(
    repos: &dyn Repositories,
    codecs: &CodecRegistry,
    tx_id: TxId,
    slate_id: Uuid,
    stage: SlateStage,
) -> Result<Option<Slate>, StoreError> {
    Ok(repos
        .slate(slate_id, stage)?
        .and_then(|stored| decode_stored(codecs, tx_id, &stored.bytes)))
}

/// A stored slate was validated when it was stored, so one that no longer decodes is skipped
/// with a warning rather than blocking every later refresh.
pub(crate) fn decode_stored(codecs: &CodecRegistry, tx_id: TxId, bytes: &[u8]) -> Option<Slate> {
    match codecs.decode(&WireSlate::binary(MediaType::JSON, bytes.to_vec())) {
        Ok(slate) => Some(slate),
        Err(error) => {
            warn!(tx_id = %tx_id, error = %ErrorChain(&error), "stored slate unreadable");
            None
        }
    }
}

/// The height balances are computed at: the highest tip a refresh or scan confirmed, or zero
/// before any. A tip held as pending does not count, so the balance a refresh reports equals
/// what [`Wallet::balance`] reads from the store afterwards.
pub(crate) fn balance_height(repos: &dyn Repositories) -> Result<Height, StoreError> {
    Ok([
        last_confirmed(repos)?,
        chain::position(repos)?.confirmed_height(),
    ]
    .into_iter()
    .flatten()
    .max()
    .unwrap_or(Height::ZERO))
}

/// The balance of every account at [`balance_height`], in the categories of upstream's
/// `retrieve_info`.
fn balances(repos: &dyn Repositories, default_minimum: u64) -> Result<Vec<Balance>, RefreshError> {
    Ok(account_balances(repos, default_minimum)?)
}

fn account_balances(
    repos: &dyn Repositories,
    default_minimum: u64,
) -> Result<Vec<Balance>, WalletError> {
    let height = balance_height(repos)?;
    let minimum = minimum_confirmations(repos, default_minimum)?;
    let mut balances = Vec::new();
    for account in repos.accounts()? {
        let outputs = repos.outputs(account.index, None)?;
        let apart = counted_apart(repos, &outputs)?;
        balances.push(
            balance(account.index, &outputs, height, minimum, &apart)
                .map_err(WalletError::Balance)?,
        );
    }
    Ok(balances)
}

fn balance(
    account: AccountIndex,
    outputs: &[OutputRecord],
    height: Height,
    minimum_confirmations: u64,
    apart: &CountedApart,
) -> Result<Balance, ArithmeticError> {
    let mut balance = Balance {
        account,
        height,
        minimum_confirmations,
        total: Amount::ZERO,
        spendable: Amount::ZERO,
        awaiting_confirmation: Amount::ZERO,
        awaiting_finalization: Amount::ZERO,
        immature: Amount::ZERO,
        locked: Amount::ZERO,
    };
    for output in outputs {
        let Some(category) = balance_category(output, height, minimum_confirmations, apart) else {
            continue;
        };
        let slot = match category {
            // Money nobody has sent yet: the payer may never pay.
            BalanceCategory::UnpaidInvoice => continue,
            BalanceCategory::Spendable => &mut balance.spendable,
            BalanceCategory::AwaitingConfirmation => &mut balance.awaiting_confirmation,
            BalanceCategory::AwaitingFinalization => &mut balance.awaiting_finalization,
            BalanceCategory::Immature => &mut balance.immature,
            BalanceCategory::Locked => &mut balance.locked,
        };
        if category == BalanceCategory::AwaitingFinalization {
            // Amounts not yet on chain are only what a slate claimed: a sum of them saturates
            // rather than failing the whole balance.
            *slot = Amount::new(slot.value().saturating_add(output.amount.value()));
            continue;
        }
        *slot = slot.checked_add(output.amount)?;
        balance.total = balance.total.checked_add(output.amount)?;
    }
    Ok(balance)
}

/// Where an output counts in [`Balance`]. Every category but
/// [`BalanceCategory::AwaitingFinalization`] also counts in its total.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BalanceCategory {
    Spendable,
    /// Unspent, with fewer confirmations than the wallet's [`Wallet::minimum_confirmations`],
    /// an output a send to the wallet itself makes, from when the node took that send until
    /// it is mined, or an unconfirmed output of a payment confirmed by its kernel, until a
    /// refresh finds it on chain.
    AwaitingConfirmation,
    /// Not yet on chain: the change or the received output of a transaction in progress.
    AwaitingFinalization,
    /// A coinbase output before its lock height.
    Immature,
    /// An input of a send in progress.
    Locked,
    /// The output an invoice this wallet issued asks for, while nobody has paid it. It counts
    /// in no figure of [`Balance`], its total included, where upstream's `retrieve_info`
    /// counts it as awaiting finalization. Once a payment is finalized it is
    /// [`BalanceCategory::AwaitingFinalization`].
    UnpaidInvoice,
}

/// The transactions among those of a set of outputs whose outputs count apart from their status.
#[derive(Debug, Default)]
struct CountedApart {
    unpaid_invoices: BTreeSet<TxId>,
    /// Both entries of every send to the wallet itself whose outgoing entry is posted.
    posted_self_sends: BTreeSet<TxId>,
    /// The payments with an open recovery, each with whether the node took the recovery.
    recovering: BTreeMap<TxId, bool>,
    /// The confirmed payments that still have an unconfirmed output: their kernel is on chain
    /// and a refresh has yet to find the output there.
    confirmed: BTreeSet<TxId>,
}

fn counted_apart(
    repos: &dyn Repositories,
    outputs: &[OutputRecord],
) -> Result<CountedApart, WalletError> {
    Ok(CountedApart {
        unpaid_invoices: unpaid_invoices(repos, outputs)?,
        posted_self_sends: posted_self_sends(repos, outputs)?,
        recovering: recovering(repos)?,
        confirmed: confirmed_unsettled(repos, outputs)?,
    })
}

/// The transactions among those of `outputs` that are confirmed and still have an unconfirmed
/// output. Confirming a payment by its kernel settles its outputs when the node answers for
/// them ([`Wallet::confirm_mined`]); when it did not, such an output is on chain or spent
/// there, so it counts as awaiting confirmation until a refresh decides it.
fn confirmed_unsettled(
    repos: &dyn Repositories,
    outputs: &[OutputRecord],
) -> Result<BTreeSet<TxId>, StoreError> {
    let mut checked = BTreeSet::new();
    let mut confirmed = BTreeSet::new();
    for output in outputs {
        let (OutputStatus::Unconfirmed, Some(tx_id)) = (output.status, output.tx) else {
            continue;
        };
        if !checked.insert(tx_id) {
            continue;
        }
        if repos
            .transaction(tx_id)?
            .is_some_and(|entry| entry.state == TxState::Confirmed)
        {
            confirmed.insert(tx_id);
        }
    }
    Ok(confirmed)
}

/// The entries among those of `outputs` of a send to the wallet itself that the node took:
/// both entries of one whose outgoing entry is posted. Until it is mined its coins are on their
/// way back to the wallet, so they count once, as awaiting confirmation, and not also as the
/// inputs locked for it.
fn posted_self_sends(
    repos: &dyn Repositories,
    outputs: &[OutputRecord],
) -> Result<BTreeSet<TxId>, WalletError> {
    let mut checked = BTreeSet::new();
    let mut posted = BTreeSet::new();
    for output in outputs {
        let (OutputStatus::Locked | OutputStatus::Unconfirmed, Some(tx_id)) =
            (output.status, output.tx)
        else {
            continue;
        };
        if !checked.insert(tx_id) {
            continue;
        }
        let Some(entry) = repos
            .transaction(tx_id)?
            .filter(|entry| entry.transport.as_deref() == Some(SELF.as_str()))
        else {
            continue;
        };
        let outgoing_state = match entry.direction {
            TxDirection::Outgoing => Some(entry.state),
            TxDirection::Incoming => {
                self_send_partner(repos, &entry)?.map(|partner| partner.entry.state)
            }
        };
        if outgoing_state == Some(TxState::Posted) {
            posted.insert(tx_id);
        }
    }
    Ok(posted)
}

/// The transactions among those of `outputs` that are invoices this wallet issued and nobody
/// paid yet: incoming, still `received`, with the I1 stored. Finalizing a payment moves the
/// transaction to `finalized`; cancelling it, or a sweep, drops its output.
fn unpaid_invoices(
    repos: &dyn Repositories,
    outputs: &[OutputRecord],
) -> Result<BTreeSet<TxId>, StoreError> {
    let mut unpaid = BTreeSet::new();
    for output in outputs {
        let (OutputStatus::Unconfirmed, Some(tx_id)) = (output.status, output.tx) else {
            continue;
        };
        if unpaid.contains(&tx_id) {
            continue;
        }
        let Some(entry) = repos.transaction(tx_id)? else {
            continue;
        };
        let (TxDirection::Incoming, TxState::Received, Some(slate_id)) =
            (entry.direction, entry.state, entry.slate_id)
        else {
            continue;
        };
        if repos.slate(slate_id, SlateStage::Invoice1)?.is_some() {
            unpaid.insert(tx_id);
        }
    }
    Ok(unpaid)
}

/// The category `output` counts in at `height`, as upstream's `retrieve_info` sorts it; `None`
/// for a spent output and an unconfirmed coinbase output, which count nowhere. The output of an
/// unpaid invoice is [`BalanceCategory::UnpaidInvoice`]. A send to the wallet itself that the
/// node took is counted by what it makes, as [`BalanceCategory::AwaitingConfirmation`], and the
/// inputs it spends count nowhere, as once it is mined. A payment with an open recovery
/// counts no change, and once the node took the recovery its inputs count nowhere either.
fn balance_category(
    output: &OutputRecord,
    height: Height,
    minimum_confirmations: u64,
    apart: &CountedApart,
) -> Option<BalanceCategory> {
    let coinbase = output.id.features.is_coinbase();
    let self_sent = output
        .tx
        .is_some_and(|tx| apart.posted_self_sends.contains(&tx));
    let confirmed = output.tx.is_some_and(|tx| apart.confirmed.contains(&tx));
    let unpaid = &apart.unpaid_invoices;
    // A payment being recovered never makes its change, and once the node took the recovery
    // its inputs count as what the recovery makes.
    let recovery_taken = output.tx.and_then(|tx| apart.recovering.get(&tx).copied());
    match output.status {
        OutputStatus::Unconfirmed if recovery_taken.is_some() => None,
        OutputStatus::Locked if recovery_taken == Some(true) => None,
        OutputStatus::Unspent if coinbase && output.lock_height > height => {
            Some(BalanceCategory::Immature)
        }
        OutputStatus::Unspent if confirmations(output, height) < minimum_confirmations => {
            Some(BalanceCategory::AwaitingConfirmation)
        }
        OutputStatus::Unspent => Some(BalanceCategory::Spendable),
        // Upstream ignores unconfirmed coinbase outputs, which a wallet that does not mine
        // never has.
        OutputStatus::Unconfirmed
            if !coinbase && output.tx.is_some_and(|tx| unpaid.contains(&tx)) =>
        {
            Some(BalanceCategory::UnpaidInvoice)
        }
        OutputStatus::Unconfirmed if !coinbase && (self_sent || confirmed) => {
            Some(BalanceCategory::AwaitingConfirmation)
        }
        OutputStatus::Unconfirmed if !coinbase => Some(BalanceCategory::AwaitingFinalization),
        OutputStatus::Locked if self_sent => None,
        OutputStatus::Locked => Some(BalanceCategory::Locked),
        OutputStatus::Unconfirmed | OutputStatus::Spent => None,
    }
}

/// A stored output with what [`Wallet::outputs`] adds to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputDetails {
    pub output: OutputRecord,
    /// At the height [`Wallet::balance`] is computed at. Zero for an unconfirmed output.
    pub confirmations: u64,
    /// Where it counts in [`Wallet::balance`]; `None` for a spent output and an input of a send
    /// to the wallet itself that the node took.
    pub category: Option<BalanceCategory>,
}

/// An output at height `n` has one confirmation at height `n`, none above the tip.
fn confirmations(output: &OutputRecord, height: Height) -> u64 {
    height
        .value()
        .checked_sub(output.height.value())
        .map_or(0, |blocks| blocks.saturating_add(1))
}

#[cfg(test)]
mod tests {
    use lepic_crypto::SecretKey;

    use super::*;

    fn commitment(seed: u8) -> Commitment {
        let key = SecretKey::from_array([seed; 32]).unwrap();
        Commitment::commit(u64::from(seed), &key).unwrap()
    }

    /// A send made at height 10 that spends the other party's input and one own input this
    /// wallet stored at height 12.
    fn post() -> (PendingPost, Commitment, Commitment) {
        let (theirs, own) = (commitment(1), commitment(2));
        let post = PendingPost {
            tx_id: TxId(1),
            inputs: vec![theirs, own],
            own: BTreeMap::from([(own, Height::new(12))]),
            height: Height::new(10),
            kernel: None,
        };
        (post, theirs, own)
    }

    #[test]
    fn the_other_partys_input_shows_spent_past_the_slate_height() {
        let (post, theirs, _) = post();
        assert!(!post.shows_spent(&theirs, Height::new(10)));
        assert!(post.shows_spent(&theirs, Height::new(11)));
    }

    #[test]
    fn an_own_input_shows_spent_once_the_tip_reaches_its_height() {
        let (post, _, own) = post();
        assert!(post.shows_spent(&own, Height::new(12)));
        // Above the slate height, below the input's.
        assert!(!post.shows_spent(&own, Height::new(11)));
    }
}
