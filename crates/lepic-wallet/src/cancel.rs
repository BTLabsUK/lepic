// SPDX-License-Identifier: Apache-2.0
// Portions Copyright 2019 The Epic Developers
// Ported from EpicCash/epic-wallet libwallet/src/internal/tx.rs, libwallet/src/internal/updater.rs
// (Apache-2.0); see NOTICE and upstream.toml.

//! Cancelling a transaction that is not confirmed, as `epic-wallet`'s `cancel_tx` does: its
//! unconfirmed outputs are dropped, the inputs it locked become spendable again, and its private
//! context and pending deliveries are dropped with it. A send that left the wallet, posted, pushed
//! to the node, given out as a finished payment or a paid invoice, is not cancelled, nor is one the
//! peer may complete without this wallet whose kernel the node's chain or pool already holds. Such
//! a transaction stays watched after the cancel, so a refresh confirms it and restores its outputs
//! if the peer still completes it.

use std::collections::BTreeSet;
use std::sync::Arc;

use jiff::Timestamp;
use lepic_crypto::Commitment;
use lepic_node::{NodeApi, NodeError};
use lepic_primitives::amount::Height;
use lepic_primitives::error_chain::ErrorChain;
use lepic_slate::registry::CodecRegistry;
use lepic_store::{
    OutboxStatus, OutputRecord, OutputStatus, ParticipantId, Repositories, SlateStage, StoreError,
    StoredTransaction, TransactionEntry, TxDirection, TxId, TxState, WalletStore,
};
use tracing::{debug, info, instrument};

use crate::codecs;
use crate::error::WalletError;
use crate::finished::{forget_given_out, given_out};
use crate::ports::{SecretVault, StoreOpener};
use crate::post_record::refused_every_time;
use crate::recover::{check_no_recovery, open_recovery};
use crate::refresh::{CancelOutcome, Resolved, forget_receive_seen, pending_kernel, wallet_error};
use crate::release::record_watch;
use crate::self_send::SELF;
use crate::send::SENDER_CONTEXT;
use crate::state::{StateChange, apply_transition, check_transition, is_final};
use crate::wallet::Wallet;

/// The private context of the party that adds only an output, under the participant id
/// `epic-wallet` gives the receiver.
const RECEIVER_CONTEXT: ParticipantId = ParticipantId(1);

impl<N, S, V> Wallet<N, S, V>
where
    N: NodeApi + 'static,
    S: StoreOpener + 'static,
    V: SecretVault + 'static,
{
    /// Cancels the transaction: drops its unconfirmed outputs, unlocks the inputs it locked,
    /// drops its private context and pending deliveries, and moves it to `cancelled`, all in
    /// one store transaction. Either entry of a send to the wallet itself takes the other
    /// along, so the inputs, the change and the output of the amount are released together.
    /// Cancelling a cancelled transaction changes nothing.
    ///
    /// A slate already delivered is not recalled; if the peer still completes it, the
    /// transaction can no longer be finalized here. For an invoice issued to a paired contact,
    /// the contact is sent a `withdrawn` notice, and for an ordinary send to a paired contact
    /// whose answer was finalized here, a `cancelled` one; a failure to send either is logged
    /// and not returned.
    ///
    /// The chain decides first, as a refresh decides ([`Wallet::resolve_payment`]): a payment
    /// whose kernel the chain holds is confirmed and the cancel fails with
    /// [`WalletError::OnChain`]; one another wallet on the phrase spent an input of, whose
    /// kernel neither the node's pool nor its chain holds, is closed and the cancel returns
    /// [`CancelOutcome::SpentElsewhere`]; one whose kernel the pool holds fails with
    /// [`WalletError::InPool`]. A send that left the wallet ([`left_the_wallet`]), posted,
    /// finalized with a push the node did not refuse or given out by
    /// [`Wallet::finished_payment`], or a payment of an invoice this wallet
    /// signed (its I2 stored), is not cancelled, since it may still be mined: the cancel fails
    /// with [`WalletError::NeedsSpendBack`], and [`Wallet::recover`] spends its inputs back. Any
    /// other finalized send is cancelled, its kernel watched. An invoice payment not yet signed,
    /// and an invoice this wallet issued, are cancelled. The two entries of a send to the wallet
    /// itself are one payment here: a cancel of either fails with [`WalletError::NeedsSpendBack`],
    /// naming the outgoing entry, when that one left the wallet.
    ///
    /// The peer may complete a transaction without this wallet once it holds this wallet's
    /// signature: a finalized one, whose post may have reached the node even though it failed,
    /// and a received payment once its S2 exists. Its
    /// kernel is looked up in the node's transaction pool and then in its chain up to the
    /// node's tip, which must be plausible; the node must be reachable to cancel one. After the
    /// cancel, a refresh up to [`crate::release::ENDED_RECEIVE_WATCH_BLOCKS`] past that tip for
    /// a received payment, [`crate::release::RELEASED_WATCH_BLOCKS`] for a send, still looks the
    /// kernel up, and after that asks the node for the outputs the cancel dropped, with no end:
    /// either found confirms the transaction and stores those outputs as unspent
    /// ([`Wallet::refresh`]). A payment nobody else can complete is cancelled even when the
    /// node cannot be asked.
    ///
    /// Returns [`CancelOutcome::Cancelled`], [`CancelOutcome::AlreadyCancelled`] when it was
    /// cancelled already, or [`CancelOutcome::SpentElsewhere`]. Fails with
    /// [`WalletError::Locked`], [`WalletError::UnknownTransaction`],
    /// [`WalletError::NeedsSpendBack`] when the send, or the send to the wallet itself the entry
    /// belongs to, left the wallet, [`WalletError::Transition`] when it is confirmed or expired,
    /// [`WalletError::RecoveryOpen`] while the payment or the recovery it belongs to is being
    /// recovered,
    /// [`WalletError::OnChain`] when the node's chain holds the kernel, [`WalletError::InPool`]
    /// when the node's pool holds it, [`WalletError::Node`] or [`WalletError::Implausible`]
    /// when the node cannot be asked, and [`WalletError::ChangedDuringCancel`] when another
    /// operation moved the transaction on after its state was read; cancelling again then
    /// decides from the new state.
    #[instrument(skip_all, fields(wallet = %self.config().name, tx_id = %tx_id))]
    pub async fn cancel(&self, tx_id: TxId) -> Result<CancelOutcome, WalletError> {
        self.cancel_inner(tx_id).await
    }

    /// Cancels as [`Wallet::cancel`] does. Sends the peer its `withdrawn` or `cancelled`
    /// notice.
    pub(crate) async fn cancel_inner(&self, tx_id: TxId) -> Result<CancelOutcome, WalletError> {
        let session = self.session()?;
        let posting = self.posting_turn().await;
        let codecs = codecs::legacy(self.config().network.params().default_base_fee());
        let (observed, lookup) = {
            let session = Arc::clone(&session);
            self.blocking(move |_, _| {
                session
                    .store
                    .read(|repos| cancel_lookup(repos, &codecs, tx_id))
            })
            .await?
        };
        // The chain decides first. Without a kernel nobody else can complete the payment, so a
        // node that cannot be asked does not stop its cancel.
        let resolved = match self.resolve_payment(tx_id).await {
            Ok(resolved) => resolved,
            Err(error) if lookup.is_some() => return Err(wallet_error(error)),
            Err(error) => {
                debug!(error = %ErrorChain(&error), "chain not asked before the cancel");
                Resolved::Open { watch: None }
            }
        };
        let (outcome, watch) = match resolved {
            Resolved::OnChain => return Err(WalletError::OnChain(tx_id)),
            Resolved::InPool => return Err(WalletError::InPool(tx_id)),
            Resolved::SpentElsewhere => (CancelOutcome::SpentElsewhere, None),
            Resolved::Open { watch } => {
                let watch = watch.map(|(excess, min_height, ended_at)| Watch {
                    excess,
                    min_height,
                    ended_at,
                });
                (CancelOutcome::Cancelled, watch)
            }
        };
        if outcome == CancelOutcome::Cancelled {
            let changes = self
                .blocking(move |ports, _| {
                    let now = ports.clock.now();
                    session
                        .store
                        .write(|repos| cancel_transaction(repos, tx_id, observed, watch, now))
                })
                .await?;
            if changes.is_empty() {
                debug!("transaction already cancelled");
                return Ok(CancelOutcome::AlreadyCancelled);
            }
            info!("transaction cancelled");
            for change in changes {
                self.emit(change.into());
            }
        }
        drop(posting);
        let _ = self.notify_withdrawn(tx_id).await;
        let _ = self.notify_cancelled(tx_id, true).await;
        Ok(outcome)
    }
}

/// Whether the node's transaction pool holds a transaction with the kernel `excess`.
pub(crate) async fn pool_holds<N: NodeApi>(
    node: &N,
    excess: &Commitment,
) -> Result<bool, NodeError> {
    Ok(pool_kernels(node).await?.contains(excess))
}

/// The kernel excesses of every transaction in the node's transaction pool.
pub(crate) async fn pool_kernels<N: NodeApi>(node: &N) -> Result<BTreeSet<Commitment>, NodeError> {
    let pool = node.get_unconfirmed_transactions().await?;
    Ok(pool
        .iter()
        .flat_map(|transaction| &transaction.kernels)
        .map(|kernel| kernel.excess)
        .collect())
}

/// The state a cancel starts from, and the kernel to look up before it is cancelled, of a
/// transaction the peer may complete without this wallet.
fn cancel_lookup(
    repos: &dyn Repositories,
    codecs: &CodecRegistry,
    tx_id: TxId,
) -> Result<(TxState, Option<(Commitment, Height)>), WalletError> {
    let entry = repos
        .transaction(tx_id)?
        .ok_or(WalletError::UnknownTransaction(tx_id))?;
    check_no_recovery(repos, tx_id)?;
    let state = entry.state;
    let kernel = pending_kernel(repos, codecs, &StoredTransaction { id: tx_id, entry })?;
    Ok((state, kernel))
}

/// What keeps a cancelled transaction recognisable if the peer completes it later.
#[derive(Debug, Clone, Copy)]
struct Watch {
    excess: Commitment,
    min_height: Height,
    /// The tip the kernel was last looked up to.
    ended_at: Height,
}

/// Cancels the transaction if it is still in the state `observed`, the one the kernel lookup
/// was decided on, and keeps `watch` for it. A transaction finalized or posted since may be on
/// its way to the chain.
fn cancel_transaction(
    repos: &mut dyn Repositories,
    tx_id: TxId,
    observed: TxState,
    watch: Option<Watch>,
    now: Timestamp,
) -> Result<Vec<StateChange>, WalletError> {
    let entry = repos
        .transaction(tx_id)?
        .ok_or(WalletError::UnknownTransaction(tx_id))?;
    // A send that left the wallet may still be mined, so releasing its inputs and dropping its
    // change would show funds the chain may already have spent. Upstream refuses it as well
    // once the mempool has seen it.
    if left_the_wallet(repos, tx_id, &entry)? {
        return Err(WalletError::NeedsSpendBack(tx_id));
    }
    if check_transition(tx_id, entry.state, TxState::Cancelled)?.is_none() {
        return Ok(Vec::new());
    }
    if entry.state != observed {
        return Err(WalletError::ChangedDuringCancel(tx_id));
    }
    check_no_recovery(repos, tx_id)?;
    let partner = self_send_partner(repos, &entry)?;
    if let Some(send) = partner_left(repos, tx_id, &entry, partner.as_ref())? {
        return Err(WalletError::NeedsSpendBack(send));
    }
    if let Some(watch) = watch {
        record_watch(repos, tx_id, watch.excess, watch.min_height, watch.ended_at)?;
    }
    drop_holdings(repos, tx_id, &entry)?;
    let mut changes: Vec<StateChange> = apply_transition(repos, tx_id, TxState::Cancelled, now)?
        .into_iter()
        .collect();
    if let Some(partner) = partner {
        let watch = watch.map(|watch| (watch.excess, watch.min_height, watch.ended_at));
        changes.extend(cancel_partner(repos, &partner, watch, now)?);
    }
    Ok(changes)
}

/// The other entry of a send to the wallet itself: the one of the same slate over [`SELF`]
/// in the other direction. The outgoing entry spent the inputs and holds the change, the
/// incoming one holds the output of the amount, and the two end together. `None` for any
/// other transaction.
pub(crate) fn self_send_partner(
    repos: &dyn Repositories,
    entry: &TransactionEntry,
) -> Result<Option<StoredTransaction>, StoreError> {
    let is_self = entry.transport.as_deref() == Some(SELF.as_str());
    let Some(slate_id) = entry.slate_id.filter(|_| is_self) else {
        return Ok(None);
    };
    Ok(repos
        .transactions(entry.account)?
        .into_iter()
        .find(|stored| {
            stored.entry.direction != entry.direction
                && stored.entry.slate_id == Some(slate_id)
                && stored.entry.transport.as_deref() == Some(SELF.as_str())
        }))
}

/// Whether the send left the wallet: posted, finalized with a push the node may have taken,
/// one the node accepted, left unanswered, or that has a stamp and no outcome yet
/// ([`crate::post_record::stamp_push`]), finalized and given out as a finished payment
/// ([`Wallet::finished_payment`]), or a payment of an invoice this wallet signed
/// ([`signed_invoice_payment`]). The node, the holder of the finished payment or the invoice's
/// issuer may still complete it, so the chain may still spend its inputs: only a spend back
/// ([`Wallet::recover`]) ends it, never a cancel. A finalized send never given out and never
/// pushed, or refused by the node at every push ([`refused_every_time`]), is held by this
/// wallet alone.
pub(crate) fn left_the_wallet(
    repos: &dyn Repositories,
    tx_id: TxId,
    entry: &TransactionEntry,
) -> Result<bool, StoreError> {
    Ok(match entry.state {
        TxState::Posted => true,
        TxState::Finalized if entry.direction == TxDirection::Outgoing => {
            given_out(repos, tx_id)?
                || repos
                    .node_post(tx_id)?
                    .is_some_and(|post| !refused_every_time(&post))
        }
        TxState::Sent => signed_invoice_payment(repos, entry)?,
        _ => false,
    })
}

/// Whether `entry` is this wallet's open payment of an invoice: outgoing and sent, with the I2
/// that carries this wallet's signature stored. The issuer can finalize and post it without
/// this wallet.
pub(crate) fn signed_invoice_payment(
    repos: &dyn Repositories,
    entry: &TransactionEntry,
) -> Result<bool, StoreError> {
    let Some(slate_id) = entry.slate_id else {
        return Ok(false);
    };
    Ok(entry.direction == TxDirection::Outgoing
        && entry.state == TxState::Sent
        && repos.slate(slate_id, SlateStage::Invoice2)?.is_some())
}

/// The outgoing entry to spend back when the self-send partner of `tx_id` left the wallet
/// ([`left_the_wallet`]): the chain may still spend the inputs, so neither entry is cancelled,
/// and a recovery of the outgoing entry ends both. `None` when there is no partner or it is
/// held by this wallet alone. Check it before anything is written.
pub(crate) fn partner_left(
    repos: &dyn Repositories,
    tx_id: TxId,
    entry: &TransactionEntry,
    partner: Option<&StoredTransaction>,
) -> Result<Option<TxId>, WalletError> {
    let Some(partner) = partner else {
        return Ok(None);
    };
    if !left_the_wallet(repos, partner.id, &partner.entry)? {
        return Ok(None);
    }
    Ok(Some(if entry.direction == TxDirection::Incoming {
        partner.id
    } else {
        tx_id
    }))
}

/// The outgoing entry a cancel of `transaction` names when it fails with
/// [`WalletError::NeedsSpendBack`]: the transaction itself when it left the wallet, or the
/// outgoing entry of its send to the wallet itself when that one did, by the same checks
/// [`cancel_transaction`] runs. `None` when a cancel does not refuse it for that.
pub(crate) fn spend_back_target(
    repos: &dyn Repositories,
    transaction: &StoredTransaction,
) -> Result<Option<TxId>, WalletError> {
    if left_the_wallet(repos, transaction.id, &transaction.entry)? {
        return Ok(Some(transaction.id));
    }
    let partner = self_send_partner(repos, &transaction.entry)?;
    partner_left(repos, transaction.id, &transaction.entry, partner.as_ref())
}

/// Ends the other entry of a self-send with the one being cancelled: its outputs are dropped,
/// its inputs unlocked and it moves to `cancelled`, watched under the same kernel when
/// `watch` is given, so a late confirmation restores its outputs too. A partner that already
/// ended, confirmed, cancelled or expired, is left as it is, as a scan leaves it.
pub(crate) fn cancel_partner(
    repos: &mut dyn Repositories,
    partner: &StoredTransaction,
    watch: Option<(Commitment, Height, Height)>,
    now: Timestamp,
) -> Result<Option<StateChange>, WalletError> {
    if is_final(partner.entry.state) {
        return Ok(None);
    }
    if let Some((excess, min_height, ended_at)) = watch {
        record_watch(repos, partner.id, excess, min_height, ended_at)?;
    }
    drop_holdings(repos, partner.id, &partner.entry)?;
    apply_transition(repos, partner.id, TxState::Cancelled, now)
}

/// What a transaction that ends unconfirmed gives up: its unconfirmed outputs are deleted, the
/// inputs it locked become spendable again, and its private context and pending deliveries are
/// dropped.
pub(crate) fn drop_holdings(
    repos: &mut dyn Repositories,
    tx_id: TxId,
    entry: &TransactionEntry,
) -> Result<(), StoreError> {
    for output in repos.outputs_of_transaction(tx_id)? {
        match output.status {
            OutputStatus::Unconfirmed => repos.delete_output(output.commitment())?,
            OutputStatus::Locked => repos.put_output(&OutputRecord {
                status: OutputStatus::Unspent,
                ..output
            })?,
            OutputStatus::Unspent | OutputStatus::Spent => {}
        }
    }
    forget_receive_seen(repos, tx_id)?;
    forget_given_out(repos, tx_id)?;
    if let Some(slate_id) = entry.slate_id {
        let participant = match entry.direction {
            TxDirection::Outgoing => SENDER_CONTEXT,
            TxDirection::Incoming => RECEIVER_CONTEXT,
        };
        repos.delete_context(slate_id, participant)?;
        for pending in repos.outbox(OutboxStatus::Pending)? {
            if pending.entry.slate_id == slate_id {
                repos.delete_outbox(pending.id)?;
            }
        }
    }
    Ok(())
}

/// Erases the send `tx_id`, of `entry`, that its receiver declined before answering, so it
/// never happened: what [`drop_holdings`] gives up, then its native posts and the entry
/// itself, whose marks, watch, contact link and epic1 index go with it. The inputs it locked become
/// spendable and belong to no transaction. Returns `false` and changes nothing for a send to
/// the wallet itself or one an open recovery holds. The caller checks that the send waits
/// unanswered.
pub(crate) fn erase_declined_send(
    repos: &mut dyn Repositories,
    tx_id: TxId,
    entry: &TransactionEntry,
) -> Result<bool, StoreError> {
    if entry.transport.as_deref() == Some(SELF.as_str()) || open_recovery(repos, tx_id)?.is_some() {
        return Ok(false);
    }
    drop_holdings(repos, tx_id, entry)?;
    // The unlocked inputs still name the send, which may not be deleted while an output does.
    for output in repos.outputs_of_transaction(tx_id)? {
        repos.put_output(&OutputRecord { tx: None, ..output })?;
    }
    if let Some(slate_id) = entry.slate_id {
        for post in repos.native_outbox_of(slate_id)? {
            repos.delete_native_outbox(post.id)?;
        }
        // The slate id is free again: nothing of the send is left to collide with a retry or
        // to be read as part of a later payment under the same id.
        repos.delete_slates(slate_id)?;
        repos.delete_slate_contact(slate_id)?;
    }
    // Kept by transaction id, which the store may give again to a later transaction.
    crate::epic1_index::forget_payment(repos, tx_id)?;
    repos.delete_transaction(tx_id)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use lepic_primitives::amount::Amount;
    use lepic_store::{
        AccountIndex, AccountRecord, CONTEXT_KEY_LEN, MemoryStore, NodeOutcome, NodePost,
        StoreKeys, TransactionEntry,
    };

    use super::*;

    fn at() -> Timestamp {
        Timestamp::from_second(1_790_000_000).unwrap()
    }

    fn store_with(state: TxState) -> (MemoryStore, TxId) {
        let store = MemoryStore::new(StoreKeys::from_bytes(
            [2; CONTEXT_KEY_LEN],
            [2; CONTEXT_KEY_LEN],
        ));
        let tx_id = store
            .write(|repos| {
                repos.put_account(&AccountRecord {
                    index: AccountIndex(0),
                    label: "default".to_owned(),
                    next_child: 0,
                })?;
                repos.insert_transaction(&TransactionEntry {
                    account: AccountIndex(0),
                    direction: TxDirection::Outgoing,
                    state,
                    slate_id: None,
                    transport: None,
                    amount_credited: Amount::ZERO,
                    amount_debited: Amount::ZERO,
                    fee: None,
                    created_at: at(),
                    updated_at: at(),
                })
            })
            .unwrap();
        (store, tx_id)
    }

    /// A send to the wallet itself: the outgoing entry in `state` and its incoming partner in
    /// `partner_state`, both over [`SELF`] with the same slate.
    fn self_send_with(state: TxState, partner_state: TxState) -> (MemoryStore, TxId, TxId) {
        let (store, tx_id) = store_with(state);
        let slate_id = uuid::Uuid::from_bytes([7; 16]);
        let partner = store
            .write(|repos| {
                let mut entry = repos.transaction(tx_id)?.unwrap();
                entry.slate_id = Some(slate_id);
                entry.transport = Some(SELF.as_str().to_owned());
                repos.update_transaction(tx_id, &entry)?;
                repos.insert_transaction(&TransactionEntry {
                    direction: TxDirection::Incoming,
                    state: partner_state,
                    ..entry
                })
            })
            .unwrap();
        (store, tx_id, partner)
    }

    fn state(store: &MemoryStore, tx_id: TxId) -> TxState {
        store
            .read(|repos| repos.transaction(tx_id))
            .unwrap()
            .unwrap()
            .state
    }

    #[test]
    fn refuses_a_transaction_finalized_after_its_state_was_read() {
        let (store, tx_id) = store_with(TxState::Finalized);

        let result =
            store.write(|repos| cancel_transaction(repos, tx_id, TxState::Sent, None, at()));

        assert!(
            matches!(result, Err(WalletError::ChangedDuringCancel(id)) if id == tx_id),
            "{result:?}"
        );
        assert_eq!(state(&store, tx_id), TxState::Finalized);
    }

    #[test]
    fn cancels_a_transaction_still_in_the_state_that_was_read() {
        let (store, tx_id) = store_with(TxState::Sent);

        let change = store
            .write(|repos| cancel_transaction(repos, tx_id, TxState::Sent, None, at()))
            .unwrap();

        assert_eq!(
            change.first().map(|change| change.to),
            Some(TxState::Cancelled)
        );
    }

    #[test]
    fn a_transaction_cancelled_meanwhile_stays_cancelled_without_an_error() {
        let (store, tx_id) = store_with(TxState::Cancelled);

        let change = store
            .write(|repos| cancel_transaction(repos, tx_id, TxState::Sent, None, at()))
            .unwrap();

        assert_eq!(change, Vec::new());
    }

    #[test]
    fn an_entry_whose_self_send_partner_already_ended_is_cancelled_alone() {
        let (store, tx_id, partner) = self_send_with(TxState::Sent, TxState::Expired);

        let changes = store
            .write(|repos| cancel_transaction(repos, tx_id, TxState::Sent, None, at()))
            .unwrap();

        assert_eq!(
            changes
                .iter()
                .map(|change| change.tx_id)
                .collect::<Vec<_>>(),
            vec![tx_id]
        );
        assert_eq!(state(&store, tx_id), TxState::Cancelled);
        assert_eq!(state(&store, partner), TxState::Expired);
    }

    #[test]
    fn erasing_a_declined_send_forgets_its_epic1_index() {
        let (store, tx_id) = store_with(TxState::Sent);
        let erased = store
            .write(|repos| {
                crate::epic1_index::record_payment(repos, tx_id)?;
                let entry = repos.transaction(tx_id)?.unwrap();
                erase_declined_send(repos, tx_id, &entry)
            })
            .unwrap();

        assert!(erased);
        store
            .read(|repos| {
                assert_eq!(crate::epic1_index::index_of(repos, tx_id)?, None);
                assert!(repos.transaction(tx_id)?.is_none());
                Ok::<_, StoreError>(())
            })
            .unwrap();
    }

    /// A finalized send left the wallet unless its record shows pushes the node refused, every
    /// one: a record that counts no push, as no writer here stores one, may hide a push too.
    #[test]
    fn a_finalized_send_left_the_wallet_unless_every_counted_push_was_refused() {
        let (store, tx_id) = store_with(TxState::Finalized);
        let post = |attempts, last_outcome, unreachable_once| NodePost {
            tx_id,
            attempts,
            last_at: at(),
            last_height: Height::new(10),
            last_outcome,
            last_error: None,
            accepted_once: false,
            unreachable_once,
        };
        let cases = [
            (post(0, NodeOutcome::Refused, false), true),
            // A stamp with no answer yet, as `stamp_push` stores it.
            (post(1, NodeOutcome::Unreachable, false), true),
            (post(2, NodeOutcome::Refused, true), true),
            (post(2, NodeOutcome::Refused, false), false),
        ];
        for (post, left) in cases {
            let answer = store
                .write(|repos| {
                    repos.put_node_post(&post)?;
                    let entry = repos.transaction(tx_id)?.unwrap();
                    left_the_wallet(repos, tx_id, &entry)
                })
                .unwrap();
            assert_eq!(answer, left, "{post:?}");
        }
    }

    #[test]
    fn refuses_the_incoming_entry_of_a_posted_self_send_naming_the_send_to_spend_back() {
        let (store, send, received) = self_send_with(TxState::Posted, TxState::Received);

        let result =
            store.write(|repos| cancel_transaction(repos, received, TxState::Received, None, at()));

        assert!(
            matches!(result, Err(WalletError::NeedsSpendBack(id)) if id == send),
            "{result:?}"
        );
        assert_eq!(state(&store, received), TxState::Received);
        assert_eq!(state(&store, send), TxState::Posted);
    }
}
