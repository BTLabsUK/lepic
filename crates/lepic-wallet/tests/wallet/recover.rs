// SPDX-License-Identifier: Apache-2.0
//! Recovering a payment: a send to the wallet itself that spends exactly the payment's inputs,
//! stored with the payment's recovery in one store transaction and pushed after it.

// Tests may unwrap, index, panic and use plain arithmetic (docs/rules.md), including in helpers
// that clippy does not treat as test code.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::fmt::Debug;
use std::panic::{AssertUnwindSafe, catch_unwind};

use crate::post_retry::{PUSH, Retrying, mine, reopened, transaction_in};
use crate::send_support::{ACCOUNT, PEER, TIP};

use lepic_crypto::Commitment;
use lepic_node::mock::MockFailure;
use lepic_node::{NodeError, Propagation};
use lepic_primitives::amount::{Amount, Height};
use lepic_primitives::params::Network;
use lepic_primitives::tx::Transaction;
use lepic_store::{
    OutputRecord, OutputStatus, Recovery, RecoveryState, StoredTransaction, TxDirection, TxId,
    TxState,
};
use lepic_transport::transport::Destination;
use lepic_wallet::details::CancelledReason;
use lepic_wallet::finalize::FinalizeError;
use lepic_wallet::refresh::{RecoverOutcome, RefreshOutcome};
use lepic_wallet::scan::{ScanCancel, ScanOptions};
use lepic_wallet::selection::{SelectionOptions, SelfInputs, SelfOutputs, SelfSendRequest};
use lepic_wallet::self_send::SelfSendError;
use lepic_wallet::send::{Delivery, SendError, SendRequest};
use lepic_wallet::{Event, WalletError};
use tokio::sync::broadcast::Receiver;

fn recover(retrying: &Retrying) -> Result<Recovery, SelfSendError> {
    retrying
        .sender
        .harness
        .block_on(retrying.sender.wallet.recover(retrying.tx_id))
        .map(recovering)
}

/// The recovery a spend back started; the payment was still open.
pub(crate) fn recovering(outcome: RecoverOutcome) -> Recovery {
    match outcome {
        RecoverOutcome::Recovering(recovery) => recovery,
        other => panic!("{other:?}"),
    }
}

fn refused(result: Result<Recovery, SelfSendError>) -> WalletError {
    match result {
        Err(SelfSendError::Send(SendError::Wallet(error))) => error,
        other => panic!("{other:?}"),
    }
}

/// What a refused recovery must leave as it was.
#[derive(Debug, PartialEq)]
struct Stored {
    transactions: Vec<StoredTransaction>,
    outputs: Vec<OutputRecord>,
    recoveries: Vec<Recovery>,
}

fn stored(retrying: &Retrying) -> Stored {
    Stored {
        transactions: retrying.sender.transactions(),
        outputs: retrying.sender.outputs(),
        recoveries: retrying.sender.read(|repos| repos.recoveries()),
    }
}

fn transaction(retrying: &Retrying, tx_id: TxId) -> StoredTransaction {
    retrying
        .sender
        .transactions()
        .into_iter()
        .find(|stored| stored.id == tx_id)
        .unwrap()
}

fn funding(retrying: &Retrying) -> OutputRecord {
    retrying
        .sender
        .outputs()
        .into_iter()
        .find(|output| output.id.commitment == retrying.funding)
        .unwrap()
}

/// The only output of the recovery's pair: the one it receives.
fn made(retrying: &Retrying, recovery: &Recovery) -> OutputRecord {
    let made: Vec<_> = retrying
        .sender
        .outputs()
        .into_iter()
        .filter(|output| output.tx == Some(recovery.received_tx))
        .collect();
    assert_eq!(made.len(), 1, "{made:?}");
    made[0].clone()
}

/// The coin `made` as the wallet holds it now.
fn coin(retrying: &Retrying, made: &OutputRecord) -> OutputRecord {
    retrying
        .sender
        .outputs()
        .into_iter()
        .find(|output| output.id == made.id)
        .unwrap()
}

/// The pushes the node took of `transaction`, found by its kernel.
fn pushes_of(retrying: &Retrying, transaction: &Transaction) -> usize {
    let excess = transaction.kernels()[0].excess;
    retrying
        .node()
        .pushed_transactions()
        .iter()
        .filter(|pushed| {
            pushed
                .kernels()
                .iter()
                .any(|kernel| kernel.excess == excess)
        })
        .count()
}

/// The recovery transaction the node took last.
fn last_pushed(retrying: &Retrying) -> Transaction {
    retrying
        .node()
        .pushed_transactions()
        .last()
        .unwrap()
        .clone()
}

/// The states the recovery events received so far tell of, each for the payment `tx_id`.
fn recovery_news(events: &mut Receiver<Event>, tx_id: TxId) -> Vec<RecoveryState> {
    std::iter::from_fn(|| events.try_recv().ok())
        .filter_map(|event| match event {
            Event::RecoveryChanged(news) => {
                assert_eq!(news.tx_id, tx_id);
                Some(news.state)
            }
            _ => None,
        })
        .collect()
}

/// The balance while a recovery that makes `made` is open: the payment counts nowhere and the
/// recovery's output waits for its confirmations.
fn assert_balance_while_open(retrying: &Retrying, made: Amount, at: &str) {
    let balance = retrying.sender.wallet.balance(ACCOUNT).unwrap();
    assert_eq!(balance.locked, Amount::ZERO, "{at}");
    assert_eq!(balance.awaiting_finalization, Amount::ZERO, "{at}");
    assert_eq!(balance.awaiting_confirmation, made, "{at}");
    assert_eq!(balance.total, made, "{at}");
}

/// The recovery `recovery` was stored and pushed with exactly the payment's input, into one
/// output, and the input is still held for the payment, now locked.
fn assert_recovered(retrying: &Retrying, recovery: &Recovery) {
    assert_eq!(recovery.tx_id, retrying.tx_id);
    assert_eq!(recovery.state, RecoveryState::Posted);
    assert_eq!(recovery.last_error, None);
    assert_eq!(
        retrying.sender.read(|repos| repos.recovery(retrying.tx_id)),
        Some(recovery.clone())
    );
    let pushed = retrying
        .node()
        .pushed_transactions()
        .last()
        .unwrap()
        .clone();
    let inputs: Vec<_> = pushed
        .inputs()
        .iter()
        .map(|input| input.commitment)
        .collect();
    assert_eq!(inputs, [retrying.funding]);
    assert_eq!(pushed.outputs().len(), 1);
    let sent = transaction(retrying, recovery.sent_tx);
    assert_eq!(sent.entry.direction, TxDirection::Outgoing);
    assert_eq!(sent.entry.state, TxState::Posted);
    let received = transaction(retrying, recovery.received_tx);
    assert_eq!(received.entry.direction, TxDirection::Incoming);
    let funding = funding(retrying);
    assert_eq!(funding.status, OutputStatus::Locked);
    assert_eq!(funding.tx, Some(retrying.tx_id));
}

#[test]
fn recovers_a_payment_the_node_did_not_take_with_exactly_its_inputs() {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    retrying.node().stop_failing(PUSH);
    let pushes = retrying.pushes();

    let recovery = recover(&retrying).unwrap();

    assert_recovered(&retrying, &recovery);
    assert_eq!(retrying.pushes(), pushes + 1);
    assert_eq!(retrying.state(), TxState::Finalized);
}

#[test]
fn a_spend_back_is_pushed_as_the_host_chose() {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    retrying.node().stop_failing(PUSH);
    retrying
        .sender
        .wallet
        .set_push_propagation(Propagation::Fluff);

    recover(&retrying).unwrap();

    assert_eq!(retrying.node().pushed_propagations(), [Propagation::Fluff]);
}

#[test]
fn a_spend_back_named_for_one_call_beats_the_wallet_propagation() {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    retrying.node().stop_failing(PUSH);

    let wallet = &retrying.sender.wallet;
    retrying
        .sender
        .harness
        .block_on(wallet.recover_as(retrying.tx_id, Propagation::Fluff))
        .map(recovering)
        .unwrap();

    assert_eq!(wallet.push_propagation(), Propagation::Stem);
    assert_eq!(retrying.node().pushed_propagations(), [Propagation::Fluff]);
}

#[test]
fn recovers_a_posted_payment_the_node_no_longer_holds() {
    let retrying = Retrying::posted();
    retrying.sender.harness.pass_stem_window();

    let recovery = recover(&retrying).unwrap();

    assert_recovered(&retrying, &recovery);
    assert_eq!(retrying.state(), TxState::Posted);
}

#[test]
fn a_post_is_refused_while_a_recovery_is_open_and_a_second_recovery_is_the_first_again() {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    retrying.node().stop_failing(PUSH);
    let recovery = recover(&retrying).unwrap();
    let before = stored(&retrying);
    let pushes = retrying.pushes();

    let error = retrying.post().unwrap_err();
    let open = matches!(
        error,
        FinalizeError::Wallet(WalletError::RecoveryOpen(id)) if id == retrying.tx_id
    );
    assert!(open, "{error:?}");
    // Either entry of the recovery's pair, posted by hand, is refused the same way.
    for id in [recovery.sent_tx, recovery.received_tx] {
        let error = retrying
            .sender
            .harness
            .block_on(retrying.sender.wallet.post(id, Propagation::Stem))
            .unwrap_err();
        let open = matches!(
            error,
            FinalizeError::Wallet(WalletError::RecoveryOpen(payment))
                if payment == retrying.tx_id
        );
        assert!(open, "{error:?}");
    }

    assert_eq!(stored(&retrying), before);
    assert_eq!(retrying.pushes(), pushes);

    let again = recover(&retrying).unwrap();
    assert_eq!(again.sent_tx, recovery.sent_tx, "the same spend back");
    assert_eq!(retrying.pushes(), pushes + 1);
    assert_eq!(
        stored(&retrying).transactions.len(),
        before.transactions.len()
    );
}

#[test]
fn recovers_a_cancelled_payment_and_locks_its_inputs_for_it_again() {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    retrying
        .sender
        .harness
        .block_on(retrying.sender.wallet.cancel(retrying.tx_id))
        .unwrap();
    assert_eq!(retrying.funding_status(), OutputStatus::Unspent);
    retrying.node().stop_failing(PUSH);

    let recovery = recover(&retrying).unwrap();

    assert_recovered(&retrying, &recovery);
    assert_eq!(retrying.state(), TxState::Cancelled);
}

#[test]
fn recovers_an_expired_payment_and_locks_its_inputs_for_it_again() {
    let retrying = Retrying::expired_in_store();
    retrying.node().stop_failing(PUSH);

    let recovery = recover(&retrying).unwrap();

    assert_recovered(&retrying, &recovery);
    assert_eq!(retrying.state(), TxState::Expired);
}

/// An ended payment's kernel is looked up in the pool before a spend back: a pool the node
/// does not answer for refuses the recovery with the typed answer that names the payment.
#[test]
fn an_unread_pool_refuses_the_recovery_of_an_expired_payment_and_stores_nothing() {
    let retrying = Retrying::expired_in_store();
    retrying.node().stop_failing(PUSH);
    retrying
        .node()
        .fail_next("get_unconfirmed_transactions", MockFailure::Unreachable);
    let before = stored(&retrying);
    let pushes = retrying.pushes();

    let error = refused(recover(&retrying));

    assert!(
        matches!(
            error,
            WalletError::PoolUnread { tx_id, error: NodeError::Connect(_) }
                if tx_id == retrying.tx_id
        ),
        "{error:?}"
    );
    assert_eq!(stored(&retrying), before);
    assert_eq!(retrying.pushes(), pushes);
}

#[test]
fn refuses_a_payment_whose_kernel_the_node_holds_and_stores_no_recovery() {
    let retrying = Retrying::posted();
    let transaction = retrying.final_transaction();
    let before = stored(&retrying);
    let pushes = retrying.pushes();

    retrying
        .node()
        .update_chain(|chain| chain.pool.push(transaction.clone()));
    let error = refused(recover(&retrying));
    assert!(
        matches!(error, WalletError::InPool(id) if id == retrying.tx_id),
        "{error:?}"
    );
    assert_eq!(stored(&retrying), before);

    retrying.node().update_chain(|chain| chain.pool.clear());
    retrying.mined_at(&transaction, TIP);
    let error = refused(recover(&retrying));
    assert!(
        matches!(error, WalletError::OnChain(id) if id == retrying.tx_id),
        "{error:?}"
    );

    // The chain decided: the send is confirmed and its input spent, as a refresh would
    // record it; no recovery is stored or pushed.
    assert_eq!(retrying.state(), TxState::Confirmed);
    assert_eq!(retrying.funding_status(), OutputStatus::Spent);
    assert_eq!(stored(&retrying).recoveries, before.recoveries);
    assert_eq!(retrying.pushes(), pushes);
}

#[test]
fn refuses_a_send_that_was_not_finalized_and_stores_nothing() {
    let retrying = Retrying::answered();
    assert_eq!(retrying.state(), TxState::Sent);
    let before = stored(&retrying);

    let error = refused(recover(&retrying));

    assert!(
        matches!(error, WalletError::NotRecoverable(id) if id == retrying.tx_id),
        "{error:?}"
    );
    assert_eq!(stored(&retrying), before);
    assert_eq!(retrying.pushes(), 0);
}

#[test]
fn an_offline_session_cannot_recover() {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    let (wallet, _peer) = reopened(&retrying.sender, true);

    let error = match retrying
        .sender
        .harness
        .block_on(wallet.recover(retrying.tx_id))
    {
        Err(SelfSendError::Send(SendError::Wallet(error))) => error,
        other => panic!("{other:?}"),
    };

    assert!(
        matches!(error, WalletError::Node(NodeError::Offline)),
        "{error:?}"
    );
    assert_eq!(retrying.sender.read(|repos| repos.recoveries()), []);
}

#[test]
fn a_payment_mined_above_the_node_tip_is_not_recovered_and_confirms_with_the_tip() {
    let retrying = Retrying::posted();
    // The node's outputs show the payment mined in a block its tip does not show, even when
    // asked again: its answers disagree, so the spend back decides nothing on them.
    retrying.mined_at(&retrying.final_transaction(), TIP + 1);
    let before = stored(&retrying);
    let pushes = retrying.pushes();

    let error = refused(recover(&retrying));

    assert!(
        matches!(error, WalletError::Node(NodeError::InvalidField { .. })),
        "{error:?}"
    );
    assert_eq!(stored(&retrying), before);
    assert_eq!(retrying.pushes(), pushes);

    retrying.at(TIP + 1);

    assert_eq!(retrying.state(), TxState::Confirmed);
    assert_eq!(retrying.funding_status(), OutputStatus::Spent);
    let credited: Vec<_> = retrying
        .sender
        .outputs()
        .into_iter()
        .filter(|output| output.status == OutputStatus::Unspent)
        .collect();
    assert_eq!(credited.len(), 1, "{credited:?}");
    assert_eq!(credited[0].tx, Some(retrying.tx_id));
    assert_eq!(retrying.sender.read(|repos| repos.recoveries()), []);
}

/// The answers of a node that refuses a push it cannot take into its pool.
const POOL_REFUSALS: [&str; 3] = [
    // Its pool holds the payment, which spends the same inputs.
    "Failed to update pool: DoubleSpend",
    // The fee is below what it relays.
    "Failed to update pool: LowFeeTransaction(1000)",
    // Any other reason it gives.
    "Failed to update pool: InvalidTx(kernel sum mismatch)",
];

#[test]
fn a_recovery_the_node_refuses_ends_and_leaves_the_payment_open_and_locked() {
    for text in POOL_REFUSALS {
        let retrying = Retrying::failing(MockFailure::PoolRefused);
        retrying
            .node()
            .fail_every(PUSH, MockFailure::Internal(text));

        let recovery = recover(&retrying).unwrap();

        assert_eq!(recovery.state, RecoveryState::Failed, "{text}");
        assert!(
            recovery
                .last_error
                .as_deref()
                .is_some_and(|error| error.contains(text)),
            "{text}: {:?}",
            recovery.last_error
        );
        for id in [recovery.sent_tx, recovery.received_tx] {
            assert_eq!(transaction(&retrying, id).entry.state, TxState::Cancelled);
        }
        assert_eq!(retrying.state(), TxState::Finalized, "{text}");
        let funding = funding(&retrying);
        assert_eq!(funding.status, OutputStatus::Locked, "{text}");
        assert_eq!(funding.tx, Some(retrying.tx_id), "{text}");

        // A refresh pushes neither the recovery nor the payment.
        retrying.node().stop_failing(PUSH);
        let pushes = retrying.pushes();
        retrying.at(TIP + 1);

        assert_eq!(retrying.pushes(), pushes, "{text}");
        assert_eq!(
            retrying.sender.read(|repos| repos.recovery(retrying.tx_id)),
            Some(recovery),
            "{text}"
        );
    }
}

#[test]
fn a_recovery_the_node_could_not_take_stays_uncertain_until_recovered_again() {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    retrying.node().fail_every(PUSH, MockFailure::Unreachable);

    let recovery = recover(&retrying).unwrap();

    assert_eq!(recovery.state, RecoveryState::Uncertain);
    assert_eq!(
        transaction(&retrying, recovery.sent_tx).entry.state,
        TxState::Finalized
    );
    assert_eq!(funding(&retrying).tx, Some(retrying.tx_id));

    retrying.node().stop_failing(PUSH);
    assert_eq!(retrying.walk(TIP + 1..=TIP + 4), Vec::<u64>::new());
    assert_eq!(stored_recovery(&retrying).state, RecoveryState::Uncertain);

    let pushes = retrying.pushes();
    let again = recover(&retrying).unwrap();
    assert_eq!(again.sent_tx, recovery.sent_tx, "the same spend back");
    assert_eq!(retrying.pushes(), pushes + 1);
    let recovery = stored_recovery(&retrying);
    assert_recovered(&retrying, &recovery);
    assert_eq!(retrying.state(), TxState::Finalized);
}

/// A recovery whose first push the node never answered and which it refuses since.
fn unanswered_then_refused() -> (Retrying, Recovery) {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    retrying.node().fail_every(PUSH, MockFailure::Unreachable);
    recover(&retrying).unwrap();
    retrying
        .node()
        .fail_every(PUSH, MockFailure::Internal(POOL_REFUSALS[1]));
    retrying.at(TIP + 1);
    recover(&retrying).unwrap();
    let recovery = stored_recovery(&retrying);
    (retrying, recovery)
}

/// The node may have taken the push it did not answer, so its refusal of a later one does not
/// say that the recovery is lost.
#[test]
fn a_recovery_refused_after_an_unanswered_push_stays_open_until_it_is_mined() {
    let (retrying, recovery) = unanswered_then_refused();

    assert_eq!(recovery.state, RecoveryState::Uncertain);
    for (id, state) in [
        (recovery.sent_tx, TxState::Finalized),
        (recovery.received_tx, TxState::Received),
    ] {
        assert_eq!(transaction(&retrying, id).entry.state, state);
    }
    assert_eq!(funding(&retrying).status, OutputStatus::Locked);

    let spend_back = retrying.final_transaction_of(recovery.sent_tx);
    retrying.mined_at(&spend_back, TIP + 5);
    let count = retrying.sender.wallet.minimum_confirmations().unwrap();
    retrying.walk(TIP + 5..=TIP + 5 + count);

    assert_eq!(stored_recovery(&retrying).state, RecoveryState::Done);
    assert_eq!(made(&retrying, &recovery).status, OutputStatus::Unspent);
}

#[test]
fn a_recovery_refused_after_an_unanswered_push_ends_when_the_payment_is_mined() {
    let (retrying, recovery) = unanswered_then_refused();

    let payment = retrying.final_transaction();
    retrying.mined_at(&payment, TIP + 5);
    retrying.walk(TIP + 5..=TIP + 6);

    assert_payment_won(&retrying, &recovery, &payment);
}

#[test]
fn a_recovery_refused_after_an_unanswered_push_ends_when_its_inputs_are_spent_elsewhere() {
    let (retrying, _) = unanswered_then_refused();

    retrying.input_spent_elsewhere();
    retrying.walk(TIP + 5..=TIP + 40);

    assert_eq!(stored_recovery(&retrying).state, RecoveryState::Failed);
    assert_eq!(retrying.state(), TxState::Cancelled);
}

/// A push the node took would have been mined within a day of blocks: a refusal of a push the
/// user asks for after that ends the recovery, so the coins do not stay locked for it.
#[test]
fn a_recovery_refused_for_a_day_after_an_unanswered_push_ends_failed() {
    let (retrying, recovery) = unanswered_then_refused();
    let clock = &retrying.sender.harness.clock;
    clock.advance(jiff::SignedDuration::from_hours(48));

    retrying.at(TIP + 700);
    retrying.at(TIP + 1_400);
    assert_eq!(stored_recovery(&retrying).state, RecoveryState::Uncertain);
    retrying.walk(TIP + 1_440..=TIP + 1_440);
    retrying.at(TIP + 1_600);
    assert_eq!(stored_recovery(&retrying).state, RecoveryState::Uncertain);
    recover(&retrying).unwrap();

    assert_eq!(stored_recovery(&retrying).state, RecoveryState::Failed);
    for id in [recovery.sent_tx, recovery.received_tx] {
        assert_eq!(transaction(&retrying, id).entry.state, TxState::Cancelled);
    }
}

/// The other open payment `other` and the outputs it holds, by commitment.
fn other_payment(retrying: &Retrying, other: TxId) -> (StoredTransaction, Vec<OutputRecord>) {
    let mut held: Vec<_> = retrying
        .sender
        .outputs()
        .into_iter()
        .filter(|output| output.tx == Some(other))
        .collect();
    held.sort_by(|left, right| left.commitment().cmp(right.commitment()));
    (transaction(retrying, other), held)
}

#[test]
fn a_recovery_leaves_another_open_payment_and_its_inputs_alone() {
    // It ends refused, with its pair cancelled.
    let (retrying, other) = Retrying::failing_beside_another(MockFailure::PoolRefused);
    retrying
        .node()
        .fail_every(PUSH, MockFailure::Internal(POOL_REFUSALS[2]));
    let before = other_payment(&retrying, other);
    assert!(
        before
            .1
            .iter()
            .any(|output| output.status == OutputStatus::Locked)
    );

    let recovery = recover(&retrying).unwrap();

    assert_eq!(recovery.state, RecoveryState::Failed);
    for id in [recovery.sent_tx, recovery.received_tx] {
        assert_eq!(transaction(&retrying, id).entry.state, TxState::Cancelled);
    }
    assert_eq!(other_payment(&retrying, other), before);

    // It ends done at the count.
    let (retrying, other) = Retrying::failing_beside_another(MockFailure::PoolRefused);
    retrying.node().stop_failing(PUSH);
    let before = other_payment(&retrying, other);

    let recovery = recover(&retrying).unwrap();

    assert_recovered(&retrying, &recovery);
    assert_eq!(other_payment(&retrying, other), before);
    retrying.mined_at(&last_pushed(&retrying), TIP + 1);
    let count = retrying.sender.wallet.minimum_confirmations().unwrap();
    for height in TIP + 1..=TIP + count {
        retrying.at(height);
    }
    assert_eq!(stored_recovery(&retrying).state, RecoveryState::Done);
    assert_eq!(other_payment(&retrying, other), before);
}

#[test]
fn neither_the_payment_nor_its_recovery_is_cancelled_while_it_is_open() {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    retrying.node().stop_failing(PUSH);
    let recovery = recover(&retrying).unwrap();
    let before = stored(&retrying);
    let wallet = &retrying.sender.wallet;
    let harness = &retrying.sender.harness;

    for id in [retrying.tx_id, recovery.sent_tx, recovery.received_tx] {
        let error = harness.block_on(wallet.cancel(id)).unwrap_err();
        assert!(
            matches!(error, WalletError::RecoveryOpen(payment) if payment == retrying.tx_id),
            "{error:?}"
        );
    }
    assert_eq!(stored(&retrying), before);
}

/// A payment the node refused, recovered: the recovery as stored before any refresh, and its
/// transaction.
fn recovered() -> (Retrying, Recovery, Transaction) {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    retrying.node().stop_failing(PUSH);
    let recovery = recover(&retrying).unwrap();
    let pushed = retrying.node().pushed_transactions();
    (retrying, recovery, pushed.last().unwrap().clone())
}

/// [`recovered`], with the recovery mined at `TIP + 1` in a block the wallet has not seen yet.
fn recovered_and_mined() -> (Retrying, Recovery) {
    let (retrying, recovery, transaction) = recovered();
    retrying.mined_at(&transaction, TIP + 1);
    (retrying, recovery)
}

/// The block with the recovery arrives in the middle of a refresh, after the node was asked for
/// its kernel: the spent coins are not taken for a spend of another transaction.
#[test]
fn a_recovery_mined_while_a_refresh_runs_stays_open_and_confirms_with_the_tip() {
    let (retrying, recovery, transaction) = recovered();
    retrying.node().after_next("get_kernel", move |chain| {
        mine(chain, &transaction, TIP + 1);
        chain.tip.height = Height::new(TIP + 1);
    });

    retrying.at(TIP);
    assert_eq!(stored_recovery(&retrying).state, recovery.state);
    assert_eq!(funding(&retrying).status, OutputStatus::Locked);

    retrying.at(TIP + 1);
    assert_eq!(stored_recovery(&retrying).state, RecoveryState::Confirming);
}

fn stored_recovery(retrying: &Retrying) -> Recovery {
    retrying
        .sender
        .read(|repos| repos.recovery(retrying.tx_id))
        .unwrap()
}

/// The marks of payments given out.
fn marks(retrying: &Retrying) -> Vec<(String, String)> {
    retrying
        .sender
        .read(|repos| repos.settings_with_prefix("tx.given_out."))
}

/// A finished payment given out as a file or QR code may be posted by whoever holds it, also
/// after the app restarted: only a spend back ends it, and its inputs are then spent.
#[test]
fn a_payment_given_out_is_not_cancelled_and_a_spend_back_ends_it() {
    let mut retrying = Retrying::never_pushed();
    let given = retrying
        .sender
        .harness
        .block_on(retrying.sender.wallet.finished_payment(retrying.tx_id))
        .unwrap();
    let (wallet, peer) = reopened(&retrying.sender, false);
    retrying.sender.wallet = wallet;
    retrying.sender.peer = peer;
    let cancel = |retrying: &Retrying| {
        retrying
            .sender
            .harness
            .block_on(retrying.sender.wallet.cancel(retrying.tx_id))
    };

    assert_eq!(marks(&retrying).len(), 1);
    let before = stored(&retrying);
    let refused = cancel(&retrying);
    assert!(
        matches!(refused, Err(WalletError::NeedsSpendBack(id)) if id == retrying.tx_id),
        "{refused:?}"
    );
    assert_eq!(stored(&retrying), before);
    assert!(retrying.details().needs_spend_back);

    let recovery = recover(&retrying).unwrap();
    assert_recovered(&retrying, &recovery);
    let count = retrying.sender.wallet.minimum_confirmations().unwrap();
    retrying.mined_at(&last_pushed(&retrying), TIP + 1);
    retrying.at(TIP + count);

    assert_eq!(retrying.state(), TxState::Cancelled);
    assert_eq!(stored_recovery(&retrying).state, RecoveryState::Done);
    assert_eq!(marks(&retrying), []);
    let old = transaction_in(&given);
    retrying.node().update_chain(|chain| {
        assert!(old.inputs().iter().all(|input| {
            chain
                .outputs
                .iter()
                .any(|output| output.commitment == input.commitment && output.spent)
        }));
    });
    let post = retrying.post().unwrap_err();
    assert!(
        matches!(post, FinalizeError::NotPostable { .. }),
        "{post:?}"
    );
}

#[test]
fn a_repair_scan_spends_back_a_payment_given_out() {
    let retrying = Retrying::never_pushed();
    let wallet = &retrying.sender.wallet;
    let harness = &retrying.sender.harness;
    harness
        .block_on(wallet.finished_payment(retrying.tx_id))
        .unwrap();

    harness
        .block_on(wallet.scan(
            ScanOptions {
                delete_unconfirmed: true,
                ..ScanOptions::restore(Network::Floonet)
            },
            &ScanCancel::new(),
        ))
        .unwrap();

    assert_eq!(retrying.state(), TxState::Finalized);
    assert_eq!(stored_recovery(&retrying).state, RecoveryState::Posted);
}

#[test]
fn a_finalized_payment_not_given_out_is_cancelled() {
    let retrying = Retrying::never_pushed();

    retrying
        .sender
        .harness
        .block_on(retrying.sender.wallet.cancel(retrying.tx_id))
        .unwrap();

    assert_eq!(retrying.state(), TxState::Cancelled);
    assert_eq!(retrying.funding_status(), OutputStatus::Unspent);
}

#[test]
fn a_recovery_mined_first_cancels_the_payment_at_the_spend_confirmations() {
    let (retrying, recovery) = recovered_and_mined();
    let count = retrying.sender.wallet.minimum_confirmations().unwrap();
    assert!(count > 1);
    let record = retrying.record();
    let payment_pushes = pushes_of(&retrying, &retrying.final_transaction());
    let entries = retrying.sender.transactions().len();
    let made = made(&retrying, &recovery);

    for height in TIP + 1..TIP + count {
        retrying.at(height);
        let at = format!("at {height}");
        assert_eq!(retrying.state(), TxState::Finalized, "{at}");
        let waiting = stored_recovery(&retrying);
        assert_eq!(waiting.state, RecoveryState::Confirming, "{at}");
        assert_eq!(waiting.kernel_height.map(Height::value), Some(TIP + 1));
        let open = matches!(
            refused(recover(&retrying)),
            WalletError::RecoveryOpen(id) if id == retrying.tx_id
        );
        assert!(open, "{at}");
        // Below the count the block may still be replaced: nothing moves yet.
        let input = funding(&retrying);
        assert_eq!(input.status, OutputStatus::Locked, "{at}");
        assert_eq!(input.tx, Some(retrying.tx_id), "{at}");
        assert_eq!(
            self::made(&retrying, &recovery).status,
            OutputStatus::Unconfirmed,
            "{at}"
        );
        assert_eq!(
            transaction(&retrying, recovery.sent_tx).entry.state,
            TxState::Posted,
            "{at}"
        );
        assert_eq!(retrying.sender.transactions().len(), entries, "{at}");
        assert_balance_while_open(&retrying, made.amount, &at);
    }
    // The payment was never pushed again while its recovery was open.
    assert_eq!(retrying.record(), record);
    assert_eq!(
        pushes_of(&retrying, &retrying.final_transaction()),
        payment_pushes
    );

    retrying.at(TIP + count);

    assert_eq!(retrying.state(), TxState::Cancelled);
    assert_eq!(
        retrying.details().cancelled_reason,
        Some(CancelledReason::Recovered)
    );
    let done = stored_recovery(&retrying);
    assert_eq!(done.state, RecoveryState::Done);
    assert_eq!(done.kernel_height.map(Height::value), Some(TIP + 1));
    for id in [recovery.sent_tx, recovery.received_tx] {
        assert_eq!(transaction(&retrying, id).entry.state, TxState::Confirmed);
    }
    let funding = funding(&retrying);
    assert_eq!(funding.status, OutputStatus::Spent);
    assert_eq!(funding.tx, Some(recovery.sent_tx));
    let outputs = retrying.sender.outputs();
    assert!(
        outputs
            .iter()
            .all(|output| output.tx != Some(retrying.tx_id)),
        "{outputs:?}"
    );
    let credited: Vec<_> = outputs
        .iter()
        .filter(|output| output.status == OutputStatus::Unspent)
        .collect();
    assert_eq!(credited.len(), 1, "{credited:?}");
    assert_eq!(credited[0].tx, Some(recovery.received_tx));
    assert_eq!(credited[0].height, Height::new(TIP + 1));
}

#[test]
fn a_reorg_below_the_count_leaves_the_payment_open_and_the_recovery_posted() {
    let (retrying, recovery) = recovered_and_mined();
    retrying.at(TIP + 2);
    assert_eq!(stored_recovery(&retrying).state, RecoveryState::Confirming);
    let record = retrying.record();
    let entries = retrying.sender.transactions().len();

    // The block that held the recovery is replaced by one that does not.
    let pushed = last_pushed(&retrying);
    reorged_out(&retrying, &pushed);
    retrying.at(TIP + 3);

    let waiting = stored_recovery(&retrying);
    assert_eq!(waiting.state, RecoveryState::Posted);
    assert_eq!(waiting.kernel_height, None);
    assert_eq!(retrying.state(), TxState::Finalized);
    assert_eq!(retrying.details().cancelled_reason, None);
    assert_eq!(funding(&retrying).tx, Some(retrying.tx_id));
    assert_eq!(retrying.record(), record);
    let sent = transaction(&retrying, recovery.sent_tx).entry;
    assert_eq!(sent.direction, TxDirection::Outgoing);
    assert_eq!(sent.state, TxState::Posted);
    assert_eq!(funding(&retrying).status, OutputStatus::Locked);
    assert_eq!(
        self::made(&retrying, &recovery).status,
        OutputStatus::Unconfirmed
    );
    assert_eq!(retrying.sender.transactions().len(), entries);

    // Nothing pushes the recovery again by itself. The user does, once, and only it.
    let pushes = pushes_of(&retrying, &pushed);
    let pushed_at = retrying.walk(TIP + 4..=TIP + 10);
    assert!(pushed_at.is_empty(), "{pushed_at:?}");
    assert_eq!(stored_recovery(&retrying).state, RecoveryState::Uncertain);
    recover(&retrying).unwrap();
    assert_eq!(pushes_of(&retrying, &pushed), pushes + 1);
    assert_eq!(stored_recovery(&retrying).state, RecoveryState::Posted);
    assert_eq!(retrying.record(), record);

    // Mined again, it ends the payment at the count from its new block.
    retrying.mined_at(&pushed, TIP + 11);
    let count = retrying.sender.wallet.minimum_confirmations().unwrap();
    for height in TIP + 11..TIP + 11 + count - 1 {
        retrying.at(height);
        assert_eq!(
            stored_recovery(&retrying).state,
            RecoveryState::Confirming,
            "at {height}"
        );
    }
    retrying.at(TIP + 11 + count - 1);
    let done = stored_recovery(&retrying);
    assert_eq!(done.state, RecoveryState::Done);
    assert_eq!(done.kernel_height.map(Height::value), Some(TIP + 11));
    assert_eq!(retrying.state(), TxState::Cancelled);
    assert_eq!(
        retrying.details().cancelled_reason,
        Some(CancelledReason::Recovered)
    );
    assert_eq!(funding(&retrying).tx, Some(recovery.sent_tx));
}

/// The block that held `transaction` is replaced by one that does not: its kernel and outputs
/// leave the chain and the payment's input is unspent again.
fn reorged_out(retrying: &Retrying, transaction: &Transaction) {
    let excess = transaction.kernels()[0].excess;
    let made: Vec<_> = transaction
        .outputs()
        .iter()
        .map(|output| output.commitment)
        .collect();
    let funding = retrying.funding;
    retrying.node().update_chain(|chain| {
        chain
            .kernels
            .retain(|kernel| kernel.kernel.excess != excess);
        chain
            .outputs
            .retain(|output| !made.contains(&output.commitment));
        for output in &mut chain.outputs {
            if output.commitment == funding {
                output.spent = false;
            }
        }
    });
}

/// The payment is confirmed with its input spent by it and its change the only coin counted,
/// and the pair of the recovery that lost to it is cancelled.
fn assert_payment_won(retrying: &Retrying, recovery: &Recovery, payment: &Transaction) {
    assert_eq!(retrying.state(), TxState::Confirmed);
    assert_eq!(retrying.details().cancelled_reason, None);
    for id in [recovery.sent_tx, recovery.received_tx] {
        assert_eq!(transaction(retrying, id).entry.state, TxState::Cancelled);
    }
    let funding = funding(retrying);
    assert_eq!(funding.status, OutputStatus::Spent);
    assert_eq!(funding.tx, Some(retrying.tx_id));
    let change = payment_change(retrying, payment);
    assert_eq!(change.status, OutputStatus::Unspent);
    assert_eq!(change.tx, Some(retrying.tx_id));
    let outputs = retrying.sender.outputs();
    assert_eq!(outputs.len(), 2, "{outputs:?}");
    let balance = retrying.sender.wallet.balance(ACCOUNT).unwrap();
    assert_eq!(balance.total, change.amount);
    assert_eq!(balance.locked, Amount::ZERO);
}

#[test]
fn a_payment_mined_after_a_reorg_took_its_finished_recovery_is_confirmed_and_counted_once() {
    // The payment is mined in the replaced blocks, or a few blocks after the wallet saw them.
    for blocks_between in [0, 3] {
        let (retrying, recovery) = recovered_and_mined();
        let payment = retrying.final_transaction();
        let spend_back = last_pushed(&retrying);
        let entries = retrying.sender.transactions().len();
        let count = retrying.sender.wallet.minimum_confirmations().unwrap();
        retrying.walk(TIP + 1..=TIP + count);
        assert_eq!(stored_recovery(&retrying).state, RecoveryState::Done);
        assert_eq!(retrying.state(), TxState::Cancelled);

        reorged_out(&retrying, &spend_back);
        let mined = TIP + count + 1 + blocks_between;
        retrying.walk(TIP + count + 1..=mined - 1);
        retrying.mined_at(&payment, mined);
        retrying.walk(mined..=mined + 1);

        assert_payment_won(&retrying, &recovery, &payment);
        assert_eq!(retrying.sender.transactions().len(), entries);
    }
}

/// The refresh that confirms the payment is the one that ends the finished recovery whose
/// blocks were replaced: the wallet never holds both as made.
#[test]
fn a_payment_mined_after_a_reorg_ends_its_finished_recovery_in_the_same_refresh() {
    // The payment is mined in the replaced blocks, or a few blocks after the wallet saw them.
    for blocks_between in [0, 3] {
        let (retrying, recovery) = recovered_and_mined();
        let payment = retrying.final_transaction();
        let spend_back = last_pushed(&retrying);
        let count = retrying.sender.wallet.minimum_confirmations().unwrap();
        retrying.walk(TIP + 1..=TIP + count);
        assert_eq!(stored_recovery(&retrying).state, RecoveryState::Done);
        reorged_out(&retrying, &spend_back);
        let mined = TIP + count + 1 + blocks_between;
        retrying.walk(TIP + count + 1..=mined - 1);
        retrying.mined_at(&payment, mined);

        retrying.at(mined);

        assert_payment_won(&retrying, &recovery, &payment);
        let ended = stored_recovery(&retrying);
        assert_eq!(ended.state, RecoveryState::Failed, "{blocks_between}");
        assert_eq!(
            ended.last_error.as_deref(),
            Some("the payment was mined first")
        );
    }
}

/// A finished recovery whose blocks a reorg took, with the payment mined in their place. No
/// refresh saw it yet: the node's tip is the block that holds the payment.
fn replaced_by_the_payment() -> (Retrying, Recovery, Transaction, u64) {
    let (retrying, recovery) = recovered_and_mined();
    let payment = retrying.final_transaction();
    let spend_back = last_pushed(&retrying);
    let count = retrying.sender.wallet.minimum_confirmations().unwrap();
    retrying.walk(TIP + 1..=TIP + count);
    assert_eq!(stored_recovery(&retrying).state, RecoveryState::Done);
    let mined = TIP + count + 1;
    reorged_out(&retrying, &spend_back);
    retrying.mined_at(&payment, mined);
    retrying
        .node()
        .update_chain(|chain| chain.tip.height = Height::new(mined));
    (retrying, recovery, payment, mined)
}

/// The payment and its recovery spend the same inputs, so the mined payment ends the recovery
/// although the wallet still holds the recovery as confirmed, and later refreshes keep that.
fn assert_finished_recovery_ended(
    retrying: &Retrying,
    recovery: &Recovery,
    payment: &Transaction,
    mined: u64,
) {
    for height in [None, Some(mined + 1)] {
        if let Some(height) = height {
            retrying.at(height);
        }
        assert_payment_won(retrying, recovery, payment);
        let ended = stored_recovery(retrying);
        assert_eq!(ended.state, RecoveryState::Failed);
        assert_eq!(
            ended.last_error.as_deref(),
            Some("the payment was mined first")
        );
    }
}

#[test]
fn a_payment_mined_ends_its_finished_recovery_though_the_node_failed_its_recheck() {
    let (retrying, recovery, payment, mined) = replaced_by_the_payment();
    // The pair of the recovery is looked up first, then the payment.
    for _ in [recovery.sent_tx, recovery.received_tx] {
        retrying
            .node()
            .fail_next("get_kernel", MockFailure::Unreachable);
    }

    let outcome = retrying
        .sender
        .harness
        .block_on(retrying.sender.wallet.refresh())
        .unwrap();

    let RefreshOutcome::Refreshed(summary) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(summary.skipped_payments, 2);
    assert_finished_recovery_ended(&retrying, &recovery, &payment, mined);
}

#[test]
fn a_payment_a_scan_finds_mined_ends_its_finished_recovery() {
    let (retrying, recovery, payment, mined) = replaced_by_the_payment();

    retrying
        .sender
        .harness
        .block_on(
            retrying
                .sender
                .wallet
                .scan(ScanOptions::update(Network::Floonet), &ScanCancel::new()),
        )
        .unwrap();

    assert_finished_recovery_ended(&retrying, &recovery, &payment, mined);
}

/// Scans incrementally, as a wallet that was closed while the chain changed does.
pub(crate) fn scan(retrying: &Retrying) {
    let sender = &retrying.sender;
    sender
        .harness
        .block_on(
            sender
                .wallet
                .scan(ScanOptions::update(Network::Floonet), &ScanCancel::new()),
        )
        .unwrap();
}

/// The amounts of the coins the wallet counts, whichever entry holds them.
fn unspent(retrying: &Retrying) -> Vec<Amount> {
    let mut amounts: Vec<_> = retrying
        .sender
        .outputs()
        .into_iter()
        .filter(|output| output.status == OutputStatus::Unspent)
        .map(|output| output.amount)
        .collect();
    amounts.sort_unstable();
    amounts
}

/// Refreshes once at the same tip and checks that this settled everything: no entry is open, no
/// coin is locked, and neither a second refresh nor the 15 blocks after `height` change a thing.
fn assert_one_refresh_settles(retrying: &Retrying, height: u64) {
    let sender = &retrying.sender;
    let refresh = || sender.harness.block_on(sender.wallet.refresh()).unwrap();
    refresh();
    let settled = stored(retrying);
    for tx in &settled.transactions {
        assert!(
            matches!(tx.entry.state, TxState::Confirmed | TxState::Cancelled),
            "{tx:?}"
        );
    }
    let balance = sender.wallet.balance(ACCOUNT).unwrap();
    assert_eq!(balance.locked, Amount::ZERO);
    assert_eq!(vec![balance.total], unspent(retrying));

    refresh();
    assert_eq!(stored(retrying), settled);
    retrying.walk(height + 1..=height + 15);
    assert_eq!(stored(retrying), settled);
}

/// A payment later than a finished recovery that spends the coin the recovery made, which links
/// the coin to that payment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Later {
    /// A send that waits for its answer.
    Sent,
    /// A send cancelled before its answer.
    Cancelled,
    /// A send to the wallet itself, mined on the blocks the reorg takes.
    Mined,
    /// A send to the wallet itself whose push the node refuses.
    Finalized,
    /// As [`Self::Finalized`], then cancelled.
    FinalizedCancelled,
    /// A send to the wallet itself the node took and no block holds.
    Posted,
}

/// What [`replaced_by_the_payment`] leaves, with the recovered coin linked to the `later`
/// payment, whose entry comes last.
fn replaced_after_later(later: Later) -> (Retrying, Recovery, Transaction, u64, TxId) {
    let (retrying, recovery) = recovered_and_mined();
    let payment = retrying.final_transaction();
    let spend_back = last_pushed(&retrying);
    let count = retrying.sender.wallet.minimum_confirmations().unwrap();
    let mut mined = TIP + count + 1;
    retrying.walk(TIP + 1..=TIP + count);
    let recovered = made(&retrying, &recovery);
    let harness = &retrying.sender.harness;
    let wallet = &retrying.sender.wallet;
    let options = SelectionOptions {
        minimum_confirmations: 1,
        ..SelectionOptions::new(ACCOUNT)
    };
    let everything = SelfSendRequest {
        inputs: SelfInputs::All,
        outputs: SelfOutputs::Count(2),
    };
    let (linked, status) = if matches!(later, Later::Finalized | Later::FinalizedCancelled) {
        retrying.node().fail_every(PUSH, MockFailure::PoolRefused);
        harness
            .block_on(wallet.send_to_self(options, everything, Propagation::Fluff))
            .unwrap_err();
        let tx_id = coin(&retrying, &recovered).tx.unwrap();
        assert_eq!(
            transaction(&retrying, tx_id).entry.state,
            TxState::Finalized
        );
        if later == Later::FinalizedCancelled {
            harness.block_on(wallet.cancel(tx_id)).unwrap();
            (tx_id, OutputStatus::Unspent)
        } else {
            (tx_id, OutputStatus::Locked)
        }
    } else if later == Later::Posted {
        let sent = harness
            .block_on(wallet.send_to_self(options, everything, Propagation::Fluff))
            .unwrap();
        (sent.tx_id, OutputStatus::Locked)
    } else if later == Later::Mined {
        let sent = harness
            .block_on(wallet.send_to_self(options, everything, Propagation::Fluff))
            .unwrap();
        let moved = last_pushed(&retrying);
        retrying.mined_at(&moved, mined);
        retrying.walk(mined..=mined + count);
        mined += count + 1;
        assert_eq!(
            transaction(&retrying, sent.tx_id).entry.state,
            TxState::Confirmed
        );
        reorged_out(&retrying, &moved);
        (sent.tx_id, OutputStatus::Spent)
    } else {
        let request = SendRequest {
            minimum_confirmations: 1,
            ..SendRequest::new(ACCOUNT, Amount::new(100_000_000))
        };
        let to = Destination::new(PEER.to_owned());
        let sent = harness
            .block_on(wallet.send(&harness.method(), request, Delivery::Deliver { to }))
            .unwrap();
        if later == Later::Cancelled {
            harness.block_on(wallet.cancel(sent.tx_id)).unwrap();
            (sent.tx_id, OutputStatus::Unspent)
        } else {
            (sent.tx_id, OutputStatus::Locked)
        }
    };
    let coin = coin(&retrying, &recovered);
    assert_eq!((coin.status, coin.tx), (status, Some(linked)));
    reorged_out(&retrying, &spend_back);
    retrying.mined_at(&payment, mined);
    retrying
        .node()
        .update_chain(|chain| chain.tip.height = Height::new(mined));
    (retrying, recovery, payment, mined, linked)
}

/// The payment won, the `later` one ended with the coin it spent, and the history holds the
/// `entries` it held before: no other wallet spent that coin.
fn assert_later_ended(
    retrying: &Retrying,
    recovery: &Recovery,
    payment: &Transaction,
    later: TxId,
    entries: usize,
) {
    let history = retrying.sender.transactions();
    assert_eq!(history.len(), entries, "{history:?}");
    assert_payment_won(retrying, recovery, payment);
    assert_eq!(transaction(retrying, later).entry.state, TxState::Cancelled);
    assert_eq!(stored_recovery(retrying).state, RecoveryState::Failed);
}

/// Scans the changed chain, then refreshes once.
fn assert_scan_and_refresh_settle(later: Later) {
    let (retrying, recovery, payment, mined, linked) = replaced_after_later(later);
    let entries = retrying.sender.transactions().len();

    scan(&retrying);
    let scanned = unspent(&retrying);
    assert_one_refresh_settles(&retrying, mined);

    assert_later_ended(&retrying, &recovery, &payment, linked, entries);
    // The scan itself already counted the payment's change alone, but for what a mined later
    // payment made, which goes with that payment at the refresh.
    if later != Later::Mined {
        assert_eq!(scanned, unspent(&retrying));
    }
}

/// The coin a finished recovery made was locked by a later send that was cancelled before it was
/// delivered, so the coin is linked to that send. The reorg that mines the payment instead takes
/// the coin off the chain with the recovery: no other wallet spent it.
#[test]
fn a_mined_payment_ends_a_recovery_whose_coin_a_cancelled_send_had_locked() {
    assert_scan_and_refresh_settle(Later::Cancelled);
}

#[test]
fn a_mined_payment_ends_a_recovery_whose_coin_an_open_send_holds() {
    assert_scan_and_refresh_settle(Later::Sent);
}

#[test]
fn a_mined_payment_ends_a_recovery_whose_coin_a_mined_payment_spent() {
    assert_scan_and_refresh_settle(Later::Mined);
}

/// Without a scan, the refresh that finds the recovery's blocks gone finds the payment too. A
/// later payment that holds the coin ends at the refresh after it.
#[test]
fn refreshes_end_a_recovery_whose_coin_a_later_payment_took() {
    for later in [Later::Cancelled, Later::Sent, Later::Mined] {
        let (retrying, recovery, payment, mined, linked) = replaced_after_later(later);
        let entries = retrying.sender.transactions().len();

        let sender = &retrying.sender;
        sender.harness.block_on(sender.wallet.refresh()).unwrap();
        assert_one_refresh_settles(&retrying, mined);

        assert_later_ended(&retrying, &recovery, &payment, linked, entries);
    }
}

/// The node gave no answer for the recovery's own entries, so the refresh took the coin for spent
/// by another wallet before it found the payment.
#[test]
fn a_mined_payment_undoes_the_other_wallet_spend_of_its_recoverys_coin() {
    let (retrying, recovery, payment, mined, linked) = replaced_after_later(Later::Cancelled);
    let entries = retrying.sender.transactions().len();
    for _ in [recovery.sent_tx, recovery.received_tx] {
        retrying
            .node()
            .fail_next("get_kernel", MockFailure::Unreachable);
    }

    let sender = &retrying.sender;
    sender.harness.block_on(sender.wallet.refresh()).unwrap();
    assert_later_ended(&retrying, &recovery, &payment, linked, entries);
    // The payment was found by its kernel; the refresh after that adds where its change sits.
    assert_one_refresh_settles(&retrying, mined);
    assert_later_ended(&retrying, &recovery, &payment, linked, entries);
}

/// The chain went from the recovery to the payment and back. The scan that finds the recovery's
/// coin again confirms only its incoming entry; the next refresh finds the payment gone.
#[test]
fn one_refresh_settles_a_recovery_mined_again_after_its_payment_had_replaced_it() {
    let (retrying, recovery, payment, mined) = replaced_by_the_payment();
    let spend_back = last_pushed(&retrying);
    let recovered = made(&retrying, &recovery).amount;
    retrying.walk(mined..=mined + 1);
    assert_payment_won(&retrying, &recovery, &payment);
    let entries = retrying.sender.transactions().len();
    let again = mined + 2;
    reorged_out(&retrying, &payment);
    retrying.mined_at(&spend_back, again);
    retrying
        .node()
        .update_chain(|chain| chain.tip.height = Height::new(again));

    scan(&retrying);
    // Until the refresh asks the node for the payment's change, both coins are counted.
    assert_eq!(unspent(&retrying).len(), 2);
    assert_eq!(retrying.state(), TxState::Confirmed);
    assert_one_refresh_settles(&retrying, again);

    assert_eq!(retrying.state(), TxState::Cancelled);
    for id in [recovery.sent_tx, recovery.received_tx] {
        assert_eq!(transaction(&retrying, id).entry.state, TxState::Confirmed);
    }
    assert_eq!(unspent(&retrying), [recovered]);
    let funding = funding(&retrying);
    assert_eq!(funding.status, OutputStatus::Spent);
    assert_eq!(funding.tx, Some(recovery.sent_tx));
    assert_eq!(retrying.sender.transactions().len(), entries);
}

/// A chain that went from the recovery to its payment and back.
struct SwitchedBack {
    retrying: Retrying,
    recovery: Recovery,
    /// The payment the recovery took back.
    payment: Transaction,
    /// The coin the recovery made.
    commitment: Commitment,
    amount: Amount,
    /// The later payment that had taken it, when there is one.
    later: Option<TxId>,
    /// The entries the history held before the first switch.
    entries: usize,
    /// The height that holds the recovery again, the node's tip.
    again: u64,
}

/// Refreshes `refreshes` times while the payment is mined, then puts the recovery back on the
/// chain in its place. The later payment is mined again with it when `later_again`.
fn switched_back(later: Option<Later>, refreshes: usize, later_again: bool) -> SwitchedBack {
    switched_back_seen(later, later_again, |retrying| {
        for _ in 0..refreshes {
            refresh(retrying);
        }
    })
}

/// As [`switched_back`], with `seen` run while the payment's blocks are the chain.
fn switched_back_seen(
    later: Option<Later>,
    later_again: bool,
    seen: impl Fn(&Retrying),
) -> SwitchedBack {
    let (retrying, recovery, payment, mined, later) = match later {
        Some(later) => {
            let (retrying, recovery, payment, mined, linked) = replaced_after_later(later);
            (retrying, recovery, payment, mined, Some(linked))
        }
        None => {
            let (retrying, recovery, payment, mined) = replaced_by_the_payment();
            (retrying, recovery, payment, mined, None)
        }
    };
    let entries = retrying.sender.transactions().len();
    let pushed = retrying.node().pushed_transactions();
    let spending = |commitment: Commitment| {
        pushed
            .iter()
            .find(|tx| {
                tx.kernels()[0].excess != payment.kernels()[0].excess
                    && tx
                        .inputs()
                        .iter()
                        .any(|input| input.commitment == commitment)
            })
            .cloned()
            .unwrap()
    };
    let spend_back = spending(retrying.funding);
    let commitment = spend_back.outputs()[0].commitment;
    seen(&retrying);

    let again = mined + 1;
    reorged_out(&retrying, &payment);
    retrying.mined_at(&spend_back, again);
    if later_again {
        retrying.mined_at(&spending(commitment), again);
    }
    retrying
        .node()
        .update_chain(|chain| chain.tip.height = Height::new(again));
    let fee = spend_back.fee().unwrap().to_amount();
    let amount = funding(&retrying).amount.checked_sub(fee).unwrap();
    SwitchedBack {
        retrying,
        recovery,
        payment,
        commitment,
        amount,
        later,
        entries,
        again,
    }
}

fn refresh(retrying: &Retrying) {
    let sender = &retrying.sender;
    sender.harness.block_on(sender.wallet.refresh()).unwrap();
}

impl SwitchedBack {
    fn coin(&self) -> OutputRecord {
        let coins: Vec<_> = self
            .retrying
            .sender
            .outputs()
            .into_iter()
            .filter(|output| output.id.commitment == self.commitment)
            .collect();
        assert_eq!(coins.len(), 1, "{coins:?}");
        coins[0].clone()
    }

    /// What the wallet stores, but where an output sits, which the refresh after the one that
    /// finds it adds.
    fn stored(&self) -> Stored {
        let mut stored = stored(&self.retrying);
        for output in &mut stored.outputs {
            output.mmr_index = None;
        }
        stored
    }

    /// One refresh leaves nothing open or locked, and those after it change nothing.
    fn assert_one_refresh_settles(&self) {
        let retrying = &self.retrying;
        refresh(retrying);
        let settled = self.stored();
        for tx in &settled.transactions {
            assert!(
                matches!(tx.entry.state, TxState::Confirmed | TxState::Cancelled),
                "{tx:?}"
            );
        }
        let balance = retrying.sender.wallet.balance(ACCOUNT).unwrap();
        assert_eq!(balance.locked, Amount::ZERO);
        assert_eq!(
            balance.total.value(),
            unspent(retrying)
                .iter()
                .map(|amount| amount.value())
                .sum::<u64>()
        );

        refresh(retrying);
        assert_eq!(self.stored(), settled);
        retrying.walk(self.again + 1..=self.again + 15);
        assert_eq!(self.stored(), settled);
    }

    fn later_state(&self) -> TxState {
        transaction(&self.retrying, self.later.unwrap()).entry.state
    }

    /// The recovery won: its pair is confirmed, the payment ended, the funding is spent by the
    /// recovery and no entry was added.
    fn assert_recovery_won(&self) {
        let retrying = &self.retrying;
        for id in [self.recovery.sent_tx, self.recovery.received_tx] {
            assert_eq!(transaction(retrying, id).entry.state, TxState::Confirmed);
        }
        assert_eq!(retrying.state(), TxState::Cancelled);
        let funding = funding(retrying);
        assert_eq!(funding.status, OutputStatus::Spent);
        assert_eq!(funding.tx, Some(self.recovery.sent_tx));
        let history = retrying.sender.transactions();
        assert_eq!(history.len(), self.entries, "{history:?}");
    }

    /// The later payment is open again and holds the coin, so no other payment can take it.
    fn assert_coin_held_by_the_later_payment(&self) {
        assert_eq!(self.later_state(), TxState::Posted);
        let coin = self.coin();
        assert_eq!(coin.status, OutputStatus::Locked);
        assert_eq!(coin.tx, self.later);
        assert_eq!(unspent(&self.retrying), []);
        // The refresh after the one that reopens the payment adds the height the coin has now.
        refresh(&self.retrying);
        let held = self.stored();
        refresh(&self.retrying);
        assert_eq!(self.stored(), held);
    }

    /// The coin is the only one counted, held by the transaction that made it.
    fn assert_coin_free(&self) {
        let coin = self.coin();
        assert_eq!(coin.status, OutputStatus::Unspent);
        assert_eq!(coin.tx, Some(self.recovery.received_tx));
        assert_eq!(coin.amount, self.amount);
        assert_eq!(unspent(&self.retrying), [self.amount]);
        let balance = self.retrying.sender.wallet.balance(ACCOUNT).unwrap();
        assert_eq!(balance.total, self.amount);
        assert_eq!(balance.locked, Amount::ZERO);
    }
}

/// The later payments whose entry is still open when the recovery's blocks are replaced.
const OPEN: [Later; 4] = [Later::Sent, Later::Finalized, Later::Posted, Later::Mined];

/// Runs `check` on every case and names those that failed.
fn every<C: Copy + Debug>(cases: impl IntoIterator<Item = C>, check: impl Fn(C)) {
    let failed: Vec<C> = cases
        .into_iter()
        .filter(|&case| catch_unwind(AssertUnwindSafe(|| check(case))).is_err())
        .collect();
    assert!(failed.is_empty(), "{failed:?}");
}

/// The coin of a recovery comes back with its blocks, whatever became of a later payment that
/// had taken it: the refreshes that saw the payment mined ended them both.
#[test]
fn a_recovery_mined_again_brings_back_the_coin_a_later_payment_took() {
    let ended = [None, Some(Later::Cancelled)].map(|later| (later, 1));
    let all = [None, Some(Later::Cancelled)]
        .into_iter()
        .chain(OPEN.map(Some))
        .map(|later| (later, 2));
    every(ended.into_iter().chain(all), |(later, refreshes)| {
        let back = switched_back(later, refreshes, false);

        back.assert_one_refresh_settles();

        back.assert_recovery_won();
        back.assert_coin_free();
        if later.is_some() {
            assert_eq!(back.later_state(), TxState::Cancelled);
        }
    });
}

#[test]
fn a_scan_that_finds_a_recovery_mined_again_brings_back_the_coin_a_later_payment_took() {
    let all = [None, Some(Later::Cancelled)]
        .into_iter()
        .chain(OPEN.map(Some));
    every(all, |later| {
        let back = switched_back(later, 2, false);

        scan(&back.retrying);
        back.assert_one_refresh_settles();

        back.assert_recovery_won();
        back.assert_coin_free();
        if later.is_some() {
            assert_eq!(back.later_state(), TxState::Cancelled);
        }
    });
}

/// One refresh saw the payment mined, so the later payment is still open when the recovery's
/// blocks return, and still spends the coin: it holds the coin, so no other payment can take it,
/// and a cancel of one the node never took frees it.
#[test]
fn a_recovery_mined_again_leaves_its_coin_with_the_open_payment_that_spends_it() {
    let cases = [Later::Sent, Later::Finalized, Later::Posted, Later::Mined]
        .into_iter()
        .flat_map(|later| [(later, false), (later, true)]);
    every(cases, |(later, scanned)| {
        let back = switched_back(Some(later), 1, false);
        if scanned {
            scan(&back.retrying);
        }

        refresh(&back.retrying);

        back.assert_recovery_won();
        let coin = back.coin();
        assert_eq!(coin.status, OutputStatus::Locked);
        assert_eq!(coin.tx, back.later);
        assert_eq!(unspent(&back.retrying), []);
        let open = match later {
            Later::Sent => TxState::Sent,
            Later::Finalized => TxState::Finalized,
            _ => TxState::Posted,
        };
        assert_eq!(back.later_state(), open);

        let held = back.stored();
        refresh(&back.retrying);
        assert_eq!(back.stored(), held);

        if later == Later::Sent {
            let sender = &back.retrying.sender;
            sender
                .harness
                .block_on(sender.wallet.cancel(back.later.unwrap()))
                .unwrap();
            back.assert_one_refresh_settles();
            back.assert_recovery_won();
            assert_eq!(unspent(&back.retrying), [back.amount]);
        }
    });
}

/// The blocks that return hold the later payment too: the coin is spent by it, not by another
/// wallet, and what it made is counted once.
#[test]
fn a_later_payment_mined_again_with_the_recovery_spends_its_coin() {
    let cases = [Later::Posted, Later::Mined]
        .into_iter()
        .flat_map(|later| [(later, 1), (later, 2)])
        .flat_map(|(later, refreshes)| [(later, refreshes, false), (later, refreshes, true)]);
    every(cases, |(later, refreshes, scanned)| {
        let back = switched_back(Some(later), refreshes, true);
        if scanned {
            scan(&back.retrying);
        }

        back.assert_one_refresh_settles();

        back.assert_recovery_won();
        assert_eq!(back.later_state(), TxState::Confirmed);
        let coin = back.coin();
        assert_eq!(coin.status, OutputStatus::Spent);
        assert_eq!(coin.tx, back.later);
        let left = unspent(&back.retrying);
        assert_eq!(left.len(), 2);
        let fee = last_pushed(&back.retrying).fee().unwrap().value();
        let total: u64 = left.iter().map(|amount| amount.value()).sum();
        assert_eq!(total, back.amount.value() - fee);
    });
}

/// The chain moves to the payment and back to the recovery a second time: the coin counts again
/// each time, and only while the recovery is mined.
#[test]
fn a_recovery_mined_a_third_time_brings_its_coin_back_again() {
    let all = [None, Some(Later::Cancelled)]
        .into_iter()
        .chain(OPEN.map(Some));
    every(all, |later| {
        let back = switched_back(later, 1, false);
        let retrying = &back.retrying;
        // The later payment is pushed again while its coin is off the chain.
        retrying.node().expect_invalid_pushes();
        refresh(retrying);
        back.assert_recovery_won();
        let spend_back = retrying
            .node()
            .pushed_transactions()
            .into_iter()
            .find(|tx| tx.outputs()[0].commitment == back.commitment)
            .unwrap();

        reorged_out(retrying, &spend_back);
        retrying.mined_at(&back.payment, back.again + 1);
        retrying.at(back.again + 1);
        retrying.at(back.again + 1);
        assert_eq!(retrying.state(), TxState::Confirmed);
        let change = payment_change(retrying, &back.payment).amount;
        assert_eq!(unspent(retrying), [change]);

        reorged_out(retrying, &back.payment);
        retrying.mined_at(&spend_back, back.again + 2);
        retrying.at(back.again + 2);
        back.assert_recovery_won();
        assert_eq!(back.coin().status, OutputStatus::Unspent);
        assert_eq!(unspent(retrying), [back.amount]);
        let balance = retrying.sender.wallet.balance(ACCOUNT).unwrap();
        assert_eq!(balance.total, back.amount);
        assert_eq!(balance.locked, Amount::ZERO);
        let settled = back.stored();
        retrying.walk(back.again + 3..=back.again + 15);
        assert_eq!(back.stored(), settled);
    });
}

/// No refresh runs between the two switches: only a scan sees the recovery's blocks again, and
/// finds the coin before a refresh learns that the later payment, confirmed until now, lost its
/// block too. The payment holds its coin.
#[test]
fn a_coin_a_scan_finds_again_stays_with_the_reopened_payment_that_spends_it() {
    every([false, true], |scanned| {
        let back = switched_back_seen(Some(Later::Mined), false, |retrying| {
            if scanned {
                scan(retrying);
            }
        });

        scan(&back.retrying);
        refresh(&back.retrying);

        back.assert_recovery_won();
        back.assert_coin_held_by_the_later_payment();
    });
}

/// The recovery and the later payment return in one block, which is then replaced by one that
/// holds the recovery alone: the coin, as high as the later payment was, does not show that
/// payment on chain.
#[test]
fn a_later_payment_dropped_from_the_block_of_the_recovery_is_open_again() {
    every([Later::Posted, Later::Mined], |later| {
        let back = switched_back(Some(later), 2, true);
        back.assert_one_refresh_settles();
        assert_eq!(back.later_state(), TxState::Confirmed);
        let retrying = &back.retrying;
        let moved = retrying.final_transaction_of(back.later.unwrap());

        let tip = back.again + 20;
        reorged_out(retrying, &moved);
        retrying.node().update_chain(|chain| {
            chain.tip.height = Height::new(tip);
            for output in &mut chain.outputs {
                if output.commitment == back.commitment {
                    output.spent = false;
                }
            }
        });
        refresh(retrying);
        refresh(retrying);

        back.assert_recovery_won();
        back.assert_coin_held_by_the_later_payment();
    });
}

/// A cancelled payment released the coin the recovery made. The node gives no kernels while the
/// first payment's blocks are the chain, so the refresh cannot tell that the recovery is gone,
/// only that its coin is. The coin counts again with the recovery's blocks.
#[test]
fn a_coin_gone_while_the_node_gives_no_kernels_comes_back_with_the_recovery() {
    let back = switched_back_seen(Some(Later::FinalizedCancelled), false, |retrying| {
        let sender = &retrying.sender;
        retrying
            .node()
            .fail_every("get_kernel", MockFailure::Unreachable);
        let _ = sender.harness.block_on(sender.wallet.refresh());
        retrying.node().stop_failing("get_kernel");
    });

    refresh(&back.retrying);
    back.assert_one_refresh_settles();

    assert_eq!(unspent(&back.retrying), [back.amount]);
}

#[test]
fn the_balance_counts_a_payment_being_recovered_once() {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    retrying.node().stop_failing(PUSH);
    let before = retrying.sender.wallet.balance(ACCOUNT).unwrap();
    assert_eq!(before.total, funding(&retrying).amount);

    let recovery = recover(&retrying).unwrap();

    let made = made(&retrying, &recovery);
    assert_balance_while_open(&retrying, made.amount, "once posted");
}

#[test]
fn a_payment_mined_after_its_recovery_was_posted_ends_the_recovery_failed() {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    retrying.node().stop_failing(PUSH);
    let recovery = recover(&retrying).unwrap();
    assert_recovered(&retrying, &recovery);
    let entries = retrying.sender.transactions().len();

    retrying.mined_at(&retrying.final_transaction(), TIP + 1);
    retrying.at(TIP + 1);

    assert_eq!(retrying.state(), TxState::Confirmed);
    let ended = stored_recovery(&retrying);
    assert_eq!(ended.state, RecoveryState::Failed);
    assert_eq!(
        ended.last_error.as_deref(),
        Some("the payment was mined first")
    );
    for id in [recovery.sent_tx, recovery.received_tx] {
        assert_eq!(transaction(&retrying, id).entry.state, TxState::Cancelled);
    }
    assert_eq!(retrying.sender.transactions().len(), entries);
    let funding = funding(&retrying);
    assert_eq!(funding.status, OutputStatus::Spent);
    assert_eq!(funding.tx, Some(retrying.tx_id));
    // Besides the spent input, only the payment's change is left.
    let others: Vec<_> = retrying
        .sender
        .outputs()
        .into_iter()
        .filter(|output| output.id.commitment != retrying.funding)
        .collect();
    assert_eq!(others.len(), 1, "{others:?}");
    assert_eq!(others[0].status, OutputStatus::Unspent);
    assert_eq!(others[0].tx, Some(retrying.tx_id));
}

#[test]
fn a_payment_without_change_mined_after_its_recovery_was_posted_ends_the_recovery_failed() {
    let retrying = Retrying::failing_without_change(MockFailure::PoolRefused);
    assert_eq!(retrying.final_transaction().outputs().len(), 1);
    retrying.node().stop_failing(PUSH);
    let recovery = recover(&retrying).unwrap();
    assert_recovered(&retrying, &recovery);

    retrying.mined_at(&retrying.final_transaction(), TIP + 1);
    retrying.at(TIP + 1);

    assert_eq!(retrying.state(), TxState::Confirmed);
    let ended = stored_recovery(&retrying);
    assert_eq!(ended.state, RecoveryState::Failed);
    assert_eq!(
        ended.last_error.as_deref(),
        Some("the payment was mined first")
    );
    for id in [recovery.sent_tx, recovery.received_tx] {
        assert_eq!(transaction(&retrying, id).entry.state, TxState::Cancelled);
    }
    let funding = funding(&retrying);
    assert_eq!(funding.status, OutputStatus::Spent);
    assert_eq!(funding.tx, Some(retrying.tx_id));
    assert_eq!(retrying.sender.outputs(), [funding]);
    let balance = retrying.sender.wallet.balance(ACCOUNT).unwrap();
    assert_eq!(balance.total, Amount::ZERO);
}

/// A payment the node refused, cancelled with its change watched for, then recovered with
/// every push of the recovery ending as `push` does. Returns the payment's transaction too,
/// read before the cancel.
fn cancelled_and_recovered(push: Option<MockFailure>) -> (Retrying, Recovery, Transaction) {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    let payment = retrying.final_transaction();
    retrying
        .sender
        .harness
        .block_on(retrying.sender.wallet.cancel(retrying.tx_id))
        .unwrap();
    assert!(
        retrying
            .sender
            .read(|repos| repos.tx_watch(retrying.tx_id))
            .is_some()
    );
    match push {
        Some(failure) => retrying.node().fail_every(PUSH, failure),
        None => retrying.node().stop_failing(PUSH),
    }
    let recovery = recover(&retrying).unwrap();
    (retrying, recovery, payment)
}

/// The change of `payment`: of its outputs, the one the wallet holds.
fn payment_change(retrying: &Retrying, payment: &Transaction) -> OutputRecord {
    let on_chain: Vec<_> = payment
        .outputs()
        .iter()
        .map(|output| output.commitment)
        .collect();
    let change: Vec<_> = retrying
        .sender
        .outputs()
        .into_iter()
        .filter(|output| on_chain.contains(&output.id.commitment))
        .collect();
    assert_eq!(change.len(), 1, "{change:?}");
    change[0].clone()
}

/// A cancelled payment mined while its recovery was open is confirmed with its change, and
/// the recovery ended failed with its pair cancelled, all in the step that found it. `error`
/// is the recovery's error, when the test knows it. The pair stays watched when `watched`:
/// a recovery the node refused for its spent inputs can never be mined and is not.
fn assert_ended_by_the_payment(
    retrying: &Retrying,
    (recovery, payment): (&Recovery, &Transaction),
    error: Option<&str>,
    watched: bool,
) {
    assert_eq!(retrying.state(), TxState::Confirmed);
    let ended = stored_recovery(retrying);
    assert_eq!(ended.state, RecoveryState::Failed);
    if let Some(error) = error {
        assert_eq!(ended.last_error.as_deref(), Some(error));
    }
    for id in [recovery.sent_tx, recovery.received_tx] {
        assert_eq!(transaction(retrying, id).entry.state, TxState::Cancelled);
    }
    assert_eq!(
        retrying
            .sender
            .read(|repos| repos.tx_watch(recovery.sent_tx))
            .is_some(),
        watched
    );
    let funding = funding(retrying);
    assert_eq!(funding.status, OutputStatus::Spent);
    assert_eq!(funding.tx, Some(retrying.tx_id));
    let change = payment_change(retrying, payment);
    assert_eq!(change.status, OutputStatus::Unspent);
    assert_eq!(change.tx, Some(retrying.tx_id));
    // The recovery's output is gone with its pair: only the payment's input and change are left.
    let outputs = retrying.sender.outputs();
    assert_eq!(outputs.len(), 2, "{outputs:?}");
    assert!(outputs.contains(&funding) && outputs.contains(&change));
    let balance = retrying.sender.wallet.balance(ACCOUNT).unwrap();
    assert_eq!(balance.total, change.amount);
    assert_eq!(balance.locked, Amount::ZERO);
}

fn drained(events: &mut Receiver<Event>) -> Vec<Event> {
    std::iter::from_fn(|| events.try_recv().ok()).collect()
}

fn news_in(events: &[Event]) -> Vec<RecoveryState> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::RecoveryChanged(news) => Some(news.state),
            _ => None,
        })
        .collect()
}

/// Every balance raised in `events`, after the last recovery event, totals `total`.
fn assert_balances_after_recovery(events: &[Event], total: Amount) {
    let last = events
        .iter()
        .rposition(|event| matches!(event, Event::RecoveryChanged(_)))
        .unwrap();
    let totals: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            Event::Balance(balance) => Some(balance.total),
            _ => None,
        })
        .collect();
    assert!(!totals.is_empty(), "{events:?}");
    assert!(totals.iter().all(|seen| *seen == total), "{totals:?}");
    assert!(
        events[last..]
            .iter()
            .any(|event| matches!(event, Event::Balance(_))),
        "{events:?}"
    );
}

#[test]
fn a_cancelled_payment_mined_while_recovered_ends_the_recovery_in_the_same_refresh() {
    let (retrying, recovery, payment) = cancelled_and_recovered(None);
    assert_recovered(&retrying, &recovery);
    let mut events = retrying.sender.wallet.subscribe();

    retrying.mined_at(&payment, TIP + 1);
    retrying.at(TIP + 1);

    let ended = (&recovery, &payment);
    assert_ended_by_the_payment(&retrying, ended, Some("the payment was mined first"), true);
    let events = drained(&mut events);
    assert_eq!(news_in(&events), [RecoveryState::Failed]);
    assert_balances_after_recovery(&events, payment_change(&retrying, &payment).amount);
}

#[test]
fn a_cancelled_payment_mined_while_its_recovery_is_uncertain_ends_the_recovery() {
    let (retrying, recovery, payment) = cancelled_and_recovered(Some(MockFailure::Unreachable));
    assert_eq!(recovery.state, RecoveryState::Uncertain);
    retrying.node().stop_failing(PUSH);
    let pushes = retrying.pushes();
    let mut events = retrying.sender.wallet.subscribe();

    retrying.mined_at(&payment, TIP + 1);
    retrying.at(TIP + 1);

    assert_eq!(retrying.pushes(), pushes);
    assert_ended_by_the_payment(&retrying, (&recovery, &payment), None, true);
    let events = drained(&mut events);
    assert_eq!(news_in(&events).last(), Some(&RecoveryState::Failed));
    assert_balances_after_recovery(&events, payment_change(&retrying, &payment).amount);
}

#[test]
fn a_cancelled_payment_a_scan_finds_mined_while_recovered_ends_the_recovery() {
    let (retrying, recovery, payment) = cancelled_and_recovered(None);
    assert_recovered(&retrying, &recovery);
    let mut events = retrying.sender.wallet.subscribe();

    retrying.mined_at(&payment, TIP + 1);
    retrying
        .node()
        .update_chain(|chain| chain.tip.height = Height::new(TIP + 1));
    retrying
        .sender
        .harness
        .block_on(
            retrying
                .sender
                .wallet
                .scan(ScanOptions::update(Network::Floonet), &ScanCancel::new()),
        )
        .unwrap();

    let ended = (&recovery, &payment);
    assert_ended_by_the_payment(&retrying, ended, Some("the payment was mined first"), true);
    assert_eq!(news_in(&drained(&mut events)), [RecoveryState::Failed]);
}

#[test]
fn a_repair_scan_leaves_an_open_recovery_alone() {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    retrying.node().stop_failing(PUSH);
    let recovery = recover(&retrying).unwrap();
    assert_recovered(&retrying, &recovery);
    let before = stored(&retrying);

    let repair = ScanOptions {
        delete_unconfirmed: true,
        ..ScanOptions::update(Network::Floonet)
    };
    retrying
        .sender
        .harness
        .block_on(retrying.sender.wallet.scan(repair, &ScanCancel::new()))
        .unwrap();

    assert_eq!(stored(&retrying), before);
}

#[test]
fn each_change_of_a_recovery_raises_one_event() {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    retrying.node().stop_failing(PUSH);
    let count = retrying.sender.wallet.minimum_confirmations().unwrap();
    let mut events = retrying.sender.wallet.subscribe();

    recover(&retrying).unwrap();
    assert_eq!(
        recovery_news(&mut events, retrying.tx_id),
        [RecoveryState::Posted]
    );

    retrying.mined_at(&last_pushed(&retrying), TIP + 1);
    let mut news = Vec::new();
    for height in TIP + 1..=TIP + count + 1 {
        retrying.at(height);
        news.push((height, recovery_news(&mut events, retrying.tx_id)));
    }

    let expected: Vec<_> = (TIP + 1..=TIP + count + 1)
        .map(|height| {
            let states = if height == TIP + 1 {
                vec![RecoveryState::Confirming]
            } else if height == TIP + count {
                vec![RecoveryState::Done]
            } else {
                Vec::new()
            };
            (height, states)
        })
        .collect();
    assert_eq!(news, expected);
}

#[test]
fn an_unreachable_recovery_raises_one_event_and_one_more_once_it_is_pushed_again() {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    retrying.node().fail_every(PUSH, MockFailure::Unreachable);
    let mut events = retrying.sender.wallet.subscribe();

    let recovery = recover(&retrying).unwrap();

    assert_eq!(recovery.state, RecoveryState::Uncertain);
    assert_eq!(
        recovery_news(&mut events, retrying.tx_id),
        [RecoveryState::Uncertain]
    );

    retrying.node().stop_failing(PUSH);
    retrying.walk(TIP + 1..=TIP + 6);
    assert_eq!(recovery_news(&mut events, retrying.tx_id), []);
    recover(&retrying).unwrap();

    assert_eq!(stored_recovery(&retrying).state, RecoveryState::Posted);
    assert_eq!(
        recovery_news(&mut events, retrying.tx_id),
        [RecoveryState::Posted]
    );
}

#[test]
fn a_refused_recovery_of_a_cancelled_payment_gives_its_inputs_back_unspent() {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    retrying
        .sender
        .harness
        .block_on(retrying.sender.wallet.cancel(retrying.tx_id))
        .unwrap();
    retrying
        .node()
        .fail_every(PUSH, MockFailure::Internal(POOL_REFUSALS[2]));

    let recovery = recover(&retrying).unwrap();

    assert_eq!(recovery.state, RecoveryState::Failed);
    assert_eq!(stored_recovery(&retrying), recovery);
    assert_eq!(retrying.state(), TxState::Cancelled);
    let funding = funding(&retrying);
    assert_eq!(funding.status, OutputStatus::Unspent);
    assert_eq!(funding.tx, Some(retrying.tx_id));
}

#[test]
fn a_payment_whose_recovery_failed_can_be_recovered_again() {
    for cancelled in [false, true] {
        let retrying = Retrying::failing(MockFailure::PoolRefused);
        if cancelled {
            retrying
                .sender
                .harness
                .block_on(retrying.sender.wallet.cancel(retrying.tx_id))
                .unwrap();
        }
        retrying
            .node()
            .fail_every(PUSH, MockFailure::Internal(POOL_REFUSALS[2]));
        let first = recover(&retrying).unwrap();
        assert_eq!(first.state, RecoveryState::Failed, "cancelled: {cancelled}");
        retrying.node().stop_failing(PUSH);

        let second = recover(&retrying).unwrap();

        assert_recovered(&retrying, &second);
        assert_ne!(second.sent_tx, first.sent_tx, "cancelled: {cancelled}");
        assert_eq!(
            retrying.sender.read(|repos| repos.recoveries()),
            std::slice::from_ref(&second),
            "cancelled: {cancelled}"
        );
        for id in [first.sent_tx, first.received_tx] {
            assert_eq!(transaction(&retrying, id).entry.state, TxState::Cancelled);
        }
        let expected = if cancelled {
            TxState::Cancelled
        } else {
            TxState::Finalized
        };
        assert_eq!(retrying.state(), expected);
    }
}

#[test]
fn a_recovery_whose_inputs_another_wallet_spent_fails_and_the_payment_ends() {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    retrying.node().stop_failing(PUSH);
    let recovery = recover(&retrying).unwrap();
    assert_recovered(&retrying, &recovery);

    retrying.input_spent_elsewhere();
    retrying.node().fail_every(PUSH, MockFailure::PoolRefused);
    let pushed_at = retrying.walk(TIP + 1..=TIP + 10);

    assert!(pushed_at.is_empty(), "{pushed_at:?}");
    let ended = stored_recovery(&retrying);
    assert_eq!(ended.state, RecoveryState::Failed);
    for id in [recovery.sent_tx, recovery.received_tx] {
        assert_eq!(transaction(&retrying, id).entry.state, TxState::Cancelled);
    }
    assert_eq!(retrying.state(), TxState::Cancelled);
    assert_eq!(
        retrying.details().cancelled_reason,
        Some(CancelledReason::SpentElsewhere)
    );
    assert!(
        retrying
            .sender
            .read(|repos| repos.tx_marks(retrying.tx_id))
            .inputs_spent_elsewhere
    );
}

#[test]
fn a_cancelled_payment_recovered_to_the_count_stays_cancelled_as_recovered() {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    retrying
        .sender
        .harness
        .block_on(retrying.sender.wallet.cancel(retrying.tx_id))
        .unwrap();
    retrying.node().stop_failing(PUSH);
    let recovery = recover(&retrying).unwrap();
    assert_recovered(&retrying, &recovery);

    retrying.mined_at(&last_pushed(&retrying), TIP + 1);
    let count = retrying.sender.wallet.minimum_confirmations().unwrap();
    for height in TIP + 1..=TIP + count {
        retrying.at(height);
    }

    assert_eq!(stored_recovery(&retrying).state, RecoveryState::Done);
    assert_eq!(retrying.state(), TxState::Cancelled);
    assert_eq!(
        retrying.details().cancelled_reason,
        Some(CancelledReason::Recovered)
    );
    let funding = funding(&retrying);
    assert_eq!(funding.status, OutputStatus::Spent);
    assert_eq!(funding.tx, Some(recovery.sent_tx));
    let made = made(&retrying, &recovery);
    assert_eq!(made.status, OutputStatus::Unspent);
    assert_eq!(made.height, Height::new(TIP + 1));
}
