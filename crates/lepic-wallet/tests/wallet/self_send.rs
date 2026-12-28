// SPDX-License-Identifier: Apache-2.0
//! Sends to the wallet itself: a split into several outputs and a consolidation into one,
//! built, received and finalized in one store transaction and posted.

// Tests may unwrap, index and panic (docs/rules.md), including in helpers that clippy does not
// treat as test code.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use crate::send_support;
use crate::support;

use std::sync::Arc;

use jiff::SignedDuration;
use lepic_node::mock::{ChainOutput, MockFailure};
use lepic_node::{LocatedKernel, Propagation};
use lepic_primitives::amount::{Amount, Fee, Height};
use lepic_primitives::output::OutputFeatures;
use lepic_primitives::params::Network;
use lepic_primitives::tx::{Transaction, TransactionBody};
use lepic_store::OutputStatus::{self, Locked, Spent, Unconfirmed, Unspent};
use lepic_store::{AccountIndex, AccountRecord, TxDirection, TxId, TxState, WalletStore as _};
use lepic_wallet::WalletError;
use lepic_wallet::event::{Balance, Event, SelfSentTransaction, TransactionState};
use lepic_wallet::finalize::{FinalizeError, Posted};
use lepic_wallet::refresh::{RecoverOutcome, RefreshOutcome, UNFINALIZED_RECEIVE_BLOCKS};
use lepic_wallet::scan::{ConflictAction, ScanCancel, ScanOptions};
use lepic_wallet::selection::{
    SelectionError, SelectionOptions, SelfInputs, SelfOutputs, SelfSendRequest,
};
use lepic_wallet::self_send::{SELF, SelfSendError};
use lepic_wallet::send::SendError;
use send_support::{ACCOUNT, FUNDING, Sender, TIP, output};
use support::{MovableClock, fixed_time, some_proof};

use crate::signed_cutoff::unplaced;

fn options() -> SelectionOptions {
    SelectionOptions {
        minimum_confirmations: 1,
        ..SelectionOptions::new(ACCOUNT)
    }
}

fn split(outputs: usize) -> SelfOutputs {
    SelfOutputs::Count(outputs)
}

/// Every spendable output into `outputs`.
fn all(outputs: SelfOutputs) -> SelfSendRequest {
    SelfSendRequest {
        inputs: SelfInputs::All,
        outputs,
    }
}

/// For each way of choosing inputs with amounts asked for: the send takes what the estimate
/// said, pays the amounts and returns the rest less the fee as one more output.
#[test]
fn a_send_to_self_of_amounts_pays_them_for_the_estimated_fee() {
    let amounts = || SelfOutputs::Amounts(vec![Amount::new(FUNDING / 4), Amount::new(FUNDING / 8)]);
    let requests: [fn(&Sender, SelfOutputs) -> SelfSendRequest; 3] = [
        |_, outputs| all(outputs),
        |_, outputs| SelfSendRequest {
            inputs: SelfInputs::Smallest,
            outputs,
        },
        |sender, outputs| SelfSendRequest {
            inputs: SelfInputs::Named(vec![
                commitment_of(sender, FUNDING),
                commitment_of(sender, FUNDING / 2),
            ]),
            outputs,
        },
    ];
    for request in requests {
        let sender = Sender::new();
        sender.fund(1, FUNDING / 2);
        sender.fund(2, 3 * FUNDING);
        let request = request(&sender, amounts());
        let estimate = sender
            .harness
            .block_on(
                sender
                    .wallet
                    .estimate_send_to_self(options(), request.clone()),
            )
            .unwrap();

        let sent = sender
            .harness
            .block_on(
                sender
                    .wallet
                    .send_to_self(options(), request.clone(), Propagation::Fluff),
            )
            .unwrap();

        assert_eq!(sent.selection, estimate, "{request:?}");
        // The smallest output alone covers the amounts and the fee.
        let inputs = match request.inputs {
            SelfInputs::All => 3,
            SelfInputs::Smallest => 1,
            SelfInputs::Named(_) => 2,
        };
        assert_eq!(estimate.inputs.len(), inputs, "{request:?}");
        let total = estimate.total.value();
        assert_eq!(
            estimate.change,
            vec![
                Amount::new(FUNDING / 8),
                Amount::new(total - FUNDING / 4 - FUNDING / 8 - estimate.fee.value()),
            ]
        );
        let mut made: Vec<u64> = sender
            .outputs()
            .into_iter()
            .filter(|output| output.status == OutputStatus::Unconfirmed)
            .map(|output| output.amount.value())
            .collect();
        made.sort_unstable();
        let mut expected: Vec<u64> = std::iter::once(estimate.amount)
            .chain(estimate.change.iter().copied())
            .map(Amount::value)
            .collect();
        expected.sort_unstable();
        assert_eq!(made, expected, "{request:?}");
    }
}

#[test]
fn a_split_makes_outputs_of_nearly_equal_value_for_the_estimated_fee() {
    let sender = Sender::new();
    let estimate = sender
        .harness
        .block_on(
            sender
                .wallet
                .estimate_send_to_self(options(), all(split(4))),
        )
        .unwrap();

    let sent = sender
        .harness
        .block_on(
            sender
                .wallet
                .send_to_self(options(), all(split(4)), Propagation::Fluff),
        )
        .unwrap();

    assert_eq!(sent.selection, estimate);
    assert_eq!(estimate.change.len(), 3);
    let made: Vec<u64> = sender
        .outputs()
        .into_iter()
        .filter(|output| output.status == OutputStatus::Unconfirmed)
        .map(|output| output.amount.value())
        .collect();
    assert_eq!(made.len(), 4);
    assert_eq!(
        made.iter().sum::<u64>(),
        FUNDING - estimate.fee.value(),
        "everything but the fee comes back"
    );
    let (smallest, largest) = (made.iter().min().unwrap(), made.iter().max().unwrap());
    assert!(largest - smallest < 4, "equal parts, the remainder on one");
    let entries = sender.transactions();
    let outgoing = entries.iter().find(|tx| tx.id == sent.tx_id).unwrap();
    let incoming = entries
        .iter()
        .find(|tx| tx.id == sent.received_tx_id)
        .unwrap();
    assert_eq!(outgoing.entry.direction, TxDirection::Outgoing);
    assert_eq!(outgoing.entry.state, TxState::Posted);
    assert_eq!(incoming.entry.direction, TxDirection::Incoming);
    assert_eq!(incoming.entry.state, TxState::Received);
    for entry in [outgoing, incoming] {
        assert_eq!(entry.entry.transport.as_deref(), Some(SELF.as_str()));
        assert_eq!(entry.entry.slate_id, outgoing.entry.slate_id);
    }
    let pushed = sender.harness.node.pushed_transactions();
    assert_eq!(pushed.len(), 1);
    pushed[0].validate().unwrap();
    assert_eq!(pushed[0].outputs().len(), 4);
    assert!(!sender.has_sender_context(outgoing.entry.slate_id.unwrap()));
}

#[test]
fn a_self_send_reports_itself_and_never_a_received_payment() {
    let sender = Sender::new();
    let mut events = sender.wallet.subscribe();

    let sent = sender
        .harness
        .block_on(
            sender
                .wallet
                .send_to_self(options(), all(split(2)), Propagation::Fluff),
        )
        .unwrap();

    let mut self_sent = Vec::new();
    while let Ok(event) = events.try_recv() {
        match event {
            Event::Received(received) => panic!("reported as received: {received:?}"),
            Event::SelfSent(stored) => self_sent.push(stored),
            _ => {}
        }
    }
    assert_eq!(
        self_sent,
        vec![SelfSentTransaction {
            tx_id: sent.tx_id,
            received_tx_id: sent.received_tx_id,
            account: ACCOUNT,
            amount: sent.selection.amount,
        }]
    );
}

#[test]
fn each_entry_of_a_self_send_lists_the_outputs_it_made() {
    let sender = Sender::new();
    let sent = sender
        .harness
        .block_on(
            sender
                .wallet
                .send_to_self(options(), all(split(3)), Propagation::Fluff),
        )
        .unwrap();

    let made_by = |tx_id| {
        let mut made: Vec<_> = sender
            .outputs()
            .into_iter()
            .filter(|output| output.status == Unconfirmed && output.tx == Some(tx_id))
            .map(|output| output.id.commitment)
            .collect();
        made.sort_unstable_by_key(|commitment| *commitment.as_bytes());
        made
    };
    let listed = |tx_id| {
        let mut commits = sender
            .harness
            .block_on(sender.wallet.transaction_details(tx_id))
            .unwrap()
            .output_commits;
        commits.sort_unstable_by_key(|commitment| *commitment.as_bytes());
        commits
    };
    let (change, received) = (made_by(sent.tx_id), made_by(sent.received_tx_id));
    assert_eq!((change.len(), received.len()), (2, 1));
    assert_eq!(listed(sent.tx_id), change);
    assert_eq!(listed(sent.received_tx_id), received);
}

#[test]
fn a_consolidation_merges_every_spendable_output_into_one() {
    let sender = Sender::new();
    sender.fund(1, 2 * FUNDING);
    sender.fund(2, 3 * FUNDING);
    let estimate = sender
        .harness
        .block_on(
            sender
                .wallet
                .estimate_send_to_self(options(), all(SelfOutputs::Count(1))),
        )
        .unwrap();

    let sent = sender
        .harness
        .block_on(sender.wallet.send_to_self(
            options(),
            all(SelfOutputs::Count(1)),
            Propagation::Fluff,
        ))
        .unwrap();

    assert_eq!(sent.selection, estimate);
    assert_eq!(estimate.inputs.len(), 3);
    assert!(estimate.change.is_empty());
    let outputs = sender.outputs();
    let made: Vec<_> = outputs
        .iter()
        .filter(|output| output.status == OutputStatus::Unconfirmed)
        .collect();
    assert_eq!(made.len(), 1);
    assert_eq!(made[0].amount.value(), 6 * FUNDING - estimate.fee.value());
    assert_eq!(made[0].tx, Some(sent.received_tx_id));
    let locked = outputs
        .iter()
        .filter(|output| output.status == OutputStatus::Locked)
        .count();
    assert_eq!(locked, 3);
    sender.harness.node.pushed_transactions()[0]
        .validate()
        .unwrap();
}

/// A self-send made before the wallet confirmed the node's tip records its push at that tip,
/// so the next refresh at the same tip does not count it as ten blocks old and push it again.
#[test]
fn a_self_send_before_the_tip_is_confirmed_is_pushed_once() {
    let sender = Sender::new();
    sender.fund(1, 2 * FUNDING);
    let tip = TIP + 20;
    sender
        .harness
        .node
        .update_chain(|chain| chain.tip.height = Height::new(tip));

    sender
        .harness
        .block_on(sender.wallet.send_to_self(
            options(),
            all(SelfOutputs::Count(1)),
            Propagation::Fluff,
        ))
        .unwrap();
    let outcome = sender.harness.block_on(sender.wallet.refresh()).unwrap();

    assert!(
        matches!(outcome, RefreshOutcome::Refreshed(_)),
        "{outcome:?}"
    );
    assert_eq!(sender.harness.node.pushed_transactions().len(), 1);
}

#[test]
fn a_split_the_funds_cannot_pay_stores_nothing() {
    let sender = Sender::new();
    sender
        .store
        .write(|repos| {
            for output in repos.outputs(ACCOUNT, None)? {
                repos.delete_output(output.commitment())?;
            }
            Ok::<_, lepic_store::StoreError>(())
        })
        .unwrap();
    sender.fund(1, 3);
    let before = (sender.transactions(), sender.outputs());

    let error = sender
        .harness
        .block_on(
            sender
                .wallet
                .send_to_self(options(), all(split(2)), Propagation::Fluff),
        )
        .unwrap_err();

    assert!(
        matches!(
            error,
            SelfSendError::Send(SendError::Selection(SelectionError::NotEnoughFunds { .. }))
        ),
        "{error:?}"
    );
    assert_eq!((sender.transactions(), sender.outputs()), before);
    assert!(sender.harness.node.pushed_transactions().is_empty());
}

/// A self-send the node did not take: stored finalized, its inputs locked, its outputs
/// unconfirmed, with the funding output on the mock chain so a refresh keeps it. The node
/// stays unreachable for pushes, so a refresh does not post it either.
struct Failed {
    sender: Sender,
    clock: MovableClock,
    tx_id: TxId,
    received_tx_id: TxId,
    before: Balance,
}

impl Failed {
    fn split() -> Self {
        Self::shaped(split(2), &[Locked, Unconfirmed, Unconfirmed])
    }

    /// A consolidation of the funding with a second output: no change, so only the incoming
    /// entry holds an unconfirmed output.
    fn consolidation() -> Self {
        Self::shaped(SelfOutputs::Count(1), &[Locked, Locked, Unconfirmed])
    }

    fn shaped(shape: SelfOutputs, statuses: &[OutputStatus]) -> Self {
        Self::pushed(shape, statuses, MockFailure::PoolRefused)
    }

    /// A split whose push the node left unanswered: it may sit in the node's pool.
    fn unanswered() -> Self {
        Self::pushed(
            split(2),
            &[Locked, Unconfirmed, Unconfirmed],
            MockFailure::Unreachable,
        )
    }

    fn pushed(shape: SelfOutputs, statuses: &[OutputStatus], push: MockFailure) -> Self {
        let clock = MovableClock::starting_at(fixed_time());
        let sender = Sender::with_clock(Arc::new(clock.clone()));
        if shape == SelfOutputs::Count(1) {
            sender.fund(1, FUNDING);
        }
        let outputs = sender.outputs();
        sender.harness.node.update_chain(|chain| {
            for (position, output) in outputs.iter().enumerate() {
                crate::support::mine_output(
                    chain,
                    ChainOutput {
                        commitment: output.id.commitment,
                        features: output.id.features,
                        proof: some_proof(),
                        height: Height::new(1),
                        mmr_index: 1 + position as u64,
                        spent: false,
                    },
                );
            }
        });
        let before = sender.wallet.balance(ACCOUNT).unwrap();
        sender.harness.node.fail_every("push_transaction", push);

        let error = sender
            .harness
            .block_on(
                sender
                    .wallet
                    .send_to_self(options(), all(shape), Propagation::Fluff),
            )
            .unwrap_err();

        let SelfSendError::Finalize(FinalizeError::NotPosted { tx_id, .. }) = error else {
            panic!("{error:?}");
        };
        let entries = sender.transactions();
        let outgoing = entries.iter().find(|tx| tx.id == tx_id).unwrap();
        assert_eq!(outgoing.entry.state, TxState::Finalized);
        let received_tx_id = entries
            .iter()
            .find(|tx| tx.id != tx_id && tx.entry.slate_id == outgoing.entry.slate_id)
            .unwrap()
            .id;
        let failed = Self {
            sender,
            clock,
            tx_id,
            received_tx_id,
            before,
        };
        assert_eq!(failed.state(failed.received_tx_id), TxState::Received);
        assert_eq!(failed.statuses(), statuses);
        failed
    }

    fn state(&self, tx_id: TxId) -> TxState {
        self.sender
            .read(|repos| repos.transaction(tx_id))
            .unwrap()
            .state
    }

    /// The statuses of the stored outputs, funding first.
    fn statuses(&self) -> Vec<OutputStatus> {
        let mut outputs = self.sender.outputs();
        outputs.sort_by_key(|output| output.status != Locked && output.status != Unspent);
        outputs.into_iter().map(|output| output.status).collect()
    }

    /// Both entries ended `cancelled`, the inputs spendable again, the balance as before.
    fn assert_ended(&self) {
        assert_eq!(self.state(self.tx_id), TxState::Cancelled);
        assert_eq!(self.state(self.received_tx_id), TxState::Cancelled);
        assert!(self.statuses().iter().all(|status| *status == Unspent));
        let balance = self.sender.wallet.balance(ACCOUNT).unwrap();
        assert_eq!(balance.total, self.before.total);
        assert_eq!(balance.locked, Amount::ZERO);
    }

    /// The self-send as the wallet finalized it.
    fn final_transaction(&self) -> Transaction {
        let finished = self
            .sender
            .harness
            .block_on(self.sender.wallet.finished_payment(self.tx_id))
            .unwrap();
        let slate = send_support::legacy_codecs().decode(&finished).unwrap();
        Transaction::new(
            slate.offset().clone(),
            TransactionBody::new(
                slate.inputs().to_vec(),
                slate.outputs().to_vec(),
                vec![slate.kernel().unwrap()],
            ),
        )
    }

    /// The node's tip moves to `height` a day of blocks at a time, a day and an hour later by
    /// the clock, refreshing twice at each step: the first refresh after a jump holds the tip
    /// as pending, the second confirms it.
    fn chain_reaches(&self, height: u64) {
        let mut at = TIP;
        loop {
            at = (at + 1_440).min(height);
            self.clock.advance(SignedDuration::from_hours(25));
            self.sender
                .harness
                .node
                .update_chain(|chain| chain.tip.height = Height::new(at));
            for _ in 0..2 {
                let outcome = self
                    .sender
                    .harness
                    .block_on(self.sender.wallet.refresh())
                    .unwrap();
                assert!(
                    matches!(outcome, RefreshOutcome::Refreshed(_)),
                    "{outcome:?}"
                );
            }
            if at == height {
                return;
            }
        }
    }
}

/// The transactions the events report as cancelled, in id order.
fn cancelled_by_events(events: &mut tokio::sync::broadcast::Receiver<Event>) -> Vec<TxId> {
    let mut cancelled = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let Event::Transaction(TransactionState { tx_id, to, .. }) = event {
            assert_eq!(to, TxState::Cancelled);
            cancelled.push(tx_id);
        }
    }
    cancelled.sort();
    cancelled
}

#[test]
fn cancel_of_a_self_send_the_node_did_not_take_ends_both_entries() {
    let failed = Failed::split();
    let mut events = failed.sender.wallet.subscribe();

    failed
        .sender
        .harness
        .block_on(failed.sender.wallet.cancel(failed.tx_id))
        .unwrap();

    failed.assert_ended();
    let mut expected = vec![failed.tx_id, failed.received_tx_id];
    expected.sort();
    assert_eq!(cancelled_by_events(&mut events), expected);
}

#[test]
fn a_self_send_the_node_did_not_take_is_posted_again() {
    let failed = Failed::split();
    failed.sender.harness.node.stop_failing("push_transaction");

    let posted = failed
        .sender
        .harness
        .block_on(failed.sender.wallet.post(failed.tx_id, Propagation::Fluff))
        .unwrap();

    assert_eq!(posted, Posted::Accepted);
    assert_eq!(failed.state(failed.tx_id), TxState::Posted);
    assert_eq!(failed.state(failed.received_tx_id), TxState::Received);
    assert_eq!(failed.statuses(), vec![Locked, Unconfirmed, Unconfirmed]);
    assert_eq!(failed.sender.harness.node.pushed_transactions().len(), 1);
}

#[test]
fn a_refresh_keeps_both_entries_of_a_self_send_the_node_never_took() {
    let failed = Failed::split();
    // The first refresh records when the incoming entry was first seen.
    failed.chain_reaches(TIP);

    failed.chain_reaches(TIP + UNFINALIZED_RECEIVE_BLOCKS + 1);

    // The incoming entry's window passed, but the signed outgoing one can still be mined.
    assert_eq!(failed.state(failed.tx_id), TxState::Finalized);
    assert_eq!(failed.state(failed.received_tx_id), TxState::Received);
    assert_eq!(failed.statuses(), vec![Locked, Unconfirmed, Unconfirmed]);
}

/// Gives the entries of `failed` that `ids` names a cutoff of their own at `height`.
fn cut_off_at(failed: &Failed, ids: &[TxId], height: u64) {
    failed
        .sender
        .store
        .write(|repos| {
            for id in ids {
                let mut marks = repos.tx_marks(*id)?;
                marks.local_cutoff = Some(Height::new(height));
                repos.put_tx_marks(*id, &marks)?;
            }
            Ok::<_, lepic_store::StoreError>(())
        })
        .unwrap();
}

/// Names entries of a failed self-send.
type Named = fn(&Failed) -> Vec<TxId>;

/// Whichever entry's cutoff comes first, a signed self-send stays open in both entries, its
/// coin locked, until its recovery, paid from that coin alone, is mined.
#[test]
fn a_signed_self_send_stays_locked_in_both_entries_past_either_cutoff() {
    let cutoff = TIP + 20;
    let first: [Named; 3] = [
        |failed| vec![failed.tx_id],
        |failed| vec![failed.received_tx_id],
        |failed| vec![failed.tx_id, failed.received_tx_id],
    ];
    for ids in first {
        for failed in [Failed::split(), Failed::unanswered()] {
            cut_off_at(&failed, &ids(&failed), cutoff);
            let funding = unplaced(failed.sender.outputs());
            // Each step refreshes twice.
            for height in [cutoff, cutoff + 1] {
                failed.chain_reaches(height);
                assert_eq!(failed.state(failed.tx_id), TxState::Finalized);
                assert_eq!(failed.state(failed.received_tx_id), TxState::Received);
                assert_eq!(unplaced(failed.sender.outputs()), funding);
            }
            let wallet = &failed.sender.wallet;
            let harness = &failed.sender.harness;
            let again =
                harness.block_on(wallet.send_to_self(options(), all(split(2)), Propagation::Fluff));
            assert!(again.is_err(), "{again:?}");
            assert_eq!(unplaced(failed.sender.outputs()), funding);

            harness.node.stop_failing("push_transaction");
            let RecoverOutcome::Recovering(recovery) =
                harness.block_on(wallet.recover(failed.tx_id)).unwrap()
            else {
                panic!("not recovering");
            };
            let spend_back = harness.node.pushed_transactions().last().unwrap().clone();
            let signed = failed.final_transaction();
            assert_eq!(spend_back.inputs(), signed.inputs());
            mine(&failed, &spend_back, cutoff + 2);
            failed.chain_reaches(cutoff + 1 + wallet.minimum_confirmations().unwrap());

            assert_eq!(failed.state(failed.tx_id), TxState::Cancelled);
            assert_eq!(failed.state(failed.received_tx_id), TxState::Cancelled);
            harness.node.update_chain(|chain| {
                assert!(signed.inputs().iter().all(|input| {
                    chain
                        .outputs
                        .iter()
                        .any(|output| output.commitment == input.commitment && output.spent)
                }));
            });
            let balance = wallet.balance(ACCOUNT).unwrap();
            assert_eq!(balance.locked, Amount::ZERO);
            let outputs = failed.sender.outputs();
            let unspent: Vec<_> = outputs
                .iter()
                .filter(|output| output.status == Unspent)
                .collect();
            assert_eq!(unspent.len(), 1, "{outputs:?}");
            assert_eq!(unspent[0].tx, Some(recovery.received_tx));
        }
    }
}

/// A self-send stopped before its outgoing entry was finalized can be on no chain: both
/// entries end at the cutoff.
#[test]
fn an_unsigned_self_send_ends_in_both_entries_at_its_cutoff() {
    let failed = Failed::split();
    failed
        .sender
        .store
        .write(|repos| {
            let mut entry = repos.transaction(failed.tx_id)?.unwrap();
            entry.state = TxState::Sent;
            repos.update_transaction(failed.tx_id, &entry)
        })
        .unwrap();
    cut_off_at(&failed, &[failed.tx_id], TIP + 20);

    failed.chain_reaches(TIP + 20);

    for id in [failed.tx_id, failed.received_tx_id] {
        assert!(matches!(
            failed.state(id),
            TxState::Expired | TxState::Cancelled
        ));
    }
    assert!(failed.statuses().iter().all(|status| *status == Unspent));
    let balance = failed.sender.wallet.balance(ACCOUNT).unwrap();
    assert_eq!(balance.total, failed.before.total);
    assert_eq!(balance.locked, Amount::ZERO);
}

fn repair_scan(failed: &Failed) -> (u64, u64) {
    let summary = failed
        .sender
        .harness
        .block_on(failed.sender.wallet.scan(
            ScanOptions {
                delete_unconfirmed: true,
                ..ScanOptions::update(Network::Floonet)
            },
            &ScanCancel::new(),
        ))
        .unwrap();
    (summary.unlocked, summary.deleted)
}

#[test]
fn a_repair_scan_cancels_a_split_the_node_did_not_take_as_a_cancel_does() {
    let failed = Failed::split();

    assert_eq!(repair_scan(&failed), (1, 2));

    failed.assert_ended();
}

#[test]
fn a_repair_scan_cancels_a_consolidation_the_node_did_not_take_with_its_outgoing_entry() {
    let failed = Failed::consolidation();

    assert_eq!(repair_scan(&failed), (2, 1));

    failed.assert_ended();
}

#[test]
fn cancel_of_the_incoming_entry_of_a_self_send_ends_the_outgoing_one_too() {
    let failed = Failed::consolidation();

    failed
        .sender
        .harness
        .block_on(failed.sender.wallet.cancel(failed.received_tx_id))
        .unwrap();

    failed.assert_ended();
}

#[test]
fn a_self_send_given_out_is_cancelled_by_neither_entry() {
    let failed = Failed::split();
    let wallet = &failed.sender.wallet;
    let harness = &failed.sender.harness;
    harness
        .block_on(wallet.finished_payment(failed.tx_id))
        .unwrap();

    for entry in [failed.tx_id, failed.received_tx_id] {
        let error = harness.block_on(wallet.cancel(entry)).unwrap_err();
        assert!(
            matches!(error, WalletError::NeedsSpendBack(id) if id == failed.tx_id),
            "{error:?}"
        );
    }
}

/// A self-send whose push went unanswered may sit in the node's pool, so neither entry is
/// cancelled: both answer `NeedsSpendBack` naming the outgoing entry. The spend back, asked
/// of the incoming entry, takes the outgoing entry's input and, once mined, ends both entries.
#[test]
fn a_self_send_pushed_unanswered_is_spent_back_and_neither_entry_is_cancelled() {
    let failed = Failed::unanswered();
    let wallet = &failed.sender.wallet;
    let harness = &failed.sender.harness;
    // Past the stem window, where the node may still hold the push unlisted.
    let tip = TIP + 11;
    failed.clock.advance(SignedDuration::from_mins(6));
    harness
        .node
        .update_chain(|chain| chain.tip.height = Height::new(tip));

    let sent = harness.block_on(wallet.cancel(failed.tx_id)).unwrap_err();
    assert!(
        matches!(sent, WalletError::NeedsSpendBack(id) if id == failed.tx_id),
        "{sent:?}"
    );
    let received = harness
        .block_on(wallet.cancel(failed.received_tx_id))
        .unwrap_err();
    assert!(
        matches!(received, WalletError::NeedsSpendBack(id) if id == failed.tx_id),
        "{received:?}"
    );
    assert_eq!(failed.state(failed.tx_id), TxState::Finalized);
    assert_eq!(failed.state(failed.received_tx_id), TxState::Received);
    let details = harness
        .block_on(wallet.transaction_details(failed.tx_id))
        .unwrap();
    assert!(details.recoverable);
    // Both entries tell a caller that a cancel refuses them.
    assert!(details.needs_spend_back);
    let partner = harness
        .block_on(wallet.transaction_details(failed.received_tx_id))
        .unwrap();
    assert!(partner.needs_spend_back);
    // A recovery of either entry spends the outgoing one back.
    assert!(partner.recoverable);

    harness.node.stop_failing("push_transaction");
    let RecoverOutcome::Recovering(recovery) = harness
        .block_on(wallet.recover(failed.received_tx_id))
        .unwrap()
    else {
        panic!("not recovering");
    };
    assert_eq!(recovery.tx_id, failed.tx_id);
    let spend_back = harness.node.pushed_transactions().last().unwrap().clone();
    mine(&failed, &spend_back, tip + 1);
    let count = wallet.minimum_confirmations().unwrap();
    failed.chain_reaches(tip + count);

    assert_eq!(failed.state(failed.tx_id), TxState::Cancelled);
    assert_eq!(failed.state(failed.received_tx_id), TxState::Cancelled);
    for id in [recovery.sent_tx, recovery.received_tx] {
        assert_eq!(failed.state(id), TxState::Confirmed);
    }
    let outputs = failed.sender.outputs();
    let unspent: Vec<_> = outputs
        .iter()
        .filter(|output| output.status == Unspent)
        .collect();
    assert_eq!(unspent.len(), 1, "{outputs:?}");
    assert_eq!(unspent[0].tx, Some(recovery.received_tx));
    let balance = wallet.balance(ACCOUNT).unwrap();
    assert_eq!(balance.total, unspent[0].amount);
    assert_eq!(balance.locked, Amount::ZERO);
}

#[test]
fn a_self_send_mined_after_a_reorg_took_its_finished_recovery_is_confirmed_in_both_entries() {
    let failed = Failed::unanswered();
    let wallet = &failed.sender.wallet;
    let harness = &failed.sender.harness;
    // Past the stem window, where the node may still hold the push unlisted.
    let tip = TIP + 11;
    failed.clock.advance(SignedDuration::from_mins(6));
    harness
        .node
        .update_chain(|chain| chain.tip.height = Height::new(tip));
    let split = failed.final_transaction();
    harness.node.stop_failing("push_transaction");
    let RecoverOutcome::Recovering(recovery) =
        harness.block_on(wallet.recover(failed.tx_id)).unwrap()
    else {
        panic!("not recovering");
    };
    let spend_back = harness.node.pushed_transactions().last().unwrap().clone();
    mine(&failed, &spend_back, tip + 1);
    let count = wallet.minimum_confirmations().unwrap();
    failed.chain_reaches(tip + count);
    assert_eq!(failed.state(failed.tx_id), TxState::Cancelled);
    assert_eq!(failed.state(failed.received_tx_id), TxState::Cancelled);

    take_off_chain(&failed, &spend_back);
    mine(&failed, &split, tip + count + 1);
    failed.chain_reaches(tip + count + 2);

    assert_eq!(failed.state(failed.tx_id), TxState::Confirmed);
    assert_eq!(failed.state(failed.received_tx_id), TxState::Confirmed);
    for id in [recovery.sent_tx, recovery.received_tx] {
        assert_eq!(failed.state(id), TxState::Cancelled);
    }
    let outputs = failed.sender.outputs();
    let unspent: Vec<_> = outputs
        .iter()
        .filter(|output| output.status == Unspent)
        .collect();
    assert_eq!(unspent.len(), 2, "{outputs:?}");
    assert_eq!(outputs.len(), 3, "{outputs:?}");
    let balance = wallet.balance(ACCOUNT).unwrap();
    assert_eq!(
        balance.total.value(),
        unspent
            .iter()
            .map(|output| output.amount.value())
            .sum::<u64>()
    );
    assert_eq!(balance.locked, Amount::ZERO);
}

/// A consolidation adds no change: the only coin a scan finds of it belongs to its incoming
/// entry, so the scan confirms that one alone. The next refresh looks up the outgoing entry's
/// kernel, confirms it too and ends the finished recovery.
#[test]
fn one_refresh_settles_a_consolidation_mined_after_a_reorg_took_its_finished_recovery() {
    let failed = Failed::consolidation();
    let wallet = &failed.sender.wallet;
    let harness = &failed.sender.harness;
    let merge = failed.final_transaction();
    harness.node.stop_failing("push_transaction");
    let RecoverOutcome::Recovering(recovery) =
        harness.block_on(wallet.recover(failed.tx_id)).unwrap()
    else {
        panic!("not recovering");
    };
    let spend_back = harness.node.pushed_transactions().last().unwrap().clone();
    mine(&failed, &spend_back, TIP + 1);
    let count = wallet.minimum_confirmations().unwrap();
    failed.chain_reaches(TIP + count);
    assert_eq!(failed.state(failed.tx_id), TxState::Cancelled);
    let entries = failed.sender.transactions().len();
    let mined = TIP + count + 1;
    take_off_chain(&failed, &spend_back);
    mine(&failed, &merge, mined);
    harness
        .node
        .update_chain(|chain| chain.tip.height = Height::new(mined));
    let unspent = || -> Vec<_> {
        let outputs = failed.sender.outputs().into_iter();
        outputs.filter(|output| output.status == Unspent).collect()
    };
    let stored = || {
        (
            failed.sender.transactions(),
            failed.sender.outputs(),
            failed.sender.read(|repos| repos.recoveries()),
        )
    };

    harness
        .block_on(wallet.scan(ScanOptions::update(Network::Floonet), &ScanCancel::new()))
        .unwrap();
    // Until the refresh, the coins of the merge and of its recovery are both counted.
    assert_eq!(unspent().len(), 2);
    assert_eq!(failed.state(failed.received_tx_id), TxState::Confirmed);
    assert_eq!(failed.state(failed.tx_id), TxState::Cancelled);
    harness.block_on(wallet.refresh()).unwrap();

    for id in [failed.tx_id, failed.received_tx_id] {
        assert_eq!(failed.state(id), TxState::Confirmed);
    }
    for id in [recovery.sent_tx, recovery.received_tx] {
        assert_eq!(failed.state(id), TxState::Cancelled);
    }
    let coins = unspent();
    assert_eq!(coins.len(), 1, "{coins:?}");
    assert_eq!(coins[0].tx, Some(failed.received_tx_id));
    let balance = wallet.balance(ACCOUNT).unwrap();
    assert_eq!(balance.total, coins[0].amount);
    assert_eq!(balance.locked, Amount::ZERO);
    for output in failed.sender.outputs() {
        assert!(
            output.status == Unspent || (output.status == Spent && output.tx == Some(failed.tx_id)),
            "{output:?}"
        );
    }
    let settled = stored();
    assert_eq!(settled.0.len(), entries);
    assert!(settled.2.iter().all(|recovery| !recovery.state.is_open()));

    harness.block_on(wallet.refresh()).unwrap();
    assert_eq!(stored(), settled);
    for height in mined + 1..=mined + 15 {
        failed.chain_reaches(height);
    }
    assert_eq!(stored(), settled);
}

/// A repair scan ends a pushed self-send once: it spends the outgoing entry back and lists the
/// incoming entry by what that did to both.
#[test]
fn a_repair_scan_lists_both_entries_of_a_pushed_self_send_by_its_one_spend_back() {
    let failed = Failed::unanswered();
    let harness = &failed.sender.harness;
    // Past the stem window, where the node may still hold the push unlisted.
    failed.clock.advance(SignedDuration::from_mins(6));
    harness
        .node
        .update_chain(|chain| chain.tip.height = Height::new(TIP + 11));
    // The node takes the spend back.
    harness.node.stop_failing("push_transaction");

    let options = ScanOptions {
        delete_unconfirmed: true,
        ..ScanOptions::restore(Network::Floonet)
    };
    let (_, report) = harness
        .block_on(
            failed
                .sender
                .wallet
                .scan_with_report(options, &ScanCancel::new()),
        )
        .unwrap();
    let report = report.expect("a full scan reports");

    let action = |tx_id| {
        report
            .conflicts
            .iter()
            .find(|conflict| conflict.tx_id == tx_id)
            .unwrap_or_else(|| panic!("{tx_id} not listed: {report:#?}"))
            .action
    };
    let spending_back = ConflictAction::SpendingBack(lepic_store::RecoveryState::Posted);
    assert_eq!(action(failed.tx_id), spending_back, "{report:#?}");
    assert_eq!(action(failed.received_tx_id), spending_back, "{report:#?}");
    let recovering = failed
        .sender
        .harness
        .block_on(failed.sender.wallet.transaction_details(failed.tx_id))
        .unwrap();
    assert!(recovering.recovery.is_some(), "{recovering:?}");
}

/// The block that held `transaction` is replaced by one that does not: its kernel and outputs
/// leave the chain and its inputs are unspent again.
fn take_off_chain(failed: &Failed, transaction: &Transaction) {
    let excess = transaction.kernels()[0].excess;
    failed.sender.harness.node.update_chain(|chain| {
        chain
            .kernels
            .retain(|kernel| kernel.kernel.excess != excess);
        chain.outputs.retain(|output| {
            !transaction
                .outputs()
                .iter()
                .any(|made| made.commitment == output.commitment)
        });
        for output in &mut chain.outputs {
            if transaction
                .inputs()
                .iter()
                .any(|input| input.commitment == output.commitment)
            {
                output.spent = false;
            }
        }
    });
}

/// A miner includes `transaction` at `height`: its inputs are spent and its outputs and
/// kernel are on chain.
fn mine(failed: &Failed, transaction: &Transaction, height: u64) {
    failed.sender.harness.node.update_chain(|chain| {
        chain.pool.clear();
        for output in &mut chain.outputs {
            if transaction
                .inputs()
                .iter()
                .any(|input| input.commitment == output.commitment)
            {
                output.spent = true;
            }
        }
        for (position, output) in transaction.outputs().iter().enumerate() {
            crate::support::mine_output(
                chain,
                ChainOutput {
                    commitment: output.commitment,
                    features: output.features,
                    proof: output.proof.clone(),
                    height: Height::new(height),
                    mmr_index: 100 + position as u64,
                    spent: false,
                },
            );
        }
        chain.kernels.push(LocatedKernel {
            kernel: transaction.kernels()[0],
            height: Height::new(height),
            mmr_index: 100,
        });
    });
}

#[test]
fn the_incoming_entry_of_a_posted_self_send_names_the_outgoing_one_to_spend_back() {
    let failed = Failed::split();
    failed.sender.harness.node.stop_failing("push_transaction");
    failed
        .sender
        .harness
        .block_on(failed.sender.wallet.post(failed.tx_id, Propagation::Fluff))
        .unwrap();

    let error = failed
        .sender
        .harness
        .block_on(failed.sender.wallet.cancel(failed.received_tx_id))
        .unwrap_err();

    assert!(
        matches!(error, WalletError::NeedsSpendBack(id) if id == failed.tx_id),
        "{error:?}"
    );
    assert_eq!(failed.state(failed.tx_id), TxState::Posted);
    assert_eq!(failed.state(failed.received_tx_id), TxState::Received);
    assert_eq!(failed.statuses(), vec![Locked, Unconfirmed, Unconfirmed]);
}

fn commitment_of(sender: &Sender, value: u64) -> lepic_crypto::Commitment {
    sender
        .outputs()
        .into_iter()
        .find(|output| output.amount.value() == value && output.status == Unspent)
        .unwrap()
        .id
        .commitment
}

fn spend_named(
    sender: &Sender,
    commitments: Vec<lepic_crypto::Commitment>,
) -> Result<lepic_wallet::self_send::SelfSent, SelfSendError> {
    spend_named_into(sender, commitments, SelfOutputs::Count(1))
}

fn spend_named_into(
    sender: &Sender,
    commitments: Vec<lepic_crypto::Commitment>,
    shape: SelfOutputs,
) -> Result<lepic_wallet::self_send::SelfSent, SelfSendError> {
    sender.harness.block_on(sender.wallet.send_to_self(
        options(),
        SelfSendRequest {
            inputs: SelfInputs::Named(commitments),
            outputs: shape,
        },
        Propagation::Fluff,
    ))
}

/// Names the sender's starting output and `count - 1` more, funded at `FUNDING + child`.
fn fund_and_name(sender: &Sender, count: u32) -> Vec<lepic_crypto::Commitment> {
    let mut named = vec![commitment_of(sender, FUNDING)];
    for child in 1..count {
        let value = FUNDING + u64::from(child);
        sender.fund(child, value);
        named.push(commitment_of(sender, value));
    }
    named
}

#[test]
fn spending_named_outputs_into_as_many_outputs_keeps_the_number_of_coins() {
    let base_fee = Network::Floonet.params().default_base_fee().value();
    for coins in [1_u32, 3, 8] {
        let sender = Sender::new();
        let named = fund_and_name(&sender, coins);
        let shape = if coins == 1 {
            SelfOutputs::Count(1)
        } else {
            split(coins as usize)
        };

        let sent = spend_named_into(&sender, named, shape).unwrap();

        let count = u64::from(coins);
        // Weight 4 per output and one kernel, less one per input.
        assert_eq!(
            sent.selection.fee.value(),
            (4 * count + 1 - count) * base_fee
        );
        let total: u64 = (0..coins).map(|child| FUNDING + u64::from(child)).sum();
        assert_eq!(sent.selection.total.value(), total);
        let left = total - sent.selection.fee.value();
        let made: Vec<u64> = sender
            .outputs()
            .iter()
            .filter(|output| output.status == Unconfirmed)
            .map(|output| output.amount.value())
            .collect();
        assert_eq!(made.len(), coins as usize);
        assert_eq!(made.iter().sum::<u64>(), left);
        // Nearly equal: each is the share, and one of them also takes the remainder.
        let share = left / count;
        assert!(
            made.iter()
                .all(|value| *value == share || *value == share + left % count)
        );
        let pushed = sender.harness.node.pushed_transactions();
        pushed[0].validate().unwrap();
        assert_eq!(pushed[0].inputs().len(), coins as usize);
        assert_eq!(pushed[0].outputs().len(), coins as usize);
    }
}

#[test]
fn spending_named_outputs_into_fewer_outputs_than_coins_splits_the_same_way() {
    let sender = Sender::new();
    let named = fund_and_name(&sender, 3);

    let sent = spend_named_into(&sender, named, split(2)).unwrap();

    assert_eq!(sent.selection.inputs.len(), 3);
    assert_eq!(sent.selection.change.len(), 1);
}

#[test]
fn spending_named_outputs_into_more_outputs_than_the_fee_leaves_stores_nothing() {
    let sender = Sender::new();
    let base_fee = Network::Floonet.params().default_base_fee().value();
    // One coin into 10 pays (4 * 10 + 1 - 1) base fees, so nine base units over the fee cannot
    // give each output one.
    let value = 40 * base_fee + 9;
    sender.fund(1, value);
    let small = commitment_of(&sender, value);
    let before = (sender.transactions(), sender.outputs());

    let error = spend_named_into(&sender, vec![small], split(10)).unwrap_err();

    assert!(
        matches!(
            error,
            SelfSendError::Send(SendError::Selection(SelectionError::NotEnoughFunds { .. }))
        ),
        "{error:?}"
    );
    assert_eq!((sender.transactions(), sender.outputs()), before);
    assert!(sender.harness.node.pushed_transactions().is_empty());
}

#[test]
fn spending_named_outputs_spends_exactly_those_into_one_output() {
    let sender = Sender::new();
    sender.fund(1, 2 * FUNDING);
    sender.fund(2, 3 * FUNDING);
    let funding = commitment_of(&sender, FUNDING);
    let named = vec![
        commitment_of(&sender, 3 * FUNDING),
        commitment_of(&sender, 2 * FUNDING),
    ];

    let sent = spend_named(&sender, named.clone()).unwrap();

    let spent: Vec<_> = sent
        .selection
        .inputs
        .iter()
        .map(|input| input.id.commitment)
        .collect();
    // In increasing value, the order the transaction adds them in.
    assert_eq!(spent, vec![named[1], named[0]]);
    assert!(sent.selection.change.is_empty());
    let outputs = sender.outputs();
    let status_of = |commitment: &lepic_crypto::Commitment| {
        outputs
            .iter()
            .find(|output| output.id.commitment == *commitment)
            .unwrap()
            .status
    };
    assert_eq!(status_of(&named[0]), Locked);
    assert_eq!(status_of(&named[1]), Locked);
    assert_eq!(status_of(&funding), Unspent, "nothing else is locked");
    let made: Vec<_> = outputs
        .iter()
        .filter(|output| output.status == Unconfirmed)
        .collect();
    assert_eq!(made.len(), 1);
    assert_eq!(
        made[0].amount.value(),
        5 * FUNDING - sent.selection.fee.value()
    );
    assert_eq!(made[0].tx, Some(sent.received_tx_id));
    let pushed = sender.harness.node.pushed_transactions();
    assert_eq!(pushed.len(), 1);
    pushed[0].validate().unwrap();
    assert_eq!(pushed[0].inputs().len(), 2);
    assert_eq!(pushed[0].outputs().len(), 1);
}

#[test]
fn spending_one_named_output_is_allowed() {
    let sender = Sender::new();
    let funding = commitment_of(&sender, FUNDING);

    let sent = spend_named(&sender, vec![funding]).unwrap();

    assert_eq!(sent.selection.inputs.len(), 1);
    assert_eq!(
        sent.selection.amount.value(),
        FUNDING - sent.selection.fee.value()
    );
}

#[test]
fn spending_named_outputs_refuses_what_cannot_be_spent_and_stores_nothing() {
    let sender = Sender::new();
    sender.fund(1, 2 * FUNDING);
    sender.fund(2, 3);
    let funding = commitment_of(&sender, FUNDING);
    let second = commitment_of(&sender, 2 * FUNDING);
    let dust = commitment_of(&sender, 3);
    // An output that is not in the store any more.
    sender.fund(3, 4 * FUNDING);
    let gone = commitment_of(&sender, 4 * FUNDING);
    let record = sender
        .outputs()
        .into_iter()
        .find(|output| output.id.commitment == gone)
        .unwrap();
    sender
        .store
        .write(|repos| repos.delete_output(record.commitment()))
        .unwrap();
    let before = (sender.transactions(), sender.outputs());

    let cases = [
        (Vec::new(), "none"),
        (vec![gone], "unknown"),
        (vec![funding, funding], "twice"),
        (vec![dust], "dust"),
    ];
    let errors: Vec<_> = cases
        .into_iter()
        .map(|(named, case)| (spend_named(&sender, named).unwrap_err(), case))
        .collect();

    let selection = |error: &SelfSendError| match error {
        SelfSendError::Send(SendError::Selection(selection)) => *selection,
        other => panic!("{other:?}"),
    };
    assert_eq!(selection(&errors[0].0), SelectionError::NoOutputsNamed);
    assert_eq!(
        selection(&errors[1].0),
        SelectionError::NamedOutputUnavailable { position: 0 }
    );
    assert_eq!(
        selection(&errors[2].0),
        SelectionError::NamedOutputUnavailable { position: 1 }
    );
    assert!(
        matches!(
            selection(&errors[3].0),
            SelectionError::NotEnoughFunds { .. }
        ),
        "{:?}",
        errors[3]
    );
    assert_eq!((sender.transactions(), sender.outputs()), before);
    assert!(sender.harness.node.pushed_transactions().is_empty());

    // A locked output, an input of a send in progress, is not spendable either.
    let mut record = sender
        .outputs()
        .into_iter()
        .find(|output| output.id.commitment == second)
        .unwrap();
    record.status = Locked;
    sender
        .store
        .write(|repos| repos.put_output(&record))
        .unwrap();
    let error = spend_named(&sender, vec![funding, second]).unwrap_err();
    assert_eq!(
        selection(&error),
        SelectionError::NamedOutputUnavailable { position: 1 }
    );
}

#[test]
fn spending_named_outputs_refuses_young_unconfirmed_and_other_account_outputs() {
    let sender = Sender::new();
    // One confirmation at the tip.
    let mut young = output(&sender.keychain, 1, 2 * FUNDING, OutputFeatures::Plain);
    young.height = Height::new(TIP);
    let mut unconfirmed = output(&sender.keychain, 2, 3 * FUNDING, OutputFeatures::Plain);
    unconfirmed.status = Unconfirmed;
    let mut elsewhere = output(&sender.keychain, 3, 4 * FUNDING, OutputFeatures::Plain);
    elsewhere.account = AccountIndex(1);
    sender
        .store
        .write(|repos| {
            repos.put_account(&AccountRecord {
                index: AccountIndex(1),
                label: "other".to_owned(),
                next_child: 0,
            })?;
            repos.put_output(&young)?;
            repos.put_output(&unconfirmed)?;
            repos.put_output(&elsewhere)
        })
        .unwrap();
    support::put_on_chain(&sender.harness.node, &young.id, young.height);
    let funding = commitment_of(&sender, FUNDING);
    let before = (sender.transactions(), sender.outputs());
    let spend = |minimum_confirmations, named: lepic_crypto::Commitment| {
        let options = SelectionOptions {
            minimum_confirmations,
            ..SelectionOptions::new(ACCOUNT)
        };
        sender
            .harness
            .block_on(sender.wallet.send_to_self(
                options,
                SelfSendRequest {
                    inputs: SelfInputs::Named(vec![funding, named]),
                    outputs: SelfOutputs::Count(1),
                },
                Propagation::Fluff,
            ))
            .unwrap_err()
    };

    let cases = [
        (spend(2, young.id.commitment), "below the minimum"),
        // Not even when unconfirmed outputs would count.
        (spend(0, unconfirmed.id.commitment), "unconfirmed"),
        (spend(1, elsewhere.id.commitment), "another account"),
    ];

    for (error, case) in cases {
        assert!(
            matches!(
                error,
                SelfSendError::Send(SendError::Selection(
                    SelectionError::NamedOutputUnavailable { position: 1 }
                ))
            ),
            "{case}: {error:?}"
        );
    }
    assert_eq!((sender.transactions(), sender.outputs()), before);
    assert!(sender.harness.node.pushed_transactions().is_empty());
    // The young output is spendable once the minimum is met.
    assert!(
        spend_named(&sender, vec![young.id.commitment])
            .unwrap()
            .selection
            .inputs
            .iter()
            .any(|input| input.id.commitment == young.id.commitment)
    );
}

/// The value of each output the selection spends, in the order it spends them.
fn input_values(selection: &lepic_wallet::selection::Selection) -> Vec<u64> {
    selection
        .inputs
        .iter()
        .map(|input| input.amount.value())
        .collect()
}

#[test]
fn a_consolidation_spends_at_most_the_input_limit_taking_the_smallest() {
    let sender = Sender::new();
    for child in 1..5 {
        sender.fund(child, u64::from(child + 1) * FUNDING);
    }
    let options = SelectionOptions {
        max_outputs: std::num::NonZeroUsize::new(3).unwrap(),
        ..options()
    };
    let estimate = sender
        .harness
        .block_on(
            sender
                .wallet
                .estimate_send_to_self(options.clone(), all(SelfOutputs::Count(1))),
        )
        .unwrap();

    let sent = sender
        .harness
        .block_on(sender.wallet.send_to_self(
            options,
            all(SelfOutputs::Count(1)),
            Propagation::Fluff,
        ))
        .unwrap();

    assert_eq!(sent.selection, estimate);
    assert_eq!(
        input_values(&estimate),
        vec![FUNDING, 2 * FUNDING, 3 * FUNDING]
    );
    let mut left: Vec<u64> = sender
        .outputs()
        .into_iter()
        .filter(|output| output.status == Unspent)
        .map(|output| output.amount.value())
        .collect();
    left.sort_unstable();
    assert_eq!(left, vec![4 * FUNDING, 5 * FUNDING]);
}

#[test]
fn a_consolidation_leaves_locked_outputs_and_immature_coinbase_untouched() {
    let sender = Sender::new();
    sender.fund(1, 2 * FUNDING);
    let mut locked = output(&sender.keychain, 2, 3 * FUNDING, OutputFeatures::Plain);
    locked.status = Locked;
    let mut immature = output(&sender.keychain, 3, 4 * FUNDING, OutputFeatures::Coinbase);
    immature.lock_height = Height::new(TIP + 1);
    sender
        .store
        .write(|repos| {
            repos.put_output(&locked)?;
            repos.put_output(&immature)
        })
        .unwrap();

    let sent = sender
        .harness
        .block_on(sender.wallet.send_to_self(
            options(),
            all(SelfOutputs::Count(1)),
            Propagation::Fluff,
        ))
        .unwrap();

    assert_eq!(input_values(&sent.selection), vec![FUNDING, 2 * FUNDING]);
    let outputs = sender.outputs();
    let stored = |commitment| {
        outputs
            .iter()
            .find(|output| output.id.commitment == commitment)
            .unwrap()
    };
    assert_eq!(*stored(locked.id.commitment), locked);
    assert_eq!(*stored(immature.id.commitment), immature);

    // Named, the immature coinbase is refused.
    let funding_left = output(&sender.keychain, 4, 5 * FUNDING, OutputFeatures::Plain);
    sender
        .store
        .write(|repos| repos.put_output(&funding_left))
        .unwrap();
    let error = spend_named(
        &sender,
        vec![funding_left.id.commitment, immature.id.commitment],
    )
    .unwrap_err();
    assert!(
        matches!(
            error,
            SelfSendError::Send(SendError::Selection(
                SelectionError::NamedOutputUnavailable { position: 1 }
            ))
        ),
        "{error:?}"
    );
}

#[test]
fn a_consolidation_estimate_stores_and_locks_nothing_and_charges_the_fee_of_the_send() {
    let sender = Sender::new();
    sender.fund(1, 2 * FUNDING);
    sender.fund(2, 3 * FUNDING);
    let named = vec![
        commitment_of(&sender, FUNDING),
        commitment_of(&sender, 3 * FUNDING),
    ];
    let requests = [
        all(SelfOutputs::Count(1)),
        all(SelfOutputs::Count(2)),
        SelfSendRequest {
            inputs: SelfInputs::Named(named),
            outputs: SelfOutputs::Count(1),
        },
    ];
    for request in requests {
        let before = (sender.transactions(), sender.outputs(), sender.next_child());
        let estimate = sender
            .harness
            .block_on(
                sender
                    .wallet
                    .estimate_send_to_self(options(), request.clone()),
            )
            .unwrap();
        assert_eq!(
            (sender.transactions(), sender.outputs(), sender.next_child()),
            before,
            "{request:?}"
        );
        assert!(sender.harness.node.pushed_transactions().is_empty());
        assert!(estimate.fee.value() > 0, "{request:?}");
    }

    let estimate = sender
        .harness
        .block_on(
            sender
                .wallet
                .estimate_send_to_self(options(), all(SelfOutputs::Count(2))),
        )
        .unwrap();
    let sent = sender
        .harness
        .block_on(sender.wallet.send_to_self(
            options(),
            all(SelfOutputs::Count(2)),
            Propagation::Fluff,
        ))
        .unwrap();
    assert_eq!(sent.selection.fee, estimate.fee);
    assert_eq!(sent.selection, estimate);
}

#[test]
fn a_self_send_never_pays_more_than_its_maximum_fee() {
    let sender = Sender::new();
    let request = || all(SelfOutputs::Count(3));
    let estimate = sender
        .harness
        .block_on(sender.wallet.estimate_send_to_self(options(), request()))
        .unwrap();
    let send = |max_fee| {
        sender.harness.block_on(sender.wallet.send_to_self_as(
            options(),
            request(),
            Propagation::Fluff,
            None,
            Some(max_fee),
        ))
    };
    let before = sender.outputs();
    let below = Fee::new(estimate.fee.value() - 1);

    let error = send(below).unwrap_err();

    assert!(
        matches!(
            error,
            SelfSendError::Send(SendError::FeeAboveMaximum { fee, max_fee })
                if fee == estimate.fee && max_fee == below
        ),
        "{error:?}"
    );
    assert!(sender.transactions().is_empty());
    assert_eq!(sender.outputs(), before);
    assert!(sender.harness.node.pushed_transactions().is_empty());
    assert_eq!(send(estimate.fee).unwrap().selection.fee, estimate.fee);
}

#[test]
fn a_self_send_under_a_slate_id_already_stored_is_refused_and_stores_nothing() {
    let sender = Sender::new();
    sender.fund(1, 2 * FUNDING);
    sender.fund(2, 3 * FUNDING);
    let slate_id = lepic_slate::model::SlateId::from_random_bytes([7; 16]);
    let send = |request| {
        sender.harness.block_on(sender.wallet.send_to_self_as(
            options(),
            request,
            Propagation::Fluff,
            Some(slate_id),
            None,
        ))
    };
    let sent = send(all(SelfOutputs::Count(2))).unwrap();
    let stored = sender
        .transactions()
        .into_iter()
        .find(|tx| tx.id == sent.tx_id)
        .unwrap();
    assert_eq!(stored.entry.slate_id, Some(send_support::uuid(slate_id)));
    let before = (sender.transactions(), sender.outputs());

    let error = send(all(SelfOutputs::Count(1))).unwrap_err();

    assert!(
        matches!(
            error,
            SelfSendError::Send(SendError::SlateIdTaken { slate_id: taken, sent: Some(tx) })
                if taken == slate_id && tx == sent.tx_id
        ),
        "{error:?}"
    );
    assert_eq!((sender.transactions(), sender.outputs()), before);
    assert_eq!(sender.harness.node.pushed_transactions().len(), 1);
}
