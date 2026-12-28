// SPDX-License-Identifier: Apache-2.0
//! A payment this wallet signed can be mined after its cutoff: the cutoff is not part of the
//! transaction on chain. So a refresh past the cutoff leaves the payment open and its coins
//! locked, and only a recovery the owner asks for, once mined, ends it and gives them back.

// Tests may unwrap, index, panic and use plain arithmetic (docs/rules.md), including in helpers
// that clippy does not treat as test code.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use crate::epicbox_world::{self, World};
use crate::post_retry::{CUTOFF, PUSH, Retrying};
use crate::recover::recovering;
use crate::send_support::{ACCOUNT, FUNDING, PEER, TIP};
use crate::support::both_stores;

use lepic_crypto::Commitment;
use lepic_node::LocatedKernel;
use lepic_node::mock::{ChainOutput, MockFailure, MockNode};
use lepic_primitives::amount::{Amount, Height};
use lepic_primitives::tx::Transaction;
use lepic_store::{OutputRecord, OutputStatus, RecoveryState, TxId, TxState};
use lepic_transport::transport::{Destination, Location};
use lepic_wallet::WalletError;
use lepic_wallet::details::CancelledReason;
use lepic_wallet::epicbox_invoice::InvoiceExpiry;
use lepic_wallet::invoice::INVOICE_TTL_MARGIN_BLOCKS;
use lepic_wallet::selection::SelectionError;
use lepic_wallet::send::{Delivery, SendError, SendRequest};

/// A miner includes `transaction` at `height`, now the tip: its inputs are spent, its outputs
/// and kernel are on chain.
pub(crate) fn mine(node: &MockNode, transaction: &Transaction, height: u64) {
    let height = Height::new(height);
    node.update_chain(|chain| {
        chain.tip.height = height;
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
                    height,
                    mmr_index: 100 + position as u64,
                    spent: false,
                },
            );
        }
        chain.kernels.push(LocatedKernel {
            kernel: transaction.kernels()[0],
            height,
            mmr_index: 100,
        });
    });
}

/// Whether the chain can still take a transaction that spends `inputs`: each is unspent on it.
fn mineable(node: &MockNode, inputs: &[Commitment]) -> bool {
    let mut mineable = true;
    node.update_chain(|chain| {
        mineable = inputs.iter().all(|input| {
            chain
                .outputs
                .iter()
                .any(|output| output.commitment == *input && !output.spent)
        });
    });
    mineable
}

/// The send is past its cutoff in `state`: a refresh at each of `heights`, all at or past the
/// cutoff, leaves it and its coin, no new send takes the coin, and a recovery paid from that
/// coin alone, once mined, ends the send.
fn stays_locked_until_recovered(retrying: &Retrying, state: TxState, heights: &[u64]) {
    let wallet = &retrying.sender.wallet;
    let harness = &retrying.sender.harness;
    let coins = retrying.sender.outputs();
    for height in heights {
        retrying.at(*height);
        assert_eq!(retrying.state(), state, "at {height}");
        assert_eq!(retrying.sender.outputs(), coins, "at {height}");
    }
    assert_eq!(retrying.funding_status(), OutputStatus::Locked);
    let details = retrying.details();
    assert!(details.recoverable);
    assert_eq!(details.expired_reason, None);

    let error = harness
        .block_on(wallet.send(
            &harness.method(),
            SendRequest {
                minimum_confirmations: 1,
                ..SendRequest::new(ACCOUNT, Amount::new(FUNDING / 10))
            },
            Delivery::Deliver {
                to: Destination::new(PEER.to_owned()),
            },
        ))
        .unwrap_err();
    assert!(
        matches!(
            error,
            SendError::Selection(SelectionError::NotEnoughFunds { .. })
        ),
        "{error:?}"
    );

    let signed = [retrying.funding];
    assert!(mineable(retrying.node(), &signed));
    retrying.node().stop_failing(PUSH);
    let recovery = recovering(harness.block_on(wallet.recover(retrying.tx_id)).unwrap());
    let spend_back = retrying
        .node()
        .pushed_transactions()
        .last()
        .unwrap()
        .clone();
    let inputs: Vec<_> = spend_back
        .inputs()
        .iter()
        .map(|input| input.commitment)
        .collect();
    assert_eq!(inputs, signed);
    let mined = heights.last().unwrap() + 1;
    mine(retrying.node(), &spend_back, mined);
    for height in mined..mined + wallet.minimum_confirmations().unwrap() {
        assert_eq!(retrying.state(), state, "at {height}");
        retrying.at(height);
    }

    assert_eq!(retrying.state(), TxState::Cancelled);
    assert_eq!(
        retrying.details().cancelled_reason,
        Some(CancelledReason::Recovered)
    );
    assert!(!mineable(retrying.node(), &signed));
    assert_eq!(retrying.funding_status(), OutputStatus::Spent);
    let unspent: Vec<_> = retrying
        .sender
        .outputs()
        .into_iter()
        .filter(|output| output.status == OutputStatus::Unspent)
        .collect();
    assert_eq!(unspent.len(), 1, "{unspent:?}");
    assert_eq!(unspent[0].tx, Some(recovery.received_tx));
    assert_eq!(wallet.balance(ACCOUNT).unwrap().total, unspent[0].amount);
}

/// Walks an open send to just before its cutoff and past the window in which the node may
/// hold a push it does not list.
fn up_to_the_cutoff(retrying: &Retrying) {
    retrying.at(TIP + 50);
    retrying.at(CUTOFF - 1);
    retrying.sender.harness.pass_stem_window();
}

/// The refreshes at and past the cutoff, the last two at one height.
const PAST: [u64; 3] = [CUTOFF, CUTOFF + 1, CUTOFF + 1];

both_stores!(a_finalized_send_never_pushed_stays_locked_past_its_cutoff);
fn a_finalized_send_never_pushed_stays_locked_past_its_cutoff() {
    let retrying = Retrying::never_pushed();
    // The first refresh holds a tip this far ahead as pending, the others confirm it.
    stays_locked_until_recovered(&retrying, TxState::Finalized, &[CUTOFF + 5; 3]);
}

both_stores!(a_finalized_send_with_an_unanswered_push_stays_locked_past_its_cutoff);
fn a_finalized_send_with_an_unanswered_push_stays_locked_past_its_cutoff() {
    let retrying = Retrying::failing(MockFailure::Unreachable);
    up_to_the_cutoff(&retrying);
    stays_locked_until_recovered(&retrying, TxState::Finalized, &PAST);
}

both_stores!(a_finalized_send_the_node_refused_stays_locked_past_its_cutoff);
fn a_finalized_send_the_node_refused_stays_locked_past_its_cutoff() {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    up_to_the_cutoff(&retrying);
    stays_locked_until_recovered(&retrying, TxState::Finalized, &PAST);
}

both_stores!(a_posted_send_stays_locked_past_its_cutoff);
fn a_posted_send_stays_locked_past_its_cutoff() {
    let retrying = Retrying::posted();
    // Dropped from the pool, which takes no push again.
    retrying.node().fail_every(PUSH, MockFailure::Unreachable);
    up_to_the_cutoff(&retrying);
    stays_locked_until_recovered(&retrying, TxState::Posted, &PAST);
}

both_stores!(a_send_is_recovered_past_its_cutoff_once_the_node_is_back);
fn a_send_is_recovered_past_its_cutoff_once_the_node_is_back() {
    let retrying = Retrying::posted();
    retrying.node().fail_every(PUSH, MockFailure::Unreachable);
    up_to_the_cutoff(&retrying);
    let coins = retrying.sender.outputs();
    let methods = [
        "get_tip",
        "get_header",
        "get_kernel",
        "get_outputs",
        "get_unconfirmed_transactions",
    ];
    for method in methods {
        retrying.node().fail_every(method, MockFailure::Unreachable);
    }
    retrying
        .node()
        .update_chain(|chain| chain.tip.height = Height::new(CUTOFF));
    let harness = &retrying.sender.harness;
    let wallet = &retrying.sender.wallet;

    harness.block_on(wallet.refresh()).unwrap_err();
    harness
        .block_on(wallet.recover(retrying.tx_id))
        .unwrap_err();

    assert_eq!(retrying.state(), TxState::Posted);
    assert_eq!(retrying.sender.outputs(), coins);
    for method in methods {
        retrying.node().stop_failing(method);
    }
    stays_locked_until_recovered(&retrying, TxState::Posted, &PAST);
}

both_stores!(a_send_mined_past_its_cutoff_is_confirmed_and_counted_once);
fn a_send_mined_past_its_cutoff_is_confirmed_and_counted_once() {
    let retrying = Retrying::posted();
    let transaction = retrying.final_transaction();
    retrying.node().fail_every(PUSH, MockFailure::Unreachable);
    up_to_the_cutoff(&retrying);
    for height in PAST {
        retrying.at(height);
        assert_eq!(retrying.state(), TxState::Posted, "at {height}");
    }

    mine(retrying.node(), &transaction, CUTOFF + 2);
    for height in [CUTOFF + 2, CUTOFF + 3] {
        retrying.at(height);
        assert_eq!(retrying.state(), TxState::Confirmed, "at {height}");
    }

    assert_eq!(retrying.funding_status(), OutputStatus::Spent);
    let change: Vec<_> = retrying
        .sender
        .outputs()
        .into_iter()
        .filter(|output| output.id.commitment != retrying.funding)
        .collect();
    assert_eq!(change.len(), 1, "{change:?}");
    assert_eq!(change[0].status, OutputStatus::Unspent);
    let balance = retrying.sender.wallet.balance(ACCOUNT).unwrap();
    assert_eq!(balance.total, change[0].amount);
    assert_eq!(retrying.sender.transactions().len(), 1);
}

/// Controls: what still ends at the cutoff, or is free to cancel past it.
mod controls {
    use super::*;

    both_stores!(an_unanswered_send_expires_at_its_cutoff);
    fn an_unanswered_send_expires_at_its_cutoff() {
        // Answered by the receiver, but the answer never reached this wallet.
        let retrying = Retrying::answered();
        retrying.at(TIP + 50);
        retrying.at(CUTOFF - 1);
        assert_eq!(retrying.state(), TxState::Sent);
        retrying.at(CUTOFF);
        assert_eq!(retrying.state(), TxState::Expired);
        assert_eq!(retrying.funding_status(), OutputStatus::Unspent);
    }

    both_stores!(a_send_never_pushed_is_cancelled_for_free_past_its_cutoff);
    fn a_send_never_pushed_is_cancelled_for_free_past_its_cutoff() {
        let retrying = Retrying::never_pushed();
        retrying
            .node()
            .update_chain(|chain| chain.tip.height = Height::new(CUTOFF + 5));
        retrying
            .sender
            .harness
            .block_on(retrying.sender.wallet.cancel(retrying.tx_id))
            .unwrap();
        assert_eq!(retrying.state(), TxState::Cancelled);
        assert_eq!(retrying.funding_status(), OutputStatus::Unspent);
        assert!(retrying.node().pushed_transactions().is_empty());
    }

    both_stores!(an_entry_already_expired_is_left_as_stored);
    fn an_entry_already_expired_is_left_as_stored() {
        let retrying = Retrying::expired_in_store();
        let before = (
            retrying.sender.transactions(),
            retrying.sender.outputs(),
            retrying.details(),
        );
        for height in PAST {
            retrying.at(height);
        }
        let after = (
            retrying.sender.transactions(),
            retrying.sender.outputs(),
            retrying.details(),
        );
        assert_eq!(after, before);
    }
}

fn payer_state(world: &World, tx_id: TxId) -> TxState {
    world
        .payer
        .read(|repos| repos.transaction(tx_id))
        .unwrap()
        .state
}

fn payer_outputs(world: &World) -> Vec<OutputRecord> {
    world
        .payer
        .read(|repos| repos.outputs(epicbox_world::ACCOUNT, None))
}

/// `outputs` without the chain positions, which the first refresh to see them fills in.
pub(crate) fn unplaced(outputs: Vec<OutputRecord>) -> Vec<OutputRecord> {
    outputs
        .into_iter()
        .map(|output| OutputRecord {
            mmr_index: None,
            ..output
        })
        .collect()
}

/// The payer refreshes `before` blocks ahead of the cutoff of its payment `tx_id`, which stays
/// open with its coin locked, also at the cutoff.
pub(crate) fn payer_refreshes_before_cutoff(world: &World, tx_id: TxId, before: u64) {
    let wallet = &world.payer.wallet;
    let details = world.block_on(wallet.transaction_details(tx_id)).unwrap();
    let height = details.ttl_cutoff_height.unwrap().value() - before;
    world
        .node
        .update_chain(|chain| chain.tip.height = Height::new(height));
    world.block_on(wallet.refresh()).unwrap();
    assert_eq!(
        wallet.confirmed_tip().unwrap().unwrap().height,
        Height::new(height)
    );
    assert_eq!(payer_state(world, tx_id), TxState::Sent);
    let locked = payer_outputs(world)
        .into_iter()
        .filter(|output| output.status == OutputStatus::Locked)
        .count();
    assert_eq!(locked, 1);
    let details = world.block_on(wallet.transaction_details(tx_id)).unwrap();
    assert!(details.recoverable);
}

/// The payer's payment `tx_id` of an invoice the issuer never posted: refreshes past its cutoff
/// leave it and its coin, no new payment takes the coin, and a recovery paid from that coin
/// alone, once mined, ends it. `swept` says whether the invoice sweep covers its transport.
pub(crate) fn a_paid_invoice_stays_locked_until_recovered(world: &World, tx_id: TxId, swept: bool) {
    let wallet = &world.payer.wallet;
    let coins = unplaced(payer_outputs(world));
    let locked: Vec<_> = coins
        .iter()
        .filter(|output| output.status == OutputStatus::Locked)
        .map(|output| output.id.commitment)
        .collect();
    assert_eq!(locked.len(), 1, "{coins:?}");
    let details = world.block_on(wallet.transaction_details(tx_id)).unwrap();
    let cutoff = details.ttl_cutoff_height.unwrap().value();
    let past = cutoff + INVOICE_TTL_MARGIN_BLOCKS;
    world
        .payer
        .write(|repos| repos.put_setting("refresh.last_confirmed_height", &(past - 1).to_string()));

    for height in [past, past + 1, past + 1] {
        world
            .node
            .update_chain(|chain| chain.tip.height = Height::new(height));
        world.block_on(wallet.refresh()).unwrap();
        assert_eq!(payer_state(world, tx_id), TxState::Sent, "at {height}");
        assert_eq!(unplaced(payer_outputs(world)), coins, "at {height}");
    }
    let sweep = world
        .block_on(wallet.sweep_invoices(InvoiceExpiry::default()))
        .unwrap();
    let listed: &[TxId] = if swept { &[tx_id] } else { &[] };
    assert_eq!(sweep.cancellable, listed);
    let error = world.block_on(wallet.cancel(tx_id)).unwrap_err();
    assert!(
        matches!(error, WalletError::NeedsSpendBack(id) if id == tx_id),
        "{error:?}"
    );
    let details = world.block_on(wallet.transaction_details(tx_id)).unwrap();
    assert!(details.recoverable);
    let error = world
        .block_on(wallet.send(
            &crate::support::file(),
            SendRequest {
                minimum_confirmations: 1,
                ..SendRequest::new(epicbox_world::ACCOUNT, Amount::new(epicbox_world::AMOUNT))
            },
            Delivery::Export {
                to: Location::File(tempfile::tempdir().unwrap().keep().join("s1.tx")),
            },
        ))
        .unwrap_err();
    assert!(
        matches!(
            error,
            SendError::Selection(SelectionError::NotEnoughFunds { .. })
        ),
        "{error:?}"
    );

    assert!(mineable(&world.node, &locked));
    let recovery = recovering(world.block_on(wallet.recover(tx_id)).unwrap());
    let spend_back = world.node.pushed_transactions().last().unwrap().clone();
    let inputs: Vec<_> = spend_back
        .inputs()
        .iter()
        .map(|input| input.commitment)
        .collect();
    assert_eq!(inputs, locked);
    let mined = past + 2;
    mine(&world.node, &spend_back, mined);
    for height in mined..mined + wallet.minimum_confirmations().unwrap() {
        assert_eq!(payer_state(world, tx_id), TxState::Sent, "at {height}");
        world
            .node
            .update_chain(|chain| chain.tip.height = Height::new(height));
        world.block_on(wallet.refresh()).unwrap();
    }

    assert_eq!(payer_state(world, tx_id), TxState::Cancelled);
    let done = world.payer.read(|repos| repos.recovery(tx_id)).unwrap();
    assert_eq!(done.state, RecoveryState::Done);
    assert!(!mineable(&world.node, &locked));
    let unspent: Vec<_> = payer_outputs(world)
        .into_iter()
        .filter(|output| output.status == OutputStatus::Unspent)
        .collect();
    assert_eq!(unspent.len(), 1, "{unspent:?}");
    assert_eq!(unspent[0].tx, Some(recovery.received_tx));
}
