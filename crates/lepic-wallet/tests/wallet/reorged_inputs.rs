// SPDX-License-Identifier: Apache-2.0
//! A send whose input a chain reorganisation took (ADR 0071): the change of an earlier send of
//! the wallet, or a block reward, whose block another branch replaced. The send is not ended for
//! it at once: it waits, its coin held, until the earlier send is mined again, and then goes
//! through, or ends `expired` 60 blocks later. A coin another wallet spent, while the earlier
//! send's kernel stays on chain, still ends the send. A confirmed transaction whose block was
//! replaced is reopened and confirms again.
//!
//! Each case names its id in the reorganisation test plan (RO-01 to RO-06). The own-transaction
//! case, a coin this wallet's own cancelled payment spent, is
//! `spend_back::a_move_back_refused_because_the_cancelled_payment_was_mined_names_the_payment`.

// Tests may unwrap, index, panic and use plain arithmetic (docs/rules.md), including in helpers
// that clippy does not treat as test code.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use crate::post_retry::{
    PUSH, Retrying, answered_send, answered_send_of, finalize, transaction_in,
};
use crate::receive_harness::Receiver;
use crate::send_support::{ACCOUNT, FUNDING, Sender, TIP};
use crate::support::{both_stores, fixed_time};

use lepic_crypto::{Commitment, Signature};
use lepic_keychain::proof::create_output;
use lepic_keychain::{Identifier, ProofBuilder, SwitchCommitment};
use lepic_node::mock::{ChainOutput, ChainState, MockFailure, MockNode};
use lepic_node::{LocatedKernel, Propagation};
use lepic_primitives::amount::{Amount, Height};
use lepic_primitives::kernel::{KernelFeatures, TxKernel};
use lepic_primitives::params::Network;
use lepic_primitives::tx::Transaction;
use lepic_store::{
    OutputRecord, OutputStatus, StoreError, TransactionEntry, TxDirection, TxId, TxState,
    WalletStore as _,
};
use lepic_wallet::PostAnswer;
use lepic_wallet::details::{ChainReplaced, ExpiredReason, TransactionDetails};
use lepic_wallet::event::{Balance, Event};
use lepic_wallet::finalize::{FinalizeError, Posted};
use lepic_wallet::refresh::RefreshOutcome;
use lepic_wallet::scan::{
    ConflictAction, ScanCancel, ScanError, ScanOptions, ScanStart, ScanSummary,
};
use lepic_wallet::selection::{
    SelectionOptions, SelectionStrategy, SelfInputs, SelfOutputs, SelfSendRequest,
};
use lepic_wallet::send::SendRequest;

/// The wallet that answers the second send. The first send's receiver would make the same
/// output again, for the same amount under the same key.
const OTHER_RECEIVER_MNEMONIC: &str = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo \
    zoo zoo zoo zoo zoo zoo zoo zoo vote";

/// The first send of the wallet, mined at `TIP + 1` and confirmed, and a second send that
/// spends its change.
struct Chained {
    /// The first send.
    retrying: Retrying,
    first: Transaction,
    second: TxId,
    /// The first send's change, the second send's input.
    change: Commitment,
}

/// The second send is posted, or with `failure` on every push, left finalized.
fn chained(failure: Option<MockFailure>) -> Chained {
    let retrying = Retrying::posted();
    let first = retrying.final_transaction();
    mine(retrying.node(), &first, TIP + 1);
    retrying.at(TIP + 1);
    assert_eq!(retrying.state(), TxState::Confirmed);
    let sender = &retrying.sender;
    let own = sender.outputs();
    let change = first
        .outputs()
        .iter()
        .map(|output| output.commitment)
        .find(|commitment| own.iter().any(|coin| coin.id.commitment == *commitment))
        .unwrap();

    let receiver = Receiver::new(OTHER_RECEIVER_MNEMONIC, TIP + 1);
    let (second, s2) = answered_send(&sender.harness, &sender.wallet, &sender.peer, &receiver);
    if let Some(failure) = failure {
        retrying.node().fail_every(PUSH, failure);
        let error = finalize(&sender.harness, &sender.wallet, &s2).unwrap_err();
        assert!(
            matches!(error, FinalizeError::NotPosted { .. }),
            "{error:?}"
        );
        retrying.node().stop_failing(PUSH);
    } else {
        finalize(&sender.harness, &sender.wallet, &s2).unwrap();
    }
    let chained = Chained {
        retrying,
        first,
        second,
        change,
    };
    let coin = chained.change();
    assert_eq!(coin.status, OutputStatus::Locked);
    assert_eq!(coin.tx, Some(second));
    chained
}

impl Chained {
    fn change(&self) -> OutputRecord {
        self.retrying
            .sender
            .outputs()
            .into_iter()
            .find(|coin| coin.id.commitment == self.change)
            .unwrap()
    }

    fn second_state(&self) -> TxState {
        self.retrying
            .sender
            .read(|repos| repos.transaction(self.second))
            .unwrap()
            .state
    }

    fn second_details(&self) -> TransactionDetails {
        let sender = &self.retrying.sender;
        sender
            .harness
            .block_on(sender.wallet.transaction_details(self.second))
            .unwrap()
    }

    fn post_second(&self) -> Result<Posted, FinalizeError> {
        let sender = &self.retrying.sender;
        sender
            .harness
            .block_on(sender.wallet.post(self.second, Propagation::Stem))
    }

    fn entries(&self) -> usize {
        self.retrying.sender.transactions().len()
    }

    /// Pushes of the second send the node accepted so far.
    fn second_pushes(&self) -> usize {
        let second = self.retrying.final_transaction_of(self.second);
        self.retrying
            .node()
            .pushed_transactions()
            .iter()
            .filter(|pushed| pushed.kernels() == second.kernels())
            .count()
    }

    /// Another branch replaces the block at `TIP + 1` and grows to `tip`: the first send's
    /// outputs and kernel are gone and its input is unspent again.
    fn reorganised(&self, tip: u64) {
        unmine(self.retrying.node(), &self.first, tip);
    }

    /// Another wallet on the same recovery phrase spent the change, at `tip`; the first send
    /// stays on chain.
    fn change_spent_elsewhere(&self, tip: u64) {
        let change = self.change;
        self.retrying.node().update_chain(|chain| {
            chain.outputs.retain(|held| held.commitment != change);
            chain.tip.height = Height::new(tip);
        });
    }
}

/// Another branch replaces the block that held `transaction` and grows to `tip`: its outputs
/// and kernel are gone and its inputs are unspent again.
fn unmine(node: &MockNode, transaction: &Transaction, tip: u64) {
    node.update_chain(|chain| {
        chain.outputs.retain(|held| {
            !transaction
                .outputs()
                .iter()
                .any(|output| output.commitment == held.commitment)
        });
        for held in &mut chain.outputs {
            if transaction
                .inputs()
                .iter()
                .any(|input| input.commitment == held.commitment)
            {
                held.spent = false;
            }
        }
        chain
            .kernels
            .retain(|located| located.kernel.excess != transaction.kernels()[0].excess);
        chain.tip.height = Height::new(tip);
    });
}

/// A miner includes `transaction` at `height`: its inputs are spent, and its outputs and kernel
/// are on chain under MMR indices past the ones there.
fn mine(node: &MockNode, transaction: &Transaction, height: u64) {
    node.update_chain(|chain| mine_on(chain, transaction, height));
}

/// As [`mine`], on `chain`.
fn mine_on(chain: &mut ChainState, transaction: &Transaction, height: u64) {
    for held in &mut chain.outputs {
        if transaction
            .inputs()
            .iter()
            .any(|input| input.commitment == held.commitment)
        {
            held.spent = true;
        }
    }
    let next_index = chain
        .outputs
        .iter()
        .map(|held| held.mmr_index)
        .max()
        .unwrap_or(0)
        + 1;
    for (mmr_index, output) in (next_index..).zip(transaction.outputs()) {
        crate::support::mine_output(
            chain,
            ChainOutput {
                commitment: output.commitment,
                features: output.features,
                proof: output.proof.clone(),
                height: Height::new(height),
                mmr_index,
                spent: false,
            },
        );
    }
    let kernel_index = chain
        .kernels
        .iter()
        .map(|located| located.mmr_index)
        .max()
        .unwrap_or(0)
        + 1;
    chain.kernels.push(LocatedKernel {
        kernel: transaction.kernels()[0],
        height: Height::new(height),
        mmr_index: kernel_index,
    });
    if chain.tip.height < Height::new(height) {
        chain.tip.height = Height::new(height);
    }
}

// RO-02: the reorganisation comes after the post.
both_stores!(a_posted_send_whose_input_a_reorganisation_took_waits_and_goes_through);
fn a_posted_send_whose_input_a_reorganisation_took_waits_and_goes_through() {
    let chained = chained(None);
    let retrying = &chained.retrying;
    assert_eq!(chained.second_state(), TxState::Posted);
    let entries = chained.entries();

    chained.reorganised(TIP + 3);
    retrying.at(TIP + 3);

    // The first send is reopened, and the second keeps its coin, off chain for now.
    assert_eq!(retrying.state(), TxState::Posted);
    assert_eq!(chained.second_state(), TxState::Posted);
    let coin = chained.change();
    assert_eq!(coin.status, OutputStatus::Locked);
    assert_eq!(coin.tx, Some(chained.second));
    assert_eq!(coin.mmr_index, None);
    // No spend of another wallet is recorded.
    assert_eq!(chained.entries(), entries);

    retrying.at(TIP + 8);
    assert_eq!(chained.second_state(), TxState::Posted);

    // The first send is mined again on the new branch: the coin is back, still held.
    mine(retrying.node(), &chained.first, TIP + 9);
    retrying.at(TIP + 9);
    assert_eq!(retrying.state(), TxState::Confirmed);
    let coin = chained.change();
    assert_eq!(coin.status, OutputStatus::Locked);
    assert_eq!(coin.tx, Some(chained.second));
    assert!(coin.mmr_index.is_some(), "{coin:?}");

    // The second send, missing from the pool, is pushed by a post and mined.
    let pushes = chained.second_pushes();
    for height in TIP + 10..=TIP + 12 {
        retrying.at(height);
    }
    assert_eq!(chained.second_pushes(), pushes);
    chained.post_second().unwrap();
    assert_eq!(chained.second_pushes(), pushes + 1);
    let second = retrying.final_transaction_of(chained.second);
    mine(retrying.node(), &second, TIP + 13);
    retrying.at(TIP + 13);
    assert_eq!(chained.second_state(), TxState::Confirmed);
    assert_eq!(chained.change().status, OutputStatus::Spent);
    assert_eq!(chained.entries(), entries);
}

// RO-01: the reorganisation comes before the post; the send completes once its input is
// mined again.
both_stores!(a_post_refused_for_an_input_a_reorganisation_took_keeps_the_send);
fn a_post_refused_for_an_input_a_reorganisation_took_keeps_the_send() {
    let chained = chained(Some(MockFailure::HttpStatus(502)));
    let retrying = &chained.retrying;
    retrying.node().expect_invalid_pushes();
    assert_eq!(chained.second_state(), TxState::Finalized);
    let entries = chained.entries();

    // No refresh has seen the reorganisation: the first send is still held confirmed, and the
    // chain no longer holds its kernel.
    chained.reorganised(TIP + 3);
    let error = chained.post_second().unwrap_err();

    assert!(
        matches!(error, FinalizeError::InputsReorged { tx_id, .. } if tx_id == chained.second),
        "{error:?}"
    );
    assert_eq!(chained.second_state(), TxState::Finalized);
    assert_eq!(chained.change().status, OutputStatus::Locked);
    assert_eq!(chained.entries(), entries);
    assert_eq!(
        chained.second_details().chain_replaced,
        Some(ChainReplaced::InputsReplaced)
    );

    // Refreshes push nothing and the send is kept.
    let pushes = retrying.pushes();
    for height in TIP + 4..=TIP + 12 {
        retrying.at(height);
        assert_eq!(chained.second_state(), TxState::Finalized, "at {height}");
    }
    assert_eq!(retrying.pushes(), pushes);
    assert_eq!(chained.change().status, OutputStatus::Locked);
    assert_eq!(chained.entries(), entries);
    assert_eq!(
        chained.second_details().chain_replaced,
        Some(ChainReplaced::InputsReplaced)
    );

    // Once the first send is mined again, the post goes through.
    mine(retrying.node(), &chained.first, TIP + 13);
    retrying.at(TIP + 13);
    chained.post_second().unwrap();
    assert_eq!(chained.second_state(), TxState::Posted);
    assert_eq!(chained.second_details().chain_replaced, None);
    let second = retrying.final_transaction_of(chained.second);
    mine(retrying.node(), &second, TIP + 14);
    retrying.at(TIP + 14);
    assert_eq!(chained.second_state(), TxState::Confirmed);
    assert_eq!(chained.change().status, OutputStatus::Spent);
    assert_eq!(chained.entries(), entries);
}

// RO-06: a true spend by another wallet, refused at the post.
both_stores!(a_post_refused_for_an_input_another_wallet_spent_still_ends_the_send);
fn a_post_refused_for_an_input_another_wallet_spent_still_ends_the_send() {
    let chained = chained(Some(MockFailure::HttpStatus(502)));
    chained.retrying.node().expect_invalid_pushes();

    chained.change_spent_elsewhere(TIP + 3);
    let error = chained.post_second().unwrap_err();

    assert!(
        matches!(error, FinalizeError::InputsSpentElsewhere { tx_id, .. } if tx_id == chained.second),
        "{error:?}"
    );
    assert_eq!(chained.second_state(), TxState::Cancelled);
}

// RO-06: a true spend by another wallet, found by a refresh.
both_stores!(a_refresh_still_ends_a_posted_send_whose_input_another_wallet_spent);
fn a_refresh_still_ends_a_posted_send_whose_input_another_wallet_spent() {
    let chained = chained(None);

    chained.change_spent_elsewhere(TIP + 3);
    chained.retrying.at(TIP + 3);

    assert_eq!(chained.retrying.state(), TxState::Confirmed);
    assert_eq!(chained.second_state(), TxState::Cancelled);
}

both_stores!(a_send_cancelled_while_its_input_is_reorged_gives_the_coin_back_to_its_maker);
fn a_send_cancelled_while_its_input_is_reorged_gives_the_coin_back_to_its_maker() {
    let chained = chained(Some(MockFailure::PoolRefused));
    let retrying = &chained.retrying;
    retrying.node().expect_invalid_pushes();
    let entries = chained.entries();
    chained.reorganised(TIP + 3);
    retrying.at(TIP + 3);
    assert_eq!(chained.second_state(), TxState::Finalized);

    let sender = &retrying.sender;
    sender
        .harness
        .block_on(sender.wallet.cancel(chained.second))
        .unwrap();
    retrying.at(TIP + 4);

    // The coin waits on the first send, which made it, and is not taken for another wallet's
    // spend.
    assert_eq!(chained.second_state(), TxState::Cancelled);
    let coin = chained.change();
    assert_eq!(coin.status, OutputStatus::Unconfirmed);
    assert_eq!(coin.tx, Some(retrying.tx_id));
    assert_eq!(chained.entries(), entries);

    mine(retrying.node(), &chained.first, TIP + 5);
    retrying.at(TIP + 5);
    assert_eq!(retrying.state(), TxState::Confirmed);
    assert_eq!(chained.change().status, OutputStatus::Unspent);
    assert_eq!(chained.entries(), entries);
}

// RO-01, across a restart: the wait's mark is in the store, so a wallet opened again still
// reads the send as waiting for its inputs.
both_stores!(a_reopened_wallet_still_reads_the_wait_for_reorged_inputs);
fn a_reopened_wallet_still_reads_the_wait_for_reorged_inputs() {
    let chained = chained(Some(MockFailure::HttpStatus(502)));
    chained.retrying.node().expect_invalid_pushes();
    chained.reorganised(TIP + 3);
    chained.post_second().unwrap_err();

    let sender = &chained.retrying.sender;
    let (wallet, _peer) = crate::post_retry::reopened(sender, false);

    let details = sender
        .harness
        .block_on(wallet.transaction_details(chained.second))
        .unwrap();
    assert_eq!(details.chain_replaced, Some(ChainReplaced::InputsReplaced));
}

// The maker never comes back: 60 blocks after the wallet first saw the inputs gone, the send
// ends expired, its coin goes back to the first send, unconfirmed, and no spend of another
// wallet is recorded.
both_stores!(a_send_whose_reorged_input_never_comes_back_expires_after_sixty_blocks);
fn a_send_whose_reorged_input_never_comes_back_expires_after_sixty_blocks() {
    let chained = chained(None);
    let retrying = &chained.retrying;
    retrying.node().expect_invalid_pushes();
    let entries = chained.entries();

    chained.reorganised(TIP + 3);
    retrying.at(TIP + 3);
    assert_eq!(
        chained.second_details().chain_replaced,
        Some(ChainReplaced::InputsReplaced)
    );

    for height in (TIP + 4..TIP + 63).step_by(5) {
        retrying.at(height);
        assert_eq!(chained.second_state(), TxState::Posted, "at {height}");
    }
    retrying.at(TIP + 62);
    assert_eq!(chained.second_state(), TxState::Posted);

    retrying.at(TIP + 63);
    assert_eq!(chained.second_state(), TxState::Expired);
    let details = chained.second_details();
    assert_eq!(details.expired_reason, Some(ExpiredReason::InputsReorged));
    assert_eq!(details.chain_replaced, None);
    let coin = chained.change();
    assert_eq!(coin.status, OutputStatus::Unconfirmed);
    assert_eq!(coin.tx, Some(retrying.tx_id));
    assert_eq!(retrying.state(), TxState::Posted);
    assert_eq!(chained.entries(), entries);

    // The reason stays once later refreshes swept the marks.
    retrying.at(TIP + 70);
    assert_eq!(
        chained.second_details().expired_reason,
        Some(ExpiredReason::InputsReorged)
    );
}

/// A block reward of `FUNDING` at height 1 that paid the sender's funding coin, its kernel on
/// chain.
fn reward_of_the_funding(sender: &Sender) -> (TxId, TxKernel) {
    let coin = sender.outputs()[0].clone();
    let value = Commitment::commit_value(FUNDING).unwrap();
    let excess = Commitment::sum(&[coin.id.commitment], &[value]).unwrap();
    let kernel = TxKernel::new(
        KernelFeatures::Coinbase,
        excess,
        Signature::from_compact(&[1; 64]).unwrap(),
    );
    let reward = sender
        .store
        .write(|repos| {
            let reward = repos.insert_transaction(&TransactionEntry {
                account: ACCOUNT,
                direction: TxDirection::Incoming,
                state: TxState::Confirmed,
                slate_id: None,
                transport: None,
                amount_credited: Amount::new(FUNDING),
                amount_debited: Amount::ZERO,
                fee: None,
                created_at: fixed_time(),
                updated_at: fixed_time(),
            })?;
            repos.set_confirmed_height(reward, Height::new(1))?;
            let mut coin = coin.clone();
            coin.tx = Some(reward);
            repos.put_output(&coin)?;
            Ok::<_, StoreError>(reward)
        })
        .unwrap();
    sender.harness.node.update_chain(|chain| {
        chain.kernels.push(LocatedKernel {
            kernel,
            height: Height::new(1),
            mmr_index: 1,
        });
    });
    let outcome = sender.harness.block_on(sender.wallet.refresh()).unwrap();
    assert!(
        matches!(outcome, RefreshOutcome::Refreshed(_)),
        "{outcome:?}"
    );
    (reward, kernel)
}

// RO-03: a send of a block reward whose block another branch replaced. The refusal names the
// reorganisation, not another wallet's spend; the send waits the same 60 blocks, then ends
// expired and the coin goes back to the reward, which ends orphaned.
both_stores!(a_send_of_a_reward_whose_block_was_replaced_waits_and_gives_the_coin_back);
fn a_send_of_a_reward_whose_block_was_replaced_waits_and_gives_the_coin_back() {
    let mut reward = None;
    let (retrying, _receiver) = Retrying::answered_with(|sender| {
        reward = Some(reward_of_the_funding(sender));
    });
    let (reward, kernel) = reward.unwrap();
    retrying
        .node()
        .fail_every(PUSH, MockFailure::HttpStatus(502));
    retrying.finalize().unwrap_err();
    retrying.node().stop_failing(PUSH);
    retrying.node().expect_invalid_pushes();
    let entries = retrying.sender.transactions().len();

    let funding = retrying.funding;
    retrying.node().update_chain(|chain| {
        chain.outputs.retain(|held| held.commitment != funding);
        chain
            .kernels
            .retain(|located| located.kernel.excess != kernel.excess);
        chain.tip.height = Height::new(TIP + 1);
    });
    let error = retrying.post().unwrap_err();

    assert!(
        matches!(error, FinalizeError::InputsReorged { tx_id, .. } if tx_id == retrying.tx_id),
        "{error:?}"
    );
    assert_eq!(retrying.state(), TxState::Finalized);
    assert_eq!(retrying.funding_status(), OutputStatus::Locked);
    assert_eq!(
        retrying.details().chain_replaced,
        Some(ChainReplaced::InputsReplaced)
    );

    for height in (TIP + 2..TIP + 61).step_by(5) {
        retrying.at(height);
        assert_eq!(retrying.state(), TxState::Finalized, "at {height}");
    }
    retrying.at(TIP + 61);

    assert_eq!(retrying.state(), TxState::Expired);
    assert_eq!(
        retrying.details().expired_reason,
        Some(ExpiredReason::InputsReorged)
    );
    let coin = retrying
        .sender
        .outputs()
        .into_iter()
        .find(|output| output.id.commitment == funding)
        .unwrap();
    assert_eq!(coin.status, OutputStatus::Unconfirmed);
    assert_eq!(coin.tx, Some(reward));
    let state = retrying
        .sender
        .read(|repos| repos.transaction(reward))
        .unwrap()
        .state;
    assert_eq!(state, TxState::Expired);
    let reward_details = retrying
        .sender
        .harness
        .block_on(retrying.sender.wallet.transaction_details(reward))
        .unwrap();
    assert_eq!(reward_details.expired_reason, Some(ExpiredReason::Orphaned));
    assert_eq!(retrying.sender.transactions().len(), entries);
}

// RO-04: the receiver's confirmed receive, whose block another branch replaced, is reopened,
// its output unconfirmed, and confirms again once the payment is mined again.
both_stores!(a_confirmed_receive_whose_block_was_replaced_is_reopened_and_confirms_again);
fn a_confirmed_receive_whose_block_was_replaced_is_reopened_and_confirms_again() {
    let (retrying, receiver) = Retrying::answered_with(|_| ());
    retrying.finalize().unwrap();
    let payment = retrying.final_transaction();
    mine(&receiver.node, &payment, TIP + 1);
    receiver.refresh_at(TIP + 1);
    let receive = received(&receiver);
    assert_eq!(receive.1, TxState::Confirmed);

    unmine(&receiver.node, &payment, TIP + 3);
    receiver.refresh_at(TIP + 3);

    let (tx_id, state) = received(&receiver);
    assert!(!matches!(state, TxState::Confirmed), "{state:?}");
    let details = receiver
        .block_on(receiver.wallet.transaction_details(tx_id))
        .unwrap();
    assert_eq!(details.chain_replaced, Some(ChainReplaced::Reopened));
    let outputs = receiver
        .store()
        .read(|repos| repos.outputs(ACCOUNT, None))
        .unwrap();
    let output = outputs
        .iter()
        .find(|output| output.tx == Some(tx_id))
        .unwrap();
    assert_eq!(output.status, OutputStatus::Unconfirmed);

    mine(&receiver.node, &payment, TIP + 5);
    receiver.refresh_at(TIP + 5);
    assert_eq!(received(&receiver).1, TxState::Confirmed);
    let details = receiver
        .block_on(receiver.wallet.transaction_details(tx_id))
        .unwrap();
    assert_eq!(details.chain_replaced, None);
}

/// The receiver's one transaction: its id and state.
fn received(receiver: &Receiver) -> (TxId, TxState) {
    let transactions = receiver
        .store()
        .read(|repos| repos.transactions(ACCOUNT))
        .unwrap();
    assert_eq!(transactions.len(), 1);
    (transactions[0].id, transactions[0].entry.state)
}

// RO-05: a confirmed send whose block another branch replaced is posted again, waits for a
// post, and confirms once mined again.
both_stores!(a_confirmed_send_whose_block_was_replaced_is_pushed_by_a_post_and_confirms);
fn a_confirmed_send_whose_block_was_replaced_is_pushed_by_a_post_and_confirms() {
    let retrying = Retrying::posted();
    let payment = retrying.final_transaction();
    mine(retrying.node(), &payment, TIP + 1);
    retrying.at(TIP + 1);
    assert_eq!(retrying.state(), TxState::Confirmed);

    unmine(retrying.node(), &payment, TIP + 3);
    retrying.at(TIP + 3);

    assert_eq!(retrying.state(), TxState::Posted);
    assert_eq!(
        retrying.details().chain_replaced,
        Some(ChainReplaced::Reopened)
    );
    let pushes = retrying.pushes();
    assert_eq!(retrying.walk(TIP + 4..=TIP + 20), Vec::<u64>::new());
    assert_eq!(
        PostAnswer::of(&retrying.record(), retrying.state()),
        PostAnswer::Dropped
    );
    retrying.post().unwrap();
    assert_eq!(retrying.pushes(), pushes + 1);

    mine(retrying.node(), &payment, TIP + 21);
    retrying.at(TIP + 21);
    assert_eq!(retrying.state(), TxState::Confirmed);
    assert_eq!(retrying.details().chain_replaced, None);
}

/// Of `coins`, those of `expected` are unspent and are the whole balance: nothing is locked, and
/// no open payment adds to it.
fn assert_counts(balance: &Balance, coins: &[OutputRecord], expected: &[Amount], case: &str) {
    let mut unspent: Vec<_> = coins
        .iter()
        .filter(|coin| coin.status == OutputStatus::Unspent)
        .map(|coin| coin.amount)
        .collect();
    unspent.sort_unstable();
    assert_eq!(unspent, expected, "{case}");
    let total: u64 = expected.iter().map(|amount| amount.value()).sum();
    assert_eq!(balance.total.value(), total, "{case}");
    assert_eq!(balance.locked, Amount::ZERO, "{case}");
    assert_eq!(balance.awaiting_finalization, Amount::ZERO, "{case}");
}

/// A receive reopened by a reorganisation ends while an open send holds the coin it made: the
/// user cancels it, or its sender's TTL passed. The coin stays stored, linked to the send, so the
/// watch of the receive does not list it. The chain then returns to the receive's block: the
/// coin counts again, or is spent by the send when that is mined too. A receive its sender's TTL
/// ended is not watched, so its entry stays expired.
#[test]
fn a_receive_mined_again_brings_back_the_coin_an_open_send_held_when_it_ended() {
    for (expires, posted, second_again) in cases() {
        let case = format!("expires {expires}, posted {posted}, mined again {second_again}");
        let (retrying, receiver) = Retrying::answered_within(expires.then_some(3), |_| ());
        retrying.finalize().unwrap();
        let payment = retrying.final_transaction();
        mine(&receiver.node, &payment, TIP + 1);
        receiver.refresh_at(TIP + 1);
        let (receive, confirmed) = received(&receiver);
        assert_eq!(confirmed, TxState::Confirmed, "{case}");
        if !posted {
            receiver.node.fail_every(PUSH, MockFailure::PoolRefused);
        }
        let everything = SelfSendRequest {
            inputs: SelfInputs::All,
            outputs: SelfOutputs::Count(2),
        };
        let options = SelectionOptions {
            minimum_confirmations: 1,
            ..SelectionOptions::new(ACCOUNT)
        };
        let sent = receiver.block_on(receiver.wallet.send_to_self(
            options,
            everything,
            Propagation::Fluff,
        ));
        assert_eq!(sent.is_ok(), posted, "{case}");
        receiver.node.stop_failing(PUSH);
        receiver.node.expect_invalid_pushes();
        let store = receiver.store();
        let count = || {
            store
                .read(|repos| repos.transactions(ACCOUNT))
                .unwrap()
                .len()
        };
        let coins = || store.read(|repos| repos.outputs(ACCOUNT, None)).unwrap();
        let state = |id: TxId| {
            let entry = store.read(|repos| repos.transaction(id)).unwrap();
            entry.unwrap().state
        };
        let entries = count();
        let coin = coins()
            .into_iter()
            .find(|coin| coin.status == OutputStatus::Locked)
            .unwrap();
        let second = coin.tx.unwrap();
        assert_ne!(second, receive);
        let finished = receiver.block_on(receiver.wallet.finished_payment(second));
        let moved = transaction_in(&finished.unwrap());
        let mut made: Vec<_> = coins()
            .into_iter()
            .filter(|coin| coin.status == OutputStatus::Unconfirmed)
            .map(|coin| coin.amount)
            .collect();
        made.sort_unstable();

        let tip = TIP + 3;
        unmine(&receiver.node, &payment, tip);
        receiver.refresh_at(tip);
        let came_back = if expires {
            assert_eq!(state(receive), TxState::Expired, "{case}");
            TxState::Expired
        } else {
            receiver.cancel(receive);
            assert_eq!(state(receive), TxState::Cancelled, "{case}");
            TxState::Confirmed
        };
        let held = coins().into_iter().find(|held| held.id == coin.id).unwrap();
        assert_eq!(held.tx, Some(second), "{case}");
        receiver.refresh_at(tip + 1);
        receiver.refresh_at(tip + 2);

        mine(&receiver.node, &payment, tip + 3);
        let mut expected = vec![coin.amount];
        if second_again {
            mine(&receiver.node, &moved, tip + 3);
            expected = made;
        }
        receiver.refresh_at(tip + 3);
        for height in [tip + 4, tip + 5] {
            receiver.refresh_at(height);
            let balance = receiver.wallet.balance(ACCOUNT).unwrap();
            assert_counts(&balance, &coins(), &expected, &case);
            assert_eq!(state(receive), came_back, "{case}");
            assert_eq!(state(second) == TxState::Confirmed, second_again, "{case}");
            assert_eq!(count(), entries, "{case}");
        }
    }
}

/// Every pair of an end, whether the later payment was posted and whether it is mined again.
fn cases() -> impl Iterator<Item = (bool, bool, bool)> {
    [false, true].into_iter().flat_map(|end| {
        [false, true]
            .into_iter()
            .flat_map(move |posted| [(end, posted, false), (end, posted, true)])
    })
}

/// A send reopened by a reorganisation ends, for an input another wallet spent or for its
/// finished spend back, while a second send holds its change. The change stays stored, linked to
/// the second send. The chain then returns to the first send's block: the change counts again, or
/// is spent by the second send when that is mined too.
#[test]
fn a_send_mined_again_brings_back_the_change_a_later_send_held_when_it_ended() {
    for (recovered, posted, second_again) in cases() {
        let case = format!("recovered {recovered}, posted {posted}, mined again {second_again}");
        let chained = chained((!posted).then_some(MockFailure::HttpStatus(502)));
        let retrying = &chained.retrying;
        let sender = &retrying.sender;
        retrying.node().expect_invalid_pushes();
        let second = retrying.final_transaction_of(chained.second);
        let change = chained.change().amount;
        let entries = chained.entries();
        let left = sender
            .outputs()
            .into_iter()
            .find(|coin| coin.status == OutputStatus::Unconfirmed)
            .unwrap()
            .amount;

        // A recovery is refused while the node may still hold the first push, for ten blocks.
        let mut tip = if recovered { TIP + 11 } else { TIP + 3 };
        chained.reorganised(tip);
        let mut added = 0;
        if recovered {
            sender.harness.block_on(sender.wallet.refresh()).unwrap();
            sender
                .harness
                .block_on(sender.wallet.recover(retrying.tx_id))
                .unwrap();
            added = 2;
            let spend_back = retrying.node().pushed_transactions().pop().unwrap();
            assert_ne!(spend_back.kernels(), chained.first.kernels(), "{case}");
            let mined_at = tip + 1;
            mine(retrying.node(), &spend_back, mined_at);
            tip = mined_at + sender.wallet.minimum_confirmations().unwrap();
            for height in mined_at..=tip {
                retrying.at(height);
            }
            assert_eq!(retrying.state(), TxState::Cancelled, "{case}");
            unmine(retrying.node(), &spend_back, tip);
        } else {
            let funding = retrying.funding;
            retrying.node().update_chain(|chain| {
                for held in &mut chain.outputs {
                    held.spent |= held.commitment == funding;
                }
            });
            for height in [tip, tip + 1, tip + 2] {
                retrying.at(height);
            }
            tip += 2;
            assert_eq!(retrying.state(), TxState::Cancelled, "{case}");
        }

        mine(retrying.node(), &chained.first, tip + 1);
        if second_again {
            mine(retrying.node(), &second, tip + 1);
        }
        retrying.at(tip + 1);
        let expected = if second_again { left } else { change };
        for height in [tip + 2, tip + 3] {
            retrying.at(height);
            let balance = sender.wallet.balance(ACCOUNT).unwrap();
            assert_counts(&balance, &sender.outputs(), &[expected], &case);
            assert_eq!(retrying.state(), TxState::Confirmed, "{case}");
            let second_state = chained.second_state();
            assert_eq!(second_state == TxState::Confirmed, second_again, "{case}");
            assert_eq!(chained.entries(), entries + added, "{case}");
        }
    }
}

/// Another branch replaces the block of a confirmed send, whose input the store holds unspent,
/// as a scan of an earlier version left it. The refresh reopens the send, which holds its input
/// again: spendable, another payment could take it while the send can still be
/// mined.
#[test]
fn a_reopened_send_holds_the_input_a_scan_found_unspent() {
    let chained = chained(None);
    let retrying = &chained.retrying;
    let second = retrying.final_transaction_of(chained.second);
    mine(retrying.node(), &second, TIP + 2);
    retrying.at(TIP + 2);
    assert_eq!(chained.second_state(), TxState::Confirmed);

    unmine(retrying.node(), &second, TIP + 3);
    let unspent = OutputRecord {
        status: OutputStatus::Unspent,
        ..chained.change()
    };
    retrying
        .sender
        .store
        .write(|repos| repos.put_output(&unspent))
        .unwrap();

    for height in [TIP + 3, TIP + 4, TIP + 5] {
        retrying.at(height);
        assert_eq!(chained.second_state(), TxState::Posted);
        let change = chained.change();
        assert_eq!(change.status, OutputStatus::Locked);
        assert_eq!(change.tx, Some(chained.second));
    }

    mine(retrying.node(), &second, TIP + 6);
    retrying.at(TIP + 6);
    assert_eq!(chained.second_state(), TxState::Confirmed);
}

/// A send mined in the block that made its input: another branch keeps the input and drops the
/// send. The input, as high as the send was, does not show the send on chain, so the send is
/// open again and holds it.
#[test]
fn a_send_dropped_from_the_block_of_its_input_is_open_again() {
    let chained = chained(None);
    let retrying = &chained.retrying;
    let second = retrying.final_transaction_of(chained.second);
    mine(retrying.node(), &second, TIP + 1);
    retrying.at(TIP + 1);
    assert_eq!(chained.second_state(), TxState::Confirmed);

    unmine(retrying.node(), &second, TIP + 3);

    for height in [TIP + 3, TIP + 4, TIP + 5] {
        retrying.at(height);
        assert_eq!(chained.second_state(), TxState::Posted);
        let change = chained.change();
        assert_eq!(change.status, OutputStatus::Locked);
        assert_eq!(change.tx, Some(chained.second));
    }
}

/// A cancelled send released its input, and a refresh misses the input while the node gives no
/// kernels: the block that made it was replaced, or the node left it out of its answers. The
/// send may have been mined, so the input is stored as spent with no entry of another wallet's
/// spend. Found again, it counts again.
#[test]
fn a_released_input_missed_while_the_node_gives_no_kernels_counts_again() {
    for replaced in [true, false] {
        let chained = chained(Some(MockFailure::PoolRefused));
        let retrying = &chained.retrying;
        let sender = &retrying.sender;
        sender
            .harness
            .block_on(sender.wallet.cancel(chained.second))
            .unwrap();
        assert_eq!(chained.change().status, OutputStatus::Unspent);
        let entries = chained.entries();

        let left_out = chained.change;
        let mut kept = Vec::new();
        if replaced {
            chained.reorganised(TIP + 3);
        } else {
            retrying.node().update_chain(|chain| {
                kept = chain.outputs.clone();
                chain.outputs.retain(|held| held.commitment != left_out);
                chain.tip.height = Height::new(TIP + 3);
            });
        }
        retrying
            .node()
            .fail_every("get_kernel", MockFailure::Unreachable);
        let _ = sender.harness.block_on(sender.wallet.refresh());
        retrying.node().stop_failing("get_kernel");

        if replaced {
            mine(retrying.node(), &chained.first, TIP + 4);
        } else {
            retrying
                .node()
                .update_chain(|chain| chain.outputs = kept.clone());
        }
        for height in [TIP + 4, TIP + 5] {
            retrying.at(height);
        }

        let change = chained.change();
        assert_eq!(change.status, OutputStatus::Unspent, "replaced {replaced}");
        let balance = sender.wallet.balance(ACCOUNT).unwrap();
        let case = format!("replaced {replaced}");
        assert_counts(&balance, &sender.outputs(), &[change.amount], &case);
        assert_eq!(retrying.state(), TxState::Confirmed, "{case}");
        assert_eq!(chained.entries(), entries, "{case}");
    }
}

/// Gives the funding coin of key `child` on the chain a proof the wallet can rewind, so a scan
/// finds the coin.
fn prove_funding(sender: &Sender, child: u32) {
    let built = create_output(
        &sender.keychain,
        &ProofBuilder::new(&sender.keychain).unwrap(),
        FUNDING,
        &Identifier::new(3, [0, 0, child, 0]).unwrap(),
        SwitchCommitment::Regular,
    )
    .unwrap();
    sender.harness.node.update_chain(|chain| {
        let held = chain
            .outputs
            .iter_mut()
            .find(|held| held.commitment == built.commitment)
            .unwrap();
        held.proof = built.proof.clone();
    });
}

/// A confirmed send of the wallet's one coin, with a second coin of `FUNDING` beside it. A
/// scan finds the send's input once it is unspent again.
fn confirmed_beside_a_spare() -> (Retrying, Transaction, Commitment) {
    let retrying = Retrying::posted();
    let sender = &retrying.sender;
    prove_funding(sender, 0);
    let transaction = retrying.final_transaction();
    mine(retrying.node(), &transaction, TIP + 1);
    let before = sender.outputs();
    sender.fund(1, FUNDING);
    let spare = sender
        .outputs()
        .into_iter()
        .find(|coin| before.iter().all(|held| held.id != coin.id))
        .unwrap()
        .id
        .commitment;
    retrying.at(TIP + 1);
    assert_eq!(retrying.state(), TxState::Confirmed);
    assert_eq!(retrying.funding_status(), OutputStatus::Spent);
    (retrying, transaction, spare)
}

fn coin(retrying: &Retrying, commitment: Commitment) -> OutputRecord {
    retrying
        .sender
        .outputs()
        .into_iter()
        .find(|coin| coin.id.commitment == commitment)
        .unwrap()
}

/// Scans from height 0 in pages of `page_size` outputs.
fn full_scan(retrying: &Retrying, page_size: u64) -> Result<ScanSummary, ScanError> {
    let sender = &retrying.sender;
    let options = ScanOptions {
        page_size: NonZeroU64::new(page_size).unwrap(),
        ..ScanOptions::restore(Network::Floonet)
    };
    sender
        .harness
        .block_on(sender.wallet.scan(options, &ScanCancel::new()))
}

/// The change of `transaction`, the first send.
fn change_of(retrying: &Retrying, transaction: &Transaction) -> Commitment {
    let own = retrying.sender.outputs();
    transaction
        .outputs()
        .iter()
        .map(|output| output.commitment)
        .find(|made| own.iter().any(|coin| coin.id.commitment == *made))
        .unwrap()
}

/// Sends with every free coin: the send takes `free`, so not the input of the first send.
fn assert_next_send_takes(retrying: &Retrying, free: &[Commitment]) {
    assert!(!free.contains(&retrying.funding));
    // The send takes every coin that is free.
    let sender = &retrying.sender;
    let receiver = Receiver::new(OTHER_RECEIVER_MNEMONIC, TIP + 3);
    let request = SendRequest {
        minimum_confirmations: 1,
        strategy: SelectionStrategy::All,
        ..SendRequest::new(ACCOUNT, Amount::new(FUNDING / 2))
    };
    let (second, _) = answered_send_of(
        &sender.harness,
        &sender.wallet,
        &sender.peer,
        &receiver,
        request,
    );

    let taken: BTreeSet<_> = sender
        .outputs()
        .into_iter()
        .filter(|coin| coin.tx == Some(second) && coin.status == OutputStatus::Locked)
        .map(|coin| coin.id.commitment)
        .collect();
    assert_eq!(taken, free.iter().copied().collect());
}

/// Scans from height 1: such a scan does not end with a refresh.
fn scan_from_height_1(retrying: &Retrying) {
    let sender = &retrying.sender;
    let options = ScanOptions {
        start: ScanStart::Height(Height::new(1)),
        ..ScanOptions::restore(Network::Floonet)
    };
    sender
        .harness
        .block_on(sender.wallet.scan(options, &ScanCancel::new()))
        .unwrap();
}

/// The state changes of the first send that `scan` reports, as `(from, to)`.
fn changes_during(retrying: &Retrying, scan: impl FnOnce()) -> Vec<(TxState, TxState)> {
    let mut events = retrying.sender.wallet.subscribe();
    scan();
    std::iter::from_fn(|| events.try_recv().ok())
        .filter_map(|event| match event {
            Event::Transaction(change) if change.tx_id == retrying.tx_id => {
                Some((change.from, change.to))
            }
            _ => None,
        })
        .collect()
}

/// The first send is open again and holds its input.
fn assert_reopened(retrying: &Retrying) {
    let input = coin(retrying, retrying.funding);
    assert_eq!(
        (retrying.state(), input.status, input.tx),
        (TxState::Posted, OutputStatus::Locked, Some(retrying.tx_id))
    );
}

const REOPENED: [(TxState, TxState); 1] = [(TxState::Confirmed, TxState::Posted)];

// The scan is the first to see the reorganisation, and no other payment is open.
both_stores!(a_full_scan_reopens_the_confirmed_send_whose_input_it_finds_unspent);
fn a_full_scan_reopens_the_confirmed_send_whose_input_it_finds_unspent() {
    let (retrying, transaction, _) = confirmed_beside_a_spare();
    let entries = retrying.sender.transactions().len();
    unmine(retrying.node(), &transaction, TIP + 3);

    let changes = changes_during(&retrying, || {
        let summary = full_scan(&retrying, 1_000).unwrap();
        assert_eq!(summary.revived, 0, "the coin is held: {summary:?}");
    });

    assert_eq!(changes, REOPENED);
    assert_reopened(&retrying);
    assert_eq!(retrying.sender.transactions().len(), entries);

    mine(retrying.node(), &transaction, TIP + 4);
    retrying.at(TIP + 4);
    assert_eq!(retrying.state(), TxState::Confirmed);
    assert_eq!(retrying.funding_status(), OutputStatus::Spent);
}

both_stores!(a_send_after_a_full_scan_leaves_the_input_of_a_reorged_send);
fn a_send_after_a_full_scan_leaves_the_input_of_a_reorged_send() {
    let (retrying, transaction, spare) = confirmed_beside_a_spare();
    unmine(retrying.node(), &transaction, TIP + 3);
    full_scan(&retrying, 1_000).unwrap();

    assert_next_send_takes(&retrying, &[spare]);
}

// The first run stores the page with the input and stops; the next one resumes after it.
both_stores!(an_interrupted_full_scan_holds_the_input_of_a_reorged_send);
fn an_interrupted_full_scan_holds_the_input_of_a_reorged_send() {
    for resumed in [false, true] {
        let (retrying, transaction, spare) = confirmed_beside_a_spare();
        unmine(retrying.node(), &transaction, TIP + 3);
        retrying.node().fail_next_after(
            "get_unspent_outputs",
            "get_unspent_outputs",
            MockFailure::Unreachable,
        );

        let changes = changes_during(&retrying, || {
            let stopped = full_scan(&retrying, 1).unwrap_err();
            assert!(matches!(stopped, ScanError::Node(_)), "{stopped:?}");
            assert_reopened(&retrying);
            if resumed {
                full_scan(&retrying, 1).unwrap();
            }
        });

        assert_eq!(changes, REOPENED, "resumed {resumed}");
        assert_reopened(&retrying);
        assert_next_send_takes(&retrying, &[spare]);
    }
}

both_stores!(a_send_after_a_full_scan_whose_refresh_failed_leaves_the_input_of_a_reorged_send);
fn a_send_after_a_full_scan_whose_refresh_failed_leaves_the_input_of_a_reorged_send() {
    let (retrying, transaction, spare) = confirmed_beside_a_spare();
    unmine(retrying.node(), &transaction, TIP + 3);
    retrying
        .node()
        .fail_next_after("get_unspent_outputs", "get_tip", MockFailure::Unreachable);
    full_scan(&retrying, 1_000).unwrap();

    assert_reopened(&retrying);
    assert_next_send_takes(&retrying, &[spare]);
}

both_stores!(a_send_after_a_scan_from_a_height_leaves_the_input_of_a_reorged_send);
fn a_send_after_a_scan_from_a_height_leaves_the_input_of_a_reorged_send() {
    let (retrying, transaction, spare) = confirmed_beside_a_spare();
    unmine(retrying.node(), &transaction, TIP + 3);
    scan_from_height_1(&retrying);

    assert_reopened(&retrying);
    assert_next_send_takes(&retrying, &[spare]);
}

both_stores!(a_scan_whose_kernel_lookup_fails_stores_nothing_from_the_page);
fn a_scan_whose_kernel_lookup_fails_stores_nothing_from_the_page() {
    let (retrying, transaction, _) = confirmed_beside_a_spare();
    unmine(retrying.node(), &transaction, TIP + 3);
    let sender = &retrying.sender;
    let stored = || {
        let checkpoint = sender.read(|repos| repos.setting("scan.checkpoint"));
        (sender.outputs(), sender.transactions(), checkpoint)
    };
    let before = stored();
    retrying
        .node()
        .fail_next_after("get_outputs", "get_kernel", MockFailure::Unreachable);

    let failed = full_scan(&retrying, 1_000).unwrap_err();

    assert!(matches!(failed, ScanError::Node(_)), "{failed:?}");
    assert_eq!(stored(), before);

    full_scan(&retrying, 1_000).unwrap();
    assert_reopened(&retrying);
}

// The payment is mined again after the node gave its input as unspent.
both_stores!(a_scan_overtaken_by_the_block_of_the_send_ends_with_the_send_confirmed);
fn a_scan_overtaken_by_the_block_of_the_send_ends_with_the_send_confirmed() {
    let (retrying, transaction, _) = confirmed_beside_a_spare();
    unmine(retrying.node(), &transaction, TIP + 3);
    retrying.node().after_next("get_outputs", move |chain| {
        mine_on(chain, &transaction, TIP + 4);
    });

    full_scan(&retrying, 1_000).unwrap();

    assert_eq!(retrying.state(), TxState::Confirmed);
    assert_eq!(retrying.funding_status(), OutputStatus::Spent);
}

// A coin with no payment linked stands for one a scan restored: only the slate of the send
// names its spender.
both_stores!(a_scan_holds_both_inputs_of_a_reorged_send_and_reopens_it_once);
fn a_scan_holds_both_inputs_of_a_reorged_send_and_reopens_it_once() {
    for (page_size, linked) in [(1_000, true), (1_000, false), (1, true), (1, false)] {
        let case = format!("pages of {page_size}, linked {linked}");
        let retrying = Retrying::posted_with_two_inputs();
        let sender = &retrying.sender;
        for child in [0, 1] {
            prove_funding(sender, child);
        }
        let transaction = retrying.final_transaction();
        assert_eq!(transaction.inputs().len(), 2, "{case}");
        mine(retrying.node(), &transaction, TIP + 1);
        retrying.at(TIP + 1);
        assert_eq!(retrying.state(), TxState::Confirmed, "{case}");
        if !linked {
            for input in transaction.inputs() {
                let unlinked = OutputRecord {
                    tx: None,
                    ..coin(&retrying, input.commitment)
                };
                sender
                    .store
                    .write(|repos| repos.put_output(&unlinked))
                    .unwrap();
            }
        }
        unmine(retrying.node(), &transaction, TIP + 3);

        let changes = changes_during(&retrying, || {
            let summary = full_scan(&retrying, page_size).unwrap();
            assert_eq!(summary.revived, 0, "{case}: {summary:?}");
        });

        assert_eq!(changes, REOPENED, "{case}");
        for input in transaction.inputs() {
            let held = coin(&retrying, input.commitment);
            assert_eq!(
                (held.status, held.tx),
                (OutputStatus::Locked, Some(retrying.tx_id)),
                "{case}"
            );
        }
    }
}

both_stores!(a_scan_that_deletes_unconfirmed_outputs_keeps_the_send_it_reopened);
fn a_scan_that_deletes_unconfirmed_outputs_keeps_the_send_it_reopened() {
    let (retrying, transaction, _) = confirmed_beside_a_spare();
    unmine(retrying.node(), &transaction, TIP + 3);
    let sender = &retrying.sender;
    let options = ScanOptions {
        delete_unconfirmed: true,
        ..ScanOptions::restore(Network::Floonet)
    };

    let (_, report) = sender
        .harness
        .block_on(sender.wallet.scan_with_report(options, &ScanCancel::new()))
        .unwrap();

    let conflicts: Vec<_> = report
        .unwrap()
        .conflicts
        .iter()
        .map(|conflict| (conflict.tx_id, conflict.action))
        .collect();
    assert_eq!(conflicts, [(retrying.tx_id, ConflictAction::Listed)]);
    assert_reopened(&retrying);
    let change = coin(&retrying, change_of(&retrying, &transaction));
    assert_eq!(change.status, OutputStatus::Unconfirmed);
}

both_stores!(a_scan_and_a_refresh_that_see_a_reorg_first_count_the_same);
fn a_scan_and_a_refresh_that_see_a_reorg_first_count_the_same() {
    let balances = |scans: bool| {
        let (retrying, transaction, _) = confirmed_beside_a_spare();
        unmine(retrying.node(), &transaction, TIP + 3);
        if scans {
            full_scan(&retrying, 1_000).unwrap();
        } else {
            retrying.at(TIP + 3);
        }
        let mut balances = vec![retrying.sender.wallet.balance(ACCOUNT).unwrap()];
        for height in [TIP + 4, TIP + 5] {
            retrying.at(height);
            balances.push(retrying.sender.wallet.balance(ACCOUNT).unwrap());
        }
        balances
    };

    assert_eq!(balances(true), balances(false));
}

// The send stays mined, and its input's commitment is on the chain again in a later block.
both_stores!(a_scan_frees_an_input_paid_again_while_the_send_stays_on_chain);
fn a_scan_frees_an_input_paid_again_while_the_send_stays_on_chain() {
    let (retrying, _, _) = confirmed_beside_a_spare();
    let funding = retrying.funding;
    retrying.node().update_chain(|chain| {
        let last = chain.outputs.iter().map(|held| held.mmr_index).max();
        let paid = chain
            .outputs
            .iter_mut()
            .find(|held| held.commitment == funding)
            .unwrap();
        paid.spent = false;
        paid.height = Height::new(TIP + 2);
        paid.mmr_index = last.unwrap() + 1;
        chain.tip.height = Height::new(TIP + 3);
    });

    let summary = full_scan(&retrying, 1_000).unwrap();

    assert_eq!(summary.revived, 1);
    assert_eq!(retrying.state(), TxState::Confirmed);
    assert_eq!(retrying.funding_status(), OutputStatus::Unspent);
    for height in [TIP + 3, TIP + 4, TIP + 5] {
        retrying.at(height);
        assert_eq!(retrying.state(), TxState::Confirmed);
        assert_eq!(retrying.funding_status(), OutputStatus::Unspent);
    }
}

// The next refresh comes too late to look at the payment itself.
both_stores!(a_scan_reopens_a_send_in_the_last_block_a_refresh_would_recheck_it);
fn a_scan_reopens_a_send_in_the_last_block_a_refresh_would_recheck_it() {
    let (retrying, transaction, _) = confirmed_beside_a_spare();
    unmine(retrying.node(), &transaction, TIP + 1 + 1_439);
    // The wallet refuses a tip its clock does not allow for.
    retrying
        .sender
        .harness
        .clock
        .advance(jiff::SignedDuration::from_hours(25));

    scan_from_height_1(&retrying);

    assert_reopened(&retrying);
    for height in [TIP + 1_441, TIP + 1_442] {
        retrying.at(height);
        assert_reopened(&retrying);
    }
}

// A refresh looks again at a payment for 1,440 blocks; later only the scan can free its input.
both_stores!(a_full_scan_frees_the_input_of_a_send_a_refresh_no_longer_rechecks);
fn a_full_scan_frees_the_input_of_a_send_a_refresh_no_longer_rechecks() {
    for (blocks, state, status) in [
        (1_439, TxState::Posted, OutputStatus::Locked),
        (1_440, TxState::Confirmed, OutputStatus::Unspent),
    ] {
        let (retrying, transaction, _) = confirmed_beside_a_spare();
        unmine(retrying.node(), &transaction, TIP + 1 + blocks);
        // The wallet refuses a tip its clock does not allow for.
        retrying
            .sender
            .harness
            .clock
            .advance(jiff::SignedDuration::from_hours(25));

        full_scan(&retrying, 1_000).unwrap();

        assert_eq!(
            (retrying.state(), retrying.funding_status()),
            (state, status),
            "{blocks} blocks after it confirmed"
        );
    }
}
