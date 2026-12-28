// SPDX-License-Identifier: Apache-2.0
//! The payer's side of an invoice once it has answered with an I2: the issuer can still post
//! the payment, so a cancel asks the node first and then refuses it, and only a spend back
//! ends it. And the payer refuses an invoice whose kernel the chain could not take yet.

// Tests may unwrap, index and panic (docs/rules.md), including in helpers that clippy does not
// treat as test code.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use crate::invoice_harness as harness;
use crate::support;

use harness::{ACCOUNT, FUNDING, ISSUER_MNEMONIC, PAYER_MNEMONIC, Party};
use lepic_node::mock::{ChainOutput, ChainState, MockFailure, MockNode};
use lepic_node::{LocatedKernel, NodeVersion, Tip};
use lepic_primitives::amount::{Amount, Fee, Height};
use lepic_primitives::hash::Hash;
use lepic_primitives::tx::Transaction;
use lepic_slate::codec::{MediaType, WireSlate};
use lepic_store::{
    OutputRecord, OutputStatus, RecoveryState, SlateStage, StoreError, StoredSlate, TxDirection,
    TxId, TxState, WalletStore,
};
use lepic_wallet::chain::SLATE_LEAD_BLOCKS;
use lepic_wallet::details::CancelledReason;
use lepic_wallet::invoice::{INVOICE_TTL_MARGIN_BLOCKS, InvoiceError, PayRequest};
use lepic_wallet::selection::SelectionStrategy;
use lepic_wallet::send::SendRequest;
use lepic_wallet::{SharedRng, WalletError};
use rand::SeedableRng;
use rand::rngs::StdRng;
use serde_json::Value;
use uuid::Uuid;

const AMOUNT: u64 = 300_000_000;
const TIP: u64 = 4;

fn node() -> MockNode {
    MockNode::from_chain(ChainState::new(
        NodeVersion {
            node_version: "4.0.4".to_owned(),
            block_header_version: 6,
        },
        Tip {
            height: Height::new(TIP),
            last_block_pushed: Hash::from_slice(&[0; 32]).unwrap(),
        },
    ))
}

fn request() -> PayRequest {
    PayRequest {
        minimum_confirmations: 1,
        strategy: SelectionStrategy::Smallest,
        ..PayRequest::new(ACCOUNT, Amount::new(AMOUNT))
    }
}

/// `wire` with its JSON changed by `change`.
fn tampered(wire: &WireSlate, change: impl FnOnce(&mut Value)) -> WireSlate {
    let mut slate: Value = serde_json::from_str(wire.as_text().unwrap()).unwrap();
    change(&mut slate);
    WireSlate::text(MediaType::JSON, slate.to_string())
}

struct Invoice {
    node: MockNode,
    issuer: Party,
    payer: Party,
    slate_id: Uuid,
    i1: WireSlate,
}

impl Invoice {
    /// An invoice issued and delivered, and a payer holding one coinbase output at child 0.
    fn issued() -> Self {
        Self::issued_with_ttl(None)
    }

    fn issued_with_ttl(ttl_blocks: Option<u64>) -> Self {
        Self::issued_with(ttl_blocks, |node| Party::new(PAYER_MNEMONIC, node))
    }

    /// An invoice issued and delivered to a payer whose RNG does not repeat, so it can build
    /// a slate of its own after the payment.
    fn issued_to_fresh_payer() -> Self {
        Self::issued_with(None, |node| {
            Party::with_rng(
                PAYER_MNEMONIC,
                node,
                SharedRng::new(StdRng::seed_from_u64(7)),
            )
        })
    }

    fn issued_with(ttl_blocks: Option<u64>, payer: impl FnOnce(&MockNode) -> Party) -> Self {
        let node = node();
        let issuer = Party::new(ISSUER_MNEMONIC, &node);
        let issued = issuer.issue_with_ttl(AMOUNT, None, ttl_blocks).unwrap();
        let i1 = issuer.delivered().unwrap();
        let payer = payer(&node);
        payer.fund(0, FUNDING);
        payer.set_next_child(1);
        Self {
            node,
            issuer,
            payer,
            slate_id: Uuid::from_bytes(*issued.slate_id.as_bytes()),
            i1,
        }
    }

    fn payment(&self) -> Option<(TxId, TxState)> {
        self.payer
            .read(|repos| repos.transaction_by_slate(self.slate_id, TxDirection::Outgoing))
            .map(|stored| (stored.id, stored.entry.state))
    }

    fn outputs(&self) -> Vec<OutputRecord> {
        self.payer.read(|repos| repos.outputs(ACCOUNT, None))
    }

    fn change(&self) -> Vec<OutputRecord> {
        self.outputs()
            .into_iter()
            .filter(|output| output.amount.value() != FUNDING)
            .collect()
    }

    /// The payment as the issuer posted it.
    fn posted(&self) -> Transaction {
        self.node.pushed_transactions()[0].clone()
    }

    fn mined_at(&self, height: u64) {
        let posted = self.posted();
        self.node.update_chain(|chain| {
            chain.tip.height = Height::new(height);
            for (position, output) in posted.outputs().iter().enumerate() {
                crate::support::mine_output(
                    chain,
                    ChainOutput {
                        commitment: output.commitment,
                        features: output.features,
                        proof: output.proof.clone(),
                        height: Height::new(height),
                        mmr_index: 2 + position as u64,
                        spent: false,
                    },
                );
            }
            chain.kernels.push(LocatedKernel {
                kernel: posted.kernels()[0],
                height: Height::new(height),
                mmr_index: 1,
            });
        });
    }
}

#[test]
fn a_payer_cancel_after_the_i2_needs_a_spend_back_and_the_issuers_post_confirms_it() {
    let invoice = Invoice::issued();
    let i2 = invoice.payer.pay(&invoice.i1, request()).unwrap().reply;
    let (tx_id, _) = invoice.payment().unwrap();
    let change_before = invoice.change();
    assert_eq!(change_before.len(), 1);
    let outputs = invoice.outputs();
    let details = invoice
        .payer
        .block_on(invoice.payer.wallet.transaction_details(tx_id))
        .unwrap();
    assert!(details.needs_spend_back);
    assert!(details.recoverable);

    let error = invoice
        .payer
        .block_on(invoice.payer.wallet.cancel(tx_id))
        .unwrap_err();
    assert!(
        matches!(error, WalletError::NeedsSpendBack(id) if id == tx_id),
        "{error:?}"
    );
    assert_eq!(invoice.payment(), Some((tx_id, TxState::Sent)));
    assert_eq!(
        invoice.outputs(),
        outputs,
        "the refused cancel changes nothing"
    );

    // The issuer still holds the I2, finalizes it, and the chain mines the I3.
    invoice.issuer.finalize(&i2).unwrap();
    invoice.mined_at(TIP + 1);
    invoice
        .payer
        .block_on(invoice.payer.wallet.refresh())
        .unwrap();

    assert_eq!(invoice.payment(), Some((tx_id, TxState::Confirmed)));
    let change = invoice.change();
    assert_eq!(change.len(), 1, "{change:?}");
    assert_eq!(change[0].id, change_before[0].id);
    assert_eq!(change[0].amount, change_before[0].amount);
    assert_eq!(change[0].status, OutputStatus::Unspent);
    assert_eq!(change[0].height, Height::new(TIP + 1));
}

#[test]
fn a_payer_cancel_after_the_i2_is_refused_while_the_node_pool_holds_the_issuers_post() {
    let invoice = Invoice::issued();
    let i2 = invoice.payer.pay(&invoice.i1, request()).unwrap().reply;
    let (tx_id, _) = invoice.payment().unwrap();
    invoice.issuer.finalize(&i2).unwrap();
    let posted = invoice.posted();
    invoice.node.update_chain(|chain| chain.pool.push(posted));
    let outputs = invoice.outputs();

    let error = invoice
        .payer
        .block_on(invoice.payer.wallet.cancel(tx_id))
        .unwrap_err();

    assert!(
        matches!(error, WalletError::InPool(id) if id == tx_id),
        "{error:?}"
    );
    assert_eq!(invoice.payment(), Some((tx_id, TxState::Sent)));
    assert_eq!(invoice.outputs(), outputs);
}

fn locked_at(wire: &WireSlate, height: u64) -> WireSlate {
    tampered(wire, |slate| {
        slate["lock_height"] = Value::String(height.to_string());
        let kernel = &mut slate["tx"]["body"]["kernels"][0];
        kernel["features"] = Value::String("HeightLocked".to_owned());
        kernel["lock_height"] = Value::String(height.to_string());
    })
}

#[test]
fn refuses_an_invoice_whose_kernel_is_locked_above_the_tip_and_stores_nothing() {
    let invoice = Invoice::issued();
    let outputs = invoice.outputs();
    let far = TIP + 1_000_000;

    let error = invoice
        .payer
        .pay(&locked_at(&invoice.i1, far), request())
        .unwrap_err();

    assert!(
        matches!(
            error,
            InvoiceError::LockedUntil { lock_height, tip }
                if lock_height == Height::new(far) && tip == Height::new(TIP)
        ),
        "{error:?}"
    );
    assert_eq!(invoice.payment(), None);
    assert_eq!(invoice.outputs(), outputs);
    assert!(
        invoice
            .payer
            .read(|repos| repos.slates(invoice.slate_id))
            .is_empty()
    );
}

/// What a payment of the invoice asked for as `request` costs, as an estimate tells it.
fn estimated_fee(payer: &Party, request: &PayRequest) -> Fee {
    let send = SendRequest {
        minimum_confirmations: request.minimum_confirmations,
        strategy: request.strategy,
        change_outputs: request.change_outputs,
        ..SendRequest::new(ACCOUNT, request.amount)
    };
    payer
        .block_on(
            payer
                .wallet
                .estimate_fee(request.amount, send.selection_options()),
        )
        .unwrap()
        .fee
}

#[test]
fn a_payment_above_its_maximum_fee_stores_and_locks_nothing() {
    let invoice = Invoice::issued();
    let outputs = invoice.outputs();
    let needed = estimated_fee(&invoice.payer, &request());
    let below = Fee::new(needed.value() - 1);

    let error = invoice
        .payer
        .pay(
            &invoice.i1,
            PayRequest {
                max_fee: Some(below),
                ..request()
            },
        )
        .unwrap_err();

    assert!(
        matches!(
            error,
            InvoiceError::FeeAboveMaximum { fee, max_fee } if fee == needed && max_fee == below
        ),
        "{error:?}"
    );
    assert_eq!(invoice.payment(), None);
    assert_eq!(invoice.outputs(), outputs);
    assert!(
        invoice
            .payer
            .read(|repos| repos.slates(invoice.slate_id))
            .is_empty()
    );
}

#[test]
fn a_payment_costs_what_its_estimate_said() {
    for strategy in [SelectionStrategy::Smallest, SelectionStrategy::All] {
        for change_outputs in [1, 2, 10] {
            let invoice = Invoice::issued();
            let asked = PayRequest {
                strategy,
                change_outputs: change_outputs.try_into().unwrap(),
                ..request()
            };
            let estimate = estimated_fee(&invoice.payer, &asked);

            let paid = invoice
                .payer
                .pay(
                    &invoice.i1,
                    PayRequest {
                        max_fee: Some(estimate),
                        ..asked
                    },
                )
                .unwrap();

            assert_eq!(paid.slate.fee(), estimate, "{strategy:?} {change_outputs}");
        }
    }
}

#[test]
fn refuses_an_invoice_locked_one_block_above_the_tip() {
    let invoice = Invoice::issued();

    let error = invoice
        .payer
        .pay(&locked_at(&invoice.i1, TIP + 1), request())
        .unwrap_err();

    assert!(
        matches!(error, InvoiceError::LockedUntil { .. }),
        "{error:?}"
    );
}

#[test]
fn pays_an_invoice_whose_lock_height_the_chain_has_reached() {
    let invoice = Invoice::issued();

    invoice
        .payer
        .pay(&locked_at(&invoice.i1, TIP), request())
        .unwrap();

    assert!(matches!(invoice.payment(), Some((_, TxState::Sent))));
}

/// `wire` with its slate height set to `height`.
fn created_at(wire: &WireSlate, height: u64) -> WireSlate {
    tampered(wire, |slate| {
        slate["height"] = Value::String(height.to_string());
    })
}

#[test]
fn refuses_an_invoice_created_above_the_tip_and_stores_nothing() {
    let invoice = Invoice::issued();
    let outputs = invoice.outputs();
    let ahead = 1_000_000_000_000;

    let error = invoice
        .payer
        .pay(&created_at(&invoice.i1, ahead), request())
        .unwrap_err();

    assert!(
        matches!(
            error,
            InvoiceError::AheadOfTip { height, limit }
                if height == Height::new(ahead) && limit > Height::new(TIP)
        ),
        "{error:?}"
    );
    assert_eq!(invoice.payment(), None);
    assert_eq!(invoice.outputs(), outputs);
    assert!(
        invoice
            .payer
            .read(|repos| repos.slates(invoice.slate_id))
            .is_empty()
    );
}

#[test]
fn pays_an_invoice_created_above_a_lagging_node_tip_at_its_own_height() {
    let invoice = Invoice::issued();

    let i2 = invoice
        .payer
        .pay(
            &created_at(&invoice.i1, TIP + 10 * SLATE_LEAD_BLOCKS),
            request(),
        )
        .unwrap()
        .slate;

    assert!(matches!(invoice.payment(), Some((_, TxState::Sent))));
    assert_eq!(i2.height(), Height::new(TIP));
}

#[test]
fn a_payment_stored_with_a_height_above_the_tip_is_looked_up_and_needs_a_spend_back() {
    let invoice = Invoice::issued();
    invoice.payer.pay(&invoice.i1, request()).unwrap();
    let (tx_id, _) = invoice.payment().unwrap();
    // As a database written before slate heights were checked may hold one: a copy of the
    // payment whose I2 has a height far above any chain.
    let id = Uuid::from_u128(7);
    let copy = invoice
        .payer
        .store()
        .write(|repos| {
            let mut entry = repos.transaction(tx_id)?.unwrap();
            let i2 = repos
                .slate(entry.slate_id.unwrap(), SlateStage::Invoice2)?
                .unwrap();
            let mut slate: Value = serde_json::from_slice(&i2.bytes).unwrap();
            slate["id"] = Value::String(id.to_string());
            slate["height"] = Value::String("1000000000000".to_owned());
            entry.slate_id = Some(id);
            let copy = repos.insert_transaction(&entry)?;
            repos.insert_slate(&StoredSlate {
                slate_id: id,
                stage: SlateStage::Invoice2,
                codec: i2.codec,
                bytes: slate.to_string().into_bytes(),
            })?;
            Ok::<_, StoreError>(copy)
        })
        .unwrap();

    let error = invoice
        .payer
        .block_on(invoice.payer.wallet.cancel(copy))
        .unwrap_err();

    assert!(
        matches!(error, WalletError::NeedsSpendBack(id) if id == copy),
        "{error:?}"
    );
    let state = invoice.payer.read(|repos| repos.transaction(copy));
    assert_eq!(state.unwrap().state, TxState::Sent);
}

#[test]
fn a_payment_with_no_i2_stored_is_cancelled() {
    let invoice = Invoice::issued();
    invoice.payer.pay(&invoice.i1, request()).unwrap();
    let (tx_id, _) = invoice.payment().unwrap();
    // The payment's entry without the I2 that carries this wallet's signature.
    let unsigned = invoice
        .payer
        .store()
        .write(|repos| {
            let mut entry = repos.transaction(tx_id)?.unwrap();
            entry.slate_id = Some(Uuid::from_u128(8));
            repos.insert_transaction(&entry)
        })
        .unwrap();

    invoice
        .payer
        .block_on(invoice.payer.wallet.cancel(unsigned))
        .unwrap();

    let state = invoice.payer.read(|repos| repos.transaction(unsigned));
    assert_eq!(state.unwrap().state, TxState::Cancelled);
}

#[test]
fn the_issuer_cancels_its_invoice_and_the_payer_of_it_needs_a_spend_back() {
    // `issued` stores no cutoff on the invoice.
    let invoice = Invoice::issued();
    invoice.payer.pay(&invoice.i1, request()).unwrap();
    let (paid, _) = invoice.payment().unwrap();
    let issued = invoice
        .issuer
        .read(|repos| repos.transaction_by_slate(invoice.slate_id, TxDirection::Incoming))
        .unwrap()
        .id;

    invoice
        .issuer
        .block_on(invoice.issuer.wallet.cancel(issued))
        .unwrap();
    let error = invoice
        .payer
        .block_on(invoice.payer.wallet.cancel(paid))
        .unwrap_err();

    let state = invoice.issuer.read(|repos| repos.transaction(issued));
    assert_eq!(state.unwrap().state, TxState::Cancelled);
    assert!(
        matches!(error, WalletError::NeedsSpendBack(id) if id == paid),
        "{error:?}"
    );
    assert_eq!(invoice.payment(), Some((paid, TxState::Sent)));
}

/// Longer than the issuer's margin, so the issuer finalizes at `TIP`.
const TTL_BLOCKS: u64 = 30;

/// The height from which the payer releases a payment whose cutoff is `TIP + TTL_BLOCKS`.
const RELEASE_AT: u64 = TIP + TTL_BLOCKS + INVOICE_TTL_MARGIN_BLOCKS;

/// Puts `party`'s funding output on the node's chain at `mmr_index`, so a refresh finds it.
fn fund_on_chain(node: &MockNode, party: &Party, mmr_index: u64) {
    let output = funding(party);
    node.update_chain(|chain| {
        crate::support::mine_output(
            chain,
            ChainOutput {
                commitment: output.id.commitment,
                features: output.id.features,
                proof: support::some_proof(),
                height: Height::new(1),
                mmr_index,
                spent: false,
            },
        );
    });
}

/// The payer's funding output, as stored.
fn funding(party: &Party) -> OutputRecord {
    party
        .read(|repos| repos.outputs(ACCOUNT, None))
        .into_iter()
        .find(|output| output.amount.value() == FUNDING)
        .unwrap()
}

/// The invoice paid with a TTL, and the I2 the issuer finalized and posted; the node records
/// the post but neither pools nor mines it.
fn paid_with_ttl() -> (Invoice, TxId, Vec<OutputRecord>) {
    let invoice = Invoice::issued();
    let i2 = invoice
        .payer
        .pay(
            &invoice.i1,
            PayRequest {
                ttl_blocks: Some(TTL_BLOCKS),
                ..request()
            },
        )
        .unwrap()
        .reply;
    let (tx_id, _) = invoice.payment().unwrap();
    let change = invoice.change();
    assert_eq!(change.len(), 1);
    invoice.issuer.finalize(&i2).unwrap();
    (invoice, tx_id, change)
}

#[test]
fn a_payment_past_its_ttl_is_not_expired_while_the_node_pool_holds_the_issuers_post() {
    let (invoice, tx_id, change) = paid_with_ttl();
    let posted = invoice.posted();
    invoice.node.update_chain(|chain| {
        chain.pool.push(posted);
        chain.tip.height = Height::new(RELEASE_AT);
    });

    invoice
        .payer
        .block_on(invoice.payer.wallet.refresh())
        .unwrap();

    assert_eq!(invoice.payment(), Some((tx_id, TxState::Sent)));
    assert_eq!(invoice.change(), change);
}

#[test]
fn a_payment_past_its_ttl_stays_open_and_is_confirmed_when_the_issuer_posts_later() {
    let (invoice, tx_id, change_before) = paid_with_ttl();
    invoice
        .node
        .update_chain(|chain| chain.tip.height = Height::new(RELEASE_AT));

    invoice
        .payer
        .block_on(invoice.payer.wallet.refresh())
        .unwrap();
    assert_eq!(invoice.payment(), Some((tx_id, TxState::Sent)));
    assert_eq!(invoice.change(), change_before);
    let details = invoice
        .payer
        .block_on(invoice.payer.wallet.transaction_details(tx_id))
        .unwrap();
    assert_eq!(details.expired_reason, None);
    assert!(details.recoverable);

    // The issuer's post reaches another node, which mines it.
    invoice.mined_at(RELEASE_AT + 1);
    invoice
        .payer
        .block_on(invoice.payer.wallet.refresh())
        .unwrap();

    assert_eq!(invoice.payment(), Some((tx_id, TxState::Confirmed)));
    let change = invoice.change();
    assert_eq!(change.len(), 1, "{change:?}");
    assert_eq!(change[0].id, change_before[0].id);
    assert_eq!(change[0].status, OutputStatus::Unspent);
    assert_eq!(change[0].height, Height::new(RELEASE_AT + 1));
}

/// A second customer, paying the same request.
const OTHER_PAYER_MNEMONIC: &str = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo \
    zoo zoo zoo zoo zoo zoo zoo zoo vote";

#[test]
fn a_second_payment_of_the_same_request_stays_locked_past_the_cutoff_it_was_issued_with() {
    let invoice = Invoice::issued_with_ttl(Some(TTL_BLOCKS));
    let first = invoice.payer.pay(&invoice.i1, request()).unwrap().reply;
    let other = Party::new(OTHER_PAYER_MNEMONIC, &invoice.node);
    other.fund(0, FUNDING);
    other.set_next_child(1);
    fund_on_chain(&invoice.node, &other, 20);
    let second = other.pay(&invoice.i1, request()).unwrap().reply;
    invoice.issuer.finalize(&first).unwrap();
    assert!(matches!(
        invoice.issuer.finalize(&second).unwrap_err(),
        InvoiceError::AlreadyFinalized { .. }
    ));
    let second_payment = || {
        other
            .read(|repos| repos.transaction_by_slate(invoice.slate_id, TxDirection::Outgoing))
            .unwrap()
    };
    let change = || {
        other
            .read(|repos| repos.outputs(ACCOUNT, None))
            .into_iter()
            .filter(|output| output.amount.value() != FUNDING)
            .count()
    };

    // Past the cutoff and its margin the node holds no kernel of it, but the issuer has it
    // signed, so it keeps its change and its input stays locked.
    for tip in [RELEASE_AT - 1, RELEASE_AT, RELEASE_AT + 1] {
        invoice
            .node
            .update_chain(|chain| chain.tip.height = Height::new(tip));
        other.block_on(other.wallet.refresh()).unwrap();
        assert_eq!(second_payment().entry.state, TxState::Sent, "at {tip}");
        assert_eq!(change(), 1, "at {tip}");
        assert_eq!(funding(&other).status, OutputStatus::Locked, "at {tip}");
    }
}

#[test]
fn a_payment_of_a_request_issued_with_a_ttl_is_not_expired_while_the_node_pool_holds_it() {
    let invoice = Invoice::issued_with_ttl(Some(TTL_BLOCKS));
    let i2 = invoice.payer.pay(&invoice.i1, request()).unwrap().reply;
    let (tx_id, _) = invoice.payment().unwrap();
    invoice.issuer.finalize(&i2).unwrap();
    let posted = invoice.posted();
    invoice.node.update_chain(|chain| {
        chain.pool.push(posted);
        chain.tip.height = Height::new(RELEASE_AT);
    });

    invoice
        .payer
        .block_on(invoice.payer.wallet.refresh())
        .unwrap();

    assert_eq!(invoice.payment(), Some((tx_id, TxState::Sent)));
}

#[test]
fn a_payment_the_issuer_posted_just_in_time_is_kept_past_the_cutoff_while_the_post_travels() {
    let invoice = Invoice::issued_with_ttl(Some(TTL_BLOCKS));
    fund_on_chain(&invoice.node, &invoice.payer, 20);
    let i2 = invoice.payer.pay(&invoice.i1, request()).unwrap().reply;
    let (tx_id, _) = invoice.payment().unwrap();
    // The issuer's node is behind: it finalizes and posts at the last height it may.
    let cutoff = TIP + TTL_BLOCKS;
    invoice.node.update_chain(|chain| {
        chain.tip.height = Height::new(cutoff - INVOICE_TTL_MARGIN_BLOCKS - 1);
    });
    invoice.issuer.finalize(&i2).unwrap();

    // The payer's node is past the cutoff and has the post in neither its pool nor its chain.
    for tip in [cutoff, cutoff + 1, RELEASE_AT - 1] {
        invoice
            .node
            .update_chain(|chain| chain.tip.height = Height::new(tip));
        invoice
            .payer
            .block_on(invoice.payer.wallet.refresh())
            .unwrap();
        assert_eq!(invoice.payment(), Some((tx_id, TxState::Sent)), "at {tip}");
        assert_eq!(
            funding(&invoice.payer).status,
            OutputStatus::Locked,
            "at {tip}"
        );
    }

    // The post reaches the payer's node and is mined inside the margin.
    invoice.mined_at(RELEASE_AT);
    invoice
        .payer
        .block_on(invoice.payer.wallet.refresh())
        .unwrap();
    assert_eq!(invoice.payment(), Some((tx_id, TxState::Confirmed)));
}

#[test]
fn a_payment_with_the_payers_earlier_ttl_stays_locked_past_that_cutoff() {
    let invoice = Invoice::issued_with_ttl(Some(10 * TTL_BLOCKS));
    fund_on_chain(&invoice.node, &invoice.payer, 20);
    let i2 = invoice
        .payer
        .pay(
            &invoice.i1,
            PayRequest {
                ttl_blocks: Some(TTL_BLOCKS),
                ..request()
            },
        )
        .unwrap()
        .reply;
    let stored: Value = serde_json::from_str(i2.as_text().unwrap()).unwrap();
    assert_eq!(
        stored["ttl_cutoff_height"],
        (TIP + TTL_BLOCKS).to_string(),
        "the I2 carries the payer's cutoff"
    );
    let (tx_id, _) = invoice.payment().unwrap();

    let change = invoice.change();
    for tip in [RELEASE_AT - 1, RELEASE_AT, RELEASE_AT + 1] {
        invoice
            .node
            .update_chain(|chain| chain.tip.height = Height::new(tip));
        invoice
            .payer
            .block_on(invoice.payer.wallet.refresh())
            .unwrap();
        assert_eq!(invoice.payment(), Some((tx_id, TxState::Sent)), "at {tip}");
        assert_eq!(invoice.change(), change, "at {tip}");
        assert_eq!(
            funding(&invoice.payer).status,
            OutputStatus::Locked,
            "at {tip}"
        );
    }
}

#[test]
fn a_paid_invoice_is_spent_back_to_the_count() {
    let invoice = Invoice::issued_to_fresh_payer();
    invoice.payer.pay(&invoice.i1, request()).unwrap();
    let (tx_id, _) = invoice.payment().unwrap();
    let wallet = &invoice.payer.wallet;
    assert_eq!(funding(&invoice.payer).status, OutputStatus::Locked);

    let recovery =
        crate::recover::recovering(invoice.payer.block_on(wallet.recover(tx_id)).unwrap());

    assert_eq!(recovery.state, RecoveryState::Posted);
    let funding_output = funding(&invoice.payer);
    assert_eq!(funding_output.status, OutputStatus::Locked);
    assert_eq!(funding_output.tx, Some(tx_id));
    // The issuer never posted the payment: the node took only the recovery.
    let pushed = invoice.node.pushed_transactions();
    assert_eq!(pushed.len(), 1);
    let inputs: Vec<_> = pushed[0]
        .inputs()
        .iter()
        .map(|input| input.commitment)
        .collect();
    assert_eq!(inputs, [funding_output.id.commitment]);

    invoice.node.update_chain(|chain| {
        for (position, output) in pushed[0].outputs().iter().enumerate() {
            crate::support::mine_output(
                chain,
                ChainOutput {
                    commitment: output.commitment,
                    features: output.features,
                    proof: output.proof.clone(),
                    height: Height::new(TIP + 1),
                    mmr_index: 2 + position as u64,
                    spent: false,
                },
            );
        }
        chain.kernels.push(LocatedKernel {
            kernel: pushed[0].kernels()[0],
            height: Height::new(TIP + 1),
            mmr_index: 1,
        });
    });
    let count = wallet.minimum_confirmations().unwrap();
    for height in TIP + 1..=TIP + count {
        invoice
            .node
            .update_chain(|chain| chain.tip.height = Height::new(height));
        invoice.payer.block_on(wallet.refresh()).unwrap();
    }

    let done = invoice.payer.read(|repos| repos.recovery(tx_id)).unwrap();
    assert_eq!(done.state, RecoveryState::Done);
    assert_eq!(invoice.payment(), Some((tx_id, TxState::Cancelled)));
    let details = invoice
        .payer
        .block_on(wallet.transaction_details(tx_id))
        .unwrap();
    assert_eq!(details.cancelled_reason, Some(CancelledReason::Recovered));
    let funding_output = funding(&invoice.payer);
    assert_eq!(funding_output.status, OutputStatus::Spent);
    assert_eq!(funding_output.tx, Some(done.sent_tx));
}

/// The `InvoicePosted` events `receiver` holds, as transaction and kernel excess.
fn posted_events(
    receiver: &mut tokio::sync::broadcast::Receiver<lepic_wallet::Event>,
) -> Vec<(TxId, lepic_crypto::Commitment)> {
    std::iter::from_fn(|| receiver.try_recv().ok())
        .filter_map(|event| match event {
            lepic_wallet::Event::InvoicePosted(posted) => Some((posted.tx_id, posted.excess)),
            _ => None,
        })
        .collect()
}

#[test]
fn a_refresh_reports_a_paid_invoice_posted_once_the_node_pool_holds_the_issuers_post() {
    let invoice = Invoice::issued();
    let i2 = invoice.payer.pay(&invoice.i1, request()).unwrap().reply;
    let (tx_id, _) = invoice.payment().unwrap();
    let mut events = invoice.payer.wallet.subscribe();

    // Not posted yet: nothing to report.
    invoice
        .payer
        .block_on(invoice.payer.wallet.refresh())
        .unwrap();
    assert!(posted_events(&mut events).is_empty());

    // The issuer finalizes and posts; the payer hears nothing from it, but its node's pool
    // holds the post.
    invoice.issuer.finalize(&i2).unwrap();
    let posted = invoice.posted();
    let excess = posted.kernels()[0].excess;
    invoice.node.update_chain(|chain| chain.pool.push(posted));

    // A pool the node does not give: the refresh goes on and the next one asks again.
    invoice
        .node
        .fail_next("get_unconfirmed_transactions", MockFailure::Unreachable);
    invoice
        .payer
        .block_on(invoice.payer.wallet.refresh())
        .unwrap();
    assert!(posted_events(&mut events).is_empty());

    invoice
        .payer
        .block_on(invoice.payer.wallet.refresh())
        .unwrap();
    assert_eq!(posted_events(&mut events), vec![(tx_id, excess)]);
    assert_eq!(invoice.payment(), Some((tx_id, TxState::Sent)));

    // Reported once.
    invoice
        .payer
        .block_on(invoice.payer.wallet.refresh())
        .unwrap();
    assert!(posted_events(&mut events).is_empty());
}
