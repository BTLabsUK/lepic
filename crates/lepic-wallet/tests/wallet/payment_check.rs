// SPDX-License-Identifier: Apache-2.0
//! The payment check (ADR 0072 §2) over the HTTP and Tor foreign API and the legacy Epicbox
//! address: asked once per new S1 nobody asked for, after the policy and the caps; a refusal
//! signs and stores nothing; an S1 answered before, an S1 taken by hand and a wallet with no
//! check are never asked. The contact and epic1
//! lanes are in `contact_invoices.rs` and `epic1.rs`, with the scripted check here.

// Tests may unwrap, index and panic (docs/rules.md), including in helpers that clippy does not
// treat as test code.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::sync::{Arc, Mutex, PoisonError};

use futures_util::future::BoxFuture;
use lepic_transport::file::FILE;
use lepic_wallet::inbox::InboxSummary;
use lepic_wallet::{
    IncomingPayment, PaymentCheck, ReceiveError, ReceiveRequest, Received, Verdict, Via,
    WalletPolicy,
};

use crate::inbox_world::World;
use crate::receive_harness::*;

/// A payment check whose verdict a test sets, and which keeps every payment it was asked about.
pub(crate) struct Scripted {
    verdict: Mutex<Verdict>,
    asked: Mutex<Vec<IncomingPayment>>,
}

impl Scripted {
    pub(crate) fn new(verdict: Verdict) -> Arc<Self> {
        Arc::new(Self {
            verdict: Mutex::new(verdict),
            asked: Mutex::new(Vec::new()),
        })
    }

    pub(crate) fn refusing(note: &str) -> Arc<Self> {
        Self::new(Verdict::Refuse {
            note: Some(note.to_owned()),
        })
    }

    pub(crate) fn answer(&self, verdict: Verdict) {
        *self.verdict.lock().unwrap_or_else(PoisonError::into_inner) = verdict;
    }

    pub(crate) fn asked(&self) -> Vec<IncomingPayment> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn as_check(self: &Arc<Self>) -> Option<Arc<dyn PaymentCheck>> {
        Some(Arc::clone(self) as Arc<dyn PaymentCheck>)
    }
}

impl PaymentCheck for Scripted {
    fn check<'a>(&'a self, payment: &'a IncomingPayment) -> BoxFuture<'a, Verdict> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(payment.clone());
        let verdict = self
            .verdict
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        Box::pin(async move { verdict })
    }
}

const VECTOR_SLATE_ID: &str = "0436430c-2b02-624c-2032-570501212b03";

/// The upstream S1 vector under slate id number `n`, so each is a new payment.
fn s1_numbered(n: u32) -> String {
    let s1 = json(&vector("send_file_ttl_s1_v3"));
    assert!(s1.contains(VECTOR_SLATE_ID));
    s1.replace(
        VECTOR_SLATE_ID,
        &format!("00000000-0000-4000-8000-{n:012x}"),
    )
}

fn receiver_with(policy: WalletPolicy) -> Receiver {
    let s1 = vector("send_file_ttl_s1_v3");
    let s2 = vector("send_file_ttl_s2_v3");
    Receiver::with_policy(&receiver_mnemonic(&s2), slate_height(&s1), policy)
}

fn receiver() -> Receiver {
    receiver_with(WalletPolicy::default())
}

fn unsolicited(receiver: &Receiver, n: u32) -> Result<Received, ReceiveError> {
    receiver.block_on(receiver.wallet.receive_unsolicited(
        &receiver.method(FILE),
        &wire(&s1_numbered(n)),
        ReceiveRequest::default(),
    ))
}

fn declined_note(result: &Result<Received, ReceiveError>) -> Option<String> {
    match result {
        Err(ReceiveError::Declined { note }) => note.as_ref().map(|note| note.as_str().to_owned()),
        other => panic!("not declined: {other:?}"),
    }
}

#[test]
fn over_http_a_refused_payment_signs_and_stores_nothing_and_carries_the_note() {
    let receiver = receiver();
    let check = Scripted::refusing("wrong amount");
    receiver.wallet.set_payment_check(check.as_check());
    let before = receiver.transaction_count();

    let refused = unsolicited(&receiver, 1);

    assert_eq!(declined_note(&refused).as_deref(), Some("wrong amount"));
    assert_eq!(receiver.transaction_count(), before);
    let asked = check.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].via, Via::Http);
    assert_eq!(asked[0].from, None);
    assert_eq!(
        asked[0].slate_id.to_string(),
        "00000000-0000-4000-8000-000000000001"
    );
}

#[test]
fn over_http_a_refusal_without_a_note_has_none() {
    let receiver = receiver();
    let check = Scripted::new(Verdict::Refuse { note: None });
    receiver.wallet.set_payment_check(check.as_check());

    assert_eq!(declined_note(&unsolicited(&receiver, 1)), None);
}

#[test]
fn a_note_over_120_bytes_is_cut_at_a_char_boundary() {
    let receiver = receiver();
    // 100 two-byte characters: 200 bytes, cut to the 60 that fit in 120.
    let check = Scripted::refusing(&"é".repeat(100));
    receiver.wallet.set_payment_check(check.as_check());

    let note = declined_note(&unsolicited(&receiver, 1)).unwrap();

    assert_eq!(note.len(), 120);
    assert_eq!(note, "é".repeat(60));
}

#[test]
fn a_payment_answered_before_is_answered_again_without_asking() {
    let receiver = receiver();
    let check = Scripted::new(Verdict::Take);
    receiver.wallet.set_payment_check(check.as_check());
    let first = unsolicited(&receiver, 1).unwrap();
    assert_eq!(check.asked().len(), 1);

    // A check that now refuses everything is still not asked about the same slate id.
    check.answer(Verdict::Refuse { note: None });
    let again = unsolicited(&receiver, 1).unwrap();

    assert!(again.repeated);
    assert_eq!(again.tx_id, first.tx_id);
    assert_eq!(check.asked().len(), 1);
}

#[test]
fn with_no_check_or_a_cleared_one_payments_are_taken_as_before() {
    let receiver = receiver();
    let before = receiver.transaction_count();
    assert!(!receiver.wallet.has_payment_check());

    unsolicited(&receiver, 1).unwrap();

    let check = Scripted::refusing("never");
    receiver.wallet.set_payment_check(check.as_check());
    receiver.wallet.set_payment_check(None);
    unsolicited(&receiver, 2).unwrap();

    assert_eq!(receiver.transaction_count(), before + 2);
    assert!(check.asked().is_empty());
}

/// A check that never answers.
struct Hangs;

impl PaymentCheck for Hangs {
    fn check<'a>(&'a self, _payment: &'a IncomingPayment) -> BoxFuture<'a, Verdict> {
        Box::pin(futures_util::future::pending())
    }
}

/// No answer within the limit is `Take` (ADR 0072 §2): the payment is received as with no
/// check set.
#[test]
fn over_http_a_check_that_does_not_answer_in_time_takes_the_payment() {
    let receiver = receiver();
    let before = receiver.transaction_count();
    receiver
        .wallet
        .set_payment_check(Some(Arc::new(Hangs) as Arc<dyn PaymentCheck>));

    let started = std::time::Instant::now();
    unsolicited(&receiver, 1).unwrap();

    assert!(started.elapsed() >= lepic_wallet::payment_check::CHECK_TIMEOUT);
    assert_eq!(receiver.transaction_count(), before + 1);
}

#[test]
fn the_refuse_switch_answers_before_the_check_is_asked() {
    let receiver = receiver_with(WalletPolicy {
        refuse_unsolicited_payments: true,
        ..WalletPolicy::default()
    });
    let check = Scripted::new(Verdict::Take);
    receiver.wallet.set_payment_check(check.as_check());

    let refused = unsolicited(&receiver, 1);

    assert!(matches!(refused, Err(ReceiveError::Refused)), "{refused:?}");
    assert!(check.asked().is_empty());
}

#[test]
fn over_http_at_the_open_receipt_cap_the_check_is_not_asked() {
    let receiver = receiver_with(WalletPolicy {
        max_open_receipts: 1,
        ..WalletPolicy::default()
    });
    let check = Scripted::new(Verdict::Take);
    receiver.wallet.set_payment_check(check.as_check());
    unsolicited(&receiver, 1).unwrap();

    let capped = unsolicited(&receiver, 2);

    assert!(
        matches!(capped, Err(ReceiveError::OpenReceipts(_))),
        "{capped:?}"
    );
    assert_eq!(check.asked().len(), 1);
}

#[test]
fn a_slate_taken_by_hand_is_not_asked() {
    let receiver = receiver();
    let check = Scripted::refusing("never");
    receiver.wallet.set_payment_check(check.as_check());

    receiver
        .block_on(receiver.wallet.receive(
            &receiver.method(FILE),
            &wire(&s1_numbered(1)),
            ReceiveRequest::default(),
        ))
        .unwrap();

    assert!(check.asked().is_empty());
}

#[test]
fn over_epicbox_a_refused_payment_is_acknowledged_and_nothing_goes_back() {
    let world = World::new();
    let check = Scripted::refusing("wrong amount");
    world.receiver_wallet.set_payment_check(check.as_check());
    world.block_on(world.send());

    let summary = world
        .block_on(world.receiver_epicbox.drain(&world.receiver_wallet))
        .unwrap();

    assert_eq!(
        summary,
        InboxSummary {
            rejected: 1,
            ..InboxSummary::default()
        }
    );
    assert_eq!(world.relay.pending(&world.receiver_address), 0);
    assert_eq!(world.relay.pending(&world.sender_address), 0);
    assert_eq!(world.receiver.transactions(), 0);
    let asked = check.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].via, Via::Epicbox);
    assert_eq!(
        asked[0].from.as_deref(),
        Some(world.sender_address.to_string().as_str())
    );
}
