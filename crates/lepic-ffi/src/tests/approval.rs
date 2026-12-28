// SPDX-License-Identifier: Apache-2.0
//! One approval, one payment: the slate id and the highest fee the app gives a payment, on
//! every way a payment goes out.

use super::contact::{RELAY, World, verified_pair};
use super::http::{EPIC, closed_port, funded_pair, password, sends, url};
use super::kind;
use super::self_send::split;
use crate::api::error::{WalletError, WalletErrorKind};
use crate::api::types::{
    Chain, ContactRelayMode, MailboxRefusal, OutputStatus, SelectionStrategy, SelfSendRequest,
    SendOptions, SlatePurpose,
};
use crate::api::wallet::EpicWallet;

use ContactRelayMode::{Offline, Online};

const APPROVED: &str = "6f1d9c52-3a47-4e0b-9c1e-2b7f5d8a4c10";

const fn options(strategy: SelectionStrategy, change_outputs: u32) -> SendOptions {
    SendOptions {
        strategy,
        change_outputs,
        exclude_outputs: Vec::new(),
        slate_id: None,
        max_fee: None,
    }
}

/// The options of the payment the user approved.
fn approved() -> Option<SendOptions> {
    Some(SendOptions {
        slate_id: Some(APPROVED.to_owned()),
        ..options(SelectionStrategy::Smallest, 1)
    })
}

/// The options of every shape a payment takes: the smallest coins or all of them, with one
/// change output or several.
fn shapes() -> [SendOptions; 4] {
    [
        options(SelectionStrategy::Smallest, 1),
        options(SelectionStrategy::Smallest, 4),
        options(SelectionStrategy::All, 1),
        options(SelectionStrategy::All, 4),
    ]
}

fn at_most(options: &SendOptions, max_fee: u64) -> Option<SendOptions> {
    Some(SendOptions {
        max_fee: Some(max_fee),
        ..options.clone()
    })
}

/// A wallet of `world` that holds 10 EPIC and 1 EPIC in two outputs, so a second payment
/// finds coins.
async fn payer(world: &mut World) -> EpicWallet {
    let wallet = world.funded().await;
    let phrase = wallet.mnemonic("password".to_owned()).await.unwrap();
    world.chain.fund(phrase, Chain::Floonet, EPIC, 1).unwrap();
    world.chain.set_height(40);
    wallet.session().scan_to_tip().await;
    wallet
}

fn assert_taken<T: std::fmt::Debug>(repeated: Result<T, WalletError>, first: u32) {
    let error = repeated.unwrap_err();
    assert_eq!(error.kind, WalletErrorKind::SlateIdTaken, "{error:?}");
    assert_eq!(error.tx_id, Some(first), "{error:?}");
}

/// `refused` named `needed` as the fee it takes and left no transaction.
fn assert_too_dear<T: std::fmt::Debug>(refused: Result<T, WalletError>, needed: u64) {
    let error = refused.unwrap_err();
    assert_eq!(error.kind, WalletErrorKind::FeeAboveMaximum, "{error:?}");
    assert_eq!(error.needed_fee, Some(needed), "{error:?}");
    assert_eq!(error.tx_id, None, "{error:?}");
}

/// How many sends `wallet` stores and how many of its outputs are locked.
async fn footprint(wallet: &EpicWallet) -> (usize, usize) {
    let session = wallet.session();
    let locked = session
        .outputs()
        .unwrap()
        .iter()
        .filter(|output| output.status == OutputStatus::Locked)
        .count();
    (sends(session).await.len(), locked)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_made_again_under_its_slate_id_pays_once() {
    let pair = funded_pair().await;
    let phrase = pair.alice.recovery_phrase(password()).await.unwrap();
    pair.chain.fund(phrase, Chain::Floonet, EPIC, 1).unwrap();
    pair.chain.set_height(40);
    pair.alice.scan_to_tip().await;

    let first = pair
        .alice
        .create_send_slate_with(EPIC / 2, 1, None, approved())
        .await
        .unwrap();
    assert_eq!(first.slate_id, APPROVED);

    let again = pair
        .alice
        .create_send_slate_with(EPIC / 2, 1, None, approved())
        .await;
    assert_taken(again, first.tx_id);
    let file = pair.dirs[0].path().join("again.tx");
    let by_file = pair
        .alice
        .send_file(EPIC / 2, 1, file.clone(), None, approved())
        .await;
    assert_taken(by_file, first.tx_id);
    assert!(!file.exists());
    assert_eq!(sends(&pair.alice).await.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_stored_but_not_delivered_is_not_made_again_under_its_slate_id() {
    let pair = funded_pair().await;
    let phrase = pair.alice.recovery_phrase(password()).await.unwrap();
    pair.chain.fund(phrase, Chain::Floonet, EPIC, 1).unwrap();
    pair.chain.set_height(40);
    pair.alice.scan_to_tip().await;
    let to = url(closed_port());

    let undelivered = pair
        .alice
        .send_http_with(EPIC / 2, 1, &to, false, None, approved())
        .await
        .unwrap_err();
    assert_eq!(undelivered.kind, WalletErrorKind::TransportFailed);
    let stored = undelivered.tx_id.unwrap();

    let again = pair
        .alice
        .send_http_with(EPIC / 2, 1, &to, false, None, approved())
        .await;
    assert_taken(again, stored);
    assert_eq!(sends(&pair.alice).await.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_to_a_contact_made_again_under_its_slate_id_pays_once() {
    let mut world = World::new();
    let anna = world.wallet().await;
    let ben = payer(&mut world).await;
    let (_, ben_side) = verified_pair(&anna, &ben).await;
    let send = || {
        ben.contact_send(
            ben_side.clone(),
            EPIC / 2,
            1,
            None,
            approved(),
            None,
            Online,
        )
    };

    let first = send().await.unwrap();
    assert_eq!(first.slate_id, APPROVED);

    assert_taken(send().await, first.tx_id);
    assert_eq!(sends(ben.session()).await.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_payment_to_a_link_made_again_under_its_slate_id_pays_once() {
    let mut world = World::new();
    let anna = world.wallet().await;
    let ben = payer(&mut world).await;
    let link = anna
        .epic1_link_make(Some(EPIC / 2), None)
        .await
        .unwrap()
        .link;
    let pay = || {
        ben.epic1_pay(
            link.clone(),
            None,
            1,
            None,
            approved(),
            Vec::new(),
            Online,
            false,
        )
    };

    // The mailbox is down: the payment is stored and posted later.
    world.relay.set_domain_down(RELAY, true);
    let first = pay().await.unwrap();
    assert_eq!((first.slate_id.as_str(), first.posted), (APPROVED, None));

    assert_taken(pay().await, first.tx_id);
    world.relay.set_domain_down(RELAY, false);
    assert_taken(pay().await, first.tx_id);
    assert_eq!(sends(ben.session()).await.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_shown_in_person_again_under_its_slate_id_pays_once() {
    let mut world = World::new();
    let ben = payer(&mut world).await;
    let show = || ben.in_person_send(EPIC / 2, 1, None, approved(), None, Offline);

    let first = show().await.unwrap();
    assert_eq!(first.slate_id, APPROVED);

    assert_taken(show().await, first.tx_id);
    assert_eq!(sends(ben.session()).await.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_to_the_wallet_itself_made_again_under_its_slate_id_is_refused() {
    let pair = funded_pair().await;
    let request = || SelfSendRequest {
        slate_id: Some(APPROVED.to_owned()),
        ..split(2)
    };
    let first = pair.alice.send_to_self(request(), 1).await.unwrap();
    pair.chain.mine_pushed();
    pair.chain.set_height(40);
    pair.alice.refresh().await.unwrap();

    assert_taken(pair.alice.send_to_self(request(), 1).await, first.tx_id);
    assert_eq!(pair.chain.pushed_count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slate_id_that_cannot_be_read_is_refused() {
    let pair = funded_pair().await;
    let unreadable = Some(SendOptions {
        slate_id: Some("order 17".to_owned()),
        ..options(SelectionStrategy::Smallest, 1)
    });
    assert_eq!(
        kind(
            pair.alice
                .create_send_slate_with(EPIC, 1, None, unreadable)
                .await
        ),
        WalletErrorKind::InvalidArgument
    );
    let split_under = SelfSendRequest {
        slate_id: Some("order 17".to_owned()),
        ..split(2)
    };
    assert_eq!(
        kind(pair.alice.send_to_self(split_under, 1).await),
        WalletErrorKind::InvalidArgument
    );
    assert!(sends(&pair.alice).await.is_empty());
}

/// Every payment costs the fee estimated for it, whichever way it goes, and one that may not
/// cost that much is refused with the fee it needs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_payment_passes_at_its_estimated_fee_and_is_refused_below_it() {
    let mut world = World::new();
    let anna = world.wallet().await;
    let ben = payer(&mut world).await;
    let (_, ben_side) = verified_pair(&anna, &ben).await;
    let link = anna
        .epic1_link_make(Some(EPIC / 2), None)
        .await
        .unwrap()
        .link;
    let session = ben.session();

    for shape in shapes() {
        let fee = ben
            .estimate_fee(EPIC / 2, 1, Some(shape.clone()))
            .await
            .unwrap()
            .fee;
        let below = at_most(&shape, fee - 1);
        let exact = at_most(&shape, fee);

        let classic = |options| session.create_send_slate_with(EPIC / 2, 1, None, options);
        let contact =
            |options| ben.contact_send(ben_side.clone(), EPIC / 2, 1, None, options, None, Online);
        let epic1 = |options| {
            ben.epic1_pay(
                link.clone(),
                None,
                1,
                None,
                options,
                Vec::new(),
                Online,
                false,
            )
        };
        let in_person = |options| ben.in_person_send(EPIC / 2, 1, None, options, None, Offline);

        let before = footprint(&ben).await;
        assert_too_dear(classic(below.clone()).await, fee);
        assert_too_dear(contact(below.clone()).await, fee);
        assert_too_dear(epic1(below.clone()).await, fee);
        assert_too_dear(in_person(below).await, fee);
        assert_eq!(footprint(&ben).await, before);

        assert_paid(&ben, classic(exact.clone()).await.unwrap().tx_id, fee).await;
        assert_paid(&ben, contact(exact.clone()).await.unwrap().tx_id, fee).await;
        assert_paid(&ben, epic1(exact.clone()).await.unwrap().tx_id, fee).await;
        assert_paid(&ben, in_person(exact).await.unwrap().tx_id, fee).await;
    }
}

/// The payment cost `fee`; cancels it, so the next one finds the same coins.
async fn assert_paid(wallet: &EpicWallet, tx_id: u32, fee: u64) {
    let paid = wallet.transaction(tx_id).await.unwrap();
    assert_eq!(paid.fee, Some(fee));
    wallet.cancel_transaction(tx_id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_split_passes_at_its_estimated_fee_and_is_refused_below_it() {
    let pair = funded_pair().await;
    let fee = pair
        .alice
        .estimate_send_to_self(split(4), 1)
        .await
        .unwrap()
        .fee;
    let at_most = |max_fee| SelfSendRequest {
        max_fee: Some(max_fee),
        ..split(4)
    };

    let error = pair
        .alice
        .send_to_self(at_most(fee - 1), 1)
        .await
        .unwrap_err();
    assert_eq!(error.kind, WalletErrorKind::FeeAboveMaximum);
    assert_eq!(error.needed_fee, Some(fee));
    assert_eq!(pair.chain.pushed_count(), 0);
    assert!(sends(&pair.alice).await.is_empty());

    let sent = pair.alice.send_to_self(at_most(fee), 1).await.unwrap();
    assert_eq!(sent.fee, fee);
}

/// The ways a wallet is asked for a payment.
#[derive(Debug, Clone, Copy)]
enum Asked {
    ByText,
    ByContact,
    InPerson,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_invoice_is_paid_at_its_estimated_fee_and_refused_below_it() {
    let mut world = World::new();
    let anna = world.wallet().await;
    let ben = payer(&mut world).await;
    let (anna_side, ben_side) = verified_pair(&anna, &ben).await;
    ben.contact_set_allow_invoices(ben_side, true)
        .await
        .unwrap();
    let phrase = ben.mnemonic("password".to_owned()).await.unwrap();

    let ways = [Asked::ByText, Asked::ByContact, Asked::InPerson];
    let cases = shapes()
        .into_iter()
        .flat_map(|shape| ways.map(|way| (way, shape.clone())));
    // A payment of an invoice keeps its coins locked, so each one gets two new coins.
    for ((way, shape), index) in cases.zip(1_u32..) {
        for (amount, coin) in [(10 * EPIC, 2 * index), (EPIC, 2 * index + 1)] {
            world
                .chain
                .fund(phrase.clone(), Chain::Floonet, amount, coin)
                .unwrap();
        }
        world.chain.set_height(40 + 20 * u64::from(index));
        ben.session().scan_to_tip().await;
        let invoice = ask(&anna, &anna_side, way).await;
        ben.delivery_wake(false).await.unwrap();
        let fee = ben
            .estimate_fee(EPIC / 2, 1, Some(shape.clone()))
            .await
            .unwrap()
            .fee;

        let before = footprint(&ben).await;
        assert_too_dear(
            answer(&ben, way, &invoice, at_most(&shape, fee - 1)).await,
            fee,
        );
        assert_eq!(footprint(&ben).await, before, "{way:?}");

        let paid = answer(&ben, way, &invoice, at_most(&shape, fee))
            .await
            .unwrap();
        assert_eq!(ben.transaction(paid).await.unwrap().fee, Some(fee));
    }
}

/// Asks the contact `payer` of `anna` for a payment: the invoice's text, slate id or code.
async fn ask(anna: &EpicWallet, payer: &str, way: Asked) -> Vec<u8> {
    match way {
        Asked::ByText => {
            let invoice = anna.issue_invoice_slate(EPIC / 2, None).await.unwrap();
            invoice.json.into_bytes()
        }
        Asked::ByContact => anna
            .contact_issue_invoice(
                payer.to_owned(),
                EPIC / 2,
                None,
                SlatePurpose::DepositRequest,
                None,
                None,
                Online,
            )
            .await
            .unwrap()
            .slate_id
            .into_bytes(),
        Asked::InPerson => {
            let code = anna.in_person_invoice(EPIC / 2, None, None, Offline).await;
            code.unwrap().bytes
        }
    }
}

/// Pays what [`ask`] made and gives the id of the payment.
async fn answer(
    ben: &EpicWallet,
    way: Asked,
    invoice: &[u8],
    options: Option<SendOptions>,
) -> Result<u32, WalletError> {
    let text = || String::from_utf8(invoice.to_vec()).unwrap();
    Ok(match way {
        Asked::ByText => {
            ben.pay_invoice_slate(text(), EPIC / 2, 1, None, options)
                .await?
                .tx_id
        }
        Asked::ByContact => {
            ben.contact_pay_invoice(text(), EPIC / 2, 1, None, options, Online)
                .await?
                .tx_id
        }
        Asked::InPerson => {
            ben.in_person_pay(invoice.to_vec(), EPIC / 2, 1, None, options, Offline)
                .await?
                .tx_id
        }
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_payment_a_mailbox_refuses_says_why_and_whether_it_passes() {
    let mut world = World::new();
    let anna = world.wallet().await;
    let ben = payer(&mut world).await;
    let link = anna
        .epic1_link_make(Some(EPIC / 2), None)
        .await
        .unwrap()
        .link;
    world.relay.set_post_refusal(Some((
        "InvalidRequest",
        "Rate limit exceeded; retry in 12 s.",
    )));

    let paid = ben
        .epic1_pay(link, None, 1, None, None, Vec::new(), Online, false)
        .await
        .unwrap();

    assert_eq!(paid.posted, None);
    assert_eq!(
        paid.attempts[0].refusal,
        Some(MailboxRefusal {
            reason: Some("Rate limit exceeded; retry in 12 s.".to_owned()),
            retry_after_secs: Some(12),
            retryable: true,
        })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_invoice_whose_answer_cannot_be_written_is_not_paid() {
    let pair = funded_pair().await;
    let invoice = pair.dirs[0].path().join("invoice.tx");
    pair.bob
        .issue_invoice_file(EPIC / 2, invoice.clone(), None)
        .await
        .unwrap();
    // A directory in the answer's place keeps it from being written.
    std::fs::create_dir(pair.dirs[0].path().join("invoice.tx.response")).unwrap();

    let error = pair
        .alice
        .pay_invoice_file(&invoice, EPIC / 2, 1, None, None, true)
        .await
        .unwrap_err();

    assert_eq!(error.kind, WalletErrorKind::TransportFailed, "{error:?}");
    assert_eq!(error.tx_id, None, "{error:?}");
    assert!(sends(&pair.alice).await.is_empty());
}
