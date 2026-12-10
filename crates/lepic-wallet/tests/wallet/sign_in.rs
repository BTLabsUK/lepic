// SPDX-License-Identifier: Apache-2.0
//! The wallet's answer to a sign-in request (ADR 0074) checks the expiry and the network
//! again at signing, with the wallet's clock: an approval or a fetch that took past the
//! expiry signs nothing.

// Tests may unwrap, index and panic (docs/rules.md), including in helpers that clippy does not
// treat as test code.
#![allow(clippy::unwrap_used, clippy::panic)]

use crate::support;

use jiff::SignedDuration;
use lepic_store::AccountIndex;
use lepic_wallet::sign_in::{SignInError, SignInRequest};
use lepic_wallet::{WalletError, WordCount};
use support::{Harness, TestWallet, fixed_time, password};

const ACCOUNT: AccountIndex = AccountIndex(0);

fn created(harness: &Harness) -> TestWallet {
    let wallet = harness.wallet();
    harness
        .block_on(wallet.create(
            password("correct horse battery staple"),
            WordCount::default(),
        ))
        .unwrap();
    wallet
}

/// A request on `net` that expires five minutes after the harness's clock starts.
fn request(net: &str) -> SignInRequest {
    let exp = fixed_time()
        .checked_add(SignedDuration::from_mins(5))
        .unwrap()
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    SignInRequest::parse(&format!(
        "epic-signin:?v=1&origin=https%3A%2F%2Fshop.example&net={net}\
         &nonce=abcdefghijklmnopqrstuv&exp={exp}&cb=https%3A%2F%2Fshop.example%2Fcb"
    ))
    .unwrap()
}

#[test]
fn a_request_is_answered_before_it_expires() {
    let harness = Harness::new();
    let wallet = created(&harness);
    let request = request("mainnet");
    harness.clock.advance(SignedDuration::from_mins(4));
    let answer = wallet.sign_in_answer(ACCOUNT, &request).unwrap();
    assert_eq!(
        answer.key,
        wallet.sign_in_account_id(ACCOUNT, &request).unwrap()
    );
}

#[test]
fn a_request_that_expired_before_signing_is_refused() {
    let harness = Harness::new();
    let wallet = created(&harness);
    let request = request("mainnet");
    harness.clock.advance(SignedDuration::from_mins(5));
    match wallet.sign_in_answer(ACCOUNT, &request) {
        Err(WalletError::SignIn(SignInError::Expired)) => {}
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_request_for_another_network_is_refused() {
    let harness = Harness::new();
    let wallet = created(&harness);
    match wallet.sign_in_answer(ACCOUNT, &request("floonet")) {
        Err(WalletError::SignIn(SignInError::WrongNetwork {
            requested: "floonet",
        })) => {}
        other => panic!("{other:?}"),
    }
}
