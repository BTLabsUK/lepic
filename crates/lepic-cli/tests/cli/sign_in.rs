// SPDX-License-Identifier: Apache-2.0
//! `lepic sign-in`: a link checked and signed without sending, and a link refused.

// Tests may unwrap, index and panic (docs/rules.md).
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use crate::support;

use support::{TestHost, new_wallet};

/// A floonet sign-in link for `https://shop.example` that expires `secs` from now.
fn link(secs: i64) -> String {
    let expires = jiff::Timestamp::now()
        .checked_add(jiff::SignedDuration::from_secs(secs))
        .unwrap()
        .strftime("%Y-%m-%dT%H:%M:%SZ");
    format!(
        "epic-signin:?v=1&origin=https%3A%2F%2Fshop.example&net=floonet\
         &nonce=AAAAAAAAAAAAAAAAAAAAAA&exp={expires}&cb=https%3A%2F%2Fshop.example%2Fcb"
    )
}

#[test]
fn a_checked_link_shows_the_account_id_the_signed_answer_carries() {
    let host = TestHost::new();
    let wallet = new_wallet(&host, "signer password");
    let link = link(300);
    let checked = wallet.run(&host, &["sign-in", "check", &link]).ok().json();
    assert_eq!(checked["origin"], "https://shop.example", "{checked}");
    assert_eq!(checked["related"], false, "{checked}");
    let account_id = checked["account_id"].as_str().unwrap().to_owned();
    assert_eq!(account_id.len(), 66, "{checked}");

    let signed = wallet
        .run(&host, &["sign-in", "approve", &link, "--no-send"])
        .ok()
        .json();
    assert_eq!(signed["delivery"], "not_sent", "{signed}");
    assert_eq!(signed["account_id"], account_id.as_str(), "{signed}");
    let answer = &signed["answer"];
    assert_eq!(answer["key"], account_id.as_str(), "{signed}");
    assert_eq!(answer["key_origin"], "https://shop.example", "{signed}");
    assert_eq!(answer["nonce"], "AAAAAAAAAAAAAAAAAAAAAA", "{signed}");
}

#[test]
fn an_expired_link_is_refused() {
    let host = TestHost::new();
    let wallet = new_wallet(&host, "signer password");
    let outcome = wallet.run(&host, &["sign-in", "check", &link(-5)]);
    assert_eq!(outcome.code, 7, "{outcome:?}");
    assert_eq!(outcome.json()["error"]["kind"], "rejected");
}

/// The error's message and its causes, as one text.
fn message(outcome: &support::Outcome) -> String {
    outcome.json()["error"].to_string()
}

#[test]
fn offline_a_link_that_reaches_the_site_is_refused_before_anything_is_asked() {
    let host = TestHost::new();
    let wallet = new_wallet(&host, "signer password");
    let link = link(300);
    let related = format!("{link}&primary=https%3A%2F%2Fprimary.example");
    for args in [
        vec!["sign-in", "approve", link.as_str()],
        vec!["sign-in", "check", related.as_str()],
    ] {
        let mut args = args;
        args.extend(["--connection-mode", "offline"]);
        let refused = wallet.run(&host, &args);
        assert_eq!(refused.code, 3, "{refused:?}");
        assert!(
            message(&refused).contains("connection_mode is offline"),
            "{refused:?}"
        );
    }
    // Signing without sending asks no site.
    wallet
        .run(
            &host,
            &[
                "sign-in",
                "approve",
                &link,
                "--no-send",
                "--connection-mode",
                "offline",
            ],
        )
        .ok();
}

#[test]
fn with_a_tor_named_a_site_elsewhere_is_not_asked_directly() {
    let host = TestHost::new();
    let wallet = new_wallet(&host, "signer password");
    let mut env = wallet.env();
    env.push((
        "LEPIC_EPICBOX_TOR_SOCKS".to_owned(),
        "127.0.0.1:9050".to_owned(),
    ));
    let related = format!("{}&primary=https%3A%2F%2Fprimary.example", link(300));
    let refused = wallet.run_with(&host, &["sign-in", "check", &related], env.clone(), "");
    assert_eq!(refused.code, 3, "{refused:?}");
    assert!(
        message(&refused).contains("the website would connect directly"),
        "{refused:?}"
    );
    // A link that asks no site is checked as before.
    wallet
        .run_with(&host, &["sign-in", "check", &link(300)], env, "")
        .ok();
}
