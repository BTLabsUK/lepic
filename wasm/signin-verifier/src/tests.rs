// SPDX-License-Identifier: Apache-2.0
//! A test signer that follows ADR 0074, and the sample answer the page verifies.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use blake2::{Blake2bMac, digest::KeyInit, digest::Mac, digest::consts::U32};
use lepic_crypto::{EcdsaSignature, Message, PublicKey, SecretKey};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::*;

const LABEL: &[u8] = b"lepic-wallet sign-in key v1";
/// A test seed, never a wallet's: the bytes 0 to 31.
const SEED: [u8; 32] = {
    let mut seed = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        seed[i] = i as u8;
        i += 1;
    }
    seed
};
const ORIGIN: &str = "https://shop.example";
const SAMPLE: &str = "www/sample.json";
/// An answer for a site that moved to a new origin and lists it on its primary, `ORIGIN`.
const RELATED_SAMPLE: &str = "www/sample-related.json";
const MOVED: &str = "https://new.shop.example";

/// The sign-in key of ADR 0074: keyed BLAKE2b-256 of the seed over the label, account, network,
/// SHA-256 of the origin and a counter; the first counter that gives a valid key.
fn sign_in_key(seed: &[u8], account: u32, net: u8, origin: &str) -> SecretKey {
    let origin_hash = Sha256::digest(origin.as_bytes());
    for counter in 0..=u8::MAX {
        let mut mac = <Blake2bMac<U32> as KeyInit>::new_from_slice(seed).unwrap();
        mac.update(LABEL);
        mac.update(&account.to_be_bytes());
        mac.update(&[net]);
        mac.update(&origin_hash);
        mac.update(&[counter]);
        let bytes: [u8; 32] = mac.finalize().into_bytes().into();
        if let Ok(key) = SecretKey::from_array(bytes) {
            return key;
        }
    }
    unreachable!("no valid key in 256 tries")
}

fn signed(origin: &str, nonce: &str) -> String {
    signed_for(origin, origin, nonce)
}

/// An answer for `origin`, keyed for `key_origin` (its primary, or itself).
fn signed_for(origin: &str, key_origin: &str, nonce: &str) -> String {
    let secret = sign_in_key(&SEED, 0, 0x00, key_origin);
    let mut answer = Answer {
        origin: origin.into(),
        key_origin: key_origin.into(),
        network: "mainnet".into(),
        key: PublicKey::from_secret_key(&secret).unwrap().to_hex(),
        nonce: nonce.into(),
        issued_at: "2026-12-09T10:00:00Z".into(),
        expires_at: "2026-12-09T10:05:00Z".into(),
        signature: String::new(),
    };
    let digest = Message::from_bytes(&digest(&message(&answer))).unwrap();
    answer.signature = EcdsaSignature::sign(&digest, &secret).unwrap().to_der_hex();
    let value = json!({
        "v": 1,
        "origin": answer.origin,
        "key_origin": answer.key_origin,
        "network": answer.network,
        "key": answer.key,
        "nonce": answer.nonce,
        "issued_at": answer.issued_at,
        "expires_at": answer.expires_at,
        "signature": answer.signature,
    });
    serde_json::to_string_pretty(&value).unwrap() + "\n"
}

fn sample() -> String {
    signed(ORIGIN, "q9Ztq7vWn2E4xX0bJmR8sA")
}

fn with(json: &str, field: &str, value: Value) -> String {
    let mut object: Value = serde_json::from_str(json).unwrap();
    object[field] = value;
    object.to_string()
}

fn related_sample() -> String {
    signed_for(MOVED, ORIGIN, "Xc3pL0aQ8vRk2sNw7yT1bE")
}

/// The page's samples are this signer's output. `LEPIC_WRITE_SAMPLE=1` rewrites them.
#[test]
fn the_samples_are_the_signers_output() {
    for (file, expected) in [(SAMPLE, sample()), (RELATED_SAMPLE, related_sample())] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(file);
        if std::env::var_os("LEPIC_WRITE_SAMPLE").is_some() {
            std::fs::write(&path, &expected).unwrap();
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), expected, "{file}");
    }
}

#[test]
fn the_related_sample_has_the_samples_account_id() {
    assert_eq!(
        verify(&related_sample(), MOVED, ORIGIN, "mainnet").unwrap(),
        verify(&sample(), ORIGIN, ORIGIN, "mainnet").unwrap()
    );
}

#[test]
fn a_signed_answer_verifies_and_names_its_key() {
    let json = sample();
    let key = verify(&json, ORIGIN, ORIGIN, "mainnet").unwrap();
    assert_eq!(key, parse(&json).unwrap().key);
}

#[test]
fn each_site_gets_its_own_key() {
    let a = sign_in_key(&SEED, 0, 0, "https://a.example");
    let b = sign_in_key(&SEED, 0, 0, "https://b.example");
    let floonet = sign_in_key(&SEED, 0, 1, "https://a.example");
    let account = sign_in_key(&SEED, 1, 0, "https://a.example");
    let public = |key: &SecretKey| PublicKey::from_secret_key(key).unwrap().to_hex();
    let keys = [public(&a), public(&b), public(&floonet), public(&account)];
    for (i, x) in keys.iter().enumerate() {
        for y in &keys[i + 1..] {
            assert_ne!(x, y);
        }
    }
}

#[test]
fn a_changed_field_fails_the_signature() {
    let json = sample();
    let changes = [
        ("nonce", json!("q9Ztq7vWn2E4xX0bJmR8sB")),
        ("issued_at", json!("2026-12-09T10:00:01Z")),
        ("expires_at", json!("2026-12-09T10:06:00Z")),
    ];
    for (field, value) in changes {
        assert_eq!(
            verify(&with(&json, field, value), ORIGIN, ORIGIN, "mainnet"),
            Err(Refusal::Signature),
            "{field}"
        );
    }
    let other_key = PublicKey::from_secret_key(&sign_in_key(&SEED, 0, 0, "https://b.example"))
        .unwrap()
        .to_hex();
    assert_eq!(
        verify(&with(&json, "key", json!(other_key)), ORIGIN, ORIGIN, "mainnet"),
        Err(Refusal::Signature)
    );
}

#[test]
fn an_answer_on_another_network_is_refused() {
    let json = sample();
    assert_eq!(
        verify(&json, ORIGIN, ORIGIN, "floonet"),
        Err(Refusal::OtherNetwork)
    );
    let relabelled = with(&json, "network", json!("floonet"));
    assert_eq!(
        verify(&relabelled, ORIGIN, ORIGIN, "mainnet"),
        Err(Refusal::OtherNetwork)
    );
    assert_eq!(
        verify(&relabelled, ORIGIN, ORIGIN, "floonet"),
        Err(Refusal::Signature)
    );
}

#[test]
fn an_answer_for_another_site_is_refused() {
    let theirs = signed("https://other.example", "q9Ztq7vWn2E4xX0bJmR8sA");
    assert_eq!(verify(&theirs, ORIGIN, ORIGIN, "mainnet"), Err(Refusal::OtherOrigin));
    let json = sample();
    let moved = with(&json, "origin", json!("https://other.example"));
    assert_eq!(
        verify(&moved, "https://other.example", ORIGIN, "mainnet"),
        Err(Refusal::Signature)
    );
}

#[test]
fn a_related_origin_verifies_with_the_primarys_key() {
    let primary = "https://primary.example";
    let moved = "https://new.example";
    let json = signed_for(moved, primary, "q9Ztq7vWn2E4xX0bJmR8sA");
    let key = verify(&json, moved, primary, "mainnet").unwrap();
    let at_primary = verify(&signed(primary, "q9Ztq7vWn2E4xX0bJmR8sA"), primary, primary, "mainnet").unwrap();
    assert_eq!(key, at_primary);
    // A site expecting its own key, or another primary, refuses it.
    assert_eq!(verify(&json, moved, moved, "mainnet"), Err(Refusal::OtherKeyOrigin));
    // The key origin is signed: rewriting it breaks the signature.
    let rewritten = with(&json, "key_origin", json!(moved));
    assert_eq!(verify(&rewritten, moved, moved, "mainnet"), Err(Refusal::Signature));
}

/// Every answer in LEPIC's golden vectors verifies here for its origin and key origin.
#[test]
fn the_lepic_vectors_verify() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/vectors/keys/sign_in_answers.json");
    let vector: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = vector["expected"]["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let answer = case["answer"].as_str().unwrap();
        let parsed = parse(answer).unwrap();
        assert_eq!(message(&parsed), case["message"].as_str().unwrap());
        let key_origin = case["key_origin"].as_str().unwrap();
        let key = verify(answer, &parsed.origin, key_origin, &parsed.network).unwrap();
        assert_eq!(key, case["key"].as_str().unwrap());
    }
}

#[test]
fn malformed_fields_are_refused() {
    let json = sample();
    let cases = [
        (
            "origin",
            json!("http://shop.example"),
            Refusal::Field("origin"),
        ),
        (
            "origin",
            json!("http://localhost:8080"),
            Refusal::Field("origin"),
        ),
        (
            "key_origin",
            json!("https://Shop.example"),
            Refusal::Field("key_origin"),
        ),
        ("network", json!("testnet"), Refusal::Field("network")),
        ("key", json!("02ab"), Refusal::Field("key")),
        ("nonce", json!("short"), Refusal::Field("nonce")),
        (
            "nonce",
            json!("q9Ztq7vWn2E4xX0bJmR8s=="),
            Refusal::Field("nonce"),
        ),
        (
            "issued_at",
            json!("2026-12-09 10:00:00"),
            Refusal::Field("issued_at"),
        ),
        (
            "expires_at",
            json!("2026-12-09T09:59:59Z"),
            Refusal::Field("expires_at"),
        ),
        ("signature", json!("30ZZ"), Refusal::Field("signature")),
        ("v", json!(2), Refusal::Version),
    ];
    for (field, value, refusal) in cases {
        assert_eq!(
            parse(&with(&json, field, value.clone())),
            Err(refusal),
            "{field} {value}"
        );
    }
    assert!(matches!(
        parse(&with(&json, "extra", json!(1))),
        Err(Refusal::Shape(_))
    ));
    assert!(matches!(parse("[]"), Err(Refusal::Shape(_))));
}

#[test]
fn origins_follow_the_browser_form() {
    for good in [
        "https://shop.example",
        "https://xn--bcher-kva.example:8443",
        "https://a.b.c",
    ] {
        assert!(is_origin(good, false), "{good}");
        assert!(is_origin(good, true), "{good}");
    }
    for local in [
        "http://localhost",
        "http://localhost:8080",
        "http://127.0.0.1:3000",
    ] {
        assert!(!is_origin(local, false), "{local}");
        assert!(is_origin(local, true), "{local}");
    }
    for bad_local in [
        "http://localhost:80",
        "http://127.0.0.2",
        "http://example.com",
    ] {
        assert!(!is_origin(bad_local, true), "{bad_local}");
    }
    for bad in [
        "http://shop.example",
        "https://Shop.example",
        "https://shop.example/",
        "https://shop.example:443",
        "https://shop.example:0",
        "https://shop.example:080",
        "https://shop..example",
        "https://-shop.example",
        "https://",
        "https://user@shop.example",
        "https://127.0.0.1:444",
        "https://10.0.0.1",
        "https://2130706433",
        "https://localhost",
        "https://a.localhost",
        "https://intranet",
        "https://shop.123",
    ] {
        assert!(!is_origin(bad, true), "{bad}");
    }
}

#[test]
fn the_signed_text_is_eight_lines() {
    let answer = parse(&sample()).unwrap();
    let text = message(&answer);
    let lines: Vec<&str> = text.split('\n').collect();
    assert_eq!(lines.len(), 8);
    assert_eq!(lines[0], FIRST_LINE);
    assert_eq!(lines[1], "origin: https://shop.example");
    assert_eq!(lines[2], "key-origin: https://shop.example");
    assert!(!text.ends_with('\n'));
}
