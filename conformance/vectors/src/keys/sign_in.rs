// SPDX-License-Identifier: Apache-2.0
//! Sign in with Epic Cash (ADR 0074): the per-site sign-in key and the answer it signs, written
//! here from the ADR with code independent of LEPIC's: keyed BLAKE2b-256 from `blake2-rfc`,
//! secp256k1 and ECDSA from the node's secp256k1-zkp, SHA-256 from `ring`, the JSON from
//! `serde_json` and base64url by hand.
//!
//! - sign-in key: BLAKE2b(key = seed, "lepic-wallet sign-in key v1" || account (u32 BE) || net ||
//!   SHA-256(key_origin) || counter), the counter from 0 up to the first valid secp256k1 key;
//! - message: eight lines joined by `\n`, no newline at the end: `epic-signin/1`, then `origin:`,
//!   `key-origin:`, `network:`, `key:`, `nonce:`, `issued-at:` and `expires-at:`, each followed by
//!   one space and its value;
//! - digest: SHA-256(SHA-256(tag) || SHA-256(tag) || message), tag "lepic/sign-in/v1";
//! - signature: ECDSA by the sign-in key over the digest, strict DER, lowercase hex;
//! - answer: the JSON object `v`, `origin`, `key_origin`, `network`, `key`, `nonce`,
//!   `issued_at`, `expires_at`, `signature`, in that order, no spaces;
//! - redirect: the callback with `epic_signin=<base64url of the JSON, no padding>` added to its
//!   query.

use epic_util::secp::key::PublicKey;
use epic_util::secp::{Message, Secp256k1};
use serde::Serialize;

use super::namespace::{first_valid_key, net_byte, secp, sha256};
use super::{AREA, Inconsistent, KeysPins, Network, SEEDS};
use crate::{Error, Rendered, hex, render};

const SIGN_IN_KEY_LABEL: &[u8] = b"lepic-wallet sign-in key v1";
const SIGN_IN_TAG: &[u8] = b"lepic/sign-in/v1";
const FIRST_LINE: &str = "epic-signin/1";
const REDIRECT_PARAM: &str = "epic_signin";
const ACCOUNTS: [u32; 2] = [0, 7];
/// Key origins: a plain site, the E*DEX primary, and a local test origin with a port.
const KEY_ORIGINS: [&str; 3] = [
    "https://example.com",
    "https://fjcnn-syaaa-aaaao-bbvrq-cai.icp0.io",
    "http://localhost:8080",
];

#[derive(Serialize)]
struct KeyInputs {
    seed: String,
    label: &'static str,
    accounts: Vec<u32>,
    key_origins: Vec<&'static str>,
}

#[derive(Serialize)]
struct KeyCase {
    account: u32,
    network: &'static str,
    net: u8,
    key_origin: &'static str,
    origin_hash: String,
    counter: u8,
    secret_key: String,
    public_key: String,
}

#[derive(Serialize)]
struct Cases<T> {
    cases: Vec<T>,
}

fn sign_in_keys(pins: &KeysPins<'_>) -> Result<Vec<Rendered>, Error> {
    let secp = secp();
    let mut vectors = Vec::new();
    for seed in &SEEDS {
        let mut cases = Vec::new();
        for account in ACCOUNTS {
            for network in Network::ALL {
                for key_origin in KEY_ORIGINS {
                    let origin_hash = sha256(&[key_origin.as_bytes()]);
                    let context = [
                        &account.to_be_bytes()[..],
                        &[net_byte(network)],
                        &origin_hash,
                    ]
                    .concat();
                    let (counter, key) =
                        first_valid_key(&secp, seed.entropy, SIGN_IN_KEY_LABEL, &context)?;
                    let public = PublicKey::from_secret_key(&secp, &key)
                        .map_err(Error::reference("sign-in public key"))?;
                    cases.push(KeyCase {
                        account,
                        network: network.name(),
                        net: net_byte(network),
                        key_origin,
                        origin_hash: hex(origin_hash),
                        counter,
                        secret_key: hex(key.0),
                        public_key: hex(public.serialize_vec(&secp, true)),
                    });
                }
            }
        }
        let inputs = KeyInputs {
            seed: hex(seed.entropy),
            label: "lepic-wallet sign-in key v1",
            accounts: ACCOUNTS.to_vec(),
            key_origins: KEY_ORIGINS.to_vec(),
        };
        let name = format!("sign_in_key_{}", seed.name);
        vectors.push(render(AREA, &name, &pins.wallet, inputs, Cases { cases })?);
    }
    Ok(vectors)
}

/// One sign-in request as a site writes it, and the second the wallet signs it.
struct Request {
    name: &'static str,
    network: Network,
    origin: &'static str,
    primary: Option<&'static str>,
    nonce: &'static str,
    expires_at: &'static str,
    callback: &'static str,
    redirect: bool,
    issued_at: &'static str,
}

const REQUESTS: [Request; 4] = [
    Request {
        name: "plain",
        network: Network::Mainnet,
        origin: "https://example.com",
        primary: None,
        nonce: "q9VkB2mXcR7tLp0sYwZ1aA",
        expires_at: "2026-12-09T12:05:00Z",
        callback: "https://example.com/epic-signin/answer",
        redirect: false,
        issued_at: "2026-12-09T12:00:07Z",
    },
    Request {
        name: "related",
        network: Network::Mainnet,
        origin: "https://epicdex.app",
        primary: Some("https://fjcnn-syaaa-aaaao-bbvrq-cai.icp0.io"),
        nonce: "Zm9vYmFyLWJhei1xdXV4LTAxMjM0NTY3ODk",
        expires_at: "2026-12-09T12:10:00Z",
        callback: "https://epicdex.app/login?step=2",
        redirect: true,
        issued_at: "2026-12-09T12:01:00Z",
    },
    Request {
        name: "primary_names_itself",
        network: Network::Mainnet,
        origin: "https://fjcnn-syaaa-aaaao-bbvrq-cai.icp0.io",
        primary: Some("https://fjcnn-syaaa-aaaao-bbvrq-cai.icp0.io"),
        nonce: "AAAAAAAAAAAAAAAAAAAAAA",
        expires_at: "2026-12-09T12:10:00Z",
        callback: "https://fjcnn-syaaa-aaaao-bbvrq-cai.icp0.io/signin",
        redirect: false,
        issued_at: "2026-12-09T12:09:59Z",
    },
    Request {
        name: "local_test_network",
        network: Network::Floonet,
        origin: "http://localhost:8080",
        primary: None,
        nonce: "-_-_-_-_-_-_-_-_-_-_-_",
        expires_at: "2026-12-09T12:05:00Z",
        callback: "http://localhost:8080/answer",
        redirect: true,
        issued_at: "2026-12-09T12:00:00Z",
    },
];

/// The answer JSON. Serde writes struct fields in declaration order, the order ADR 0074 fixes.
#[derive(Serialize)]
struct AnswerJson<'a> {
    v: u8,
    origin: &'a str,
    key_origin: &'a str,
    network: &'a str,
    key: &'a str,
    nonce: &'a str,
    issued_at: &'a str,
    expires_at: &'a str,
    signature: &'a str,
}

#[derive(Serialize)]
struct AnswerInputs {
    seed: String,
    account: u32,
    tag: &'static str,
}

#[derive(Serialize)]
struct AnswerCase {
    name: &'static str,
    link: String,
    issued_at: &'static str,
    key_origin: &'static str,
    key: String,
    message: String,
    digest: String,
    signature: String,
    answer: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    redirect_url: Option<String>,
}

/// `encodeURIComponent`: everything but unreserved characters is percent-encoded.
fn component(text: &str) -> String {
    text.bytes().fold(String::new(), |mut out, byte| {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push_str(&hex([byte]).to_ascii_uppercase());
        }
        out
    })
}

fn link(request: &Request) -> String {
    let mut out = format!(
        "epic-signin:?v=1&origin={}&net={}&nonce={}&exp={}&cb={}",
        component(request.origin),
        request.network.name(),
        request.nonce,
        component(request.expires_at),
        component(request.callback),
    );
    if let Some(primary) = request.primary {
        out.push_str("&primary=");
        out.push_str(&component(primary));
    }
    if request.redirect {
        out.push_str("&ret=redirect");
    }
    out
}

const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// RFC 4648 section 5, without padding.
fn base64url(bytes: &[u8]) -> Result<String, Error> {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut group = [0u8; 4];
        for (slot, byte) in group.iter_mut().skip(1).zip(chunk) {
            *slot = *byte;
        }
        let bits = u32::from_be_bytes(group);
        let digits = chunk.len().saturating_add(1);
        for shift in [18u32, 12, 6, 0].into_iter().take(digits) {
            let index = bits.checked_shr(shift).unwrap_or(0) & 0x3f;
            let digit = usize::try_from(index)
                .ok()
                .and_then(|index| BASE64URL.get(index))
                .ok_or(Error::reference("base64url")(Inconsistent("digit")))?;
            out.push(char::from(*digit));
        }
    }
    Ok(out)
}

fn sign_in_answers(pins: &KeysPins<'_>) -> Result<Vec<Rendered>, Error> {
    let secp: Secp256k1 = secp();
    let seed = SEEDS
        .first()
        .ok_or(Error::reference("seeds")(Inconsistent("no seed")))?;
    let account = 0u32;
    let tag = sha256(&[SIGN_IN_TAG]);
    let mut cases = Vec::new();
    for request in &REQUESTS {
        let key_origin = request.primary.unwrap_or(request.origin);
        let context = [
            &account.to_be_bytes()[..],
            &[net_byte(request.network)],
            &sha256(&[key_origin.as_bytes()]),
        ]
        .concat();
        let (_, key) = first_valid_key(&secp, seed.entropy, SIGN_IN_KEY_LABEL, &context)?;
        let public = PublicKey::from_secret_key(&secp, &key)
            .map_err(Error::reference("sign-in public key"))?;
        let public_hex = hex(public.serialize_vec(&secp, true));
        let message = format!(
            "{FIRST_LINE}\norigin: {}\nkey-origin: {key_origin}\nnetwork: {}\nkey: {public_hex}\n\
             nonce: {}\nissued-at: {}\nexpires-at: {}",
            request.origin,
            request.network.name(),
            request.nonce,
            request.issued_at,
            request.expires_at,
        );
        let digest = sha256(&[&tag, &tag, message.as_bytes()]);
        let signed = Message::from_slice(&digest).map_err(Error::reference("message"))?;
        let signature = secp
            .sign(&signed, &key)
            .map_err(Error::reference("sign-in signature"))?;
        secp.verify(&signed, &signature, &public)
            .map_err(Error::reference("sign-in signature verify"))?;
        let signature_hex = hex(signature.serialize_der(&secp));
        let answer = serde_json::to_string(&AnswerJson {
            v: 1,
            origin: request.origin,
            key_origin,
            network: request.network.name(),
            key: &public_hex,
            nonce: request.nonce,
            issued_at: request.issued_at,
            expires_at: request.expires_at,
            signature: &signature_hex,
        })
        .map_err(Error::reference("answer json"))?;
        let redirect_url = if request.redirect {
            let separator = if request.callback.contains('?') {
                '&'
            } else {
                '?'
            };
            Some(format!(
                "{}{separator}{REDIRECT_PARAM}={}",
                request.callback,
                base64url(answer.as_bytes())?
            ))
        } else {
            None
        };
        cases.push(AnswerCase {
            name: request.name,
            link: link(request),
            issued_at: request.issued_at,
            key_origin,
            key: public_hex,
            message,
            digest: hex(digest),
            signature: signature_hex,
            answer,
            redirect_url,
        });
    }
    let inputs = AnswerInputs {
        seed: hex(seed.entropy),
        account,
        tag: "lepic/sign-in/v1",
    };
    Ok(vec![render(
        AREA,
        "sign_in_answers",
        &pins.wallet,
        inputs,
        Cases { cases },
    )?])
}

pub(super) fn generate(pins: &KeysPins<'_>) -> Result<Vec<Rendered>, Error> {
    let mut vectors = sign_in_keys(pins)?;
    vectors.extend(sign_in_answers(pins)?);
    Ok(vectors)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_matches_rfc_4648() -> Result<(), Error> {
        for (text, expected) in [
            ("", ""),
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("fooba", "Zm9vYmE"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64url(text.as_bytes())?, expected);
        }
        assert_eq!(base64url(&[0xfb, 0xff])?, "-_8");
        Ok(())
    }
}
