// SPDX-License-Identifier: Apache-2.0
//! Verifies the answer a wallet posts for Sign in with Epic Cash (ADR 0074).
//!
//! [`verify`] checks the fields, checks that the answer names the site's origin, the key origin
//! the site expects (its primary origin, or its own origin when it has none) and the network the
//! site asked for, rebuilds the signed text, and verifies the signature. It does not know which nonces the site issued:
//! the site's server checks the nonce and the expiry against its own records (ADR 0074, "How a
//! site verifies").

use std::fmt;

use lepic_crypto::{EcdsaSignature, Message, PublicKey};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// The tag of the sign-in digest.
pub const TAG: &[u8] = b"lepic/sign-in/v1";
/// The first line of the signed text.
pub const FIRST_LINE: &str = "epic-signin/1";

/// The fields of an answer, as posted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub origin: String,
    pub key_origin: String,
    pub network: String,
    pub key: String,
    pub nonce: String,
    pub issued_at: String,
    pub expires_at: String,
    pub signature: String,
}

/// Why an answer was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Not a JSON object, a field missing or not a string, or an unknown field.
    Shape(String),
    /// `v` is not 1.
    Version,
    /// A field breaks its format; the name of the field.
    Field(&'static str),
    /// The answer is for another origin than the site's.
    OtherOrigin,
    /// The key is for another origin than the one the site expects.
    OtherKeyOrigin,
    /// The answer is for another network than the one the site asked for.
    OtherNetwork,
    /// The signature does not verify for this key and text.
    Signature,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Shape(why) => write!(f, "not a sign-in answer: {why}"),
            Self::Version => f.write_str("unknown version"),
            Self::Field(name) => write!(f, "malformed field `{name}`"),
            Self::OtherOrigin => f.write_str("signed for another origin"),
            Self::OtherKeyOrigin => f.write_str("keyed for another origin"),
            Self::OtherNetwork => f.write_str("signed on another network"),
            Self::Signature => f.write_str("the signature does not verify"),
        }
    }
}

impl std::error::Error for Refusal {}

const FIELDS: [&str; 9] = [
    "v",
    "origin",
    "key_origin",
    "network",
    "key",
    "nonce",
    "issued_at",
    "expires_at",
    "signature",
];

/// Parses the posted JSON and checks the format of every field.
pub fn parse(json: &str) -> Result<Answer, Refusal> {
    let value: Value =
        serde_json::from_str(json).map_err(|error| Refusal::Shape(error.to_string()))?;
    let object = value
        .as_object()
        .ok_or_else(|| Refusal::Shape("not an object".into()))?;
    if let Some(unknown) = object.keys().find(|key| !FIELDS.contains(&key.as_str())) {
        return Err(Refusal::Shape(format!("unknown field `{unknown}`")));
    }
    if object.get("v").and_then(Value::as_u64) != Some(1) {
        return Err(Refusal::Version);
    }
    let answer = Answer {
        origin: text(object, "origin")?,
        key_origin: text(object, "key_origin")?,
        network: text(object, "network")?,
        key: text(object, "key")?,
        nonce: text(object, "nonce")?,
        issued_at: text(object, "issued_at")?,
        expires_at: text(object, "expires_at")?,
        signature: text(object, "signature")?,
    };
    check(&answer)?;
    Ok(answer)
}

fn text(object: &Map<String, Value>, name: &str) -> Result<String, Refusal> {
    object
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| Refusal::Shape(format!("`{name}` missing or not a string")))
}

fn check(answer: &Answer) -> Result<(), Refusal> {
    let floonet = match answer.network.as_str() {
        "mainnet" => false,
        "floonet" => true,
        _ => return Err(Refusal::Field("network")),
    };
    if !is_origin(&answer.origin, floonet) {
        return Err(Refusal::Field("origin"));
    }
    if !is_origin(&answer.key_origin, floonet) {
        return Err(Refusal::Field("key_origin"));
    }
    if answer.key.len() != 66 || !is_lower_hex(&answer.key) {
        return Err(Refusal::Field("key"));
    }
    let nonce_ok = (22..=86).contains(&answer.nonce.len())
        && answer
            .nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !nonce_ok {
        return Err(Refusal::Field("nonce"));
    }
    if !is_utc_second(&answer.issued_at) {
        return Err(Refusal::Field("issued_at"));
    }
    // One fixed-width format, so text order is time order.
    if !is_utc_second(&answer.expires_at) || answer.expires_at < answer.issued_at {
        return Err(Refusal::Field("expires_at"));
    }
    if answer.signature.is_empty() || !is_lower_hex(&answer.signature) {
        return Err(Refusal::Field("signature"));
    }
    Ok(())
}

fn is_lower_hex(text: &str) -> bool {
    text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `https://` and a DNS name (lowercase LDH labels, at least two, the last starting with a
/// letter: no IP address, no `localhost`), with `:port` only for a port other than 443; with
/// `floonet`, also `http://localhost` or `http://127.0.0.1`, with `:port` only for a port other
/// than 80.
pub fn is_origin(origin: &str, floonet: bool) -> bool {
    if let Some(rest) = origin.strip_prefix("https://") {
        let (host, port) = split_port(rest);
        return is_domain_name(host) && port.is_none_or(|port| is_port(port, 443));
    }
    if let Some(rest) = origin.strip_prefix("http://") {
        let (host, port) = split_port(rest);
        return floonet
            && matches!(host, "localhost" | "127.0.0.1")
            && port.is_none_or(|port| is_port(port, 80));
    }
    false
}

fn split_port(rest: &str) -> (&str, Option<&str>) {
    match rest.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (rest, None),
    }
}

fn is_domain_name(host: &str) -> bool {
    is_host(host)
        && host
            .rsplit_once('.')
            .is_some_and(|(_, top)| top.starts_with(|c: char| c.is_ascii_lowercase()))
        && host != "localhost"
        && !host.ends_with(".localhost")
}

fn is_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn is_port(port: &str, default: u16) -> bool {
    !port.starts_with('0')
        && port.len() <= 5
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|n| n != 0 && n != default)
}

/// `YYYY-MM-DDTHH:MM:SSZ`, digits where digits go. Range checks are the site's.
fn is_utc_second(text: &str) -> bool {
    let shape = b"dddd-dd-ddTdd:dd:ddZ";
    text.len() == shape.len()
        && text.bytes().zip(shape.iter()).all(|(b, s)| match s {
            b'd' => b.is_ascii_digit(),
            other => b == *other,
        })
}

/// The eight-line text the wallet signed.
pub fn message(answer: &Answer) -> String {
    format!(
        "{FIRST_LINE}\norigin: {}\nkey-origin: {}\nnetwork: {}\nkey: {}\nnonce: {}\n\
         issued-at: {}\nexpires-at: {}",
        answer.origin,
        answer.key_origin,
        answer.network,
        answer.key,
        answer.nonce,
        answer.issued_at,
        answer.expires_at
    )
}

/// `SHA-256(SHA-256(tag) ‖ SHA-256(tag) ‖ message)`.
pub fn digest(message: &str) -> [u8; 32] {
    let tag = Sha256::digest(TAG);
    let mut hash = Sha256::new();
    hash.update(tag);
    hash.update(tag);
    hash.update(message.as_bytes());
    hash.finalize().into()
}

/// Verifies `json` as an answer for `site_origin` keyed for `key_origin` (the site's primary
/// origin, or `site_origin` itself for a site with no primary) on `network`, the one the site
/// asked for: `mainnet` or `floonet`. On success, the visitor's account id (the key), the same
/// on every origin the primary lists.
pub fn verify(
    json: &str,
    site_origin: &str,
    key_origin: &str,
    network: &str,
) -> Result<String, Refusal> {
    let answer = parse(json)?;
    if answer.origin != site_origin {
        return Err(Refusal::OtherOrigin);
    }
    if answer.key_origin != key_origin {
        return Err(Refusal::OtherKeyOrigin);
    }
    if answer.network != network {
        return Err(Refusal::OtherNetwork);
    }
    let key = PublicKey::from_hex(&answer.key).map_err(|_| Refusal::Field("key"))?;
    let signature =
        EcdsaSignature::from_der_hex(&answer.signature).map_err(|_| Refusal::Field("signature"))?;
    let digest = Message::from_bytes(&digest(&message(&answer))).map_err(|_| Refusal::Signature)?;
    signature
        .verify(&digest, &key)
        .map_err(|_| Refusal::Signature)?;
    Ok(answer.key)
}

#[cfg(target_arch = "wasm32")]
mod web {
    use wasm_bindgen::prelude::*;

    /// Verifies a posted answer for `site_origin` keyed for `key_origin` (the primary origin,
    /// or the site's own) on `network` (`mainnet` or `floonet`); returns the account id or
    /// throws the reason.
    #[wasm_bindgen(js_name = verifySignIn)]
    pub fn verify_sign_in(
        answer_json: &str,
        site_origin: &str,
        key_origin: &str,
        network: &str,
    ) -> Result<String, JsError> {
        crate::verify(answer_json, site_origin, key_origin, network)
            .map_err(|refusal| JsError::new(&refusal.to_string()))
    }

    /// The text the wallet signed, rebuilt from a posted answer.
    #[wasm_bindgen(js_name = signedText)]
    pub fn signed_text(answer_json: &str) -> Result<String, JsError> {
        crate::parse(answer_json)
            .map(|answer| crate::message(&answer))
            .map_err(|refusal| JsError::new(&refusal.to_string()))
    }
}

#[cfg(test)]
mod tests;
