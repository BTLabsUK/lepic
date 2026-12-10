// SPDX-License-Identifier: Apache-2.0
//! Sign in with Epic Cash (ADR 0074): the request link a site shows, the related-origins file a
//! primary origin serves, the text the wallet signs, and the answer it sends back.
//!
//! [`check`] reads a link and, when it names a primary origin, asks the primary's file whether
//! it lists the requesting origin. [`SignInAnswer::sign`] signs for the key origin with the
//! account's sign-in key ([`crate::namespace::sign_in_key`]), and [`deliver`] posts the answer to
//! the site or builds the URL that carries it back through the browser. The host does the HTTP
//! through [`SignInHttp`].

use std::future::Future;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::{SignedDuration, Timestamp};
use lepic_crypto::{EcdsaSignature, Message, PublicKey, SecretKey};
use lepic_node::NodeApi;
use lepic_primitives::params::Network;
use lepic_store::AccountIndex;
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::error::WalletError;
use crate::namespace;
use crate::ports::{SecretVault, StoreOpener};
use crate::wallet::Wallet;

/// The scheme of a request link, with the `?` its parameters follow.
pub const LINK_PREFIX: &str = "epic-signin:?";
/// The first line of the signed text.
pub const FIRST_LINE: &str = "epic-signin/1";
/// The tag of the sign-in digest.
pub const TAG: &[u8] = b"lepic/sign-in/v1";
/// The path of the related-origins file on a primary origin.
pub const RELATED_PATH: &str = "/.well-known/epic-signin";
/// The query parameter a redirect return carries the answer in.
pub const REDIRECT_PARAM: &str = "epic_signin";
/// The longest link read.
pub const MAX_LINK_LEN: usize = 2048;
/// The longest callback URL.
pub const MAX_CALLBACK_LEN: usize = 1024;
/// The largest related-origins file read.
pub const MAX_RELATED_FILE_LEN: usize = 16 * 1024;
/// The most origins a related-origins file may list.
pub const MAX_RELATED_ORIGINS: usize = 256;
/// How far ahead a request may expire.
pub const MAX_LIFETIME: SignedDuration = SignedDuration::from_secs(600);

/// How the answer goes back to the site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReturnMode {
    /// The wallet posts the answer to the callback.
    Post,
    /// The wallet opens the callback in the browser with the answer in its query.
    Redirect,
}

/// A request link, read and checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInRequest {
    /// The origin of the site that asks.
    pub origin: String,
    /// The origin the key is derived for: `origin`, or the primary origin that lists it.
    pub key_origin: String,
    pub network: Network,
    pub nonce: String,
    /// `YYYY-MM-DDTHH:MM:SSZ`, as the link gave it.
    pub expires_at: String,
    pub expires: Timestamp,
    /// Where the answer goes; same origin as `origin`.
    pub callback: String,
    pub return_mode: ReturnMode,
}

impl SignInRequest {
    /// Reads `link` and checks the format of every parameter. Checks neither the network, the
    /// time nor the related-origins file: [`check`] does.
    pub fn parse(link: &str) -> Result<Self, SignInError> {
        if link.len() > MAX_LINK_LEN {
            return Err(SignInError::BadLink("the link is too long"));
        }
        let query = strip_prefix_ignore_case(link.trim(), LINK_PREFIX)
            .ok_or(SignInError::BadLink("not an epic-signin link"))?;
        let mut params = Params::default();
        for pair in query.split('&') {
            let (name, value) = pair
                .split_once('=')
                .ok_or(SignInError::BadLink("a parameter has no value"))?;
            let value =
                percent_decode(value).ok_or(SignInError::BadLink("bad percent-encoding"))?;
            let slot = match name {
                "v" => &mut params.v,
                "origin" => &mut params.origin,
                "net" => &mut params.net,
                "nonce" => &mut params.nonce,
                "exp" => &mut params.exp,
                "cb" => &mut params.cb,
                "primary" => &mut params.primary,
                "ret" => &mut params.ret,
                _ => return Err(SignInError::BadLink("unknown parameter")),
            };
            if slot.replace(value).is_some() {
                return Err(SignInError::BadLink("a parameter appears twice"));
            }
        }
        let missing = SignInError::BadLink;
        if params.v.ok_or(missing("missing v"))? != "1" {
            return Err(SignInError::BadLink("unsupported version"));
        }
        let network = match params.net.ok_or(missing("missing net"))?.as_str() {
            "mainnet" => Network::Mainnet,
            "floonet" => Network::Floonet,
            _ => return Err(SignInError::BadLink("unknown network")),
        };
        let origin = params.origin.ok_or(missing("missing origin"))?;
        check_origin(&origin, network)?;
        let key_origin = match params.primary {
            Some(primary) => {
                check_origin(&primary, network)?;
                if primary.starts_with("http://") && !origin.starts_with("http://") {
                    return Err(SignInError::BadLink(
                        "a local primary origin lists local origins only",
                    ));
                }
                primary
            }
            None => origin.clone(),
        };
        let nonce = params.nonce.ok_or(missing("missing nonce"))?;
        if !is_nonce(&nonce) {
            return Err(SignInError::BadLink("bad nonce"));
        }
        let expires_at = params.exp.ok_or(missing("missing exp"))?;
        let expires = parse_utc_second(&expires_at).ok_or(SignInError::BadLink("bad exp"))?;
        let callback = params.cb.ok_or(missing("missing cb"))?;
        if !is_callback_of(&callback, &origin) {
            return Err(SignInError::BadLink(
                "the callback is not on the requesting origin",
            ));
        }
        let return_mode = match params.ret.as_deref() {
            None | Some("post") => ReturnMode::Post,
            Some("redirect") => ReturnMode::Redirect,
            Some(_) => return Err(SignInError::BadLink("unknown ret")),
        };
        Ok(Self {
            origin,
            key_origin,
            network,
            nonce,
            expires_at,
            expires,
            callback,
            return_mode,
        })
    }

    /// Whether the key origin is a primary origin other than the requesting one.
    pub fn related(&self) -> bool {
        self.key_origin != self.origin
    }

    /// The origin without its scheme: the name the wallet shows.
    pub fn host(&self) -> &str {
        host_of(&self.origin)
    }

    /// Whether the origin is a local test site (`http://localhost` or `http://127.0.0.1`).
    pub fn local_dev(&self) -> bool {
        self.origin.starts_with("http://")
    }

    /// The URL of the primary origin's related-origins file, when the request names one.
    pub fn related_file_url(&self) -> Option<String> {
        self.related()
            .then(|| format!("{}{RELATED_PATH}", self.key_origin))
    }

    /// Checks the request against the wallet's network and clock.
    pub fn check_now(&self, network: Network, now: Timestamp) -> Result<(), SignInError> {
        if self.network != network {
            return Err(SignInError::WrongNetwork {
                requested: self.network.as_str(),
            });
        }
        if self.expires <= now {
            return Err(SignInError::Expired);
        }
        if self.expires.duration_since(now) > MAX_LIFETIME {
            return Err(SignInError::ExpiryTooFar);
        }
        Ok(())
    }

    /// Checks `file`, the primary's related-origins file, lists this request's origin.
    pub fn check_related_file(&self, file: &[u8]) -> Result<(), SignInError> {
        let malformed = |reason| SignInError::RelatedMalformed {
            primary: self.key_origin.clone(),
            reason,
        };
        let origins = parse_related_file(file, self.network).map_err(malformed)?;
        if origins.contains(&self.origin) {
            Ok(())
        } else {
            Err(SignInError::NotRelated {
                origin: self.origin.clone(),
                primary: self.key_origin.clone(),
            })
        }
    }
}

#[derive(Default)]
struct Params {
    v: Option<String>,
    origin: Option<String>,
    net: Option<String>,
    nonce: Option<String>,
    exp: Option<String>,
    cb: Option<String>,
    primary: Option<String>,
    ret: Option<String>,
}

/// Why a sign-in stopped.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SignInError {
    #[error("not a valid sign-in link: {0}")]
    BadLink(&'static str),
    #[error("the sign-in request is for {requested}")]
    WrongNetwork { requested: &'static str },
    #[error("the sign-in request has expired")]
    Expired,
    #[error("the sign-in request expires more than 10 minutes from now; check this device's clock")]
    ExpiryTooFar,
    #[error("{primary} does not list {origin} as one of its sites")]
    NotRelated { origin: String, primary: String },
    #[error("could not read the site list of {primary}: {reason}")]
    RelatedUnavailable { primary: String, reason: String },
    #[error("the site list of {primary} is malformed: {reason}")]
    RelatedMalformed {
        primary: String,
        reason: &'static str,
    },
    #[error("the site refused the sign-in (http status {status})")]
    SiteRefused { status: u16 },
    #[error("could not reach the site: {reason}")]
    SiteUnreachable { reason: String },
    #[error("signing failed")]
    Signing,
}

/// Why an HTTP call of [`SignInHttp`] failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SiteFailure {
    /// The server answered with a status other than 2xx.
    Status(u16),
    /// No answer: no connection, a timeout, an answer too large, a redirect.
    Unreachable(String),
}

/// The host's HTTP client: HTTPS (or plain HTTP to a local test site), no redirects followed,
/// bounded answers and timeouts.
pub trait SignInHttp {
    /// GETs `url` and returns the body of a 2xx answer; an answer over `max_bytes` is
    /// [`SiteFailure::Unreachable`], and reading stops there.
    fn get(
        &self,
        url: &str,
        max_bytes: usize,
    ) -> impl Future<Output = Result<Vec<u8>, SiteFailure>> + Send;
    /// POSTs `body` to `url` as `application/json`; `Ok` on a 2xx answer.
    fn post_json(
        &self,
        url: &str,
        body: Vec<u8>,
    ) -> impl Future<Output = Result<(), SiteFailure>> + Send;
}

/// Reads `link` and checks it against `network` and `now`; when it names a primary origin,
/// fetches the primary's related-origins file through `http` and checks it lists the origin.
pub async fn check<H: SignInHttp>(
    link: &str,
    network: Network,
    now: Timestamp,
    http: &H,
) -> Result<SignInRequest, SignInError> {
    let request = SignInRequest::parse(link)?;
    request.check_now(network, now)?;
    if let Some(url) = request.related_file_url() {
        let file = http
            .get(&url, MAX_RELATED_FILE_LEN)
            .await
            .map_err(|failure| {
                let reason = match failure {
                    SiteFailure::Status(status) => format!("http status {status}"),
                    SiteFailure::Unreachable(reason) => reason,
                };
                SignInError::RelatedUnavailable {
                    primary: request.key_origin.clone(),
                    reason,
                }
            })?;
        request.check_related_file(&file)?;
    }
    Ok(request)
}

/// Where an answer went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// Posted to the callback, which answered 2xx.
    Posted,
    /// The URL to open in the browser: the callback with the answer in its query.
    Redirect(String),
}

/// Sends `answer` back as `request` asks: posts it, or returns the redirect URL.
pub async fn deliver<H: SignInHttp>(
    request: &SignInRequest,
    answer: &SignInAnswer,
    http: &H,
) -> Result<Delivery, SignInError> {
    match request.return_mode {
        ReturnMode::Redirect => Ok(Delivery::Redirect(answer.redirect_url(&request.callback))),
        ReturnMode::Post => {
            let body = answer.to_json().into_bytes();
            http.post_json(&request.callback, body)
                .await
                .map_err(|failure| match failure {
                    SiteFailure::Status(status) => SignInError::SiteRefused { status },
                    SiteFailure::Unreachable(reason) => SignInError::SiteUnreachable { reason },
                })?;
            Ok(Delivery::Posted)
        }
    }
}

/// The answer the wallet sends: the fields of the signed text and the signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInAnswer {
    pub origin: String,
    pub key_origin: String,
    pub network: Network,
    /// The account's public key for the key origin, compressed, lowercase hex: the account id.
    pub key: String,
    pub nonce: String,
    pub issued_at: String,
    pub expires_at: String,
    /// ECDSA over [`digest`] of [`SignInAnswer::message`], strict DER, lowercase hex.
    pub signature: String,
}

impl SignInAnswer {
    /// Signs `request` with `key`, the account's sign-in key for `request.key_origin`, at
    /// `now` (rounded down to the second).
    pub fn sign(
        request: &SignInRequest,
        key: &SecretKey,
        now: Timestamp,
    ) -> Result<Self, SignInError> {
        let public = PublicKey::from_secret_key(key).map_err(|_| SignInError::Signing)?;
        let mut answer = Self {
            origin: request.origin.clone(),
            key_origin: request.key_origin.clone(),
            network: request.network,
            key: public.to_hex(),
            nonce: request.nonce.clone(),
            issued_at: format_utc_second(now),
            expires_at: request.expires_at.clone(),
            signature: String::new(),
        };
        let digest =
            Message::from_bytes(&digest(&answer.message())).map_err(|_| SignInError::Signing)?;
        answer.signature = EcdsaSignature::sign(&digest, key)
            .map_err(|_| SignInError::Signing)?
            .to_der_hex();
        Ok(answer)
    }

    /// The eight lines the signature covers, joined by `\n`, no newline at the end.
    pub fn message(&self) -> String {
        format!(
            "{FIRST_LINE}\norigin: {}\nkey-origin: {}\nnetwork: {}\nkey: {}\nnonce: {}\n\
             issued-at: {}\nexpires-at: {}",
            self.origin,
            self.key_origin,
            self.network.as_str(),
            self.key,
            self.nonce,
            self.issued_at,
            self.expires_at,
        )
    }

    /// The answer as JSON, its fields in a fixed order.
    pub fn to_json(&self) -> String {
        let text = |value: &str| Value::String(value.to_owned()).to_string();
        format!(
            "{{\"v\":1,\"origin\":{},\"key_origin\":{},\"network\":{},\"key\":{},\"nonce\":{},\
             \"issued_at\":{},\"expires_at\":{},\"signature\":{}}}",
            text(&self.origin),
            text(&self.key_origin),
            text(self.network.as_str()),
            text(&self.key),
            text(&self.nonce),
            text(&self.issued_at),
            text(&self.expires_at),
            text(&self.signature),
        )
    }

    /// `callback` with `epic_signin=<base64url of the JSON, no padding>` added to its query.
    pub fn redirect_url(&self, callback: &str) -> String {
        let separator = if callback.contains('?') { '&' } else { '?' };
        format!(
            "{callback}{separator}{REDIRECT_PARAM}={}",
            URL_SAFE_NO_PAD.encode(self.to_json())
        )
    }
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

/// Reads a related-origins file: `{"v":1,"origins":[...]}`. Other fields are ignored.
pub fn parse_related_file(file: &[u8], network: Network) -> Result<Vec<String>, &'static str> {
    if file.len() > MAX_RELATED_FILE_LEN {
        return Err("larger than 16 KiB");
    }
    let value: Value = serde_json::from_slice(file).map_err(|_| "not JSON")?;
    let object = value.as_object().ok_or("not a JSON object")?;
    if object.get("v").and_then(Value::as_u64) != Some(1) {
        return Err("v is not 1");
    }
    let origins = object
        .get("origins")
        .and_then(Value::as_array)
        .ok_or("no origins list")?;
    if origins.len() > MAX_RELATED_ORIGINS {
        return Err("too many origins");
    }
    origins
        .iter()
        .map(|entry| {
            let origin = entry.as_str().ok_or("an origin is not a string")?;
            check_origin(origin, network).map_err(|_| "an origin is malformed")?;
            Ok(origin.to_owned())
        })
        .collect()
}

/// An origin as a site sends it: `https://` and a lowercase ASCII host, with `:port` only for a
/// port other than 443; on floonet also `http://localhost` or `http://127.0.0.1`, with `:port`
/// only for a port other than 80.
pub fn check_origin(origin: &str, network: Network) -> Result<(), SignInError> {
    if let Some(rest) = origin.strip_prefix("https://") {
        let (host, port) = split_port(rest);
        if is_domain_name(host) && port.is_none_or(|port| is_port(port, 443)) {
            return Ok(());
        }
        return Err(SignInError::BadLink("bad origin"));
    }
    if let Some(rest) = origin.strip_prefix("http://") {
        let (host, port) = split_port(rest);
        if matches!(host, "localhost" | "127.0.0.1") && port.is_none_or(|port| is_port(port, 80)) {
            return match network {
                Network::Floonet => Ok(()),
                Network::Mainnet => Err(SignInError::BadLink(
                    "a local origin signs in on the test network only",
                )),
            };
        }
    }
    Err(SignInError::BadLink("bad origin"))
}

fn split_port(rest: &str) -> (&str, Option<&str>) {
    match rest.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (rest, None),
    }
}

/// A DNS name of a site: lowercase LDH labels, at least two, the last starting with a letter,
/// so no IP address and no `localhost` name.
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

fn host_of(origin: &str) -> &str {
    origin.split_once("://").map_or(origin, |(_, rest)| rest)
}

fn is_nonce(nonce: &str) -> bool {
    (22..=86).contains(&nonce.len())
        && nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The callback starts with the origin and a `/`, so it names no other host and no user info,
/// and is visible ASCII without a fragment or a backslash.
fn is_callback_of(callback: &str, origin: &str) -> bool {
    callback.len() <= MAX_CALLBACK_LEN
        && callback
            .strip_prefix(origin)
            .is_some_and(|rest| rest.starts_with('/'))
        && callback
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'#' && b != b'\\')
}

/// `YYYY-MM-DDTHH:MM:SSZ`, as a timestamp.
fn parse_utc_second(text: &str) -> Option<Timestamp> {
    let shape = b"dddd-dd-ddTdd:dd:ddZ";
    let shaped = text.len() == shape.len()
        && text.bytes().zip(shape.iter()).all(|(b, s)| match s {
            b'd' => b.is_ascii_digit(),
            other => b == *other,
        });
    shaped.then(|| text.parse().ok()).flatten()
}

fn format_utc_second(at: Timestamp) -> String {
    at.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn strip_prefix_ignore_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

/// Decodes `application/x-www-form-urlencoded` text: `+` is a space, `%XX` a byte; the result
/// must be UTF-8 without control characters.
fn percent_decode(text: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut input = text.bytes();
    while let Some(b) = input.next() {
        match b {
            b'+' => bytes.push(b' '),
            b'%' => {
                let high = (input.next()? as char).to_digit(16)?;
                let low = (input.next()? as char).to_digit(16)?;
                bytes.push(u8::try_from(high.checked_mul(16)?.checked_add(low)?).ok()?);
            }
            other => bytes.push(other),
        }
    }
    let decoded = String::from_utf8(bytes).ok()?;
    (!decoded.chars().any(char::is_control)).then_some(decoded)
}

impl<N, S, V> Wallet<N, S, V>
where
    N: NodeApi + 'static,
    S: StoreOpener + 'static,
    V: SecretVault + 'static,
{
    /// The sign-in key of `account` for `request`: derived for its key origin and network.
    ///
    /// Fails with [`WalletError::Locked`] and [`WalletError::NoValidKey`].
    pub fn sign_in_key(
        &self,
        account: AccountIndex,
        request: &SignInRequest,
    ) -> Result<SecretKey, WalletError> {
        let network = match request.network {
            Network::Mainnet => lepic_contact::Network::Mainnet,
            Network::Floonet => lepic_contact::Network::Floonet,
        };
        namespace::sign_in_key(
            &self.session()?.seed,
            account.0,
            network,
            &request.key_origin,
        )
    }

    /// The id `account` has at the site of `request`: its sign-in public key, compressed hex.
    /// Every origin the same primary lists sees the same id.
    ///
    /// Fails with [`WalletError::Locked`] and [`WalletError::NoValidKey`].
    pub fn sign_in_account_id(
        &self,
        account: AccountIndex,
        request: &SignInRequest,
    ) -> Result<String, WalletError> {
        let key = self.sign_in_key(account, request)?;
        PublicKey::from_secret_key(&key)
            .map(|public| public.to_hex())
            .map_err(|_| WalletError::NoValidKey)
    }

    /// The signed answer of `account` to `request`, issued now. [`check`] reads the link and
    /// the related-origins file before the user approves; this checks the network and the
    /// expiry again against the wallet's clock, as the approval or the fetch may have taken
    /// past it.
    ///
    /// Fails with [`WalletError::Locked`], [`WalletError::NoValidKey`] and
    /// [`WalletError::SignIn`] ([`SignInError::Expired`], [`SignInError::WrongNetwork`]).
    pub fn sign_in_answer(
        &self,
        account: AccountIndex,
        request: &SignInRequest,
    ) -> Result<SignInAnswer, WalletError> {
        let now = self.ports().clock.now();
        request.check_now(self.config().network, now)?;
        let key = self.sign_in_key(account, request)?;
        SignInAnswer::sign(request, &key, now).map_err(|_| WalletError::NoValidKey)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;

    const NONCE: &str = "abcdefghijklmnopqrstuv";
    const NOW: &str = "2026-12-09T12:00:00Z";
    const EXP: &str = "2026-12-09T12:05:00Z";

    fn now() -> Timestamp {
        NOW.parse().unwrap()
    }

    fn link(extra: &str) -> String {
        format!(
            "epic-signin:?v=1&origin=https%3A%2F%2Fb.example&net=floonet&nonce={NONCE}\
             &exp={EXP}&cb=https%3A%2F%2Fb.example%2Fcb{extra}"
        )
    }

    fn parse_err(link: &str) -> SignInError {
        SignInRequest::parse(link).unwrap_err()
    }

    /// GET answers by URL; POSTs are recorded.
    #[derive(Default)]
    struct FakeHttp {
        gets: HashMap<String, Result<Vec<u8>, SiteFailure>>,
        post: Option<Result<(), SiteFailure>>,
        posted: Mutex<Vec<(String, Vec<u8>)>>,
        fetched: Mutex<Vec<String>>,
    }

    impl SignInHttp for FakeHttp {
        fn get(
            &self,
            url: &str,
            max_bytes: usize,
        ) -> impl Future<Output = Result<Vec<u8>, SiteFailure>> + Send {
            assert_eq!(max_bytes, MAX_RELATED_FILE_LEN);
            self.fetched.lock().unwrap().push(url.to_owned());
            let answer = self
                .gets
                .get(url)
                .cloned()
                .unwrap_or(Err(SiteFailure::Status(404)));
            async move { answer }
        }

        fn post_json(
            &self,
            url: &str,
            body: Vec<u8>,
        ) -> impl Future<Output = Result<(), SiteFailure>> + Send {
            self.posted.lock().unwrap().push((url.to_owned(), body));
            let answer = self.post.clone().unwrap_or(Ok(()));
            async move { answer }
        }
    }

    fn block_on<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn a_plain_link_parses_with_post_return_and_its_own_key_origin() {
        let request = SignInRequest::parse(&link("")).unwrap();
        assert_eq!(request.origin, "https://b.example");
        assert_eq!(request.key_origin, "https://b.example");
        assert!(!request.related());
        assert_eq!(request.host(), "b.example");
        assert_eq!(request.network, Network::Floonet);
        assert_eq!(request.callback, "https://b.example/cb");
        assert_eq!(request.return_mode, ReturnMode::Post);
        assert_eq!(request.related_file_url(), None);
        assert!(!request.local_dev());
    }

    #[test]
    fn primary_and_redirect_are_read() {
        let request =
            SignInRequest::parse(&link("&primary=https://a.example&ret=redirect")).unwrap();
        assert_eq!(request.key_origin, "https://a.example");
        assert!(request.related());
        assert_eq!(request.return_mode, ReturnMode::Redirect);
        assert_eq!(
            request.related_file_url().as_deref(),
            Some("https://a.example/.well-known/epic-signin")
        );
        let same = SignInRequest::parse(&link("&primary=https://b.example")).unwrap();
        assert!(!same.related());
    }

    #[test]
    fn the_scheme_is_matched_without_case() {
        let upper = link("").replacen("epic-signin:", "EPIC-SIGNIN:", 1);
        assert!(SignInRequest::parse(&upper).is_ok());
    }

    #[test]
    fn malformed_links_are_refused() {
        let cases = [
            "https://b.example/?v=1".to_owned(),
            link("&v=1"),
            link("&extra=1"),
            link("&ret=popup"),
            link("&primary=http://a.example"),
            link("").replace("v=1", "v=2"),
            link("").replace("net=floonet", "net=testnet"),
            link("").replace(NONCE, "short"),
            link("").replace(NONCE, "abcdefghijklmnopqrstu!"),
            link("").replace(EXP, "2026-12-09T12:05:00.000Z"),
            link("").replace(EXP, "2026-12-09 12:05:00Z"),
            link("").replace("%2Fcb", "%2Fcb%23frag"),
            link("").replace("%2Fcb", "%2Fcb%5Cx"),
            link("").replace("%2Fcb", "%2Fcb%20x"),
            link("").replace("%2Fcb", "%2Fcb%ZZ"),
            link("").replace("b.example%2Fcb", "b.example.evil%2Fcb"),
            link("").replace("b.example%2Fcb", "b.example@evil%2Fcb"),
            link("").replace("&cb=", "&cb"),
            format!("{}{}", link(""), "x".repeat(MAX_LINK_LEN)),
        ];
        for case in cases {
            assert!(
                matches!(parse_err(&case), SignInError::BadLink(_)),
                "accepted {case}"
            );
        }
        for field in ["v", "origin", "net", "nonce", "exp", "cb"] {
            let full = link("");
            let without: Vec<&str> = full
                .trim_start_matches(LINK_PREFIX)
                .split('&')
                .filter(|pair| !pair.starts_with(&format!("{field}=")))
                .collect();
            let case = format!("{LINK_PREFIX}{}", without.join("&"));
            assert!(
                matches!(parse_err(&case), SignInError::BadLink(_)),
                "{field}"
            );
        }
    }

    #[test]
    fn origins_follow_the_rules() {
        let good = [
            "https://example.com",
            "https://a-b.example.com:8443",
            "https://fjcnn-syaaa-aaaao-bbvrq-cai.icp0.io",
        ];
        for origin in good {
            assert_eq!(check_origin(origin, Network::Mainnet), Ok(()), "{origin}");
        }
        let bad = [
            "https://Example.com",
            "https://example.com:443",
            "https://example.com:0",
            "https://example.com:080",
            "https://example.com:65536",
            "https://example.com/",
            "https://example..com",
            "https://-a.example.com",
            "https://a-.example.com",
            "https://user@example.com",
            "https://",
            "http://example.com",
            "ftp://example.com",
            "https://exa_mple.com",
            "https://127.0.0.1:444",
            "https://10.0.0.1",
            "https://169.254.169.254",
            "https://2130706433",
            "https://localhost",
            "https://a.localhost",
            "https://intranet",
            "https://example.123",
        ];
        for origin in bad {
            assert!(check_origin(origin, Network::Floonet).is_err(), "{origin}");
        }
        let long_label = format!("https://{}.com", "a".repeat(64));
        assert!(check_origin(&long_label, Network::Mainnet).is_err());
    }

    #[test]
    fn local_origins_sign_in_on_the_test_network_only() {
        for origin in [
            "http://localhost",
            "http://localhost:8080",
            "http://127.0.0.1:3000",
        ] {
            assert_eq!(check_origin(origin, Network::Floonet), Ok(()), "{origin}");
            assert!(check_origin(origin, Network::Mainnet).is_err(), "{origin}");
        }
        assert!(check_origin("http://localhost:80", Network::Floonet).is_err());
        let local = link("").replace("https%3A%2F%2Fb.example", "http%3A%2F%2Flocalhost%3A8080");
        let request = SignInRequest::parse(&local).unwrap();
        assert!(request.local_dev());
        assert_eq!(request.host(), "localhost:8080");
        let on_mainnet = local.replace("net=floonet", "net=mainnet");
        assert!(matches!(parse_err(&on_mainnet), SignInError::BadLink(_)));
        let local_primary = link("&primary=http://localhost:8080");
        assert!(matches!(parse_err(&local_primary), SignInError::BadLink(_)));
        let both_local = format!("{local}&primary=http://127.0.0.1:9000");
        assert!(SignInRequest::parse(&both_local).unwrap().related());
    }

    #[test]
    fn network_and_time_are_checked() {
        let request = SignInRequest::parse(&link("")).unwrap();
        assert_eq!(request.check_now(Network::Floonet, now()), Ok(()));
        assert_eq!(
            request.check_now(Network::Mainnet, now()),
            Err(SignInError::WrongNetwork {
                requested: "floonet"
            })
        );
        let at_expiry: Timestamp = EXP.parse().unwrap();
        assert_eq!(
            request.check_now(Network::Floonet, at_expiry),
            Err(SignInError::Expired)
        );
        let early: Timestamp = "2026-12-09T11:54:59Z".parse().unwrap();
        assert_eq!(
            request.check_now(Network::Floonet, early),
            Err(SignInError::ExpiryTooFar)
        );
        let ten_before: Timestamp = "2026-12-09T11:55:00Z".parse().unwrap();
        assert_eq!(request.check_now(Network::Floonet, ten_before), Ok(()));
    }

    #[test]
    fn related_files_are_read() {
        let file = br#"{"v":1,"origins":["https://b.example","https://c.example:8443"],"x":2}"#;
        assert_eq!(
            parse_related_file(file, Network::Mainnet).unwrap(),
            ["https://b.example", "https://c.example:8443"]
        );
        let bad: [&[u8]; 6] = [
            b"[]",
            b"not json",
            br#"{"v":2,"origins":[]}"#,
            br#"{"v":1}"#,
            br#"{"v":1,"origins":[1]}"#,
            br#"{"v":1,"origins":["https://B.example"]}"#,
        ];
        for file in bad {
            assert!(parse_related_file(file, Network::Mainnet).is_err());
        }
        let local = br#"{"v":1,"origins":["http://localhost:8080"]}"#;
        assert!(parse_related_file(local, Network::Floonet).is_ok());
        assert!(parse_related_file(local, Network::Mainnet).is_err());
        let big = vec![b' '; MAX_RELATED_FILE_LEN + 1];
        assert_eq!(
            parse_related_file(&big, Network::Mainnet),
            Err("larger than 16 KiB")
        );
        let many = format!(
            r#"{{"v":1,"origins":[{}]}}"#,
            vec![r#""https://a.b""#; MAX_RELATED_ORIGINS + 1].join(",")
        );
        assert_eq!(
            parse_related_file(many.as_bytes(), Network::Mainnet),
            Err("too many origins")
        );
    }

    #[test]
    fn check_asks_the_primary_and_only_the_primary() {
        let related = link("&primary=https://a.example");
        let url = "https://a.example/.well-known/epic-signin";
        let listed = FakeHttp {
            gets: HashMap::from([(
                url.to_owned(),
                Ok(br#"{"v":1,"origins":["https://b.example"]}"#.to_vec()),
            )]),
            ..FakeHttp::default()
        };
        let request = block_on(check(&related, Network::Floonet, now(), &listed)).unwrap();
        assert_eq!(request.key_origin, "https://a.example");
        assert_eq!(*listed.fetched.lock().unwrap(), [url]);

        // A file on the requesting origin itself never counts.
        let unlisted = FakeHttp {
            gets: HashMap::from([
                (
                    url.to_owned(),
                    Ok(br#"{"v":1,"origins":["https://c.example"]}"#.to_vec()),
                ),
                (
                    "https://b.example/.well-known/epic-signin".to_owned(),
                    Ok(br#"{"v":1,"origins":["https://b.example"]}"#.to_vec()),
                ),
            ]),
            ..FakeHttp::default()
        };
        assert_eq!(
            block_on(check(&related, Network::Floonet, now(), &unlisted)),
            Err(SignInError::NotRelated {
                origin: "https://b.example".to_owned(),
                primary: "https://a.example".to_owned(),
            })
        );

        let missing = FakeHttp::default();
        assert!(matches!(
            block_on(check(&related, Network::Floonet, now(), &missing)),
            Err(SignInError::RelatedUnavailable { reason, .. }) if reason == "http status 404"
        ));
        let malformed = FakeHttp {
            gets: HashMap::from([(url.to_owned(), Ok(b"{}".to_vec()))]),
            ..FakeHttp::default()
        };
        assert!(matches!(
            block_on(check(&related, Network::Floonet, now(), &malformed)),
            Err(SignInError::RelatedMalformed { .. })
        ));

        // A plain request fetches nothing.
        let plain = FakeHttp::default();
        block_on(check(&link(""), Network::Floonet, now(), &plain)).unwrap();
        assert!(plain.fetched.lock().unwrap().is_empty());
    }

    fn answer(request: &SignInRequest) -> SignInAnswer {
        let key = SecretKey::from_bytes(&[7; 32]).unwrap();
        SignInAnswer::sign(request, &key, "2026-12-09T12:00:00.900Z".parse().unwrap()).unwrap()
    }

    #[test]
    fn the_answer_signs_the_eight_lines() {
        let request = SignInRequest::parse(&link("&primary=https://a.example")).unwrap();
        let answer = answer(&request);
        let key = SecretKey::from_bytes(&[7; 32]).unwrap();
        let public = PublicKey::from_secret_key(&key).unwrap();
        assert_eq!(answer.key, public.to_hex());
        assert_eq!(answer.issued_at, NOW);
        assert_eq!(
            answer.message(),
            format!(
                "epic-signin/1\norigin: https://b.example\nkey-origin: https://a.example\n\
                 network: floonet\nkey: {}\nnonce: {NONCE}\nissued-at: {NOW}\nexpires-at: {EXP}",
                answer.key
            )
        );
        let digest = Message::from_bytes(&digest(&answer.message())).unwrap();
        let signature = EcdsaSignature::from_der_hex(&answer.signature).unwrap();
        signature.verify(&digest, &public).unwrap();
        assert_eq!(answer.signature, answer.signature.to_lowercase());
    }

    #[test]
    fn the_digest_is_tagged() {
        let tag = Sha256::digest(TAG);
        let expected: [u8; 32] = Sha256::new()
            .chain_update(tag)
            .chain_update(tag)
            .chain_update(b"text")
            .finalize()
            .into();
        assert_eq!(digest("text"), expected);
    }

    #[test]
    fn the_json_keeps_its_field_order() {
        let request = SignInRequest::parse(&link("")).unwrap();
        let answer = answer(&request);
        let json = answer.to_json();
        let order = [
            "\"v\"",
            "\"origin\"",
            "\"key_origin\"",
            "\"network\"",
            "\"key\"",
            "\"nonce\"",
            "\"issued_at\"",
            "\"expires_at\"",
            "\"signature\"",
        ];
        let positions: Vec<usize> = order.iter().map(|name| json.find(name).unwrap()).collect();
        assert!(positions.windows(2).all(|pair| pair[0] < pair[1]), "{json}");
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["v"], 1);
        assert_eq!(value["origin"], "https://b.example");
        assert_eq!(value["key_origin"], "https://b.example");
        assert_eq!(value["network"], "floonet");
        assert_eq!(value["signature"], answer.signature.as_str());
    }

    #[test]
    fn the_redirect_carries_the_json() {
        let request = SignInRequest::parse(&link("")).unwrap();
        let answer = answer(&request);
        let url = answer.redirect_url("https://b.example/cb");
        let encoded = url
            .strip_prefix("https://b.example/cb?epic_signin=")
            .unwrap();
        assert_eq!(
            URL_SAFE_NO_PAD.decode(encoded).unwrap(),
            answer.to_json().into_bytes()
        );
        assert!(
            answer
                .redirect_url("https://b.example/cb?s=1")
                .starts_with("https://b.example/cb?s=1&epic_signin=")
        );
    }

    #[test]
    fn deliver_posts_or_redirects() {
        let request = SignInRequest::parse(&link("")).unwrap();
        let answer = answer(&request);
        let http = FakeHttp::default();
        assert_eq!(
            block_on(deliver(&request, &answer, &http)),
            Ok(Delivery::Posted)
        );
        assert_eq!(
            *http.posted.lock().unwrap(),
            [(
                "https://b.example/cb".to_owned(),
                answer.to_json().into_bytes()
            )]
        );
        let refused = FakeHttp {
            post: Some(Err(SiteFailure::Status(403))),
            ..FakeHttp::default()
        };
        assert_eq!(
            block_on(deliver(&request, &answer, &refused)),
            Err(SignInError::SiteRefused { status: 403 })
        );
        let down = FakeHttp {
            post: Some(Err(SiteFailure::Unreachable("timed out".to_owned()))),
            ..FakeHttp::default()
        };
        assert!(matches!(
            block_on(deliver(&request, &answer, &down)),
            Err(SignInError::SiteUnreachable { .. })
        ));
        let redirect = SignInRequest::parse(&link("&ret=redirect")).unwrap();
        let http = FakeHttp::default();
        assert_eq!(
            block_on(deliver(&redirect, &answer, &http)),
            Ok(Delivery::Redirect(
                answer.redirect_url("https://b.example/cb")
            ))
        );
        assert!(http.posted.lock().unwrap().is_empty());
    }

    #[test]
    fn plus_reads_as_a_space_and_controls_are_refused() {
        assert_eq!(percent_decode("a+b%41").as_deref(), Some("a bA"));
        assert_eq!(percent_decode("%0A"), None);
        assert_eq!(percent_decode("%C3"), None);
        assert_eq!(percent_decode("%4"), None);
    }
}
