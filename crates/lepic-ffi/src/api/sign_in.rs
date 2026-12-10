//! Sign in with Epic Cash (ADR 0074). A website shows an `epic-signin:` link or its QR code; the
//! app reads it with [`EpicWallet::sign_in_check`], shows the site and asks the user, and on
//! approval calls [`EpicWallet::sign_in_approve`], which signs with the account's key for that
//! site and sends the answer to the site.
//!
//! Each site gets its own key, derived from the recovery phrase, so sites cannot link one
//! wallet's accounts across sites. A site that moved or has several origins names its primary
//! origin; the wallet signs with the primary's key only when the primary's site list,
//! `https://<primary>/.well-known/epic-signin`, names the site that asks. Sign-ins belong to the
//! default account. Requests to the sites go the way sends to other wallets go: through the
//! wallet's tor while it runs, and not at all when the wallet is offline.

use crate::api::error::WalletError;
use crate::api::wallet::EpicWallet;

/// How the answer goes back to the site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignInReturn {
    /// The wallet posts the answer to the site; the site's page sees it there.
    Post,
    /// [`EpicWallet::sign_in_approve`] returns a URL for the app to open in the browser.
    Redirect,
}

/// A sign-in request, read and checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInRequest {
    /// The origin of the site that asks, such as `https://example.com`.
    pub origin: String,
    /// The origin without its scheme: the name to show.
    pub host: String,
    /// The origin the key is for: `origin`, or the primary origin whose list names it.
    pub key_origin: String,
    /// Whether `key_origin` is another origin than `origin`: show both.
    pub related: bool,
    /// The id the site will see for this wallet's default account: the public key of its
    /// sign-in key for `key_origin`, compressed, lowercase hex (66 characters).
    pub account_id: String,
    /// When the request expires, in milliseconds since the Unix epoch.
    pub expires_at_ms: i64,
    pub return_mode: SignInReturn,
    /// Whether the site is a local test site (`http://localhost` or `http://127.0.0.1`),
    /// accepted on the test network only.
    pub local_dev: bool,
}

/// What [`EpicWallet::sign_in_approve`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInDone {
    /// `None` when the answer was posted to the site; otherwise the URL to open in the browser,
    /// which carries the answer to the site.
    pub redirect_url: Option<String>,
}

impl EpicWallet {
    /// Reads and checks a sign-in link: its format, the wallet's network and the time, and, when
    /// it names a primary origin, the primary's site list (one HTTPS request). Signs nothing.
    ///
    /// Fails with `SignInBadLink`, `SignInWrongNetwork`, `SignInExpired`, `SignInNotRelated`,
    /// `SignInRelatedUnavailable`, `Offline` when the link names a primary and the wallet is
    /// offline, and `Locked`.
    pub async fn sign_in_check(&self, link: String) -> Result<SignInRequest, WalletError> {
        self.run("sign_in_check", |session| async move {
            let request = session.sign_in_check(&link).await?;
            let account_id = session.sign_in_account_id(&request)?;
            Ok(SignInRequest {
                host: request.host().to_owned(),
                related: request.related(),
                local_dev: request.local_dev(),
                expires_at_ms: request.expires.as_millisecond(),
                return_mode: match request.return_mode {
                    lepic_wallet::sign_in::ReturnMode::Post => SignInReturn::Post,
                    lepic_wallet::sign_in::ReturnMode::Redirect => SignInReturn::Redirect,
                },
                origin: request.origin,
                key_origin: request.key_origin,
                account_id,
            })
        })
        .await
    }

    /// Signs in to the site of `link` with the default account: checks the link again as
    /// [`EpicWallet::sign_in_check`] does, signs, and posts the answer to the site or returns
    /// the URL that carries it.
    ///
    /// Fails as [`EpicWallet::sign_in_check`] does, and with `SignInSiteRefused` when the site
    /// answers the post with an error status and `SignInSiteUnreachable` when it cannot be
    /// reached; `Offline` for a post from an offline wallet.
    pub async fn sign_in_approve(&self, link: String) -> Result<SignInDone, WalletError> {
        self.run("sign_in_approve", |session| async move {
            let redirect_url = session.sign_in_approve(&link).await?;
            Ok(SignInDone { redirect_url })
        })
        .await
    }
}
