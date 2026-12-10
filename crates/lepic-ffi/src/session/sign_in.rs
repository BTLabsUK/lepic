// SPDX-License-Identifier: Apache-2.0
//! Sign in with Epic Cash (ADR 0074): the checks of a request link and the signed answer, sent
//! with the client of sends to other wallets.

use jiff::Timestamp;
use lepic_methods::http::{ClientError, RpcClient};
use lepic_wallet::error_text::display_error_chain;
use lepic_wallet::sign_in::{self, Delivery, ReturnMode, SignInHttp, SignInRequest, SiteFailure};

use super::{DEFAULT_ACCOUNT, Session, http};
use crate::api::error::WalletError;

/// The longest request link read.
const MAX_LINK_TEXT: usize = sign_in::MAX_LINK_LEN + 64;

/// [`SignInHttp`] over the session's web client.
struct WebSites(RpcClient);

impl SignInHttp for WebSites {
    async fn get(&self, url: &str, max_bytes: usize) -> Result<Vec<u8>, SiteFailure> {
        self.0.get(url, max_bytes).await.map_err(site_failure)
    }

    async fn post_json(&self, url: &str, body: Vec<u8>) -> Result<(), SiteFailure> {
        self.0.post_json(url, body).await.map_err(site_failure)
    }
}

fn site_failure(error: ClientError) -> SiteFailure {
    match error {
        ClientError::Status { status } => SiteFailure::Status(status),
        ClientError::NotFound => SiteFailure::Status(404),
        other => SiteFailure::Unreachable(display_error_chain(&other).join(": ")),
    }
}

impl Session {
    fn web_sites(&self) -> Result<WebSites, WalletError> {
        http::web_client(&self.tuning, &self.send_tor, self.offline).map(WebSites)
    }

    /// Reads `link`, checks it against the wallet's network and the time, and asks the primary
    /// origin's site list when the link names one.
    pub(crate) async fn sign_in_check(&self, link: &str) -> Result<SignInRequest, WalletError> {
        let link = bounded(link)?;
        if SignInRequest::parse(link)?.related() {
            self.refuse_when_offline()?;
        }
        let sites = self.web_sites()?;
        Ok(sign_in::check(link, self.network, Timestamp::now(), &sites).await?)
    }

    /// The account id the default account has at the site of `request`.
    pub(crate) fn sign_in_account_id(
        &self,
        request: &SignInRequest,
    ) -> Result<String, WalletError> {
        Ok(self.engine.sign_in_account_id(DEFAULT_ACCOUNT, request)?)
    }

    /// Checks `link` again, signs the answer of the default account and sends it: posted, or
    /// the URL to open when the site asked for a browser return.
    pub(crate) async fn sign_in_approve(&self, link: &str) -> Result<Option<String>, WalletError> {
        let link = bounded(link)?;
        let parsed = SignInRequest::parse(link)?;
        if parsed.related() || parsed.return_mode == ReturnMode::Post {
            self.refuse_when_offline()?;
        }
        let sites = self.web_sites()?;
        let request = sign_in::check(link, self.network, Timestamp::now(), &sites).await?;
        let answer = self.engine.sign_in_answer(DEFAULT_ACCOUNT, &request)?;
        match sign_in::deliver(&request, &answer, &sites).await? {
            Delivery::Posted => Ok(None),
            Delivery::Redirect(url) => Ok(Some(url)),
        }
    }
}

fn bounded(link: &str) -> Result<&str, WalletError> {
    if link.len() > MAX_LINK_TEXT {
        return Err(WalletError::from(
            lepic_wallet::sign_in::SignInError::BadLink("the link is too long"),
        ));
    }
    Ok(link)
}
