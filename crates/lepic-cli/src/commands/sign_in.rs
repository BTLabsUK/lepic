// SPDX-License-Identifier: Apache-2.0
//! `lepic sign-in`: sign in to a website with an `epic-signin:` link (ADR 0074).

use jiff::Timestamp;
use lepic_methods::http::{ClientError, RpcClient, webpki_tls_config};
use lepic_wallet::DEFAULT_ACCOUNT_LABEL;
use lepic_wallet::error_text::display_error_chain;
use lepic_wallet::sign_in::{self, Delivery, ReturnMode, SignInHttp, SignInRequest, SiteFailure};

use super::Run;
use crate::cli::{SignInApproveArgs, SignInArgs, SignInCommand};
use crate::exit::CliError;
use crate::host::Host;
use crate::output::{Report, SignInApproveReport, SignInCheckReport};

/// [`SignInHttp`] over the CLI's HTTP client.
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

fn return_name(mode: ReturnMode) -> &'static str {
    match mode {
        ReturnMode::Post => "post",
        ReturnMode::Redirect => "redirect",
    }
}

impl<H: Host> Run<'_, H> {
    pub(super) async fn sign_in(&mut self, command: SignInCommand) -> Result<Report, CliError> {
        match command {
            SignInCommand::Check(args) => self.sign_in_check(&args).await,
            SignInCommand::Approve(args) => self.sign_in_approve(&args).await,
        }
    }

    fn web_sites(&self) -> Result<WebSites, CliError> {
        let tls = webpki_tls_config().map_err(|error| CliError::Io {
            what: "set up tls for http",
            source: std::io::Error::other(error),
        })?;
        Ok(WebSites(RpcClient::new(self.settings.tuning.send, tls)))
    }

    /// Refuses, before the wallet opens or any site is asked, a link whose check or answer
    /// would reach a site the connection mode does not allow: none offline, and with tor
    /// expected only one on this computer, as the CLI reaches websites directly (ADR 0021).
    /// `posts` says the answer goes to the site rather than the browser.
    fn may_reach(&self, link: &str, posts: bool) -> Result<(), CliError> {
        let request = SignInRequest::parse(link).map_err(CliError::SignIn)?;
        let reaches = request.related() || posts && request.return_mode == ReturnMode::Post;
        if !reaches {
            return Ok(());
        }
        if let Some(reason) = self.settings.offline() {
            return Err(CliError::Offline { reason });
        }
        // Plain http origins are only this computer's (`localhost`, `127.0.0.1`).
        let on_this_computer = request.local_dev() && request.key_origin.starts_with("http://");
        if self.settings.refuses_direct() && !on_this_computer {
            return Err(CliError::TorExpected {
                route: "the website",
            });
        }
        Ok(())
    }

    async fn checked(
        &self,
        args: &SignInArgs,
        sites: &WebSites,
    ) -> Result<SignInRequest, CliError> {
        sign_in::check(&args.link, self.settings.network, Timestamp::now(), sites)
            .await
            .map_err(CliError::SignIn)
    }

    async fn sign_in_check(&mut self, args: &SignInArgs) -> Result<Report, CliError> {
        self.may_reach(&args.link, false)?;
        let opened = self.open().await?;
        let sites = self.web_sites()?;
        let request = self.checked(args, &sites).await?;
        let account = opened.wallet.account(DEFAULT_ACCOUNT_LABEL)?.index;
        let account_id = opened.wallet.sign_in_account_id(account, &request)?;
        Ok(Report::SignInCheck(SignInCheckReport {
            network: self.settings.network.to_string(),
            account_id,
            expires_at: request.expires_at.clone(),
            return_mode: return_name(request.return_mode),
            related: request.related(),
            origin: request.origin,
            key_origin: request.key_origin,
            callback: request.callback,
        }))
    }

    async fn sign_in_approve(&mut self, args: &SignInApproveArgs) -> Result<Report, CliError> {
        self.may_reach(&args.request.link, !args.no_send)?;
        let opened = self.open().await?;
        let sites = self.web_sites()?;
        let request = self.checked(&args.request, &sites).await?;
        let account = opened.wallet.account(DEFAULT_ACCOUNT_LABEL)?.index;
        let answer = opened.wallet.sign_in_answer(account, &request)?;
        let json: serde_json::Value =
            serde_json::from_str(&answer.to_json()).map_err(|error| CliError::Io {
                what: "read the signed answer",
                source: std::io::Error::other(error),
            })?;
        let (delivery, redirect_url) = if args.no_send {
            ("not_sent", None)
        } else {
            match sign_in::deliver(&request, &answer, &sites)
                .await
                .map_err(CliError::SignIn)?
            {
                Delivery::Posted => ("posted", None),
                Delivery::Redirect(url) => ("redirect", Some(url)),
            }
        };
        Ok(Report::SignInApprove(SignInApproveReport {
            account_id: answer.key.clone(),
            origin: request.origin,
            key_origin: request.key_origin,
            delivery,
            redirect_url,
            answer: json,
        }))
    }
}
