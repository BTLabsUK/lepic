// SPDX-License-Identifier: Apache-2.0
//! The payment check of `lepic serve` (ADR 0072 §2): before the wallet signs a new payment
//! nobody asked for, serve posts it to the consumer's `payment_check_url`, signed as the webhook
//! is, and takes the consumer's answer as the verdict. Anything but a clear answer is
//! [`Verdict::Take`]: a consumer that is down leaves the wallet taking payments as it does with
//! no check set.

use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use lepic_node::NodeApi;
use lepic_store::{AccountIndex, WalletStore as _};
use lepic_wallet::payment_check::{IncomingPayment, PaymentCheck, Verdict, Via};
use serde::Deserialize;
use serde_json::json;

use super::super::Opened;
use super::webhook::send::{self, Limits};
use crate::amount::format_amount;
use crate::exit::CliError;
use crate::settings::PaymentCheckEndpoint;

/// Holds the payment check on the wallet `opened` holds, and clears it when dropped, whichever
/// way serve ends: the shell keeps the wallet after serve.
pub(in crate::commands::serve) struct Installed<N: NodeApi + 'static> {
    opened: Arc<Opened<N>>,
}

impl<N: NodeApi + 'static> Drop for Installed<N> {
    fn drop(&mut self) {
        self.opened.wallet.set_payment_check(None);
    }
}

/// Sets the check of `endpoint` on the wallet `opened` holds. With no endpoint nothing is set
/// and any check left on the wallet is cleared. Fails, setting nothing, when the store is not
/// open or when the settings keep the check from being asked (ADR 0021): a check that can never
/// be asked would take every payment unchecked, so serve does not start.
pub(in crate::commands::serve) fn install<N: NodeApi + 'static>(
    opened: &Arc<Opened<N>>,
    endpoint: Option<&PaymentCheckEndpoint>,
) -> Result<Installed<N>, CliError> {
    let guard = Installed {
        opened: Arc::clone(opened),
    };
    let Some(endpoint) = endpoint else {
        opened.wallet.set_payment_check(None);
        return Ok(guard);
    };
    // ADR 0021: a receiver on this computer stays direct; one elsewhere would bypass the tor.
    if let Some(reason) = opened.offline {
        return Err(CliError::Arguments(format!(
            "{reason}: the payment check is not asked"
        )));
    }
    if opened.refuses_direct && !send::is_on_this_computer(&endpoint.url) {
        return Err(CliError::Arguments(
            "tor is expected and the payment check would connect directly; \
             set http_direct to ask it directly"
                .to_owned(),
        ));
    }
    let store = opened.store()?;
    let label: Label = Box::new(
        move |index| match store.read(|repos| repos.account(index)) {
            Ok(record) => record.map(|record| record.label),
            Err(error) => {
                tracing::warn!(error = %error, "the account of a payment check could not be read");
                None
            }
        },
    );
    opened
        .wallet
        .set_payment_check(Some(Arc::new(ServeCheck::new(endpoint.clone(), label))));
    Ok(guard)
}

/// How long the consumer has: connecting, and the whole request.
const LIMITS: Limits = Limits {
    connect: Duration::from_secs(5),
    total: Duration::from_secs(10),
};

/// Looks up the label of an account.
pub(in crate::commands::serve) type Label =
    Box<dyn Fn(AccountIndex) -> Option<String> + Send + Sync>;

/// The check serve sets on the wallet.
pub(in crate::commands::serve) struct ServeCheck {
    endpoint: PaymentCheckEndpoint,
    /// The label of an account, `None` when it has none.
    label: Label,
    limits: Limits,
}

impl ServeCheck {
    pub(in crate::commands::serve) fn new(endpoint: PaymentCheckEndpoint, label: Label) -> Self {
        Self {
            endpoint,
            label,
            limits: LIMITS,
        }
    }

    /// The request body for `payment`.
    fn body(&self, payment: &IncomingPayment) -> Result<Vec<u8>, String> {
        let account =
            (self.label)(payment.account).ok_or_else(|| "the account is not known".to_owned())?;
        // A paired contact is named by its id; any other sender by its address.
        let counterparty = match (&payment.from, payment.via) {
            (None, _) => json!({}),
            (Some(id), Via::Contact) => json!({ "contact_id": id }),
            (Some(address), _) => json!({ "address": address }),
        };
        serde_json::to_vec(&json!({
            "type": "payment.check",
            "data": {
                "id": payment.slate_id.to_string(),
                "account": account,
                "amount": format_amount(payment.amount),
                "their_message": payment.message,
                "via": payment.via.as_str(),
                "counterparty": counterparty,
            }
        }))
        .map_err(|_| "the request could not be encoded".to_owned())
    }

    /// Asks the consumer; the error says why there is no answer, without the URL or any body.
    async fn ask(&self, payment: &IncomingPayment) -> Result<Verdict, String> {
        let secrets = send::secrets(&self.endpoint.secret_file)?;
        let body = self.body(payment)?;
        // Each request has its own id and time, so the consumer's replay guard lets a retry
        // of the same payment through.
        let nonce = crate::commands::random_bytes::<8>()
            .map_err(|_| "no random id could be made".to_owned())?;
        let id = format!("chk_{}_{}", payment.slate_id, u64::from_le_bytes(nonce));
        let timestamp = jiff::Timestamp::now().as_second();
        let headers = send::signed_headers(&secrets, &id, timestamp, &body);
        let answer = send::post_read(
            &self.endpoint.url,
            self.endpoint.allow_private,
            &headers,
            body,
            self.limits,
        )
        .await?;
        verdict(&answer).ok_or_else(|| "the answer is not a decision".to_owned())
    }
}

impl PaymentCheck for ServeCheck {
    fn check<'a>(&'a self, payment: &'a IncomingPayment) -> BoxFuture<'a, Verdict> {
        Box::pin(async move {
            match self.ask(payment).await {
                Ok(verdict) => verdict,
                Err(error) => {
                    tracing::warn!(
                        slate_id = %payment.slate_id,
                        error = %error,
                        "the payment check gave no answer, payment taken"
                    );
                    Verdict::Take
                }
            }
        })
    }
}

#[derive(Deserialize)]
struct Decision {
    decision: String,
    #[serde(default)]
    note: Option<String>,
}

/// The verdict a body states, or `None` when it states none.
fn verdict(body: &[u8]) -> Option<Verdict> {
    let decision = serde_json::from_slice::<Decision>(body).ok()?;
    match decision.decision.as_str() {
        "take" => Some(Verdict::Take),
        "refuse" => Some(Verdict::Refuse {
            note: decision.note,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    // Tests may unwrap (docs/rules.md).
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::sync::{Arc, Mutex, PoisonError};

    use lepic_primitives::amount::Amount;
    use lepic_wallet::event::SlateId;
    use lepic_wallet::payment_check::Via;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;

    const SECRET: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";

    #[derive(Clone)]
    enum Reply {
        Raw(&'static str),
        Hang,
    }

    #[derive(Clone)]
    struct Seen {
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    /// A receiver on a loopback port that answers each request with `reply`.
    async fn receiver(reply: Reply) -> (String, Arc<Mutex<Vec<Seen>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/check", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let reply = reply.clone();
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let mut data = Vec::new();
                    let mut chunk = [0_u8; 4096];
                    let (head, body) = loop {
                        let read = stream.read(&mut chunk).await.unwrap_or(0);
                        if read == 0 {
                            return;
                        }
                        data.extend_from_slice(&chunk[..read]);
                        let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
                            continue;
                        };
                        let head = String::from_utf8_lossy(&data[..end]).into_owned();
                        let length = head
                            .lines()
                            .filter_map(|line| line.split_once(':'))
                            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                            .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        let start = end.saturating_add(4);
                        let finish = start.saturating_add(length);
                        if data.len() >= finish {
                            break (head, data[start..finish].to_vec());
                        }
                    };
                    let headers = head
                        .lines()
                        .filter_map(|line| line.split_once(':'))
                        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_owned()))
                        .collect();
                    log.lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(Seen { headers, body });
                    match reply {
                        Reply::Raw(text) => {
                            let _ = stream.write_all(text.as_bytes()).await;
                        }
                        Reply::Hang => tokio::time::sleep(Duration::from_secs(30)).await,
                    }
                });
            }
        });
        (url, seen)
    }

    fn http(status: &str, body: &str) -> &'static str {
        Box::leak(
            format!(
                "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            )
            .into_boxed_str(),
        )
    }

    fn payment() -> IncomingPayment {
        IncomingPayment {
            slate_id: SlateId::from_bytes([7; 16]),
            account: AccountIndex(0),
            amount: Amount::new(1_250_000_000),
            message: Some("order 1042".to_owned()),
            via: Via::Epicbox,
            from: Some("es-sender@epicbox.example".to_owned()),
        }
    }

    struct Fixture {
        check: ServeCheck,
        _dir: tempfile::TempDir,
    }

    fn fixture(url: String, total: Duration) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let secret_file = dir.path().join("secrets");
        std::fs::write(&secret_file, format!("{SECRET}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&secret_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut check = ServeCheck::new(
            PaymentCheckEndpoint {
                url,
                secret_file,
                allow_private: true,
            },
            Box::new(|index| (index == AccountIndex(0)).then(|| "default".to_owned())),
        );
        check.limits = Limits {
            connect: Duration::from_secs(2),
            total,
        };
        Fixture { check, _dir: dir }
    }

    async fn verdict_for(reply: Reply, total: Duration) -> (Verdict, Vec<Seen>) {
        let (url, seen) = receiver(reply).await;
        let f = fixture(url, total);
        let verdict = f.check.check(&payment()).await;
        let seen = seen.lock().unwrap_or_else(PoisonError::into_inner).clone();
        (verdict, seen)
    }

    #[tokio::test]
    async fn take_and_refuse_with_a_note_are_read_from_a_200() {
        let (taken, _) = verdict_for(
            Reply::Raw(http("200 OK", r#"{"decision":"take"}"#)),
            Duration::from_secs(2),
        )
        .await;
        assert_eq!(taken, Verdict::Take);
        let (refused, _) = verdict_for(
            Reply::Raw(http(
                "200 OK",
                r#"{"decision":"refuse","note":"Order 1042 is 12.5 EPIC"}"#,
            )),
            Duration::from_secs(2),
        )
        .await;
        assert_eq!(
            refused,
            Verdict::Refuse {
                note: Some("Order 1042 is 12.5 EPIC".to_owned())
            }
        );
        let (bare, _) = verdict_for(
            Reply::Raw(http("200 OK", r#"{"decision":"refuse"}"#)),
            Duration::from_secs(2),
        )
        .await;
        assert_eq!(bare, Verdict::Refuse { note: None });
    }

    #[tokio::test]
    async fn anything_but_a_decision_takes() {
        for reply in [
            Reply::Raw(http("500 Internal Server Error", r#"{"decision":"take"}"#)),
            Reply::Raw(http("204 No Content", "")),
            Reply::Raw(http("200 OK", "not json")),
            Reply::Raw(http("200 OK", r#"{"decision":"maybe"}"#)),
            Reply::Raw(http("200 OK", r#"{"verdict":"take"}"#)),
            Reply::Raw(http("200 OK", "")),
            Reply::Raw(""),
        ] {
            let (verdict, _) = verdict_for(reply, Duration::from_secs(2)).await;
            assert_eq!(verdict, Verdict::Take);
        }
    }

    #[tokio::test]
    async fn a_receiver_that_does_not_answer_in_time_takes() {
        let (verdict, seen) = verdict_for(Reply::Hang, Duration::from_millis(300)).await;
        assert_eq!(verdict, Verdict::Take);
        assert_eq!(seen.len(), 1);
    }

    #[tokio::test]
    async fn an_unreachable_receiver_takes() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/check", listener.local_addr().unwrap());
        drop(listener);
        let f = fixture(url, Duration::from_secs(2));
        assert_eq!(f.check.check(&payment()).await, Verdict::Take);
    }

    #[tokio::test]
    async fn the_request_carries_the_payment_and_a_verifiable_signature() {
        let (_, seen) = verdict_for(
            Reply::Raw(http("200 OK", r#"{"decision":"take"}"#)),
            Duration::from_secs(2),
        )
        .await;
        let request = &seen[0];
        let header = |name: &str| {
            request
                .headers
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
                .unwrap()
        };
        let value: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(value["type"], "payment.check");
        let data = &value["data"];
        assert_eq!(data["id"], payment().slate_id.to_string());
        assert_eq!(data["account"], "default");
        assert_eq!(data["amount"], "12.50000000");
        assert_eq!(data["their_message"], "order 1042");
        assert!(data.get("tag").is_none());
        assert_eq!(data["via"], "epicbox");
        assert_eq!(data["counterparty"]["address"], "es-sender@epicbox.example");
        let id = header("webhook-id");
        let timestamp: i64 = header("webhook-timestamp").parse().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("s");
        std::fs::write(&file, format!("{SECRET}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let secrets = send::secrets(&file).unwrap();
        assert_eq!(
            header("webhook-signature"),
            send::signature(&secrets, &id, timestamp, &request.body)
        );
    }

    #[tokio::test]
    async fn an_unreadable_secret_takes_without_a_request() {
        let (url, seen) = receiver(Reply::Raw(http("200 OK", r#"{"decision":"take"}"#))).await;
        let f = fixture(url, Duration::from_secs(2));
        std::fs::remove_file(&f.check.endpoint.secret_file).unwrap();
        assert_eq!(f.check.check(&payment()).await, Verdict::Take);
        assert!(
            seen.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
        );
    }

    #[tokio::test]
    async fn an_answer_over_16_kib_takes() {
        let body = format!(r#"{{"decision":"take","pad":"{}"}}"#, "x".repeat(17 * 1024));
        let (verdict, seen) =
            verdict_for(Reply::Raw(http("200 OK", &body)), Duration::from_secs(2)).await;
        assert_eq!(verdict, Verdict::Take);
        assert_eq!(seen.len(), 1);
    }

    #[tokio::test]
    async fn a_redirect_takes() {
        let reply = "HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:1/\r\ncontent-length: 19\r\nconnection: close\r\n\r\n{\"decision\":\"take\"}";
        let (verdict, _) = verdict_for(Reply::Raw(reply), Duration::from_secs(2)).await;
        assert_eq!(verdict, Verdict::Take);
    }

    #[tokio::test]
    async fn a_contact_payment_names_the_contact_id_and_no_sender_gives_an_empty_object() {
        let (url, seen) = receiver(Reply::Raw(http("200 OK", r#"{"decision":"take"}"#))).await;
        let f = fixture(url, Duration::from_secs(2));
        let mut contact = payment();
        contact.via = Via::Contact;
        contact.from = Some("ab12cd34".to_owned());
        f.check.check(&contact).await;
        let mut nobody = payment();
        nobody.from = None;
        f.check.check(&nobody).await;
        let seen = seen.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let counterparty = |at: usize| {
            let value: serde_json::Value = serde_json::from_slice(&seen[at].body).unwrap();
            value["data"]["counterparty"].clone()
        };
        assert_eq!(
            counterparty(0),
            serde_json::json!({"contact_id": "ab12cd34"})
        );
        assert_eq!(counterparty(1), serde_json::json!({}));
    }
}
