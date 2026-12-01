// SPDX-License-Identifier: Apache-2.0
//! The payment check of `lepic serve` (ADR 0072): a payment over HTTP is put to the
//! consumer's URL before it is taken, and a refusal reaches the payer with its note.

// Tests may unwrap, index and use plain arithmetic (docs/rules.md).
#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use crate::support;

use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::sync::{Arc, Mutex};

use support::{funded, http, new_wallet, serving_with_env};

const NOTE: &str = "Order 1042 is 12.5 EPIC";

/// A consumer on a loopback port that answers every check with a refusal carrying `NOTE`,
/// recording each request body.
fn consumer() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/check", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut data = Vec::new();
            let mut chunk = [0_u8; 4096];
            loop {
                let read = stream.read(&mut chunk).unwrap_or(0);
                if read == 0 {
                    break;
                }
                data.extend_from_slice(&chunk[..read]);
                let text = String::from_utf8_lossy(&data).into_owned();
                let Some((head, body)) = text.split_once("\r\n\r\n") else {
                    continue;
                };
                let length = head
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                    .map_or(0, |(_, value)| value.trim().parse::<usize>().unwrap());
                if body.len() >= length {
                    log.lock().unwrap().push(body.to_owned());
                    break;
                }
            }
            let answer = format!(r#"{{"decision":"refuse","note":"{NOTE}"}}"#);
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                 connection: close\r\n\r\n{answer}",
                answer.len()
            );
        }
    });
    (url, seen)
}

#[test]
fn a_payment_over_http_the_check_refuses_is_declined_with_its_note() {
    let (host, payer) = funded();
    let payee = new_wallet(&host, "payee password");
    let (check_url, seen) = consumer();
    let secrets = payee.path("check-secrets");
    std::fs::write(&secrets, "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw\n").unwrap();
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o600)).unwrap();
    let env = [
        ("LEPIC_PAYMENT_CHECK_URL", check_url.as_str()),
        ("LEPIC_PAYMENT_CHECK_ALLOW_PRIVATE", "true"),
        ("LEPIC_WEBHOOK_SECRET_FILE", secrets.to_str().unwrap()),
    ];
    serving_with_env(
        host,
        &payee,
        &["--http", "--port", "0"],
        &env,
        |socket, client| {
            let status = http(socket, "GET", "/api/v1/status", None).ok();
            let port = status["listeners"]["http"]["port"].as_u64().unwrap();
            let url = format!("http://127.0.0.1:{port}");
            let sent = payer.run(client, &["tx", "send", "1", "--to", &url]);
            let shown = format!("{sent:?}");
            assert!(shown.contains(NOTE), "{shown}");
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 1, "{seen:?}");
            let request: serde_json::Value = serde_json::from_str(&seen[0]).unwrap();
            assert_eq!(request["type"], "payment.check");
            assert_eq!(request["data"]["via"], "http");
        },
    );
}

/// A payer that is serve too reads the note: a payment with an id is kept, as any send refused
/// over HTTP, with the note at the end of its delivery error, and one without an id fails with
/// the note at the end of the problem's detail.
#[test]
fn a_serve_payer_reads_the_note_of_a_refusal() {
    let (host, payer) = funded();
    let payee = new_wallet(&host, "payee password");
    let (check_url, seen) = consumer();
    let secrets = payee.path("check-secrets");
    std::fs::write(&secrets, "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw\n").unwrap();
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o600)).unwrap();
    let env = [
        ("LEPIC_PAYMENT_CHECK_URL", check_url.as_str()),
        ("LEPIC_PAYMENT_CHECK_ALLOW_PRIVATE", "true"),
        ("LEPIC_WEBHOOK_SECRET_FILE", secrets.to_str().unwrap()),
    ];
    serving_with_env(
        host,
        &payee,
        &["--http", "--port", "0"],
        &env,
        |socket, client| {
            let status = http(socket, "GET", "/api/v1/status", None).ok();
            let port = status["listeners"]["http"]["port"].as_u64().unwrap();
            let url = format!("http://127.0.0.1:{port}");
            let said = format!("the other wallet says: {NOTE}");
            support::serving(client.without_interrupt(), &payer, |payer_socket, _| {
                let id = "2f0f8a4e-3c55-4d7e-9f1a-6b2d0c9e7a10";
                let body = serde_json::json!({ "to": url, "amount": "1", "id": id }).to_string();
                let made = http(payer_socket, "POST", "/api/v1/payments", Some(&body));
                assert_eq!(made.status, 201, "{made:?}");
                let made = made.json();
                let error = made["delivery"]["error"].as_str().unwrap_or("");
                assert!(error.ends_with(&said), "{made}");
                let shown = http(payer_socket, "GET", &format!("/api/v1/payments/{id}"), None).ok();
                assert_eq!(
                    shown["delivery"]["error"], made["delivery"]["error"],
                    "{shown}"
                );
                // Cancelled, so its coins pay the next one.
                let cancelled = http(
                    payer_socket,
                    "POST",
                    &format!("/api/v1/payments/{id}/cancel"),
                    None,
                )
                .ok();
                assert_eq!(cancelled["state"], "cancelled", "{cancelled}");

                let body = serde_json::json!({ "to": url, "amount": "1" }).to_string();
                let failed = http(payer_socket, "POST", "/api/v1/payments", Some(&body));
                assert_eq!(failed.status, 502, "{failed:?}");
                let detail = failed.json()["detail"].as_str().unwrap_or("").to_owned();
                assert!(detail.ends_with(&said), "{failed:?}");
            });
            assert_eq!(seen.lock().unwrap().len(), 2);
        },
    );
}
