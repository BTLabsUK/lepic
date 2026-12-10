// SPDX-License-Identifier: Apache-2.0
//! The client's plain web requests: a GET and a JSON POST to any http URL, with the status of
//! an answer that is not 2xx and the client's size limit.

#![allow(clippy::unwrap_used)]

use std::time::Duration;

use lepic_legacy_rpc::{ClientError, ClientSettings, RpcClient, webpki_tls_config};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

/// Serves one connection with `answer` and hands back the request it read.
async fn serve_once(answer: &'static str) -> (u16, oneshot::Receiver<String>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sender, receiver) = oneshot::channel();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            let read = stream.read(&mut buffer).await.unwrap();
            request.extend_from_slice(buffer.get(..read).unwrap());
            let text = String::from_utf8_lossy(&request);
            if let Some(head_end) = text.find("\r\n\r\n") {
                let length = text
                    .get(..head_end)
                    .unwrap()
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .map_or(0, |value| value.trim().parse::<usize>().unwrap());
                if request.len() >= head_end.saturating_add(4).saturating_add(length) {
                    break;
                }
            }
            if read == 0 {
                break;
            }
        }
        stream.write_all(answer.as_bytes()).await.unwrap();
        let _ = sender.send(String::from_utf8_lossy(&request).into_owned());
    });
    (port, receiver)
}

fn client(max_response_bytes: usize) -> RpcClient {
    let settings = ClientSettings {
        connect_timeout: Duration::from_secs(5),
        request_timeout: Duration::from_secs(5),
        max_response_bytes,
    };
    RpcClient::new(settings, webpki_tls_config().unwrap())
}

const OK: &str = "HTTP/1.1 200 OK\r\ncontent-length: 5\r\nconnection: close\r\n\r\nhello";

#[tokio::test]
async fn a_get_returns_the_body() {
    let (port, request) = serve_once(OK).await;
    let url = format!("http://127.0.0.1:{port}/.well-known/epic-signin");
    assert_eq!(client(1024).get(&url, 1024).await.unwrap(), b"hello");
    let request = request.await.unwrap();
    assert!(
        request.starts_with("GET /.well-known/epic-signin HTTP/1.1\r\n"),
        "{request}"
    );
}

#[tokio::test]
async fn a_post_sends_json() {
    let (port, request) = serve_once(OK).await;
    let url = format!("http://127.0.0.1:{port}/cb?s=1");
    client(1024)
        .post_json(&url, b"{\"v\":1}".to_vec())
        .await
        .unwrap();
    let request = request.await.unwrap();
    assert!(
        request.starts_with("POST /cb?s=1 HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(
        request.contains("content-type: application/json\r\n"),
        "{request}"
    );
    assert!(request.ends_with("\r\n\r\n{\"v\":1}"), "{request}");
}

#[tokio::test]
async fn a_refusal_carries_its_status() {
    let (port, _request) =
        serve_once("HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
            .await;
    let url = format!("http://127.0.0.1:{port}/cb");
    let error = client(1024).post_json(&url, Vec::new()).await.unwrap_err();
    assert!(
        matches!(error, ClientError::Status { status: 403 }),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_redirect_is_not_followed() {
    let (port, _request) = serve_once(
        "HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:1/\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
    )
    .await;
    let url = format!("http://127.0.0.1:{port}/.well-known/epic-signin");
    let error = client(1024).get(&url, 1024).await.unwrap_err();
    assert!(
        matches!(error, ClientError::Status { status: 302 }),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_get_over_its_limit_is_refused() {
    for (client_max, get_max) in [(4, 1024), (1024, 4)] {
        let (port, _request) = serve_once(OK).await;
        let url = format!("http://127.0.0.1:{port}/");
        let error = client(client_max).get(&url, get_max).await.unwrap_err();
        assert!(
            matches!(error, ClientError::ResponseTooLarge { max: 4 }),
            "{error:?}"
        );
    }
}

/// Answers that declare no length: one chunked, one ended by closing the connection.
const UNDECLARED: [&str; 2] = [
    "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n3\r\nhel\r\n2\r\nlo\r\n0\r\n\r\n",
    "HTTP/1.1 200 OK\r\nconnection: close\r\n\r\nhello",
];

#[tokio::test]
async fn a_get_without_a_length_stops_reading_at_its_limit() {
    for answer in UNDECLARED {
        let (port, _request) = serve_once(answer).await;
        let url = format!("http://127.0.0.1:{port}/");
        let error = client(1024).get(&url, 4).await.unwrap_err();
        assert!(
            matches!(error, ClientError::ResponseTooLarge { max: 4 }),
            "{answer:?}: {error:?}"
        );
    }
}

#[tokio::test]
async fn a_get_of_exactly_its_limit_is_read() {
    for answer in UNDECLARED.into_iter().chain([OK]) {
        let (port, _request) = serve_once(answer).await;
        let url = format!("http://127.0.0.1:{port}/");
        let body = client(1024).get(&url, 5).await.unwrap();
        assert_eq!(body, b"hello", "{answer:?}");
    }
}

#[tokio::test]
async fn a_post_does_not_read_the_answer() {
    let (port, _request) = serve_once(OK).await;
    let url = format!("http://127.0.0.1:{port}/cb");
    client(4).post_json(&url, Vec::new()).await.unwrap();
}

#[tokio::test]
async fn only_web_urls_are_requested() {
    for url in ["ftp://example.com/x", "example.com/x", "http:///x", ""] {
        assert!(
            matches!(client(16).get(url, 16).await, Err(ClientError::Url(_))),
            "{url}"
        );
    }
}
