// SPDX-License-Identifier: Apache-2.0
//! JSON-RPC 2.0 framing as the node's foreign API speaks it.
//!
//! The node wraps each handler's outcome in `result` as `{"Ok": value}` or `{"Err": error}`;
//! only failures of the RPC layer itself use the standard `error` object.

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tracing::{debug, warn};

use crate::error::{NodeError, NodeRejection, RejectionClass, RejectionKind, rpc_code_name};

pub(crate) const FOREIGN_ENDPOINT: &str = "/v2/foreign";

// Upstream sends every request with id 1 and the node echoes it.
pub(crate) const REQUEST_ID: u64 = 1;

const MAX_REJECTION_MESSAGE_CHARS: usize = 256;

pub(crate) fn encode_request(method: &'static str, params: &Value) -> Result<Vec<u8>, NodeError> {
    let request = serde_json::json!({
        "jsonrpc": "2.0",
        "method": method,
        "params": params,
        "id": REQUEST_ID,
    });
    serde_json::to_vec(&request).map_err(|source| NodeError::EncodeRequest { method, source })
}

#[derive(Deserialize)]
#[serde(bound = "T: DeserializeOwned")]
struct Envelope<T> {
    #[serde(default)]
    id: Option<Value>,
    #[serde(default)]
    result: Option<HandlerResult<T>>,
    #[serde(default)]
    error: Option<RpcErrorObject>,
}

#[derive(Deserialize)]
enum HandlerResult<T> {
    Ok(T),
    Err(Value),
}

#[derive(Deserialize)]
struct RpcErrorObject {
    code: i64,
}

/// Decodes a response body into the handler's value, or the error the node reported.
pub(crate) fn decode_response<T: DeserializeOwned>(
    method: &'static str,
    body: &[u8],
) -> Result<T, NodeError> {
    let envelope: Envelope<T> = serde_json::from_slice(body).map_err(|error| {
        // A page that is not a JSON object at all (HTML from a proxy or a captive portal) is
        // told apart from a node's answer that is broken.
        if body.trim_ascii_start().first() == Some(&b'{') {
            NodeError::MalformedResponse {
                method,
                source: error.into(),
            }
        } else {
            warn!(
                method,
                reason = "not_json",
                "node answered with something that is not json"
            );
            NodeError::NotJson { method }
        }
    })?;
    // A result must echo the request id; epic-server's easy_jsonrpc always does. An `error`
    // object may carry `null` or no id, as JSON-RPC allows when the request could not be
    // read (the node's auth layer answers so); it is refused only for another id.
    let id_matches = match (&envelope.id, &envelope.result) {
        (Some(id), _) => id.as_u64() == Some(REQUEST_ID),
        (None, Some(_)) => false,
        (None, None) => true,
    };
    if !id_matches {
        warn!(
            method,
            reason = "id_mismatch",
            "node answered with another request id"
        );
        return Err(NodeError::IdMismatch { method });
    }
    match (envelope.result, envelope.error) {
        (Some(HandlerResult::Ok(value)), _) => Ok(value),
        (Some(HandlerResult::Err(error)), _) => {
            let rejection = rejection_from(&error);
            // The node's own text is untrusted and may carry amounts: the log names only its
            // class. A bare `NotFound` is routine (a kernel not yet on chain) and is logged
            // at debug.
            let reason = rejection.class().map_or("none", RejectionClass::name);
            if rejection.kind == RejectionKind::NotFound && rejection.message.is_none() {
                debug!(method, kind = %rejection.kind, reason, "node rejected the call");
            } else {
                warn!(method, kind = %rejection.kind, reason, "node rejected the call");
            }
            Err(NodeError::Rejected { method, rejection })
        }
        (None, Some(error)) => {
            let reason = rpc_code_name(error.code);
            // An older node answers `ready_for_txs` this way every time it is asked.
            if error.code == -32601 {
                debug!(
                    method,
                    code = error.code,
                    reason,
                    "node answered with a json-rpc error"
                );
            } else {
                warn!(
                    method,
                    code = error.code,
                    reason,
                    "node answered with a json-rpc error"
                );
            }
            Err(NodeError::Rpc {
                method,
                code: error.code,
            })
        }
        (None, None) => Err(NodeError::EmptyResponse { method }),
    }
}

/// The node's `api::Error`: `"NotFound"`, or a one-key object such as `{"Internal": "text"}`.
fn rejection_from(error: &Value) -> NodeRejection {
    let (name, message) = match error {
        Value::String(name) => (name.as_str(), None),
        Value::Object(map) if map.len() == 1 => match map.iter().next() {
            Some((name, Value::String(text))) => (name.as_str(), Some(bounded(text))),
            Some((name, _)) => (name.as_str(), None),
            None => ("", None),
        },
        _ => ("", None),
    };
    let kind = match name {
        "NotFound" => RejectionKind::NotFound,
        "Internal" => RejectionKind::Internal,
        "Argument" => RejectionKind::Argument,
        "RequestError" => RejectionKind::Request,
        "ResponseError" => RejectionKind::Response,
        "Router" => RejectionKind::Router,
        _ => RejectionKind::Unknown,
    };
    NodeRejection { kind, message }
}

fn bounded(text: &str) -> String {
    text.chars().take(MAX_REJECTION_MESSAGE_CHARS).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_ok_result() {
        let body = br#"{"id":1,"jsonrpc":"2.0","result":{"Ok":7}}"#;
        assert_eq!(decode_response::<u64>("m", body).unwrap(), 7);
    }

    #[test]
    fn decodes_not_found_rejection() {
        let body = br#"{"id":1,"jsonrpc":"2.0","result":{"Err":"NotFound"}}"#;
        let error = decode_response::<u64>("m", body).unwrap_err();
        assert!(matches!(
            error,
            NodeError::Rejected {
                rejection: NodeRejection {
                    kind: RejectionKind::NotFound,
                    message: None
                },
                ..
            }
        ));
    }

    #[test]
    fn bounds_rejection_message() {
        let text = "x".repeat(10_000);
        let body = format!(r#"{{"id":1,"result":{{"Err":{{"Internal":"{text}"}}}}}}"#);
        let error = decode_response::<u64>("m", body.as_bytes()).unwrap_err();
        let NodeError::Rejected { rejection, .. } = error else {
            panic!("expected a rejection, got {error:?}");
        };
        assert_eq!(rejection.kind, RejectionKind::Internal);
        assert_eq!(
            rejection.message.map(|m| m.len()),
            Some(MAX_REJECTION_MESSAGE_CHARS)
        );
    }

    #[test]
    fn reports_rpc_error_object() {
        let body = br#"{"id":1,"jsonrpc":"2.0","error":{"code":-32601,"message":"no"}}"#;
        assert!(matches!(
            decode_response::<u64>("m", body),
            Err(NodeError::Rpc { code: -32601, .. })
        ));
    }

    #[test]
    fn rejects_other_request_id() {
        let body = br#"{"id":2,"jsonrpc":"2.0","result":{"Ok":7}}"#;
        assert!(matches!(
            decode_response::<u64>("m", body),
            Err(NodeError::IdMismatch { .. })
        ));
    }

    #[test]
    fn a_page_that_is_not_json_is_its_own_error() {
        let error = decode_response::<u64>("m", b"<html><body>Sign in</body></html>").unwrap_err();
        assert!(matches!(error, NodeError::NotJson { .. }), "{error:?}");
        assert!(!error.is_transient());
        assert!(matches!(
            decode_response::<u64>("m", br#"{"id":1,"result":"#),
            Err(NodeError::MalformedResponse { .. })
        ));
    }

    #[test]
    fn rejects_a_result_without_an_id() {
        let body = br#"{"jsonrpc":"2.0","result":{"Ok":7}}"#;
        assert!(matches!(
            decode_response::<u64>("m", body),
            Err(NodeError::IdMismatch { .. })
        ));
        let body = br#"{"id":null,"jsonrpc":"2.0","result":{"Ok":7}}"#;
        assert!(matches!(
            decode_response::<u64>("m", body),
            Err(NodeError::IdMismatch { .. })
        ));
    }

    #[test]
    fn an_error_object_may_come_without_an_id() {
        let body = br#"{"id":null,"jsonrpc":"2.0","error":{"code":-32700,"message":"x"}}"#;
        assert!(matches!(
            decode_response::<u64>("m", body),
            Err(NodeError::Rpc { code: -32700, .. })
        ));
    }

    #[test]
    fn rejects_empty_envelope() {
        assert!(matches!(
            decode_response::<u64>("m", br#"{"id":1}"#),
            Err(NodeError::EmptyResponse { .. })
        ));
    }

    #[test]
    fn rejection_class_names_the_pool_refusals() {
        for (text, class) in [
            ("Failed to update pool: Duplicate tx", "duplicate"),
            ("Failed to update pool: Duplicate commitment", "duplicate"),
            (
                "Failed to update pool: Low fee transaction: 7000000",
                "low_fee",
            ),
            ("Failed to update pool: Immature coinbase", "immature"),
            (
                "Failed to update pool: Transaction lock height is greater than current block height",
                "lock_height",
            ),
            (
                "Failed to update pool: Invalid Tx: kernel sum mismatch",
                "invalid",
            ),
            (
                "Failed to update pool: General pool error: failed to validate tx",
                "pool_refused",
            ),
            ("Failed to update pool: Over capacity", "over_capacity"),
            ("Failed to update pool: Dandelion error", "dandelion"),
            ("Failed to get chain head: store error", "chain_head"),
            (
                "Failed to update pool: a refusal named later",
                "pool_refused",
            ),
            ("Output 08ab not found", "not_found"),
            ("something new", "other"),
        ] {
            assert_eq!(RejectionClass::of(text).name(), class, "{text}");
        }
    }
}
