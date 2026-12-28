// SPDX-License-Identifier: Apache-2.0
use std::error::Error as StdError;
use std::fmt;

use lepic_crypto::CryptoError;
use lepic_primitives::amount::Height;
use lepic_primitives::hash::HashError;
use serde_json::error::Category;

pub(crate) type BoxError = Box<dyn StdError + Send + Sync>;

/// A node call that failed, from the network up to validation of the answer.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NodeError {
    #[error("node url is invalid")]
    InvalidUrl,
    #[error("node url uses plain http to a host that is not loopback")]
    PlainHttpToRemoteHost,
    #[error("node api secret cannot be sent in an http header")]
    InvalidApiSecret,
    #[error("tls configuration could not be built")]
    TlsConfig(#[source] rustls::Error),
    #[error("could not connect to the node")]
    Connect(#[source] BoxError),
    #[error("node request failed")]
    Request(#[source] BoxError),
    #[error("node did not answer within the request timeout")]
    Timeout,
    #[error("node rejected the api secret")]
    Unauthorized,
    #[error("node answered with http status {status}")]
    HttpStatus { status: u16 },
    #[error("node response exceeds the limit of {limit} bytes")]
    ResponseTooLarge { limit: usize },
    #[error("request for {method} could not be encoded")]
    EncodeRequest {
        method: &'static str,
        #[source]
        source: serde_json::Error,
    },
    #[error("node response to {method} is not the expected json")]
    MalformedResponse {
        method: &'static str,
        #[source]
        source: JsonProblem,
    },
    #[error("node response to {method} is not json; a proxy or a captive portal may be answering")]
    NotJson { method: &'static str },
    #[error("node response to {method} carries another request id")]
    IdMismatch { method: &'static str },
    #[error("node response to {method} has neither a result nor an error")]
    EmptyResponse { method: &'static str },
    #[error("node response to {method} has an invalid {field}")]
    InvalidField {
        method: &'static str,
        field: &'static str,
        #[source]
        problem: FieldProblem,
    },
    #[error("node returned json-rpc error {code} ({}) for {method}", rpc_code_name(*.code))]
    Rpc { method: &'static str, code: i64 },
    #[error("node rejected {method}: {rejection}")]
    Rejected {
        method: &'static str,
        rejection: NodeRejection,
    },
    #[error("node reported tip {reported}, implausibly far above tip {previous} seen before")]
    ImplausibleTip { previous: Height, reported: Height },
    /// The caller's session is offline: the call was refused before any name lookup or
    /// connect. Not transient.
    #[error("node calls are off for this session")]
    Offline,
    /// The session moves to another node: a request still waiting on the old one after the
    /// switch's grace is cut off, so the switch does not wait for a node that does not
    /// answer. Not transient: a retry would go to the old node again.
    #[error("node request cut off: the wallet is moving to another node")]
    Switched,
    /// The node said it does not take transactions yet: it is still syncing. Nothing was
    /// sent. Not transient: only another post asks again.
    #[error("node does not take transactions yet: it is still syncing")]
    NotReady,
}

impl NodeError {
    /// Failures where the same read may succeed when repeated: the node was unreachable, slow or
    /// briefly overloaded. A node that answered with something wrong is not retried.
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Connect(_) | Self::Request(_) | Self::Timeout => true,
            Self::HttpStatus { status } => *status == 429 || (500..=599).contains(status),
            _ => false,
        }
    }

    pub(crate) fn invalid(
        method: &'static str,
        field: &'static str,
        problem: FieldProblem,
    ) -> Self {
        Self::InvalidField {
            method,
            field,
            problem,
        }
    }
}

/// The name of a standard JSON-RPC 2.0 error code, `other` for any other.
pub(crate) fn rpc_code_name(code: i64) -> &'static str {
    match code {
        -32700 => "parse error",
        -32600 => "invalid request",
        -32601 => "method not found",
        -32602 => "invalid params",
        -32603 => "internal error",
        _ => "other",
    }
}

/// Why a JSON document did not parse, without any of its text: a parser's message can quote the
/// document, and node responses are untrusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{} at line {line} column {column}", category_name(*.category))]
pub struct JsonProblem {
    pub category: Category,
    pub line: usize,
    pub column: usize,
}

impl From<serde_json::Error> for JsonProblem {
    fn from(error: serde_json::Error) -> Self {
        Self {
            category: error.classify(),
            line: error.line(),
            column: error.column(),
        }
    }
}

fn category_name(category: Category) -> &'static str {
    match category {
        Category::Io => "read error",
        Category::Syntax => "syntax error",
        Category::Data => "unexpected value",
        Category::Eof => "unexpected end",
    }
}

/// Why a field of a node response was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FieldProblem {
    #[error("value is not a valid curve value")]
    Crypto(#[from] CryptoError),
    #[error("signature does not verify")]
    BadSignature,
    #[error("value is not a valid hash")]
    Hash(#[from] HashError),
    #[error("value is missing")]
    Missing,
    #[error("value is longer than {max} bytes")]
    TooLong { max: usize },
    #[error("value was not requested")]
    NotRequested,
    #[error("value appears twice")]
    Duplicate,
    #[error("value lies outside the requested range")]
    OutOfRange,
    #[error("more entries than requested")]
    TooMany,
    #[error("value contradicts the call's contract")]
    Contradiction,
    #[error("value is not an rfc 3339 timestamp")]
    Timestamp,
    #[error("timestamp lies before the first block of any chain")]
    BeforeGenesis,
    #[error("height lies above the node's tip")]
    AboveTip,
}

/// The handler error a node returned inside a JSON-RPC result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeRejection {
    pub kind: RejectionKind,
    /// The node's own text, cut to a bounded length. Untrusted; for diagnostics only.
    pub message: Option<String>,
}

impl fmt::Display for NodeRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.kind, f)
    }
}

impl NodeRejection {
    /// The class of the node's text, if it gave one.
    #[must_use]
    pub fn class(&self) -> Option<RejectionClass> {
        self.message.as_deref().map(RejectionClass::of)
    }
}

/// The class of a node's rejection text: the one place that reads that untrusted text, for the
/// log and for whoever decides on the answer. The pool's refusals come as `"Failed to update
/// pool: {PoolError}"`, a failed read of its own chain as `"Failed to get chain head: ..."`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RejectionClass {
    /// The pool holds this transaction already.
    DuplicateTx,
    /// An output of the transaction is in the pool or the chain already.
    DuplicateCommitment,
    LowFee,
    Immature,
    LockHeight,
    Invalid,
    /// The pool is full; it may take the transaction once blocks empty it.
    OverCapacity,
    /// The Dandelion relay refused; the node may take the transaction later.
    Dandelion,
    /// The node could not read its own chain head.
    ChainHead,
    /// The pool's general refusal, or a pool refusal this crate does not know by name.
    PoolRefused,
    NotFound,
    /// A text this crate does not know.
    Other,
}

impl RejectionClass {
    /// The class of the node's text `text`.
    #[must_use]
    pub fn of(text: &str) -> Self {
        let text = text.to_ascii_lowercase();
        [
            ("duplicate tx", Self::DuplicateTx),
            ("duplicate", Self::DuplicateCommitment),
            ("low fee", Self::LowFee),
            ("immature", Self::Immature),
            ("lock height", Self::LockHeight),
            ("invalid", Self::Invalid),
            ("over capacity", Self::OverCapacity),
            ("dandelion", Self::Dandelion),
            ("chain head", Self::ChainHead),
            ("general pool error", Self::PoolRefused),
            ("failed to update pool", Self::PoolRefused),
            ("not found", Self::NotFound),
        ]
        .into_iter()
        .find(|(needle, _)| text.contains(needle))
        .map_or(Self::Other, |(_, class)| class)
    }

    /// The class's name in the log.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DuplicateTx | Self::DuplicateCommitment => "duplicate",
            Self::LowFee => "low_fee",
            Self::Immature => "immature",
            Self::LockHeight => "lock_height",
            Self::Invalid => "invalid",
            Self::OverCapacity => "over_capacity",
            Self::Dandelion => "dandelion",
            Self::ChainHead => "chain_head",
            Self::PoolRefused => "pool_refused",
            Self::NotFound => "not_found",
            Self::Other => "other",
        }
    }
}

/// The variants of the node API's `Error` enum, plus one for shapes it does not define.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RejectionKind {
    NotFound,
    Internal,
    Argument,
    Request,
    Response,
    Router,
    Unknown,
}

impl fmt::Display for RejectionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotFound => "not found",
            Self::Internal => "internal error",
            Self::Argument => "bad arguments",
            Self::Request => "request error",
            Self::Response => "response error",
            Self::Router => "router error",
            Self::Unknown => "unknown error",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lepic_primitives::error_chain::ErrorChain;

    #[test]
    fn names_the_standard_rpc_codes() {
        let names: Vec<_> = [-32700, -32600, -32601, -32602, -32603, 7]
            .into_iter()
            .map(rpc_code_name)
            .collect();
        assert_eq!(
            names,
            [
                "parse error",
                "invalid request",
                "method not found",
                "invalid params",
                "internal error",
                "other"
            ]
        );
        let error = NodeError::Rpc {
            method: "m",
            code: -32601,
        };
        assert_eq!(
            error.to_string(),
            "node returned json-rpc error -32601 (method not found) for m"
        );
    }

    #[test]
    fn error_chain_includes_sources() {
        let error = NodeError::Connect(Box::new(std::io::Error::other("refused by peer")));
        assert_eq!(
            ErrorChain(&error).to_string(),
            "could not connect to the node: refused by peer"
        );
    }
}
