// SPDX-License-Identifier: Apache-2.0
//! An in-memory node for tests of the engine, the CLI and the bindings.
//!
//! [`MockNode`] answers at the JSON-RPC level, so every answer passes through the same decoding
//! and validation as a real node's. It serves either a recorded session (the engine golden
//! vectors under `testdata/vectors/engine/`, or a fixture under `testdata/node/`) or a scripted
//! [`ChainState`]. Requests it cannot answer by its rules are failures of the test, collected
//! in [`MockNode::violations`] and answered with a JSON-RPC error.
//!
//! A scripted chain checks a pushed transaction as Epic node 4.1 does before it takes it into
//! the pool (see [`ChainState`]), answers a refusal with the node's error, and records it as a
//! violation. Unless the test called [`MockNode::expect_invalid_pushes`], dropping the last
//! handle of a node that refused a push panics, so a test whose wallet pushed an invalid
//! transaction fails even when the wallet took the refusal in its stride.
//!
//! A test that wants the node's pool and coinbase maturity builds its chain with
//! [`ChainState::with_node_rules`]: a pushed transaction then waits in the pool until
//! [`MockNode::mine_block`], and a coinbase output cannot be spent before it matured.

mod chain;
mod recorded;
mod recording;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use lepic_primitives::tx::Transaction;
use serde::Deserialize;
use serde_json::{Value, json};

pub use chain::{ChainOutput, ChainState};
pub use recorded::RecordedChain;
pub use recording::{FixtureError, Recording};

use crate::api::Propagation;
use crate::client::{CallPolicy, NodeClient, RetryPolicy, RpcTransport};
use crate::error::{NodeError, RejectionKind};
use crate::wire::WireTransaction;

/// JSON-RPC error code the mock answers a request with when it breaks the replay rules.
pub const VIOLATION_CODE: i64 = -32099;

/// A request the mock could not answer by its rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub method: String,
    pub params: Value,
    pub reason: &'static str,
}

/// A failure the next call of a method gets instead of its answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockFailure {
    /// The node could not be reached; a transient error the client may retry.
    Unreachable,
    /// The node's handler returned this error.
    Rejected(RejectionKind),
    /// The node's pool refused a pushed transaction it cannot validate against its chain, as
    /// Epic node 4.1 answers for inputs that are not unspent.
    PoolRefused,
    /// Something in front of the node, such as a proxy, answered with this HTTP status.
    HttpStatus(u16),
    /// The node did not answer within the request timeout.
    Timeout,
    /// The node's handler returned an internal error with this text.
    Internal(&'static str),
    /// The node's pool is full: "Failed to update pool: Over capacity".
    OverCapacity,
    /// The node took the pushed transaction, then the connection dropped before its answer.
    TakenThenDropped,
}

#[derive(Debug)]
enum Source {
    Recording(Recording),
    Chain(ChainState),
}

/// What a test expects of the transactions it lets the wallet push.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InvalidPushes {
    /// A push the node would refuse is a failure of the test.
    Unexpected,
    /// The test is about the wallet's handling of a refused push.
    Expected,
}

#[derive(Debug)]
struct State {
    source: Source,
    calls: Vec<String>,
    outputs_asked: Vec<String>,
    violations: Vec<Violation>,
    invalid_pushes: InvalidPushes,
    unexpected_refusals: Vec<&'static str>,
    pushed: Vec<Transaction>,
    pushed_as: Vec<Propagation>,
    failures: VecDeque<(String, MockFailure)>,
    standing: Vec<(String, MockFailure)>,
    changes: Vec<(String, ChainChange)>,
    /// What [`MockNode::fail_next_after`] queued: the method to be answered first, then the
    /// failure.
    later: Vec<(String, (String, MockFailure))>,
}

/// A change [`MockNode::after_next`] applies to the chain once a call of its method is answered.
struct ChainChange(Box<dyn FnOnce(&mut ChainState) + Send>);

impl std::fmt::Debug for ChainChange {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ChainChange")
    }
}

/// A mock node. Clones share one state, so a test keeps a handle while a client owns another.
#[derive(Debug, Clone)]
pub struct MockNode {
    state: Arc<Mutex<State>>,
}

enum Answer {
    Ok(Value),
    Rejected(Value),
    Response(Value),
    Violation(&'static str),
}

#[derive(Deserialize)]
struct IncomingRequest {
    method: String,
    #[serde(default)]
    params: Value,
    #[serde(default)]
    id: Value,
}

impl MockNode {
    /// Serves a recorded session, following the LEPIC replay rules in
    /// `testdata/vectors/README.md`.
    pub fn from_recording(json: &str) -> Result<Self, FixtureError> {
        Ok(Self::with_source(Source::Recording(Recording::parse(
            json,
        )?)))
    }

    pub fn from_chain(chain: ChainState) -> Self {
        Self::with_source(Source::Chain(chain))
    }

    fn with_source(source: Source) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                source,
                calls: Vec::new(),
                outputs_asked: Vec::new(),
                violations: Vec::new(),
                invalid_pushes: InvalidPushes::Unexpected,
                unexpected_refusals: Vec::new(),
                pushed: Vec::new(),
                pushed_as: Vec::new(),
                failures: VecDeque::new(),
                standing: Vec::new(),
                changes: Vec::new(),
                later: Vec::new(),
            })),
        }
    }

    /// A client for this node that does not retry or pause between calls.
    pub fn client(&self) -> NodeClient<Self> {
        NodeClient::new(
            self.clone(),
            CallPolicy {
                retry: RetryPolicy::NONE,
                ..crate::testing::call_policy()
            },
        )
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The next call of `method` fails this way. Several queued failures apply in order.
    pub fn fail_next(&self, method: &str, failure: MockFailure) {
        self.lock().failures.push_back((method.to_owned(), failure));
    }

    /// Once the next call of `answered` is answered, the next call of `method` fails this way,
    /// however many calls of `method` came before it.
    pub fn fail_next_after(&self, answered: &str, method: &str, failure: MockFailure) {
        self.lock()
            .later
            .push((answered.to_owned(), (method.to_owned(), failure)));
    }

    /// Every call of `method` fails this way, once the failures [`Self::fail_next`] queued for
    /// it are used, until [`Self::stop_failing`]. A later call replaces the failure.
    pub fn fail_every(&self, method: &str, failure: MockFailure) {
        let mut state = self.lock();
        state.standing.retain(|(failing, _)| failing != method);
        state.standing.push((method.to_owned(), failure));
    }

    /// Once the next call of `method` is answered, changes the scripted chain, as a node that
    /// moves between two calls of the wallet does. Several changes for one method apply to its
    /// next calls in order. Has no effect on a recorded session.
    pub fn after_next(&self, method: &str, change: impl FnOnce(&mut ChainState) + Send + 'static) {
        self.lock()
            .changes
            .push((method.to_owned(), ChainChange(Box::new(change))));
    }

    /// Ends the failure [`Self::fail_every`] set for `method`.
    pub fn stop_failing(&self, method: &str) {
        self.lock()
            .standing
            .retain(|(failing, _)| failing != method);
    }

    /// Pushes the node refuses are answered with its error as before, but they are not
    /// violations and do not fail the test. Only for tests of how the wallet handles a node
    /// that refuses its transaction.
    pub fn expect_invalid_pushes(&self) {
        self.lock().invalid_pushes = InvalidPushes::Expected;
    }

    /// Changes the scripted chain. Has no effect on a recorded session and returns false then.
    pub fn update_chain(&self, change: impl FnOnce(&mut ChainState)) -> bool {
        match &mut self.lock().source {
            Source::Chain(chain) => {
                change(chain);
                true
            }
            Source::Recording(_) => false,
        }
    }

    /// Mines the scripted chain's pool into a block above the tip (see
    /// [`ChainState::mine_block`]) and returns the new tip height. `None` for a recorded session.
    pub fn mine_block(&self) -> Option<lepic_primitives::amount::Height> {
        match &mut self.lock().source {
            Source::Chain(chain) => Some(chain.mine_block()),
            Source::Recording(_) => None,
        }
    }

    /// Methods called so far, in order, including failed calls.
    pub fn calls(&self) -> Vec<String> {
        self.lock().calls.clone()
    }

    /// The commitments `get_outputs` asked for so far, as lowercase hex, in order. A node logs a
    /// warning for each one it does not hold.
    pub fn outputs_asked(&self) -> Vec<String> {
        self.lock().outputs_asked.clone()
    }

    /// Requests that broke the replay rules. A passing test leaves this empty.
    pub fn violations(&self) -> Vec<Violation> {
        self.lock().violations.clone()
    }

    /// Transactions accepted by `push_transaction`, in order.
    pub fn pushed_transactions(&self) -> Vec<Transaction> {
        self.lock().pushed.clone()
    }

    /// How each transaction in [`Self::pushed_transactions`] was pushed, in the same order.
    pub fn pushed_propagations(&self) -> Vec<Propagation> {
        self.lock().pushed_as.clone()
    }

    fn respond(&self, body: &[u8]) -> Result<Vec<u8>, NodeError> {
        let mut state = self.lock();
        let request: IncomingRequest = match serde_json::from_slice(body) {
            Ok(request) => request,
            Err(_) => {
                state.violations.push(Violation {
                    method: String::new(),
                    params: Value::Null,
                    reason: "request is not json-rpc",
                });
                return Ok(error_response(&Value::Null, VIOLATION_CODE));
            }
        };
        state.calls.push(request.method.clone());
        if request.method == "get_outputs"
            && let Some(asked) = request.params.get(0).and_then(Value::as_array)
        {
            let asked: Vec<String> = asked
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_ascii_lowercase)
                .collect();
            state.outputs_asked.extend(asked);
        }
        let queued = state
            .failures
            .iter()
            .position(|(method, _)| *method == request.method)
            .and_then(|position| state.failures.remove(position))
            .map(|(_, failure)| failure);
        let standing = state
            .standing
            .iter()
            .find(|(method, _)| *method == request.method)
            .map(|(_, failure)| *failure);
        if let Some(failure) = queued.or(standing) {
            return match failure {
                MockFailure::Unreachable => Err(NodeError::Connect(Box::new(
                    std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
                ))),
                MockFailure::Rejected(kind) => {
                    Ok(rejected_response(&request.id, &rejection_value(kind)))
                }
                MockFailure::PoolRefused => Ok(rejected_response(
                    &request.id,
                    &json!({"Internal": "Failed to update pool: General pool error: failed to validate tx"}),
                )),
                MockFailure::HttpStatus(status) => Err(NodeError::HttpStatus { status }),
                MockFailure::Timeout => Err(NodeError::Timeout),
                MockFailure::Internal(text) => {
                    Ok(rejected_response(&request.id, &json!({"Internal": text})))
                }
                MockFailure::OverCapacity => Ok(rejected_response(
                    &request.id,
                    &json!({"Internal": "Failed to update pool: Over capacity"}),
                )),
                MockFailure::TakenThenDropped => {
                    if request.method == "push_transaction" {
                        state.push(&request.params);
                    }
                    Err(NodeError::Connect(Box::new(std::io::Error::from(
                        std::io::ErrorKind::ConnectionReset,
                    ))))
                }
            };
        }
        if request.method == "get_tip"
            && let Source::Chain(chain) = &mut state.source
        {
            chain.serve_tip();
        }
        let answer = match request.method.as_str() {
            "push_transaction" => state.push(&request.params),
            _ => match &state.source {
                Source::Recording(recording) => recording.answer(&request.method, &request.params),
                Source::Chain(chain) => chain.answer(&request.method, &request.params),
            },
        };
        let response = match answer {
            Answer::Ok(value) => ok_response(&request.id, &value),
            Answer::Rejected(error) => rejected_response(&request.id, &error),
            Answer::Response(mut response) => {
                if let Some(object) = response.as_object_mut() {
                    object.insert("id".to_owned(), request.id.clone());
                }
                serde_json::to_vec(&response).unwrap_or_default()
            }
            Answer::Violation(reason) => {
                state.violations.push(Violation {
                    method: request.method.clone(),
                    params: request.params.clone(),
                    reason,
                });
                error_response(&request.id, VIOLATION_CODE)
            }
        };
        state.apply_change(&request.method);
        state.queue_later(&request.method);
        Ok(response)
    }
}

impl State {
    /// Applies the first change [`MockNode::after_next`] queued for `method`, once its call is
    /// answered.
    fn apply_change(&mut self, method: &str) {
        if let Some(position) = self.changes.iter().position(|(queued, _)| queued == method) {
            let (_, ChainChange(change)) = self.changes.remove(position);
            if let Source::Chain(chain) = &mut self.source {
                change(chain);
            }
        }
    }

    /// Queues the first failure [`MockNode::fail_next_after`] kept for once `method` is answered.
    fn queue_later(&mut self, method: &str) {
        if let Some(position) = self.later.iter().position(|(kept, _)| kept == method) {
            let (_, failure) = self.later.remove(position);
            self.failures.push_back(failure);
        }
    }

    fn push(&mut self, params: &Value) -> Answer {
        let chain = match &mut self.source {
            Source::Recording(recording) => return recording.answer("push_transaction", params),
            Source::Chain(chain) => chain,
        };
        let Some(raw) = params.get(0).cloned() else {
            return Answer::Violation("push_transaction without a transaction");
        };
        let Some(transaction) = serde_json::from_value::<WireTransaction>(raw)
            .ok()
            .and_then(WireTransaction::into_transaction)
        else {
            return Answer::Violation("push_transaction with a transaction the node cannot read");
        };
        if let Err(refusal) = chain.admit(&transaction) {
            let error =
                json!({"Internal": format!("Failed to update pool: {}", refusal.node_text())});
            if self.invalid_pushes == InvalidPushes::Unexpected {
                self.violations.push(Violation {
                    method: "push_transaction".to_owned(),
                    params: params.clone(),
                    reason: refusal.reason(),
                });
                self.unexpected_refusals.push(refusal.reason());
            }
            return Answer::Rejected(error);
        }
        let stem = params.get(1).and_then(Value::as_bool) == Some(false);
        if chain.pool_pushes && chain.stem_pushes && stem {
            chain.stempool.push(transaction.clone());
        } else if chain.pool_pushes {
            chain.pool.push(transaction.clone());
        }
        self.pushed.push(transaction);
        self.pushed_as.push(if stem {
            Propagation::Stem
        } else {
            Propagation::Fluff
        });
        Answer::Ok(Value::Null)
    }
}

impl Drop for State {
    #[expect(
        clippy::panic,
        reason = "test support: a refused push the test did not expect must fail the test"
    )]
    fn drop(&mut self) {
        if !self.unexpected_refusals.is_empty() && !std::thread::panicking() {
            panic!(
                "the mock node refused pushed transactions: {:?}; call \
                 MockNode::expect_invalid_pushes only in a test of a node refusal",
                self.unexpected_refusals
            );
        }
    }
}

impl RpcTransport for MockNode {
    async fn post(&self, _endpoint: &'static str, body: Vec<u8>) -> Result<Vec<u8>, NodeError> {
        self.respond(&body)
    }

    fn node_label(&self) -> std::borrow::Cow<'_, str> {
        "mock".into()
    }
}

fn rejection_value(kind: RejectionKind) -> Value {
    match kind {
        RejectionKind::NotFound => json!("NotFound"),
        RejectionKind::Internal => json!({"Internal": "mock failure"}),
        RejectionKind::Argument => json!({"Argument": "mock failure"}),
        RejectionKind::Request => json!({"RequestError": "mock failure"}),
        RejectionKind::Response => json!({"ResponseError": "mock failure"}),
        RejectionKind::Router => json!({"Router": {"source": "mock"}}),
        RejectionKind::Unknown => json!({"Unrecognised": "mock failure"}),
    }
}

fn ok_response(id: &Value, value: &Value) -> Vec<u8> {
    let response = json!({"id": id, "jsonrpc": "2.0", "result": {"Ok": value}});
    serde_json::to_vec(&response).unwrap_or_default()
}

fn rejected_response(id: &Value, error: &Value) -> Vec<u8> {
    let response = json!({"id": id, "jsonrpc": "2.0", "result": {"Err": error}});
    serde_json::to_vec(&response).unwrap_or_default()
}

fn error_response(id: &Value, code: i64) -> Vec<u8> {
    let response = json!({
        "id": id,
        "jsonrpc": "2.0",
        "error": {"code": code, "message": "request breaks the mock node's replay rules"},
    });
    serde_json::to_vec(&response).unwrap_or_default()
}
