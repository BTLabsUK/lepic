// SPDX-License-Identifier: Apache-2.0
//! Pushes of a finalized transaction: one by its finalize and one by each post of the host, none
//! by a refresh, which records what the node holds. A send stays open past its cutoff.

// Tests may unwrap, index, panic and use plain arithmetic (docs/rules.md), including in helpers
// that clippy does not treat as test code.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use crate::receive_harness;
use crate::send_support;
use crate::support;

use std::ops::RangeInclusive;
use std::sync::PoisonError;

use lepic_crypto::Commitment;
use lepic_node::mock::{ChainOutput, ChainState, MockFailure};
use lepic_node::{LocatedKernel, Propagation, RejectionKind};
use lepic_primitives::amount::{Amount, Height};
use lepic_primitives::params::Network;
use lepic_primitives::tx::{Transaction, TransactionBody};
use lepic_slate::codec::{MediaType, WireSlate};
use lepic_store::{
    NodeOutcome, NodePost, OutputRecord, OutputStatus, SlateStage, TxId, TxState, TxWatch,
    WalletStore as _, WatchPhase, WatchedOutput,
};
use lepic_transport::file::FILE;
use lepic_transport::loopback::LoopbackTransport;
use lepic_transport::transport::{Destination, Inbound as _};
use lepic_wallet::details::{ExpiredReason, TransactionDetails};
use lepic_wallet::finalize::FinalizeError;
use lepic_wallet::refresh::RefreshOutcome;
use lepic_wallet::selection::SelectionStrategy;
use lepic_wallet::send::{Delivery, SendRequest};
use lepic_wallet::{
    Event, Finalized, Ports, PostAnswer, SharedRng, Wallet, WalletConfig, WalletError,
};
use rand::SeedableRng as _;
use rand::rngs::StdRng;
use receive_harness::Receiver;
use send_support::{ACCOUNT, FUNDING, PEER, Sender, TIP};
use support::both_stores;
use support::{Harness, TestWallet, password};

const AMOUNT: u64 = 100_000_000;

pub(crate) const RECEIVER_MNEMONIC: &str = "legal winner thank year wave sausage worth useful legal winner \
    thank year wave sausage worth useful legal winner thank year wave sausage worth title";

/// The wallet-local limit of every send here, in blocks past the tip it was made at.
const CUTOFF_BLOCKS: u64 = 100;

/// The height from which the wallet no longer posts a send made at [`TIP`].
pub(crate) const CUTOFF: u64 = TIP + CUTOFF_BLOCKS;

pub(crate) const PUSH: &str = "push_transaction";

/// The text the mock node's pool answers a transaction it cannot validate with.
const POOL_TEXT: &str = "failed to validate tx";

/// The fee of a send of one input into the receiver's output alone: weight 4, at the floonet
/// base fee of 100,000.
const NO_CHANGE_FEE: u64 = 400_000;

fn request(amount: Amount) -> SendRequest {
    SendRequest {
        minimum_confirmations: 1,
        strategy: SelectionStrategy::Smallest,
        local_ttl_blocks: Some(CUTOFF_BLOCKS),
        ..SendRequest::new(ACCOUNT, amount)
    }
}

/// The sender with `count` coinbase outputs of [`FUNDING`] on the mock chain, refreshed at
/// [`TIP`], and the wallet that answers its sends.
pub(crate) fn funded(count: u32) -> (Sender, Receiver) {
    let sender = Sender::new();
    for child in 1..count {
        sender.fund(child, FUNDING);
    }
    let outputs = sender.outputs();
    sender.harness.node.update_chain(|chain| {
        for (position, output) in outputs.iter().enumerate() {
            crate::support::mine_output(
                chain,
                ChainOutput {
                    commitment: output.id.commitment,
                    features: output.id.features,
                    proof: support::some_proof(),
                    height: Height::new(1),
                    mmr_index: 1 + position as u64,
                    spent: false,
                },
            );
        }
    });
    refreshed(&sender.harness, &sender.wallet);
    (sender, Receiver::new(RECEIVER_MNEMONIC, TIP))
}

/// Puts `transaction` into the chain at `height`; the tip stays where it is.
pub(crate) fn mine(chain: &mut ChainState, transaction: &Transaction, height: u64) {
    for output in &mut chain.outputs {
        if transaction
            .inputs()
            .iter()
            .any(|input| input.commitment == output.commitment)
        {
            output.spent = true;
        }
    }
    for (position, output) in transaction.outputs().iter().enumerate() {
        crate::support::mine_output(
            chain,
            ChainOutput {
                commitment: output.commitment,
                features: output.features,
                proof: output.proof.clone(),
                height: Height::new(height),
                mmr_index: 100 + position as u64,
                spent: false,
            },
        );
    }
    chain.kernels.push(LocatedKernel {
        kernel: transaction.kernels()[0],
        height: Height::new(height),
        mmr_index: 100,
    });
}

fn refreshed(harness: &Harness, wallet: &TestWallet) {
    let outcome = harness.block_on(wallet.refresh()).unwrap();
    assert!(
        matches!(outcome, RefreshOutcome::Refreshed(_)),
        "{outcome:?}"
    );
}

/// A send from `wallet` to the peer at the other end of `peer`, and the receiver's S2.
pub(crate) fn answered_send(
    harness: &Harness,
    wallet: &TestWallet,
    peer: &LoopbackTransport,
    receiver: &Receiver,
) -> (TxId, WireSlate) {
    answered_send_of(
        harness,
        wallet,
        peer,
        receiver,
        request(Amount::new(AMOUNT)),
    )
}

/// As [`answered_send`], for `request`.
pub(crate) fn answered_send_of(
    harness: &Harness,
    wallet: &TestWallet,
    peer: &LoopbackTransport,
    receiver: &Receiver,
    request: SendRequest,
) -> (TxId, WireSlate) {
    let sent = harness
        .block_on(wallet.send(
            &harness.method(),
            request,
            Delivery::Deliver {
                to: Destination::new(PEER.to_owned()),
            },
        ))
        .unwrap();
    let s1 = harness
        .block_on(peer.next_envelope())
        .unwrap()
        .unwrap()
        .wire()
        .clone();
    let s2 = receiver
        .receive(FILE, s1.as_text().unwrap(), None)
        .unwrap()
        .reply;
    (sent.tx_id, s2)
}

pub(crate) fn finalize(
    harness: &Harness,
    wallet: &TestWallet,
    s2: &WireSlate,
) -> Result<Finalized, FinalizeError> {
    harness.block_on(wallet.finalize(&harness.method(), s2, Propagation::Stem))
}

/// The wallet opened again, `offline` or not, as the app does on a mode change, and the other
/// end of its loopback transport.
pub(crate) fn reopened(sender: &Sender, offline: bool) -> (TestWallet, LoopbackTransport) {
    sender.wallet.lock();
    let harness = &sender.harness;
    let config = WalletConfig {
        offline,
        ..harness.config(Network::Floonet)
    };
    // The harness seeds every handle alike; a send of this one needs an id of its own.
    let stored = u64::try_from(sender.transactions().len()).unwrap();
    let ports = Ports {
        rng: SharedRng::new(StdRng::seed_from_u64(1_000 + stored)),
        ..harness.ports(harness.vault.clone())
    };
    let wallet = Wallet::new(config, ports).unwrap();
    lepic_wallet_contacts::install(&wallet);
    harness.block_on(wallet.open(password("sender"))).unwrap();
    let peer = harness
        .peer
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
        .unwrap();
    (wallet, peer)
}

/// One send of the funded sender, answered, and the coinbase output it spends.
pub(crate) struct Retrying {
    pub(crate) sender: Sender,
    pub(crate) tx_id: TxId,
    s2: WireSlate,
    pub(crate) funding: Commitment,
}

/// The transaction the finished slate `finished` carries.
pub(crate) fn transaction_in(finished: &WireSlate) -> Transaction {
    let slate = send_support::legacy_codecs().decode(finished).unwrap();
    let kernel = slate.kernel().unwrap();
    Transaction::new(
        slate.offset().clone(),
        TransactionBody::new(
            slate.inputs().to_vec(),
            slate.outputs().to_vec(),
            vec![kernel],
        ),
    )
}

impl Retrying {
    pub(crate) fn answered() -> Self {
        Self::answered_with(|_| ()).0
    }

    /// As [`Self::answered`], with `prepare` run on the funded sender before the send, and the
    /// wallet that answered it.
    pub(crate) fn answered_with(prepare: impl FnOnce(&Sender)) -> (Self, Receiver) {
        Self::answered_within(None, prepare)
    }

    /// As [`Self::answered_with`], with a TTL of `ttl_blocks` in the slate, when given.
    pub(crate) fn answered_within(
        ttl_blocks: Option<u64>,
        prepare: impl FnOnce(&Sender),
    ) -> (Self, Receiver) {
        let (sender, receiver) = funded(1);
        prepare(&sender);
        let funding = sender.outputs()[0].id.commitment;
        let (tx_id, s2) = answered_send_of(
            &sender.harness,
            &sender.wallet,
            &sender.peer,
            &receiver,
            SendRequest {
                ttl_blocks,
                ..request(Amount::new(AMOUNT))
            },
        );
        let retrying = Self {
            sender,
            tx_id,
            s2,
            funding,
        };
        (retrying, receiver)
    }

    /// As [`Self::failing`], next to a second send of the same sender, answered and still
    /// open, that holds the other of two funding outputs locked. Returns that send's id.
    pub(crate) fn failing_beside_another(failure: MockFailure) -> (Self, TxId) {
        let (sender, receiver) = funded(2);
        let (tx_id, s2) = answered_send(&sender.harness, &sender.wallet, &sender.peer, &receiver);
        let (other, _) = answered_send(&sender.harness, &sender.wallet, &sender.peer, &receiver);
        let funding = sender
            .outputs()
            .into_iter()
            .find(|output| output.tx == Some(tx_id) && output.status == OutputStatus::Locked)
            .unwrap()
            .id
            .commitment;
        let retrying = Self {
            sender,
            tx_id,
            s2,
            funding,
        };
        retrying.fail_once_finalized(failure);
        (retrying, other)
    }

    /// A send whose every push fails with `failure`, now `finalized` with one push recorded at
    /// [`TIP`].
    pub(crate) fn failing(failure: MockFailure) -> Self {
        let retrying = Self::answered();
        retrying.fail_once_finalized(failure);
        retrying
    }

    /// As [`Self::failing`], for a send of the whole funding less its fee: it has no change.
    pub(crate) fn failing_without_change(failure: MockFailure) -> Self {
        let (sender, receiver) = funded(1);
        let funding = sender.outputs()[0].id.commitment;
        let amount = Amount::new(FUNDING - NO_CHANGE_FEE);
        let (tx_id, s2) = answered_send_of(
            &sender.harness,
            &sender.wallet,
            &sender.peer,
            &receiver,
            request(amount),
        );
        let retrying = Self {
            sender,
            tx_id,
            s2,
            funding,
        };
        retrying.fail_once_finalized(failure);
        retrying
    }

    fn fail_once_finalized(&self, failure: MockFailure) {
        self.node().fail_every(PUSH, failure);
        let error = self.finalize().unwrap_err();
        assert!(
            matches!(error, FinalizeError::NotPosted { .. }),
            "{error:?}"
        );
        assert_eq!(self.state(), TxState::Finalized);
        assert_eq!(self.record().last_height, Height::new(TIP));
    }

    /// A send whose first push went out and whose wallet stopped before the answer was stored:
    /// its record is the stamp written before the push. The node refuses every later push.
    fn stopped_during_the_push() -> Self {
        let retrying = Self::failing(MockFailure::Unreachable);
        let stamp = NodePost {
            last_error: None,
            unreachable_once: false,
            ..retrying.record()
        };
        retrying
            .sender
            .store
            .write(|repos| repos.put_node_post(&stamp))
            .unwrap();
        retrying.node().fail_every(PUSH, MockFailure::PoolRefused);
        retrying
    }

    /// A send the node accepted at [`TIP`], now `posted`.
    pub(crate) fn posted() -> Self {
        let retrying = Self::answered();
        retrying.finalize().unwrap();
        assert_eq!(retrying.state(), TxState::Posted);
        retrying
    }

    /// As [`Self::posted`], for a send that spends two coins of [`FUNDING`].
    pub(crate) fn posted_with_two_inputs() -> Self {
        let (sender, receiver) = funded(2);
        let funding = sender.outputs()[0].id.commitment;
        let (tx_id, s2) = answered_send_of(
            &sender.harness,
            &sender.wallet,
            &sender.peer,
            &receiver,
            request(Amount::new(FUNDING + AMOUNT)),
        );
        let retrying = Self {
            sender,
            tx_id,
            s2,
            funding,
        };
        retrying.finalize().unwrap();
        assert_eq!(retrying.state(), TxState::Posted);
        retrying
    }

    pub(crate) fn node(&self) -> &lepic_node::mock::MockNode {
        &self.sender.harness.node
    }

    pub(crate) fn finalize(&self) -> Result<Finalized, FinalizeError> {
        finalize(&self.sender.harness, &self.sender.wallet, &self.s2)
    }

    pub(crate) fn post(&self) -> Result<lepic_wallet::finalize::Posted, FinalizeError> {
        self.sender
            .harness
            .block_on(self.sender.wallet.post(self.tx_id, Propagation::Stem))
    }

    pub(crate) fn state(&self) -> TxState {
        self.sender
            .read(|repos| repos.transaction(self.tx_id))
            .unwrap()
            .state
    }

    pub(crate) fn record(&self) -> NodePost {
        self.sender
            .read(|repos| repos.node_post(self.tx_id))
            .unwrap()
    }

    pub(crate) fn details(&self) -> TransactionDetails {
        self.sender
            .harness
            .block_on(self.sender.wallet.transaction_details(self.tx_id))
            .unwrap()
    }

    pub(crate) fn funding_status(&self) -> OutputStatus {
        self.sender
            .outputs()
            .into_iter()
            .find(|output| output.id.commitment == self.funding)
            .unwrap()
            .status
    }

    /// What the record of the send says of the node.
    fn answer(&self) -> PostAnswer {
        PostAnswer::of(&self.record(), self.state())
    }

    /// The node's pool holds what it accepted.
    fn pool_holds_the_pushed(&self) {
        let pushed = self.node().pushed_transactions();
        self.node().update_chain(|chain| chain.pool = pushed);
    }

    /// Pushes the node was asked for so far, failed ones included.
    pub(crate) fn pushes(&self) -> usize {
        pushes(self.node())
    }

    /// The node's tip moves to `height` and the wallet refreshes. Every step here stays within
    /// the blocks a refresh confirms at once.
    pub(crate) fn at(&self, height: u64) {
        self.node()
            .update_chain(|chain| chain.tip.height = Height::new(height));
        refreshed(&self.sender.harness, &self.sender.wallet);
    }

    /// Refreshes at every height of `heights` and returns those at which the wallet pushed.
    pub(crate) fn walk(&self, heights: RangeInclusive<u64>) -> Vec<u64> {
        let mut pushed_at = Vec::new();
        for height in heights {
            let before = self.pushes();
            self.at(height);
            let pushed = self.pushes() - before;
            assert!(pushed <= 1, "{pushed} pushes at {height}");
            if pushed == 1 {
                pushed_at.push(height);
            }
        }
        pushed_at
    }

    /// The send's transaction as the wallet finalized it.
    pub(crate) fn final_transaction(&self) -> Transaction {
        self.final_transaction_of(self.tx_id)
    }

    /// The transaction `tx_id` of the sender as the wallet finalized it.
    pub(crate) fn final_transaction_of(&self, tx_id: TxId) -> Transaction {
        let entry = self.sender.read(|repos| repos.transaction(tx_id)).unwrap();
        let slate_id = entry.slate_id.unwrap();
        let signed = self
            .sender
            .read(|repos| repos.slate(slate_id, SlateStage::Standard3));
        transaction_in(&WireSlate::binary(MediaType::JSON, signed.unwrap().bytes))
    }

    pub(crate) fn kernel_at(&self, height: u64) -> LocatedKernel {
        LocatedKernel {
            kernel: self.final_transaction().kernels()[0],
            height: Height::new(height),
            mmr_index: 100,
        }
    }

    /// A miner includes the send's `transaction` at `height`: its input is spent and its
    /// outputs and kernel are on chain.
    pub(crate) fn mined_at(&self, transaction: &Transaction, height: u64) {
        self.node()
            .update_chain(|chain| mine(chain, transaction, height));
    }

    /// Another wallet on the same recovery phrase spent the send's input.
    pub(crate) fn input_spent_elsewhere(&self) {
        let funding = self.funding;
        self.node().update_chain(|chain| {
            chain.outputs.retain(|output| output.commitment != funding);
        });
    }

    /// A send finalized offline, never pushed, with the wallet open online again at [`TIP`].
    pub(crate) fn never_pushed() -> Self {
        let (mut sender, receiver) = funded(1);
        let funding = sender.outputs()[0].id.commitment;
        let (offline, peer) = reopened(&sender, true);
        let (tx_id, s2) = answered_send(&sender.harness, &offline, &peer, &receiver);
        let finalized = finalize(&sender.harness, &offline, &s2).unwrap();
        assert!(!finalized.pushed);
        offline.lock();
        let (online, peer) = reopened(&sender, false);
        sender.wallet = online;
        sender.peer = peer;
        Self {
            sender,
            tx_id,
            s2,
            funding,
        }
    }

    /// A send the node refused every time, stored as `expired` at its cutoff, with its input
    /// spendable and its change dropped and watched for: an entry an earlier version ended.
    pub(crate) fn expired_in_store() -> Self {
        let retrying = Self::failing(MockFailure::PoolRefused);
        retrying.expire_in_store();
        retrying
    }

    /// Ends the send as [`Retrying::expired_in_store`] says.
    fn expire_in_store(&self) {
        self.at(TIP + 50);
        self.at(CUTOFF - 1);
        let excess = *self.final_transaction().kernels()[0].excess.as_bytes();
        self.sender
            .store
            .write(|repos| {
                let mut watched = Vec::new();
                for output in repos.outputs_of_transaction(self.tx_id)? {
                    if output.status == OutputStatus::Locked {
                        repos.put_output(&OutputRecord {
                            status: OutputStatus::Unspent,
                            ..output
                        })?;
                    } else {
                        watched.push(WatchedOutput {
                            commitment: *output.commitment(),
                            key_id: output.key_id,
                            amount: output.amount,
                        });
                        repos.delete_output(output.commitment())?;
                    }
                }
                repos.put_tx_watch(
                    self.tx_id,
                    &TxWatch {
                        phase: WatchPhase::Kernel,
                        excess,
                        min_height: Height::new(TIP),
                        ended_at: Height::new(CUTOFF),
                        outputs: watched,
                    },
                )?;
                let mut entry = repos.transaction(self.tx_id)?.unwrap();
                entry.state = TxState::Expired;
                repos.update_transaction(self.tx_id, &entry)
            })
            .unwrap();
        self.at(CUTOFF);
        assert_eq!(self.state(), TxState::Expired);
        assert_eq!(self.funding_status(), OutputStatus::Unspent);
    }

    /// The send stays as it is, its input locked, through refreshes before and past its cutoff,
    /// whatever the node answered its pushes: its kernel can still be mined.
    pub(crate) fn stays_locked_past_the_cutoff(&self) {
        let state = self.state();
        for height in [TIP + 50, CUTOFF - 1, CUTOFF, CUTOFF + 1] {
            if height == CUTOFF {
                // The node may hold a push just before the cutoff without listing it.
                self.sender.harness.pass_stem_window();
            }
            self.at(height);
            assert_eq!(self.state(), state, "at {height}");
            assert_eq!(self.funding_status(), OutputStatus::Locked, "at {height}");
        }
        assert_eq!(self.details().expired_reason, None);
    }
}

fn pushes(node: &lepic_node::mock::MockNode) -> usize {
    node.calls().iter().filter(|method| *method == PUSH).count()
}

fn not_posted_events(events: &mut tokio::sync::broadcast::Receiver<Event>) -> Vec<TxId> {
    let mut not_posted = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let Event::NotPosted(event) = event {
            not_posted.push(event.tx_id);
        }
    }
    not_posted
}

// Posting again.

both_stores!(a_failed_send_is_pushed_only_by_a_post);
fn a_failed_send_is_pushed_only_by_a_post() {
    let retrying = Retrying::failing(MockFailure::HttpStatus(502));
    retrying.node().stop_failing(PUSH);

    assert_eq!(retrying.walk(TIP + 1..=TIP + 40), Vec::<u64>::new());
    let record = retrying.record();
    assert_eq!(record.attempts, 1);
    assert_eq!(record.last_height, Height::new(TIP));
    // The node does not list the payment once the stem window is over.
    assert_eq!(retrying.answer(), PostAnswer::Dropped);
    assert_eq!(retrying.state(), TxState::Finalized);
    assert_eq!(retrying.funding_status(), OutputStatus::Locked);

    retrying.post().unwrap();

    assert_eq!(retrying.pushes(), 2);
    assert_eq!(retrying.state(), TxState::Posted);
    assert_eq!(retrying.walk(TIP + 41..=TIP + 80), Vec::<u64>::new());
    assert_eq!(retrying.node().pushed_transactions().len(), 1);
}

both_stores!(a_failed_send_is_not_pushed_by_opening_the_wallet_again);
fn a_failed_send_is_not_pushed_by_opening_the_wallet_again() {
    let mut retrying = Retrying::failing(MockFailure::HttpStatus(502));
    retrying.node().stop_failing(PUSH);

    for height in [TIP + 1, TIP + 20] {
        let (wallet, peer) = reopened(&retrying.sender, false);
        retrying.sender.wallet = wallet;
        retrying.sender.peer = peer;
        retrying.at(height);
    }

    assert_eq!(retrying.pushes(), 1);
    assert_eq!(retrying.state(), TxState::Finalized);
    assert_eq!(retrying.funding_status(), OutputStatus::Locked);
}

both_stores!(an_unanswered_send_the_pool_holds_is_posted);
fn an_unanswered_send_the_pool_holds_is_posted() {
    let retrying = Retrying::failing(MockFailure::Timeout);
    let transaction = retrying.final_transaction();
    retrying
        .node()
        .update_chain(|chain| chain.pool = vec![transaction]);

    retrying.at(TIP + 1);

    assert_eq!(retrying.state(), TxState::Posted);
    assert_eq!(retrying.answer(), PostAnswer::Accepted);
    assert_eq!(retrying.pushes(), 1);
}

/// A send the pool refused at finalizing, which the node takes at a post one block later.
fn accepted_after_a_refusal() -> Retrying {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    let refused = retrying.record();
    assert_eq!(refused.last_outcome, NodeOutcome::Refused);
    assert!(
        refused.last_error.as_deref().unwrap().contains(POOL_TEXT),
        "{refused:?}"
    );
    retrying.node().stop_failing(PUSH);

    retrying.at(TIP + 1);
    retrying.post().unwrap();

    assert_eq!(retrying.state(), TxState::Posted);
    retrying
}

both_stores!(an_accepted_push_keeps_the_text_of_the_refusal_before_it);
fn an_accepted_push_keeps_the_text_of_the_refusal_before_it() {
    let retrying = accepted_after_a_refusal();

    let record = retrying.record();
    assert_eq!(record.attempts, 2);
    assert_eq!(record.last_outcome, NodeOutcome::Accepted);
    assert_eq!(record.last_height, Height::new(TIP + 1));
    assert!(record.accepted_once);
    assert!(
        record.last_error.as_deref().unwrap().contains(POOL_TEXT),
        "{record:?}"
    );
}

both_stores!(an_accepted_push_ends_the_retries_while_the_pool_holds_the_send);
fn an_accepted_push_ends_the_retries_while_the_pool_holds_the_send() {
    let retrying = accepted_after_a_refusal();
    let pushed = retrying.node().pushed_transactions();
    retrying.node().update_chain(|chain| chain.pool = pushed);

    let pushed_at = retrying.walk(TIP + 2..=TIP + 40);

    assert_eq!(pushed_at, Vec::<u64>::new());
    assert_eq!(retrying.state(), TxState::Posted);
}

both_stores!(a_posted_send_missing_from_the_pool_is_told_once_and_pushed_only_by_a_post);
fn a_posted_send_missing_from_the_pool_is_told_once_and_pushed_only_by_a_post() {
    let retrying = Retrying::posted();
    let mut events = retrying.sender.wallet.subscribe();

    retrying.at(TIP + 9);
    assert_eq!(
        retrying.answer(),
        PostAnswer::Accepted,
        "within the stem window"
    );
    assert_eq!(retrying.walk(TIP + 10..=TIP + 40), Vec::<u64>::new());

    let record = retrying.record();
    assert_eq!(retrying.answer(), PostAnswer::Dropped);
    assert_eq!((record.attempts, record.last_height), (1, Height::new(TIP)));
    assert!(record.accepted_once);
    assert_eq!(not_posted_events(&mut events), [retrying.tx_id]);
    assert_eq!(retrying.state(), TxState::Posted);
    assert_eq!(retrying.funding_status(), OutputStatus::Locked);
    // The same answer again pushes nothing and does not say that the node has the payment.
    let again = retrying.finalize().unwrap();
    assert!(!again.pushed && !again.posted);
    // Nor after a post the node refused.
    retrying.node().fail_next(PUSH, MockFailure::PoolRefused);
    retrying.post().unwrap_err();
    assert_eq!(not_posted_events(&mut events), [retrying.tx_id]);
    assert!(!retrying.finalize().unwrap().posted);

    retrying.post().unwrap();
    retrying.pool_holds_the_pushed();
    assert!(retrying.finalize().unwrap().posted);

    assert_eq!(retrying.pushes(), 3, "one for each post asked for");
    assert_eq!(retrying.answer(), PostAnswer::Accepted);
    assert_eq!(retrying.walk(TIP + 41..=TIP + 70), Vec::<u64>::new());
    assert_eq!(retrying.answer(), PostAnswer::Accepted);
    assert_eq!(not_posted_events(&mut events), Vec::<TxId>::new());

    let transaction = retrying.final_transaction();
    retrying.node().update_chain(|chain| chain.pool.clear());
    retrying.mined_at(&transaction, TIP + 71);
    retrying.at(TIP + 71);
    retrying.at(TIP + 72);
    assert_eq!(retrying.state(), TxState::Confirmed);
    assert_eq!(retrying.pushes(), 3, "one for each post asked for");
}

both_stores!(a_dropped_send_the_pool_holds_again_is_accepted);
fn a_dropped_send_the_pool_holds_again_is_accepted() {
    let retrying = Retrying::posted();
    retrying.at(TIP + 10);
    assert_eq!(retrying.answer(), PostAnswer::Dropped);

    retrying.pool_holds_the_pushed();
    retrying.at(TIP + 11);

    assert_eq!(retrying.answer(), PostAnswer::Accepted);
    assert_eq!(retrying.pushes(), 1);
}

both_stores!(a_pool_or_kernel_the_node_did_not_answer_for_marks_no_send_dropped);
fn a_pool_or_kernel_the_node_did_not_answer_for_marks_no_send_dropped() {
    let retrying = Retrying::posted();
    retrying.at(TIP + 9);

    retrying
        .node()
        .fail_every("get_unconfirmed_transactions", MockFailure::Unreachable);
    retrying.at(TIP + 12);

    assert_eq!(retrying.answer(), PostAnswer::Accepted);

    retrying.node().stop_failing("get_unconfirmed_transactions");
    retrying
        .node()
        .fail_every("get_kernel", MockFailure::Unreachable);
    retrying.at(TIP + 13);

    assert_eq!(retrying.answer(), PostAnswer::Accepted);
    assert_eq!(retrying.pushes(), 1);
}

both_stores!(several_failed_sends_are_pushed_by_no_refresh);
fn several_failed_sends_are_pushed_by_no_refresh() {
    let (sender, receiver) = funded(3);
    let harness = &sender.harness;
    harness.node.fail_every(PUSH, MockFailure::Unreachable);
    for _ in 0..3 {
        let (_, s2) = answered_send(harness, &sender.wallet, &sender.peer, &receiver);
        let error = finalize(harness, &sender.wallet, &s2).unwrap_err();
        assert!(
            matches!(error, FinalizeError::NotPosted { .. }),
            "{error:?}"
        );
    }
    harness.node.stop_failing(PUSH);

    harness
        .node
        .update_chain(|chain| chain.tip.height = Height::new(TIP + 1));
    refreshed(harness, &sender.wallet);

    assert_eq!(pushes(&harness.node), 3, "one by each finalize");
}

both_stores!(a_syncing_node_gets_no_push_until_a_post);
fn a_syncing_node_gets_no_push_until_a_post() {
    let retrying = Retrying::answered();
    retrying
        .node()
        .update_chain(|chain| chain.ready_for_txs = Some(false));

    let error = retrying.finalize().unwrap_err();

    assert!(
        matches!(
            error,
            FinalizeError::NotPosted {
                source: lepic_node::NodeError::NotReady,
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(retrying.pushes(), 0);
    assert_eq!(retrying.state(), TxState::Finalized);
    let record = retrying
        .sender
        .read(|repos| repos.node_post(retrying.tx_id));
    assert!(record.is_none(), "a push not sent was recorded: {record:?}");

    retrying
        .node()
        .update_chain(|chain| chain.ready_for_txs = Some(true));
    retrying.at(TIP + 1);
    assert_eq!(retrying.pushes(), 0);
    retrying.post().unwrap();

    assert_eq!(retrying.pushes(), 1);
    assert_eq!(retrying.state(), TxState::Posted);
}

both_stores!(a_refresh_ends_a_send_whose_input_was_spent_without_pushing_it);
fn a_refresh_ends_a_send_whose_input_was_spent_without_pushing_it() {
    let retrying = Retrying::failing(MockFailure::HttpStatus(502));
    retrying.input_spent_elsewhere();
    retrying.node().fail_every(PUSH, MockFailure::PoolRefused);
    // The refresh's check for spent inputs does not wait for the pool, so a refused pool read
    // does not leave the dead send to a push.
    retrying.node().fail_next(
        "get_unconfirmed_transactions",
        MockFailure::Rejected(RejectionKind::Internal),
    );
    let before = retrying.pushes();

    retrying.at(TIP + 1);

    assert_eq!(retrying.pushes(), before);
    assert_eq!(retrying.state(), TxState::Cancelled);
}

both_stores!(a_node_behind_the_wallet_ends_no_send_it_refuses_for_inputs_it_lacks);
fn a_node_behind_the_wallet_ends_no_send_it_refuses_for_inputs_it_lacks() {
    let retrying = Retrying::failing(MockFailure::HttpStatus(502));
    retrying.at(TIP + 5);
    retrying.input_spent_elsewhere();
    retrying.node().fail_every(PUSH, MockFailure::PoolRefused);
    retrying
        .node()
        .update_chain(|chain| chain.tip.height = Height::new(TIP + 2));

    let error = retrying.post().unwrap_err();

    assert!(
        matches!(error, FinalizeError::NotPosted { .. }),
        "{error:?}"
    );
    assert_eq!(retrying.state(), TxState::Finalized);
    assert_eq!(retrying.funding_status(), OutputStatus::Locked);

    // The same refusal from a node at the wallet's height ends it.
    retrying
        .node()
        .update_chain(|chain| chain.tip.height = Height::new(TIP + 5));
    let error = retrying.post().unwrap_err();
    assert!(
        matches!(error, FinalizeError::InputsSpentElsewhere { .. }),
        "{error:?}"
    );
    assert_eq!(retrying.state(), TxState::Cancelled);
}

both_stores!(the_host_hears_of_a_failed_push_once_until_its_text_changes);
fn the_host_hears_of_a_failed_push_once_until_its_text_changes() {
    let retrying = Retrying::answered();
    let mut events = retrying.sender.wallet.subscribe();
    retrying
        .node()
        .fail_every(PUSH, MockFailure::Internal("node busy"));
    retrying.finalize().unwrap_err();
    retrying.post().unwrap_err();
    retrying.post().unwrap_err();
    assert_eq!(retrying.record().attempts, 3);
    assert_eq!(not_posted_events(&mut events), [retrying.tx_id]);

    retrying
        .node()
        .fail_every(PUSH, MockFailure::Internal("node shutting down"));
    retrying.post().unwrap_err();

    assert_eq!(retrying.record().attempts, 4);
    assert_eq!(not_posted_events(&mut events), [retrying.tx_id]);
}

// At the cutoff.

both_stores!(a_send_the_pool_refused_every_time_stays_open_past_its_cutoff);
fn a_send_the_pool_refused_every_time_stays_open_past_its_cutoff() {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    let transaction = retrying.final_transaction();
    let mut events = retrying.sender.wallet.subscribe();

    retrying.stays_locked_past_the_cutoff();

    assert_eq!(retrying.record().attempts, 1);
    assert_eq!(
        retrying.details().post_cutoff_height,
        Some(Height::new(CUTOFF))
    );
    let changes: Vec<(TxState, TxState)> = std::iter::from_fn(|| events.try_recv().ok())
        .filter_map(|event| match event {
            Event::Transaction(change) => Some((change.from, change.to)),
            _ => None,
        })
        .collect();
    assert_eq!(changes, []);

    // Another node had taken it after all, and a miner included it.
    retrying.mined_at(&transaction, CUTOFF + 2);
    retrying.at(CUTOFF + 2);
    retrying.at(CUTOFF + 3);

    assert_eq!(retrying.state(), TxState::Confirmed);
}

both_stores!(a_refused_send_stored_as_expired_is_restored_once_mined);
fn a_refused_send_stored_as_expired_is_restored_once_mined() {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    // Taken now: an expired send has no finished payment to read.
    let transaction = retrying.final_transaction();
    retrying.expire_in_store();
    let details = retrying.details();
    assert_eq!(details.expired_reason, Some(ExpiredReason::RejectedByNode));
    assert_eq!(details.post_cutoff_height, None);

    retrying.mined_at(&transaction, CUTOFF + 1);
    retrying.at(CUTOFF + 1);
    retrying.at(CUTOFF + 2);

    assert_eq!(retrying.state(), TxState::Confirmed);
    assert_eq!(retrying.details().expired_reason, None);
}

both_stores!(a_send_the_node_once_accepted_stays_locked_past_its_cutoff);
fn a_send_the_node_once_accepted_stays_locked_past_its_cutoff() {
    let retrying = Retrying::posted();
    retrying.node().fail_every(PUSH, MockFailure::PoolRefused);
    // Dropped from the pool, and refused when the user posts it again.
    retrying.at(TIP + 10);
    retrying.post().unwrap_err();
    let record = retrying.record();
    assert_eq!(record.last_outcome, NodeOutcome::Refused);
    assert!(record.accepted_once);

    retrying.stays_locked_past_the_cutoff();
}

both_stores!(a_send_with_one_unreachable_answer_among_refusals_stays_locked_past_its_cutoff);
fn a_send_with_one_unreachable_answer_among_refusals_stays_locked_past_its_cutoff() {
    let retrying = Retrying::answered();
    retrying.node().fail_next(PUSH, MockFailure::PoolRefused);
    retrying
        .node()
        .fail_next(PUSH, MockFailure::HttpStatus(502));
    retrying.node().fail_every(PUSH, MockFailure::PoolRefused);
    retrying.finalize().unwrap_err();
    retrying.post().unwrap_err();
    retrying.post().unwrap_err();
    let record = retrying.record();
    assert_eq!(record.attempts, 3);
    assert_eq!(record.last_outcome, NodeOutcome::Refused);
    assert!(record.unreachable_once);

    retrying.stays_locked_past_the_cutoff();
}

both_stores!(a_send_with_a_push_left_unanswered_is_not_cancelled_after_refusals);
fn a_send_with_a_push_left_unanswered_is_not_cancelled_after_refusals() {
    let retrying = Retrying::stopped_during_the_push();
    for attempts in [2, 3] {
        retrying.post().unwrap_err();
        let record = retrying.record();
        assert_eq!(record.attempts, attempts);
        assert_eq!(record.last_outcome, NodeOutcome::Refused);
    }
    retrying.sender.harness.pass_stem_window();

    let cancelled = retrying
        .sender
        .harness
        .block_on(retrying.sender.wallet.cancel(retrying.tx_id));

    assert!(
        matches!(cancelled, Err(WalletError::NeedsSpendBack(id)) if id == retrying.tx_id),
        "{cancelled:?}"
    );
    assert_eq!(retrying.state(), TxState::Finalized);
    assert_eq!(retrying.funding_status(), OutputStatus::Locked);
}

both_stores!(a_send_with_a_push_left_unanswered_stays_locked_past_its_cutoff);
fn a_send_with_a_push_left_unanswered_stays_locked_past_its_cutoff() {
    Retrying::stopped_during_the_push().stays_locked_past_the_cutoff();
}

both_stores!(a_send_behind_a_proxy_timeout_stays_locked_past_its_cutoff);
fn a_send_behind_a_proxy_timeout_stays_locked_past_its_cutoff() {
    Retrying::failing(MockFailure::HttpStatus(504)).stays_locked_past_the_cutoff();
}

both_stores!(a_send_behind_a_node_timeout_stays_locked_past_its_cutoff);
fn a_send_behind_a_node_timeout_stays_locked_past_its_cutoff() {
    Retrying::failing(MockFailure::Timeout).stays_locked_past_the_cutoff();
}

both_stores!(a_send_behind_an_unknown_node_error_stays_locked_past_its_cutoff);
fn a_send_behind_an_unknown_node_error_stays_locked_past_its_cutoff() {
    Retrying::failing(MockFailure::Internal("Request failed: unexpected answer"))
        .stays_locked_past_the_cutoff();
}

both_stores!(a_send_never_pushed_is_neither_pushed_nor_ended_past_its_cutoff);
fn a_send_never_pushed_is_neither_pushed_nor_ended_past_its_cutoff() {
    let retrying = Retrying::never_pushed();

    // The first refresh holds a tip this far ahead as pending, the second confirms it.
    retrying.at(CUTOFF + 5);
    retrying.at(CUTOFF + 5);

    assert_eq!(retrying.pushes(), 0);
    let record = retrying
        .sender
        .read(|repos| repos.node_post(retrying.tx_id));
    assert_eq!(record, None);
    assert_eq!(retrying.state(), TxState::Finalized);
    assert_eq!(retrying.funding_status(), OutputStatus::Locked);
}

both_stores!(a_refused_send_in_the_pool_at_its_cutoff_is_not_ended);
fn a_refused_send_in_the_pool_at_its_cutoff_is_not_ended() {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    retrying.at(TIP + 50);
    let transaction = retrying.final_transaction();
    retrying
        .node()
        .update_chain(|chain| chain.pool = vec![transaction]);

    retrying.at(CUTOFF - 1);
    retrying.at(CUTOFF);

    assert_eq!(retrying.state(), TxState::Posted, "the pool holds it");
    assert_eq!(retrying.funding_status(), OutputStatus::Locked);
}

both_stores!(a_refused_send_whose_kernel_is_on_chain_at_its_cutoff_is_not_ended);
fn a_refused_send_whose_kernel_is_on_chain_at_its_cutoff_is_not_ended() {
    let retrying = Retrying::failing(MockFailure::PoolRefused);
    retrying.at(TIP + 50);
    let kernel = retrying.kernel_at(TIP + 50);
    retrying
        .node()
        .update_chain(|chain| chain.kernels.push(kernel));

    retrying.at(CUTOFF - 1);
    retrying.at(CUTOFF);

    assert_ne!(retrying.state(), TxState::Expired);
    assert_eq!(retrying.details().expired_reason, None);
}

/// The node takes the push and lists it nowhere. Whichever way it was pushed, a cancel counts
/// the send as in the pool within the stem window and names its spend back after it.
#[test]
fn the_stem_window_after_a_push_is_the_same_either_way() {
    for propagation in [Propagation::Stem, Propagation::Fluff] {
        let retrying = Retrying::failing(MockFailure::HttpStatus(502));
        retrying.node().stop_failing(PUSH);
        let wallet = &retrying.sender.wallet;
        retrying
            .sender
            .harness
            .block_on(wallet.post(retrying.tx_id, propagation))
            .unwrap();
        let cancel = || {
            retrying
                .sender
                .harness
                .block_on(retrying.sender.wallet.cancel(retrying.tx_id))
                .unwrap_err()
        };

        let error = cancel();
        assert!(
            matches!(error, WalletError::InPool(id) if id == retrying.tx_id),
            "{propagation:?}: {error:?}"
        );
        retrying.sender.harness.pass_stem_window();
        let error = cancel();
        assert!(
            matches!(error, WalletError::NeedsSpendBack(id) if id == retrying.tx_id),
            "{propagation:?}: {error:?}"
        );
    }
}
