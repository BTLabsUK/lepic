// SPDX-License-Identifier: Apache-2.0
//! Posting to a node whose pool already holds the transaction: the node refuses the repeated
//! push with its pool's duplicate answer, and the wallet records the transaction as posted
//! instead of reporting a failed post. The node is the mock node behind a transport that gives
//! that answer, as a node at `v4.0.4` words it, for chosen pushes.

// Tests may unwrap, index and panic (docs/rules.md), including in helpers that clippy does not
// treat as test code.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use crate::receive_harness;
use crate::send_support;
use crate::support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use lepic_legacy_slate::v3_json::V3JsonCodec;
use lepic_node::mock::{MockFailure, MockNode};
use lepic_node::{
    CallPolicy, NodeApi as _, NodeClient, NodeError, Propagation, RejectionKind, RetryPolicy,
    RpcTransport,
};
use lepic_primitives::amount::{Amount, Height};
use lepic_primitives::output::{OutputFeatures, OutputIdentifier};
use lepic_primitives::params::Network;
use lepic_slate::codec::{Codec as _, MediaType, WireSlate};
use lepic_store::{
    AccountRecord, NodeOutcome, SlateStage, StoreError, TxDirection, TxId, TxState, WalletStore,
};
use lepic_transport::file::FILE;
use lepic_transport::transport::{Destination, Inbound};
use lepic_wallet::chain::ImplausibleNodeData;
use lepic_wallet::details::CancelledReason;
use lepic_wallet::event::TransactionState;
use lepic_wallet::finalize::{FinalizeError, Posted};
use lepic_wallet::refresh::{CancelOutcome, RecoverOutcome};
use lepic_wallet::scan::{
    ConflictAction, KeptOpen, OnChainTotal, ScanCancel, ScanConflict, ScanOptions, ScanReport,
};
use lepic_wallet::selection::SelectionStrategy;
use lepic_wallet::send::{Delivery, SendRequest};
use lepic_wallet::{Event, Ports, StoreOpener, Wallet, WalletError};
use receive_harness::Receiver;
use send_support::{ACCOUNT, FUNDING, NEXT_CHILD, PEER, SENDER_MNEMONIC, TIP, context_key, output};
use serde_json::{Value, json};
use support::{Harness, TestStore, TestStores, TestVault, password};

const AMOUNT: u64 = 100_000_000;

const RECEIVER_MNEMONIC: &str = "legal winner thank year wave sausage worth useful legal winner \
    thank year wave sausage worth useful legal winner thank year wave sausage worth title";

/// The mock node, except that the next `duplicates` pushes get the answer a node's pool API
/// gives for a transaction its pool already holds, and that an output read asking for the
/// commitment in `unread`, in hex, fails as a node that cannot be reached does.
#[derive(Clone)]
struct PoolWithTransaction {
    node: MockNode,
    duplicates: Arc<AtomicUsize>,
    unread: Arc<std::sync::Mutex<Option<String>>>,
}

impl PoolWithTransaction {
    fn answer_next_push_as_duplicate(&self) {
        self.duplicates.fetch_add(1, Ordering::SeqCst);
    }

    fn take_duplicate(&self) -> bool {
        self.duplicates
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_ok()
    }
}

impl RpcTransport for PoolWithTransaction {
    async fn post(&self, endpoint: &'static str, body: Vec<u8>) -> Result<Vec<u8>, NodeError> {
        let request: Value = serde_json::from_slice(&body).unwrap();
        if request["method"] == "get_outputs"
            && let Some(unread) = self.unread.lock().unwrap().as_deref()
            && request.to_string().contains(unread)
        {
            return Err(NodeError::Connect(Box::new(std::io::Error::from(
                std::io::ErrorKind::ConnectionRefused,
            ))));
        }
        if request["method"] == "push_transaction" && self.take_duplicate() {
            let answer = json!({
                "id": request["id"],
                "jsonrpc": "2.0",
                "result": {"Err": {"Internal": "Failed to update pool: Duplicate tx"}},
            });
            return Ok(answer.to_string().into_bytes());
        }
        self.node.post(endpoint, body).await
    }

    fn node_label(&self) -> std::borrow::Cow<'_, str> {
        "mock".into()
    }
}

type PoolWallet = Wallet<NodeClient<PoolWithTransaction>, TestStores, TestVault>;

/// The funded `send_file_plain` sender on that node, with a transaction sent and answered.
struct Posting {
    harness: Harness,
    pool: PoolWithTransaction,
    wallet: PoolWallet,
    store: TestStore,
    tx_id: TxId,
    s2: WireSlate,
}

impl Posting {
    fn new() -> Self {
        Self::with_ttl(None)
    }

    /// A send whose slate carries a TTL of `ttl_blocks`, when given.
    fn with_ttl(ttl_blocks: Option<u64>) -> Self {
        let harness = Harness::new();
        let pool = PoolWithTransaction {
            node: harness.node.clone(),
            duplicates: Arc::default(),
            unread: Arc::default(),
        };
        let shared = harness.ports(TestVault::default());
        let ports = Ports {
            node: NodeClient::new(
                pool.clone(),
                CallPolicy {
                    retry: RetryPolicy::NONE,
                    ..lepic_node::testing::call_policy()
                },
            ),
            stores: shared.stores,
            secrets: shared.secrets,
            methods: shared.methods,
            clock: shared.clock,
            rng: shared.rng,
            runtime: shared.runtime,
        };
        let wallet = Wallet::new(harness.config(Network::Floonet), ports).unwrap();
        harness
            .block_on(wallet.restore(password("sender"), SENDER_MNEMONIC))
            .unwrap();
        support::complete_restore_scan(&harness.runtime, &wallet);
        harness
            .node
            .update_chain(|chain| chain.tip.height = Height::new(TIP));
        let seed = lepic_keychain::Seed::from_mnemonic(SENDER_MNEMONIC).unwrap();
        let store = harness
            .stores
            .open(
                &harness.data_dir,
                context_key(&seed),
                &lepic_wallet::store_key(&seed).unwrap(),
            )
            .unwrap();
        let keychain =
            lepic_keychain::Keychain::from_seed(&seed, lepic_primitives::params::Network::Floonet)
                .unwrap();
        let funding = output(&keychain, 0, FUNDING, OutputFeatures::Coinbase);
        store
            .write(|repos| {
                repos.put_account(&AccountRecord {
                    index: ACCOUNT,
                    label: "default".to_owned(),
                    next_child: NEXT_CHILD,
                })?;
                repos.put_output(&funding)
            })
            .unwrap();
        support::put_on_chain(&harness.node, &funding.id, funding.height);

        let sent = harness
            .block_on(wallet.send(
                &harness.method(),
                SendRequest {
                    minimum_confirmations: 1,
                    strategy: SelectionStrategy::Smallest,
                    ttl_blocks,
                    ..SendRequest::new(ACCOUNT, Amount::new(AMOUNT))
                },
                Delivery::Deliver {
                    to: Destination::new(PEER.to_owned()),
                },
            ))
            .unwrap();
        let peer = harness.peer.lock().unwrap().take().unwrap();
        let s1 = harness
            .block_on(peer.next_envelope())
            .unwrap()
            .unwrap()
            .wire()
            .clone();
        let s2 = Receiver::new(RECEIVER_MNEMONIC, TIP)
            .receive(FILE, s1.as_text().unwrap(), None)
            .unwrap()
            .reply;
        Self {
            harness,
            pool,
            wallet,
            store,
            tx_id: sent.tx_id,
            s2,
        }
    }

    fn finalize(&self) -> Result<lepic_wallet::Finalized, FinalizeError> {
        self.harness.block_on(self.wallet.finalize(
            &self.harness.method(),
            &self.s2,
            Propagation::Stem,
        ))
    }

    fn post(&self) -> Result<Posted, FinalizeError> {
        self.harness
            .block_on(self.wallet.post(self.tx_id, Propagation::Stem))
    }

    /// The S3 the wallet stored when it finalized, read back from its database.
    fn stored_s3(&self) -> lepic_slate::model::Slate {
        let stored = self
            .store
            .read(|repos| {
                let entry = repos.transaction(self.tx_id)?.unwrap();
                repos.slate(entry.slate_id.unwrap(), SlateStage::Standard3)
            })
            .unwrap()
            .unwrap();
        V3JsonCodec::new(Network::Floonet.params().default_base_fee())
            .decode(&WireSlate::binary(MediaType::JSON, stored.bytes))
            .unwrap()
    }

    fn state(&self) -> TxState {
        self.store
            .read(|repos| Ok::<_, StoreError>(repos.transaction(self.tx_id)?.unwrap().state))
            .unwrap()
    }

    fn last_outcome(&self) -> NodeOutcome {
        self.store
            .read(|repos| repos.node_post(self.tx_id))
            .unwrap()
            .unwrap()
            .last_outcome
    }
}

fn transaction_events(
    events: &mut tokio::sync::broadcast::Receiver<Event>,
) -> Vec<(TxState, TxState)> {
    let mut changes = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let Event::Transaction(TransactionState { from, to, .. }) = event {
            changes.push((from, to));
        }
    }
    changes
}

#[test]
fn a_post_the_node_already_holds_is_recorded_as_posted() {
    let posting = Posting::new();
    // The first push reached the node, but its answer was lost.
    posting
        .harness
        .node
        .fail_next("push_transaction", MockFailure::Unreachable);
    let error = posting.finalize().unwrap_err();
    assert!(
        matches!(error, FinalizeError::NotPosted { .. }),
        "{error:?}"
    );
    assert_eq!(posting.state(), TxState::Finalized);

    let mut events = posting.wallet.subscribe();
    posting.pool.answer_next_push_as_duplicate();
    posting.post().unwrap();

    assert_eq!(posting.state(), TxState::Posted);
    assert_eq!(
        transaction_events(&mut events),
        vec![(TxState::Finalized, TxState::Posted)]
    );
}

#[test]
fn a_post_whose_kernel_is_already_on_chain_reports_that() {
    let posting = Posting::new();
    let finalized = posting.finalize().unwrap();
    let mined_at = Height::new(TIP + 1);
    posting.harness.node.update_chain(|chain| {
        support::mine_slate(chain, &finalized.slate, mined_at);
        chain.tip.height = mined_at;
    });
    posting.harness.node.fail_next(
        "push_transaction",
        MockFailure::Rejected(RejectionKind::Internal),
    );

    let posted = posting.post().unwrap();

    assert_eq!(posted, Posted::AlreadyOnChain { height: mined_at });
    assert_eq!(posting.state(), TxState::Confirmed);
    assert_eq!(posting.last_outcome(), NodeOutcome::Refused);
}

/// A posted send mined before any refresh, pushed again: the node refuses the push as already
/// on chain and the send is confirmed, with its change read from the node in the same write,
/// so the stored balance holds the change.
#[test]
fn a_repost_answered_already_on_chain_keeps_the_change_in_the_balance() {
    let posting = Posting::new();
    let finalized = posting.finalize().unwrap();
    assert_eq!(posting.state(), TxState::Posted);
    let change = change_of(&posting);
    let amount = amount_of(&posting, &change);
    let mined_at = Height::new(TIP + 1);
    mine_send(&posting, &finalized.slate, mined_at);
    posting.harness.node.fail_next(
        "push_transaction",
        MockFailure::Rejected(RejectionKind::Internal),
    );

    let posted = posting.post().unwrap();

    assert_eq!(posted, Posted::AlreadyOnChain { height: mined_at });
    let after = seen(&posting, &change);
    assert_eq!(after.change, Some(lepic_store::OutputStatus::Unspent));
    assert_change_counted(&after, amount, Amount::ZERO);
}

/// As above, with the node failing the read of the change: the send is confirmed by its kernel
/// all the same and the change, left unconfirmed for the next refresh, counts as awaiting
/// confirmation.
#[test]
fn a_repost_answered_already_on_chain_with_the_change_unread_counts_it_pending() {
    let posting = Posting::new();
    let finalized = posting.finalize().unwrap();
    let change = change_of(&posting);
    let amount = amount_of(&posting, &change);
    let mined_at = Height::new(TIP + 1);
    mine_send(&posting, &finalized.slate, mined_at);
    posting.harness.node.fail_next(
        "push_transaction",
        MockFailure::Rejected(RejectionKind::Internal),
    );
    fail_reads_of(&posting, &change);
    let inputs = locked_amount(&posting);

    let posted = posting.post().unwrap();

    assert_eq!(posted, Posted::AlreadyOnChain { height: mined_at });
    let after = seen(&posting, &change);
    assert_eq!(after.change, Some(lepic_store::OutputStatus::Unconfirmed));
    assert_eq!(after.balance.awaiting_confirmation, amount);
    assert_change_counted(&after, amount, inputs);
}

#[test]
fn a_finalized_transaction_whose_kernel_is_on_chain_is_confirmed() {
    let posting = Posting::new();
    posting
        .harness
        .node
        .fail_next("push_transaction", MockFailure::Unreachable);
    let error = posting.finalize().unwrap_err();
    assert!(
        matches!(error, FinalizeError::NotPosted { .. }),
        "{error:?}"
    );
    let finalized = posting.stored_s3();
    let mined_at = Height::new(TIP + 1);
    posting.harness.node.update_chain(|chain| {
        support::mine_slate(chain, &finalized, mined_at);
        chain.tip.height = mined_at;
    });
    posting.harness.node.fail_next(
        "push_transaction",
        MockFailure::Rejected(RejectionKind::Internal),
    );
    let mut events = posting.wallet.subscribe();

    let posted = posting.post().unwrap();

    assert_eq!(posted, Posted::AlreadyOnChain { height: mined_at });
    assert_eq!(posting.state(), TxState::Confirmed);
    assert_eq!(posting.last_outcome(), NodeOutcome::Refused);
    assert_eq!(
        transaction_events(&mut events),
        vec![(TxState::Finalized, TxState::Confirmed)]
    );
}

#[test]
fn a_finalize_whose_push_the_node_already_holds_is_posted() {
    let posting = Posting::new();
    posting.pool.answer_next_push_as_duplicate();

    posting.finalize().unwrap();

    assert_eq!(posting.state(), TxState::Posted);
    assert!(posting.harness.node.pushed_transactions().is_empty());
}

#[test]
fn any_other_refusal_of_the_push_is_a_failed_post() {
    let posting = Posting::new();
    posting.harness.node.fail_next(
        "push_transaction",
        MockFailure::Rejected(RejectionKind::Internal),
    );

    let error = posting.finalize().unwrap_err();

    assert!(
        matches!(
            &error,
            FinalizeError::NotPosted {
                source: NodeError::Rejected { .. },
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(posting.state(), TxState::Finalized);
}

/// Another wallet on the phrase spent the send's input: the node's pool refuses the push and
/// the input is gone from the chain (the scripted chain never held it).
#[test]
fn a_post_whose_inputs_another_wallet_spent_ends_the_send_with_its_own_error() {
    let posting = Posting::new();
    // Another wallet spent the inputs on chain.
    posting.harness.node.update_chain(|chain| {
        for output in &mut chain.outputs {
            output.spent = true;
        }
    });
    posting
        .harness
        .node
        .fail_next("push_transaction", MockFailure::PoolRefused);

    let error = posting.finalize().unwrap_err();

    assert!(
        matches!(error, FinalizeError::InputsSpentElsewhere { tx_id, .. } if tx_id == posting.tx_id),
        "{error:?}"
    );
    assert_eq!(posting.state(), TxState::Cancelled);
    let outputs = posting
        .store
        .read(|repos| repos.outputs(ACCOUNT, None))
        .unwrap();
    assert!(
        outputs
            .iter()
            .all(|output| output.status == lepic_store::OutputStatus::Spent),
        "{outputs:?}"
    );
}

#[test]
fn a_pool_refusal_with_the_inputs_on_chain_is_only_not_posted() {
    let posting = Posting::new();
    let input = posting
        .store
        .read(|repos| repos.outputs(ACCOUNT, None))
        .unwrap()
        .into_iter()
        .find(|output| output.status == lepic_store::OutputStatus::Locked)
        .unwrap();
    posting.harness.node.update_chain(|chain| {
        crate::support::mine_output(
            chain,
            lepic_node::mock::ChainOutput {
                commitment: input.id.commitment,
                features: input.id.features,
                proof: support::some_proof(),
                height: Height::new(1),
                mmr_index: 1,
                spent: false,
            },
        );
    });
    posting
        .harness
        .node
        .fail_next("push_transaction", MockFailure::PoolRefused);

    let error = posting.finalize().unwrap_err();

    assert!(
        matches!(error, FinalizeError::NotPosted { .. }),
        "{error:?}"
    );
    assert_eq!(posting.state(), TxState::Finalized);
}

/// A node that holds pushes in its pool and checks coinbase maturity, as a real one does.
fn with_node_rules(posting: &Posting, tip: u64) {
    posting.harness.node.update_chain(|chain| {
        chain.pool_pushes = true;
        chain.coinbase_maturity = Some(Network::Floonet.params().coinbase_maturity());
        chain.tip.height = Height::new(tip);
    });
}

/// The tip at which the funding coinbase output, mined at height 1, is spendable in the next block.
fn mature_tip() -> u64 {
    Network::Floonet.params().coinbase_maturity()
}

#[test]
fn a_posted_send_stays_posted_until_a_block_confirms_it() {
    let posting = Posting::new();
    with_node_rules(&posting, mature_tip());

    posting.finalize().unwrap();

    assert_eq!(posting.state(), TxState::Posted);
    let node = posting.harness.node.client();
    let pooled = posting
        .harness
        .block_on(node.get_unconfirmed_transactions())
        .unwrap();
    assert_eq!(pooled.len(), 1);

    posting.harness.block_on(posting.wallet.refresh()).unwrap();
    assert_eq!(
        posting.state(),
        TxState::Posted,
        "the pool alone confirms nothing"
    );

    let mined = posting.harness.node.mine_block().unwrap();
    posting.harness.block_on(posting.wallet.refresh()).unwrap();

    assert!(
        posting
            .harness
            .block_on(node.get_unconfirmed_transactions())
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        posting.harness.block_on(node.get_tip()).unwrap().height,
        mined
    );
    assert_eq!(posting.state(), TxState::Confirmed);
}

#[test]
fn spending_an_immature_coinbase_is_refused_until_enough_blocks_are_mined() {
    let posting = Posting::new();
    posting.harness.node.expect_invalid_pushes();
    with_node_rules(&posting, TIP);

    let error = posting.finalize().unwrap_err();

    assert!(
        matches!(
            &error,
            FinalizeError::NotPosted {
                source: NodeError::Rejected { .. },
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(posting.state(), TxState::Finalized);
    assert!(posting.harness.node.pushed_transactions().is_empty());

    // The block that matures the output is the one after the tip: mine up to it.
    posting.harness.node.update_chain(|chain| {
        chain.mine_blocks(mature_tip() - TIP);
    });
    posting.post().unwrap();

    assert_eq!(posting.state(), TxState::Posted);
    assert_eq!(posting.harness.node.pushed_transactions().len(), 1);
}

/// What the wallet holds for the posting's send at one moment: its state, its change output's
/// status, the balance, and how many pushes the node has had so far.
#[derive(Debug, PartialEq)]
struct Seen {
    state: TxState,
    change: Option<lepic_store::OutputStatus>,
    balance: lepic_wallet::event::Balance,
    pushes: usize,
}

fn seen(posting: &Posting, change: &lepic_primitives::output::OutputIdentifier) -> Seen {
    let outputs = posting
        .store
        .read(|repos| repos.outputs(ACCOUNT, None))
        .unwrap();
    Seen {
        state: posting.state(),
        change: outputs
            .iter()
            .find(|output| output.id.commitment == change.commitment)
            .map(|output| output.status),
        balance: posting.wallet.balance(ACCOUNT).unwrap(),
        pushes: posting
            .harness
            .node
            .calls()
            .iter()
            .filter(|method| method.as_str() == "push_transaction")
            .count(),
    }
}

/// The amount of the output `id` the wallet stores.
fn amount_of(posting: &Posting, id: &OutputIdentifier) -> Amount {
    posting
        .store
        .read(|repos| repos.outputs(ACCOUNT, None))
        .unwrap()
        .into_iter()
        .find(|output| output.id.commitment == id.commitment)
        .expect("the wallet stores the output")
        .amount
}

/// From now on every output read that asks for `id` fails as an unreachable node does.
fn fail_reads_of(posting: &Posting, id: &OutputIdentifier) {
    *posting.pool.unread.lock().unwrap() = Some(id.commitment.to_hex());
}

/// The amount of the outputs the wallet holds locked.
fn locked_amount(posting: &Posting) -> Amount {
    posting
        .store
        .read(|repos| repos.outputs(ACCOUNT, None))
        .unwrap()
        .into_iter()
        .filter(|output| output.status == lepic_store::OutputStatus::Locked)
        .try_fold(Amount::ZERO, |sum, output| sum.checked_add(output.amount))
        .unwrap()
}

/// Mines the send `slate` at `height`, spending its inputs, and moves the tip there.
fn mine_send(posting: &Posting, slate: &lepic_slate::model::Slate, height: Height) {
    posting.harness.node.update_chain(|chain| {
        support::mine_slate(chain, slate, height);
        for output in &mut chain.outputs {
            if slate
                .inputs()
                .iter()
                .any(|input| input.commitment == output.commitment)
            {
                output.spent = true;
            }
        }
        chain.tip.height = height;
    });
}

/// Checks that the balance of a send its kernel confirmed holds its change: spendable or
/// awaiting confirmation, in the total either way. `locked` is what its inputs still count:
/// nothing once a read found them spent, all of it when a failed read left them to the next
/// refresh.
fn assert_change_counted(observed: &Seen, change: Amount, locked: Amount) {
    assert_eq!(observed.state, TxState::Confirmed);
    let balance = &observed.balance;
    assert_eq!(Ok(balance.total), change.checked_add(locked), "{balance:?}");
    assert_eq!(
        balance.spendable.checked_add(balance.awaiting_confirmation),
        Ok(change),
        "{balance:?}"
    );
    assert_eq!(balance.awaiting_finalization, Amount::ZERO, "{balance:?}");
    assert_eq!(balance.locked, locked, "{balance:?}");
}

/// The send's change output, which the wallet stores as it builds the send.
fn change_of(posting: &Posting) -> lepic_primitives::output::OutputIdentifier {
    posting
        .store
        .read(|repos| repos.outputs(ACCOUNT, None))
        .unwrap()
        .into_iter()
        .find(|output| {
            output.tx == Some(posting.tx_id)
                && output.status == lepic_store::OutputStatus::Unconfirmed
        })
        .expect("the send has a change output")
        .id
}

/// Mines one block at a time and refreshes after each, as an open app does.
fn refresh_over(posting: &Posting, blocks: u64) {
    for _ in 0..blocks {
        posting.harness.node.mine_block().unwrap();
        posting.harness.block_on(posting.wallet.refresh()).unwrap();
    }
}

/// Repro of the phantom balance (DON-PGUNHKEL): a send with change is posted and mined while
/// the app is closed, then another wallet on the same phrase spends the change before this
/// wallet sees the block. A fresh restore of the phrase finds nothing left. This wallet should
/// end the same way: the send confirmed by its kernel, the change spent, no reposts, nothing
/// awaiting. Today it stays Posted, reposts every few blocks and keeps the change.
#[test]
fn phantom_a_mined_send_whose_change_another_wallet_spent_ends_as_a_fresh_restore_would() {
    let posting = Posting::new();
    with_node_rules(&posting, mature_tip());
    posting.finalize().unwrap();
    assert_eq!(posting.state(), TxState::Posted);
    let change = change_of(&posting);

    // The app closes; the send is mined.
    posting.harness.node.mine_block().unwrap();
    // The other wallet spends the change in a later block.
    posting.harness.node.update_chain(|chain| {
        for output in &mut chain.outputs {
            if output.commitment == change.commitment {
                output.spent = true;
            }
        }
        chain.mine_block();
    });
    // The app opens again; every repost of the mined send is refused.
    posting.harness.node.expect_invalid_pushes();
    let pushes_before = seen(&posting, &change).pushes;
    refresh_over(&posting, 40);
    let after_refresh = seen(&posting, &change);

    support::complete_restore_scan(&posting.harness.runtime, &posting.wallet);
    let after_rescan = seen(&posting, &change);

    let report = format!(
        "pushes before reopening: {pushes_before}\nafter 40 blocks of refresh: \
         {after_refresh:#?}\nafter a restore scan: {after_rescan:#?}"
    );
    eprintln!("{report}");
    for observed in [&after_refresh, &after_rescan] {
        assert_eq!(observed.state, TxState::Confirmed, "{report}");
        assert_eq!(
            observed.change,
            Some(lepic_store::OutputStatus::Spent),
            "{report}"
        );
        assert_eq!(observed.balance.total, Amount::new(0), "{report}");
        assert_eq!(
            observed.balance.awaiting_finalization,
            Amount::new(0),
            "{report}"
        );
        assert_eq!(
            observed.balance.awaiting_confirmation,
            Amount::new(0),
            "{report}"
        );
        assert_eq!(observed.balance.locked, Amount::new(0), "{report}");
    }
    assert_eq!(
        after_refresh.pushes, pushes_before,
        "no reposts of a mined send: {report}"
    );
}

/// Repro of the never-ended send (DON-CIODUEYU's shape): a send waits for its answer while
/// another wallet on the same phrase spends its input. The send can never be mined. A fresh
/// restore finds nothing left; this wallet should end the send and drop its change. Today the
/// send stays open and its change stays counted.
#[test]
fn phantom_an_open_send_whose_input_another_wallet_spent_ends_as_a_fresh_restore_would() {
    let posting = Posting::new();
    with_node_rules(&posting, mature_tip());
    assert_eq!(posting.state(), TxState::Sent);
    let change = change_of(&posting);

    // The other wallet spends the send's input.
    posting.harness.node.update_chain(|chain| {
        for output in &mut chain.outputs {
            output.spent = true;
        }
        chain.mine_block();
    });
    posting.harness.node.expect_invalid_pushes();
    refresh_over(&posting, 40);
    let after_refresh = seen(&posting, &change);

    support::complete_restore_scan(&posting.harness.runtime, &posting.wallet);
    let after_rescan = seen(&posting, &change);

    let report = format!(
        "after 40 blocks of refresh: {after_refresh:#?}\nafter a restore scan: {after_rescan:#?}"
    );
    eprintln!("{report}");
    for observed in [&after_refresh, &after_rescan] {
        assert!(
            matches!(observed.state, TxState::Cancelled | TxState::Expired),
            "{report}"
        );
        assert_ne!(
            observed.change,
            Some(lepic_store::OutputStatus::Unconfirmed),
            "{report}"
        );
        assert_eq!(observed.balance.total, Amount::new(0), "{report}");
        assert_eq!(
            observed.balance.awaiting_finalization,
            Amount::new(0),
            "{report}"
        );
        assert_eq!(observed.balance.locked, Amount::new(0), "{report}");
    }
}

/// Asserts the posting's send ended as a fresh restore would see it: cancelled, its change
/// dropped, nothing counted, and no push since `pushes`.
fn assert_cancelled(observed: &Seen, pushes: usize) {
    assert_eq!(observed.state, TxState::Cancelled, "{observed:#?}");
    assert_ne!(
        observed.change,
        Some(lepic_store::OutputStatus::Unconfirmed),
        "{observed:#?}"
    );
    assert_eq!(observed.balance.total, Amount::new(0), "{observed:#?}");
    assert_eq!(
        observed.balance.awaiting_finalization,
        Amount::new(0),
        "{observed:#?}"
    );
    assert_eq!(
        observed.balance.awaiting_confirmation,
        Amount::new(0),
        "{observed:#?}"
    );
    assert_eq!(observed.balance.locked, Amount::new(0), "{observed:#?}");
    assert_eq!(observed.pushes, pushes, "{observed:#?}");
}

/// Another wallet on the phrase spends every output of the send's on chain, and the node's
/// pool drops what it held.
fn spend_inputs_elsewhere(posting: &Posting) {
    posting.harness.node.update_chain(|chain| {
        chain.pool.clear();
        for output in &mut chain.outputs {
            output.spent = true;
        }
        chain.mine_block();
    });
    posting.harness.node.expect_invalid_pushes();
}

#[test]
fn state_finalized_whose_input_another_wallet_spent_is_cancelled() {
    let posting = Posting::new();
    with_node_rules(&posting, mature_tip());
    posting
        .harness
        .node
        .fail_next("push_transaction", MockFailure::PoolRefused);
    assert!(posting.finalize().is_err());
    assert_eq!(posting.state(), TxState::Finalized);
    let change = change_of(&posting);

    spend_inputs_elsewhere(&posting);
    let pushes = seen(&posting, &change).pushes;
    refresh_over(&posting, 3);

    assert_cancelled(&seen(&posting, &change), pushes);
    assert_eq!(
        posting.cancelled_reason(),
        Some(CancelledReason::SpentElsewhere)
    );
}

#[test]
fn state_posted_whose_input_another_wallet_spent_is_cancelled() {
    let posting = Posting::new();
    with_node_rules(&posting, mature_tip());
    posting.finalize().unwrap();
    assert_eq!(posting.state(), TxState::Posted);
    let change = change_of(&posting);

    spend_inputs_elsewhere(&posting);
    let pushes = seen(&posting, &change).pushes;
    refresh_over(&posting, 3);

    assert_cancelled(&seen(&posting, &change), pushes);
    assert_eq!(
        posting.cancelled_reason(),
        Some(CancelledReason::SpentElsewhere)
    );
}

/// A posted send closed because its inputs were spent and its kernel was not on chain keeps the
/// kernel watched: a block that holds the kernel after all confirms it, its change counted.
#[test]
fn a_send_closed_as_spent_elsewhere_is_confirmed_when_its_kernel_is_mined() {
    let posting = Posting::new();
    with_node_rules(&posting, mature_tip());
    posting.finalize().unwrap();
    assert_eq!(posting.state(), TxState::Posted);
    let change = change_of(&posting);
    let amount = amount_of(&posting, &change);
    spend_inputs_elsewhere(&posting);
    refresh_over(&posting, 3);
    assert_eq!(
        posting.cancelled_reason(),
        Some(CancelledReason::SpentElsewhere)
    );

    let s3 = posting.stored_s3();
    posting.harness.node.update_chain(|chain| {
        let height = Height::new(chain.tip.height.value() + 1);
        support::mine_slate(chain, &s3, height);
        chain.tip.height = height;
    });
    posting.harness.block_on(posting.wallet.refresh()).unwrap();

    let after = seen(&posting, &change);
    assert_eq!(after.change, Some(lepic_store::OutputStatus::Unspent));
    assert_change_counted(&after, amount, Amount::ZERO);
    assert_eq!(posting.cancelled_reason(), None);
}

/// A send the user cancelled keeps no reason when another wallet spends the inputs the cancel
/// freed: the cancel ended it, not the spend.
#[test]
fn state_cancelled_whose_freed_input_another_wallet_spent_later_keeps_no_reason() {
    let posting = Posting::new();
    with_node_rules(&posting, mature_tip());
    posting
        .harness
        .node
        .fail_next("push_transaction", MockFailure::PoolRefused);
    posting.finalize().unwrap_err();
    assert_eq!(posting.cancel().unwrap(), CancelOutcome::Cancelled);

    spend_inputs_elsewhere(&posting);
    refresh_over(&posting, 3);

    assert_eq!(posting.state(), TxState::Cancelled);
    assert_eq!(posting.cancelled_reason(), None);
}

impl Posting {
    fn cancel(&self) -> Result<CancelOutcome, WalletError> {
        self.harness.block_on(self.wallet.cancel(self.tx_id))
    }

    fn recover(&self) -> Result<RecoverOutcome, lepic_wallet::self_send::SelfSendError> {
        self.harness.block_on(self.wallet.recover(self.tx_id))
    }

    /// Why the details of the send say it was cancelled.
    fn cancelled_reason(&self) -> Option<CancelledReason> {
        self.harness
            .block_on(self.wallet.transaction_details(self.tx_id))
            .unwrap()
            .cancelled_reason
    }

    /// Whether the details of the send say a cancel refuses it.
    fn needs_spend_back(&self) -> bool {
        self.harness
            .block_on(self.wallet.transaction_details(self.tx_id))
            .unwrap()
            .needs_spend_back
    }
}

/// A posted send the node's pool dropped: the chain may still mine it, so a cancel is refused
/// with the typed answer that names the spend back, and the spend back starts.
#[test]
fn r5_cancel_of_a_posted_send_nobody_else_ended_needs_its_spend_back() {
    let posting = Posting::new();
    with_node_rules(&posting, mature_tip());
    posting.finalize().unwrap();
    posting
        .harness
        .node
        .update_chain(|chain| chain.pool.clear());
    posting.harness.pass_stem_window();
    let change = change_of(&posting);
    let before = seen(&posting, &change);

    let error = posting.cancel().unwrap_err();

    assert!(
        matches!(error, WalletError::NeedsSpendBack(id) if id == posting.tx_id),
        "{error:?}"
    );
    assert_eq!(seen(&posting, &change), before);
    match posting.recover().unwrap() {
        RecoverOutcome::Recovering(recovery) => {
            assert_eq!(recovery.state, lepic_store::RecoveryState::Posted);
        }
        other => panic!("{other:?}"),
    }
    let after = seen(&posting, &change);
    assert_eq!(after.state, TxState::Posted);
    assert_eq!(after.pushes, before.pushes + 1);
}

/// A posted send whose input another wallet on the phrase spent: cancel asks the chain first,
/// closes the send and says why, with no push.
#[test]
fn r5_cancel_of_a_posted_send_whose_input_another_wallet_spent_closes_it() {
    let posting = Posting::new();
    with_node_rules(&posting, mature_tip());
    posting.finalize().unwrap();
    let change = change_of(&posting);
    spend_inputs_elsewhere(&posting);
    let pushes = seen(&posting, &change).pushes;

    assert_eq!(posting.cancel().unwrap(), CancelOutcome::SpentElsewhere);

    assert_cancelled(&seen(&posting, &change), pushes);
    assert_eq!(
        posting.cancelled_reason(),
        Some(CancelledReason::SpentElsewhere)
    );
}

/// The spend back of a posted send whose input another wallet spent closes it the same way,
/// building and pushing nothing.
#[test]
fn r5_recover_of_a_posted_send_whose_input_another_wallet_spent_closes_it() {
    let posting = Posting::new();
    with_node_rules(&posting, mature_tip());
    posting.finalize().unwrap();
    let change = change_of(&posting);
    spend_inputs_elsewhere(&posting);
    let pushes = seen(&posting, &change).pushes;

    assert_eq!(posting.recover().unwrap(), RecoverOutcome::SpentElsewhere);

    assert_cancelled(&seen(&posting, &change), pushes);
    assert_eq!(
        posting.cancelled_reason(),
        Some(CancelledReason::SpentElsewhere)
    );
}

/// A sent payment, waiting for its receiver, whose input another wallet spent: nobody can
/// complete it, and the cancel says it was spent elsewhere.
#[test]
fn r5_cancel_of_a_sent_payment_whose_input_another_wallet_spent_closes_it() {
    let posting = Posting::new();
    with_node_rules(&posting, mature_tip());
    assert_eq!(posting.state(), TxState::Sent);
    let change = change_of(&posting);
    spend_inputs_elsewhere(&posting);
    let pushes = seen(&posting, &change).pushes;

    assert_eq!(posting.cancel().unwrap(), CancelOutcome::SpentElsewhere);

    assert_cancelled(&seen(&posting, &change), pushes);
    assert_eq!(
        posting.cancelled_reason(),
        Some(CancelledReason::SpentElsewhere)
    );
}

/// A finalized send the node did not take, whose kernel a block holds after all: the cancel is
/// refused with the typed on-chain answer, and the send is confirmed.
#[test]
fn r5_cancel_of_a_finalized_send_whose_kernel_is_on_chain_confirms_it() {
    let posting = Posting::new();
    posting
        .harness
        .node
        .fail_next("push_transaction", MockFailure::Unreachable);
    posting.finalize().unwrap_err();
    assert_eq!(posting.state(), TxState::Finalized);
    let change = change_of(&posting);
    let finalized = posting.stored_s3();
    let mined_at = Height::new(TIP + 1);
    posting.harness.node.update_chain(|chain| {
        support::mine_slate(chain, &finalized, mined_at);
        chain.tip.height = mined_at;
    });
    let pushes = seen(&posting, &change).pushes;

    let error = posting.cancel().unwrap_err();

    assert!(
        matches!(error, WalletError::OnChain(id) if id == posting.tx_id),
        "{error:?}"
    );
    let after = seen(&posting, &change);
    assert_eq!(after.state, TxState::Confirmed);
    assert_eq!(after.pushes, pushes);
    assert!(posting.recover().is_err());
    assert_eq!(seen(&posting, &change).pushes, pushes);
}

/// A cancel answered on chain settles the send's change as a re-post does: read from the node,
/// it is unspent; with the read failing, it counts as awaiting confirmation. Either way the
/// stored balance holds it.
#[test]
fn a_cancel_answered_on_chain_keeps_the_change_in_the_balance() {
    for unread in [false, true] {
        let posting = Posting::new();
        posting
            .harness
            .node
            .fail_next("push_transaction", MockFailure::Unreachable);
        posting.finalize().unwrap_err();
        let change = change_of(&posting);
        let amount = amount_of(&posting, &change);
        let finalized = posting.stored_s3();
        let mined_at = Height::new(TIP + 1);
        mine_send(&posting, &finalized, mined_at);
        let inputs = if unread {
            fail_reads_of(&posting, &change);
            locked_amount(&posting)
        } else {
            Amount::ZERO
        };

        let error = posting.cancel().unwrap_err();

        assert!(
            matches!(error, WalletError::OnChain(id) if id == posting.tx_id),
            "{error:?}"
        );
        let after = seen(&posting, &change);
        let status = if unread {
            lepic_store::OutputStatus::Unconfirmed
        } else {
            lepic_store::OutputStatus::Unspent
        };
        assert_eq!(after.change, Some(status), "unread: {unread}");
        assert_change_counted(&after, amount, inputs);
    }
}

/// A finalized send whose kernel a block holds, asked about while the node's tip is below the
/// last refresh: the node is not trusted to confirm, so the cancel fails with the typed answer,
/// nothing is cancelled or confirmed, and a refresh decides once the node catches up.
#[test]
fn r5_cancel_while_the_node_is_behind_the_last_refresh_decides_nothing() {
    let posting = Posting::new();
    posting
        .harness
        .node
        .fail_next("push_transaction", MockFailure::PoolRefused);
    posting.finalize().unwrap_err();
    let change = change_of(&posting);
    let finalized = posting.stored_s3();
    let mined_at = Height::new(TIP + 1);
    posting.harness.node.update_chain(|chain| {
        support::mine_slate(chain, &finalized, mined_at);
        chain.tip.height = mined_at;
    });
    let refreshed = Height::new(TIP + 5);
    posting
        .store
        .write(|repos| {
            repos.put_setting(
                "refresh.last_confirmed_height",
                &refreshed.value().to_string(),
            )
        })
        .unwrap();
    let before = seen(&posting, &change);

    let error = posting.cancel().unwrap_err();

    assert!(
        matches!(
            error,
            WalletError::Implausible(ImplausibleNodeData::TipChanged { first, second })
                if first == refreshed && second == mined_at
        ),
        "{error:?}"
    );
    assert!(posting.recover().is_err());
    let after = seen(&posting, &change);
    assert_eq!(after, before);
    assert_eq!(after.state, TxState::Finalized);
}

/// A finalized send whose push the node left unanswered, past the stem window and no longer
/// held by the pool.
fn finalized_after_an_unanswered_push() -> Posting {
    let posting = Posting::new();
    with_node_rules(&posting, mature_tip());
    posting
        .harness
        .node
        .fail_next("push_transaction", MockFailure::Unreachable);
    posting.finalize().unwrap_err();
    assert_eq!(posting.state(), TxState::Finalized);
    assert_eq!(posting.last_outcome(), NodeOutcome::Unreachable);
    posting.harness.pass_stem_window();
    posting
}

/// R5: a finalized send whose push went unanswered left the wallet, as a posted one did: the
/// node or one it relayed to may still hold it. A cancel is refused with the typed answer that
/// names the spend back and changes nothing, and the spend back is pushed.
#[test]
fn r5_cancel_of_a_finalized_send_after_an_unanswered_push_needs_its_spend_back() {
    let posting = finalized_after_an_unanswered_push();
    let change = change_of(&posting);
    let before = seen(&posting, &change);
    assert!(posting.needs_spend_back());

    let error = posting.cancel().unwrap_err();

    assert!(
        matches!(error, WalletError::NeedsSpendBack(id) if id == posting.tx_id),
        "{error:?}"
    );
    assert_eq!(seen(&posting, &change), before);
    match posting.recover().unwrap() {
        RecoverOutcome::Recovering(recovery) => {
            assert_eq!(recovery.state, lepic_store::RecoveryState::Posted);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(seen(&posting, &change).pushes, before.pushes + 1);
}

/// R5: a finalized send the node refused at its push never left the wallet: the cancel ends
/// it, with no push.
#[test]
fn r5_cancel_of_a_finalized_send_the_node_refused_cancels_it() {
    let posting = Posting::new();
    with_node_rules(&posting, mature_tip());
    posting
        .harness
        .node
        .fail_next("push_transaction", MockFailure::PoolRefused);
    posting.finalize().unwrap_err();
    assert_eq!(posting.last_outcome(), NodeOutcome::Refused);
    let change = change_of(&posting);
    let pushes = seen(&posting, &change).pushes;
    assert!(!posting.needs_spend_back());

    assert_eq!(posting.cancel().unwrap(), CancelOutcome::Cancelled);

    let after = seen(&posting, &change);
    assert_eq!(after.state, TxState::Cancelled);
    assert_eq!(after.pushes, pushes);
}

impl Posting {
    fn refreshed(&self) -> lepic_wallet::refresh::RefreshSummary {
        match self.harness.block_on(self.wallet.refresh()).unwrap() {
            lepic_wallet::refresh::RefreshOutcome::Refreshed(summary) => summary,
            other @ lepic_wallet::refresh::RefreshOutcome::NodeBehind { .. } => panic!("{other:?}"),
        }
    }
}

/// R11: a kernel lookup the node fails for one payment leaves that payment for the next
/// refresh. The send is mined and another wallet spent its change, so only the kernel can
/// decide it. The refresh completes, says it was partial, and the next one confirms the send.
#[test]
fn r11_a_failed_kernel_lookup_leaves_its_payment_for_the_next_refresh() {
    let posting = Posting::new();
    with_node_rules(&posting, mature_tip());
    posting.finalize().unwrap();
    let change = change_of(&posting);
    posting.harness.node.mine_block().unwrap();
    posting.harness.node.update_chain(|chain| {
        for output in &mut chain.outputs {
            if output.commitment == change.commitment {
                output.spent = true;
            }
        }
        chain.mine_block();
    });
    posting
        .harness
        .node
        .fail_next("get_kernel", MockFailure::HttpStatus(500));
    let pushes = seen(&posting, &change).pushes;

    let partial = posting.refreshed();

    assert_eq!(partial.skipped_payments, 1);
    assert!(partial.is_partial());
    assert_eq!(posting.state(), TxState::Posted);

    let full = posting.refreshed();

    assert_eq!(full.skipped_payments, 0);
    assert!(!full.is_partial());
    let observed = seen(&posting, &change);
    assert_eq!(observed.state, TxState::Confirmed, "{observed:#?}");
    assert_eq!(
        observed.change,
        Some(lepic_store::OutputStatus::Spent),
        "{observed:#?}"
    );
    assert_eq!(observed.balance.total, Amount::new(0), "{observed:#?}");
    assert_eq!(
        observed.balance.awaiting_confirmation,
        Amount::new(0),
        "{observed:#?}"
    );
    assert_eq!(observed.pushes, pushes, "{observed:#?}");
}

/// Blocks after an accepted push before a posted send the pool no longer holds is pushed
/// again (`POSTED_RECHECK_BLOCKS`).
const POSTED_RECHECK: u64 = 10;

/// R12: a node that never answers the pool read still has a due re-post pushed, and the
/// refreshes complete; the next block mines it. A user cancel, which needs the pool, is refused with the typed answer
/// and changes nothing.
#[test]
fn r12_an_unread_pool_holds_no_repost_and_refuses_a_cancel() {
    let posting = Posting::new();
    with_node_rules(&posting, mature_tip());
    posting.finalize().unwrap();
    posting
        .harness
        .node
        .update_chain(|chain| chain.pool.clear());
    posting
        .harness
        .node
        .fail_every("get_unconfirmed_transactions", MockFailure::Unreachable);
    let change = change_of(&posting);
    let before = seen(&posting, &change);

    let error = posting.cancel().unwrap_err();

    assert!(
        matches!(
            error,
            WalletError::PoolUnread { tx_id, error: NodeError::Connect(_) }
                if tx_id == posting.tx_id
        ),
        "{error:?}"
    );
    assert_eq!(seen(&posting, &change), before);

    refresh_over(&posting, POSTED_RECHECK + 2);

    let after = seen(&posting, &change);
    assert_eq!(after.pushes, before.pushes + 1, "{after:#?}");
    assert_eq!(
        after.state,
        TxState::Confirmed,
        "the re-post was mined: {after:#?}"
    );
}

/// Moves the node's tip to `height` and refreshes twice, the first holding a jump of the tip as
/// pending; returns how many payments the two refreshes expired.
fn expired_at(posting: &Posting, height: Height) -> u64 {
    posting
        .harness
        .node
        .update_chain(|chain| chain.tip.height = height);
    (0..2)
        .map(|_| posting.refreshed().expired_transactions)
        .sum()
}

/// The TTL of the sends the R4 tests let expire.
const R4_TTL: u64 = 60;

/// R4: an open send the node does not hold ends at its TTL cutoff, its inputs spendable again,
/// whatever state it stopped in. Its kernel stays watched, so a block that mines it after all
/// confirms it.
fn expires_at_its_cutoff_and_a_later_block_restores_it(posting: &Posting, open: TxState) {
    assert_eq!(posting.state(), open);
    let s3 = posting.stored_s3();
    let cutoff = s3.ttl_cutoff_height().unwrap();

    assert_eq!(expired_at(posting, Height::new(cutoff.value() - 1)), 0);
    assert_eq!(posting.state(), open);

    // A push just before the cutoff may sit in the node's unlisted stempool for a while.
    posting.harness.pass_stem_window();
    assert_eq!(expired_at(posting, cutoff), 1);
    assert_eq!(posting.state(), TxState::Expired);
    let balance = posting.wallet.balance(ACCOUNT).unwrap();
    assert_eq!(balance.locked, Amount::ZERO, "{balance:?}");
    assert_eq!(balance.total, Amount::new(FUNDING), "{balance:?}");

    let mined_at = Height::new(cutoff.value() + 1);
    posting.harness.node.update_chain(|chain| {
        support::mine_slate(chain, &s3, mined_at);
        for output in &mut chain.outputs {
            if s3
                .inputs()
                .iter()
                .any(|input| input.commitment == output.commitment)
            {
                output.spent = true;
            }
        }
    });
    expired_at(posting, Height::new(cutoff.value() + 2));
    assert_eq!(posting.state(), TxState::Confirmed);
    let balance = posting.wallet.balance(ACCOUNT).unwrap();
    assert!(balance.total < Amount::new(FUNDING), "{balance:?}");
}

#[test]
fn r4_a_posted_send_the_pool_dropped_expires_at_its_cutoff() {
    let posting = Posting::with_ttl(Some(R4_TTL));
    posting.finalize().unwrap();
    posting
        .harness
        .node
        .update_chain(|chain| chain.pool.clear());
    posting
        .harness
        .node
        .fail_every("push_transaction", MockFailure::Unreachable);

    expires_at_its_cutoff_and_a_later_block_restores_it(&posting, TxState::Posted);
}

#[test]
fn r4_a_finalized_send_the_node_never_took_expires_at_its_cutoff() {
    let posting = Posting::with_ttl(Some(R4_TTL));
    posting
        .harness
        .node
        .fail_every("push_transaction", MockFailure::Unreachable);
    posting.finalize().unwrap_err();

    expires_at_its_cutoff_and_a_later_block_restores_it(&posting, TxState::Finalized);
}

/// A node that relays pushes by stem, as a real one does: it holds them in a stempool it does
/// not list until it fluffs them or mines them.
fn with_stempool(posting: &Posting) {
    with_node_rules(posting, mature_tip());
    posting
        .harness
        .node
        .update_chain(|chain| chain.stem_pushes = true);
}

fn assert_in_pool(posting: &Posting) {
    let error = posting.cancel().unwrap_err();
    assert!(
        matches!(error, WalletError::InPool(id) if id == posting.tx_id),
        "{error:?}"
    );
}

/// R6: a send the node holds in its stempool is in no list the wallet can read. Within the stem
/// window a cancel counts it as in the pool; once fluffed the pool lists it; a block confirms it.
#[test]
fn r6_a_cancel_within_the_stem_window_counts_the_send_as_in_the_pool() {
    let posting = Posting::new();
    with_stempool(&posting);
    posting.finalize().unwrap();
    assert_eq!(posting.state(), TxState::Posted);

    assert_in_pool(&posting);

    posting.harness.pass_stem_window();
    posting
        .harness
        .node
        .update_chain(lepic_node::mock::ChainState::fluff_stempool);
    assert_in_pool(&posting);

    refresh_over(&posting, 1);
    assert_eq!(posting.state(), TxState::Confirmed);
}

/// R6: the stem window ends. A stem push the node dropped holds a cancel for 5 minutes, then the
/// cancel names the spend back.
#[test]
fn r6_a_stem_push_the_node_dropped_needs_its_spend_back_after_the_window() {
    let posting = Posting::new();
    with_stempool(&posting);
    posting.finalize().unwrap();
    posting
        .harness
        .node
        .update_chain(|chain| chain.stempool.clear());

    assert_in_pool(&posting);

    posting.harness.pass_stem_window();
    let error = posting.cancel().unwrap_err();
    assert!(
        matches!(error, WalletError::NeedsSpendBack(id) if id == posting.tx_id),
        "{error:?}"
    );
}

/// R6: the node took the push and the connection dropped before its answer. The push counts as
/// no answer, the send stays finalized and is held, and the next block confirms it.
#[test]
fn r6_a_push_taken_before_the_connection_dropped_is_held_until_mined() {
    let posting = Posting::new();
    with_stempool(&posting);
    posting
        .harness
        .node
        .fail_next("push_transaction", MockFailure::TakenThenDropped);

    posting.finalize().unwrap_err();

    assert_eq!(posting.last_outcome(), NodeOutcome::Unreachable);
    assert_eq!(posting.state(), TxState::Finalized);
    assert_in_pool(&posting);
    posting.harness.block_on(posting.wallet.refresh()).unwrap();
    assert_eq!(posting.state(), TxState::Finalized);

    refresh_over(&posting, 1);
    assert_eq!(posting.state(), TxState::Confirmed);
}

/// R7 with R6: a full pool is no answer. The send stays finalized and a later refresh posts it.
#[test]
fn r6_a_full_pool_is_no_answer_and_a_later_refresh_posts_the_send() {
    let posting = Posting::new();
    with_node_rules(&posting, mature_tip());
    posting
        .harness
        .node
        .fail_next("push_transaction", MockFailure::OverCapacity);

    posting.finalize().unwrap_err();

    assert_eq!(posting.last_outcome(), NodeOutcome::Unreachable);
    assert_eq!(posting.state(), TxState::Finalized);
    for _ in 0..POSTED_RECHECK {
        refresh_over(&posting, 1);
        if posting.state() != TxState::Finalized {
            break;
        }
    }
    assert_eq!(posting.state(), TxState::Posted);
    assert_eq!(posting.last_outcome(), NodeOutcome::Accepted);
}

impl Posting {
    /// A scan from genesis, with or without `delete_unconfirmed`, and its report.
    fn full_scan(&self, delete_unconfirmed: bool) -> ScanReport {
        let options = ScanOptions {
            delete_unconfirmed,
            ..ScanOptions::restore(Network::Floonet)
        };
        let (_, report) = self
            .harness
            .block_on(self.wallet.scan_with_report(options, &ScanCancel::new()))
            .unwrap();
        report.expect("a full scan reports")
    }

    /// The report's one conflict, the posting's send.
    fn only_conflict(&self, report: &ScanReport) -> ScanConflict {
        assert!(report.decided, "{report:#?}");
        let [conflict] = report.conflicts.as_slice() else {
            panic!("one conflict expected: {report:#?}");
        };
        assert_eq!(conflict.tx_id, self.tx_id, "{report:#?}");
        *conflict
    }
}

/// The ledger entries of spends the wallet did not build: outgoing, with no slate.
fn spends_from_elsewhere(posting: &Posting) -> usize {
    posting
        .store
        .read(|repos| repos.transactions(ACCOUNT))
        .unwrap()
        .iter()
        .filter(|stored| {
            stored.entry.direction == TxDirection::Outgoing && stored.entry.slate_id.is_none()
        })
        .count()
}

/// Phantom case 1 up to the moment the app opens again: the send mined while the app was
/// closed, its change spent by another wallet on the phrase in a later block.
fn mined_send_with_change_spent_elsewhere() -> (Posting, OutputIdentifier) {
    let posting = Posting::new();
    with_node_rules(&posting, mature_tip());
    posting.finalize().unwrap();
    let change = change_of(&posting);
    posting.harness.node.mine_block().unwrap();
    posting.harness.node.update_chain(|chain| {
        for output in &mut chain.outputs {
            if output.commitment == change.commitment {
                output.spent = true;
            }
        }
        chain.mine_block();
    });
    posting.harness.node.expect_invalid_pushes();
    (posting, change)
}

/// R8: phantom case 1 ends after one plain full scan, with no refresh before it: the send is
/// confirmed by its kernel, its change spent, nothing counted and nothing listed.
#[test]
fn r8_a_plain_full_scan_alone_ends_phantom_case_1() {
    let (posting, change) = mined_send_with_change_spent_elsewhere();
    let pushes = seen(&posting, &change).pushes;

    let report = posting.full_scan(false);

    let observed = seen(&posting, &change);
    assert!(report.decided, "{report:#?}");
    assert_eq!(report.conflicts, [], "{report:#?}");
    assert_eq!(
        report.on_chain,
        [OnChainTotal {
            account: ACCOUNT,
            amount: Amount::ZERO
        }]
    );
    assert_eq!(observed.state, TxState::Confirmed, "{observed:#?}");
    assert_eq!(
        observed.change,
        Some(lepic_store::OutputStatus::Spent),
        "{observed:#?}"
    );
    assert_eq!(observed.balance.total, Amount::ZERO, "{observed:#?}");
    assert_eq!(observed.balance.locked, Amount::ZERO, "{observed:#?}");
    assert_eq!(observed.pushes, pushes, "{observed:#?}");
}

/// R8: phantom case 2 ends after one plain full scan: the open send whose input another wallet
/// spent is closed by the chain's decision, which is no cancel by the scan.
#[test]
fn r8_a_plain_full_scan_alone_ends_phantom_case_2() {
    let posting = Posting::new();
    with_node_rules(&posting, mature_tip());
    let change = change_of(&posting);
    posting.harness.node.update_chain(|chain| {
        for output in &mut chain.outputs {
            output.spent = true;
        }
        chain.mine_block();
    });
    posting.harness.node.expect_invalid_pushes();

    let report = posting.full_scan(false);

    let observed = seen(&posting, &change);
    assert!(report.decided, "{report:#?}");
    assert_eq!(report.conflicts, [], "{report:#?}");
    assert_cancelled(&observed, 0);
}

/// R8: a posted send the pool dropped, its inputs unspent. A plain full scan lists it open; a
/// scan with `delete_unconfirmed` pushes its spend back, as cancel names it.
#[test]
fn r8_a_posted_send_the_pool_dropped_is_listed_or_spent_back() {
    let posting = Posting::new();
    with_node_rules(&posting, mature_tip());
    posting.finalize().unwrap();
    posting
        .harness
        .node
        .update_chain(|chain| chain.pool.clear());
    posting.harness.pass_stem_window();
    let change = change_of(&posting);
    let pushes = seen(&posting, &change).pushes;

    let listed = posting.only_conflict(&posting.full_scan(false));
    assert_eq!(listed.state, TxState::Posted);
    assert_eq!(listed.action, ConflictAction::Listed);
    assert_eq!(listed.locked, Amount::new(FUNDING));
    assert_eq!(seen(&posting, &change).pushes, pushes);

    let ended = posting.only_conflict(&posting.full_scan(true));
    assert_eq!(ended.state, TxState::Posted);
    assert_eq!(
        ended.action,
        ConflictAction::SpendingBack(lepic_store::RecoveryState::Posted)
    );
    assert_eq!(posting.state(), TxState::Posted);
    assert_eq!(seen(&posting, &change).pushes, pushes + 1);
}

/// R8: a finalized send whose push went unanswered is spent back by a scan with
/// `delete_unconfirmed`, as a posted one is.
#[test]
fn r8_a_finalized_send_pushed_unanswered_is_spent_back() {
    let posting = finalized_after_an_unanswered_push();
    let change = change_of(&posting);
    let pushes = seen(&posting, &change).pushes;

    let ended = posting.only_conflict(&posting.full_scan(true));

    assert_eq!(ended.state, TxState::Finalized);
    assert_eq!(
        ended.action,
        ConflictAction::SpendingBack(lepic_store::RecoveryState::Posted)
    );
    assert_eq!(seen(&posting, &change).pushes, pushes + 1);
}

/// R8: an unanswered send is cancelled by a scan with `delete_unconfirmed`, and only listed
/// by a plain one.
#[test]
fn r8_an_unanswered_send_is_cancelled_only_under_delete_unconfirmed() {
    let posting = Posting::new();
    with_node_rules(&posting, mature_tip());
    let change = change_of(&posting);

    let listed = posting.only_conflict(&posting.full_scan(false));
    assert_eq!(listed.state, TxState::Sent);
    assert_eq!(listed.action, ConflictAction::Listed);
    assert_eq!(posting.state(), TxState::Sent);

    let ended = posting.only_conflict(&posting.full_scan(true));
    assert_eq!(ended.state, TxState::Sent);
    assert_eq!(
        ended.action,
        ConflictAction::Cancelled(CancelOutcome::Cancelled)
    );
    let observed = seen(&posting, &change);
    assert_eq!(observed.state, TxState::Cancelled);
    assert_ne!(
        observed.change,
        Some(lepic_store::OutputStatus::Unconfirmed),
        "{observed:#?}"
    );
    assert_eq!(observed.balance.locked, Amount::ZERO, "{observed:#?}");
    assert_eq!(
        observed.balance.total,
        Amount::new(FUNDING),
        "{observed:#?}"
    );
}

/// R8: a posted send the pool holds is left open by a scan with `delete_unconfirmed`, and
/// listed with the reason.
#[test]
fn r8_a_pooled_send_is_kept_and_listed() {
    let posting = Posting::new();
    with_node_rules(&posting, mature_tip());
    posting.finalize().unwrap();

    let kept = posting.only_conflict(&posting.full_scan(true));

    assert_eq!(kept.state, TxState::Posted);
    assert_eq!(kept.action, ConflictAction::Kept(KeptOpen::InPool));
    assert_eq!(posting.state(), TxState::Posted);
}

/// R8: phantom case 1 under `scan --delete-unconfirmed` and then `scan --start-height 0
/// --delete-unconfirmed`: the other wallet's spend of the change is recorded once.
#[test]
fn r8_two_repair_scans_record_the_spend_from_elsewhere_once() {
    let (posting, change) = mined_send_with_change_spent_elsewhere();
    let repair = ScanOptions {
        delete_unconfirmed: true,
        ..ScanOptions::update(Network::Floonet)
    };
    posting
        .harness
        .block_on(posting.wallet.scan(repair, &ScanCancel::new()))
        .unwrap();
    let after_first = spends_from_elsewhere(&posting);

    let report = posting.full_scan(true);

    assert_eq!(report.conflicts, [], "{report:#?}");
    assert_eq!(after_first, 1);
    assert_eq!(spends_from_elsewhere(&posting), 1);
    let observed = seen(&posting, &change);
    assert_eq!(observed.state, TxState::Confirmed, "{observed:#?}");
    assert_eq!(observed.balance.total, Amount::ZERO, "{observed:#?}");
}
