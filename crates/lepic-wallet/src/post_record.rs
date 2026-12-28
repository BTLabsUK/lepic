// SPDX-License-Identifier: Apache-2.0
//! The record of every push of a transaction to the node, and what a refresh reads of it there.
//! A push is made by a finalize, once, and by the host ([`Wallet::post`]); a refresh makes none.

use std::sync::Arc;

use jiff::Timestamp;
use lepic_node::{NodeApi, NodeError, NodeRejection, RejectionClass};
use lepic_primitives::amount::{Fee, Height};
use lepic_primitives::error_chain::ErrorChain;
use lepic_store::{
    MAX_NODE_ERROR_LEN, NodeOutcome, NodePost, Repositories, StoreError, TxDirection, TxId,
    TxState, WalletStore,
};
use tracing::{debug, info, warn};

use crate::cancel::pool_kernels;
use crate::chain;
use crate::error::WalletError;
use crate::finalize::{FinalizeError, FinalizedSlate, postable};
use crate::lifecycle::Session;
use crate::ports::{SecretVault, StoreOpener};
use crate::recover::{recovering, set_recovery_held};
use crate::refresh::{RefreshError, Skips, open_transactions};
use crate::state::apply_transition;

use crate::wallet::Wallet;

/// The stored text of a push the node had accepted, or never answered, once the node is seen not
/// to hold the transaction. It marks the record ([`PostAnswer::Dropped`]), so it never changes.
const DROPPED: &str = "the node does not hold the transaction";

/// Seconds after a push during which the node may hold the transaction in its stempool, which
/// `get_unconfirmed_transactions` does not list. Epic node 4.1.2 fluffs a stem transaction
/// within about 3.5 minutes.
pub(crate) const STEM_WINDOW_SECONDS: i64 = 300;

/// Blocks after a push past which the node no longer holds the transaction in its stempool, as
/// [`STEM_WINDOW_SECONDS`] is about five blocks. The chain bounds the window when the clock does
/// not move, as on a phone whose clock is wrong.
pub(crate) const STEM_WINDOW_BLOCKS: u64 = 10;

/// Whether the node may hold `tx_id` in its stempool, unlisted, at `now` with the chain at
/// `height`: its last push, which the node did not refuse, is less than [`STEM_WINDOW_SECONDS`]
/// old and less than [`STEM_WINDOW_BLOCKS`] below `height`. A push left without an answer
/// counts, since the node may have taken it before the connection dropped. A push made after
/// `now` was read counts too, but not one dated further ahead than the window, so a clock set
/// back holds nothing for ever.
pub(crate) fn in_stem_window(
    repos: &dyn Repositories,
    tx_id: TxId,
    now: Timestamp,
    height: Height,
) -> Result<bool, StoreError> {
    let held = repos.node_post(tx_id)?.is_some_and(|post| {
        let age = now.as_second().saturating_sub(post.last_at.as_second());
        let blocks = height.value().saturating_sub(post.last_height.value());
        post.last_outcome != NodeOutcome::Refused
            && age.saturating_abs() < STEM_WINDOW_SECONDS
            && blocks < STEM_WINDOW_BLOCKS
    });
    if held {
        info!(tx_id = %tx_id, "transaction within the stem window");
    }
    Ok(held)
}

/// One push the node answered, as [`record_push`] stores it.
#[derive(Debug, Clone)]
pub(crate) struct PushRecord {
    pub tx_id: TxId,
    pub outcome: NodeOutcome,
    /// The text of a failed push, already cut by [`stored_error`].
    pub error: Option<String>,
    /// The tip the push was made at.
    pub height: Height,
}

/// The text of `error` as the record keeps it, with the node's own text of a rejection: cut at
/// a character boundary to at most [`MAX_NODE_ERROR_LEN`] bytes.
pub(crate) fn stored_error(error: &NodeError) -> String {
    let mut text = ErrorChain(error).to_string();
    if let NodeError::Rejected {
        rejection: NodeRejection {
            message: Some(message),
            ..
        },
        ..
    } = error
    {
        text.push_str(": ");
        text.push_str(message);
    }
    let end = text.floor_char_boundary(MAX_NODE_ERROR_LEN);
    text.truncate(end);
    text
}

/// Stamps the record of `tx_id` with a push about to go out at `height`, made at `at`, before
/// the node answers, and returns the record as it was before. Until [`record_push`] stores the
/// answer, the stamp reads as a push without an answer, which holds the transaction in the
/// stem window ([`in_stem_window`]): a stop between the node taking a push and the wallet
/// storing its answer leaves no unrecorded push behind. The push is counted; the flags of the
/// earlier answers are kept.
pub(crate) fn stamp_push(
    repos: &mut dyn Repositories,
    tx_id: TxId,
    height: Height,
    at: Timestamp,
) -> Result<Option<NodePost>, StoreError> {
    let previous = repos.node_post(tx_id)?;
    let stamp = match &previous {
        Some(previous) => NodePost {
            attempts: previous.attempts.saturating_add(1),
            last_at: at,
            last_height: height,
            last_outcome: NodeOutcome::Unreachable,
            last_error: None,
            ..previous.clone()
        },
        None => NodePost {
            tx_id,
            attempts: 1,
            last_at: at,
            last_height: height,
            last_outcome: NodeOutcome::Unreachable,
            last_error: None,
            accepted_once: false,
            unreachable_once: false,
        },
    };
    repos.put_node_post(&stamp)?;
    Ok(previous)
}

/// Stores the answer to `push`, made at `at`, over its stamp ([`stamp_push`]), from the record
/// `previous` as it was before the stamp. An accepted push keeps the text of the last failed
/// one. When `previous` is itself a stamp, the wallet stopped before that push was answered: the
/// node may have taken it, so it counts as one that found the node unreachable.
pub(crate) fn record_push(
    repos: &mut dyn Repositories,
    push: PushRecord,
    previous: Option<&NodePost>,
    at: Timestamp,
) -> Result<(), StoreError> {
    let failed = push.outcome != NodeOutcome::Accepted;
    let post = match previous {
        Some(previous) => NodePost {
            tx_id: push.tx_id,
            attempts: previous.attempts.saturating_add(1),
            last_at: at,
            last_height: push.height,
            last_outcome: push.outcome,
            last_error: if failed {
                push.error
            } else {
                previous.last_error.clone()
            },
            accepted_once: previous.accepted_once || !failed,
            // A stamp still in place is a push that ended with no known answer.
            unreachable_once: previous.unreachable_once
                || previous.last_outcome == NodeOutcome::Unreachable
                || push.outcome == NodeOutcome::Unreachable,
        },
        None => NodePost {
            tx_id: push.tx_id,
            attempts: 1,
            last_at: at,
            last_height: push.height,
            last_outcome: push.outcome,
            last_error: push.error.filter(|_| failed),
            accepted_once: !failed,
            unreachable_once: push.outcome == NodeOutcome::Unreachable,
        },
    };
    repos.put_node_post(&post)
}

/// Whether a failed push with `outcome` and the stored `text` tells the host something new
/// after the record `previous`: it is the first failure, or its class or text differ.
pub(crate) fn tells_something_new(
    previous: Option<&NodePost>,
    outcome: NodeOutcome,
    text: Option<&str>,
) -> bool {
    previous.is_none_or(|previous| {
        previous.last_outcome != outcome || previous.last_error.as_deref() != text
    })
}

/// Whether the node's pool refused every push in `post`: at least one push, none accepted and
/// none that found the node unreachable. An answer the wallet does not know counts as
/// unreachable, so a proxy's error or a timeout among the pushes keeps this false.
pub(crate) fn refused_every_time(post: &NodePost) -> bool {
    post.attempts > 0
        && !post.accepted_once
        && !post.unreachable_once
        && post.last_outcome == NodeOutcome::Refused
}

/// What the node's latest answer to a push of a transaction says, by class: the one reading of
/// a push record for a host. A pool that already held the transaction counts as
/// [`Self::Accepted`], as the push does ([`crate::finalize::Posted::Accepted`]); the record
/// does not keep it apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostAnswer {
    /// The node took the transaction, or its pool held it already.
    Accepted,
    /// The node refused it and the transaction is confirmed: its chain holds the kernel.
    AlreadyOnChain,
    /// The node refused it and the transaction ended cancelled: inputs of it were spent
    /// elsewhere.
    SpentInputs,
    /// The pool is full.
    OverCapacity,
    /// The node could not read its own chain.
    ChainUnread,
    /// The pool refused the transaction.
    Refused,
    /// No answer from the node itself: a connection, a timeout, a proxy, a Dandelion refusal
    /// or a text the wallet does not know. The node may have the transaction.
    Unreachable,
    /// The transaction was posted, or its push was never answered, and a refresh found it
    /// neither in the node's pool nor on chain. Only another post puts it back on the network.
    Dropped,
}

impl PostAnswer {
    /// The class of the latest push in `post`, of a transaction now in `state`.
    #[must_use]
    pub fn of(post: &NodePost, state: TxState) -> Self {
        match post.last_outcome {
            NodeOutcome::Accepted => Self::Accepted,
            NodeOutcome::Refused => match state {
                TxState::Confirmed => Self::AlreadyOnChain,
                TxState::Cancelled => Self::SpentInputs,
                _ => Self::Refused,
            },
            NodeOutcome::Unreachable if post.last_error.as_deref() == Some(DROPPED) => {
                Self::Dropped
            }
            NodeOutcome::Unreachable => match post.last_error.as_deref().map(RejectionClass::of) {
                Some(RejectionClass::OverCapacity) => Self::OverCapacity,
                Some(RejectionClass::ChainHead) => Self::ChainUnread,
                _ => Self::Unreachable,
            },
        }
    }
}

/// Whether the node has the transaction `tx_id` in `state`, as far as the wallet knows: not while
/// it is `finalized`, and not once a refresh found it dropped or a later post of it failed.
pub(crate) fn node_has(
    repos: &dyn Repositories,
    tx_id: TxId,
    state: TxState,
) -> Result<bool, StoreError> {
    Ok(match state {
        TxState::Finalized => false,
        TxState::Posted => repos
            .node_post(tx_id)?
            .is_none_or(|post| PostAnswer::of(&post, state) == PostAnswer::Accepted),
        _ => true,
    })
}

/// A `finalized` or `posted` transaction whose place at the node a refresh reads.
struct Watched {
    tx_id: TxId,
    finalized: FinalizedSlate,
    state: TxState,
    created_at: Timestamp,
    post: Option<NodePost>,
    /// The node may hold it in its stempool, which its pool does not list.
    in_stem: bool,
}

impl Watched {
    /// Whether the node not holding it is news: it is `posted`, or its last push was never
    /// answered, and no answer of the node says so already.
    fn drop_is_news(&self) -> bool {
        let answer = self
            .post
            .as_ref()
            .map(|post| PostAnswer::of(post, self.state));
        !self.in_stem
            && match answer {
                Some(PostAnswer::Unreachable) => true,
                Some(PostAnswer::Accepted) | None => self.state == TxState::Posted,
                Some(_) => false,
            }
    }

    /// Whether the node holding it is news.
    fn hold_is_news(&self) -> bool {
        self.state != TxState::Posted
            || self
                .post
                .as_ref()
                .is_none_or(|post| post.last_outcome != NodeOutcome::Accepted)
    }

    /// Its record once the node is seen to hold it, or not to. The last push keeps its time and
    /// height; one without a record is dated by the transaction.
    fn seen(&self, held: bool) -> NodePost {
        let post = self.post.clone().unwrap_or(NodePost {
            tx_id: self.tx_id,
            attempts: 0,
            last_at: self.created_at,
            last_height: self.finalized.slate.height(),
            last_outcome: NodeOutcome::Accepted,
            last_error: None,
            accepted_once: true,
            unreachable_once: false,
        });
        if held {
            NodePost {
                last_outcome: NodeOutcome::Accepted,
                last_error: None,
                accepted_once: true,
                ..post
            }
        } else {
            NodePost {
                last_outcome: NodeOutcome::Unreachable,
                last_error: Some(DROPPED.to_owned()),
                ..post
            }
        }
    }
}

/// The transactions this wallet may post whose place at the node can be news.
fn watched(
    repos: &dyn Repositories,
    base_fee: Fee,
    now: Timestamp,
    tip: Height,
) -> Result<Vec<Watched>, RefreshError> {
    let recovered = recovering(repos)?;
    let mut watched = Vec::new();
    for stored in open_transactions(repos)? {
        let state = stored.entry.state;
        if recovered.contains_key(&stored.id)
            || !matches!(state, TxState::Finalized | TxState::Posted)
        {
            continue;
        }
        let finalized = match postable(repos, base_fee, stored.id) {
            Ok((finalized, _)) => finalized,
            Err(FinalizeError::NotPostable { .. }) => continue,
            Err(error) => {
                debug!(tx_id = %stored.id, error = %ErrorChain(&error), "post not read");
                continue;
            }
        };
        let transaction = Watched {
            tx_id: stored.id,
            finalized,
            state,
            created_at: stored.entry.created_at,
            post: repos.node_post(stored.id)?,
            in_stem: in_stem_window(repos, stored.id, now, tip)?,
        };
        if !transaction.in_stem || transaction.hold_is_news() {
            watched.push(transaction);
        }
    }
    Ok(watched)
}

impl<N, S, V> Wallet<N, S, V>
where
    N: NodeApi + 'static,
    S: StoreOpener + 'static,
    V: SecretVault + 'static,
{
    /// The incoming payments the node does not hold although only this wallet can post them:
    /// each `finalized`, and each `posted` one a refresh recorded as [`PostAnswer::Dropped`].
    /// Posting one ([`Wallet::post`]) moves no money out of this wallet. For a host that runs
    /// unattended. A push under way is waited for.
    pub async fn incoming_not_posted(&self) -> Result<Vec<TxId>, WalletError> {
        let session = self.session()?;
        drop(self.posting_turn().await);
        self.blocking(move |_, _| {
            session.store.read(|repos| {
                let mut found = Vec::new();
                for stored in open_transactions(repos)? {
                    let entry = &stored.entry;
                    let dropped = || {
                        let post = repos.node_post(stored.id)?;
                        Ok::<_, StoreError>(post.is_some_and(|post| {
                            PostAnswer::of(&post, entry.state) == PostAnswer::Dropped
                        }))
                    };
                    if entry.direction == TxDirection::Incoming
                        && (entry.state == TxState::Finalized
                            || entry.state == TxState::Posted && dropped()?)
                    {
                        found.push(stored.id);
                    }
                }
                Ok(found)
            })
        })
        .await
    }

    /// Records where the transactions this wallet posts stand at the node, and pushes none.
    /// One the node's pool holds is `posted`, also when the answer to its push was lost. One
    /// that is `posted`, or whose push was never answered, and that neither the pool nor the
    /// chain holds once it left the stem window, is recorded as [`PostAnswer::Dropped`] and told
    /// once by [`crate::Event::NotPosted`]; only the host posts it again ([`Wallet::post`]). A
    /// pool or a kernel the node did not answer for changes nothing, and nothing here fails the
    /// refresh.
    pub(crate) async fn watch_posts(
        &self,
        session: &Arc<Session<S::Store>>,
        tip: Height,
        now: Timestamp,
        skips: &mut Skips,
    ) {
        let read = {
            let session = Arc::clone(session);
            self.blocking(move |_, config| {
                let base_fee = config.network.params().default_base_fee();
                Ok(session
                    .store
                    .read(|repos| watched(repos, base_fee, now, tip)))
            })
            .await
        };
        let watched = match read.map_err(RefreshError::from).and_then(|read| read) {
            Ok(watched) => watched,
            Err(error) => {
                warn!(error = %ErrorChain(&error), "posts not read");
                return;
            }
        };
        if watched.is_empty() {
            return;
        }
        let node = &self.ports().node;
        let pool = match skips.pool(pool_kernels(node).await) {
            Ok(Some(pool)) => pool,
            Ok(None) => return,
            Err(error) => {
                debug!(error = %ErrorChain(&error), "node pool not read");
                return;
            }
        };
        for post in watched {
            let Some(kernel) = post.finalized.slate.kernel() else {
                continue;
            };
            let held = pool.contains(&kernel.excess);
            if !(held && post.hold_is_news() || !held && post.drop_is_news()) {
                continue;
            }
            if !held {
                // Asked after the pool: a transaction that left it for a block is found here.
                let floor = chain::kernel_floor(post.finalized.slate.height(), tip);
                let answer = node
                    .get_kernel(&kernel.excess, Some(floor), None)
                    .await
                    .map_err(RefreshError::from);
                if !matches!(skips.answer([post.tx_id], "kernel", answer), Ok(Some(None))) {
                    continue;
                }
            }
            if let Err(error) = self.post_seen(session, &post, held, now).await {
                warn!(tx_id = %post.tx_id, error = %ErrorChain(&error), "post not recorded");
            }
        }
    }

    /// Stores and tells that the node holds `post`, or no longer does, unless it was pushed or
    /// ended since it was read. A push under way is waited for: its record is not the last word.
    async fn post_seen(
        &self,
        session: &Arc<Session<S::Store>>,
        post: &Watched,
        held: bool,
        now: Timestamp,
    ) -> Result<(), WalletError> {
        let (tx_id, state, before) = (post.tx_id, post.state, post.post.clone());
        let after = post.seen(held);
        let posting = self.posting_turn().await;
        let stored = {
            let session = Arc::clone(session);
            self.blocking(move |_, _| {
                session.store.write(|repos| {
                    let unchanged = repos.node_post(tx_id)? == before
                        && repos.transaction(tx_id)?.map(|entry| entry.state) == Some(state);
                    if !unchanged {
                        return Ok(None);
                    }
                    repos.put_node_post(&after)?;
                    let recovery = set_recovery_held(repos, tx_id, held, now)?;
                    let change = if held {
                        apply_transition(repos, tx_id, TxState::Posted, now)?
                    } else {
                        None
                    };
                    Ok::<_, WalletError>(Some((change, recovery)))
                })
            })
            .await?
        };
        drop(posting);
        let Some((change, recovery)) = stored else {
            debug!(tx_id = %tx_id, "pushed since its post was read");
            return Ok(());
        };
        info!(tx_id = %tx_id, held, "transaction looked up at the node");
        if let Some(change) = change {
            self.emit(change.into());
            self.notify_posted(tx_id, &post.finalized).await;
        }
        if let Some(recovery) = recovery {
            self.emit_recovery(&recovery);
        } else if !held {
            self.raise_not_posted(tx_id, &post.finalized, DROPPED.to_owned());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use lepic_node::RejectionKind;
    use lepic_primitives::amount::Amount;
    use lepic_store::{
        AccountIndex, AccountRecord, CONTEXT_KEY_LEN, MemoryStore, StoreKeys, TransactionEntry,
        TxDirection,
    };

    use super::*;

    #[test]
    fn a_long_node_text_is_cut_at_a_character_boundary() {
        let error = NodeError::Rejected {
            method: "push_transaction",
            rejection: NodeRejection {
                kind: RejectionKind::Internal,
                message: Some("é".repeat(MAX_NODE_ERROR_LEN)),
            },
        };

        let text = stored_error(&error);

        assert!(text.len() <= MAX_NODE_ERROR_LEN);
        assert!(text.len() >= MAX_NODE_ERROR_LEN.saturating_sub(1));
        assert!(text.ends_with('é'));
    }

    #[test]
    fn a_push_made_after_the_time_was_read_is_in_the_stem_window_and_a_far_later_one_is_not() {
        let store = MemoryStore::new(StoreKeys::from_bytes(
            [2; CONTEXT_KEY_LEN],
            [2; CONTEXT_KEY_LEN],
        ));
        let height = Height::new(1);
        let second = |second| Timestamp::from_second(second).unwrap();
        let read = store
            .write(|repos| {
                let tx_id = outgoing(repos)?;
                stamp_push(repos, tx_id, height, second(1_000))?;
                let window = STEM_WINDOW_SECONDS;
                [1_000, 999, 1_000 + window, 1_000 - window]
                    .into_iter()
                    .map(|now| in_stem_window(repos, tx_id, second(now), height))
                    .collect::<Result<Vec<_>, _>>()
            })
            .unwrap();

        assert_eq!(read, [true, true, false, false]);
    }

    /// Stores a finalized send of the default account.
    fn outgoing(repos: &mut dyn Repositories) -> Result<TxId, StoreError> {
        let at = Timestamp::UNIX_EPOCH;
        repos.put_account(&AccountRecord {
            index: AccountIndex(0),
            label: "default".to_owned(),
            next_child: 0,
        })?;
        repos.insert_transaction(&TransactionEntry {
            account: AccountIndex(0),
            direction: TxDirection::Outgoing,
            state: TxState::Finalized,
            slate_id: None,
            transport: None,
            amount_credited: Amount::ZERO,
            amount_debited: Amount::ZERO,
            fee: None,
            created_at: at,
            updated_at: at,
        })
    }

    #[test]
    fn pushes_lost_one_after_the_other_keep_a_later_refusal_from_counting_as_every_one() {
        let store = MemoryStore::new(StoreKeys::from_bytes(
            [2; CONTEXT_KEY_LEN],
            [2; CONTEXT_KEY_LEN],
        ));
        let (at, height) = (Timestamp::UNIX_EPOCH, Height::new(1));
        let post = store
            .write(|repos| {
                let tx_id = outgoing(repos)?;
                stamp_push(repos, tx_id, height, at)?;
                let previous = stamp_push(repos, tx_id, height, at)?;
                let refused = PushRecord {
                    tx_id,
                    height,
                    outcome: NodeOutcome::Refused,
                    error: None,
                };
                record_push(repos, refused, previous.as_ref(), at)?;
                repos.node_post(tx_id)
            })
            .unwrap()
            .unwrap();

        assert_eq!(post.last_outcome, NodeOutcome::Refused);
        assert!(post.unreachable_once);
        assert!(!refused_every_time(&post));
    }
}
