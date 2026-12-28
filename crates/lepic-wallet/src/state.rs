// SPDX-License-Identifier: Apache-2.0
//! The transaction state machine. `docs/compat/states.md` maps these states to the transaction log
//! types and confirmation flag `epic-wallet` stores.
//!
//! ```text
//! Sent ─────┬─> Finalized ─> Posted ─┬─> Confirmed
//! Received ─┘      │                 └─> Cancelled, Expired
//!   │              └─> Confirmed, Cancelled, Expired
//!   └─> Confirmed, Cancelled, Expired
//! ```
//!
//! A transaction that ended unconfirmed while its kernel could still be mined (a released send,
//! a cancel or expiry after the peer could complete it) leaves `cancelled` or `expired` for
//! `confirmed` when the chain mines it after all (`confirm_released`). A confirmed transaction
//! the chain no longer holds, which a reorganisation took off it, leaves `confirmed` for the open
//! state it waits in again (`reopen_confirmed`). Outside these two steps the final states are
//! final.
//!
//! Moving a transaction to the state it is already in succeeds without a change, so a repeated
//! step (a slate delivered twice, a second post) is harmless.
//!
//! The table ignores direction: it allows every step either side could take. Which side may take
//! a step, for example that only an invoice issuer finalizes an incoming transaction, is checked
//! by the stage that takes it.

use jiff::Timestamp;
use lepic_store::{Repositories, StoreError, TransactionEntry, TxId, TxState};
use thiserror::Error;

use crate::error::WalletError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("transaction cannot move from {} to {}", state_name(*from), state_name(*to))]
pub struct InvalidTransition {
    pub from: TxState,
    pub to: TxState,
}

/// A state change that was stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateChange {
    pub tx_id: TxId,
    pub from: TxState,
    pub to: TxState,
}

/// The lowercase name used in logs and errors.
pub const fn state_name(state: TxState) -> &'static str {
    match state {
        TxState::Sent => "sent",
        TxState::Received => "received",
        TxState::Finalized => "finalized",
        TxState::Posted => "posted",
        TxState::Confirmed => "confirmed",
        TxState::Cancelled => "cancelled",
        TxState::Expired => "expired",
    }
}

/// A state no transition leaves.
pub const fn is_final(state: TxState) -> bool {
    matches!(
        state,
        TxState::Confirmed | TxState::Cancelled | TxState::Expired
    )
}

/// Stores a new transaction entry and returns its id. A refresh takes a cutoff only from an
/// entry's slate, so one stored with no slate id never expires: it must be final when stored.
/// The legacy history import, which keeps the old wallet's entries as they were, stores its own.
pub(crate) fn insert_entry(
    repos: &mut dyn Repositories,
    entry: &TransactionEntry,
) -> Result<TxId, StoreError> {
    debug_assert!(
        entry.slate_id.is_some() || is_final(entry.state),
        "entry stored with no slate id in state {}",
        state_name(entry.state)
    );
    repos.insert_transaction(entry)
}

/// Whether a transaction may move from `from` to `to` in one step. Every state may "move" to
/// itself.
pub const fn is_allowed(from: TxState, to: TxState) -> bool {
    use TxState::{Cancelled, Confirmed, Expired, Finalized, Posted, Received, Sent};
    match (from, to) {
        (Sent, Sent)
        | (Received, Received)
        | (Finalized, Finalized)
        | (Posted, Posted)
        | (Confirmed, Confirmed)
        | (Cancelled, Cancelled)
        | (Expired, Expired) => true,
        (Sent | Received, Finalized | Confirmed | Cancelled | Expired)
        // A finalized or posted transaction may still be mined after its TTL, so a payment of
        // this wallet does not expire at it. An invoice issuer's, which it no longer posts from
        // its cutoff, does, and so does a send 60 blocks after a reorganisation took its inputs
        // (ADR 0071). The kernel stays watched.
        | (Finalized, Posted | Confirmed | Cancelled | Expired)
        | (Posted, Confirmed | Cancelled | Expired) => true,
        _ => false,
    }
}

/// Checks a transition without storing anything. `Ok(None)` when `to` is the current state.
pub fn check_transition(
    tx_id: TxId,
    from: TxState,
    to: TxState,
) -> Result<Option<StateChange>, InvalidTransition> {
    if !is_allowed(from, to) {
        return Err(InvalidTransition { from, to });
    }
    Ok((from != to).then_some(StateChange { tx_id, from, to }))
}

/// Moves the stored transaction to `to` and stamps it with `at`. Run it inside the store
/// transaction that stores the effect causing the change, so the two persist together.
/// Returns `Ok(None)`, and writes nothing, when the transaction is already in `to`.
pub fn apply_transition(
    repos: &mut dyn Repositories,
    tx_id: TxId,
    to: TxState,
    at: Timestamp,
) -> Result<Option<StateChange>, WalletError> {
    let mut entry = repos
        .transaction(tx_id)?
        .ok_or(WalletError::UnknownTransaction(tx_id))?;
    let Some(change) = check_transition(tx_id, entry.state, to)? else {
        return Ok(None);
    };
    entry.state = to;
    entry.updated_at = at;
    repos.update_transaction(tx_id, &entry)?;
    Ok(Some(change))
}

/// Moves a watched transaction the chain mined after all from `cancelled` or `expired` to
/// `confirmed`, the one step out of a final state (`docs/compat/states.md`): the chain is the
/// authority, and a kernel on chain means the transaction happened. Only a refresh that found
/// the kernel of a transaction it watches takes this step; every other cancelled or expired
/// transaction stays final. Returns `Ok(None)` when it is already confirmed.
pub(crate) fn confirm_released(
    repos: &mut dyn Repositories,
    tx_id: TxId,
    at: Timestamp,
) -> Result<Option<StateChange>, WalletError> {
    let mut entry = repos
        .transaction(tx_id)?
        .ok_or(WalletError::UnknownTransaction(tx_id))?;
    match entry.state {
        TxState::Confirmed => return Ok(None),
        TxState::Cancelled | TxState::Expired => {}
        from => {
            return Err(InvalidTransition {
                from,
                to: TxState::Confirmed,
            }
            .into());
        }
    }
    let change = StateChange {
        tx_id,
        from: entry.state,
        to: TxState::Confirmed,
    };
    entry.state = TxState::Confirmed;
    entry.updated_at = at;
    repos.update_transaction(tx_id, &entry)?;
    Ok(Some(change))
}

/// Moves a confirmed transaction the chain no longer holds back to `to`, the open state it
/// waits in again: a reorganisation took the block that confirmed it. The one step out of
/// `confirmed` (`docs/compat/states.md`); only a refresh that finds neither its outputs nor its
/// kernel on chain, within [`crate::refresh::CONFIRMATION_RECHECK_BLOCKS`] of its
/// confirmation, takes it. Returns `Ok(None)` when it is not confirmed.
pub(crate) fn reopen_confirmed(
    repos: &mut dyn Repositories,
    tx_id: TxId,
    to: TxState,
    at: Timestamp,
) -> Result<Option<StateChange>, WalletError> {
    let mut entry = repos
        .transaction(tx_id)?
        .ok_or(WalletError::UnknownTransaction(tx_id))?;
    if entry.state != TxState::Confirmed {
        return Ok(None);
    }
    if is_final(to) {
        return Err(InvalidTransition {
            from: entry.state,
            to,
        }
        .into());
    }
    let change = StateChange {
        tx_id,
        from: entry.state,
        to,
    };
    entry.state = to;
    entry.updated_at = at;
    repos.update_transaction(tx_id, &entry)?;
    Ok(Some(change))
}

/// Moves a confirmed block reward the chain no longer holds to `expired`: a reorganisation
/// replaced the block that held it, and its output and kernel fit no other height. The second
/// step out of `confirmed` (`docs/compat/states.md`); only a refresh or scan that finds the
/// reward's kernel gone takes it ([`crate::coinbase::orphan`]). Should the chain return to that
/// block, [`confirm_released`] confirms it again. Returns `Ok(None)` when it is not confirmed.
pub(crate) fn orphan_reward(
    repos: &mut dyn Repositories,
    tx_id: TxId,
    at: Timestamp,
) -> Result<Option<StateChange>, WalletError> {
    let mut entry = repos
        .transaction(tx_id)?
        .ok_or(WalletError::UnknownTransaction(tx_id))?;
    if entry.state != TxState::Confirmed {
        return Ok(None);
    }
    let change = StateChange {
        tx_id,
        from: entry.state,
        to: TxState::Expired,
    };
    entry.state = TxState::Expired;
    entry.updated_at = at;
    repos.update_transaction(tx_id, &entry)?;
    Ok(Some(change))
}

#[cfg(test)]
mod tests {
    use lepic_primitives::amount::Amount;
    use lepic_store::{
        AccountIndex, AccountRecord, CONTEXT_KEY_LEN, MemoryStore, StoreKeys, TransactionEntry,
        TxDirection, WalletStore,
    };

    use super::*;

    fn at() -> Timestamp {
        Timestamp::from_second(1_790_000_000).unwrap()
    }

    fn store_with(state: TxState) -> (MemoryStore, TxId) {
        let store = MemoryStore::new(StoreKeys::from_bytes(
            [2; CONTEXT_KEY_LEN],
            [2; CONTEXT_KEY_LEN],
        ));
        let tx_id = store
            .write(|repos| {
                repos.put_account(&AccountRecord {
                    index: AccountIndex(0),
                    label: "default".to_owned(),
                    next_child: 0,
                })?;
                repos.insert_transaction(&TransactionEntry {
                    account: AccountIndex(0),
                    direction: TxDirection::Outgoing,
                    state,
                    slate_id: None,
                    transport: None,
                    amount_credited: Amount::ZERO,
                    amount_debited: Amount::ZERO,
                    fee: None,
                    created_at: at(),
                    updated_at: at(),
                })
            })
            .unwrap();
        (store, tx_id)
    }

    /// An open entry stored with no slate id would never expire (R13).
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "entry stored with no slate id in state sent")]
    fn an_open_entry_stored_with_no_slate_id_trips_the_guard() {
        let (store, _) = store_with(TxState::Confirmed);
        let _ = store.write(|repos| {
            insert_entry(
                repos,
                &TransactionEntry {
                    account: AccountIndex(0),
                    direction: TxDirection::Outgoing,
                    state: TxState::Sent,
                    slate_id: None,
                    transport: None,
                    amount_credited: Amount::ZERO,
                    amount_debited: Amount::ZERO,
                    fee: None,
                    created_at: at(),
                    updated_at: at(),
                },
            )
        });
    }

    #[test]
    fn confirms_a_cancelled_or_expired_transaction_once() {
        for state in [TxState::Cancelled, TxState::Expired] {
            let (store, tx_id) = store_with(state);

            let first = store.write(|repos| confirm_released(repos, tx_id, at()));
            let second = store.write(|repos| confirm_released(repos, tx_id, at()));

            assert_eq!(
                first.unwrap(),
                Some(StateChange {
                    tx_id,
                    from: state,
                    to: TxState::Confirmed,
                })
            );
            assert_eq!(second.unwrap(), None);
        }
    }

    #[test]
    fn confirms_no_other_state_out_of_turn() {
        for state in [TxState::Received, TxState::Sent, TxState::Posted] {
            let (store, tx_id) = store_with(state);

            let result = store.write(|repos| confirm_released(repos, tx_id, at()));

            assert!(
                matches!(
                    result,
                    Err(WalletError::Transition(InvalidTransition { from, .. })) if from == state
                ),
                "{state:?}: {result:?}"
            );
        }
    }

    #[test]
    fn reopens_a_confirmed_transaction_once_into_an_open_state() {
        let (store, tx_id) = store_with(TxState::Confirmed);

        let first = store.write(|repos| reopen_confirmed(repos, tx_id, TxState::Posted, at()));
        let second = store.write(|repos| reopen_confirmed(repos, tx_id, TxState::Posted, at()));

        assert_eq!(
            first.unwrap(),
            Some(StateChange {
                tx_id,
                from: TxState::Confirmed,
                to: TxState::Posted,
            })
        );
        assert_eq!(second.unwrap(), None);
        let state = store.read(|repos| repos.transaction(tx_id)).unwrap();
        assert_eq!(state.unwrap().state, TxState::Posted);
    }

    #[test]
    fn reopens_into_no_final_state() {
        for to in [TxState::Cancelled, TxState::Expired, TxState::Confirmed] {
            let (store, tx_id) = store_with(TxState::Confirmed);

            let result = store.write(|repos| reopen_confirmed(repos, tx_id, to, at()));

            assert!(
                matches!(
                    result,
                    Err(WalletError::Transition(InvalidTransition { .. }))
                ),
                "{to:?}: {result:?}"
            );
        }
    }
}
