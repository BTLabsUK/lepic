// SPDX-License-Identifier: Apache-2.0
//! The payment check (ADR 0072 §2): one hook the host sets on the wallet, asked once per new
//! slate id before the wallet signs an S1 nobody asked for, on every lane that takes one: the
//! legacy Epicbox address, the HTTP and Tor foreign API, the epic1 address and a contact's slot.
//! It is asked after [`crate::WalletPolicy::refuse_unsolicited_payments`] and the open receipt
//! caps, before anything is signed or stored. An S1 answered before gets its stored S2 again
//! without a second check. With no check set, or a check that gives no verdict in time, the
//! wallet takes payments as it always has.
//!
//! The wallet's own sends and invoices and their answers, listing S1s and slates the user takes
//! by hand are not asked. LEPIC decides nothing here: matching, amounts and duplicates are the
//! host's rules.

use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use futures_util::future::BoxFuture;
use lepic_node::NodeApi;
use lepic_primitives::amount::Amount;
use lepic_slate::model::{Slate, SlateId};
use lepic_slate::role::Role;
use lepic_store::{AccountIndex, TxDirection, WalletStore};
use tracing::{info, warn};
use uuid::Uuid;

pub use lepic_transport::note::{MAX_NOTE_LEN, Note};

use crate::account::{self, DEFAULT_ACCOUNT_LABEL};
use crate::error::WalletError;
use crate::ports::{SecretVault, StoreOpener};
use crate::wallet::Wallet;

/// A new payment nobody asked for, as the wallet would take it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingPayment {
    pub slate_id: SlateId,
    /// The account the funds would go to.
    pub account: AccountIndex,
    /// What this wallet would receive.
    pub amount: Amount,
    /// The payer's signed slate message.
    pub message: Option<String>,
    pub via: Via,
    /// The sender's Epicbox address, or the hex id of the paired contact.
    pub from: Option<String>,
}

/// The lane a payment came in on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Via {
    /// The wallet's legacy Epicbox address.
    Epicbox,
    /// The HTTP foreign API.
    Http,
    /// The foreign API over Tor.
    Tor,
    /// An epic1 address of the wallet: its delivery mailbox, or a direct delivery.
    Epic1,
    /// A paired contact's slot.
    Contact,
}

impl Via {
    /// The lane's name: `epicbox`, `http`, `tor`, `epic1` or `contact`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Epicbox => "epicbox",
            Self::Http => "http",
            Self::Tor => "tor",
            Self::Epic1 => "epic1",
            Self::Contact => "contact",
        }
    }
}

/// What the host says about a payment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Sign and answer it.
    Take,
    /// Refuse it, with a note for the payer. Over a lane that can answer, the payer gets the
    /// note, kept to the rule of [`Note::new`]; over legacy Epicbox nothing goes back.
    Refuse { note: Option<String> },
}

impl Verdict {
    /// The note of a refusal, kept to the note rule: `None` for [`Verdict::Take`], and for a
    /// note with nothing left once control characters are dropped.
    pub fn note(&self) -> Option<Note> {
        match self {
            Self::Refuse { note } => note.as_deref().and_then(Note::new),
            Self::Take => None,
        }
    }
}

/// How long the wallet waits for a payment check's verdict. A check that has not answered by
/// then is taken to have answered [`Verdict::Take`], and its future is dropped.
pub const CHECK_TIMEOUT: Duration = Duration::from_secs(10);

/// The host's check of new payments nobody asked for. The wallet waits for its verdict before it
/// takes any other payment nobody asked for, so a check should answer quickly. One that takes
/// longer than [`CHECK_TIMEOUT`] is taken to have answered [`Verdict::Take`], as is a check
/// that cannot decide: the wallet takes the payment as with no check set.
pub trait PaymentCheck: Send + Sync + 'static {
    fn check<'a>(&'a self, payment: &'a IncomingPayment) -> BoxFuture<'a, Verdict>;
}

/// Where a payment that may be checked came from: the account label it goes to, its lane, and
/// its sender when the lane names one.
#[derive(Debug, Clone)]
pub struct Asked {
    /// The label of the account the funds go to; the default account when `None`.
    pub account: Option<String>,
    pub via: Via,
    /// The sender's Epicbox address, or the hex id of the paired contact.
    pub from: Option<String>,
}

/// What the wallet does with a new S1 nobody asked for that came by a lane with caps of its own,
/// as [`Wallet::screen_payment`] says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Screened {
    /// Receive it: answered before, or taken by the payment check, or no check is set.
    Take,
    /// Refuse it, with the check's note when the check refused it. `None` while the wallet
    /// refuses unsolicited payments.
    Refuse(Option<Note>),
}

/// The wallet's turn at payments nobody asked for, held from the open receipt caps to the
/// receive so the caps and the payment check hold under concurrent lanes. Released when
/// dropped.
pub struct UnsolicitedTurn<'a>(#[allow(dead_code)] tokio::sync::MutexGuard<'a, ()>);

impl<N, S, V> Wallet<N, S, V>
where
    N: NodeApi + 'static,
    S: StoreOpener + 'static,
    V: SecretVault + 'static,
{
    /// Sets the payment check the wallet asks before it signs a new S1 nobody asked for, or
    /// clears it with `None`. Takes effect for the next payment.
    pub fn set_payment_check(&self, check: Option<Arc<dyn PaymentCheck>>) {
        *self
            .payment_check
            .write()
            .unwrap_or_else(PoisonError::into_inner) = check;
    }

    /// Whether a payment check is set.
    pub fn has_payment_check(&self) -> bool {
        self.payment_check
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Takes the wallet's turn at payments nobody asked for, waiting while another lane holds
    /// it. A lane with caps of its own, such as a contact's slot, holds it from its caps to the
    /// receive and asks [`Self::screen_payment`] within it.
    pub async fn take_unsolicited_turn(&self) -> UnsolicitedTurn<'_> {
        UnsolicitedTurn(self.unsolicited_turn().await)
    }

    /// What to do with the new S1 `slate` nobody asked for, which came as `asked` says by a lane
    /// that applied its own open receipt caps, within `turn`: [`Screened::Take`] for an S1
    /// received before, so its stored S2 goes again; [`Screened::Refuse`] with no note while
    /// [`crate::WalletPolicy::refuse_unsolicited_payments`] holds; otherwise the payment
    /// check's verdict, asked once here. A refusal by the check raises
    /// [`crate::event::Event::PaymentRefused`].
    ///
    /// Fails with [`WalletError::Locked`], or an unknown account label, when a check is set.
    pub async fn screen_payment(
        &self,
        _turn: &UnsolicitedTurn<'_>,
        slate: &Slate,
        asked: Asked,
        transport: lepic_transport::transport::TransportId,
    ) -> Result<Screened, WalletError> {
        let policy = self.config().policy;
        if !policy.refuse_unsolicited_payments && !self.has_payment_check() {
            return Ok(Screened::Take);
        }
        let session = self.session()?;
        let slate_id = Uuid::from_bytes(*slate.id().as_bytes());
        let received = self
            .blocking(move |_, _| {
                Ok(session.store.read(|repos| {
                    repos
                        .transaction_by_slate(slate_id, TxDirection::Incoming)
                        .map(|tx| tx.is_some())
                })?)
            })
            .await?;
        if received {
            return Ok(Screened::Take);
        }
        if policy.refuse_unsolicited_payments {
            return Ok(Screened::Refuse(None));
        }
        let sender = asked.from.clone();
        let verdict = self.check_payment(slate, asked).await?;
        Ok(match verdict {
            Verdict::Take => Screened::Take,
            Verdict::Refuse { .. } => {
                self.emit_check_refusal(slate.id(), transport, sender);
                Screened::Refuse(verdict.note())
            }
        })
    }

    /// Raises [`crate::event::Event::PaymentRefused`] for the payment `slate_id`, refused by
    /// the payment check.
    pub(crate) fn emit_check_refusal(
        &self,
        slate_id: SlateId,
        transport: lepic_transport::transport::TransportId,
        sender: Option<String>,
    ) {
        self.emit(crate::event::Event::PaymentRefused(
            crate::event::RefusedPayment {
                slate_id,
                transport,
                sender,
                cap: crate::event::ReceiptCap::PaymentCheck,
            },
        ));
    }

    /// Asks the payment check about the new S1 `slate`, which came as `asked` says. The caller
    /// asks once per slate id, after the policy and the open receipt caps, and never for an S1
    /// answered before. [`Verdict::Take`] without reading anything when no check is set, and
    /// when the check does not answer within [`CHECK_TIMEOUT`].
    ///
    /// Fails with [`WalletError::Locked`], or an unknown account label, when a check is set.
    pub(crate) async fn check_payment(
        &self,
        slate: &Slate,
        asked: Asked,
    ) -> Result<Verdict, WalletError> {
        let Some(check) = self
            .payment_check
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        else {
            return Ok(Verdict::Take);
        };
        let session = self.session()?;
        let label = asked
            .account
            .unwrap_or_else(|| DEFAULT_ACCOUNT_LABEL.to_owned());
        let account = self
            .blocking(move |_, _| {
                session
                    .store
                    .read(|repos| account::account_by_label(repos, &label).map(|found| found.index))
            })
            .await?;
        let payment = IncomingPayment {
            slate_id: slate.id(),
            account,
            amount: slate.amount(),
            message: slate
                .participants()
                .find(|(role, _)| *role == Role::Sender)
                .and_then(|(_, sender)| sender.message.as_ref())
                .map(|message| message.text().to_owned()),
            via: asked.via,
            from: asked.from,
        };
        let verdict = verdict_within(check.as_ref(), &payment, CHECK_TIMEOUT).await;
        if verdict != Verdict::Take {
            info!(
                slate_id = %payment.slate_id,
                via = payment.via.as_str(),
                "payment check refused the payment"
            );
        }
        Ok(verdict)
    }
}

/// The verdict of `check` on `payment`, or [`Verdict::Take`] when it gives none within `limit`.
/// The limit is kept by a timer thread of its own, so it holds on a runtime with no timer, and
/// the thread ends as soon as the check answers.
async fn verdict_within(
    check: &dyn PaymentCheck,
    payment: &IncomingPayment,
    limit: Duration,
) -> Verdict {
    let (fire, expired) = tokio::sync::oneshot::channel::<()>();
    let (stop, stopped) = std::sync::mpsc::channel::<()>();
    let timer = std::thread::Builder::new()
        .name("payment-check-timer".to_owned())
        .spawn(move || {
            if matches!(stopped.recv_timeout(limit), Err(RecvTimeoutError::Timeout)) {
                let _ = fire.send(());
            }
        });
    if let Err(error) = timer {
        warn!(%error, "payment check timer not started, waiting for the check");
        return check.check(payment).await;
    }
    let verdict = tokio::select! {
        biased;
        verdict = check.check(payment) => verdict,
        Ok(()) = expired => {
            warn!(
                slate_id = %payment.slate_id,
                via = payment.via.as_str(),
                "payment check did not answer in time, payment taken"
            );
            Verdict::Take
        }
    };
    drop(stop);
    verdict
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Hung;

    impl PaymentCheck for Hung {
        fn check<'a>(&'a self, _: &'a IncomingPayment) -> BoxFuture<'a, Verdict> {
            Box::pin(futures_util::future::pending())
        }
    }

    struct Takes;

    impl PaymentCheck for Takes {
        fn check<'a>(&'a self, _: &'a IncomingPayment) -> BoxFuture<'a, Verdict> {
            Box::pin(async { Verdict::Take })
        }
    }

    fn payment() -> IncomingPayment {
        IncomingPayment {
            slate_id: SlateId::from_bytes([7; 16]),
            account: AccountIndex(0),
            amount: Amount::new(1),
            message: None,
            via: Via::Http,
            from: None,
        }
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime")
            .block_on(future)
    }

    #[test]
    fn a_hung_check_gives_take() {
        let verdict = block_on(verdict_within(&Hung, &payment(), Duration::from_millis(20)));
        assert_eq!(verdict, Verdict::Take);
    }

    struct Refuses;

    impl PaymentCheck for Refuses {
        fn check<'a>(&'a self, _: &'a IncomingPayment) -> BoxFuture<'a, Verdict> {
            Box::pin(async { Verdict::Refuse { note: None } })
        }
    }

    #[test]
    fn a_check_that_answers_in_time_is_heard() {
        let verdict = block_on(verdict_within(&Takes, &payment(), CHECK_TIMEOUT));
        assert_eq!(verdict, Verdict::Take);
        let verdict = block_on(verdict_within(&Refuses, &payment(), CHECK_TIMEOUT));
        assert_eq!(verdict, Verdict::Refuse { note: None });
    }
}
