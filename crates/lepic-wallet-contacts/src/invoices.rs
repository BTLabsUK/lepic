// SPDX-License-Identifier: Apache-2.0
//! Invoices, withdrawals and notices between paired contacts through their mailboxes (RFC 0002
//! sections 11 and 12): a contact's invoice parks only when the contact is verified and allowed
//! to send invoices, payments and answers go through the outbox, and notices travel sealed.

use crate::hex;
use lepic_wallet::contact_link::{link_slate, slate_contact, tx_contact};
use std::time::Duration;

use jiff::Timestamp;
use lepic_contact::{Capabilities, ContactCard, Content, MessageType, Purpose};
use lepic_node::NodeApi;
use lepic_primitives::amount::Amount;
use lepic_slate::codec::{MediaType, WireSlate};
use lepic_slate::model::SlateId;
use lepic_slate::stage::Stage;
use lepic_store::{
    ContactId, ContactRecord, ContactState, PendingInvoice, PendingInvoiceStatus, Repositories,
    SlateStage, StoreError, TxDirection, TxId, TxState, WalletStore,
};
use lepic_transport::transport::Destination;
use serde::{Deserialize, Serialize};
use tracing::{debug, info, instrument, warn};
use uuid::Uuid;

use super::collect::Told;
use super::keys::{contact_network, signing_key};
use super::quarantine::QuarantineReason;
use super::{ContactError, ContactRelays, LockedRng, RelayMode};
use crate::outbox::queue_for_contact;
use crate::{ContactBook, carry, file_method, invoice_error};
use lepic_primitives::error_chain::ErrorChain;
use lepic_wallet::event::{ContactInvoiceEvent, ContactSlateEvent, Event};
use lepic_wallet::invoice::{InvoiceError, InvoiceRequest, IssuedInvoice, PaidInvoice, PayRequest};
use lepic_wallet::notice::{Notice, Payload, classify_text};
use lepic_wallet::ports::{SecretVault, StoreOpener};
use lepic_wallet::receive::{ReceiveError, ReceiveRequest, legacy_codecs};
use lepic_wallet::send::StoreCarried;
use lepic_wallet::{Asked, Note, NoticeFrom, Screened, SlateFormat, Taken, Via};

/// Requests for the same amount from one contact within this window are grouped, so the user
/// is asked before a second payment (RFC 0002 12.6).
pub const SAME_AMOUNT_WINDOW: Duration = Duration::from_secs(10 * 60);

const INVOICE_PREFIX: &str = "contact.invoice.";

/// What a contact's invoice says beyond the slate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvoiceDetails {
    pub purpose: Purpose,
    /// Our own reference, shown to the payer and never trusted for crediting.
    pub reference: Option<String>,
    /// When we stop honouring the invoice, in unix seconds; advisory.
    pub expires: Option<u64>,
}

/// A parked invoice from a contact, as the host shows it before the user approves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactInvoice {
    pub slate_id: SlateId,
    pub contact_id: ContactId,
    pub amount: Amount,
    pub purpose: Option<Purpose>,
    pub reference: Option<String>,
    pub expires: Option<u64>,
    /// The issuer's message, only when its signature verifies, made safe to display by
    /// [`lepic_wallet::epicbox_invoice::display_message`].
    pub message: Option<String>,
    pub received_at: Timestamp,
    /// Other parked invoices from the same contact for the same amount received within
    /// [`SAME_AMOUNT_WINDOW`]: ask "Pay both?" before a second payment.
    pub same_amount: Vec<SlateId>,
}

#[derive(Serialize, Deserialize)]
struct InvoiceNote {
    contact: String,
    purpose: Option<u8>,
    reference: Option<String>,
    expires: Option<u64>,
    /// The invoice came as a native slate, so its answer goes native too.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    native: bool,
}

fn purpose_byte(purpose: Purpose) -> u8 {
    match purpose {
        Purpose::Payment => 1,
        Purpose::DepositRequest => 2,
        Purpose::Withdrawal => 3,
        Purpose::Refund => 4,
        Purpose::Request => 5,
    }
}

fn purpose_of(byte: u8) -> Option<Purpose> {
    Some(match byte {
        1 => Purpose::Payment,
        2 => Purpose::DepositRequest,
        3 => Purpose::Withdrawal,
        4 => Purpose::Refund,
        5 => Purpose::Request,
        _ => return None,
    })
}

fn uuid(slate_id: SlateId) -> Uuid {
    Uuid::from_bytes(*slate_id.as_bytes())
}

/// Whether the contact may start an exchange under the slate id it chose (RFC 0002 3.4): no
/// other contact holds the id, and no transaction of this wallet uses it, but for this
/// contact's own repeat in the `repeat` direction. A contact can never take over a slate id
/// this wallet exchanged with someone else. An incoming transaction that no contact is linked
/// to yet counts as the contact's own repeat when the repeat is `Incoming`: the receive stored it
/// and the link behind it did not follow, and the repeat links it and sends the stored S2 again.
fn slate_free_for(
    repos: &dyn Repositories,
    slate_id: Uuid,
    contact: ContactId,
    repeat: Option<TxDirection>,
) -> Result<bool, StoreError> {
    if slate_contact(repos, slate_id)?.is_some_and(|other| other != contact) {
        return Ok(false);
    }
    for direction in [TxDirection::Outgoing, TxDirection::Incoming] {
        if let Some(tx) = repos.transaction_by_slate(slate_id, direction)? {
            let linked = tx_contact(repos, tx.id)?;
            let unlinked_receive = direction == TxDirection::Incoming && linked.is_none();
            if Some(direction) != repeat || (linked != Some(contact) && !unlinked_receive) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Deletes every unpaid invoice parked from the contact, for a contact that lost the trust they
/// were parked under or is gone (RFC 0002 11.1). A paid one finishes as any paid invoice.
/// Returns their slate ids.
pub(crate) fn drop_contact_invoices(
    repos: &mut dyn Repositories,
    contact_id: ContactId,
) -> Result<Vec<Uuid>, StoreError> {
    let mut dropped = Vec::new();
    for invoice in repos.pending_invoices()? {
        if invoice.status == PendingInvoiceStatus::Paid
            || slate_contact(repos, invoice.slate_id)? != Some(contact_id)
        {
            continue;
        }
        repos.delete_pending_invoice(invoice.slate_id)?;
        repos.delete_setting(&format!("{INVOICE_PREFIX}{}", invoice.slate_id))?;
        dropped.push(invoice.slate_id);
    }
    Ok(dropped)
}

/// The sender key a contact's parked invoices are stored and capped under: the contact, never
/// the mailbox its card names, which the contact chooses.
fn contact_sender_key(contact_id: ContactId) -> String {
    format!("contact:{}", hex::encode(&contact_id.0))
}

/// `content` with our current card, sealed at `now` and signed to the contact of `record` of
/// `class`. With `native`, `content` is a slate as V3 JSON and goes as `lepic.v1` in a type
/// `0A` envelope; a private pairing never carries one.
#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_to_record(
    keychain: &lepic_keychain::Keychain,
    network: lepic_primitives::params::Network,
    record: &ContactRecord,
    class: &super::private::RecordClass,
    content: Content,
    native: bool,
    now: Timestamp,
    rng: &mut LockedRng<'_>,
) -> Result<Vec<u8>, ContactError> {
    let net = contact_network(network);
    let peer = record.peer.as_ref().ok_or(ContactError::UnknownContact)?;
    let card = ContactCard::decode(&peer.bytes, net).map_err(ContactError::StoredData)?;
    let own = ContactCard::decode(&record.own_card, net).map_err(ContactError::StoredData)?;
    let keys = super::private::record_keys(keychain, network, record, class)?;
    let content = Content {
        sent_at: super::collect::send_time(now),
        ..content
    };
    match class.private() {
        None if native => {
            let content = Content {
                card: Some(own),
                ..content
            };
            return super::native::seal_native(network, &card, content, &signing_key(&keys), rng);
        }
        None => {
            let content = Content {
                card: Some(own),
                ..content
            };
            return super::native::seal_v1(
                network,
                &card,
                &content,
                Some(&signing_key(&keys)),
                rng,
            );
        }
        // A private pairing's card never changes through its channel.
        Some(secrets) => {
            let channel = secrets
                .channel
                .as_ref()
                .ok_or(ContactError::UnknownContact)?;
            lepic_contact::seal_psk(
                net,
                card.enc_key(),
                card.hint_rule(),
                &content,
                Some(&signing_key(&keys)),
                channel,
                rng,
            )
        }
    }
    .map_err(ContactError::Encode)
}

impl<N, S, V> ContactBook<'_, N, S, V>
where
    N: NodeApi + 'static,
    S: StoreOpener + 'static,
    V: SecretVault + 'static,
{
    /// Issues an invoice to a verified contact (RFC 0002 11.5): the I1 is stored as by
    /// [`Wallet::issue_invoice`], sealed and signed with `details`, and queued for the contact's
    /// mailbox, then the outbox runs once when relays may be reached. The contact pays it only
    /// if it verified us and allows our invoices; otherwise it answers `declined`.
    ///
    /// Fails with [`ContactError::UnknownContact`] for a contact that is not paired or whose keys
    /// changed, [`ContactError::Waiting`] before the contact was heard in the pairing,
    /// [`ContactError::Ended`] once it ended, [`ContactError::DoesNotPayInvoices`] when its card
    /// says it does not pay invoices, [`ContactError::NotVerified`] for a contact paired but not
    /// verified, and [`ContactError::Invoice`] as [`Wallet::issue_invoice_as`] does. `slate_id`
    /// is the caller's slate id for the invoice, as [`Wallet::issue_invoice_as`] takes it.
    #[instrument(skip_all, fields(wallet = %self.wallet.config().name))]
    pub async fn contact_issue_invoice(
        &self,
        relays: &ContactRelays,
        contact_id: ContactId,
        request: InvoiceRequest,
        details: InvoiceDetails,
        slate_id: Option<SlateId>,
    ) -> Result<IssuedInvoice, ContactError> {
        let net = contact_network(self.wallet.config().network);
        let session = self.wallet.session()?;
        let (record, peer_mailbox) = self
            .contact_work(move |_, _| {
                session.store.read(|repos| {
                    let record = repos
                        .contact(contact_id)?
                        .filter(|record| {
                            matches!(record.state, ContactState::Paired | ContactState::Verified)
                        })
                        .ok_or(ContactError::UnknownContact)?;
                    if super::private::is_private(&record) {
                        return Err(ContactError::WrongClass);
                    }
                    super::status::require_live(&record)?;
                    let mailbox = repos
                        .contact_mailbox(contact_id)?
                        .ok_or(ContactError::UnknownContact)?;
                    Ok((record, mailbox.peer_mailbox))
                })
            })
            .await?;
        let peer = record.peer.as_ref().ok_or(ContactError::UnknownContact)?;
        let card = ContactCard::decode(&peer.bytes, net).map_err(ContactError::StoredData)?;
        if !card.fields().caps.contains(Capabilities::PAYS_INVOICES) {
            return Err(ContactError::DoesNotPayInvoices);
        }
        if record.state != ContactState::Verified {
            return Err(ContactError::NotVerified);
        }
        let reference = details
            .reference
            .as_deref()
            .map(lepic_contact::Reference::new)
            .transpose()
            .map_err(ContactError::Name)?;
        let content = Content {
            purpose: Some(details.purpose),
            reference,
            expires: details.expires,
            ..Content::new(MessageType::Slate, Vec::new())
        };
        let carried = self.carried_slate(contact_id, SlateStage::Invoice1, content, false)?;
        let (tx_id, slate, _) = self
            .wallet
            .issue_unsent_as(
                &file_method(),
                request,
                lepic_wallet::send::Delivery::Deliver {
                    to: Destination::new(peer_mailbox),
                },
                slate_id,
                Some(carried),
            )
            .await
            .map_err(invoice_error)?;
        self.deliver_soon(relays).await;
        info!(tx_id = %tx_id, "invoice issued to a contact");
        Ok(IssuedInvoice {
            tx_id,
            slate_id: slate.id(),
            amount: slate.amount(),
        })
    }

    /// The parked invoices from contacts, oldest first.
    pub async fn contact_invoices(&self) -> Result<Vec<ContactInvoice>, ContactError> {
        let network = self.wallet.config().network;
        let session = self.wallet.session()?;
        let parked = self
            .contact_work(move |_, _| {
                Ok(session.store.read(|repos| {
                    let mut parked = Vec::new();
                    for invoice in repos.pending_invoices()? {
                        if invoice.status != PendingInvoiceStatus::Parked {
                            continue;
                        }
                        let Some(note) = repos
                            .setting(&format!("{INVOICE_PREFIX}{}", invoice.slate_id))?
                            .and_then(|text| serde_json::from_str::<InvoiceNote>(&text).ok())
                        else {
                            continue;
                        };
                        parked.push((invoice, note));
                    }
                    Ok::<_, StoreError>(parked)
                })?)
            })
            .await?;
        let codecs = legacy_codecs(network).map_err(ContactError::Receive)?;
        let mut invoices: Vec<ContactInvoice> = parked
            .into_iter()
            .filter_map(|(invoice, note)| {
                let wire = WireSlate::binary(MediaType::JSON, invoice.bytes);
                let slate = codecs.decode(&wire).ok()?;
                Some(ContactInvoice {
                    slate_id: slate.id(),
                    contact_id: hex::decode_array(&note.contact).ok().map(ContactId)?,
                    amount: slate.amount(),
                    purpose: note.purpose.and_then(purpose_of),
                    reference: note.reference,
                    expires: note.expires,
                    message: lepic_wallet::epicbox_invoice::issuer_message(&slate),
                    received_at: invoice.received_at,
                    same_amount: Vec::new(),
                })
            })
            .collect();
        let all = invoices.clone();
        for invoice in &mut invoices {
            invoice.same_amount = all
                .iter()
                .filter(|other| {
                    other.slate_id != invoice.slate_id
                        && other.contact_id == invoice.contact_id
                        && other.amount == invoice.amount
                        && other
                            .received_at
                            .duration_since(invoice.received_at)
                            .unsigned_abs()
                            <= SAME_AMOUNT_WINDOW
                })
                .map(|other| other.slate_id)
                .collect();
        }
        Ok(invoices)
    }

    /// Pays a parked invoice from a contact after the user approved it (RFC 0002 12.3): the I2
    /// is stored as by [`Wallet::pay_invoice`], sealed and signed to the contact and queued for
    /// its mailbox, then posted once when relays may be reached.
    ///
    /// Fails with [`ContactError::Invoice`] carrying [`InvoiceError::NotParked`] when no invoice
    /// from a contact with that id waits, [`ContactError::NotVerified`] when its contact is no
    /// longer verified with invoices allowed (nothing is paid), and as [`Wallet::pay_invoice`]
    /// does. Returns the format the I2 went out in, that of the I1 it answers.
    #[instrument(skip_all, fields(wallet = %self.wallet.config().name, slate_id = %slate_id))]
    pub async fn contact_pay_invoice(
        &self,
        relays: &ContactRelays,
        slate_id: SlateId,
        request: PayRequest,
    ) -> Result<(PaidInvoice, SlateFormat), ContactError> {
        let network = self.wallet.config().network;
        let session = self.wallet.session()?;
        let slate_uuid = uuid(slate_id);
        // The trust check and the payment take one turn of the contact engine, so no
        // collecting cycle can end the contact's trust between them.
        let turn = self.wallet.contact_turn().await;
        let (parked, contact_id, native) = self
            .contact_work(move |_, _| {
                session.store.read(|repos| {
                    let parked = repos
                        .pending_invoice(slate_uuid)?
                        .filter(|invoice| invoice.status == PendingInvoiceStatus::Parked);
                    let contact = slate_contact(repos, slate_uuid)?;
                    let (Some(parked), Some(contact)) = (parked, contact) else {
                        return Err(ContactError::Invoice(InvoiceError::NotParked { slate_id }));
                    };
                    // The trust it was parked under must still hold (RFC 0002 11.1).
                    let trusted = repos.contact(contact)?.is_some_and(|record| {
                        record.state == ContactState::Verified && record.allow_invoices
                    });
                    if !trusted {
                        return Err(ContactError::NotVerified);
                    }
                    // An I2 answers in the format its I1 came in.
                    let native = repos
                        .setting(&format!("{INVOICE_PREFIX}{slate_uuid}"))?
                        .and_then(|text| serde_json::from_str::<InvoiceNote>(&text).ok())
                        .is_some_and(|note| note.native);
                    Ok((parked, contact, native))
                })
            })
            .await?;
        let file = file_method();
        let wire = WireSlate::binary(MediaType::JSON, parked.bytes);
        let i1 = file
            .decode(network, &wire)
            .map_err(|_| ContactError::NotASlate)?;
        let carried = self.carried_slate(
            contact_id,
            SlateStage::Invoice2,
            Content::new(MessageType::Slate, Vec::new()),
            native,
        )?;
        let paid = self
            .wallet
            .pay_decoded(
                &file,
                i1,
                request,
                Some(Destination::new(parked.sender_address)),
                Some(carried),
            )
            .await
            .map_err(invoice_error)?;
        drop(turn);
        self.deliver_payment(relays, slate_uuid).await;
        info!(tx_id = %paid.tx_id, "contact invoice paid");
        let format = if native {
            SlateFormat::Native
        } else {
            SlateFormat::Legacy
        };
        Ok((paid, format))
    }

    /// What an invoice to the contact or a payment of its invoice stores in its own write: the
    /// slate and the transaction linked to the contact, and `content` with the slate of `stage`
    /// as its body, sealed and signed to the contact and queued for its mailbox; `native` as
    /// [`Self::send_answer`] takes it. A slate another contact holds is refused.
    fn carried_slate(
        &self,
        contact_id: ContactId,
        stage: SlateStage,
        content: Content,
        native: bool,
    ) -> Result<StoreCarried, ContactError> {
        let network = self.wallet.config().network;
        let session = self.wallet.session()?;
        Ok(carry(move |repos, send, rng| {
            let slate_id = uuid(send.slate_id);
            if !link_slate(repos, slate_id, contact_id)? {
                return Err(ContactError::UnknownTransaction);
            }
            lepic_wallet::contact_link::link_tx(repos, send.tx_id, contact_id)?;
            let record = repos
                .contact(contact_id)?
                .ok_or(ContactError::UnknownContact)?;
            let class = super::private::class_of(repos, &record)?;
            let content = Content {
                body: send.v3.to_vec(),
                ..content.clone()
            };
            let envelope = seal_to_record(
                &session.keychain,
                network,
                &record,
                &class,
                content,
                native,
                send.now,
                &mut LockedRng(rng),
            )?;
            let payload = super::native::armor_slate(&envelope, native);
            queue_for_contact(repos, contact_id, slate_id, stage, payload, send.now)?;
            Ok(())
        }))
    }

    /// Records the exchange of `slate_id` and `tx_id` with the contact.
    async fn link_exchange(
        &self,
        contact_id: ContactId,
        tx_id: TxId,
        slate_id: Uuid,
    ) -> Result<(), ContactError> {
        let session = self.wallet.session()?;
        self.contact_work(move |_, _| {
            session.store.write(|repos| {
                if !link_slate(repos, slate_id, contact_id)? {
                    return Err(ContactError::UnknownTransaction);
                }
                lepic_wallet::contact_link::link_tx(repos, tx_id, contact_id)?;
                Ok(())
            })
        })
        .await
    }

    /// Seals `reply` to the contact, signed, and queues it for the contact's mailbox. With
    /// `native`, for a request that came native, it goes as `lepic.v1`.
    async fn send_answer(
        &self,
        contact_id: ContactId,
        slate_id: Uuid,
        stage: SlateStage,
        reply: &WireSlate,
        native: bool,
    ) -> Result<(), ContactError> {
        let session = self.wallet.session()?;
        let record = self
            .contact_work(move |_, _| {
                session.store.read(|repos| {
                    repos
                        .contact(contact_id)?
                        .ok_or(ContactError::UnknownContact)
                })
            })
            .await?;
        let envelope = self
            .seal_slate_for_contact(
                &record,
                Content::new(MessageType::Slate, reply.as_bytes().to_vec()),
                native,
            )
            .await?;
        self.enqueue_armored(
            contact_id,
            slate_id,
            stage,
            super::native::armor_slate(&envelope, native),
        )
        .await?;
        Ok(())
    }

    /// `content` with our current card, sealed and signed to the contact of `record`.
    pub(crate) async fn seal_for_contact(
        &self,
        record: &ContactRecord,
        content: Content,
    ) -> Result<Vec<u8>, ContactError> {
        self.seal_slate_for_contact(record, content, false).await
    }

    /// [`Self::seal_for_contact`], as `lepic.v1` in a type `0A` envelope with `native`, for a
    /// slate as V3 JSON.
    pub(crate) async fn seal_slate_for_contact(
        &self,
        record: &ContactRecord,
        content: Content,
        native: bool,
    ) -> Result<Vec<u8>, ContactError> {
        let network = self.wallet.config().network;
        let session = self.wallet.session()?;
        let class = {
            let session = std::sync::Arc::clone(&session);
            let record = record.clone();
            self.contact_work(move |_, _| {
                Ok(session
                    .store
                    .read(|repos| super::private::class_of(repos, &record))?)
            })
            .await?
        };
        let now = self.wallet.ports().clock.now();
        let mut rng = LockedRng(&mut **self.wallet.ports().rng.lock());
        seal_to_record(
            &session.keychain,
            network,
            record,
            &class,
            content,
            native,
            now,
            &mut rng,
        )
    }

    /// Runs the outbox once when relays may be reached; a failure waits for the next run.
    pub(crate) async fn deliver_soon(&self, relays: &ContactRelays) {
        if relays.mode != RelayMode::Online {
            return;
        }
        if let Err(error) = self.contacts_outbox_deliver(relays).await {
            warn!(error = %ErrorChain(&error), "contact outbox not run");
        }
    }

    /// Takes a sealed slate from a contact's mailbox (RFC 0002 11.2 and 12.5). An I1 parks only
    /// from a verified contact that may send invoices, and is declined otherwise; an S1 is
    /// received and answered through the outbox; an S2 or I2 is finalized and posted.
    /// A `native` slate is taken as its V3 JSON, and answered native.
    pub(crate) async fn take_contact_slate(
        &self,
        record: &ContactRecord,
        content: Content,
        native: bool,
        told: &mut Told,
    ) -> Result<lepic_epicbox::Handled, ContactError> {
        use lepic_epicbox::Handled;
        let network = self.wallet.config().network;
        let contact_id = record.contact_id;
        let body = if native {
            let Some(body) = self.v3_of_native(&content.body).await? else {
                debug!("undecodable native slate from a contact dropped");
                told.dropped = Some(QuarantineReason::UndecodableSlate);
                return Ok(Handled::Stored);
            };
            body
        } else {
            content.body
        };
        let Ok(text) = String::from_utf8(body) else {
            told.dropped = Some(QuarantineReason::UndecodableSlate);
            return Ok(Handled::Stored);
        };
        let wire = WireSlate::text(MediaType::JSON, text);
        let Ok(slate) = legacy_codecs(network)
            .map_err(ContactError::Receive)?
            .decode(&wire)
        else {
            debug!("undecodable slate from a contact dropped");
            told.dropped = Some(QuarantineReason::UndecodableSlate);
            return Ok(Handled::Stored);
        };
        if record.facts.ended_reason.is_some() && matches!(slate.stage(), Stage::S1 | Stage::I1) {
            debug!("new slate through an ended pairing dropped");
            return Ok(Handled::Stored);
        }
        match slate.stage() {
            Stage::I1 => {
                // A record whose keys changed seals nothing until the user decides.
                if !matches!(record.state, ContactState::Paired | ContactState::Verified) {
                    debug!("invoice from a contact not paired dropped");
                    return Ok(Handled::Stored);
                }
                if record.state != ContactState::Verified
                    || !record.allow_invoices
                    || self.wallet.config().policy.refuse_unsolicited_invoices
                {
                    return self.refuse_contact_slate(contact_id, &slate, None).await;
                }
                self.park_contact_invoice(
                    record,
                    &wire,
                    &slate,
                    content.purpose,
                    content
                        .reference
                        .map(|reference| reference.as_str().to_owned()),
                    content.expires,
                    native,
                )
                .await?;
                if !self.apply_early_notices(slate.id()).await {
                    return Ok(Handled::Later);
                }
                Ok(Handled::Stored)
            }
            Stage::S1 => {
                self.take_contact_payment(contact_id, &wire, &slate, content.purpose, native, told)
                    .await
            }
            Stage::S2 | Stage::I2
                if !self
                    .slate_exchanged_with(contact_id, uuid(slate.id()))
                    .await? =>
            {
                warn!(slate_id = %slate.id(), "answer from a contact for a slate not exchanged with it dropped");
                Ok(Handled::Stored)
            }
            Stage::S2 => {
                self.finalize_contact_answer(contact_id, &wire, &slate)
                    .await
            }
            Stage::I2 => self.finalize_contact_invoice(&wire, &slate).await,
            _ => {
                told.dropped = Some(QuarantineReason::UndecodableSlate);
                Ok(Handled::Stored)
            }
        }
    }

    /// Receives a contact's S1 and answers it through the outbox, when its slate id is free and
    /// the open receipt caps leave room. At a cap it is refused as one nobody asked for is:
    /// nothing is received, the contact is sent a `declined`, and no receipt is cancelled. A new
    /// one is then screened by the wallet ([`lepic_wallet::Wallet::screen_payment`]): refused,
    /// the contact is sent a `declined` with the payment check's note.
    async fn take_contact_payment(
        &self,
        contact_id: ContactId,
        wire: &WireSlate,
        slate: &lepic_slate::model::Slate,
        purpose: Option<Purpose>,
        native: bool,
        told: &mut Told,
    ) -> Result<lepic_epicbox::Handled, ContactError> {
        use lepic_epicbox::Handled;
        if !self
            .slate_free(contact_id, uuid(slate.id()), Some(TxDirection::Incoming))
            .await?
        {
            warn!("payment from a contact under a slate id in use dropped");
            return Ok(Handled::Stored);
        }
        // The contact's caps, the policy and the payment check are applied and the S1
        // received under the wallet's turn at payments nobody asked for, as on every lane, so
        // two passes at the last free place cannot both take one.
        let received = {
            let turn = self.wallet.take_unsolicited_turn().await;
            if !self
                .contact_receipt_room(contact_id, uuid(slate.id()))
                .await?
            {
                drop(turn);
                debug!("payment from a contact over the open receipt caps refused");
                return self.refuse_contact_slate(contact_id, slate, None).await;
            }
            let asked = Asked {
                account: None,
                via: Via::Contact,
                from: Some(contact_id.to_string()),
            };
            let screened = self
                .wallet
                .screen_payment(&turn, slate, asked, lepic_transport::file::FILE)
                .await;
            match screened {
                Ok(Screened::Take) => {}
                Ok(Screened::Refuse(note)) => {
                    drop(turn);
                    return self.refuse_contact_slate(contact_id, slate, note).await;
                }
                Err(error) => {
                    debug!(error = %ErrorChain(&error), "payment check of a contact's payment failed");
                    return Ok(Handled::Later);
                }
            }
            match self
                .wallet
                .receive(&file_method(), wire, ReceiveRequest::default())
                .await
            {
                Ok(received) => received,
                Err(ReceiveError::Node(_) | ReceiveError::Wallet(_)) => {
                    return Ok(Handled::Later);
                }
                Err(error) => {
                    debug!(error = %ErrorChain(&error), "slate from a contact refused");
                    told.dropped = Some(QuarantineReason::ReceiveRefused);
                    return Ok(Handled::Stored);
                }
            }
        };
        self.link_exchange(contact_id, received.tx_id, uuid(slate.id()))
            .await?;
        // A notice that came before this S1 applies now and marks the payment; it never keeps
        // the answer back.
        if !self.apply_early_notices(slate.id()).await {
            return Ok(Handled::Later);
        }
        self.send_answer(
            contact_id,
            uuid(slate.id()),
            SlateStage::Standard2,
            &received.reply,
            native,
        )
        .await?;
        let news = ContactSlateEvent {
            contact_id,
            tx_id: received.tx_id,
            slate_id: slate.id(),
            amount: slate.amount(),
        };
        self.wallet.emit(if purpose == Some(Purpose::Withdrawal) {
            Event::WithdrawalFromContact(news)
        } else {
            Event::SealedReceived(news)
        });
        Ok(Handled::Stored)
    }

    /// Finalizes and posts a contact's S2 answer to a payment this wallet sent it.
    async fn finalize_contact_answer(
        &self,
        contact_id: ContactId,
        wire: &WireSlate,
        slate: &lepic_slate::model::Slate,
    ) -> Result<lepic_epicbox::Handled, ContactError> {
        use lepic_epicbox::Handled;
        match self
            .wallet
            .finalize(&file_method(), wire, self.wallet.push_propagation())
            .await
        {
            Ok(finalized) => {
                self.wallet
                    .emit(Event::ContactPaymentFinalized(ContactSlateEvent {
                        contact_id,
                        tx_id: finalized.tx_id,
                        slate_id: finalized.slate.id(),
                        amount: finalized.slate.amount(),
                    }));
                Ok(Handled::Stored)
            }
            // Finalized and stored, but the node did not take it: the host hears of it and is
            // the only one to post it again. The message is settled, as in the Epicbox inbox.
            Err(
                lepic_wallet::finalize::FinalizeError::NotPosted { tx_id, source, .. }
                | lepic_wallet::finalize::FinalizeError::InputsReorged { tx_id, source, .. },
            ) => {
                warn!(tx_id = %tx_id, error = %ErrorChain(&source), "answer from a contact finalized but not posted");
                self.wallet
                    .emit(Event::ContactPaymentFinalized(ContactSlateEvent {
                        contact_id,
                        tx_id,
                        slate_id: slate.id(),
                        amount: slate.amount(),
                    }));
                Ok(Handled::Stored)
            }
            Err(error) if !lepic_wallet::inbox::finalize_is_permanent(&error) => Ok(Handled::Later),
            // The contact answered a send cancelled here and waits for it to be posted: it
            // hears of the cancel through its mailbox, as over Epicbox (ADR 0016).
            Err(
                error @ lepic_wallet::finalize::FinalizeError::NotFinalizable {
                    tx_id,
                    state: TxState::Cancelled,
                },
            ) => {
                debug!(slate_id = %slate.id(), error = %ErrorChain(&error), "answer from a contact to a cancelled send");
                if let Err(error) = self.wallet.notify_cancelled(tx_id, false).await {
                    warn!(tx_id = %tx_id, error = %ErrorChain(&error), "cancelled notice not queued for the contact");
                }
                Ok(Handled::Stored)
            }
            Err(error) => {
                warn!(slate_id = %slate.id(), error = %ErrorChain(&error), "answer from a contact not finalized");
                Ok(Handled::Stored)
            }
        }
    }

    /// Finalizes and posts a contact's I2, its payment of an invoice this wallet issued.
    async fn finalize_contact_invoice(
        &self,
        wire: &WireSlate,
        slate: &lepic_slate::model::Slate,
    ) -> Result<lepic_epicbox::Handled, ContactError> {
        use lepic_epicbox::Handled;
        match self
            .wallet
            .finalize_invoice(&file_method(), wire, self.wallet.push_propagation())
            .await
        {
            Ok(finalized) => {
                self.wallet.emit(Event::InvoiceFinalized(
                    lepic_wallet::event::FinalizedInvoice {
                        tx_id: finalized.tx_id,
                        slate_id: finalized.slate.id(),
                    },
                ));
                Ok(Handled::Stored)
            }
            Err(
                InvoiceError::NotPosted { tx_id, source, .. }
                | InvoiceError::InputsReorged { tx_id, source, .. },
            ) => {
                warn!(tx_id = %tx_id, error = %ErrorChain(&source), "payment from a contact finalized but not posted");
                self.wallet.emit(Event::InvoiceFinalized(
                    lepic_wallet::event::FinalizedInvoice {
                        tx_id,
                        slate_id: slate.id(),
                    },
                ));
                Ok(Handled::Stored)
            }
            Err(error) if !lepic_wallet::inbox::invoice_finalize_is_permanent(&error) => {
                Ok(Handled::Later)
            }
            // The contact paid an invoice that had ended here and waits with locked coins: it
            // hears again that the invoice is withdrawn, once while that notice waits.
            Err(
                error @ InvoiceError::NotFinalizable {
                    tx_id,
                    state: TxState::Cancelled | TxState::Expired,
                },
            ) => {
                debug!(slate_id = %slate.id(), error = %ErrorChain(&error), "payment from a contact of an ended invoice");
                if let Err(hold) = self.wallet.notify_withdrawn(tx_id).await {
                    warn!(tx_id = %tx_id, error = %ErrorChain(&hold), "withdrawn notice not queued for the contact");
                }
                Ok(Handled::Stored)
            }
            Err(error) => {
                warn!(slate_id = %slate.id(), error = %ErrorChain(&error), "payment from a contact not finalized");
                Ok(Handled::Stored)
            }
        }
    }

    /// Whether the slate `slate_id` belongs to an exchange with the contact, as the S1 or I1
    /// this wallet posted to its mailbox does: an answer from any other contact finishes
    /// nothing (RFC 0002 10.4).
    async fn slate_exchanged_with(
        &self,
        contact_id: ContactId,
        slate_id: Uuid,
    ) -> Result<bool, ContactError> {
        let session = self.wallet.session()?;
        self.contact_work(move |_, _| {
            Ok(session.store.read(|repos| slate_contact(repos, slate_id))? == Some(contact_id))
        })
        .await
    }

    /// Whether the contact may send a slate under `slate_id`; see `slate_free_for`.
    async fn slate_free(
        &self,
        contact_id: ContactId,
        slate_id: Uuid,
        repeat: Option<TxDirection>,
    ) -> Result<bool, ContactError> {
        let session = self.wallet.session()?;
        self.contact_work(move |_, _| {
            Ok(session
                .store
                .read(|repos| slate_free_for(repos, slate_id, contact_id, repeat))?)
        })
        .await
    }

    /// Refuses a contact's S1 or I1 nobody asked for, under the wallet policy's
    /// `refuse_unsolicited_payments` or `refuse_unsolicited_invoices` (ADR 0045), an S1 over
    /// the open receipt caps, and an I1 from a contact not verified or not allowed to send
    /// invoices: nothing is
    /// received or parked, and a sealed `declined` is sent to the contact's mailbox as a notice
    /// (ADR 0067). A slate sent again while its `declined` still waits in the outbox queues
    /// nothing more.
    async fn refuse_contact_slate(
        &self,
        contact_id: ContactId,
        slate: &lepic_slate::model::Slate,
        note: Option<Note>,
    ) -> Result<lepic_epicbox::Handled, ContactError> {
        let notice = Notice::Declined {
            slate_id: slate.id(),
            reason: None,
            note,
        };
        if self.send_contact_notice(contact_id, notice).await? {
            info!(slate_id = %slate.id(), "slate from a contact refused");
        } else {
            debug!("slate from a contact refused again; its declined still waits");
        }
        Ok(lepic_epicbox::Handled::Stored)
    }

    /// Whether a new S1 `slate_id` from the contact fits the open receipt caps the inbox keeps
    /// for senders (RFC 0002 12.5): at most the wallet policy's
    /// `max_open_receipts_per_sender` open from this contact and its `max_open_receipts` from
    /// all contacts, each counted while [`lepic_wallet::receipt_counts`] says so. One received
    /// before always fits, so its stored S2 goes back again.
    async fn contact_receipt_room(
        &self,
        contact_id: ContactId,
        slate_id: Uuid,
    ) -> Result<bool, ContactError> {
        let session = self.wallet.session()?;
        let policy = self.wallet.config().policy;
        let network = self.wallet.config().network;
        self.contact_work(move |_, _| {
            Ok(session.store.read(|repos| {
                if repos
                    .transaction_by_slate(slate_id, TxDirection::Incoming)?
                    .is_some()
                {
                    return Ok::<_, StoreError>(true);
                }
                let mut from_contact = 0usize;
                let mut from_contacts = 0usize;
                // A contact's receipts are recorded as exchanged over Epicbox.
                for receipt in repos.open_receipts(lepic_epicbox::TRANSPORT_ID.as_str())? {
                    let Some(slate) = repos
                        .transaction(receipt.id)?
                        .and_then(|entry| entry.slate_id)
                    else {
                        continue;
                    };
                    if !lepic_wallet::receipt_counts(repos, network, receipt.id, Some(slate))? {
                        continue;
                    }
                    match slate_contact(repos, slate)? {
                        Some(other) if other == contact_id => {
                            from_contact = from_contact.saturating_add(1);
                            from_contacts = from_contacts.saturating_add(1);
                        }
                        Some(_) => from_contacts = from_contacts.saturating_add(1),
                        None => {}
                    }
                }
                Ok(from_contact < policy.max_open_receipts_per_sender
                    && from_contacts < policy.max_open_receipts)
            })?)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn park_contact_invoice(
        &self,
        record: &ContactRecord,
        wire: &WireSlate,
        slate: &lepic_slate::model::Slate,
        purpose: Option<Purpose>,
        reference: Option<String>,
        expires: Option<u64>,
        native: bool,
    ) -> Result<(), ContactError> {
        let contact_id = record.contact_id;
        let session = self.wallet.session()?;
        let slate_uuid = uuid(slate.id());
        let bytes = wire.as_bytes().to_vec();
        let note = InvoiceNote {
            contact: hex::encode(&contact_id.0),
            purpose: purpose.map(purpose_byte),
            reference: reference.clone(),
            expires,
            native,
        };
        let parked = self
            .contact_work(move |ports, _| {
                let now = ports.clock.now();
                session.store.write(|repos| {
                    let mailbox = repos
                        .contact_mailbox(contact_id)?
                        .ok_or(ContactError::UnknownContact)?;
                    // The parking cap counts per contact, never per mailbox the contact names.
                    let sender_key = contact_sender_key(contact_id);
                    if repos.pending_invoice(slate_uuid)?.is_some()
                        || !slate_free_for(repos, slate_uuid, contact_id, None)?
                    {
                        return Ok(false);
                    }
                    match repos.park_invoice(&PendingInvoice {
                        slate_id: slate_uuid,
                        sender_key,
                        sender_address: mailbox.peer_mailbox,
                        received_at: now,
                        status: PendingInvoiceStatus::Parked,
                        codec: lepic_legacy_slate::v3_json::LEGACY_V3_JSON
                            .as_str()
                            .to_owned(),
                        bytes,
                    }) {
                        Ok(()) => {}
                        Err(StoreError::InvoiceCapReached { .. }) => {
                            warn!("invoice from a contact dropped over the parking cap");
                            return Ok(false);
                        }
                        Err(error) => return Err(error.into()),
                    }
                    let text = serde_json::to_string(&note).map_err(|_| StoreError::Corrupt {
                        record: lepic_store::Record::Contact,
                        field: "invoice note",
                    })?;
                    repos.put_setting(&format!("{INVOICE_PREFIX}{slate_uuid}"), &text)?;
                    Ok(link_slate(repos, slate_uuid, contact_id)?)
                })
            })
            .await?;
        if parked {
            info!("invoice from a contact parked");
            self.wallet
                .emit(Event::InvoiceFromContact(ContactInvoiceEvent {
                    contact_id,
                    slate_id: slate.id(),
                    amount: slate.amount(),
                    purpose,
                    reference,
                    expires,
                    message: lepic_wallet::epicbox_invoice::issuer_message(slate),
                }));
        }
        Ok(())
    }

    /// Takes a sealed notice from a contact's mailbox (RFC 0002 11.4), handed to
    /// [`lepic_wallet::Wallet::take_notice`] from the pairing, private or not. The status kinds
    /// it hands back apply to the pairing here. No notice changes a payment (ADR 0067).
    pub(crate) async fn take_contact_notice(
        &self,
        record: &ContactRecord,
        body: &[u8],
        told: &mut Told,
    ) -> Result<lepic_epicbox::Handled, ContactError> {
        use lepic_epicbox::Handled;
        let Ok(text) = std::str::from_utf8(body) else {
            told.dropped = Some(QuarantineReason::UnknownNotice);
            return Ok(Handled::Stored);
        };
        let notice = match classify_text(text) {
            Payload::Notice(notice) => notice,
            // A private pairing takes no other notice.
            _ if super::private::is_private(record) => return Ok(Handled::Stored),
            _ => {
                told.dropped = Some(QuarantineReason::UnknownNotice);
                return Ok(Handled::Stored);
            }
        };
        let from = if super::private::is_private(record) {
            NoticeFrom::PrivatePairing(record.contact_id)
        } else {
            NoticeFrom::Pairing(record.contact_id)
        };
        let Ok(taken) = self.wallet.take_notice(notice.clone(), from).await else {
            return Ok(Handled::Later);
        };
        match taken {
            Taken::Contact if notice == Notice::Unpaired => {
                self.take_unpaired(record.contact_id).await?;
            }
            Taken::Contact => self.take_status(record.contact_id, notice).await?,
            Taken::Buffered => told.buffered = told.buffered.saturating_add(1),
            Taken::Refused | Taken::Dropped | Taken::Noted | Taken::Raised => {}
        }
        Ok(Handled::Stored)
    }

    /// Applies the notices that came before a slate just stored. Returns `false` when that has
    /// to wait, for the message to be taken again.
    async fn apply_early_notices(&self, slate_id: SlateId) -> bool {
        self.wallet.apply_early_notices(slate_id).await.is_ok()
    }

    /// Declines one invoice parked from a contact (RFC 0002 11.1): it is deleted and never paid,
    /// and a sealed `declined` for it is queued for the contact's mailbox, posted by the next
    /// outbox run or collecting cycle.
    ///
    /// Fails with [`ContactError::Invoice`] carrying [`InvoiceError::NotParked`] when no unpaid
    /// invoice from a contact with that id waits, and as the store does.
    #[instrument(skip_all, fields(wallet = %self.wallet.config().name, slate_id = %slate_id))]
    pub async fn contact_decline_invoice(&self, slate_id: SlateId) -> Result<(), ContactError> {
        let session = self.wallet.session()?;
        let slate_uuid = uuid(slate_id);
        let contact_id = self
            .contact_work(move |_, _| {
                session.store.write(|repos| {
                    let parked = repos
                        .pending_invoice(slate_uuid)?
                        .is_some_and(|invoice| invoice.status == PendingInvoiceStatus::Parked);
                    let Some(contact_id) = slate_contact(repos, slate_uuid)?.filter(|_| parked)
                    else {
                        return Err(ContactError::Invoice(InvoiceError::NotParked { slate_id }));
                    };
                    repos.delete_pending_invoice(slate_uuid)?;
                    repos.delete_setting(&format!("{INVOICE_PREFIX}{slate_uuid}"))?;
                    Ok(contact_id)
                })
            })
            .await?;
        info!("contact invoice declined");
        self.tell_declined(contact_id, slate_id).await;
        Ok(())
    }

    /// Queues the sealed `declined` of an invoice already deleted. A failure is only logged: the
    /// invoice stays declined, and the issuer's copy ends at its cutoff.
    async fn tell_declined(&self, contact_id: ContactId, slate_id: SlateId) {
        let notice = Notice::Declined {
            slate_id,
            reason: None,
            note: None,
        };
        if let Err(error) = self.send_contact_notice(contact_id, notice).await {
            warn!(%slate_id, error = %error, "issuer not told that its invoice was declined");
        }
    }

    /// Declines and deletes every unpaid invoice parked from the contact (RFC 0002 11.1), each
    /// with a sealed `declined`. Returns how many.
    pub(crate) async fn decline_contact_invoices(
        &self,
        contact_id: ContactId,
    ) -> Result<usize, ContactError> {
        let session = self.wallet.session()?;
        let declined = self
            .contact_work(move |_, _| {
                Ok(session
                    .store
                    .write(|repos| drop_contact_invoices(repos, contact_id))?)
            })
            .await?;
        for slate_id in &declined {
            self.tell_declined(contact_id, SlateId::from_bytes(slate_id.into_bytes()))
                .await;
        }
        Ok(declined.len())
    }
}

#[cfg(test)]
mod tests {
    // Tests may unwrap (docs/rules.md).
    #![allow(clippy::unwrap_used)]

    use super::*;
    use lepic_primitives::amount::Amount;
    use lepic_store::{AccountIndex, AccountRecord, MemoryStore, StoreKeys, TransactionEntry};
    use lepic_wallet::contact_link::link_tx;

    const ANNA: ContactId = ContactId([1; 16]);
    const BEN: ContactId = ContactId([2; 16]);
    const SLATE: Uuid = Uuid::from_u128(7);

    fn entry(direction: TxDirection) -> TransactionEntry {
        TransactionEntry {
            account: AccountIndex(0),
            direction,
            state: TxState::Received,
            slate_id: Some(SLATE),
            transport: None,
            amount_credited: Amount::new(5),
            amount_debited: Amount::new(0),
            fee: None,
            created_at: Timestamp::UNIX_EPOCH,
            updated_at: Timestamp::UNIX_EPOCH,
        }
    }

    fn store_with(direction: TxDirection) -> (MemoryStore, TxId) {
        let store = MemoryStore::new(StoreKeys::from_bytes([0; 32], [0; 32]));
        let tx_id = store
            .write(|repos| {
                repos.put_account(&AccountRecord {
                    index: AccountIndex(0),
                    label: "default".to_owned(),
                    next_child: 0,
                })?;
                repos.insert_transaction(&entry(direction))
            })
            .unwrap();
        (store, tx_id)
    }

    fn free(store: &MemoryStore, contact: ContactId) -> bool {
        store
            .read(|repos| slate_free_for(repos, SLATE, contact, Some(TxDirection::Incoming)))
            .unwrap()
    }

    #[test]
    fn a_stored_receive_with_no_link_is_a_repeat_that_links_it() {
        let (store, tx_id) = store_with(TxDirection::Incoming);
        assert!(free(&store, ANNA));
        store
            .write(|repos| {
                assert!(link_slate(repos, SLATE, ANNA)?);
                link_tx(repos, tx_id, ANNA)
            })
            .unwrap();
        let linked = store.read(|repos| tx_contact(repos, tx_id)).unwrap();
        assert_eq!(linked, Some(ANNA));
        // A repeat of a linked receive is still the contact's, and no one else's.
        assert!(free(&store, ANNA));
        assert!(!free(&store, BEN));
    }

    #[test]
    fn a_receive_linked_to_another_contact_is_not_free() {
        let (store, tx_id) = store_with(TxDirection::Incoming);
        store
            .write(|repos| {
                link_slate(repos, SLATE, BEN)?;
                link_tx(repos, tx_id, BEN)
            })
            .unwrap();
        assert!(!free(&store, ANNA));
    }

    #[test]
    fn an_unlinked_outgoing_transaction_is_never_a_repeat() {
        let (store, _) = store_with(TxDirection::Outgoing);
        assert!(!free(&store, ANNA));
    }
}
