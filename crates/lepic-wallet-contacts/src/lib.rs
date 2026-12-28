// SPDX-License-Identifier: Apache-2.0
//! The contact engine of a LEPIC wallet: pairing (RFC 0002), contact mailboxes, sealed slates,
//! contact invoices, app payloads, and native slates to listeners, epic1 addresses and in person
//! (RFC 0003).
//!
//! A host borrows a wallet as [`ContactBook`] with [`WalletContacts::contact_book`], and
//! [`install`] gives the engine of `lepic-wallet` what it takes from this crate. A pairing record
//! holds no secret: the keys for a contact come from the seed, the account, the record's slot and
//! its box salt.
//!
//! The crate's `README.md` describes pairing, collecting and each way a slate travels.

mod address_proof;
mod check;
mod collect;
mod delivery;
mod direct;
mod domain;
mod epic1;
mod epic1_receipt;
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod epic1_testing;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod error_samples;
mod hex;
mod in_person;
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod in_person_testing;
mod invoice_link;
mod invoices;
mod key_schedule;
mod keycheck;
mod keys;
mod mailboxes;
mod manage;
mod native;
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod native_testing;
mod notice_out;
mod outbox;
mod pairing;
mod payload;
mod private;
mod pushed;
mod quarantine;
mod relay;
mod retry_after;
mod sealed;
mod status;

use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use jiff::Timestamp;
use lepic_epicbox::{MailboxError, RelayEndpoint};
use lepic_methods::epicbox::Epicbox;
use lepic_node::NodeApi;
use lepic_store::{
    AccountIndex, ContactId, ContactState, PairingId, Repositories, SealMode, StoreError,
};
use lepic_wallet::Wallet;
use lepic_wallet::error::WalletError;
use lepic_wallet::extension::ContactNotices;
use lepic_wallet::finalize::FinalizeError;
use lepic_wallet::invoice::InvoiceError;
use lepic_wallet::method::Method;
use lepic_wallet::notice::Notice;
use lepic_wallet::ports::{SecretVault, StoreOpener};
use lepic_wallet::send::{CarriedSend, SendError, StoreCarried};
use thiserror::Error;

pub use collect::{CollectReport, CollectTrigger};
#[cfg(feature = "tor")]
pub use direct::onion_dialer;
pub use direct::{DirectHandler, Epic1Keys, InPersonDirect, InPersonInbox, InboxRoute};
pub use domain::{
    Claim, DOMAIN_FILE_MAX, DomainFile, DomainRefused, DomainSigner, DomainVerdict,
    RequestSignError, RequestVerdict, request_claim, verify, verify_request,
};
pub use epic1::{
    EPIC1_TTL_BLOCKS, Epic1AnswerView, Epic1Attempt, Epic1LinkIssued, Epic1LinkRequest,
    Epic1NotRead, Epic1Paid, Epic1PayRequest, Epic1Read, Epic1Refusal, Epic1Restored,
    NotReadReason,
};
pub use epic1_receipt::{
    Epic1Receipt, MAX_RECEIPT_LEN, RECEIPT_MEDIA_TYPE, RECEIPT_TYPE, RECEIPT_VERSION,
    ReceiptOnChain, ReceiptVerdict,
};
pub use in_person::{
    ClaimSigner, IN_PERSON_TTL_BLOCKS, InPersonAnswerView, InPersonCode, InPersonCodeView,
    InPersonInvoiceRequest, InPersonPaid, InPersonPostOutcome, InPersonPosted, InPersonRead,
    InPersonRefusal, InPersonRoutePost, InPersonTaken, in_person_request_verify,
};
pub use invoice_link::{
    INVOICE_LINK_PREFIX, InvoiceLinkError, MAX_INVOICE_LINK_LEN, invoice_link, parse_invoice_link,
};
pub use invoices::{ContactInvoice, InvoiceDetails, SAME_AMOUNT_WINDOW};
pub use key_schedule::{
    BOX_SALT_LEN, ContactKeyError, ContactKeys, ContactRoot, PRIVATE_SLOT_BASE, ReplyKey,
    SLOT_COUNT, contact_root, key_check_tag, pairing_mailbox_keys,
};
pub use keycheck::{KEY_CHECK_WINDOW, KeyCheckStart, KeysDecision};
/// Why a card or envelope could not be built, which [`ContactError::Encode`] carries.
pub use lepic_contact::EncodeError as ContactEncodeError;
pub use lepic_contact::PaymentFile;
/// The contact formats a host names in these calls.
pub use lepic_contact::{
    ContactKind, ContactName, DomainName, Network as ContactNetwork, PairingClass, Purpose,
    Refusal, SasSymbol, VerifyingKey,
};
/// An epic1 link read from its text, which writes the text of its QR code.
pub use lepic_epic1::{Epic1Error, Epic1Link, LinkError};
/// The entries an epic1 link carries, which [`Epic1LinkRequest`] takes.
pub use lepic_epic1::{MethodId, RouteEntry};
/// The client that posts an envelope to a listener's inbox, and how it dials.
pub use lepic_peer::{
    AddressClass, PeerClient, PeerClientError, PeerClientSettings, PeerDialFuture, PeerDialer,
    PeerStream,
};
/// The `BEGINEPICTX.` text of an in-person answer, to show instead of its bytes.
pub use lepic_seal::armor_tx;
pub use lepic_store::PairingEndReason;
pub use lepic_store::PairingRole;
pub use lepic_wallet::event::PairingFailure;
pub use mailboxes::{
    ListedMailbox, MAX_MAILBOXES, MailboxList, MailboxListError, MailboxOrigin, MailboxStatus,
    parse_mailbox,
};
pub use manage::{MAX_APP_CONTACT_LEN, MAX_BACKUP_LEN, MAX_HOME_DRAIN, PendingPairingView};
pub use outbox::{
    MailboxRefusal, NOT_POSTED_AFTER, OUTBOX_STUCK_AFTER, OutboxReport, OutboxView, PaymentPost,
    RefusedPost, StuckPayment,
};
pub use pairing::{
    AcceptOutcome, AcceptRequest, InviteExpiry, InviteOffer, InvitePreview, InviteRequest,
    LinkOutcome, SasDecision,
};
pub use payload::{
    ContactPayload, MAX_APP_PAYLOAD_LEN, MAX_KEPT_PAYLOADS, MAX_KEPT_PAYLOADS_PER_CONTACT,
    PayloadId, PostedPayload,
};
pub use quarantine::{QuarantineReason, QuarantineRetry, QuarantinedMessage};
pub use relay::mailbox_host;
pub use retry_after::{mailbox_of, retry_after_of};
pub use sealed::{
    EpictxView, SEAL_LAPSE, SealedAnswer, SealedPayment, SealedReceived, SealedSlate, is_epictx,
    payment_file,
};
pub use status::{NEVER_FINISHED_AFTER, PairingStatus, STATUS_NOTICES, status_of};

/// The contact engine of one wallet: pairing, contact mailboxes, sealed slates, contact
/// invoices, key checks and app payloads.
pub struct ContactBook<'w, N, S: StoreOpener, V> {
    wallet: &'w Wallet<N, S, V>,
}

/// Borrows a wallet's contact engine.
pub trait WalletContacts<N, S: StoreOpener, V> {
    fn contact_book(&self) -> ContactBook<'_, N, S, V>;
}

impl<N, S: StoreOpener, V> WalletContacts<N, S, V> for Wallet<N, S, V> {
    fn contact_book(&self) -> ContactBook<'_, N, S, V> {
        ContactBook { wallet: self }
    }
}

/// Gives `wallet` what the engine takes from the contact engine: notices about a contact's
/// slates, sealed into the contact's mailbox. Call it once for each wallet handle, before its
/// first send.
pub fn install<N, S, V>(wallet: &Wallet<N, S, V>)
where
    N: NodeApi + 'static,
    S: StoreOpener + 'static,
    V: SecretVault + 'static,
{
    wallet.set_contact_notices(Arc::new(SealedNotices));
}

/// The engine's hook for notices about a contact's slates: sealed into the contact's mailbox.
struct SealedNotices;

impl<N, S, V> ContactNotices<N, S, V> for SealedNotices
where
    N: NodeApi + 'static,
    S: StoreOpener + 'static,
    V: SecretVault + 'static,
{
    fn queue<'a>(
        &'a self,
        wallet: &'a Wallet<N, S, V>,
        contact: ContactId,
        notice: Notice,
    ) -> BoxFuture<'a, Result<(), Box<dyn std::error::Error + Send + Sync>>> {
        Box::pin(async move {
            wallet
                .contact_book()
                .send_contact_notice(contact, notice)
                .await
                .map(|_queued| ())
                .map_err(|error| Box::new(error) as Box<dyn std::error::Error + Send + Sync>)
        })
    }

    fn queue_to_address<'a>(
        &'a self,
        wallet: &'a Wallet<N, S, V>,
        notice: Notice,
    ) -> BoxFuture<'a, Result<(), Box<dyn std::error::Error + Send + Sync>>> {
        Box::pin(async move {
            wallet
                .contact_book()
                .send_payer_notice(notice)
                .await
                .map_err(|error| Box::new(error) as Box<dyn std::error::Error + Send + Sync>)
        })
    }
}

/// How long an inviter keeps reading its reply mailbox after the invite expired, for the clock
/// skew of RFC 0002 C-26. Also the skew an invitee allows an invite's expiry.
pub const CLOCK_SKEW: Duration = Duration::from_secs(10 * 60);

/// How long an invitee waits for the confirm after replying (RFC 0002 8.2), at the least: it
/// also waits as long as the inviter may still take the reply, see [`LATE_DRAIN_WAIT`].
pub const CONFIRM_WAIT: Duration = Duration::from_secs(60 * 60);

/// How long past its deadline a pairing in progress waits for one read of its home relay. A
/// reply or confirm that reached the relay in time is still taken when the relay did not answer
/// or the app was closed at the deadline; the pairing ends at the first read that starts after
/// the deadline, or after this wait without one.
pub const LATE_DRAIN_WAIT: Duration = Duration::from_secs(60 * 60);

/// Contact updates (type 05) accepted from one contact in a day (RFC 0002 8.5).
pub const UPDATES_PER_CONTACT_PER_DAY: usize = 3;

/// Contact updates accepted from all contacts together in an hour (RFC 0002 8.5).
pub const UPDATES_PER_HOUR: usize = 100;

/// Whether the wallet may reach relays for contacts (RFC 0002 8.7). Mailboxes are the
/// transport of every contact, device, epic1, in-person and pairing call; a switch for the
/// classic Epicbox address does not reach them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayMode {
    Online,
    /// The user chose Offline: nothing connects anywhere.
    Offline,
}

/// What the delivery layer reaches mailboxes with: the wallet's Epicbox transport, whose
/// connector every read and post uses and whose relay is the legacy Epicbox address's own host,
/// the mailbox list all native mail goes to, whether mailboxes may be reached at all, and the
/// wallet's Tor for posts on a link's `tor` entries.
#[derive(Clone)]
pub struct ContactRelays {
    pub epicbox: Epicbox,
    /// The mailbox list, which the caller gives with [`ContactRelays::with_mailboxes`]. Until
    /// then it holds the Epicbox relay alone.
    pub mailboxes: MailboxList,
    pub mode: RelayMode,
    /// How a post on a `tor` entry reaches its onion, which the caller gives with
    /// [`ContactRelays::with_tor`] where the wallet already runs Tor. Without it a `tor` entry
    /// is never posted: it fails and the payment's next entry is posted.
    pub tor: Option<TorPosting>,
    /// Whether the wallet expects Tor, running or not, which the caller gives with
    /// [`ContactRelays::with_tor_expected`]. While it does, a link's `http` entries, which
    /// connect directly, are never posted ([`crate::Epic1Refusal::TorExpected`]).
    pub tor_expected: bool,
}

/// The host's check of an onion before it is dialled, such as its checksum.
pub type OnionCheck = fn(&str) -> Result<(), Box<dyn std::error::Error + Send + Sync>>;

/// The wallet's Tor, for posts on `tor` entries.
#[derive(Clone)]
pub struct TorPosting {
    pub dialer: Arc<dyn PeerDialer>,
    /// Refuses an onion before anything is dialled: the post fails with no connection made.
    pub check_onion: OnionCheck,
}

impl ContactRelays {
    /// The relays for `epicbox`, with its relay as the only mailbox and no Tor.
    pub fn new(epicbox: Epicbox, mode: RelayMode) -> Self {
        let mailboxes = MailboxList::of_one(epicbox.settings().endpoint.clone());
        Self {
            epicbox,
            mailboxes,
            mode,
            tor: None,
            tor_expected: false,
        }
    }

    /// These relays with `mailboxes` as the mailbox list.
    #[must_use]
    pub fn with_mailboxes(mut self, mailboxes: MailboxList) -> Self {
        self.mailboxes = mailboxes;
        self
    }

    /// These relays posting `tor` entries through `dialer`, after `check_onion` took the onion.
    #[must_use]
    pub fn with_tor(mut self, dialer: Arc<dyn PeerDialer>, check_onion: OnionCheck) -> Self {
        self.tor = Some(TorPosting {
            dialer,
            check_onion,
        });
        self
    }

    /// These relays with Tor expected when `expected` is: a link's `http` entries are then
    /// refused instead of connecting directly.
    #[must_use]
    pub fn with_tor_expected(mut self, expected: bool) -> Self {
        self.tor_expected = expected;
        self
    }

    /// The mailboxes of the list, in its order ([`MailboxList::listed`]).
    pub fn list(&self) -> Vec<RelayEndpoint> {
        self.mailboxes.endpoints()
    }

    /// The legacy Epicbox server, the host of the payments address a card names (tag 09); `None`
    /// when the wallet has none. A host with no server is given as a name under `invalid`, the
    /// top-level domain RFC 2606 reserves so that it never resolves.
    pub fn legacy_endpoint(&self) -> Option<&RelayEndpoint> {
        let endpoint = &self.epicbox.settings().endpoint;
        let domain = endpoint
            .domain()
            .as_str()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        (domain != "invalid" && !domain.ends_with(".invalid")).then_some(endpoint)
    }

    /// The mailbox an invite, a card or an in-person code names as the one home relay its
    /// field carries: the first of the list.
    pub(crate) fn home(&self) -> RelayEndpoint {
        self.list()
            .into_iter()
            .next()
            .unwrap_or_else(|| self.epicbox.settings().endpoint.clone())
    }
}

impl std::fmt::Debug for ContactRelays {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContactRelays")
            .field("relay", &self.epicbox.settings().endpoint)
            .field("mailboxes", &self.mailboxes)
            .field("mode", &self.mode)
            .field("tor", &self.tor.is_some())
            .field("tor_expected", &self.tor_expected)
            .finish()
    }
}

/// A paired contact as the host shows it. Holds no key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactView {
    pub contact_id: ContactId,
    pub account: AccountIndex,
    /// The user's own name for the contact, empty until the user gives one: the host asks,
    /// and shows `claimed_name` only as what the contact calls itself (RFC 0002 6.1).
    pub label: String,
    /// The name the contact gives itself, shown only as "calls themselves".
    pub claimed_name: Option<String>,
    /// Deprecated: always written for wallets that read it, never to be read for meaning;
    /// to be removed (docs/adr/0041 or RFC 0002 6.1).
    pub kind: Option<ContactKind>,
    pub state: ContactState,
    /// The four SAS entries, to show the check again.
    pub sas: Option<[SasSymbol; 4]>,
    pub verified_at: Option<Timestamp>,
    pub allow_invoices: bool,
    pub seal: SealMode,
    pub app_contact: Option<String>,
    /// The relay where the contact's messages to this wallet wait.
    pub home_relay: Option<String>,
    /// The record came from a backup and may also live on another device (RFC 0002 9.5).
    pub imported_from_backup: bool,
    /// No envelope from the contact opened in [`SEAL_LAPSE`]: a sealed send should warn that
    /// the contact needs LEPIC to open it (RFC 0002 9.4).
    pub lapsed: bool,
    /// When an envelope from the contact was last opened, if ever: of a contact's several
    /// pairings, the one it uses is the one heard from last.
    pub last_sealed_in: Option<Timestamp>,
    /// The relay, `domain:port`, a contact update asked to move to and the contact has not
    /// been moved to: derived from the stored card and the mailbox in use. Apply it with
    /// [`ContactBook::apply_relay_move`].
    pub requested_relay: Option<String>,
    /// The contact removed this pairing on its side and said so: nothing sent through it
    /// arrives any more. The same as `ended_reason` being [`PairingEndReason::Unpaired`].
    pub removed_by_peer: bool,
    /// The contact's payments address, `key@relay`, only when an address proof of this
    /// pairing verified; a later proof that fails keeps it. `None` for a contact that proved
    /// none.
    pub payments_address: Option<String>,
    pub created_at: Timestamp,
    /// Where the pairing stands, derived from the record.
    pub status: PairingStatus,
    /// When the contact was first heard in this pairing.
    pub peer_heard_at: Option<Timestamp>,
    /// When the contact's match verdict for this pairing's words was accepted.
    pub peer_verified_at: Option<Timestamp>,
    /// The features the contact claimed in this pairing; 0 when none were received.
    pub peer_features: u32,
    /// The profile the contact sent: `peer_features` from bit 16 up, moved down. LEPIC never
    /// reads a bit of it; the host names them.
    pub peer_profile: u32,
    /// The capability bits on the contact's card (bit 1 pays invoices, bit 2 issues them); 0
    /// before a card arrives. `contact_issue_invoice` refuses a contact without bit 1.
    pub peer_caps: u16,
    /// The domain the contact claimed in this pairing, unverified: the host proves it with
    /// `domain_verify` against the domain's well-known file.
    pub peer_domain: Option<String>,
    /// The claim as received (extension 0x83), kept so a host can verify it later.
    pub peer_domain_attestation: Option<Vec<u8>>,
    /// The X25519 encryption key (card tag 05) of the contact's stored card; `None` before
    /// the contact's card arrived. A completed pairing shows the contact holds it, so a host
    /// may recognise a service by it.
    pub peer_enc_key: Option<[u8; 32]>,
    pub ended_reason: Option<PairingEndReason>,
    pub ended_at: Option<Timestamp>,
    /// Something is under way with this contact: a message waiting to go out, a payment not yet
    /// finished, or an invoice from it waiting for an answer. The rule collecting uses to keep a
    /// contact that something waits on.
    pub awaiting: bool,
}

/// A pairing that ended in a collecting cycle; its record is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndedPairing {
    pub contact_id: ContactId,
    pub reason: PairingEndReason,
}

/// Why a pairing operation failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ContactError {
    #[error(transparent)]
    Wallet(#[from] WalletError),
    /// The user chose Offline; nothing was sent or fetched.
    #[error("the wallet is offline")]
    Offline,
    #[error("epicbox transport serves another network than the wallet")]
    NetworkMismatch,
    #[error("pairing text was refused")]
    Decode(#[source] lepic_contact::DecodeError),
    #[error("pairing message could not be built")]
    Encode(#[source] lepic_contact::EncodeError),
    #[error("contact key derivation failed")]
    Keys(#[source] crate::key_schedule::ContactKeyError),
    #[error("name is not allowed")]
    Name(#[source] lepic_contact::TextError),
    #[error("relay address is not a domain with an optional port")]
    RelayAddress,
    /// The invite expired, also allowing for clock skew.
    #[error("the invite has expired")]
    InviteExpired,
    /// The card or reply belongs to a contact this wallet holds already, or to this wallet.
    #[error("this contact is already paired")]
    AlreadyPaired,
    /// The pairing proves another payments address than the one given.
    #[error("the pairing proves another address")]
    OtherAddress,
    /// An address was given, and the pairing proves none.
    #[error("the pairing proves no address")]
    AddressProofMissing,
    #[error("no such contact")]
    UnknownContact,
    #[error("no such pairing in progress")]
    UnknownPairing,
    /// Invoices can be allowed only from a contact whose SAS the user confirmed. Payloads pass
    /// over a contact pairing once paired, over a private pairing once verified.
    #[error("the contact is not verified")]
    NotVerified,
    /// The relay could not be reached or broke off. Nothing that was not stored is lost.
    #[error("relay failed")]
    Relay(#[source] MailboxError),
    /// No mailbox of the list could be read; the first, `domain:port`, is named. It did not
    /// answer or does not offer mux/1.
    #[error("relay {0} was not read: it did not answer or does not offer mux/1")]
    RelayNotRead(String),
    /// A payment to the delivery mailbox was asked through the list, and the list holds no
    /// shipped mailbox: nothing says the payee reads any of it. Nothing was sent or stored.
    /// `shipped` names the shipped mailboxes as the host app names them.
    #[error(
        "the payer and the payee need one mailbox in common; add one of the shipped mailboxes ({}) or give the payee's",
        .shipped.join(", ")
    )]
    NoSharedMailbox { shipped: Vec<String> },
    /// A mailbox given or set for the list was refused.
    #[error("mailbox list")]
    Mailboxes(#[source] MailboxListError),
    /// Sealing is off for the contact, or its card says it cannot open sealed files.
    #[error("the contact does not take sealed slates")]
    SealOff,
    #[error("no such transaction with a slate")]
    UnknownTransaction,
    /// No key of this wallet matches, or the signer is not the contact of the key that matched:
    /// the text was sealed for another wallet or install.
    #[error("sealed for another wallet or install")]
    NotForThisInstall,
    #[error("the sealed text cannot be opened")]
    CannotOpen,
    #[error("the sealed text holds no slate")]
    NotASlate,
    #[error("a slate at stage {0} is not taken here")]
    Stage(lepic_slate::stage::Stage),
    #[error("slate was not received")]
    Receive(#[source] lepic_wallet::receive::ReceiveError),
    #[error("invoice was not handled")]
    Invoice(#[source] lepic_wallet::invoice::InvoiceError),
    #[error("slate was not finalized")]
    Finalize(#[source] FinalizeError),
    #[error("payment was not sent")]
    Send(#[source] lepic_wallet::send::SendError),
    /// A payment to a contact was stored and its inputs locked, a later step failed, and
    /// cancelling it failed as well: it stays stored until it is cancelled with
    /// `Wallet::cancel` or sent again. `cause` is what failed first.
    #[error("{cause}; transaction {tx_id} is still stored and could not be cancelled: {cancel}")]
    NotCancelled {
        tx_id: lepic_store::TxId,
        cause: Box<ContactError>,
        cancel: WalletError,
    },
    /// The slate file of a payment to a contact was not written, and the payment was cancelled.
    #[error("the slate was not written, so the payment was cancelled")]
    NotWritten(#[source] lepic_transport::error::TransportError),
    /// The text is larger than this call reads.
    #[error("text is larger than {max} bytes")]
    TooLarge { max: usize },
    /// A card, invite or envelope this wallet stored or made itself could not be read: damaged
    /// data, not the user's input.
    #[error("data this wallet stored could not be read")]
    StoredData(#[source] lepic_contact::DecodeError),
    /// A key check is allowed once per pairing and per slot, within a day of the new pairing.
    #[error("no key check is allowed for these pairings now")]
    KeyCheckRefused,
    /// Not produced; kept for its error code.
    #[error("no invite found for these words")]
    WordsNotFound,
    /// The contact's card says it does not pay invoices.
    #[error("the contact does not pay invoices")]
    DoesNotPayInvoices,
    /// The call is for the other pairing class: an invite answered as the class it is not, words
    /// offered for a private pairing, or a contact call for a private pairing and the other way
    /// round.
    #[error("the pairing is of another class")]
    WrongClass,
    /// Every private pairing slot of this store is used.
    #[error("no private pairing slot is left")]
    NoFreeSlot,
    /// The pairing ended: nothing new goes through it.
    #[error("the pairing ended")]
    Ended,
    /// The inviter's card names another kind than its invite did: nothing is stored.
    #[error("the card names another kind than the invite")]
    KindDiffers,
    /// A pairing with that wallet is in progress or waits for it.
    #[error("a pairing with this wallet is in progress")]
    PairingInProgress,
    /// This wallet's own pairing with the same wallet wins under the lower-key rule: wait for
    /// its answer.
    #[error("a crossed pairing with this wallet wins")]
    Crossed,
    /// The contact's wallet has not been heard in this pairing yet.
    #[error("the pairing waits for the contact's wallet")]
    Waiting,
    /// The relay given is not the one the contact's stored card asked to move to, or the
    /// contact asked for no move.
    #[error("the contact asked for no move to this relay")]
    RelayMoveNotRequested,
    /// The domain this wallet is set to claim is not a valid domain name.
    #[error("the configured domain is not valid")]
    Domain(#[source] lepic_contact::DomainError),
    /// The call needs a domain and the wallet is configured with none.
    #[error("the wallet claims no domain")]
    NoDomainConfigured,
    /// The contact claimed no domain in its pairing, or its stored claim cannot be read.
    #[error("the contact claimed no domain")]
    NoDomainClaim,
    /// A `lepic.v1` slate was refused.
    #[error("the slate code was refused")]
    Native(#[source] lepic_native_slate::NativeError),
    /// An in-person code or answer was refused.
    #[error("in-person slate refused: {0}")]
    InPerson(InPersonRefusal),
    /// A payment to an epic1 address, or a link to one, was refused.
    #[error("epic1 payment refused: {0}")]
    Epic1(Epic1Refusal),
    /// The text is not an epic1 link.
    #[error("not an epic1 link")]
    Epic1Link(#[source] lepic_epic1::LinkError),
    /// Hex digits only: a saved transaction another Epic wallet keeps in its `saved_txs`
    /// directory, never a slate (RFC 0003 5.12).
    #[error("not a payment file: a record another Epic wallet keeps")]
    SavedTransaction,
    /// Neither armored text nor a JSON slate (RFC 0003 5.12).
    #[error("not a payment file")]
    NotPaymentFile,
}

impl From<StoreError> for ContactError {
    fn from(error: StoreError) -> Self {
        Self::Wallet(WalletError::Store(error))
    }
}

/// The method contact slates are encoded and decoded with: sealed text and contact mailboxes
/// carry them as files do.
pub(crate) fn file_method() -> Arc<dyn Method> {
    Arc::new(lepic_transport::file::FileTransport::new())
}

pub(crate) fn new_id<R: rand_core::CryptoRng + ?Sized>(rng: &mut R) -> [u8; 16] {
    let mut id = [0u8; 16];
    rng.fill_bytes(&mut id);
    id
}

/// The id of the pairing in progress that belongs to a contact record: the same bytes, so
/// either finds the other.
pub(crate) fn pairing_id_of(contact: ContactId) -> PairingId {
    PairingId(contact.0)
}

/// `store` as what a send, an invoice or an invoice payment stores in its own write. Its error
/// comes back through [`send_error`] or [`invoice_error`].
pub(crate) fn carry<F>(store: F) -> StoreCarried
where
    F: Fn(
            &mut dyn Repositories,
            CarriedSend<'_>,
            &mut (dyn rand_core::CryptoRng + Send),
        ) -> Result<(), ContactError>
        + Send
        + Sync
        + 'static,
{
    Arc::new(move |repos, send, rng| {
        store(repos, send, rng)
            .map_err(|error| Box::new(error) as Box<dyn std::error::Error + Send + Sync>)
    })
}

/// The error of a send, or the one its [`carry`] ended with.
pub(crate) fn send_error(error: SendError) -> ContactError {
    match error {
        SendError::Carried(error) => match error.downcast::<ContactError>() {
            Ok(error) => *error,
            Err(error) => ContactError::Send(SendError::Carried(error)),
        },
        error => ContactError::Send(error),
    }
}

/// The error of a finalize, or the one its [`lepic_wallet::finalize::FinalizeCarried`] ended with.
pub(crate) fn finalize_error(error: FinalizeError) -> ContactError {
    match error {
        FinalizeError::Carried(error) => match error.downcast::<ContactError>() {
            Ok(error) => *error,
            Err(error) => ContactError::Finalize(FinalizeError::Carried(error)),
        },
        error => ContactError::Finalize(error),
    }
}

/// The error of an invoice or its payment, or the one its [`carry`] ended with.
pub(crate) fn invoice_error(error: InvoiceError) -> ContactError {
    match error {
        InvoiceError::Carried(error) => match error.downcast::<ContactError>() {
            Ok(error) => *error,
            Err(error) => ContactError::Invoice(InvoiceError::Carried(error)),
        },
        error => ContactError::Invoice(error),
    }
}

/// The wallet's shared generator, borrowed for code generic over a sized generator.
pub(crate) struct LockedRng<'a>(pub(crate) &'a mut (dyn rand_core::CryptoRng + Send));

impl rand_core::TryRng for LockedRng<'_> {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.0.next_u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.0.next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0.fill_bytes(dst);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for LockedRng<'_> {}

/// Compares two secrets without stopping at the first differing byte.
pub(crate) fn same_secret(ours: &[u8; 16], theirs: &[u8; 16]) -> bool {
    ours.iter()
        .zip(theirs)
        .fold(0u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}
