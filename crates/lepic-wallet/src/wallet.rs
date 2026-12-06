// SPDX-License-Identifier: Apache-2.0
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock};

use lepic_keychain::{Seed, WalletSeedError, WalletSeedFile};
use lepic_node::{NodeApi, Propagation};
use lepic_primitives::amount::Height;
use lepic_slate::model::SlateId;
use lepic_store::{TxId, WalletStore};
use tokio::sync::broadcast;
use tracing::{Dispatch, Span, debug, dispatcher, info, instrument};

use crate::account::{self, Account, AccountLabel};
use crate::config::WalletConfig;
use crate::error::WalletError;
use crate::event::{EVENT_CAPACITY, Event, SessionState};
use crate::extension::ContactNotices;
use crate::lifecycle::{
    self, Password, PhraseCheck, RecoveryPhrase, SeedSource, Session, Target, WordCount,
    generate_seed, recovery_phrase,
};
use crate::ports::{Ports, SecretVault, StoreOpener};

/// One wallet: its configuration, the ports it runs on and, while unlocked, its root key and
/// open database.
///
/// A new handle is locked. [`Wallet::create`], [`Wallet::restore`],
/// [`Wallet::import_wallet_seed`] and [`Wallet::open`] unlock it; [`Wallet::lock`] drops the
/// root key and closes the database again.
pub struct Wallet<N, S: StoreOpener, V> {
    config: Arc<WalletConfig>,
    ports: Arc<Ports<N, S, V>>,
    session: RwLock<Option<Arc<Session<S::Store>>>>,
    events: broadcast::Sender<Event>,
    unsolicited: tokio::sync::Mutex<()>,
    contacts: tokio::sync::Mutex<()>,
    contact_notices: OnceLock<Arc<dyn ContactNotices<N, S, V>>>,
    posting: tokio::sync::Mutex<()>,
    finalizing: Mutex<Vec<SlateId>>,
    /// Paid invoices a refresh found in the node's pool and reported posted.
    pool_posted: Mutex<BTreeSet<TxId>>,
    boosts: crate::boost::Boosts,
    pub(crate) payment_check: RwLock<Option<Arc<dyn crate::payment_check::PaymentCheck>>>,
    push_propagation: RwLock<Propagation>,
}

impl<N, S, V> Wallet<N, S, V>
where
    N: NodeApi + 'static,
    S: StoreOpener + 'static,
    V: SecretVault + 'static,
{
    /// A locked handle. Fails with [`WalletError::Config`] when a policy value is out of range:
    /// a receipt cap of zero, or fewer than one default minimum confirmation.
    pub fn new(config: WalletConfig, ports: Ports<N, S, V>) -> Result<Self, WalletError> {
        config.policy.validate()?;
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        Ok(Self {
            config: Arc::new(config),
            ports: Arc::new(ports),
            session: RwLock::new(None),
            events,
            unsolicited: tokio::sync::Mutex::new(()),
            contacts: tokio::sync::Mutex::new(()),
            contact_notices: OnceLock::new(),
            posting: tokio::sync::Mutex::new(()),
            finalizing: Mutex::new(Vec::new()),
            pool_posted: Mutex::new(BTreeSet::new()),
            boosts: crate::boost::Boosts::default(),
            payment_check: RwLock::new(None),
            push_propagation: RwLock::new(Propagation::Stem),
        })
    }

    /// Polls `poller` at most every `interval` for `duration` from now (ADR 0058), until the
    /// lease is dropped or ended with [`crate::boost::Boosts::end`].
    pub fn boost(
        &self,
        poller: crate::boost::Poller,
        duration: std::time::Duration,
        interval: std::time::Duration,
    ) -> crate::boost::Lease {
        let now = self.ports.clock.now();
        self.boosts.boost(
            poller,
            duration,
            interval,
            now,
            &mut **self.ports.rng.lock(),
        )
    }

    /// The wallet's boosts: for the host loops that poll, and to end one by its id.
    pub fn boosts(&self) -> &crate::boost::Boosts {
        &self.boosts
    }

    pub fn config(&self) -> &WalletConfig {
        &self.config
    }

    pub fn ports(&self) -> &Ports<N, S, V> {
        &self.ports
    }

    /// Installs the hook that seals notices about a paired contact's slates into its mailbox.
    /// The first hook installed stays; returns whether this one was.
    pub fn set_contact_notices(&self, notices: Arc<dyn ContactNotices<N, S, V>>) -> bool {
        self.contact_notices.set(notices).is_ok()
    }

    pub(crate) fn contact_notices(&self) -> Option<Arc<dyn ContactNotices<N, S, V>>> {
        self.contact_notices.get().cloned()
    }

    /// How the wallet pushes a transaction on its own: the push of an answer or a payment it
    /// finalizes as it arrives, the push again of one the node does not hold, and a spend back,
    /// [`Self::recover`] among them. A call that takes a [`Propagation`] ([`Self::finalize`],
    /// [`Self::post`], [`Self::send_to_self_as`], [`Self::recover_as`]) pushes by the one it is
    /// given; hosts pass this one there when the user chose none. [`Propagation::Stem`] until
    /// [`Self::set_push_propagation`] changes it.
    pub fn push_propagation(&self) -> Propagation {
        *self
            .push_propagation
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Sets [`Self::push_propagation`] for the pushes from now on; a push under way keeps its
    /// own. Not stored: a new handle starts at [`Propagation::Stem`].
    pub fn set_push_propagation(&self, propagation: Propagation) {
        *self
            .push_propagation
            .write()
            .unwrap_or_else(PoisonError::into_inner) = propagation;
    }

    /// Events from now on. See [`crate::event`] for what a slow subscriber misses.
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    pub fn is_unlocked(&self) -> bool {
        self.session
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Creates a wallet from new entropy, stores its seed under `password` and unlocks it.
    /// Returns the recovery phrase, which the user must write down; it is not shown again.
    ///
    /// Fails with [`WalletError::WalletExists`] when the secret storage already holds a wallet,
    /// and with [`WalletError::ForeignDatabase`] when the data directory holds another wallet's
    /// database. Neither failure changes anything.
    #[instrument(skip_all, fields(wallet = %self.config.name))]
    pub async fn create(
        &self,
        password: Password,
        words: WordCount,
    ) -> Result<RecoveryPhrase, WalletError> {
        self.ensure_locked()?;
        let seed = generate_seed(&mut **self.ports.rng.lock(), words)?;
        let phrase = recovery_phrase(&seed)?;
        self.install_new(password, seed, SeedSource::Generated)
            .await?;
        info!("wallet created");
        Ok(phrase)
    }

    /// Recreates a wallet from its recovery phrase and unlocks it. Outputs on chain are found
    /// by a later scan from genesis. A data directory that already holds this wallet's database
    /// is reused.
    ///
    /// Fails with [`WalletError::Mnemonic`] for a phrase that is not valid BIP39 English, and
    /// otherwise as [`Wallet::create`] does.
    #[instrument(skip_all, fields(wallet = %self.config.name))]
    pub async fn restore(&self, password: Password, phrase: &str) -> Result<(), WalletError> {
        self.restore_from_height(password, phrase, Height::ZERO)
            .await
    }

    /// [`Wallet::restore`] of a wallet with no output below `scan_from`: a scan from that
    /// height, or from below it, to the tip completes the restore, and outputs older than it
    /// are not found until a scan from genesis. A database the restore reuses keeps the restore
    /// scan it waited for. Fails as [`Wallet::restore`] does.
    #[instrument(skip_all, fields(wallet = %self.config.name))]
    pub async fn restore_from_height(
        &self,
        password: Password,
        phrase: &str,
        scan_from: Height,
    ) -> Result<(), WalletError> {
        self.ensure_locked()?;
        let seed = Seed::from_mnemonic(phrase).map_err(WalletError::Mnemonic)?;
        self.install_new(password, seed, SeedSource::Recovered { scan_from })
            .await?;
        info!(height = %scan_from, "wallet restored");
        Ok(())
    }

    /// Recreates a wallet from the text of an `epic-wallet` `wallet.seed` file, decrypted with
    /// `file_password`, stores the seed under `password` and unlocks it. The file is only read.
    ///
    /// Fails with [`WalletError::WrongPassword`] when the file does not decrypt, with
    /// [`WalletError::WalletSeedFile`] when it is malformed, and otherwise as
    /// [`Wallet::restore`] does.
    #[instrument(skip_all, fields(wallet = %self.config.name))]
    pub async fn import_wallet_seed(
        &self,
        password: Password,
        file: &str,
        file_password: Password,
    ) -> Result<(), WalletError> {
        self.ensure_locked()?;
        let file = WalletSeedFile::parse(file).map_err(WalletError::WalletSeedFile)?;
        let seed = self
            .blocking(move |_, _| {
                let seed =
                    file.decrypt(file_password.expose_bytes())
                        .map_err(|error| match error {
                            WalletSeedError::Decryption => WalletError::WrongPassword,
                            other => WalletError::WalletSeedFile(other),
                        })?;
                debug!("wallet.seed decrypted");
                Ok(seed)
            })
            .await?;
        self.install_new(
            password,
            seed,
            SeedSource::Recovered {
                scan_from: Height::ZERO,
            },
        )
        .await?;
        info!("wallet imported");
        Ok(())
    }

    /// Unlocks an existing wallet with its password.
    ///
    /// Fails with [`WalletError::WrongPassword`], [`WalletError::NoWallet`] when the secret
    /// storage holds no wallet, [`WalletError::AlreadyOpen`], or
    /// [`WalletError::NetworkMismatch`] and [`WalletError::ForeignDatabase`] when the database
    /// in the data directory is not this wallet's. A damaged database is set aside and named
    /// ([`lepic_store::StoreError::DamagedSetAside`]); while no other exists, opening fails
    /// with [`lepic_store::StoreError::DamagedKept`] and makes nothing, until
    /// [`Wallet::start_over`].
    #[instrument(skip_all, fields(wallet = %self.config.name))]
    pub async fn open(&self, password: Password) -> Result<(), WalletError> {
        self.open_as(password, lifecycle::Opening::Existing).await?;
        info!("wallet opened");
        Ok(())
    }

    /// Unlocks the wallet as [`Wallet::open`] does, making a new, empty database where the
    /// damaged one was set aside, which stays where it is. For a user who was told of
    /// [`lepic_store::StoreError::DamagedSetAside`] or
    /// [`lepic_store::StoreError::DamagedKept`] and asked to start over. A database that exists
    /// opens as it is.
    ///
    /// The new database holds the accounts and nothing else: coins come back from the restore
    /// scan it requires ([`Wallet::restore_scan_required`]), which must end before sending or
    /// receiving. Open payments, contacts, the outbox, the event log and the records of earlier
    /// idempotency ids stay in the file set aside.
    #[instrument(skip_all, fields(wallet = %self.config.name))]
    pub async fn start_over(&self, password: Password) -> Result<(), WalletError> {
        self.open_as(password, lifecycle::Opening::StartOver)
            .await?;
        info!("wallet opened to start over");
        Ok(())
    }

    async fn open_as(
        &self,
        password: Password,
        opening: lifecycle::Opening,
    ) -> Result<(), WalletError> {
        self.ensure_locked()?;
        let session = self
            .blocking(move |ports, config| {
                let key_start = account::draw_key_start(&mut **ports.rng.lock());
                lifecycle::open(
                    &ports.stores,
                    &ports.secrets,
                    &target(config),
                    &password,
                    key_start,
                    opening,
                )
            })
            .await?;
        self.install(session)
    }

    /// Drops the root key and closes the database. Does nothing when already locked.
    /// Operations already running keep the session until they finish.
    #[instrument(skip_all, fields(wallet = %self.config.name))]
    pub fn lock(&self) {
        let previous = self
            .session
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if previous.is_some() {
            info!("wallet locked");
            self.emit(Event::Session(SessionState::Locked));
        }
    }

    /// Locks the wallet and ends the event stream.
    #[instrument(skip_all, fields(wallet = %self.config.name))]
    pub fn close(self) {
        self.lock();
        info!("wallet closed");
        self.emit(Event::Session(SessionState::Closed));
    }

    /// Whether the database was rebuilt from the seed, by [`Wallet::restore`],
    /// [`Wallet::restore_from_height`], [`Wallet::import_wallet_seed`] or [`Wallet::open`] on a
    /// missing database, and no scan from [`Wallet::restore_scan_start`] or below has reached
    /// the tip since. Until one does, receiving, issuing invoices and sends with change fail
    /// with [`WalletError::RestoreScanRequired`]. Fails with [`WalletError::Locked`].
    #[instrument(skip_all, fields(wallet = %self.config.name))]
    pub fn restore_scan_required(&self) -> Result<bool, WalletError> {
        let session = self.session()?;
        session
            .store
            .read(|repos| Ok(lifecycle::restore_scan_pending(repos)?))
    }

    /// The height the pending restore scan must start at or below to complete it: the start of
    /// [`Wallet::restore_from_height`], genesis for every other rebuilt database. `None` when
    /// [`Wallet::restore_scan_required`] is false. Fails with [`WalletError::Locked`].
    #[instrument(skip_all, fields(wallet = %self.config.name))]
    pub fn restore_scan_start(&self) -> Result<Option<Height>, WalletError> {
        let session = self.session()?;
        session
            .store
            .read(|repos| Ok(lifecycle::restore_scan_start(repos)?))
    }

    /// How the database was found on disk when the wallet was unlocked: encrypted, moved into
    /// an encrypted database by this unlock, or still plain because that move failed (tried
    /// again at the next unlock), and whether an older build's plain database was set aside.
    /// `None` for an opener that does not keep the database encrypted at rest. Fails with
    /// [`WalletError::Locked`].
    #[instrument(skip_all, fields(wallet = %self.config.name))]
    pub fn store_at_rest(&self) -> Result<Option<lepic_store::AtRestReport>, WalletError> {
        Ok(self.session()?.at_rest.clone())
    }

    /// The record the open database keeps of the plain database it was copied from
    /// ([`lepic_store::MIGRATED_FROM_SETTING`]), for [`lepic_store::retire_plain_store`];
    /// `None` when it was not copied from one. Fails with [`WalletError::Locked`].
    #[instrument(skip_all, fields(wallet = %self.config.name))]
    pub fn migrated_from(&self) -> Result<Option<String>, WalletError> {
        self.session()?
            .store
            .read(|repos| Ok(repos.setting(lepic_store::MIGRATED_FROM_SETTING)?))
    }

    /// The fingerprint of the wallet's seed that its database stores, as lowercase hex; equal
    /// to [`lifecycle::seed_fingerprint`] of its recovery phrase, on any network. It is no
    /// secret, but it identifies the wallet; it never proves a phrase. Fails with
    /// [`WalletError::Locked`].
    #[instrument(skip_all, fields(wallet = %self.config.name))]
    pub fn fingerprint(&self) -> Result<String, WalletError> {
        lifecycle::fingerprint(&self.session()?.keychain)
    }

    /// Checks, on a locked handle, that `phrase` is the recovery phrase of the database in the
    /// data directory, without unlocking, as [`lifecycle::check_phrase`] does; a match holds
    /// its seed. A host that lost the wallet's password uses it before it stores the seed
    /// under a new one.
    ///
    /// Fails as [`lifecycle::check_phrase`] does, and with [`WalletError::AlreadyOpen`] on an
    /// unlocked handle.
    #[instrument(skip_all, fields(wallet = %self.config.name))]
    pub async fn check_phrase(&self, phrase: &str) -> Result<PhraseCheck, WalletError> {
        self.ensure_locked()?;
        let seed = Seed::from_mnemonic(phrase).map_err(WalletError::Mnemonic)?;
        self.blocking(move |ports, config| {
            lifecycle::check_seed(&ports.stores, &target(config), seed)
        })
        .await
    }

    /// Every account, ordered by index. Fails with [`WalletError::Locked`].
    #[instrument(skip_all, fields(wallet = %self.config.name))]
    pub fn accounts(&self) -> Result<Vec<Account>, WalletError> {
        let session = self.session()?;
        session
            .store
            .read(|repos| Ok(repos.accounts()?.into_iter().map(Account::from).collect()))
    }

    /// Fails with [`WalletError::Locked`] or an [`crate::AccountError::UnknownLabel`].
    #[instrument(skip_all, fields(wallet = %self.config.name, account = %label))]
    pub fn account(&self, label: &str) -> Result<Account, WalletError> {
        let session = self.session()?;
        session
            .store
            .read(|repos| account::account_by_label(repos, label))
    }

    /// Adds an account under the next free index `m/<index>/0`. Fails with
    /// [`WalletError::Locked`], or an [`crate::AccountError`] when the label is invalid or taken.
    #[instrument(skip_all, fields(wallet = %self.config.name, account = %label))]
    pub fn create_account(&self, label: &str) -> Result<Account, WalletError> {
        let label = AccountLabel::new(label)?;
        let session = self.session()?;
        let account = session
            .store
            .write(|repos| account::create_account(repos, &label))?;
        info!("account created");
        Ok(account)
    }

    async fn install_new(
        &self,
        password: Password,
        seed: Seed,
        source: SeedSource,
    ) -> Result<(), WalletError> {
        let session = self
            .blocking(move |ports, config| {
                let key_start = account::draw_key_start(&mut **ports.rng.lock());
                lifecycle::create(
                    &ports.stores,
                    &ports.secrets,
                    &target(config),
                    &password,
                    &seed,
                    source,
                    key_start,
                )
            })
            .await?;
        self.install(session)
    }

    fn install(&self, session: Session<S::Store>) -> Result<(), WalletError> {
        {
            let mut slot = self.session.write().unwrap_or_else(PoisonError::into_inner);
            if slot.is_some() {
                return Err(WalletError::AlreadyOpen);
            }
            *slot = Some(Arc::new(session));
        }
        self.emit(Event::Session(SessionState::Unlocked));
        Ok(())
    }

    fn ensure_locked(&self) -> Result<(), WalletError> {
        if self.is_unlocked() {
            return Err(WalletError::AlreadyOpen);
        }
        Ok(())
    }

    /// The unlocked wallet's keychain and store. Fails with [`WalletError::Locked`].
    pub fn session(&self) -> Result<Arc<Session<S::Store>>, WalletError> {
        self.session
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or(WalletError::Locked)
    }

    /// Serves receipts of payments nobody asked for one at a time, so the open receipt caps
    /// hold under concurrent listeners.
    pub(crate) async fn unsolicited_turn(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.unsolicited.lock().await
    }

    /// Keeps a push of a finalized transaction and a cancel or release from overlapping: a push
    /// holds it from its state check to the write of `posted`, a cancel or release from its
    /// lookup to its write. Otherwise a cancel could release the inputs of a transaction the
    /// node takes a moment later.
    pub(crate) async fn posting_turn(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.posting.lock().await
    }

    /// Marks a finalize of the slate `slate_id` as running until the guard drops. A finalize
    /// takes it before it stores the transaction as `finalized` and keeps it until its own push
    /// ended, so a refresh that meanwhile finds that transaction finalized and never pushed
    /// leaves the first push to it.
    pub(crate) fn finalizing(&self, slate_id: SlateId) -> Finalizing<'_> {
        self.finalizing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(slate_id);
        Finalizing {
            running: &self.finalizing,
            slate_id,
        }
    }

    /// Whether a finalize of the slate `slate_id` holds a [`Finalizing`] guard.
    pub(crate) fn is_finalizing(&self, slate_id: SlateId) -> bool {
        self.finalizing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&slate_id)
    }

    /// Serves the contact engine's runs one at a time: a collecting cycle, a pairing link
    /// entered by hand and an outbox run each read, reach a relay and write, so two at once
    /// could take one message twice or post one entry twice.
    pub async fn contact_turn(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.contacts.lock().await
    }

    /// The paid invoices a refresh reported posted from the node's pool
    /// ([`crate::Event::InvoicePosted`]).
    pub(crate) fn pool_posted(&self) -> MutexGuard<'_, BTreeSet<TxId>> {
        self.pool_posted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Sends `event` to every subscriber.
    pub fn emit(&self, event: Event) {
        // Sending fails only when nobody is subscribed, which is not an error.
        let _ = self.events.send(event);
    }

    /// Runs key derivation and database work on the runtime's blocking pool, so an async host
    /// is never stalled by Argon2 or disk access. The work runs under the caller's subscriber
    /// and inside the operation's span, so what it logs is attributed and filtered like the rest
    /// of the operation.
    pub async fn blocking<T, F>(&self, work: F) -> Result<T, WalletError>
    where
        T: Send + 'static,
        F: FnOnce(&Ports<N, S, V>, &WalletConfig) -> Result<T, WalletError> + Send + 'static,
    {
        let ports = Arc::clone(&self.ports);
        let config = Arc::clone(&self.config);
        let span = Span::current();
        let dispatch = dispatcher::get_default(Dispatch::clone);
        self.ports
            .runtime
            .spawn_blocking(move || {
                dispatcher::with_default(&dispatch, || span.in_scope(|| work(&ports, &config)))
            })
            .await
            .map_err(WalletError::Task)?
    }
}

fn target(config: &WalletConfig) -> Target<'_> {
    Target {
        data_dir: &config.data_dir,
        network: config.network,
    }
}

/// A finalize of one slate running, from [`Wallet::finalizing`] until it drops.
pub(crate) struct Finalizing<'a> {
    running: &'a Mutex<Vec<SlateId>>,
    slate_id: SlateId,
}

impl Drop for Finalizing<'_> {
    fn drop(&mut self) {
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(position) = running.iter().position(|id| *id == self.slate_id) {
            running.swap_remove(position);
        }
    }
}

impl<N, S: StoreOpener, V> std::fmt::Debug for Wallet<N, S, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wallet")
            .field("name", &self.config.name)
            .field("network", &self.config.network)
            .finish_non_exhaustive()
    }
}
