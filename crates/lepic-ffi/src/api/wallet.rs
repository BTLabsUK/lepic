//! Wallet operations. Every operation that is not `sync` runs on the [`LepicRuntime`] and
//! returns a Future in Dart. Each fails only with [`WalletError`]; a panic inside LEPIC arrives
//! as [`WalletErrorKind::Panic`].
//!
//! Secrets follow ADR 0014. Into Rust: the password, PIN and recovery phrase the user types, the
//! password of a `wallet.seed` file the user imports, and the node API secret in
//! [`WalletConfig`]. Out of Rust: the recovery phrase, only from
//! [`EpicWallet::mnemonic`] and [`EpicWallet::mnemonic_with_pin`] after the credential is
//! checked, and the PIN key, only to the app's store. Seeds, keys, blinding factors, nonces and
//! the generated wallet password of PIN unlock never leave Rust; Dart holds only encrypted
//! vaults and sealed text.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use flutter_rust_bridge::frb;
use lepic_keychain::Seed;
use zeroize::Zeroizing;

use crate::inspect;
use crate::pin;
use crate::ur_slate;

use crate::api::error::{WalletError, WalletErrorKind};
use crate::api::runtime::LepicRuntime;
use crate::api::secret_store::AppSecretStore;
use crate::api::types::{
    CancelOutcome, Chain, FeeEstimate, FinalizedTx, InboxReport, KernelLocation, LegacyImport,
    ListenerEvent, ListingDrain, ListingRef, NodeRoute, NodeTip, Poller, Propagation,
    ReceivedSlate, RecoverResult, RefreshProgress, RelayCancelOutcome, ScanProgress,
    SelfSendRequest, SelfSentTx, SendOptions, SentTx, Slate, SlateInfo, SlateWire,
    TransactionDetails, UrSlateProgress, WalletConfig, WalletEvent, WalletOutput, WalletSummary,
};
use crate::boundary::{Boundary, end_stream, guard, guard_or, spawn_listener};
use crate::frb_generated::StreamSink;
use crate::node::NodeSecret;
use crate::session::{self, SeedOrigin, Session, normalize_phrase};

/// True when every word is in the English wordlist and the checksum matches. Case and extra
/// whitespace are ignored.
#[frb(sync)]
pub fn validate_mnemonic(phrase: String) -> bool {
    guard_or("validate_mnemonic", false, || {
        let phrase = normalize_phrase(&Zeroizing::new(phrase));
        Seed::from_mnemonic(&phrase).is_ok()
    })
}

/// True for `<address>@<relay>[:port]` whose key is valid and belongs to `chain`. A key without
/// `@<relay>` is refused: Epicbox would send it to a default relay the user never named.
#[frb(sync)]
pub fn validate_epicbox_address(address: String, chain: Chain) -> bool {
    guard_or("validate_epicbox_address", false, || {
        session::relay_address(&address, chain.network()).is_some()
    })
}

/// True when `signature`, DER hex as [`EpicWallet::sign_with_address_key_at`] returns it, is
/// that call's signature of `message` for `domain` by the listing address whose key is
/// `public_key`, written as in an Epicbox address, with or without `@<relay>`, on either chain.
/// A signature for another domain, by another key, or made for a relay or any other use never
/// passes. Needs no wallet. False for anything malformed and for a `message` over 64 KiB.
#[frb(sync)]
pub fn verify_address_signature_at(
    public_key: String,
    domain: String,
    message: Vec<u8>,
    signature: String,
) -> bool {
    guard_or("verify_address_signature_at", false, || {
        session::verify_address_signature_at(&public_key, &domain, &message, &signature)
    })
}

/// What the V2 or V3 slate text `json` says, read as [`EpicWallet::receive_slate`] and
/// [`EpicWallet::finalize_and_post`] read it, without a wallet and without checking signatures.
/// `chain` sets the minimum fee a slate must pay. Route a slate file by its `stage`: an S1 to
/// `receive_slate`, an I1 to `pay_invoice_slate` after the user approved it, an S2 or I2 to
/// `finalize_and_post`. Fails with `InvalidSlate`.
pub fn inspect_slate(json: String, chain: Chain) -> Result<SlateInfo, WalletError> {
    guard("inspect_slate", || inspect::inspect(json, chain.network()))
}

/// The slate text `json` as the QR texts of an animated `ur:epic-slate` code
/// (`docs/compat/ur-epic-slate.md`): the deflated text, payload version 1, uppercase for the QR
/// alphanumeric mode. Show them in a loop, in order. `max_fragment_len` bounds each part's
/// payload in bytes, 16 to 1024. A compressed slate of at most `single_code_max_len` bytes, 0
/// to 1024, is a single code; without it, one that fits one fragment is. Which to pass is the
/// caller's display choice: smaller values give smaller codes and more of them. Nothing is
/// encrypted: whoever sees the screen can read the slate. Fails with `InvalidSlate` for empty
/// or non-JSON text, `InvalidArgument` for a length outside its limits, and `UrCodeTooLarge`
/// for text over 64 KiB or more than 256 fragments.
pub fn encode_ur_slate(
    json: String,
    max_fragment_len: u32,
    single_code_max_len: Option<u32>,
) -> Result<Vec<String>, WalletError> {
    guard("encode_ur_slate", || {
        ur_slate::encode(json, max_fragment_len, single_code_max_len)
    })
}

/// Reads the distinct QR texts scanned so far, in any order and case; pass all of them on each
/// call. Holds no state. Once `complete`, `json` is the slate text, not yet checked as a slate;
/// pass it on as a slate file's text. Fails with `NotUrCode` or `ForeignUrCode` when a scan is
/// not a payment-file code, an in-person code or answer included (drop that scan and keep the
/// others), `MixedUrCodes` for parts of two codes (start over with the newest scan),
/// `InvalidUrCode` for a damaged code or an unknown version, and `UrCodeTooLarge` for more than
/// 1024 parts or text past the limits.
pub fn decode_ur_slate(parts: Vec<String>) -> Result<UrSlateProgress, WalletError> {
    guard("decode_ur_slate", move || ur_slate::decode(&parts))
}

/// True when `store` holds a wallet vault.
pub async fn wallet_exists(
    runtime: &LepicRuntime,
    store: &AppSecretStore,
) -> Result<bool, WalletError> {
    let store = store.clone();
    runtime
        .inner
        .boundary
        .run("wallet_exists", async move {
            session::wallet_exists(&store).await
        })
        .await
}

/// Deletes the wallet database in `config.data_dir` and the vault in `store`. Fails with
/// [`WalletErrorKind::WalletBusy`] while a wallet on that directory is open in any runtime. Only
/// the recovery phrase can bring the wallet back. Also removes the PIN key and failure count.
///
/// It takes no password or PIN on purpose: a user who forgot both deletes the wallet and
/// restores it from the recovery phrase, and whoever can call it can also clear the app's data.
/// Ask the user to confirm in the app.
pub async fn delete_wallet(
    runtime: &LepicRuntime,
    config: WalletConfig,
    store: &AppSecretStore,
) -> Result<(), WalletError> {
    let mut config = config;
    drop(NodeSecret::take(&mut config));
    let inner = Arc::clone(&runtime.inner);
    let store = store.clone();
    runtime
        .inner
        .boundary
        .run("delete_wallet", async move {
            session::delete_wallet(&inner, &config, &store).await
        })
        .await
}

/// Gives the wallet in `config.data_dir` a new vault in `store`, sealed under `new_password`,
/// for a user who forgot the password: the seed of `mnemonic` is stored, once the database
/// proves the phrase is this wallet's. The database, with its transaction history, labels and
/// outputs, is kept as it is; no scan is needed. The PIN key and failure count are removed, as
/// [`delete_wallet`] removes them, so a wallet from [`EpicWallet::create_with_pin`] opens with
/// `new_password` afterwards; drop its sealed password. Call it with the wallet closed. It
/// needs no node: the node settings of `config` are not used.
///
/// The phrase is proven by the seed check every open of this version stores in the database,
/// never by the fingerprint alone, which [`wallet_fingerprint`] says only identifies. A
/// database no open of this version has seen is proven by one of its outputs instead, and
/// stores the seed check then; one with no output proves nothing, and is refused.
///
/// The PIN key is removed first, then the new vault is written and read back as
/// `lepic.vault-next` before it replaces `lepic.vault`, as [`EpicWallet::change_password`]
/// describes, so the store never lacks a vault that opens: if the app stops part way, the old
/// password or the new one opens the wallet, without the PIN, and calling this again finishes
/// the reset.
///
/// Fails, with nothing changed, with `InvalidMnemonic`, `PhraseMismatch` when the database belongs to another seed,
/// `ForeignWallet` when it belongs to another chain, `WalletNotFound` when the directory holds
/// no database a wallet has used, or one that holds nothing to prove the phrase by (delete the
/// wallet with [`delete_wallet`] and restore it), `WalletBusy` while a wallet on the directory
/// is open in any runtime, and `DamagedDatabase` when the database is damaged, which, unlike
/// [`EpicWallet::open`], leaves it where it is. A database of an older schema is migrated, as
/// an open would. Fails with `SecretStore` when the store fails while the PIN key or the vault
/// is replaced, which leaves the old or the new password working.
pub async fn reset_password(
    runtime: &LepicRuntime,
    config: WalletConfig,
    store: &AppSecretStore,
    mnemonic: String,
    new_password: String,
) -> Result<(), WalletError> {
    let mut config = config;
    drop(NodeSecret::take(&mut config));
    let mnemonic = Zeroizing::new(mnemonic);
    let new_password = Zeroizing::new(new_password);
    let inner = Arc::clone(&runtime.inner);
    let store = store.clone();
    runtime
        .inner
        .boundary
        .run("reset_password", async move {
            session::reset_password(&inner, &config, &store, mnemonic, new_password).await
        })
        .await
}

/// The fingerprint of the wallet of `mnemonic` on `chain`: the value its database stores and
/// [`EpicWallet::fingerprint`] returns, as lowercase hex. It tells whether a phrase belongs to
/// a wallet the app already has without opening it. It does not depend on `chain`: a phrase
/// has the same fingerprint on every chain, so compare the chain and the fingerprint. It
/// identifies a wallet, never authenticates a phrase: being 32 bits, a phrase of another seed
/// with the same fingerprint can be found; [`reset_password`] proves a phrase otherwise. It is
/// no secret, but it identifies the wallet, so keep it with the wallet's other data, not in
/// logs. Case and extra whitespace are ignored; fails with `InvalidMnemonic`.
#[frb(sync)]
pub fn wallet_fingerprint(mnemonic: String, chain: Chain) -> Result<String, WalletError> {
    guard("wallet_fingerprint", || {
        let phrase = normalize_phrase(&Zeroizing::new(mnemonic));
        let seed = Seed::from_mnemonic(&phrase)
            .map_err(|error| WalletError::from(lepic_wallet::WalletError::Mnemonic(error)))?;
        Ok(lepic_wallet::lifecycle::seed_fingerprint(
            &seed,
            chain.network(),
        )?)
    })
}

/// The configured node's tip, version, readiness and tip block time, without opening a
/// wallet. Fails with `NodeUnreachable` when the tip or version cannot be had; readiness and
/// the block time are `None` when only they fail.
///
/// The request goes by `route`, which the host states every time: directly, or through the
/// SOCKS5 proxy the host runs, such as its own tor, and then never directly. It opens no tor of
/// its own. A loopback node is reached directly either way. A SOCKS address that is not a
/// loopback `ip:port` fails with `InvalidArgument`, and so does plain `http` to a node other
/// than an onion through the proxy; a build without Tor fails a SOCKS route with
/// `Unsupported`. While a wallet is open, [`EpicWallet::node_tip_for`] follows the wallet's tor.
pub async fn node_tip(
    runtime: &LepicRuntime,
    config: WalletConfig,
    route: NodeRoute,
) -> Result<NodeTip, WalletError> {
    let mut config = config;
    let node_secret = NodeSecret::take(&mut config);
    let inner = Arc::clone(&runtime.inner);
    runtime
        .inner
        .boundary
        .run("node_tip", async move {
            session::node_tip(&inner, &config, &node_secret, &route).await
        })
        .await
}

/// A wallet created by [`EpicWallet::create_with_pin`], and its wallet password sealed under the
/// PIN and the PIN key in the app's store. Store `sealed_password`;
/// [`EpicWallet::open_with_pin`] needs it. With the store's contents it allows guessing the
/// PIN offline, so keep it where the store is, not in backups.
#[frb(non_opaque)]
pub struct PinWallet {
    pub wallet: EpicWallet,
    pub sealed_password: String,
}

/// An open wallet. Dropping it stops its listener and scan and locks it once calls still
/// running on it finish; [`EpicWallet::lock`] locks it at once.
#[frb(opaque)]
pub struct EpicWallet {
    pub(super) session: Arc<Session>,
}

/// Creates a wallet from `origin` whose generated password is sealed under `pin`.
async fn create_pin_wallet(
    runtime: &LepicRuntime,
    config: WalletConfig,
    store: &AppSecretStore,
    origin: Result<SeedOrigin, WalletError>,
    pin: String,
    operation: &'static str,
) -> Result<PinWallet, WalletError> {
    let mut config = config;
    let node_secret = NodeSecret::take(&mut config);
    let pin = Zeroizing::new(pin);
    let inner = Arc::clone(&runtime.inner);
    let store = store.clone();
    let kdf = inner.kdf;
    runtime
        .inner
        .boundary
        .run(operation, async move {
            let origin = origin?;
            let pin = pin::NewPin::new(pin, inner.pin.min_len())?;
            let session = Session::new(&inner, &config, &node_secret, store.clone()).await?;
            // Checked before the PIN key is written, so it never replaces another wallet's
            // key.
            if session::wallet_exists(&store).await? {
                return Err(WalletError::new(
                    WalletErrorKind::WalletAlreadyExists,
                    "the app's store holds a wallet",
                ));
            }
            let password = pin::generate_password()?;
            let sealed_password = pin::seal_new(&store, pin, password.clone(), kdf).await?;
            session.create(origin, password).await?;
            Ok(PinWallet {
                wallet: EpicWallet {
                    session: Arc::new(session),
                },
                sealed_password,
            })
        })
        .await
}

impl Drop for EpicWallet {
    fn drop(&mut self) {
        self.session.stop_listener();
        // Tor stops before the listeners it forwards to.
        self.session.stop_tor();
        self.session.stop_http_listener();
        self.session.cancel_scan();
    }
}

impl EpicWallet {
    #[cfg(test)]
    pub(crate) const fn of_session(session: Arc<Session>) -> Self {
        Self { session }
    }

    #[cfg(test)]
    pub(crate) fn session(&self) -> &Arc<Session> {
        &self.session
    }

    pub(super) fn boundary(&self) -> Boundary {
        self.session.runtime().boundary.clone()
    }

    pub(super) async fn run<T, F, Fut>(
        &self,
        operation: &'static str,
        work: F,
    ) -> Result<T, WalletError>
    where
        T: Send + 'static,
        F: FnOnce(Arc<Session>) -> Fut,
        Fut: Future<Output = Result<T, WalletError>> + Send + 'static,
    {
        let session = Arc::clone(&self.session);
        let in_flight = Arc::clone(&self.session.in_flight);
        let gate = Arc::clone(&self.session);
        let work = work(session);
        self.boundary()
            .run_tracked(
                operation,
                async move {
                    // A server switch waiting or under way goes first.
                    let _servers = gate.servers.read().await;
                    work.await
                },
                &in_flight,
            )
            .await
    }

    /// [`EpicWallet::run`] for a call [`EpicWallet::lock`] ends in its own way, so it is not
    /// cut off before it reports that it stopped.
    pub(super) async fn run_until_stopped<T, F, Fut>(
        &self,
        operation: &'static str,
        work: F,
    ) -> Result<T, WalletError>
    where
        T: Send + 'static,
        F: FnOnce(Arc<Session>) -> Fut,
        Fut: Future<Output = Result<T, WalletError>> + Send + 'static,
    {
        let session = Arc::clone(&self.session);
        self.boundary().run(operation, work(session)).await
    }

    /// Creates a wallet in `config.data_dir` with its vault in `store`. With `mnemonic` it
    /// restores that seed (call [`EpicWallet::scan`] next); without it a fresh seed is
    /// generated, whose phrase [`EpicWallet::mnemonic`] returns for the backup screen. Returns
    /// the open wallet.
    ///
    /// `restore_from_height` is the height the restore scan starts from: a scan from it or below
    /// completes the restore, and outputs below the height that the chain still holds are not
    /// found by it. `None` and 0 start from genesis. Pass a height only when the phrase was
    /// first used above it.
    ///
    /// Fails with `InvalidArgument` when
    /// `restore_from_height` comes without `mnemonic`, before anything is written,
    /// `WalletAlreadyExists` when `store` holds a vault, `InvalidMnemonic`,
    /// `ForeignWallet` when the directory holds another wallet's database, `WalletBusy` when a
    /// wallet on the directory is open, and `SecretStore` when the vault could not be written.
    pub async fn create(
        runtime: &LepicRuntime,
        config: WalletConfig,
        store: &AppSecretStore,
        mnemonic: Option<String>,
        restore_from_height: Option<u64>,
        password: String,
    ) -> Result<EpicWallet, WalletError> {
        let mut config = config;
        let node_secret = NodeSecret::take(&mut config);
        let origin = SeedOrigin::phrase(mnemonic.map(Zeroizing::new), restore_from_height);
        let password = Zeroizing::new(password);
        let inner = Arc::clone(&runtime.inner);
        let store = store.clone();
        runtime
            .inner
            .boundary
            .run("create", async move {
                let origin = origin?;
                let session = Session::new(&inner, &config, &node_secret, store).await?;
                session.create(origin, password).await?;
                Ok(EpicWallet {
                    session: Arc::new(session),
                })
            })
            .await
    }

    /// [`EpicWallet::create`] from an `epic-wallet` `wallet.seed` instead of a phrase:
    /// `seed_file` is the file's text and `seed_password` the password it was written with.
    /// The wallet gets `password`, as `create` does; call [`EpicWallet::scan`] next. The file
    /// is only read; LEPIC keeps no copy of it.
    ///
    /// Fails with `WrongPassword` when `seed_password` does not decrypt the file,
    /// `InvalidArgument` when the text is not a `wallet.seed` (at most 4096 bytes), and
    /// otherwise as `create` does.
    pub async fn import_wallet_seed(
        runtime: &LepicRuntime,
        config: WalletConfig,
        store: &AppSecretStore,
        seed_file: String,
        seed_password: String,
        password: String,
    ) -> Result<EpicWallet, WalletError> {
        let mut config = config;
        let node_secret = NodeSecret::take(&mut config);
        let origin = SeedOrigin::SeedFile {
            text: seed_file,
            password: Zeroizing::new(seed_password),
        };
        let password = Zeroizing::new(password);
        let inner = Arc::clone(&runtime.inner);
        let store = store.clone();
        runtime
            .inner
            .boundary
            .run("import_wallet_seed", async move {
                let session = Session::new(&inner, &config, &node_secret, store).await?;
                session.create(origin, password).await?;
                Ok(EpicWallet {
                    session: Arc::new(session),
                })
            })
            .await
    }

    /// Opens the wallet in `config.data_dir`. Any password that opens the vault opens it, also
    /// one shorter than `create` accepts today. Fails with `WrongPassword`, `WalletNotFound`
    /// when `store` holds no vault, `ForeignWallet` and `WalletBusy`, with `DamagedDatabase`
    /// when the database was damaged and has just been set aside, and with `DamagedKept` when
    /// one set aside earlier is kept and no database replaced it. Both make nothing; the error's
    /// `set_aside` names the file. Opening again does not help: ask the user, then call
    /// [`EpicWallet::start_over`].
    ///
    /// Every attempt is counted in `store` as `lepic.pin-failures`, and waits, as
    /// [`EpicWallet::open_with_pin`] describes; a right password clears the count. Attempts of
    /// one runtime run one at a time.
    pub async fn open(
        runtime: &LepicRuntime,
        config: WalletConfig,
        store: &AppSecretStore,
        password: String,
    ) -> Result<EpicWallet, WalletError> {
        let mut config = config;
        let node_secret = NodeSecret::take(&mut config);
        let password = Zeroizing::new(password);
        let inner = Arc::clone(&runtime.inner);
        let store = store.clone();
        runtime
            .inner
            .boundary
            .run("open", async move {
                let session = Session::new(&inner, &config, &node_secret, store.clone()).await?;
                pin::password_attempt(&inner.pin, &store, || session.open(password)).await?;
                Ok(EpicWallet {
                    session: Arc::new(session),
                })
            })
            .await
    }

    /// [`EpicWallet::create`] with a wallet password LEPIC generates, seals under `pin` and
    /// never hands to Dart. The sealed text is bound to a random key LEPIC writes into `store`
    /// as `lepic.pin-key`, so it opens only together with that store.
    ///
    /// Store `sealed_password` before showing the recovery phrase or receiving funds. If the
    /// app stops before storing it, the wallet cannot be opened by PIN; delete it with
    /// [`delete_wallet`] and create it again (a restored wallet from its phrase).
    ///
    /// `restore_from_height` is as in `create`. Fails with `InvalidArgument` when `pin` has
    /// fewer than `PinSettings.min_len` characters (6 by default), and otherwise as `create` does.
    pub async fn create_with_pin(
        runtime: &LepicRuntime,
        config: WalletConfig,
        store: &AppSecretStore,
        mnemonic: Option<String>,
        restore_from_height: Option<u64>,
        pin: String,
    ) -> Result<PinWallet, WalletError> {
        let origin = SeedOrigin::phrase(mnemonic.map(Zeroizing::new), restore_from_height);
        create_pin_wallet(runtime, config, store, origin, pin, "create_with_pin").await
    }

    /// [`EpicWallet::import_wallet_seed`] with a wallet password LEPIC generates and seals
    /// under `pin`, as [`EpicWallet::create_with_pin`] does; store `sealed_password` as it
    /// says. Fails as `import_wallet_seed` and `create_with_pin` do.
    pub async fn import_wallet_seed_with_pin(
        runtime: &LepicRuntime,
        config: WalletConfig,
        store: &AppSecretStore,
        seed_file: String,
        seed_password: String,
        pin: String,
    ) -> Result<PinWallet, WalletError> {
        let origin = SeedOrigin::SeedFile {
            text: seed_file,
            password: Zeroizing::new(seed_password),
        };
        create_pin_wallet(
            runtime,
            config,
            store,
            Ok(origin),
            pin,
            "import_wallet_seed_with_pin",
        )
        .await
    }

    /// [`EpicWallet::open`] with the wallet password sealed in `sealed_password`, opened with
    /// `pin` and the PIN key in `store`. Every attempt is counted in `store` as
    /// `lepic.pin-failures` until a right PIN clears it. The first three attempts never wait;
    /// after the third failure each attempt first waits 30 seconds, twice as long after each
    /// further failure, up to an hour. Attempts of one runtime run one at a time.
    ///
    /// A wrong PIN gives `WrongPassword`, damaged text `InvalidArgument`, a store without the
    /// PIN key `SecretStore`; otherwise it fails as [`EpicWallet::open`] does.
    pub async fn open_with_pin(
        runtime: &LepicRuntime,
        config: WalletConfig,
        store: &AppSecretStore,
        pin: String,
        sealed_password: String,
    ) -> Result<EpicWallet, WalletError> {
        let mut config = config;
        let node_secret = NodeSecret::take(&mut config);
        let pin = Zeroizing::new(pin);
        let inner = Arc::clone(&runtime.inner);
        let store = store.clone();
        runtime
            .inner
            .boundary
            .run("open_with_pin", async move {
                let session = Session::new(&inner, &config, &node_secret, store.clone()).await?;
                let password = pin::unlock(&inner.pin, &store, pin, sealed_password).await?;
                session.open(password).await?;
                Ok(EpicWallet {
                    session: Arc::new(session),
                })
            })
            .await
    }

    /// [`EpicWallet::open`], making a new, empty database where a damaged one was set aside,
    /// for a user who was told of `DamagedDatabase` or `DamagedKept` and asked to start over.
    /// The set-aside file stays where it is, with the transaction history, labels, messages,
    /// contacts and open payments, none of which the new database holds. Then run `scan`
    /// without a start height, which starts at genesis, to the end before sending or
    /// receiving; [`EpicWallet::restore_scan_required`] says when it has. A database that
    /// exists opens as it is. Attempts are counted and delayed, and it fails, as
    /// [`EpicWallet::open`] does.
    pub async fn start_over(
        runtime: &LepicRuntime,
        config: WalletConfig,
        store: &AppSecretStore,
        password: String,
    ) -> Result<EpicWallet, WalletError> {
        let mut config = config;
        let node_secret = NodeSecret::take(&mut config);
        let password = Zeroizing::new(password);
        let inner = Arc::clone(&runtime.inner);
        let store = store.clone();
        runtime
            .inner
            .boundary
            .run("start_over", async move {
                let session = Session::new(&inner, &config, &node_secret, store.clone()).await?;
                pin::password_attempt(&inner.pin, &store, || session.start_over(password)).await?;
                Ok(EpicWallet {
                    session: Arc::new(session),
                })
            })
            .await
    }

    /// [`EpicWallet::start_over`] with the wallet password sealed in `sealed_password`, opened
    /// with `pin` as in [`EpicWallet::open_with_pin`], whose attempts and failures it shares.
    pub async fn start_over_with_pin(
        runtime: &LepicRuntime,
        config: WalletConfig,
        store: &AppSecretStore,
        pin: String,
        sealed_password: String,
    ) -> Result<EpicWallet, WalletError> {
        let mut config = config;
        let node_secret = NodeSecret::take(&mut config);
        let pin = Zeroizing::new(pin);
        let inner = Arc::clone(&runtime.inner);
        let store = store.clone();
        runtime
            .inner
            .boundary
            .run("start_over_with_pin", async move {
                let session = Session::new(&inner, &config, &node_secret, store.clone()).await?;
                let password = pin::unlock(&inner.pin, &store, pin, sealed_password).await?;
                session.start_over(password).await?;
                Ok(EpicWallet {
                    session: Arc::new(session),
                })
            })
            .await
    }

    /// The recovery phrase, after checking `password` against the stored vault. Attempts are
    /// counted and delayed as in [`EpicWallet::open`].
    pub async fn mnemonic(&self, password: String) -> Result<String, WalletError> {
        let password = Zeroizing::new(password);
        self.run("mnemonic", |session| async move {
            // A locked wallet refuses before the attempt is counted.
            session.ensure_unlocked()?;
            pin::password_attempt(&session.runtime().pin, session.store(), || {
                session.recovery_phrase(password)
            })
            .await
        })
        .await
    }

    /// Whether `password` opens the stored vault, for an app that asks for the password again
    /// before an action. The attempt is counted and delayed as in [`EpicWallet::open`]; a wrong
    /// password gives `false`. Nothing else is stored, and the recovery phrase is not read.
    ///
    /// A locked wallet gives `Locked`, before any attempt is counted.
    pub async fn check_password(&self, password: String) -> Result<bool, WalletError> {
        let password = Zeroizing::new(password);
        self.run("check_password", |session| async move {
            // A locked wallet refuses before the attempt is counted.
            session.ensure_unlocked()?;
            let checked = pin::password_attempt(&session.runtime().pin, session.store(), || {
                session.check_password(password)
            })
            .await;
            match checked {
                Ok(()) => Ok(true),
                Err(error) if error.kind == WalletErrorKind::WrongPassword => Ok(false),
                Err(error) => Err(error),
            }
        })
        .await
    }

    /// [`EpicWallet::mnemonic`] for a wallet from [`EpicWallet::create_with_pin`]: `pin` opens
    /// `sealed_password`, which is then checked against the stored vault. PIN attempts are
    /// counted and delayed as in [`EpicWallet::open_with_pin`].
    pub async fn mnemonic_with_pin(
        &self,
        pin: String,
        sealed_password: String,
    ) -> Result<String, WalletError> {
        let pin = Zeroizing::new(pin);
        self.run("mnemonic_with_pin", |session| async move {
            // A locked wallet refuses before the attempt is counted.
            session.ensure_unlocked()?;
            let password = pin::unlock(
                &session.runtime().pin,
                session.store(),
                pin,
                sealed_password,
            )
            .await?;
            session.recovery_phrase(password).await
        })
        .await
    }

    /// Checks `pin` against `sealed_password` of a wallet from [`EpicWallet::create_with_pin`],
    /// for an app that asks for the PIN again before an action. The attempt is counted and
    /// delayed as in [`EpicWallet::open_with_pin`]; nothing else is stored, and the sealed text
    /// and the PIN key stay as they are. The password it opens is dropped at once and not
    /// checked against the vault, as [`EpicWallet::change_pin`] does: pass this wallet's own
    /// sealed text.
    ///
    /// A wrong PIN gives `WrongPassword`, damaged text `InvalidArgument`, a store without the
    /// PIN key `SecretStore`, and a locked wallet `Locked`, before any attempt is counted.
    pub async fn check_pin(&self, pin: String, sealed_password: String) -> Result<(), WalletError> {
        let pin = Zeroizing::new(pin);
        self.run("check_pin", |session| async move {
            // A locked wallet refuses before the attempt is counted.
            session.ensure_unlocked()?;
            pin::unlock(
                &session.runtime().pin,
                session.store(),
                pin,
                sealed_password,
            )
            .await
            .map(drop)
        })
        .await
    }

    /// Changes the PIN of a wallet from [`EpicWallet::create_with_pin`] and returns the new
    /// sealed text, for the same wallet password under `new_pin` and a new PIN key. `old_pin`
    /// must open `sealed_password`; that attempt is counted and delayed as in
    /// [`EpicWallet::open_with_pin`].
    ///
    /// The change is pending until [`EpicWallet::confirm_pin_change`]: the new key is kept as
    /// `lepic.pin-key-pending` beside `lepic.pin-key`, and both the old PIN with the old sealed
    /// text and the new PIN with the new text open the wallet, also in a later runtime. Store
    /// the new text, then confirm. If the app stops before it stored the text, the old pair
    /// still opens.
    ///
    /// A second change before confirmation keeps the pair it started from opening, since that
    /// is the pair the app holds. From the old pair it replaces the pending key, and the text of
    /// the first change stops opening. From the pending pair it makes that pair current, and
    /// the old text stops opening. While a change is pending a wrong PIN costs two key
    /// derivations, and still counts as one failure.
    ///
    /// Fails with `InvalidArgument` when `new_pin` has fewer than `PinSettings.min_len` characters (6 by default), before any
    /// attempt is counted, and otherwise as [`EpicWallet::mnemonic_with_pin`] does.
    pub async fn change_pin(
        &self,
        sealed_password: String,
        old_pin: String,
        new_pin: String,
    ) -> Result<String, WalletError> {
        let old_pin = Zeroizing::new(old_pin);
        let new_pin = Zeroizing::new(new_pin);
        self.run("change_pin", |session| async move {
            session.ensure_unlocked()?;
            let new_pin = pin::NewPin::new(new_pin, session.runtime().pin.min_len())?;
            let runtime = session.runtime();
            // Never reseal a password that does not open this wallet's vault.
            let check = |password| session.check_password(password);
            pin::change(
                &runtime.pin,
                session.store(),
                old_pin,
                sealed_password,
                new_pin,
                runtime.kdf,
                check,
            )
            .await
        })
        .await
    }

    /// Ends a PIN change of [`EpicWallet::change_pin`]: the old sealed text stops opening and
    /// only the new PIN with the new text opens the wallet. Call it once the app has stored the
    /// text `change_pin` returned, and pass the text it now holds as `sealed_password`. Text
    /// other than the pending change's, such as the old text of an app that stopped before it
    /// stored the new one, is refused, so the text the app holds always keeps opening. Does
    /// nothing when no change is pending.
    ///
    /// Fails with `InvalidArgument`, changing nothing, when `sealed_password` is not the text of
    /// the pending change, with `Locked` on a locked wallet, and with `SecretStore` when the
    /// store cannot be read or written or holds a damaged pending key; the change then stays
    /// pending.
    pub async fn confirm_pin_change(&self, sealed_password: String) -> Result<(), WalletError> {
        self.run("confirm_pin_change", |session| async move {
            session.ensure_unlocked()?;
            pin::confirm_change(&session.runtime().pin, session.store(), &sealed_password).await
        })
        .await
    }

    /// Changes the password of a wallet from [`EpicWallet::create`] or
    /// [`EpicWallet::import_wallet_seed`]: the vault is encrypted anew under `new_password`
    /// with Argon2id and a fresh salt. `current_password` must open the stored vault; that
    /// attempt is counted and delayed as in [`EpicWallet::open`]. Afterwards only the new
    /// password opens the wallet, also this handle's [`EpicWallet::mnemonic`].
    ///
    /// The new vault is written to the store as `lepic.vault-next` and read back before it
    /// replaces `lepic.vault`, and `lepic.vault-next` is deleted last. If the app stops part way,
    /// the wallet opens with the old or the new password, and the next [`EpicWallet::open`]
    /// with the password that works drops or finishes the change. Use a store whose `write`
    /// has stored the value durably when it completes.
    ///
    /// Fails with `Unsupported` for a wallet from [`EpicWallet::create_with_pin`] (change its PIN with
    /// [`EpicWallet::change_pin`]), both before any attempt is counted; with `WrongPassword`
    /// when `current_password` does not open the vault, `Locked` on a locked wallet, and
    /// `SecretStore` when the store fails or does not give back what was written: the old
    /// password then still opens the wallet, or, if the store failed while replacing
    /// `lepic.vault`, either password does until the next open settles it.
    pub async fn change_password(
        &self,
        current_password: String,
        new_password: String,
    ) -> Result<(), WalletError> {
        let current_password = Zeroizing::new(current_password);
        let new_password = Zeroizing::new(new_password);
        self.run("change_password", |session| async move {
            session.ensure_unlocked()?;
            session
                .change_password(current_password, new_password)
                .await
        })
        .await
    }

    /// Whether the wallet's database was rebuilt from its seed, by a restore from the phrase or
    /// a `wallet.seed`, or by an open after a damaged or missing database, and no restore scan
    /// has completed since: one from genesis, or for a restore with `restore_from_height` one
    /// from that height or below. While it is, the wallet refuses every new output: receiving,
    /// the change of a send and invoices fail with `RestoreScanRequired`. A [`EpicWallet::scan`]
    /// without a start height starts where the restore scan does while it is, and ends it when
    /// it completes.
    pub async fn restore_scan_required(&self) -> Result<bool, WalletError> {
        self.run("restore_scan_required", |session| async move {
            session.restore_scan_required()
        })
        .await
    }

    /// The fingerprint of the wallet's seed that its database stores, as lowercase hex: the
    /// value [`wallet_fingerprint`] gives for its recovery phrase on any chain, so compare it
    /// together with the chain. It identifies the wallet, never proves a phrase. It is no
    /// secret, but keep it with the wallet's other data, not in logs.
    pub async fn fingerprint(&self) -> Result<String, WalletError> {
        self.run(
            "fingerprint",
            |session| async move { session.fingerprint() },
        )
        .await
    }

    /// The default account's balance. With `refresh` it first updates outputs and
    /// transactions from the node. Without, it answers from what the wallet stored at its last
    /// refresh or scan, without the node, also before the first refresh of this handle, with
    /// `validated_with_node` false.
    pub async fn summary(&self, refresh: bool) -> Result<WalletSummary, WalletError> {
        self.run("summary", |session| async move {
            if refresh {
                session.refresh().await
            } else {
                session.stored_summary()
            }
        })
        .await
    }

    /// The confirmations an output needs to count as spendable in `summary` and to be spent by
    /// a send: the wallet's setting, 6 until `set_minimum_confirmations` changes it. Reads only
    /// the store.
    pub async fn minimum_confirmations(&self) -> Result<u64, WalletError> {
        self.run("minimum_confirmations", |session| async move {
            session.minimum_confirmations()
        })
        .await
    }

    /// Sets the wallet's minimum confirmations, 1 to 30 (anything else fails with
    /// `InvalidArgument`), and re-splits the balance at once without the node: the next
    /// `summary(refresh: false)` and the balance events use it. Pass this value as the
    /// `minimum_confirmations` of a send so it spends what the balance calls spendable.
    pub async fn set_minimum_confirmations(&self, count: u64) -> Result<(), WalletError> {
        self.run("set_minimum_confirmations", |session| async move {
            session.set_minimum_confirmations(count)
        })
        .await
    }

    /// Sets how the wallet pushes its transactions from now on: the finalizes and pushes the
    /// app asks for, a send to self, a spend back, and the one push of a payment or an answer
    /// the wallet finalizes as it arrives. [`Propagation::Stem`] when the wallet opens; LEPIC stores nothing, so the app sets
    /// it again after each open. A push under way keeps its own.
    #[frb(sync)]
    pub fn set_push_propagation(&self, propagation: Propagation) {
        self.boundary().guard_or("set_push_propagation", (), || {
            self.session.set_push_propagation(propagation.engine());
        });
    }

    /// How the wallet pushes its transactions, as [`EpicWallet::set_push_propagation`] set it.
    #[frb(sync)]
    pub fn push_propagation(&self) -> Propagation {
        self.boundary()
            .guard_or("push_propagation", Propagation::Stem, || {
                Propagation::from_engine(self.session.push_propagation())
            })
    }

    /// Every output of the default account, spent ones included, ordered by commitment, from
    /// the store alone. The values of the outputs in each `category` add up to that part of
    /// `summary(refresh: false)`; refresh first for the node's view.
    pub async fn outputs(&self) -> Result<Vec<WalletOutput>, WalletError> {
        self.run("outputs", |session| async move { session.outputs() })
            .await
    }

    /// Every transaction of the default account, newest first, from the store alone.
    pub async fn transactions(&self) -> Result<Vec<TransactionDetails>, WalletError> {
        self.run("transactions", |session| async move {
            session.transactions().await
        })
        .await
    }

    /// Imports the transaction history of an epic-wallet wallet (the GUI's or the CLI's) whose
    /// folder is `source_dir`: the folder holding `wallet_data`, or `wallet_data` itself. The
    /// wallet must have been made from the same recovery phrase, for example by
    /// [`EpicWallet::import_wallet_seed`] from that folder's `wallet.seed`. Call it once after
    /// the import, before or after the restore scan; calling it again with the same folder
    /// only links what a later scan found and dates it.
    ///
    /// Nothing in `source_dir` is written, locked or moved: the database is copied into this
    /// wallet's folder, read from the copy, and the copy is removed. Imported transactions
    /// keep their dates, types, amounts, fees, slate ids, messages and kernel, and show
    /// `origin` `Imported`. Balances still come from the scan alone. A history that cannot be
    /// imported (none there, too old a wallet, a damaged or encrypted database, another
    /// recovery phrase) is reported in `status`, not as an error; the scan restores the funds.
    ///
    /// Asks the node for block times and for the kernels of unfinished transactions; a node
    /// that cannot be reached leaves those undone. Fails with `Locked` on a locked wallet and
    /// `Io` when the import folder cannot be made in the wallet's folder. A copy that cannot be
    /// written there, for example on a full disk, is reported as status `unreadable`.
    pub async fn import_legacy_history(
        &self,
        source_dir: String,
    ) -> Result<LegacyImport, WalletError> {
        self.run("import_legacy_history", |session| async move {
            session.import_legacy_history(&source_dir).await
        })
        .await
    }

    /// The transaction `tx_id`, from the store alone. Fails with `InvalidArgument` when the
    /// wallet holds no such transaction.
    pub async fn transaction(&self, tx_id: u32) -> Result<TransactionDetails, WalletError> {
        self.run("transaction", |session| async move {
            session.transaction(tx_id).await
        })
        .await
    }

    /// The fee and inputs a send of `amount` with `minimum_confirmations` would take, chosen
    /// as [`EpicWallet::create_send_slate`], [`EpicWallet::send_file`] and
    /// [`EpicWallet::send_epicbox`] choose them, with nothing locked. Such a send at the same
    /// chain tip, with no outputs changed in between, charges this fee. Asks the node for its
    /// tip. Fails as those sends do, for example with `NotEnoughFunds` or `NodeUnreachable`,
    /// but not on the relay's limit: over it the estimate gives `slate_bytes` and
    /// `slate_limit`, and the send fails with `SlateTooLarge`. Pass the `options` the send will
    /// get.
    ///
    /// `options` chooses the inputs and change, `Smallest` with one change output when `None`;
    /// change outputs outside 1..=10 fail with `InvalidArgument`.
    pub async fn estimate_fee(
        &self,
        amount: u64,
        minimum_confirmations: u64,
        options: Option<SendOptions>,
    ) -> Result<FeeEstimate, WalletError> {
        self.run("estimate_fee", |session| async move {
            session
                .estimate_fee(amount, minimum_confirmations, options)
                .await
        })
        .await
    }

    /// The largest amount a send with `minimum_confirmations` can pay now, with its fee and
    /// inputs. A send of that amount at the same chain tip, with no outputs changed in between,
    /// charges this fee. Fails with `NotEnoughFunds` when no amount can be paid, and otherwise
    /// as [`EpicWallet::estimate_fee`]. Sending everything takes `All`: with `Smallest`
    /// the largest amount is the one the smallest outputs that cover it can pay, which is the
    /// same total here but may differ past 500 outputs.
    ///
    /// `options` chooses the inputs and change, `Smallest` with one change output when `None`;
    /// change outputs outside 1..=10 fail with `InvalidArgument`.
    pub async fn estimate_max(
        &self,
        minimum_confirmations: u64,
        options: Option<SendOptions>,
    ) -> Result<FeeEstimate, WalletError> {
        self.run("estimate_max", |session| async move {
            session.estimate_max(minimum_confirmations, options).await
        })
        .await
    }

    /// The inputs, outputs and fee of [`EpicWallet::send_to_self`] with `request` now, with
    /// nothing locked: `amount` is the first output and `change` the others. A send to self of
    /// the same request at the same chain tip, with no outputs changed in between, charges this
    /// fee. Fails as that call does before it stores anything.
    pub async fn estimate_send_to_self(
        &self,
        request: SelfSendRequest,
        minimum_confirmations: u64,
    ) -> Result<FeeEstimate, WalletError> {
        self.run("estimate_send_to_self", |session| async move {
            session
                .estimate_send_to_self(request, minimum_confirmations)
                .await
        })
        .await
    }

    /// Spends the outputs `request.inputs` chooses among those with `minimum_confirmations`
    /// into the outputs `request.outputs` asks for: a normal network transaction to the wallet
    /// itself, confirmed as any send, never through its Epicbox address. The inputs are locked
    /// until it confirms. It shows as two transactions over transport `self`, a send holding
    /// the outputs after the first and a receive holding the first; the fee is that of
    /// [`EpicWallet::estimate_send_to_self`] at the same tip. With `Named` it locks nothing
    /// else. It cannot spend the inputs of an open payment: `recover_transaction` ends one the
    /// other wallet may still post, such as a paid invoice.
    ///
    /// Fails, storing nothing, with `InvalidArgument` when the outputs, the remainder of
    /// `Amounts` included, are not 1 to 10, an amount is 0, `Smallest` comes with `Count`,
    /// `named` is set without `Named`, `count` with `Amounts` or `amounts` with `Count`, or
    /// `Named` names no output, or one that is unknown, not unspent with
    /// `minimum_confirmations`, or named twice; with `NothingToConsolidate` when `All` or
    /// `Smallest` would spend one output into one, or `All` with `Count` 1 finds fewer than two
    /// outputs to merge; with `NotEnoughFunds` when the inputs cannot pay the fee, the amounts
    /// and one base unit into each other output; and otherwise as
    /// [`EpicWallet::estimate_fee`]. Fails with `NotPosted` when it was stored but the node
    /// did not take it or did not answer: [`EpicWallet::repost_transaction`] pushes it again,
    /// nothing else does. [`EpicWallet::cancel_transaction`] gives it up when the node refused
    /// it, else [`EpicWallet::recover_transaction`] does.
    pub async fn send_to_self(
        &self,
        request: SelfSendRequest,
        minimum_confirmations: u64,
    ) -> Result<SelfSentTx, WalletError> {
        self.run("send_to_self", |session| async move {
            session.send_to_self(request, minimum_confirmations).await
        })
        .await
    }

    /// `summary(refresh: true)` as a stream: a first event at 0 percent, then one with
    /// `summary` set at 100. Its `skipped_payments` above zero says the refresh was partial:
    /// node lookups for those payments failed, and a later refresh decides them. A failure ends the stream with its [`WalletError`] as the stream's
    /// error, after the first event.
    pub async fn refresh(&self, progress: StreamSink<RefreshProgress>) {
        let sink = progress.clone();
        let result = self
            .run("refresh", |session| async move {
                let _ = progress.add(RefreshProgress {
                    percent: 0,
                    message: "checking your funds".to_owned(),
                    summary: None,
                });
                let summary = session.refresh().await?;
                let message = if summary.skipped_payments > 0 {
                    "some payments could not be checked; refresh again"
                } else {
                    "up to date"
                };
                let _ = progress.add(RefreshProgress {
                    percent: 100,
                    message: message.to_owned(),
                    summary: Some(summary),
                });
                Ok(())
            })
            .await;
        end_stream(&sink, result);
    }

    /// Scans the chain for this wallet's outputs from `start_height`, or, by default, from
    /// shortly before the last completed scan, streaming progress until an event with
    /// `finished`, which carries its `result`. A failure ends the stream with its
    /// [`WalletError`] as the stream's error; a cancelled scan ends it with `Cancelled`.
    ///
    /// While [`EpicWallet::restore_scan_required`] is true, a scan without `start_height`
    /// starts where the restore scan does, at genesis or at the `restore_from_height` the
    /// wallet was created with, so it resumes a restore scan that stopped, and once it
    /// completes the wallet creates outputs again. `Some(0)` scans from genesis and ends any
    /// restore scan the same way, and so does a `start_height` at or below the restore's start.
    /// A scan from a higher `start_height` finds the outputs above it but leaves the restore
    /// scan pending: run one without `start_height` after it. A `start_height` above the chain
    /// tip scans
    /// nothing: the last event's message says the scan was skipped, and its `result` has a
    /// `start_height` above its `end_height`.
    ///
    /// With `delete_unconfirmed` the scan also runs the repair of `epic-wallet scan
    /// --delete_unconfirmed` and always starts from the beginning of the chain, so
    /// `start_height` must be `None`. The scan first ends what the chain decides, as a refresh
    /// does. Each payment still open is then cancelled as `cancel_transaction` cancels it: one
    /// the node's pool holds stays open, and a posted one the pool no longer holds is spent back
    /// as `recover_transaction` does. That includes sends waiting for an answer and payments
    /// signed but not yet confirmed: a payment already on its way may then fail. If one is
    /// still mined, its output is not lost, but it stays hidden until the next scan finds it.
    /// The repair covers only the payments that were open when the scan started; sends and
    /// receives made while it runs are left alone.
    ///
    /// A scan from the beginning of the chain, with or without `delete_unconfirmed`, puts a
    /// `ScanReport` in its last event's `result.report`: the value on chain and each payment
    /// still open, with what the scan did to it. Without `delete_unconfirmed` the payments are
    /// only listed.
    ///
    /// Every page of outputs is stored as it is scanned, so a cancelled or failed scan leaves
    /// the wallet consistent, with what it found so far stored. The next scan with the same
    /// start and the same `delete_unconfirmed` resumes after the last stored page; the repair
    /// of unconfirmed outputs runs only when a scan completes.
    ///
    /// Fails with `InvalidArgument` for `delete_unconfirmed` with a `start_height`, and with
    /// `WalletBusy` while another scan of this wallet runs.
    pub async fn scan(
        &self,
        start_height: Option<u64>,
        delete_unconfirmed: bool,
        progress: StreamSink<ScanProgress>,
    ) {
        let sink = progress.clone();
        let result = self
            .run("scan", |session| async move {
                // A closed stream only means nobody is listening.
                let report = |event| drop(progress.add(event));
                session.scan(start_height, delete_unconfirmed, report).await
            })
            .await;
        end_stream(&sink, result);
    }

    /// Locks the wallet now, for example when the app goes to the background: stops the
    /// listener and any scan, wipes the root key and ends the calls still running, which fail
    /// with `Cancelled`; a store write under way is finished first. Every later call on this
    /// handle fails with `Locked`. The wallet directory is released as soon as the database
    /// closes, at once when nothing was running, so the wallet can be opened anew on a fresh
    /// handle right away; drop this one. An open that comes while the write still runs waits
    /// for it, up to about two seconds. Locking a locked wallet does nothing.
    ///
    /// A call that failed with `Cancelled` at a lock may still have stored its effect, since
    /// the write ran to its end: a send, resend or repost may be stored as sent or finalized,
    /// and a cancel as cancelled. After a lock, re-read the transactions on the next open
    /// instead of taking the failure as the outcome; a send stored as sent is delivered again
    /// with its resend, one finalized is posted again with [`EpicWallet::repost_transaction`].
    #[frb(sync)]
    pub fn lock(&self) {
        self.boundary().guard_or("lock", (), || self.session.lock());
    }

    /// Stops a running scan: a node request in flight is abandoned at once and a page being
    /// stored is finished first, so the scan's stream ends with `Cancelled` within about the
    /// time one page takes to identify. Does nothing when no scan runs; a scan started later
    /// is not affected.
    #[frb(sync)]
    pub fn cancel_scan(&self) {
        self.boundary()
            .guard_or("cancel_scan", (), || self.session.cancel_scan());
    }

    /// Step 1 of a manual send: builds the slate, locks the inputs and returns the slate text
    /// for the recipient, whose answer goes to [`EpicWallet::finalize_and_post`].
    ///
    /// `message` goes to the recipient signed with the slate, as `epic-wallet send --message`
    /// sends it. It is cut to its first 256 bytes, on a character boundary, before it is signed.
    ///
    /// `options` chooses the inputs and change, `Smallest` with one change output when `None`;
    /// change outputs outside 1..=10 fail with `InvalidArgument`.
    pub async fn create_send_slate(
        &self,
        amount: u64,
        minimum_confirmations: u64,
        message: Option<String>,
        options: Option<SendOptions>,
    ) -> Result<Slate, WalletError> {
        self.run("create_send_slate", |session| async move {
            session
                .create_send_slate_with(amount, minimum_confirmations, message, options)
                .await
        })
        .await
    }

    /// [`EpicWallet::create_send_slate`] writing the slate to the file at `path`.
    pub async fn send_file(
        &self,
        amount: u64,
        minimum_confirmations: u64,
        path: String,
        message: Option<String>,
        options: Option<SendOptions>,
    ) -> Result<SentTx, WalletError> {
        self.run("send_file", |session| async move {
            session
                .send_file(
                    amount,
                    minimum_confirmations,
                    PathBuf::from(path),
                    message,
                    options,
                )
                .await
        })
        .await
    }

    /// Recipient side: signs an incoming send and returns the answer for the sender.
    ///
    /// The same slate again, from text, a file or the listener, returns the answer stored the
    /// first time with `repeated` set and the first call's `tx_id`; nothing is stored or
    /// signed again, so a lost answer can be handed out again. Fails with `InvalidSlate` for
    /// another slate under an id received before, or when that receive was cancelled or
    /// expired.
    pub async fn receive_slate(&self, slate_json: String) -> Result<ReceivedSlate, WalletError> {
        self.run("receive_slate", |session| async move {
            session.receive_slate(slate_json).await
        })
        .await
    }

    /// [`EpicWallet::receive_slate`] for the slate file at `path`. The answer is also written to
    /// `<path>.response`, as `epic-wallet` names it, for a repeated slate too.
    pub async fn receive_file(&self, path: String) -> Result<ReceivedSlate, WalletError> {
        self.run("receive_file", |session| async move {
            session.receive_file(&PathBuf::from(path), true).await
        })
        .await
    }

    /// Sender or issuer side: finalizes the answer and posts the transaction to the node. The
    /// answer is the recipient's S2 of a send this wallet made, or the payer's I2 of an invoice
    /// this wallet issued; the stage decides. An I2 finalizes only an invoice this wallet
    /// issued and still waits for, for the amount and outputs it asked: `InvalidSlate` for a
    /// slate id it did not issue or a signature that does not verify, `InvoiceChanged` for a
    /// payment that changed the invoice, `InvoiceAlreadyPaid` when another I2 finalized it,
    /// `InvalidArgument` for a withdrawn or expired invoice, and `PaymentExpired` past the
    /// time to live the payer set.
    ///
    /// Finalizing the same answer again returns the stored result. Fails with `NotPosted` when
    /// it was finalized but the node refused it or did not answer: it is not pushed again until
    /// [`EpicWallet::repost_transaction`] is called.
    pub async fn finalize_and_post(&self, slate_json: String) -> Result<FinalizedTx, WalletError> {
        self.run("finalize_and_post", |session| async move {
            session.finalize_slate(slate_json).await
        })
        .await
    }

    /// [`EpicWallet::finalize_and_post`] for the answer file at `path`.
    pub async fn finalize_file(&self, path: String) -> Result<FinalizedTx, WalletError> {
        self.run("finalize_file", |session| async move {
            session.finalize_file(&PathBuf::from(path)).await
        })
        .await
    }

    /// The finished payment of `tx_id`: its stored S3, or the I3 of an invoice this wallet
    /// issued, as legacy V3 slate JSON, which `epic-wallet post -i` reads. Save it as a file,
    /// or show it with `encode_ur_slate`, for a device that posts it, such as from an offline
    /// session. Whoever holds it can post it, so a `Finalized` send counts as given out from this
    /// call on: `cancel_transaction` then fails with `NeedsSpendBack`, and only
    /// `recover_transaction` ends it. Call it when the user opens the code, or saves, shares or
    /// copies the payment, not before. Fails with `InvalidArgument` for an unknown transaction
    /// or one that is not `finalized`, `posted` or `confirmed`, and with a storage error, giving
    /// nothing out, when that cannot be stored.
    pub async fn finished_payment(&self, tx_id: u32) -> Result<String, WalletError> {
        self.run("finished_payment", |session| async move {
            session.finished_payment(tx_id).await
        })
        .await
    }

    /// Posts the stored final transaction of `tx_id` to the node again. Nothing else does: a
    /// refresh pushes no transaction. Fails with `PaymentExpired` once its cutoff passed, also
    /// for one posted before.
    pub async fn repost_transaction(&self, tx_id: u32) -> Result<(), WalletError> {
        self.run("repost_transaction", |session| async move {
            session.repost(tx_id).await
        })
        .await
    }

    /// Where the chain holds the kernel with `excess`, the 33-byte commitment in hex as
    /// `TransactionDetails::kernel_excess` gives it, or `None` when the node knows none at or
    /// above `min_height` (any height when `None`). Asks the node and changes nothing in the
    /// wallet.
    ///
    /// Fails with `InvalidArgument` when `excess` is not a commitment, `Offline` in an offline
    /// session, and `NodeUnreachable` or another node kind when the node cannot be asked.
    pub async fn kernel_on_chain(
        &self,
        excess: String,
        min_height: Option<u64>,
    ) -> Result<Option<KernelLocation>, WalletError> {
        self.run("kernel_on_chain", |session| async move {
            session.kernel_on_chain(&excess, min_height).await
        })
        .await
    }

    /// Cancels a transaction that was not pushed to the node and unlocks its outputs, and says
    /// how it ended: cancelled now, cancelled already, or closed as cancelled because another
    /// wallet on the phrase spent an input of it. Cancelling an invoice this wallet issued
    /// withdraws it. A `Finalized` send never given out by `finished_payment` and
    /// never pushed, or refused by the node's pool at every push, stays cancellable; its kernel
    /// is still watched.
    ///
    /// A send pushed to the node may still be mined, so it is not cancelled: a `Posted` send,
    /// or a `Finalized` one with a push the node took or did not answer (a timeout, an
    /// unreachable node, an error that is not a pool refusal), fails with `NeedsSpendBack`, and
    /// `recover_transaction` spends it back. So does a `Finalized` send whose finished payment
    /// was given out, since whoever holds it can post it, and a payment of an invoice once this
    /// wallet signed it, since the issuer can post it without this wallet; an invoice payment not
    /// yet signed is cancelled. The two entries of a send to this wallet are one payment: once
    /// pushed or given out, the cancel of either fails with `NeedsSpendBack` naming the outgoing
    /// entry. `TransactionDetails.needs_spend_back` says so before the call.
    ///
    /// Also fails with `OnChain` or `InPool` when the node's chain or pool holds the kernel of
    /// a finalized transaction, `PoolUnread` when the node did not answer the pool read, and
    /// `NodeUnreachable` when the node cannot be asked or its tip is below the wallet's last
    /// refresh. Nothing changes on a failure.
    pub async fn cancel_transaction(&self, tx_id: u32) -> Result<CancelOutcome, WalletError> {
        self.run("cancel_transaction", |session| async move {
            session.cancel(tx_id).await
        })
        .await
    }

    /// Recovers send `tx_id` once `TransactionDetails.recoverable` says it can: builds a send to
    /// this wallet that spends the send's own inputs and pushes it, so the send can never be mined
    /// and its coins come back. Returns how it ended and the send's details, whose `recovery` the
    /// push left `Posted`, `Uncertain` (the node did not confirm that it took it, or
    /// does not hold it any more: call this again to push the same one) or `Failed` with its `error`
    /// when the node refused it. When another wallet on the phrase spent an input of the send,
    /// nothing is pushed: the outcome is `SpentElsewhere` and the send is `Cancelled`. The
    /// recovery's two entries are ordinary self-send transactions. The send is `Cancelled` once the
    /// recovery is `Done`; pay again only then. It is the only way back for a send pushed to the
    /// node or given out as a finished payment, or a signed invoice payment, which
    /// `cancel_transaction` refuses with `NeedsSpendBack`. For a send to this wallet, either entry
    /// may be given: the outgoing entry is spent back, and both entries are `Cancelled` once the
    /// recovery is `Done`.
    ///
    /// The recovery pays the fee of its inputs: 0.004 EPIC for one input, 0.003 for two, 0.002
    /// for three and 0.001 for four or more. Inputs worth less than the fee cannot be
    /// recovered.
    ///
    /// Fails, storing nothing, with `InPool` or `OnChain` when the node holds the send's
    /// kernel, `RecoveryOpen` while a block holds an earlier recovery of it (an open one no
    /// block holds is posted again instead), `NotRecoverable` when it
    /// is not a recoverable send, `InvalidArgument` for an unknown transaction, `PoolUnread`
    /// when the node did not answer the pool read, and `Offline` or `NodeUnreachable` when the
    /// node cannot be asked or its tip is below the wallet's last refresh.
    pub async fn recover_transaction(&self, tx_id: u32) -> Result<RecoverResult, WalletError> {
        self.run("recover_transaction", |session| async move {
            session.recover(tx_id).await
        })
        .await
    }

    /// Asks the Epicbox relay to cancel transaction `tx_id`, as one of its parties, once
    /// `TransactionDetails.relay_cancellable` says it can: the relay refuses further slates of
    /// it and tells the other party, whose wallet may keep it: LEPIC changes nothing on such a
    /// notice. Nothing changes in this wallet: call `cancel_transaction` to cancel it here as
    /// well, after any outcome, or `recover_transaction` for one that `needs_spend_back`.
    ///
    /// Returns `NoRelayId` for a transaction never filed on the relay under an id, and
    /// `Unsupported` when the relay cannot cancel transactions. Fails with `Unsupported` when
    /// the wallet has no Epicbox relay configured, `InvalidArgument` for an unknown transaction, and
    /// `TransportFailed` when the relay could not be asked; then nothing is known about the
    /// cancellation there.
    pub async fn relay_cancel_transaction(
        &self,
        tx_id: u32,
    ) -> Result<RelayCancelOutcome, WalletError> {
        self.run("relay_cancel_transaction", |session| async move {
            session.relay_cancel(tx_id).await
        })
        .await
    }

    /// The wallet's Epicbox address, `<key>@<domain>[:port]`. Fails with `Unsupported` when
    /// the configuration names no relay.
    pub async fn epicbox_address(&self) -> Result<String, WalletError> {
        self.run("epicbox_address", |session| async move {
            session.epicbox_address()
        })
        .await
    }

    /// The Epicbox address `<key>@<relay>[:port]` of this wallet's listing with the name
    /// service whose key is `service_key` (a compressed secp256k1 key, 66 hex digits), generation
    /// `generation`, on the wallet's relay. Its key comes from the phrase alone, so every
    /// install of the phrase and a restore give the same address; raise `generation` after a
    /// leave for a new one. Needs no relay. Fails with `InvalidArgument` for another `service_key`
    /// and with `Unsupported` when the configuration names no relay.
    pub async fn epicbox_address_at(
        &self,
        service_key: String,
        generation: u32,
    ) -> Result<String, WalletError> {
        self.run("epicbox_address_at", |session| async move {
            session.epicbox_address_at(&service_key, generation)
        })
        .await
    }

    /// Takes what waits at the listing address of [`EpicWallet::epicbox_address_at`], on its
    /// own relay connection, as [`EpicWallet::drain_epicbox`] does for the payments address,
    /// which stays undisturbed. A payment is received, answered from the listing address, and
    /// its transaction names the listing (`TransactionDetails.receive_listing`). One that asks
    /// for a payment proof is refused (`ForeignProofAddress` in the log) and nothing is signed
    /// for it. Later notices about such a payment go from nowhere else. Fails as
    /// `epicbox_address_at` and `drain_epicbox` do.
    pub async fn drain_epicbox_at(
        &self,
        service_key: String,
        generation: u32,
    ) -> Result<InboxReport, WalletError> {
        self.run("drain_epicbox_at", |session| async move {
            session.drain_epicbox_at(&service_key, generation).await
        })
        .await
    }

    /// Takes what waits at each of `listings` as [`EpicWallet::drain_epicbox_at`] does for one,
    /// one after the other, on one relay connection where it can: a listing that ends quiet
    /// hands its connection to the next. After a message the wallet kept, or a connection that
    /// failed, the listings still to come continue on a new connection. At most 16 listings,
    /// which keeps a call short; the whole call is bound by the drain timeout, and listings not
    /// reached by then are left for the next drain. Returns one [`ListingDrain`] per listing, in
    /// the order given: its report, or the error `drain_epicbox_at` would have failed with (a
    /// listing not reached fails like a timeout); one listing failing does not hide what the
    /// others took. The call itself fails with `InvalidArgument` for more than 16 listings or a
    /// `service_key` that is not a compressed secp256k1 key in hex, before any relay is
    /// contacted, and when the wallet has no Epicbox.
    pub async fn drain_epicbox_listings(
        &self,
        listings: Vec<ListingRef>,
    ) -> Result<Vec<ListingDrain>, WalletError> {
        self.run("drain_epicbox_listings", |session| async move {
            session.drain_epicbox_listings(&listings).await
        })
        .await
    }

    /// Signs `message` for the app's `domain` with the key of the listing address of
    /// [`EpicWallet::epicbox_address_at`], and returns the DER signature in hex, which
    /// [`verify_address_signature_at`] checks. `domain` is lowercase `name/version`, such as
    /// `epic-listing/1`, at most 64 bytes; domains starting with `lepic`, in any case, are
    /// refused. The digest is tagged so that no other signature of the wallet can equal it.
    /// Needs no relay. Fails with `InvalidArgument` for another `service_key` or `domain` and for a
    /// `message` over 64 KiB.
    pub async fn sign_with_address_key_at(
        &self,
        service_key: String,
        generation: u32,
        domain: String,
        message: Vec<u8>,
    ) -> Result<String, WalletError> {
        self.run("sign_with_address_key_at", |session| async move {
            session.sign_with_address_key_at(&service_key, generation, &domain, &message)
        })
        .await
    }

    /// Signs a device-link `transcript` with this wallet's device-link key, an Ed25519 key of
    /// the phrase made for nothing else, under the tag `lepic/device-link/v1`, and returns the
    /// 64-byte signature. Every install of the phrase holds the same key, so
    /// [`EpicWallet::device_link_verify`] on the other device takes it. Needs no relay. Fails
    /// with `InvalidArgument` for a `transcript` over 64 KiB.
    pub async fn device_link_sign(&self, transcript: Vec<u8>) -> Result<Vec<u8>, WalletError> {
        self.run("device_link_sign", |session| async move {
            session.device_link_sign(&transcript)
        })
        .await
    }

    /// Whether `signature` is [`EpicWallet::device_link_sign`] of `transcript` by a wallet of
    /// this wallet's phrase. False for anything malformed and a `transcript` over 64 KiB.
    pub async fn device_link_verify(
        &self,
        transcript: Vec<u8>,
        signature: Vec<u8>,
    ) -> Result<bool, WalletError> {
        self.run("device_link_verify", |session| async move {
            session.device_link_verify(&transcript, &signature)
        })
        .await
    }

    /// Sends to `<address>@<relay>[:port]` over Epicbox. The listener or a drain finalizes and
    /// posts it when the answer arrives. Fails with `InvalidArgument`, storing nothing, for an
    /// address that [`validate_epicbox_address`] refuses, such as a key without `@<relay>`.
    /// `message` and `options` work as in [`EpicWallet::create_send_slate`].
    pub async fn send_epicbox(
        &self,
        amount: u64,
        minimum_confirmations: u64,
        address: String,
        message: Option<String>,
        options: Option<SendOptions>,
    ) -> Result<SentTx, WalletError> {
        self.run("send_epicbox", |session| async move {
            session
                .send_epicbox(amount, minimum_confirmations, address, message, options)
                .await
        })
        .await
    }

    /// Delivers the slate of send `tx_id` again over Epicbox, to the address it was sent to,
    /// after [`EpicWallet::send_epicbox`] failed with `TransportFailed` or
    /// [`TransactionDetails::undelivered`] says no attempt got through. The listener or a
    /// drain finalizes and posts it when the answer arrives; a wallet that answered the slate
    /// before answers it again the same way. Fails with `InvalidArgument` when `tx_id` is not
    /// a send over Epicbox waiting for its answer, and with `TransportFailed` when the relay fails
    /// again. Returns the format the slate went out in this time.
    pub async fn resend_epicbox(&self, tx_id: u32) -> Result<SlateWire, WalletError> {
        self.run("resend_epicbox", |session| async move {
            session.resend_epicbox(tx_id).await
        })
        .await
    }

    /// Connects to the relay once, handles every pending message and disconnects: the call for
    /// background work. While the listener runs it does nothing and reports nothing handled,
    /// as the listener receives the same messages.
    pub async fn drain_epicbox(&self) -> Result<InboxReport, WalletError> {
        self.run("drain_epicbox", |session| async move {
            session.drain_epicbox().await
        })
        .await
    }

    /// Moves the open wallet to the node and Epicbox relay `config` names, keeping it unlocked.
    /// Calls running when it starts end first, and calls made while it waits or runs start
    /// after it. A running scan is cancelled and ends with `Cancelled`, so the switch never
    /// waits minutes for it; scan again after the switch. A running listener moves to a new
    /// relay once the message in hand is settled and acknowledged, at most 30 seconds later,
    /// and its stream goes on without `Stopped`. A new relay changes the wallet's Epicbox
    /// address to `<key>@<new relay>`; answers sent to the old address stay on the old relay.
    ///
    /// `config.data_dir` and `config.chain` must be those the wallet was opened with: another
    /// chain is another wallet. Fails with `InvalidArgument`, keeping the servers in use, for
    /// a node URL or relay that is not one, for another directory or chain, and when
    /// `config` turns Epicbox on or off; with `Locked` on a locked wallet.
    pub async fn set_servers(&self, config: WalletConfig) -> Result<(), WalletError> {
        let mut config = config;
        let node_secret = NodeSecret::take(&mut config);
        let session = Arc::clone(&self.session);
        let in_flight = Arc::clone(&self.session.in_flight);
        self.boundary()
            .run_tracked(
                "set_servers",
                async move { session.set_servers(&config, &node_secret).await },
                &in_flight,
            )
            .await
    }

    /// The tip, version, readiness and tip block time of the node `config` names, asked as the
    /// open wallet asks its own node: through the wallet's tor, with its onion routes, while
    /// node requests go over tor, and directly when they do not or for a node on this
    /// computer. Use it instead of [`node_tip`] while a wallet is open, also to probe a node
    /// that is not the wallet's; the wallet's node stays as it is. Only `node_url` and
    /// `node_api_secret` of `config` are used.
    ///
    /// Fails with `NodeUnreachable` when the tip or version cannot be had, `InvalidArgument`
    /// for a URL that is not one of a node, and `Locked` on a locked wallet.
    pub async fn node_tip_for(&self, config: WalletConfig) -> Result<NodeTip, WalletError> {
        let mut config = config;
        let node_secret = NodeSecret::take(&mut config);
        let session = Arc::clone(&self.session);
        let in_flight = Arc::clone(&self.session.in_flight);
        // Outside the servers gate: the probe has a backend of its own, which a switch does
        // not cut, so a switch would wait for a dead node's timeouts.
        self.boundary()
            .run_tracked(
                "node_tip_for",
                async move { session.node_tip_for(&config, &node_secret).await },
                &in_flight,
            )
            .await
    }

    /// Stops reusing the connections kept open to the wallet's node and to the nodes
    /// [`EpicWallet::node_tip_for`] asked: the next request to each opens a new one. Call it
    /// when the network changes and when the app comes back to the foreground, where the
    /// system may have cut a kept connection without a sign of it, so the next request does not
    /// wait its timeout out on it. Calls in flight end on their connections. It does no I/O
    /// and waits for no call or node switch. Fails with `Locked` on a locked wallet.
    #[frb(sync)]
    pub fn drop_node_connections(&self) -> Result<(), WalletError> {
        self.boundary().guard("drop_node_connections", || {
            self.session.drop_node_connections()
        })
    }

    /// Closes every relay socket of the wallet and keeps them closed until
    /// [`EpicWallet::resume_network`]: the mailbox sessions of payments and contacts, and the
    /// listener's. Call it when the app goes to the background and nothing waits on the relay.
    /// The sessions, their mailboxes and the listener's subscription stay; the listener reports
    /// `Paused` and no `Disconnected`, and the delivery loop starts no network work; a tick
    /// already running finishes. The node
    /// connections and tor are not paused, and a send still posts. Does nothing when already
    /// paused or on a locked wallet; a lock ends the pause.
    #[frb(sync)]
    pub fn pause_network(&self) -> Result<(), WalletError> {
        self.boundary().guard("pause_network", || {
            self.session.pause_network();
            Ok(())
        })
    }

    /// Ends [`EpicWallet::pause_network`]: every relay socket connects at once, with no wait
    /// from earlier failures, the listener reports `Connected`, and a delivery tick follows.
    /// Does nothing when not paused or on a locked wallet.
    #[frb(sync)]
    pub fn resume_network(&self) -> Result<(), WalletError> {
        self.boundary().guard("resume_network", || {
            self.session.resume_network();
            Ok(())
        })
    }

    /// Closes every relay socket and dials it again at once. Call it when the network changes,
    /// where the system may have cut a socket without a sign of it. Mail is not lost: the
    /// mailboxes hold it for the next socket. Does nothing while paused or on a locked wallet.
    #[frb(sync)]
    pub fn reconnect_network(&self) -> Result<(), WalletError> {
        self.boundary().guard("reconnect_network", || {
            self.session.reconnect_network();
            Ok(())
        })
    }

    /// Starts the Epicbox listener, unless it runs already, and streams what it does until
    /// [`EpicWallet::stop_listener`]. The last event is `Stopped`; a listener that fails while
    /// running reports an `Error` event first. When the listener cannot start, for example
    /// with `Unsupported` when the configuration names no relay, the stream ends with that
    /// [`WalletError`] as its error and no event. A second call while the listener runs gets
    /// a stream that ends at once.
    pub async fn start_listener(&self, events: StreamSink<ListenerEvent>) {
        let boundary = self.boundary();
        let handle = match boundary.guard("start_listener", || self.session.claim_listener()) {
            Ok(Some(handle)) => handle,
            Ok(None) => return,
            Err(error) => return end_stream(&events, Err(error)),
        };
        spawn_listener(&boundary, Arc::clone(&self.session), handle, events);
    }

    /// Stops the listener. Its stream ends with `Stopped` shortly after.
    #[frb(sync)]
    pub fn stop_listener(&self) {
        self.boundary()
            .guard_or("stop_listener", (), || self.session.stop_listener());
    }

    #[frb(sync)]
    pub fn listener_running(&self) -> bool {
        self.boundary().guard_or("listener_running", false, || {
            self.session.listener_running()
        })
    }

    /// Runs `poller` at most every `interval_secs` for `duration_secs` (ADR 0058) and returns
    /// the boost's id for [`EpicWallet::end_boost`]. The interval is at least 5 s and the
    /// window at most 10 min; a value outside is clamped. Several boosts of one poller run at
    /// the shortest interval until the last one ends. While the delivery loop runs, a boost of
    /// `Relays` brings its next tick forward to at most the boost's interval after the last one
    /// and keeps its ticks at most that far apart. A boost of `Node` starts no loop: the app's
    /// loop asks [`EpicWallet::poll_interval`] before each wait.
    #[frb(sync)]
    pub fn boost(&self, poller: Poller, duration_secs: u32, interval_secs: u32) -> u64 {
        self.boundary().guard_or("boost", 0, || {
            self.session.boost(
                poller.engine(),
                Duration::from_secs(duration_secs.into()),
                Duration::from_secs(interval_secs.into()),
            )
        })
    }

    /// Ends the boost `id` before its window does. False when it ended already.
    #[frb(sync)]
    pub fn end_boost(&self, id: u64) -> bool {
        self.boundary()
            .guard_or("end_boost", false, || self.session.boosts().end(id))
    }

    /// How long `poller` waits before its next run, in seconds: `base_secs` with no boost,
    /// the boosts' interval while one runs, never more than `base_secs`.
    #[frb(sync)]
    pub fn poll_interval(&self, poller: Poller, base_secs: u32) -> u32 {
        self.boundary().guard_or("poll_interval", base_secs, || {
            let base = Duration::from_secs(base_secs.into());
            let interval = self.session.boosts().interval(poller.engine(), base);
            u32::try_from(interval.as_secs()).unwrap_or(base_secs)
        })
    }

    /// Everything the wallet reports from now on: session, balance, transaction, sync and
    /// transport changes. The stream ends when the wallet is dropped. A failure to subscribe,
    /// which only a defect inside LEPIC causes, ends the stream with a `Panic` [`WalletError`]
    /// as its error.
    pub fn events(&self, sink: StreamSink<WalletEvent>) {
        let boundary = self.boundary();
        let failed = sink.clone();
        let subscribed = boundary.guard("events", || {
            let events = self.session.subscribe();
            boundary.handle.spawn(session::forward_events(events, sink));
            Ok(())
        });
        end_stream(&failed, subscribed);
    }
}
