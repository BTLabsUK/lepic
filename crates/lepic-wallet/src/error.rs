// SPDX-License-Identifier: Apache-2.0
use lepic_keychain::vault::SecretNameError;
use lepic_keychain::{
    AppDataError, IdentifierError, KeychainError, MnemonicError, SecretStoreError, WalletSeedError,
};
use lepic_node::NodeError;
use lepic_primitives::amount::ArithmeticError;
use lepic_primitives::params::Network;
use lepic_store::{StoreError, TxId};
use thiserror::Error;

use crate::account::AccountError;
use crate::chain::ImplausibleNodeData;
use crate::config::ConfigError;
use crate::ports::SecretVaultError;
use crate::state::InvalidTransition;

/// Every failure of an engine operation. Variants never carry secrets.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum WalletError {
    #[error("wallet configuration is invalid")]
    Config(#[from] ConfigError),
    #[error("a wallet already exists in this secret storage")]
    WalletExists,
    #[error("no wallet exists in this secret storage")]
    NoWallet,
    /// The password is wrong or the stored secrets were altered; the two cannot be told apart.
    #[error("password did not unlock the wallet")]
    WrongPassword,
    #[error("wallet is locked")]
    Locked,
    #[error("wallet is already open")]
    AlreadyOpen,
    #[error("wallet database belongs to a {stored} wallet, the configuration says {configured}")]
    NetworkMismatch { stored: String, configured: Network },
    #[error("wallet database belongs to a wallet with another seed")]
    ForeignDatabase,
    #[error("recovery phrase rejected")]
    Mnemonic(#[source] MnemonicError),
    #[error("stored seed is malformed")]
    StoredSeed(#[source] MnemonicError),
    #[error("wallet.seed file rejected")]
    WalletSeedFile(#[source] WalletSeedError),
    #[error("key derivation failed")]
    Keychain(#[from] KeychainError),
    #[error("key identifier rejected")]
    Identifier(#[from] IdentifierError),
    #[error("secret storage failed")]
    SecretVault(#[source] SecretVaultError),
    #[error("secret storage failed")]
    SecretStore(#[from] SecretStoreError),
    #[error("secret name rejected")]
    SecretName(#[from] SecretNameError),
    #[error("wallet database operation failed")]
    Store(#[from] StoreError),
    #[error("account rejected")]
    Account(#[from] AccountError),
    #[error("transaction {0} does not exist")]
    UnknownTransaction(TxId),
    #[error("transaction state change rejected")]
    Transition(#[from] InvalidTransition),
    /// The node holds the transaction's kernel, so it can no longer be cancelled; the next
    /// refresh confirms it.
    #[error("transaction {0} is already on chain")]
    OnChain(TxId),
    /// The send left the wallet, posted, pushed to the node, given out as a finished payment or
    /// a paid invoice, so the chain may still mine it, and it is not cancelled: spending its inputs
    /// back ([`crate::Wallet::recover`]) ends it. Names the send to spend back: for either entry of
    /// a send to the wallet itself, its outgoing entry.
    #[error("transaction {0} left the wallet and needs its inputs spent back")]
    NeedsSpendBack(TxId),
    /// The node's transaction pool holds the transaction's kernel, so it may still be mined
    /// and is not released.
    #[error("transaction {0} is in the node's pool")]
    InPool(TxId),
    /// The node did not answer the read of its transaction pool, which may hold the
    /// transaction's kernel, so it is not released.
    #[error("the node did not answer the pool read for transaction {tx_id}")]
    PoolUnread {
        tx_id: TxId,
        #[source]
        error: NodeError,
    },
    /// The payment has a recovery that may still be mined or has not reached its count of
    /// confirmations: it cannot be recovered again or cancelled until that recovery ends.
    #[error("transaction {0} is being recovered")]
    RecoveryOpen(TxId),
    /// The payment cannot be recovered: it is not an outgoing payment that is finalized,
    /// posted, cancelled or expired, or its inputs are not all held for it here, or they
    /// cannot pay the fee of the recovery. Nothing was stored.
    #[error("transaction {0} cannot be recovered")]
    NotRecoverable(TxId),
    /// Another operation, for example the inbox finalizing it, changed the transaction while
    /// it was being cancelled. Nothing was changed.
    #[error("transaction {0} changed while it was being cancelled")]
    ChangedDuringCancel(TxId),
    /// The database was rebuilt from the seed and no scan from genesis has completed since, so
    /// the next unused output key is not known yet.
    #[error("a restore scan must complete before new outputs are created")]
    RestoreScanRequired,
    #[error("node request failed")]
    Node(#[source] NodeError),
    /// The node's tip is not plausible for what the wallet stored about the chain. Nothing was
    /// stored.
    #[error("node data rejected")]
    Implausible(#[from] ImplausibleNodeData),
    #[error("app data file rejected")]
    AppData(#[from] AppDataError),
    #[error("blocking wallet task did not complete")]
    Task(#[source] tokio::task::JoinError),
    #[error("minimum confirmations must be at least 1")]
    MinimumConfirmationsOutOfRange { count: u64 },
    #[error("balance out of range")]
    Balance(#[source] ArithmeticError),
    /// A listing's service key is not a compressed secp256k1 key.
    #[error("listing rejected")]
    InvalidListing,
    /// No counter value made a valid secp256k1 key of a namespace label.
    #[error("no valid key for the namespace label")]
    NoValidKey,
    /// A sign-in request the wallet does not answer (ADR 0074), such as one that expired
    /// before it was signed.
    #[error(transparent)]
    SignIn(#[from] crate::sign_in::SignInError),
}

impl From<SecretVaultError> for WalletError {
    fn from(error: SecretVaultError) -> Self {
        match error {
            SecretVaultError::NotFound => Self::NoWallet,
            SecretVaultError::AlreadyExists => Self::WalletExists,
            SecretVaultError::WrongPassword => Self::WrongPassword,
            other @ SecretVaultError::Backend(_) => Self::SecretVault(other),
        }
    }
}
