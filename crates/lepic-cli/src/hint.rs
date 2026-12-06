// SPDX-License-Identifier: Apache-2.0
//! The line a human error ends with, saying what to try next. It is built from the error's
//! typed fields and the settings the command ran with, so it can name the data directory, the
//! node or the relay the command used. JSON errors carry no hint; scripts branch on `kind`.

use lepic_epicbox::DEFAULT_PORT;
use lepic_node::NodeError;
use lepic_store::{StoreError, TxId};
use lepic_transport::error::TransportError;
use lepic_wallet::finalize::FinalizeError;
use lepic_wallet::inbox::InboxError;
use lepic_wallet::invoice::InvoiceError;
use lepic_wallet::refresh::RefreshError;
use lepic_wallet::scan::ScanError;
use lepic_wallet::selection::SelectionError;
use lepic_wallet::send::SendError;
use lepic_wallet::{ReceiveError, WalletError};
use lepic_wallet_contacts::ContactError;

use crate::amount::format_amount;
use crate::exit::{CliError, ErrorKind};
use crate::settings::Settings;

/// What to do when a command meets the lock of a running `lepic serve` (ADR 0053).
const SERVE_HOLDS_WALLET: &str = "stop lepic serve to run this command, or call serve's API on \
     the socket; `lepic serve --http` takes payments over HTTP next to it";

/// What to do about an error of `lepic serve`, its socket or a command forwarded to it.
fn serve_hint(error: &CliError) -> Option<String> {
    let hint = match error {
        CliError::ServeHoldsWallet { .. } => SERVE_HOLDS_WALLET,
        CliError::PaymentUnanswered { slate_id, .. } => {
            return Some(format!(
                "`lepic tx show --slate-id {slate_id}` shows whether it was made; running the \
                 command again with `--slate-id {slate_id}` pays nothing twice"
            ));
        }
        CliError::SocketPathTooLong { .. } => "give a shorter path with --socket",
        CliError::SocketPathTaken { .. } => "remove the file or give another path with --socket",
        CliError::ServeVersion { .. } => "restart lepic serve with this lepic",
        CliError::SocketInUse { .. } => "stop that serve or give another path with --socket",
        _ => return None,
    };
    Some(hint.to_owned())
}

/// What to do when `connection_mode` or the tor settings kept the command from connecting: the
/// mode is named, as the node's and the relay's own errors do not name it.
fn connection_hint(error: &CliError, settings: Option<&Settings>) -> Option<String> {
    use crate::settings::OfflineReason;
    if let CliError::TorExpected { .. } = error {
        return Some(
            "set http_direct = true to connect directly anyway, or turn the epicbox_tor \
             settings off"
                .to_owned(),
        );
    }
    let reason = settings.and_then(Settings::offline)?;
    let mut next: Option<&(dyn std::error::Error + 'static)> = Some(error);
    let mut refused = false;
    while let Some(cause) = next {
        refused |= matches!(cause.downcast_ref::<NodeError>(), Some(NodeError::Offline))
            || matches!(
                cause.downcast_ref::<ContactError>(),
                Some(ContactError::Offline)
            )
            || crate::host::is_relay_offline(cause);
        next = cause.source();
    }
    if !refused && !matches!(error, CliError::Offline { .. }) {
        return None;
    }
    Some(match reason {
        OfflineReason::Offline => {
            "connection_mode is offline, so nothing connects; set it to all or tor-only to \
             connect"
                .to_owned()
        }
        OfflineReason::TorOnlyWithoutTor => {
            "connection_mode is tor-only and no tor is named, so nothing connects; name one \
             with epicbox_tor_socks or epicbox_tor_binary"
                .to_owned()
        }
    })
}

/// The hint for any not-verified error: the words comparison, if it was not done yet.
const NOT_VERIFIED: &str = "if the words were not compared with this contact yet, compare them \
                            and record a match with `lepic contact sas <CONTACT> match`";

/// What to try next, when there is something better to say than the error itself.
#[allow(clippy::too_many_lines)] // One arm per error that has a hint.
pub fn hint(error: &CliError, settings: Option<&Settings>) -> Option<String> {
    // The serve that ran the command computed it with its own settings.
    if let CliError::Served { hint, .. } = error {
        return hint.clone();
    }
    if let Some(text) = connection_hint(error, settings) {
        return Some(text);
    }
    if let Some((found, supported)) = schema_too_new(error) {
        return Some(format!(
            "this wallet was saved by a newer version of lepic (store version {found}; this \
             version reads up to {supported}): update lepic to open it. Nothing was changed"
        ));
    }
    if let Some(wallet) = wallet_error(error) {
        return wallet_hint(wallet, settings);
    }
    if let Some(SelectionError::NotEnoughFunds { available, needed }) = selection_error(error) {
        return Some(format!(
            "{} EPIC is spendable and {} EPIC is needed with the fee. Outputs become spendable \
             after --min-confirmations blocks, and change stays locked until its transaction \
             confirms; `lepic wallet info` shows the balance",
            format_amount(*available),
            format_amount(*needed)
        ));
    }
    // Matched here, not through the API's code table: that is built with `lepic serve`, which
    // is Unix only.
    if let CliError::Send(send) | CliError::Contact(ContactError::Send(send)) = error
        && let SendError::SlateTooLarge {
            bytes,
            limit,
            inputs,
        } = *send
    {
        return Some(slate_too_large_hint(bytes, limit, inputs));
    }
    match error {
        CliError::Invoice(invoice) => {
            if let Some(text) = invoice_hint(invoice) {
                return Some(text);
            }
        }
        CliError::Send(SendError::Undelivered { tx_id, source, .. }) => {
            return Some(undelivered_send_hint(*tx_id, source, settings));
        }
        CliError::Send(SendError::CancelledOnRelay { tx_id, .. }) => {
            return Some(cancelled_on_relay_hint(*tx_id));
        }
        CliError::Receive(ReceiveError::OpenReceipts(_)) => {
            return Some(
                "too many payments nobody asked for wait for their senders to finalize, so this \
                 one was not signed or stored and nothing was cancelled to make room; the sender \
                 can send it again later. The caps are max_open_receipts (100 by default) and \
                 max_open_receipts_per_sender (10 by default) in the settings"
                    .to_owned(),
            );
        }
        CliError::PostedSend { tx_id } => return Some(posted_send_hint(*tx_id)),
        CliError::HttpReplyLost { tx_id } => {
            return Some(format!(
                "the receiver answered but the answer was lost; `lepic tx resend {tx_id} --to \
                 <ADDRESS>` asks for it again, and the receiver answers the same way"
            ));
        }
        CliError::TorBinaryNeeded => {
            return Some(
                "give --tor-binary with the path of the tor binary from the Tor Expert Bundle, \
                 and --lib-dir with its library directory on Linux"
                    .to_owned(),
            );
        }
        CliError::Tor(failure) => return tor_hint(failure.kind).map(str::to_owned),
        CliError::HttpUrl(lepic_methods::http::UrlError::PlainHttpNotAllowed) => {
            return Some(
                "use https, or add --allow-plain-http to send this slate unencrypted".to_owned(),
            );
        }
        CliError::Finalize(finalize) => {
            if let Some(text) = finalize_hint(finalize) {
                return Some(text);
            }
        }
        CliError::Inbox(InboxError::Subscription(_) | InboxError::Transport(_)) => {
            return settings.map(|settings| {
                format!(
                    "check that the mailbox {} is reachable; set another with epicbox_relay in the \
                     config file or LEPIC_EPICBOX_RELAY",
                    settings.relay.url()
                )
            });
        }
        CliError::DataDirInUse => {
            return Some(
                "another lepic command, such as `lepic epicbox listen`, is using this wallet; \
                 stop it or wait for it to end. If it is `lepic serve`, call its API on the socket; \
                 to take payments over HTTP next to it, start `lepic serve --http`"
                    .to_owned(),
            );
        }
        CliError::ServeHoldsWallet { .. }
        | CliError::PaymentUnanswered { .. }
        | CliError::SocketPathTooLong { .. }
        | CliError::SocketPathTaken { .. }
        | CliError::ServeVersion { .. }
        | CliError::SocketInUse { .. } => return serve_hint(error),
        CliError::Contact(ContactError::NotVerified) => return Some(NOT_VERIFIED.to_owned()),
        CliError::BackupExists { .. } => {
            return Some("give a new path, or move the old backup away first".to_owned());
        }
        CliError::BackupNotReady { .. } => {
            return Some(
                "run `lepic wallet info` once to encrypt the database, then back up again"
                    .to_owned(),
            );
        }
        CliError::SharedDataDir => {
            return settings.map(|settings| {
                format!(
                    "make it private with `chmod 700 {}`",
                    settings.data_dir.display()
                )
            });
        }
        _ => {}
    }
    if error.kind() == ErrorKind::Node {
        return settings.map(|settings| node_hint(error, settings));
    }
    None
}

fn slate_too_large_hint(bytes: usize, limit: usize, inputs: usize) -> String {
    format!(
        "the slate is {bytes} bytes and the mailbox takes {limit}. It holds the payment's \
         {inputs} inputs and its outputs, the payee's and the change. `lepic wallet consolidate` \
         merges the wallet's outputs into fewer, or pay a smaller amount. Nothing was stored"
    )
}

fn invoice_hint(error: &InvoiceError) -> Option<String> {
    match error {
        InvoiceError::Undelivered { tx_id, .. } => Some(format!(
            "the invoice is stored but the payer did not get it; withdraw it with `lepic tx \
             cancel {tx_id}` and issue it again"
        )),
        InvoiceError::PaymentUndelivered { tx_id, .. } => Some(format!(
            "the payment is stored and its inputs stay locked; deliver it again with `lepic tx \
             resend {tx_id} --to <ADDRESS>`, the invoice sender's address that `lepic tx show \
             {tx_id}` names, or give up with `lepic tx cancel {tx_id}`"
        )),
        InvoiceError::NotParked { .. } => Some(
            "`lepic invoice list` shows the invoices waiting to be paid; a request from a paired \
             contact is in `lepic contact invoices`, paid with `lepic contact pay-invoice` or \
             declined with `lepic contact decline`"
                .to_owned(),
        ),
        InvoiceError::NotPosted { tx_id, .. } => Some(not_posted_hint(*tx_id)),
        InvoiceError::InputsReorged { tx_id, .. } => Some(inputs_reorged_hint(*tx_id)),
        InvoiceError::InputsSpentElsewhere { tx_id, .. } => Some(spent_elsewhere_hint(*tx_id)),
        InvoiceError::InputsSpentByOwnTransaction { tx_id, by, .. } => {
            Some(spent_by_own_hint(*tx_id, *by))
        }
        InvoiceError::PeerInputsSpent { tx_id, .. } => Some(peer_inputs_spent_hint(*tx_id)),
        InvoiceError::AmountMismatch { invoiced, approved } => Some(format!(
            "the invoice asks for {} EPIC and {} EPIC was approved; nothing was paid",
            format_amount(*invoiced),
            format_amount(*approved)
        )),
        _ => None,
    }
}

/// The commands that finish or give up a transaction left half done (exit code 11), in the
/// order to try them; empty for any other error. The JSON error and the problem document carry
/// it as `recovery`.
pub fn recovery(error: &CliError) -> Vec<String> {
    let resend = |tx_id: &TxId| format!("lepic tx resend {tx_id} --to <ADDRESS>");
    let cancel = |tx_id: &TxId| format!("lepic tx cancel {tx_id}");
    let post = |tx_id: &TxId| format!("lepic tx post {tx_id}");
    // A send no push of which the node may hold is ended by a cancel; otherwise, as the
    // wallet's `needs_spend_back` says, only a recovery spends its inputs again.
    let give_up = |tx_id: &TxId, needs_spend_back: bool| {
        if needs_spend_back {
            format!("lepic tx recover {tx_id}")
        } else {
            cancel(tx_id)
        }
    };
    match error {
        CliError::Send(SendError::Undelivered { tx_id, .. })
        | CliError::Invoice(InvoiceError::PaymentUndelivered { tx_id, .. })
        | CliError::Contact(
            ContactError::Send(SendError::Undelivered { tx_id, .. })
            | ContactError::Invoice(InvoiceError::PaymentUndelivered { tx_id, .. }),
        ) => {
            vec![resend(tx_id), cancel(tx_id)]
        }
        CliError::Invoice(InvoiceError::Undelivered { tx_id, .. })
        | CliError::Contact(ContactError::Invoice(InvoiceError::Undelivered { tx_id, .. })) => {
            vec![cancel(tx_id)]
        }
        CliError::Finalize(FinalizeError::NotPosted {
            tx_id,
            needs_spend_back,
            ..
        })
        | CliError::Invoice(InvoiceError::NotPosted {
            tx_id,
            needs_spend_back,
            ..
        })
        | CliError::Contact(
            ContactError::Finalize(FinalizeError::NotPosted {
                tx_id,
                needs_spend_back,
                ..
            })
            | ContactError::Invoice(InvoiceError::NotPosted {
                tx_id,
                needs_spend_back,
                ..
            }),
        ) => {
            vec![post(tx_id), give_up(tx_id, *needs_spend_back)]
        }
        CliError::Finalize(FinalizeError::InputsReorged { tx_id, .. })
        | CliError::Invoice(InvoiceError::InputsReorged { tx_id, .. })
        | CliError::Contact(
            ContactError::Finalize(FinalizeError::InputsReorged { tx_id, .. })
            | ContactError::Invoice(InvoiceError::InputsReorged { tx_id, .. }),
        ) => {
            vec![post(tx_id), cancel(tx_id)]
        }
        CliError::HttpReplyLost { tx_id } => vec![resend(&TxId(*tx_id)), cancel(&TxId(*tx_id))],
        CliError::PostedSend { tx_id } => vec![format!("lepic tx recover {tx_id}")],
        CliError::PaymentUnanswered { slate_id, .. } => {
            vec![format!("lepic tx show --slate-id {slate_id}")]
        }
        CliError::Served { recovery, .. } => recovery.to_vec(),
        _ => Vec::new(),
    }
}

fn finalize_hint(error: &FinalizeError) -> Option<String> {
    match error {
        FinalizeError::NotPosted { tx_id, .. } => Some(not_posted_hint(*tx_id)),
        FinalizeError::InputsReorged { tx_id, .. } => Some(inputs_reorged_hint(*tx_id)),
        FinalizeError::InputsSpentElsewhere { tx_id, .. } => Some(spent_elsewhere_hint(*tx_id)),
        FinalizeError::InputsSpentByOwnTransaction { tx_id, by, .. } => {
            Some(spent_by_own_hint(*tx_id, *by))
        }
        FinalizeError::PeerInputsSpent { tx_id, .. } => Some(peer_inputs_spent_hint(*tx_id)),
        _ => None,
    }
}

/// What to do with a send that left the wallet: a cancel cannot end it, a recovery can.
fn posted_send_hint(tx_id: u32) -> String {
    format!(
        "the node or the other party may still complete it; only a recovery spends its inputs \
         again: `lepic tx recover {tx_id}`, once the node no longer holds it"
    )
}

fn cancelled_on_relay_hint(tx_id: TxId) -> String {
    format!(
        "the other party cancelled the transaction on the epicbox relay, and the relay refused \
         the slate; this wallet keeps it as it is, its inputs locked until you cancel it or it \
         expires: `lepic tx cancel {tx_id}` frees them"
    )
}

fn not_posted_hint(tx_id: TxId) -> String {
    format!(
        "the transaction is stored, and the node neither took it nor holds its kernel; `lepic \
         tx post {tx_id}` sends it again"
    )
}

fn inputs_reorged_hint(tx_id: TxId) -> String {
    format!(
        "a chain reorganisation took the blocks of coins transaction {tx_id} spends; it stays \
         stored and the wallet posts it again once those coins are mined again, or `lepic tx \
         post {tx_id}` tries now"
    )
}

fn spent_elsewhere_hint(tx_id: TxId) -> String {
    format!(
        "another wallet on the same recovery phrase spent the coins of transaction {tx_id}, so \
         it was cancelled; `lepic tx list` shows that wallet's spend"
    )
}

fn spent_by_own_hint(tx_id: TxId, by: TxId) -> String {
    format!(
        "transaction {by} of this wallet spent the same coins first, so transaction {tx_id} was \
         cancelled; `lepic tx show {by}` shows the one that went through"
    )
}

fn peer_inputs_spent_hint(tx_id: TxId) -> String {
    format!(
        "the other party spent the coins of this payment elsewhere, so it can never be mined; \
         transaction {tx_id} was cancelled, and a refresh still confirms it if it is mined"
    )
}

fn undelivered_send_hint(
    tx_id: TxId,
    source: &TransportError,
    settings: Option<&Settings>,
) -> String {
    let mut text = format!(
        "the inputs stay locked; deliver it again with `lepic tx resend {tx_id} --to <ADDRESS>` \
         or `--to-file <FILE>`, or give up with `lepic tx cancel {tx_id}`"
    );
    if let Some(settings) = settings
        && !matches!(source, TransportError::File(_))
        && !matches!(
            source,
            TransportError::Backend { transport, .. }
                if *transport == lepic_methods::http::TRANSPORT_ID
                    || *transport == lepic_methods::tor::TRANSPORT_ID
        )
        && settings.relay.port() != DEFAULT_PORT
    {
        text.push_str(&format!(
            ". Addresses on {} must name its port, as in <key>@{}:{}",
            settings.relay.url(),
            settings.relay.domain(),
            settings.relay.port()
        ));
    }
    text
}

fn wallet_hint(error: &WalletError, settings: Option<&Settings>) -> Option<String> {
    let settings = settings?;
    let dir = settings.data_dir.display();
    let network = settings.network;
    match error {
        WalletError::NoWallet => Some(format!(
            "no wallet in {dir}. Create one with `lepic wallet init` or `lepic wallet restore`, or \
             point --data-dir at an existing one"
        )),
        WalletError::WalletExists => Some(format!(
            "{dir} already holds a wallet; give --data-dir to create another"
        )),
        WalletError::NetworkMismatch { stored, .. } => Some(match stored.as_str() {
            // Only the chains lepic runs on have a flag to name.
            "mainnet" | "floonet" => format!(
                "{dir} holds a {stored} wallet; this command runs on {network}. Add --network \
                 {stored}, or give --data-dir for a {network} wallet"
            ),
            _ => format!(
                "{dir} holds a {stored} wallet, which this lepic does not open; give --data-dir \
                 for a {network} wallet"
            ),
        }),
        WalletError::Node(_) | WalletError::Implausible(_) => Some(node_hint_text(settings)),
        WalletError::Store(StoreError::DamagedSetAside { .. } | StoreError::DamagedKept { .. }) => {
            Some(
                "the damaged database stays where the error says; `lepic wallet start-over` makes \
                 a new, empty one, which needs a scan of the chain"
                    .to_owned(),
            )
        }
        WalletError::RestoreScanRequired => Some(
            "the wallet was restored, or its database rebuilt, without a scan of the chain, so \
             the keys already in use are not known; `lepic wallet scan` scans it from where the \
             restore started"
                .to_owned(),
        ),
        WalletError::RecoveryOpen(tx_id) => Some(format!(
            "the recovery of transaction {tx_id} is still open; `lepic tx show {tx_id}` shows \
             where it stands, and a refresh moves it on"
        )),
        WalletError::NotRecoverable(_) => Some(
            "a recovery takes a send that is finalized, posted, cancelled or expired, whose \
             inputs are still held for it and cover the recovery's fee"
                .to_owned(),
        ),
        WalletError::InPool(_) => Some(
            "the node may still mine the transaction; refresh with `lepic wallet info` later"
                .to_owned(),
        ),
        _ => None,
    }
}

fn node_hint(error: &CliError, settings: &Settings) -> String {
    let unauthorized = matches!(
        error,
        CliError::Node(NodeError::Unauthorized)
            | CliError::Refresh(RefreshError::Node(NodeError::Unauthorized))
            | CliError::Scan(ScanError::Node(NodeError::Unauthorized))
    );
    if unauthorized {
        return format!(
            "the node at {} refused the api secret; point node_api_secret_file or \
             LEPIC_NODE_API_SECRET_FILE at its .foreign_api_secret",
            settings.node.as_str()
        );
    }
    node_hint_text(settings)
}

fn node_hint_text(settings: &Settings) -> String {
    format!(
        "check that the node at {} is running and synced; set another with node_url in the \
         config file or LEPIC_NODE_URL",
        settings.node.as_str()
    )
}

/// The wallet error under any of the engine errors that wrap one.
/// The versions of the store error the error or one of its sources is.
fn schema_too_new(error: &(dyn std::error::Error + 'static)) -> Option<(u32, u32)> {
    std::iter::successors(Some(error), |error| error.source()).find_map(|error| {
        match error.downcast_ref::<StoreError>() {
            Some(StoreError::SchemaTooNew { found, supported }) => Some((*found, *supported)),
            _ => None,
        }
    })
}

fn wallet_error(error: &CliError) -> Option<&WalletError> {
    match error {
        CliError::Wallet(error)
        | CliError::Send(SendError::Wallet(error))
        | CliError::Receive(ReceiveError::Wallet(error))
        | CliError::Finalize(FinalizeError::Wallet(error))
        | CliError::Invoice(InvoiceError::Wallet(error))
        | CliError::Inbox(InboxError::Wallet(error))
        | CliError::Refresh(RefreshError::Wallet(error))
        | CliError::Scan(ScanError::Wallet(error)) => Some(error),
        _ => None,
    }
}

fn selection_error(error: &CliError) -> Option<&SelectionError> {
    match error {
        CliError::Send(SendError::Selection(error))
        | CliError::Invoice(InvoiceError::Selection(error)) => Some(error),
        _ => None,
    }
}

fn tor_hint(kind: lepic_methods::tor::FailureKind) -> Option<&'static str> {
    use lepic_methods::tor::FailureKind as K;
    match kind {
        K::Missing => Some("no tor binary at the --tor-binary path"),
        K::Network => Some(
            "tor could not connect to the Tor network; check the internet connection, or whether \
             this network blocks Tor",
        ),
        K::Clock => Some("tor reports the computer's clock as wrong; correct it and try again"),
        K::Start => Some(
            "tor did not start; check that --tor-binary is a tor binary for this computer and \
             --lib-dir holds its libraries",
        ),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use lepic_primitives::amount::Amount;

    use super::*;
    use crate::cli::GlobalArgs;
    use crate::settings::Env;

    fn settings(relay: &str) -> Settings {
        let env = Env::new([
            ("HOME".to_owned(), "/home/u".to_owned()),
            ("LEPIC_DATA_DIR".to_owned(), "/w".to_owned()),
            ("LEPIC_EPICBOX_RELAY".to_owned(), relay.to_owned()),
        ]);
        Settings::resolve(&GlobalArgs::default(), &env).unwrap()
    }

    fn hint_for(error: &CliError) -> String {
        hint(error, Some(&settings("ws://localhost:3423"))).unwrap()
    }

    #[test]
    fn a_missing_wallet_names_the_directory_and_the_commands_that_create_one() {
        for error in [
            CliError::Wallet(WalletError::NoWallet),
            CliError::Send(SendError::Wallet(WalletError::NoWallet)),
        ] {
            let text = hint_for(&error);
            let wallet_dir = std::path::absolute("/w").unwrap();
            let named = format!("no wallet in {}", wallet_dir.display());
            assert!(text.contains(&named), "{text}");
            assert!(text.contains("lepic wallet init"), "{text}");
        }
    }

    #[test]
    fn a_wallet_from_a_newer_version_says_to_update_and_that_nothing_changed() {
        let too_new = || StoreError::SchemaTooNew {
            found: 17,
            supported: 16,
        };
        for error in [
            CliError::Store(too_new()),
            CliError::Wallet(WalletError::Store(too_new())),
            CliError::Send(SendError::Wallet(WalletError::Store(too_new()))),
        ] {
            let text = hint_for(&error);
            assert!(text.contains("store version 17"), "{text}");
            assert!(text.contains("reads up to 16"), "{text}");
            assert!(text.contains("update lepic to open it"), "{text}");
        }
    }

    #[test]
    fn a_slate_too_large_names_consolidate_on_every_path_that_exits_13() {
        let too_large = || SendError::SlateTooLarge {
            bytes: 131_072,
            limit: 131_071,
            inputs: 600,
        };
        for error in [
            CliError::Send(too_large()),
            CliError::Contact(ContactError::Send(too_large())),
        ] {
            assert_eq!(error.kind().exit_code(), 13, "{error:?}");
            let text = hint_for(&error);
            assert!(text.contains("600 inputs"), "{text}");
            assert!(text.contains("131072 bytes"), "{text}");
            assert!(text.contains("takes 131071"), "{text}");
            assert!(text.contains("the change"), "{text}");
            assert!(text.contains("`lepic wallet consolidate`"), "{text}");
        }
    }

    #[test]
    fn a_posted_send_points_to_its_recovery() {
        let error = CliError::PostedSend { tx_id: 7 };
        let text = hint_for(&error);
        assert!(text.contains("`lepic tx recover 7`"), "{text}");
        assert_eq!(recovery(&error), ["lepic tx recover 7"]);
    }

    #[test]
    fn a_wallet_of_another_network_is_named_as_one_lepic_does_not_open() {
        let text = hint_for(&CliError::Wallet(WalletError::NetworkMismatch {
            stored: "testnet".to_owned(),
            configured: lepic_primitives::params::Network::Mainnet,
        }));
        assert!(text.contains("holds a testnet wallet"), "{text}");
        assert!(!text.contains("--network"), "{text}");
    }

    #[test]
    fn a_wallet_of_the_other_chain_names_the_flag_that_opens_it() {
        let text = hint_for(&CliError::Wallet(WalletError::NetworkMismatch {
            stored: "floonet".to_owned(),
            configured: lepic_primitives::params::Network::Mainnet,
        }));
        assert!(text.contains("holds a floonet wallet"), "{text}");
        assert!(text.contains("runs on mainnet"), "{text}");
        assert!(text.contains("Add --network floonet"), "{text}");
        assert!(text.contains("--data-dir for a mainnet wallet"), "{text}");
    }

    #[test]
    fn missing_funds_show_what_is_spendable_and_what_is_needed() {
        let text = hint_for(&CliError::Send(SendError::Selection(
            SelectionError::NotEnoughFunds {
                available: Amount::new(150_000_000),
                needed: Amount::new(200_800_000),
            },
        )));
        assert!(
            text.starts_with("1.50000000 EPIC is spendable and 2.00800000 EPIC"),
            "{text}"
        );
    }

    #[test]
    fn a_post_whose_coins_were_spent_says_who_spent_them() {
        let own = hint_for(&CliError::Finalize(
            FinalizeError::InputsSpentByOwnTransaction {
                tx_id: TxId(7),
                by: TxId(5),
                source: NodeError::Timeout,
            },
        ));
        assert!(own.contains("lepic tx show 5"), "{own}");
        let peer = hint_for(&CliError::Invoice(InvoiceError::PeerInputsSpent {
            tx_id: TxId(7),
            source: NodeError::Timeout,
        }));
        assert!(peer.contains("other party"), "{peer}");
    }

    #[test]
    fn a_post_whose_coins_were_reorged_says_it_waits() {
        let error = CliError::Finalize(FinalizeError::InputsReorged {
            tx_id: TxId(7),
            source: NodeError::Timeout,
        });
        let text = hint_for(&error);
        assert!(text.contains("reorganisation"), "{text}");
        assert!(text.contains("lepic tx post 7"), "{text}");
        assert_eq!(recovery(&error), ["lepic tx post 7", "lepic tx cancel 7"]);
    }

    #[test]
    fn a_finalized_transaction_the_node_refused_names_tx_post() {
        let text = hint_for(&CliError::Finalize(FinalizeError::NotPosted {
            tx_id: TxId(7),
            needs_spend_back: true,
            source: NodeError::Timeout,
        }));
        assert!(text.contains("lepic tx post 7"), "{text}");
        assert!(text.contains("nor holds its kernel"), "{text}");
    }

    #[test]
    fn a_send_not_posted_is_given_up_as_the_wallet_says_a_cancel_takes_it() {
        let not_posted = |needs_spend_back| {
            CliError::Finalize(FinalizeError::NotPosted {
                tx_id: TxId(7),
                needs_spend_back,
                // The last push's answer does not decide it: the wallet's records do.
                source: NodeError::Timeout,
            })
        };
        assert_eq!(
            recovery(&not_posted(true)),
            ["lepic tx post 7", "lepic tx recover 7"]
        );
        assert_eq!(
            recovery(&not_posted(false)),
            ["lepic tx post 7", "lepic tx cancel 7"]
        );
    }

    fn undelivered() -> TransportError {
        TransportError::UnknownDestination {
            transport: lepic_epicbox::TRANSPORT_ID,
        }
    }

    #[test]
    fn an_undelivered_invoice_names_tx_cancel_not_tx_resend() {
        let text = hint_for(&CliError::Invoice(InvoiceError::Undelivered {
            tx_id: TxId(5),
            slate_id: lepic_wallet::event::SlateId::from_bytes([2; 16]),
            source: undelivered(),
        }));
        assert!(text.contains("`lepic tx cancel 5`"), "{text}");
        assert!(!text.contains("resend"), "{text}");
    }

    #[test]
    fn an_undelivered_invoice_payment_names_tx_resend_and_the_allowlist() {
        let text = hint_for(&CliError::Invoice(InvoiceError::PaymentUndelivered {
            tx_id: TxId(6),
            slate_id: lepic_wallet::event::SlateId::from_bytes([3; 16]),
            source: undelivered(),
        }));
        assert!(
            text.contains("`lepic tx resend 6 --to <ADDRESS>`"),
            "{text}"
        );
        assert!(text.contains("`lepic tx show 6`"), "{text}");
    }

    #[test]
    fn a_contact_not_verified_names_contact_sas() {
        let text = hint_for(&CliError::Contact(ContactError::NotVerified));
        assert!(
            text.contains("`lepic contact sas <CONTACT> match`"),
            "{text}"
        );
    }

    #[test]
    fn node_failures_name_the_node_and_the_setting() {
        let text = hint_for(&CliError::Node(NodeError::Timeout));
        assert!(text.contains("http://127.0.0.1:3413"), "{text}");
        assert!(text.contains("LEPIC_NODE_URL"), "{text}");
        let refused = hint_for(&CliError::Node(NodeError::Unauthorized));
        assert!(refused.contains("node_api_secret_file"), "{refused}");
    }

    #[test]
    fn a_pending_restore_scan_names_wallet_scan() {
        for error in [
            CliError::Wallet(WalletError::RestoreScanRequired),
            CliError::Receive(ReceiveError::Wallet(WalletError::RestoreScanRequired)),
            CliError::Send(SendError::Wallet(WalletError::RestoreScanRequired)),
        ] {
            let text = hint_for(&error);
            assert!(text.contains("`lepic wallet scan`"), "{text}");
        }
    }

    #[test]
    fn a_send_cancelled_on_the_relay_keeps_its_inputs_until_the_user_cancels_it() {
        let error = CliError::Send(SendError::CancelledOnRelay {
            tx_id: TxId(4),
            slate_id: lepic_wallet::event::SlateId::from_bytes([4; 16]),
        });
        let text = hint_for(&error);
        assert!(text.contains("`lepic tx cancel 4`"), "{text}");
        assert!(text.contains("inputs locked"), "{text}");
        assert!(!text.contains("nothing is left locked"), "{text}");
    }

    #[test]
    fn errors_that_say_everything_get_no_hint() {
        assert_eq!(
            hint(
                &CliError::Interrupted,
                Some(&settings("ws://localhost:3423"))
            ),
            None
        );
        assert_eq!(hint(&CliError::Wallet(WalletError::NoWallet), None), None);
    }
}
