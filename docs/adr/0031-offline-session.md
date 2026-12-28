# ADR 0031: An offline session for cold wallets

Status: accepted

## Context

A cold wallet keeps its keys on a device that never goes online. It still makes, signs and
finalizes payments, carried as slate files or QR codes, and another device posts the finished
transaction. The app decides when a wallet is cold and what its screens offer, but it cannot stop
LEPIC from calling the node itself: every payment stage asks the node for the chain tip, a
finalize pushes the transaction, and a refresh, a scan or the Epicbox listener open connections of
their own. Only LEPIC can make those calls not happen. A process-wide network mode inside LEPIC
would do it, at the price of global state (ADR 0011) and app policy in the library.

## Decision

- `WalletConfig::offline` in `lepic-wallet`, and the same field in `lepic-ffi`'s `WalletConfig`,
  are set when the session opens and fixed for it.
- The host builds the ports of an offline session to refuse. In `lepic-ffi` the node backend
  answers every request with `NodeError::Offline`, and the Epicbox connector fails every
  connection before any name lookup or connect.
- In the engine, the payment stages (send and its estimate, receive, finalize, and the invoice
  stages issue, pay and finalize) take the highest tip a refresh confirmed instead of asking the
  node, and skip the plausibility check of that tip, which needs the node's answer. Without a
  confirmed tip they fail with `NodeError::Offline`. Finalizing stores the transaction
  `finalized` and does not push it. A kernel lookup fails with `NodeError::Offline`.
- `Wallet::finished_payment` returns the stored S3, or the I3 of an issued invoice, as legacy V3
  JSON, which `epic-wallet post -i` reads. The FFI's `finished_payment` returns it as a string;
  the app saves it or shows it as an `ur:epic-slate` code. Posting it is the app's: any wallet's
  node accepts the transaction, and the cold wallet's next online refresh confirms it from the
  kernel on chain.
- Whoever holds the finished payment can post it, and the wallet cannot tell whether anyone does.
  `finished_payment` therefore stores a mark for a `finalized` send, under `tx.given_out.<tx id>`
  in the settings table, in the store write that reads the slate; if the write fails, nothing is
  given out. A marked send counts as having left the wallet: a cancel refuses it with
  `NeedsSpendBack` and only a recovery, which needs a node, ends it. The mark goes when the
  payment is confirmed or ends. A release that does not know the mark opens the store as before
  and ignores it.
- `lepic-ffi` maps every refusal to `WalletErrorKind::Offline` (78) and reports
  `FinalizedTx::posted` false.
- The caller likewise decides whether receiving over Tor runs: `start_tor` takes `publish_onion`.
  When false, tor starts without `ADD_ONION` and without the wallet's listener behind the onion,
  and carries only the node, mailbox and Tor-send connections through its SOCKS port. It is a
  per-call argument, not a mode.

## Consequences

- LEPIC holds no process-wide state and no mode: two wallets in one process can be one offline and
  one online. Which methods an app offers in a cold mode, and when it is cold, stay app policy.
- A mode change means opening the wallet again. `set_servers` and `node_tip_for` refuse a config
  whose `offline` differs from the session's.
- Offline, a payment stage trusts the stored tip. A tip far behind the chain makes slates with
  stale heights, which the online side checks as it checks any peer's slate.
- HTTP and Tor sends and listeners are not ports of the session's node or mailbox; an offline app
  does not start them.

## Alternatives considered

- A process-wide network mode checked under every socket LEPIC opens: complete, but global state
  and app policy in the library, with a source scan to keep it complete.
- Leaving it to the app: it cannot stop the engine's own node calls in payment stages.

## Related

- ADR 0011, ADR 0036
