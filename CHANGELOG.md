# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html). Entries are generated from
Conventional Commit messages at release time.

## [Unreleased]

## [0.6.7] - 2026-12-28

Every open payment ends by the chain's answer, the wallet no longer posts a payment again by
itself, and an in-person answer has its check code however it is passed on. Sign in with Epic
Cash is added. The interop baseline moves to the Epic node v4.1.3. The public surface has
breaking changes (listed below and in the FFI error kinds up to 138); the wallet store keeps
schema 22.

### Added

- The FFI's `InPersonReply` has the `check_code` of its answer, so the answering side has it when
  the answer goes over by a scan or a paste. Show it only once the other side has the answer.
- `lepic in-person answer SLATE_ID` gives the stored answer again with its check code and posts
  nothing.
- `EpicWallet::in_person_answer` returns the stored answer of an in-person payment again, posting
  and changing nothing. It refuses a payment that is cancelled, ended or past its time limit.
- `WalletEventKind::UnknownSlateRefused` and the serve reason `unknown_slate_refused`: an answer
  for another install of the wallet that was removed because too many others wait. The
  `unknown_slate` ones are kept on the mailbox for up to a day.
- The pure crates build for `wasm32-unknown-unknown`: the vendored secp256k1-zkp compiles to wasm
  with a small C sysroot and Rust's allocator, byte-neutral for native builds. `cargo xtask
  wasm-check` builds them and runs in `cargo xtask check`; it needs clang and an llvm-ar.
- Sign in with Epic Cash (ADR 0074, accepted): a site sends an `epic-signin:` link or QR code;
  the wallet signs the eight-line `epic-signin/1` message with a key per account, network and
  site, and posts the answer to the site or returns it through the browser (`ret=redirect`). A
  site on a new domain keeps its users' account ids when its primary origin lists the new one in
  `/.well-known/epic-signin`. `http://localhost` origins sign in on floonet only. The FFI
  `EpicWallet::sign_in_check` and `sign_in_approve` with error kinds 129 to 135, the CLI
  `lepic sign-in check|approve`, and vectors in `testdata/vectors/keys/sign_in_*.json`.
  `wasm/signin-verifier/` verifies the answers in a browser.
- One push propagation per wallet session, `Stem` unless the host sets `Fluff`: every push the
  wallet makes on its own (a relay or contact finalize, an epic1 answer, a spend back)
  uses it, and nothing is stored. `Wallet::set_push_propagation` and `push_propagation`; the FFI
  `EpicWallet::set_push_propagation`, `push_propagation` and the enum `Propagation`; the CLI and
  `lepic serve` setting `fluff` (`LEPIC_FLUFF`). `--fluff` and the serve body's `fluff` still
  push one payment by Fluff. The stem window a cancel waits out is the same either way.
- Every push can be chosen per call: `Wallet::recover_as` takes the propagation of one spend
  back, `tx recover` and `wallet consolidate` take `--fluff`, and `lepic serve` takes `fluff` on
  `POST /payments/{id}/recover`, `/payments/{id}/deliver`, `/open` and `/outputs/consolidate`.
  Without one the wallet's propagation applies.
- `--fluff` on `tx send` and `tx resend`, and the `fluff` field of `POST /payments` and
  `POST /payments/{id}/deliver`, are refused (exit code 2, 400 `invalid_request`) for a send
  whose answer comes later (a file, a contact, a mailbox address); nothing is stored or delivered.
  `POST /payments` also refuses `fluff` (400 `invalid_field` at `/fluff`) on an invoice and on a
  payment to an epic1 address.
- `EpicWallet::pause_network`, `resume_network` and `reconnect_network` let the app close every
  relay socket when it goes to the background, open them again when it comes back, and make
  them dial again after a change of network. A pause keeps the mailbox sessions and the
  payments listener, which report `Paused` (`EpicboxSessionState::Paused`,
  `ListenerEventKind::Paused`, `TransportState::Paused`) and no lost connection; the mail
  check starts no network work until the resume, which runs one at once. A lock ends a
  pause. The three calls turn `lepic_epicbox::NetworkPause`, the switch every relay client of
  a wallet shares.
- `EpicWallet::epicbox_through_tor` says whether the relay connections go through the wallet's
  tor now, so the app picks the listener's group by the same route the contacts' sessions use.
- A scan from height 0 reports what the chain decided (`Wallet::scan_with_report`,
  `ScanReport`): the amount on chain per account, and each payment still open that holds coins
  with its state, change, locked inputs and the action taken (`listed`, `cancelled`,
  `confirmed`, `spending_back` or `kept` with a reason). `decided` is false when the node could
  not answer for every payment. `lepic wallet scan` prints it (`report` in JSON), and the FFI
  `ScanResult.report` carries it, with the default account's amount on chain.
- `Wallet::cancel` returns `CancelOutcome` (`Cancelled`, `AlreadyCancelled`, `SpentElsewhere`)
  and `Wallet::recover` returns `RecoverOutcome` (`Recovering` with the recovery, or
  `SpentElsewhere`); `Wallet::cancel_with_relay` returns the same `CancelOutcome`.
- New FFI error kinds: `NeedsSpendBack` (127), the cancel of a posted send, and `PoolUnread`
  (128), a cancel or recovery the node's unread pool held back. They were `InvalidArgument` and
  `NodeUnreachable` before.
- One approval, one payment. The FFI's `SendOptions` and `SelfSendRequest` take a `slate_id`: a
  second payment under the same id fails with the new kind `SlateIdTaken` (137), whose `tx_id`
  names the first. They take a `max_fee` too: a payment that needs a higher fee fails with
  `FeeAboveMaximum` (136) before anything is stored, and `WalletError::needed_fee` names the fee.
  Every payment call honours both. An invoice payment needs no id, its issuer chose it. Leaving
  them out changes nothing.
- `PayRequest::max_fee` limits the fee of an invoice payment as `SendRequest::max_fee` limits a
  send's.
- FFI: `Epic1Attempt::refusal` holds the mailbox's own words, the wait it asked for and whether
  the refusal passes.

### Changed

- TLS uses the rustls aws-lc-rs provider in place of ring and prefers the post-quantum hybrid
  key exchange X25519MLKEM768. Connections to the node, mailboxes, peers and the legacy wallet
  API, and the `lepic serve` TLS listener, agree a hybrid key with a server that offers it and
  X25519 with any other. Builds still need only Rust and a C compiler; `aws-lc-sys` builds with
  `cc` (ADR 0006, ADR 0010).
- The wallet database is built with SQLite3 Multiple Ciphers 2.7.1 (SQLite 3.54.1), up from 2.6.1
  (SQLite 3.54.0). Every database written before opens as it did: LEPIC keeps 2.6.1's ChaCha20
  for the rare page whose block counter wraps, which stock 2.7.1 would read as corrupt.
- The FFI's `finalize_and_post`, `finalize_file`, `sealed_finalize`, `in_person_finalize`, the
  finalize of an HTTP or Tor payee's direct answer, `repost_transaction` and `send_to_self` push
  by the wallet's propagation, `Stem` unless set, where they always pushed by `Fluff`. `lepic
  wallet consolidate` follows the setting too.
- The interop stacks, the conformance workspace and the golden vectors move to the Epic node
  `v4.1.3` (`9eebde56`, ADR 0073). No ported rule differs from `v4.1.2`, so the product code is
  unchanged ([upstream-4.1.3-review.md](docs/compat/upstream-4.1.3-review.md)).
- Support reports (the on-device log ring) show what a diagnosis needs: host names and IP addresses
  in clear, `relay`, `peer_relay`, `node`, `mailbox_host` and `reason` fields kept, full error
  reasons, and addresses as their first 6 and last 4 characters. The ring also keeps the
  mailbox-session fields (`loss`, `group`, `owner`, `up_s`, `rest_s`, `mailboxes`, `replaced`,
  `refused`, `sockets`, `via`, `state`, `outcome`, `count`, `status`, `mailbox`) and gets a `log
  ring opened lepic_version=…` line each time the ring opens. `loss` is kept only as a short code.
  URLs lose their user, path and query; keys, recovery words, amounts, slates, tokens, emails and
  home-folder names are still removed.
- Support reports say more about connections, one line per change of state. A node rejection
  keeps `method`, `kind` and a fixed `reason` class (`duplicate`, `low_fee`, `immature`,
  `lock_height`, `invalid`, `pool_refused`, `not_found`, `other`) in place of the node's text.
  `network paused` is followed by one line per mailbox session with its `mailbox_host`, `group`
  and `state`, and a pause, resume or reconnect that does nothing logs why (`locked`,
  `already_paused`, `not_paused`, `paused`). The hold-off that keeps a replaced mailbox away
  logs its length (`hold_s`), that it still holds when a session starts again, and its end
  (`expired` or `taken_back`). A mailbox rest cut short by a wake, and the wait before a relay
  retries a mailbox it could not attach, are logged with `mailbox_host` and `group`.
- Every open payment ends by the chain's answer. A refresh looks up the kernel of every open
  payment, so a mined one is confirmed; one whose input is gone from two node answers, with no
  pool or chain holding its kernel, is cancelled. A payment of this wallet that is signed, a
  finalized or posted send or a paid invoice, never expires at its cutoff, since it can still be
  mined after it: its coins stay locked until it is mined or `Wallet::recover` (`lepic tx
  recover`, the serve action `recover`) moves them back on chain, for a fee. The signed
  answer of a paid invoice or In Person request is not delivered past that cutoff. An unanswered
  send, a received payment and an issued invoice still expire at their cutoff, once no pool or
  chain holds the kernel, and it stays watched after. A payment the node failed to
  answer for is left for the next refresh (`skipped_payments`, FFI
  `WalletSummary.skipped_payments`), a full pool and a Dandelion refusal count as no answer,
  and a push within its stem window (5 minutes, 10 blocks) holds its payment. A scan from
  height 0 ends with the same decision.
- A cancel and a recovery ask the chain first: a kernel on chain confirms the payment, and an
  input another wallet on the phrase spent closes it with `SpentElsewhere`.
- A send the wallet ended because another wallet on the phrase spent its inputs, by a refresh,
  a cancel, a recovery or a scan, says so: `TransactionDetails::cancelled_reason` is
  `SpentElsewhere` (FFI `CancelledReason.SpentElsewhere`), for both entries of a send to the
  wallet itself, and `lepic serve` shows `cancelled` with `state_reason` `spent_elsewhere` in
  place of `by_us`. A send the user cancelled keeps no reason when its freed inputs are spent
  later.
- A finalized send with a push the node did not refuse (accepted, unanswered or still in flight)
  is not cancelled, as a posted one is not: the cancel fails with `NeedsSpendBack`, `lepic tx
  cancel` exits 7 naming `tx recover`, `lepic serve` answers 409 `use_recover`, and a scan with
  `delete_unconfirmed` spends it back. A finalized send never pushed, or refused at every push,
  is still cancelled.
- A finalized send whose finished payment was given out (`Wallet::finished_payment`, FFI
  `finished_payment`) is not cancelled, since whoever holds the file or code can post it: the
  cancel fails with `NeedsSpendBack` and a recovery spends its coins back. The wallet records it
  before it returns the payment, and gives nothing out when it cannot. A payment given out before
  this release is still cancelled.
- A cancel or a recovery asked while the node's tip is below the last refresh's height does not
  confirm a payment by its kernel on chain: it fails with `Implausible` (`TipChanged`) and
  changes nothing, as a refresh leaves such a payment until the node catches up.
- A send confirmed by its kernel outside a refresh (a re-post or push answered "already on
  chain", a cancel or recovery answered `OnChain`, a scan) reads its own outputs from the node
  in the same step: its change held on chain is stored unspent at its height. When that read
  fails the send is still confirmed and its change counts as awaiting confirmation until the
  next refresh, where the stored balance showed nothing for it before.
- The recovery of a send to the wallet itself, once mined, also cancels the send's incoming
  entry, which stayed `received` before. The two entries of such a send are one payment: once
  pushed, the cancel of either fails with `NeedsSpendBack` naming the outgoing entry (`lepic tx
  cancel` exits 7 naming `tx recover` of it), the recovery of either spends the outgoing entry
  back, and a scan lists both with the action taken on the pair. The incoming entry's
  `recoverable` follows the outgoing one.
- The exit 11 `recovery` list of a finalized send names `lepic tx recover N` in place of `lepic
  tx cancel N` when the cancel refuses it, as its `needs_spend_back` reads after the failed
  push: an earlier push the node did not refuse counts, the last push's answer alone does not.
- The exit 11 `recovery` list of an undelivered invoice payment names `lepic tx resend N --to <ADDRESS>` and
  `lepic tx recover N` in place of `lepic tx cancel N`.
- `lepic serve` lists no `deliver` in the `actions` of a paid invoice from its slate's cutoff
  height, where the wallet stops sending the signed answer.
- The JSON error of a `lepic tx cancel` refused with exit code 7 because the send left the
  wallet lists `lepic tx recover N` in `recovery`, as its hint does in text mode.
- `lepic serve` lists no `cancel` in the `actions` of a finalized send whose push the node did
  not refuse, nor of a send to the wallet itself waiting on such a push, and `TransactionDetails`
  gains `needs_spend_back` for both. The cancel of such a finalized send, or of either entry of
  such a send to self, answers 409 `use_recover`.
- A node that says it does not take transactions yet gets no push: finalize answers
  `NotPosted` with `NodeError::NotReady`, and posting it again pushes it. A push is recorded before
  it goes out, so a stop in between reads as a push with no answer and the stem window holds a
  cancel.
- Support reports log each push with the class of the node's answer, each chain verdict and
  each state change of a payment, with `tx_id` (`docs/logging.md`).

### Changed (breaking)

- `ContactBook::in_person_finalize` refuses an answer when another stored one has the same check
  code (`InPersonRefusal::SameCode`), checked in the store write that finalizes; the FFI kind is
  `InPersonSameCode` (138), the CLI code `same_check_code`. `in_person_finalize_numbered`
  finalizes an answer picked by its number, as `lepic serve` does. `Wallet::finalize_decoded` and
  `finalize_invoice_decoded` take a `FinalizeCarried` that runs in that write.
- `InputsReorged` of a finalize has `needs_spend_back`, and `SendError::CancelledOnRelay` and
  `Interrupted` have `signed`: the CLI's `recovery` names `tx recover` where a cancel is refused.
- `Event::ReplyUndelivered` is gone. The delivery of a received Epicbox payment now reads `failed`
  when its reply was given up and `sent` once a repeated request was answered, with a
  `DeliveryChanged` event for each.
- A contact payment cancelled because its slate file could not be written is
  `ContactError::NotWritten` (FFI `TransportFailed`), no longer an error that says it is stored.
- The wallet no longer sends or posts an outgoing payment again by itself. A refresh pushes
  nothing: a finalized payment the node did not take, and a posted one the node dropped, keep their
  coins locked and are posted again only by `repost_transaction`, `lepic tx post` or
  `POST /payments/{id}/post`. The contact outbox does not post an undelivered send or signed
  invoice answer later; it is marked stuck at once, and `contact_outbox_resend`,
  `lepic contact send-slate`, `lepic epic1 post-next` or `POST /payments/{id}/deliver` sends it
  again. A spend back the node did not answer is posted again by another recover. Answers to
  incoming payments, notices, cancels and pairing mail are still sent again. `lepic serve` still
  posts an incoming invoice or checkout payment again after its refresh. Payments stored by earlier
  versions follow the same rule; the store schema is unchanged.
- Removed with it: `next_attempt_height` of the FFI's `NodePostView` and of `post` in the wallet
  API, and `next_attempt_at` in the output of `lepic tx send`. `NodePostAnswer` has a new variant
  `Dropped`: the node no longer holds a transaction it took.
- `POST /payments/{id}/deliver` also sends a payment to a contact again, and the signed answer to
  a contact's invoice.
- Finalizing the same answer again never posts: only the call that signs the payment does, once. A
  relay's or a contact's second copy of the answer returns the stored result, also past the cutoff.
- `Wallet::post` needs a readable tip from the node before it pushes, also for a payment without a
  cutoff.
- `contact_post_slate` returns whether a mailbox confirmed the payment, and calling it again for a
  payment no mailbox confirmed replaces the waiting message. `lepic contact send-slate` and
  `lepic contact pay-invoice` end with exit code 15 when no mailbox confirmed it; the first reports
  `not_delivered`, the second `delivered: false`, both with the `reason`.
- `lepic contact open-sealed` reports `posted` when the answer it finalized was posted, and
  `finalized` when it was not.
- `lepic tx finalize` and `lepic in-person finalize` report `posted`: false unless the node is
  known to have the payment.
- `FinalizedTx::posted` is false when the same answer comes again for a payment the node dropped.
- `Finalized` carries the `state` the transaction ended in, and the FFI's `TransactionDetails` the
  `post_cutoff_height`: the height from which the wallet does not post the payment any more.
- The FFI has `epic1_post_next` again: it posts a stored epic1 payment to the next route once.
- A payment of an invoice this wallet signed is no longer cancelled: the issuer may still post it.
  `Wallet::cancel` returns `NeedsSpendBack` (FFI `NeedsSpendBack`, CLI exit code 7 with a hint
  naming `tx recover`, serve `use_recover`), and `Wallet::recover` ends it by spending its inputs
  back. An issued invoice and an unsigned payment are cancelled as before.
  Once a recovery is stored, even one that fails, the wallet no longer offers the payment: its
  outbox posts end, and `Wallet::resend` (`NotResendable`), the contact resend
  (`UnknownTransaction`) and `in_person_post` (`Ended`) refuse it.
- FFI: `cancel_transaction` returns `CancelOutcome` and `recover_transaction` returns
  `RecoverResult` with a `RecoverOutcome`. `ScanResult` gains `report`, `WalletSummary` gains
  `skipped_payments`, and `NodePostView` gains `answer`, the class of the node's last answer.
  `TransactionDetails` gains `needs_spend_back`: whether `cancel_transaction` refuses it with
  `NeedsSpendBack`, so the app can say before the tap that only a recovery, at a fee, ends it.
  `CancelledReason` gains `SpentElsewhere`, at the end.
  `MockChain` gains `mine`, `refuse_next_push`, `refuse_pushes`, `spend_output`,
  `set_node_behind`, `set_node_pools`, `expect_invalid_pushes` (a test of a node refusal
  does not abort when the mock is dropped) and `set_kernel_lookups_failing` (every kernel
  lookup fails while on, so a refresh leaves payments for the next one).
- `lepic_wallet`: `Wallet::cancel`, `recover` and `cancel_with_relay` return their outcomes
  (above). The cancel of a posted send fails with `WalletError::NeedsSpendBack`, not a
  `Transition` error. `WalletError::PartnerPosted` is removed: the cancel of the incoming entry
  of a pushed send to the wallet itself fails with `NeedsSpendBack` (above), and the FFI maps
  it to `NeedsSpendBack` in place of `InvalidArgument`. `FinalizeError::NotPosted` and
  `InvoiceError::NotPosted` gain `needs_spend_back`. `NodeError` has a new variant,
  `NotReady`, and `RpcTransport::node_label` returns `Cow<'_, str>`.
- CLI: `tx cancel` has `outcome` in JSON (`cancelled`, `already_cancelled`,
  `spent_elsewhere`). `tx recover` has `outcome` (`recovering` or `spent_elsewhere`), and
  `recovery_tx_id` and `state` only while recovering. A recover of a send another wallet on the
  phrase spent an input of now succeeds (exit code 0); it was the `not_recoverable` error.
  `wallet scan` from height 0 has `report`.
- `lepic serve`: `POST /payments/{id}/recover` of such a send answers 200 with the payment,
  now `cancelled`, instead of 202.
- FFI: `SendOptions` and `SelfSendRequest` gain `slate_id` and `max_fee`, `Epic1Attempt` gains
  `refusal`, and `WalletError` gains `needed_fee`. A taken slate id and a fee above the maximum
  have kinds of their own (above).
- `lepic_wallet`: `PayRequest` gains `max_fee` and `CarriedSend` gains `slate`. `send_unsent`,
  `issue_unsent_as` and `pay_decoded` take what to store in the same write as the payment, and
  `send_to_self_as` takes a highest fee. New errors are `SendError::Interrupted`,
  `InvoiceError::FeeAboveMaximum` and `InvoiceError::Carried`.

### Fixed

- An in-person answer whose file could not be written after the payment names `lepic in-person
  answer`, which gives it again, also when the code names no mailbox and for a received payment.
- `GET /payments/{id}/handoff` answers 409 `no_handoff` when the answer of a paid invoice cannot be
  sealed again because its contact is no longer paired; it answered 404 as for an unknown payment.
- `EpicWallet::pay_invoice_file` checks that it can write the response file before it pays; when it
  cannot, nothing is stored or locked.
- CLI, serve and FFI errors raised after a payment was stored carry its transaction id, and the
  CLI's `recovery` lists the commands that finish or end it. This covers a finalize that failed on
  an answer over HTTP or Tor, Ctrl-C, and a `lepic serve` that did not answer.
- `lepic serve` hands out the answer of an invoice it signed just before it stopped.
- A payment sent while a contact's new keys are checked gets its answer: the old pairing and the
  new one fold only after it.
- `invoice pay`, `in-person pay` and `epictx open` refuse an answer file they cannot write before
  they pay.
- Declining an invoice succeeds once it is stored, also when the issuer cannot be told.
- A contact card names the wallet's legacy Epicbox address (`key@server`), not the first mailbox
  of the list, so changing the list sends no card update. Each collect sends one card update to
  each contact whose card names another address, and no more once the card names it. A contact
  takes the new host of an address whose key the pairing already proved. A wallet with no legacy
  Epicbox server names the host of its first mailbox in a new card, as before, and queues no
  address update.
- serde_json moves to 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650).
- The internet listener is dual-stack (`[::]`, IPv4 callers included), so a wallet reachable only
  over IPv6 now receives payments; a host without IPv6 still listens on `0.0.0.0`.
- Node client: a `get_outputs` answer that lists one output as spent no longer fails the whole
  read (it counts as missing); a dialed (tor) connection is bounded by the connect timeout; an
  answer that is not JSON (a proxy or captive portal page) is `NodeError::NotJson`, not
  retried; a result without the request id is refused; the standard JSON-RPC error codes are
  named; every rejection and each failed call is logged, with classes for a full pool, a
  Dandelion refusal and a chain head error; `get_pmmr_indices` refuses heights above the tip.

- Mailbox (mux/1) sessions close for good when the wallet locks or its relay changes. A claim or a
  delivery tick still under way opens no socket on the closed set, and a lock followed by an unlock,
  or a relay change, leaves one socket per slot.
- The contacts' mailbox sessions rest a mailbox that cannot be reached: 30 s after the first socket
  that did not open, doubling with each one in a row up to 1 h. The rest ends on open, unlock,
  resume or pull to refresh (`delivery_wake`, which wakes the sessions through
  `PushedSessions::wake` and `MuxSession::wake`), on every collect with the `Open` or `Pull` trigger
  (the CLI's contact collect, the first pass of `lepic serve`) or when a socket opens; the periodic
  mail check does not end it. A session on which the payments listener claims a mailbox never rests
  and keeps its backoff; a payments claim made during a rest ends it, and the session waits its
  normal backoff. On any session, payments included, a mail check no longer cuts the reconnect wait
  short after a connect that failed. One warning "epicbox mailbox unreachable, resting" starts a
  rest; later failures of the same rest log at debug. `MuxOptions::rest_unreachable` and
  `MailboxHealth::resting_until` are new.
- A spend by another wallet on the phrase that took free coins and the input of a send of this
  wallet in one block shows as one entry, its change credited once. Before, one refresh made an
  entry for the free coins and another for the send's input, and the change went to the first.
- A lost mailbox socket logs a fixed `loss` code (`connect:*`, `handshake`, `stalled`, `replaced`
  and others) with `mailbox_host`, `group`, `owner`, `up_s`, `attempt`, `retry_in_ms` and `reason`.
- A payment whose push was interrupted before the node's answer was stored can no longer be
  cancelled after a later refusal: the node may hold it, so only a spend back frees its coins.
- A payment whose finished spend back is replaced in a reorg is confirmed when it is mined after
  all, with its change. It stayed listed as cancelled before.
- Paying an `epic1` address returns the payment once it is stored, also when its posts cannot be
  read afterwards. It returned an error before, which read as a payment that was not made.
- A payment, request or invoice made for a contact or in person is stored together with the
  message or code that carries it. When the app was closed in between, the payment stayed with its
  coins locked, no answer went out and paying again was refused.
- A send that is stored before the wallet locks names its transaction in the error, and one that
  was handed over is returned even when the record of its delivery cannot be written.
- FFI: paying an invoice file whose answer cannot be written names the stored payment in the error.
- `lepic send` and `lepic epic1` report a stored epic1 payment with its transaction id when its
  details cannot be read, and say that a payment not posted yet goes out later and is not to be
  made again.
- A payment of an invoice that was withdrawn or has expired is answered with the withdrawal, so
  the payer's coins do not stay locked. The withdrawal is tried again when the relay is down, and
  waits once however often the payer answers.
- Paying an invoice opened from sealed text stores the payment together with its sealed answer.
  When the answer could not be sealed, the coins were locked, no answer came back and the error
  did not name the payment.
- FFI: when the answer to an HTTP or Tor send cannot be finalized, the error names the stored
  payment in `tx_id`.
- FFI: a Tor send under a used `slate_id` names the first payment, also when the free coins do not
  cover the amount a second time.
- The change of a cancelled send that was mined after all is not shown as spendable when another
  wallet on the phrase has spent it already.
- A spend back the node refuses stays open while an earlier push of it went unanswered, for at
  most 1,440 blocks: the node may hold it.
- A finished spend back that a reorg took ends as failed when the payment is mined in its place,
  also when the payment is found mined before the lost blocks of the spend back were noticed.
- When a payment is mined after a reorg took its finished spend back, the coin of that spend back
  no longer shows in the history as spent by another wallet if a later payment had selected it.
  If the chain then returns to the spend back, its coin comes back too.
- A payment a reorg dropped is noticed when the coin it spends was mined in the same block; before,
  it stayed confirmed and that coin could be spent again.
- A payment a reorg reopened holds its coins again when a scan had already counted them as
  spendable.
- A coin freed by a cancelled payment and then missing from the node's answer counts again once
  the node reports it; before, only a scan brought it back.
- A scan that is the first to see a reorg drop a confirmed payment reopens the payment and holds
  its coins, as a refresh does. Before, a new payment could take the coins until the next refresh.
- Paying an invoice again near or past its time limit fails with `AlreadyPaid`, which names the
  first payment. It said the invoice had expired, which read as an invoice that was not paid.
- CLI: `tx cancel` cancels the transaction here before it asks the relay. A refused cancel told the
  other party that a payment was off which could still be mined.
- The error for a payment the node did not confirm says that the payment is stored, that the wallet
  does not post it again by itself, how to post it again, and that it must not be paid again. It
  said that the node did not accept it, also when the node had not answered and could hold the
  payment.
- A contact payment stored and never delivered, because the wallet stopped before its first post,
  is sent by `contact_outbox_resend` or `contact_post_slate` and no longer reads as on its way.
- A payment stored with several routes and never posted goes to its first route when it is sent
  again. It skipped to the second.
- A notice that is not delivered no longer changes the delivery state of its payment.
- Recover is offered again for a payment whose spend back got no answer from the node; it posts the
  same spend back again.

## [0.6.6] - 2026-12-01

`lepic serve` can ask a payment check before it takes a payment nobody asked for, and a payer
sees the note of a refused payment. curve25519-dalek moves to 5.1.0 (RUSTSEC-2026-0620, in a
backend LEPIC does not enable). The FFI adds the declined note; the wallet store keeps schema 22.

### Added

- Payment check (ADR 0072). `lepic serve` asks a check before it takes a payment nobody asked
  for. The check answers take, or refuse with a note for the payer. No usable answer within
  10 s (an error, a timeout, a body serve cannot read, a check that is down) means take. A
  refusal is a `slate.refused` event with reason `payment_check` and cap `payment_check`. The
  payer sees the note as `declined_note` on the transaction.
- Serve settings and API fields for the check (`docs/api/openapi.json`, `docs/cli.md`), and the
  FFI fields for the note (`docs/ffi.md`).

- A payer reads the note of a refused payment on every lane that erases the send. The
  `payment.declined` event and webhook carry `declined_note`, and so does the 404
  `payment_declined` problem of `GET /payments/{id}`. The CLI's `payment_declined` error shows
  "the other wallet says: <note>" and has `declined_note` in JSON. The FFI `WalletEvent` has
  `declined_note` for `PaymentDeclined`, and `lepic_wallet::event::DeclinedPayment` has `note`.
  Over HTTP and Tor the send is kept, as for any refusal there: the CLI error ends with "the
  other wallet says: <note>", and so does the `delivery.error` of the payment serve made.

### Changed

- Over HTTP and Tor a payment the check refused is answered with a top-level JSON-RPC `error`
  (code -32001, message `slate refused: <note>`), so a stock `epic-wallet` payer prints the
  note instead of "Can't Deserialize slate". An older LEPIC payer reads it as a plain refusal.
  Every other refusal is answered as before.
- A payer that gets `wallet not ready` (the receiver is locked or its node is not ready) fails
  with `RpcError::NotReady`, shown as "the other wallet cannot take the payment
  now; try again later", not as a refusal. Over Tor it classes as `SendFailure::Broken`.

### Changed (breaking)

- `RpcError` is no longer `Copy`. Its `Declined` variant no longer prints the note in its
  message; read it with `RpcError::note()`, or `TorSendError::declined_note()`. It has a new
  variant, `NotReady`.
- `lepic_wallet::event::DeclinedPayment` is no longer `Copy` and has a `note` field.

## [0.6.5] - 2026-11-26

A block reward is no longer missed when the node asks for the next height's coinbase with the
found block's key. No change to the FFI, the CLI or the wallet store (schema 22).

### Fixed

- A block reward is no longer missed when the mining node asks for the next height's coinbase
  with the found block's key before the wallet refreshed, with the same fees. The wallet built the
  same output for the next height and checked only that block, so the reward showed only after a
  scan. Such a request now takes a new key.

## [0.6.4] - 2026-11-25

A coin freed by a send cancelled before its answer now counts when another install of the same
recovery phrase spends it. No change to the FFI, the CLI or the wallet store (schema 22).

### Fixed

- A coin freed by a send cancelled before its answer, and then spent by another install of the
  same recovery phrase, now counts in that install's spend. Before, the spend went unrecorded and
  its change showed as received from another wallet.

## [0.6.3] - 2026-11-25

A send whose inputs a chain reorganisation took now waits and goes through again instead of being
cancelled, and a payment to the wallet's own epic1 address completes again. The wallet store keeps
schema 22. The FFI gains error kind `InputsReorged` (126), `TransactionDetails::chain_replaced`
and `ExpiredReason::InputsReorged`.

### Added

- FFI error kind `InputsReorged` (126), serve API code `inputs_reorged` and the matching
  `FinalizeError` and `InvoiceError` variants: the node refused a send because a reorganisation
  took the blocks of coins it spends. The CLI exits with the `Incomplete` code and says the send
  waits. ADR 0071.
- `TransactionDetails::chain_replaced` (FFI and wallet): `InputsReplaced` for a send waiting for
  inputs a reorganisation took, `Reopened` for a transaction a refresh reopened after its block
  was replaced, `Recent` for an incoming transaction while the wallet saw a block replaced in
  the last 60 blocks. `ExpiredReason::InputsReorged` (FFI 4, serve API `expired_inputs_reorged`):
  a send whose inputs were still gone 60 blocks after a reorganisation took them.

### Fixed

- A send that spends the change of an earlier transaction is no longer cancelled when a
  reorganisation takes the block of that transaction. Its coins stay held, a refresh posts it
  again, and it goes through once the earlier transaction is mined again; no other-wallet spend
  is recorded. A send whose input is gone while the transaction that made it keeps its kernel on
  chain still ends, as before. A send of a block reward whose block was replaced waits the same
  way. A send still waiting 60 blocks later ends `expired` and its coins go back to the
  transactions that made them. The wallet store keeps schema 22.

- A payment to the wallet's own epic1 address completes again. Since 0.6.0 the sending install
  dropped its own S1 at that address, as it does for an exported send, and deleted it from the
  relay, so neither it nor a linked install of the same wallet could answer. An S1 of the
  wallet's own open payment that arrives at its epic1 address is now taken, and whichever
  install collects it first answers. Other own S1s are still refused.

## [0.6.2] - 2026-11-24

A payment to an epic1 address now carries a payment proof, and a payer can require one. A wallet
serving a mining node no longer floods the node's log, and a block reward whose block was
replaced is shown as expired instead of confirmed. The wallet store keeps schema 22.

Upgrading a pool or any wallet that receives block rewards (`lepic serve --coinbase`): after the
upgrade, run `lepic wallet scan` once. It corrects rewards whose block was replaced but which an
earlier version kept as `confirmed`. They become `expired` (`expired_orphaned`) and leave the sum
of rewards.

### Added

- A wallet that pays an epic1 address now gets a payment proof: the payee's LEPIC wallet signs it
  into its answer, with no setting, and the payer keeps it with the payment if it holds. It shows
  that the address's owner took the amount in the transaction whose kernel it names. It names no
  payer. A missing or bad proof does not stop the payment unless proof was required. The format
  is `docs/protocols/epic1-receipt.md`.
- `lepic proof export TX_ID [--out PATH] [--force]` writes a payment proof as JSON, and
  `lepic proof verify FILE|- [--on-chain] [--node URL]` checks one with no wallet, and with
  `--on-chain` or `--node` looks its kernel up on the chain.
- `--require-proof` on `lepic epic1 pay` and `lepic tx send --to` an epic1 address, and the
  setting `epic1_require_proof` (`LEPIC_EPIC1_REQUIRE_PROOF`, off by default) for every such
  payment: without a proof that holds, the payer cancels the payment unfinalized and unlocks its
  inputs. Only the payee's genuine answer cancels it: an answer whose signature or slate fields
  do not hold is dropped, and the payment keeps waiting.
- `POST /api/v1/payments` takes `require_proof`, and `GET /api/v1/payments/{id}/proof` returns a
  payment's proof, or 409 `no_payment_proof`.
- `ExpiredReason::Orphaned` (serve API `state_reason` `expired_orphaned`): a block reward whose
  block a reorganisation replaced. The FFI reports it as `ExpiredReason::Orphaned`.

### Breaking changes

FFI:

- `epic1_pay` takes a new argument, `require_proof` (a bool, after `relay_mode`). Every caller
  passes it; `false` pays as before. New calls: `epic1_proof(tx_id)` and
  `epic1_proof_verify(proof, on_chain)`, with the type `PaymentProofCheck`.

### Fixed

- A wallet serving a mining node (`lepic serve --coinbase`) no longer fills the node's log with
  `Output … Not found`. A refresh checks coinbase candidates against the block at their height
  instead of asking for each by commitment, and never asks about a height above the tip. A
  candidate its block did not hold is deleted once the tip is 10 blocks past it, not 50.
- A block reward whose block a reorganisation replaced leaves `confirmed`: a refresh within 1,440
  blocks, or any scan, marks the payment `expired` (`expired_orphaned`), raises
  `payment.state_changed`, and keeps its output `unconfirmed`, out of every balance. Before, the
  payment stayed confirmed and the output was listed `spent`, so a sum of rewards counted it. A
  wallet that already shows such a reward fixes it on its next scan. If the chain holds the
  block again within 1,440 blocks, the payment is confirmed again.
- `lepic serve --public-url` takes a shop host with hyphens (`https://shop-demo.example.com`),
  and a paying wallet posts its answer to that host. Before, such a host was refused at start
  and wallets skipped it, so answers came by the mailbox only. Epicbox and mailbox hosts and
  epic1 link `http=` hosts keep the letters-and-digits rule.
- A wallet that paid an invoice the issuer finalizes itself (a shop's checkout request) reports
  it posted (`InvoicePosted`) once a refresh finds the payment in the node's pool, before the
  first block. Before, only a paired contact's notice did.

## [0.6.1] - 2026-11-22

A shop can take Epic Cash at checkout: `lepic serve` issues a checkout request per order, the
buyer's wallet opens it and pays on approval, and serve reports the request as paid. Serve can
finalize the first valid answer by itself. The guide is `docs/guides/vendor-checkout.md`.
Nothing is removed, and the wallet store keeps schema 22.

### Added

- `lepic serve` issues checkout requests: `POST /api/v1/payments` with `kind` `invoice` and `via`
  `in_person` returns a code, QR frames and an `epiccash://invoice/1/<code>` link, for a shop's
  order. The request can finalize the first valid answer by itself (`finalize: "first"`). The
  payment view and `payment.state_changed` carry a `request.state`: `open`, `paid`, `expired` or
  `refused`.
- `lepic in-person read` and `lepic in-person pay` take `--link URL` and `--domain-file PATH`. They
  show the requester's domain and whether it checked; a false claim is refused.
- Two tail records for in-person invoices: `0x81` DIRECT_ROUTE (the shop's own host, `http` or
  `tor`, as a second place for the answer) and `0xF0` REQUEST_CLAIM (the shop's domain, signed
  over the whole code). Readers before this change ignore both.
- `lepic serve --public-url URL` (repeatable, or `LEPIC_SERVE_PUBLIC_URL`): the shop's public
  addresses, written into its checkout requests as the direct route. Serve refuses a loopback or
  local-network address at startup.
- The inbox, `/api/v1/inbox`, on serve's web listener and on `tor listen`, takes an answer to an
  open code and answers `200`, `422 refused` with a reason, or `503 not_ready` in the same
  request.
- Serve's checkout requests share one reply slot per account, watched while any is open.
- An answer to an invoice counts only when the node holds its inputs as unspent outputs.
- FFI: `in_person_link_parse`, `in_person_request_verify`, `EpicWallet::in_person_invoice_with`;
  `InPersonRead` carries the claim and the direct routes, and a post reports each route.

### Changed

- The invoice rule (ADR 0068): an invoice pushed through a mailbox needs a paired, verified
  contact the payer allowed; an invoice the payer opens (scan, file or invoice link) needs no
  pairing and is paid only on approval; no invoice goes to an address. ADR 0063 §8 is amended.
- RFC 0003: an in-person answer can be finalized by serve when the request asked for it. Before,
  nothing finalized by itself.
- An invoice link needs a checked domain, and a false domain claim is refused.
- An answer to a cancelled checkout request is refused with the reason `cancelled` and counts
  in `answers_refused`. Before, it was dropped without a count.
- Issuing an in-person request again for the same slate id with a different kind, account, amount
  or message is refused (serve: 409 `idempotency_mismatch`). Before, the first code came back.
- A posted transaction with no local cutoff records the node's tip as its post height, not the
  height of the last refresh.
- Serve: a payment received at the account's epic1 address reads `via` `link`, as on the payer's
  side. Before, it read `file`. An epic1 payer has no address, so `counterparty` is absent there and
  `our_address` names the epic1 address.

### Fixed

- Serve: a TLS client that stopped reading kept its answer and its connection slot for good once
  the connection reached its age limit. The drain now gets the age limit once more, then the
  connection is dropped.
- A listener answering a payment checked the open-receipt caps and received outside the turn other
  receives take, so two receives could both take the last free place. Both now run in that turn.
- A declined send left its slates behind, so a retry under the same slate id failed with a raw
  duplicate error. The slates are deleted with the send, and the id is refused as taken
  (`SlateIdTaken`) while the decline is recorded. A decline for a self-send, or for a send under an
  open recovery, records nothing and raises no event.
- FFI: an offline session refuses sends and resends over HTTP and Tor with `Offline` before anything
  is stored or locked. Before, a resend to an `https` peer connected out.

## [0.6.0] - 2026-11-20

Payments between LEPIC wallets, contacts and pairing now go through a list of Epicmail mailboxes
with pushed mail (`mux/1`). The epic1 address changes format, and several older paths are gone.
Read "Breaking changes" before you upgrade a service.

### Breaking changes

CLI:

- Commands removed: `tx release`, `invoice decline`, `invoice pay SLATE_ID` (parked invoices),
  `peer pins`, `peer forget`, `epicbox peer`, `contact plain`, `contact request`,
  `contact requests`, `contact request-accept`, `contact request-dismiss`,
  `contact request-cancel`, `epic1 new-address`, `epic1 issue-here`, `epic1 addresses`,
  `epic1 links`, `epic1 retire` and `epic1 post-answer`.
- Flags removed: `--legacy` (`tx send`, `tx resend`), `--hosts-ok` (`epic1 pay`,
  `epic1 post-next`), `--relay-ok` (`in-person post`), `--epicbox-off` (`contact`, `in-person`,
  `epic1`), and `--index`, `--printed` and `--epicbox` (`epic1 address`, `epic1 link`).
- `invoice pay` and `contact open-sealed --amount` ask before they pay. Without a terminal, and in
  the shell, they pay only with the new `--yes`; scripts add it.
- `tx cancel` refuses a posted send with exit code 7 and points at `tx recover`.
- `invoice issue --to ADDRESS` exits 2: an invoice goes as a file or to a paired contact.
- Output keys removed: `dialect` (send and resend reports), `retry_after_s` (error JSON),
  `parked` and `bounced` (drain and listen reports), `native_slates` and `sent_requests`
  (`contact list`), `epic1_index` (`tx show`, `tx list`), and the Release row of `tx show`.
- `native_direct` and `LEPIC_NATIVE_DIRECT` have no effect; the CLI prints a note when they are
  set.

Wallet API (`lepic serve`):

- Routes removed (they answer 404): `GET /pair-requests`, `POST /pair-requests/{id}/accept`,
  `DELETE /pair-requests/{id}`, `GET /peers`, `DELETE /peers/{origin}`, `GET /links`,
  `POST /links/{id}/retire`, `POST /addresses`, `PATCH /wallet` and
  `POST /payments/{id}/finalize`.
- Body fields refused with 400 `invalid_body`: `legacy` (`POST /payments`,
  `POST /payments/estimate`), `relay_ok` (`POST /payments`, `/payments/{id}/deliver`,
  `POST /open`), and `id`, `kind`, `relays` and `address_index` (`POST /links`).
  `POST /contacts` loses the method `request` and the field `address`.
- `POST /links` stores nothing and answers 200 with the link's `text`, `account`, `amount` and
  `message`.
- Fields removed: `issues_addresses` (wallet), `index` and `issued_at` (address), `link_id`
  (payment, payment list filter and webhook payloads), `cancellable_from_height` (payment), the
  contact `features` object and the inspection's `peer` object.
- Error codes removed: `epicbox_off`, `epic1_payment_pending`, `invite_dismissed`,
  `native_exchange_failed`, `not_releasable`, `own_relay_local`, `pairing_words_unavailable`,
  `peer_not_proven`, `peer_probe_failed`, `pin_changed`, `pinned_no_advert`,
  `printed_links_full`, `relay_not_confirmed` and `this_computer`.
- Event `pair_request.received` removed.
- `POST /payments/{id}/cancel` on a posted send answers 409 `use_recover` and changes nothing.
- A failed push to the node raises `payment.post_failed` in place of a `payment.state_changed`.
- An expired payment carries `state_reason` `expired_no_answer`, `expired_not_mined` or
  `expired_rejected_by_node`. See the crediting table in `docs/api/README.md`.
- A contact invoice needs a verified contact (409 `contact_not_verified`); an invoice to an
  address answers 400 `invoice_to_address`.
- An unasked payment past the receipt cap answers `receipts_full`.

FFI (`lepic-flutter`):

- Functions removed: `contact_plain_fallback`, `contacts_collect`, `contacts_outbox_deliver`,
  `epic1_issue_here`, `epic1_issuing`, `epic1_link_retire`, `epic1_links`, `epic1_post_answer`,
  `epic1_post_next`, `forget_peer_pin`, `forget_peers`, `native_direct`, `native_direct_in_use`,
  `notice_apply_forwarded`, `pairing_request_dismiss`, `pairing_request_send`,
  `pairing_requests`, `peer_compat`, `peer_feature_result`, `peer_pins`, `release_transaction`,
  `resend_http_dialect`, `resend_tor_dialect`, `sealed_answer_to_marker`, `send_http_dialect`,
  `send_tor_dialect` and `set_native_direct`.
- Error kinds removed (codes no longer produced): `NotReleasable` (28), `EpicboxOff` (57),
  `PairingWordsUnavailable` (65), `PeerNotProven` (83), `InviteDismissed` (86),
  `RelayNotConfirmed` (94), `PinnedNoAdvert` (97), `PinChanged` (98), `PeerProbeFailed` (99),
  `NativeExchangeFailed` (100), `ThisComputer` (101), `PrintedLinksFull` (105),
  `OwnRelayLocal` (107) and `Epic1PaymentPending` (114).
- `ContactRelayMode::EpicboxOff` removed.
- The host starts contact delivery with `set_delivery(mode)` after every open; a lock ends it.
  `EpicboxTuning` has a new required field `collect_every_s`.
- `epic1_address` returns an `Epic1Link`; `epic1_link_make` takes the amount and message only;
  `epic1_link_read` takes no relay mode; `epic1_answers` takes no relays or relay mode;
  `epic1_pay` takes `mailboxes` before `relay_mode` and no `hosts_ok`; `in_person_post` takes no
  `relay_ok`; `contact_post_slate` returns nothing.
- `TransactionDetails` loses `releasable_from` and `releasable`.
- `DamagedDatabase` no longer rebuilds on the next open; the app calls `start_over`.
- `OpenReceipts` means the receipt cap is full.
- The default `send_ttl_blocks` is 10,080.

Wire formats:

- The epic1 address is version `01` with a seal key and a delivery key: 117 characters on
  mainnet, 118 on floonet. Older addresses are refused, and so is mixed case.
- An account has one epic1 address. An epic1 link is a request link: that address, an amount, a
  message and at most three `http` or `tor` entries. An `epicbox` entry is neither written nor
  read.
- Tag `09` of a sealed payment is a reply route. Payments from 0.5.0 still waiting are not
  answered where their payer watches.
- An epic1 payment that asks for a payment proof is refused.
- Slates sent over Epicbox or written to a file or paste carry no `lepic` marker.
- No notices, invoices or sealed slates go to a classic Epicbox address; ones that arrive are
  dropped.
- A new slate to a paired contact goes as V3 JSON in a type `01` envelope; native slates are
  still read.
- Pair requests to an address are acknowledged and dropped.
- A listener's `check_version` has no `lepic` key, `GET /api/v1/inbox` answers 405, and
  `POST /api/v1/inbox` opens only envelopes sealed to the wallet's epic1 addresses.
- A send to an `http(s)` or onion listener is a V2 or V3 slate.

Stored formats:

- The store moves from schema 17 to 22. A 0.5.0 build refuses the upgraded wallet.
- epic1 addresses and links made by 0.5.x are not readable by 0.6.0: the format gained a version
  byte. 0.6.0 refuses them with a message that points to the Epicbox address (the one with an @)
  or to an address or link from an updated wallet. Payments made by 0.5.0 are not carried over.
- Pinned peer keys, peer records and stored pair requests stay in the file, unread.
- An epic1 address or link of 0.5.x now fails with its own error: CLI exit code 16
  `earlier_address`, serve problem code `earlier_epic1_address` (400), FFI
  `WalletErrorKind::EarlierEpic1Address` (125). A refusal from a mailbox also names it: the
  serve problem, the CLI JSON error and the FFI `WalletError.mailbox` carry `host[:port]`.
- A damaged wallet database is set aside and kept; nothing replaces it unasked.

### Added

- The Windows CLI build (`x86_64-pc-windows-msvc`) is supported and built in CI. `lepic serve`
  is Unix only; the rest of the CLI runs on Windows.
- Mailbox list: `lepic mailbox list|add|remove|probe` and `GET /mailboxes`, `POST /mailboxes`,
  `DELETE /mailboxes/{host}`, `POST /mailboxes/probe`. The list holds at most 16 mailboxes
  (`left_out` counts the rest). The FFI adds `mailbox_list`, `mailbox_set`, `mailbox_add`,
  `mailbox_remove` and `mailbox_probe`.
- Pushed mail over `mux/1`: the binding and `lepic serve` hold a socket per mailbox and read
  epic1, contact and pairing mail as it arrives. `GET /status` shows each push session. The
  attach is signed over the mailbox host; a mailbox that answers `wrong_host` gets the old form.
- Mailbox picker: a payment goes to at most the 3 healthiest mailboxes, and an answer to the
  mailbox the payment was read from plus 2 others.
- `--mailbox HOST` on `epic1 pay` and `tx send --to`, and `mailboxes` on `POST /payments`.
- `lepic tx send --to` takes an epic1 address or link.
- `lepic tx recover TX_ID` and `POST /payments/{id}/recover` spend a stuck send's inputs back to
  the wallet (FFI `recover_transaction`).
- `lepic wallet consolidate` and `POST /outputs/consolidate` merge small outputs.
- `lepic wallet backup DIR` copies the wallet to a new folder. It runs next to `lepic serve` and
  takes no lock it has to wait for.
- `lepic wallet start-over` makes a new database from the vault and the password when the
  database was set aside as damaged (FFI `start_over`, `start_over_with_pin`).
- `--update` on `wallet info`, `tx list` and `tx show` runs the update scan first.
- `--connection-mode` (`all`, `tor-only`, `offline`), also `connection_mode` and
  `LEPIC_CONNECTION_MODE`. `tor-only` never falls back to clearnet. `offline` also refuses
  `epicbox listen` and `tor listen`.
- Settings: `http_direct`, `local_mailbox`, `relay_sockets`, `send_ttl_blocks`,
  `final_confirmations`, `max_open_receipts` (default 100) and `max_open_receipts_per_sender`
  (default 10).
- `lepic serve` webhooks (Standard Webhooks): `webhook_url`, `webhook_secret_file`,
  `webhook_types`, `webhook_allow_private`, `GET /webhook` and `POST /webhook/resume`.
- `POST /sync/boost` and `DELETE /sync/boost/{id}` poll faster for a while (FFI `boost`,
  `end_boost`, `poll_interval`).
- Events `payment.delivery_changed`, `payment.post_failed`, `payment.recovery_changed` and
  `payment.confirmations_reached`.
- A payment shows `final` once it has `final_confirmations` confirmations (default 6), and
  `post`, the record of its pushes to the node.
- `GET /status` shows the node tip, open payments by state and the oldest waiting ones.
- `lepic tx cancel` asks the Epicbox relay to cancel the transaction first; `--local-only`
  skips that. FFI `relay_cancel_transaction`.
- The wallet pushes a finalized transaction to the node again until it is mined or its cutoff
  passes.
- `POST /payments` with an `id` finishes the payment after the caller leaves; a repeat answers
  409 `in_progress` or the finished payment.
- The event `payment.declined`: a send its receiver declined unanswered. `GET /payments/{id}`
  then answers 404 `payment_declined` with `declined_at`. In the CLI, `tx show --slate-id` and a
  `tx send --slate-id` that reuses the id fail with exit 6 and `code` `payment_declined` and
  `declined_at` in the JSON error. A repeat `POST /payments` of such a send answers the same 404.
- New API codes: `busy`, `cancelled_on_relay`, `damaged_database_kept`, `in_progress`,
  `interrupted`, `invoice_to_address`, `last_mailbox`, `mailbox_invalid`, `mailbox_list_full`,
  `mailbox_not_public`, `mailbox_test_failed`, `no_more_routes`, `no_shared_mailbox`,
  `not_recoverable`, `payment_declined`, `receipts_full`, `recovery_open`, `slate_too_large`,
  `tor_expected`, `use_recover` and `via_mismatch`.
- New CLI exit codes: 13 `slate_too_large`, 14 `no_shared_mailbox`, 15 `not_delivered`.
- New FFI error kinds: `CancelledOnRelay` (115), `RecoveryOpen` (116), `NotRecoverable` (117),
  `SlateTooLarge` (118), `NoSharedMailbox` (119), `MailboxInvalid` (120),
  `MailboxNotPublic` (121), `MailboxListFull` (122), `LastMailbox` (123), `DamagedKept` (124).
- FFI: `drop_node_connections`, `drain_epicbox_listings`, `start_listener_via`,
  `epicbox_sessions`, `watch_epicbox_sessions`, `delivery_wake`, `ContactView.peer_caps` and
  `ContactView.awaiting`.
- Shell: it creates or restores a wallet in an empty data directory, checks the node's tip
  before it opens, and draws in 24-bit colour (`LEPIC_THEME`, `LEPIC_MOTION`).
- `--ttl-blocks` on `invoice issue` and `contact invoice`; `--message` on `contact invoice`.
- `lepic serve --metrics` answers `GET /api/v1/metrics` in Prometheus text format to a client
  of role `read` or above; without the flag the path answers 404. It reports balance by state,
  wallet and node height, refresh failures, open payments by state, payments whose delivery is
  stuck, uncertain or failed, queued deliveries, per-mailbox failures and last success, and
  counters of payments created and create errors by category. Prometheus scrapes it over
  `--owner-tls`.
- FFI: `WalletEventKind::PaymentRefused` reports a new payment refused at an open receipt cap,
  with its `slate_id`, `transport`, `sender` and `receipt_cap` (`PerSender` or `Total`).
  `TransactionDetails.unanswered_at_ms` gives when a send over stock Epicbox was marked
  unanswered, and its `delivery` reads `Uncertain` from then.

### Changed

- A send's default cutoff is 10,080 blocks (7 days), was 1,440. Invoices keep 1,440.
- Floonet (`--network floonet`) has its own data directory `~/.lepic/floonet`, settings file
  `~/.lepic/settings-floonet.toml` (written on first use), node `https://floo-node.btlabs.uk`
  and mailbox `epicbox.btlabs.uk`. A wallet opened on the other chain is refused with exit
  code 5 (`wallet_state`) and a hint that names the flag.
- A send its receiver declines never happened: its inputs are freed and the entry deleted, with
  no cancel action and no notice.
- A notice only marks a payment and raises an event, and only when it comes from that payment's
  counterparty. It never cancels anything. A relay's cancel report changes nothing.
- Receipt caps refuse new payments when full and never evict.
- A payment to an epic1 address is taken for any amount and message; the link's amount and
  message are for the payer. `lepic serve` shows it as `via: link` with the address as the
  counterparty `address`, and `/inspect` and `/payments/estimate` refuse a damaged address.
- A webhook or `GET /events` read with a `types` filter also gets `events.skipped`; a filter
  may hold 31 patterns, not 32. A send cancelled before any route took its slate reads
  `delivery.state: "uncertain"` with `undelivered: true` and keeps its `delivery.error`.
- A link with `http` or `tor` entries is paid on those entries only, through the configured tor
  for `tor`. `lepic serve` sends to an onion address the same way, with the tor binary of the
  settings: 400 when they name none or only a running tor, 500 `config` when the binary is
  missing.
- A post is retried until the payment's cutoff, or 7 days; after 24 hours it is marked stuck.
- A finalized send the node's pool refused every time ends `expired` after its cutoff, and its
  inputs are spendable again.
- `confirmed` means 1 confirmation; `final` is set by `final_confirmations`.
- A send over Epicbox is checked against the relay's limit of 131,071 bytes before it goes.
- The default `[epicbox] servers` are `epicbox.btlabs.uk`, `epicbox.epiccash.com`,
  `epicbox.epicnet.us` and `epicbox.stackwallet.com`, in that order.
- `lepic serve` collects every 30 seconds (was 60) and waits up to 45 seconds for open
  connections when it stops.
- A node connection tries IPv6 and IPv4 in turn (RFC 8305).
- Rust 1.100.0 is the minimum toolchain.
- Epicbox: an `Error` of kind `Busy` from a relay is a passing refusal. A send retries on the
  outbox back-off instead of ending as refused.
- FFI docs: a send its receiver declined is erased with its change and its inputs unlocked;
  `PaymentDeclined` and `receiver_declined_at_ms` no longer say to cancel it.
- Serve API: `POST /inspect` names a pairing invite (`pairing_invite`, with the inviter's claimed
  name and mailbox, `next: accept_invite`), a pairing reply and a pairing confirm. `POST /open`
  answers them 409 `nothing_to_open` and points at `POST /contacts` with method `accept`. The
  `type` and `expect` values serve never produces (`in_person_send`, `in_person_invoice`,
  `in_person_answer`, `epictx`) are gone from the document.
- A payload to a contact may be 65,535 bytes, the most one message carries. The limit was 65,536
  and an exact-size payload passed the API check and failed deeper. `data_base64` in the document
  now says `maxLength` 87380 and 65,535 bytes. Over it answers 400 `invalid_field` at
  `/data_base64`.

### Removed

- Pair requests to an address. A contact is made by invite code or an in-person or domain proof.
- Numbered epic1 addresses and stored links, with their rings, slots and expiry.
- Releasing a send the network never took; `tx recover` replaces it.
- Direct native sends to HTTP and Tor listeners, peer pins and the LEPIC marker on slates.
- Notices and invoices over classic Epicbox, with parked and bounced invoices.
- The plain fallback for a contact, the Epicbox-off relay mode and the host and relay
  confirmations of epic1 and in-person payments.

### Fixed

- A refresh no longer pushes a transaction twice while a finalize is about to push it.
- A spend made by another install on the phrase takes the height and time of its change block;
  the next refresh corrects older entries.
- A node switch no longer waits for a check of another node.
- An epic1 link in upper case, as QR codes write it, is read.
- An answer read from a `lepic.v1` code is completed from the stored slate before it is checked.
- `lepic serve`: an invoice made with `ttl_blocks` expires, and `POST /payments` pays an `epic:`
  link at its amount.
- A node's kernel whose signature does not verify is no longer taken as mined.
- A receive above the coin supply is refused.
- A slate whose id names a payment the wallet made, a send or an invoice it paid, is refused as
  a receive (exit 7, serve `invalid_slate`), so a payee cannot fake an incoming payment under it.
- A reorg that takes a `confirmed` transaction off the chain within 1,440 blocks reopens it as
  `posted`, `received` or `sent`, and logs a warning; it stayed `confirmed` before.
- A received payment its sender's TTL ended without a mined transaction is not watched on, and
  one mined later is found by `lepic wallet scan`.
- A payment and a mailbox listener posting at the same time could leave `lepic serve` stuck,
  deaf to SIGTERM; the wallet no longer takes its two locks in opposite orders.
- A `mux/1` socket queues at most 16 MiB, and one mailbox that refuses `mux/1` no longer stalls
  the others.
- Epicbox: a mailbox that attaches for the first time after `NoneReachable` raises
  `MailboxBack`, so the no-mailbox state ends when any mailbox connects.
- Serve API: a request body needs `Content-Type: application/json` (case and parameters such as
  `charset=utf-8` do not matter). Any other type answers 415 `unsupported_media_type`; a call
  without a body needs none. Before, the header was ignored.
- Serve API: a body that is not a JSON object, such as an array, answers 400 `invalid_body`.
  `POST /links` also refuses an empty body (send `{}`); its `requestBody` is now required.
- A wallet refuses the slate file of its own exported send, and its own slate once that send was
  cancelled or expired, as already received. Before, it took such a file as an incoming payment.
- Serve API: the `amount` of a self-send (a consolidation into several outputs) is the total
  of the outputs it makes, not one of them.
- Serve API: `delivery.attempts` of a classic send counts each repost, not only the first post.
- Serve API: a `message` over 256 bytes, or with a control, line-break or invisible formatting
  character, is 400 `invalid_field` at `/message` on `POST /payments`, `POST /payments/estimate`,
  `POST /payments/{id}/approve` and `POST /open`. Before, it was cut or stripped without a word.
- Serve API: a webhook event that is not about a payment carries its object, as `GET /events`
  gives it, where it carried `{}`. A contact's `verify_words` and `pairing` are left out.
- A setting the CLI refuses names what it takes, or the combination it breaks. A key nothing
  sets, such as `node_url` with no node, reads as not set and names its variable.
- Serve API: the errors kept for sends whose first delivery failed are capped at 256, the oldest dropped, so they no longer build up for payments that end without a delivery.
- Serve API: `POST /payments/{id}/deliver` runs the tor binary the settings name (`epicbox_tor_binary`), as a send does, so a resend to an onion address no longer stops for want of one.
- Serve API: a payment path that is no UUID answers 404 without `payment_id`, which the problem
  document types as a UUID.
- Serve API: `POST /payments/estimate` documents the 404 it answers for an unknown `account`, the
  same as `POST /payments`.
- Sends no longer derive the key of every unspent output again while they hold the wallet store.
  Each output is checked once while the wallet is unlocked, so parallel payment creates on a
  wallet with many outputs no longer stall `lepic serve` and its reads.
- A connection over `api.max_connections` on the serve socket or the owner TLS listener is
  answered 503 `busy` with `Retry-After` instead of being reset, up to as many again; past those
  it is closed unanswered.
- A CLI command that `lepic serve` runs and answers 503 `busy` exits with code 12
  (`interrupted`), not as an internal error.
- A payment refused at an open receipt cap (10 from one sender key, 100 in all by default) is no
  longer dropped without a word. The receiver logs it and raises the new `slate.refused` event
  with reason `receipts_full` and the `cap` that was full; an HTTP or Tor sender gets
  `too many open receipts, retry later` instead of `wallet not ready`.
- A send over stock Epicbox with no answer after a day is marked once: the refresh raises
  `payment.delivery_changed` as `uncertain`, and the payment's `delivery` reads `uncertain` and
  `stuck` with an error that says the receiver may be offline or at its cap. The send stays
  `sent`, and a later answer still completes it. Such a receiver cannot report a refusal.
- The compatibility docs no longer say the Epicbox inbox cancels a receipt to make room; nothing
  is cancelled at the caps.

## [0.5.0] - 2026-11-11

### Added

- `lepic` with no command, at a terminal, opens an interactive shell (also `lepic shell`): the
  wallet opens once, each line runs a command on it, a status rule shows the balance and height,
  Tab completes commands, `tx send` asks before it sends and refuses a send that would cost more
  than it showed, Ctrl+C cancels the current step, and the wallet locks after
  `shell_idle_lock_minutes` idle (default 15). The shell draws in colour; `NO_COLOR` turns it
  off. Without a terminal, `lepic` prints the usage as before.
- QR codes in the terminal: the shell draws one under each address or link to hand on (`wallet
  address`, `epic1 address`, `epic1 new-address`, `epic1 link`, `tor address`, `contact invite`,
  a by-hand `contact accept` and a confirm link from `contact enter`), and `--qr` on those
  commands draws it outside the shell. Never with `--output json` or when standard output is not
  a terminal.
  An epic1 code in colour carries the epic1 mark in amber in its middle, at error correction
  level H.
- The shell's welcome card draws the lepic wordmark from the LEPIC branding pack: the l as a bar
  in Phosphor green and `epic` in the terminal's text colour, or the one-line `▌epic` mark where
  the window is narrow.
- An epic1 payment in the shell (`epic1 pay`, `tx send --to-contact`) ends with a short seal
  animation while the send runs. It never delays the send; any key or Ctrl+C skips it, and it is
  off without colour, without a terminal, with `--output json`, on `TERM=dumb` and in narrow
  windows.
- `SendRequest` takes a maximum fee, and the wallet refuses a send whose fee is above it with
  `FeeAboveMaximum` (the binding maps it to `InvalidArgument`). The shell's reviewed `tx send`
  passes the fee it showed, so the check and the send are one step.
- On Windows the shell ends cleanly on console close, logoff, shutdown and Ctrl+Break, and its
  history file is owner-only (ACL). On Unix it ends cleanly on SIGTERM.
- The caller picks the single-code limit of a `ur:epic-slate` code: `encode_ur_slate_split` and
  `encode_ur_binary_split` in `lepic-slate`, and an optional `single_code_max_len` on the FFI's
  `encode_ur_slate` and `in_person_qr_parts`. A payload of at most that many bytes (0 to 1024) is
  one code, and a longer one is split into parts. Without it nothing changes: 360 bytes for
  in-person codes and answers, one fragment for slate text. A wallet that draws its codes at level
  H with a logo passes small values to get smaller frames, and more of them. Reading is
  unchanged.

### Changed

- Payment QR codes are deflated slate text (`ur:epic-slate` version 1) only. The FFI's
  `decode_ur_slate` refuses an in-person code or answer (version 2) as `ForeignUrCode`, so a
  scanner drops that scan and keeps the others.
- A send with a TTL to a peer that takes the V2 slate (stock Epicbox, HTTP) goes out instead of
  being refused with `Unrepresentable` (409 `invalid_slate` over serve). The slate carries no TTL;
  the wallet keeps the height as the send's local cutoff, refuses to finalize or post the send
  past it, and a refresh at the cutoff expires it if unanswered and frees its inputs. This holds
  for `tx send --ttl-blocks`, `POST /api/v1/payments` `ttl_blocks` and `SendRequest::ttl_blocks`;
  the app's sends already keep their TTL as a local cutoff. Formats that carry a TTL keep it in
  the slate. A send stored with a slate TTL and resent over a V2-only transport is still refused.
- **Breaking:** the owner API moved from `/v1` to `/api/v1`, with a new document, new objects
  and new errors. `docs/api/openapi.json` is written by hand and is the contract; `serve` builds
  its router from it and serves it at `GET /api/v1/openapi.json`. A payment is one object whatever
  its kind, with a UUID `id`; creates take a caller-chosen `id` and are safe to repeat; lists
  page with `limit` and `cursor`; errors are problem documents with `code` and `category`; an
  event log can be read as a list or streamed and resumed. The CLI's reports are no longer the
  API's schema. See ADR 0055 and [docs/api/README.md](docs/api/README.md).
- **Breaking:** clients of `serve --owner-tls` have a role, `read`, `receive` or `full`.
  `lepic api client add --role` sets it; a line in `api-clients` without a role is `read`. A call
  above the role answers 403 `role_required`, and a socket-only call over TLS answers 403
  `socket_only`. A payment created over TLS must carry an `id`.
- **Breaking:** the console and the other callers of the old owner routes use `/api/v1`.
- CLI commands run through a running serve over a private socket-only channel, `POST /cli/run`,
  as the parsed command. They print what they print on their own (ADR 0053).
- The native direct endpoint is served at `/api/v1/inbox` (`GET` describes it, `POST` takes the
  sealed envelope) instead of `/v1/peer` and `/v1/peer/slates`. The advert `protocol` is 2; a
  listener or wallet on protocol 1 is treated as having no native endpoint and the send falls
  back to `/v2/foreign`.
- Role `receive` can open the answer to an invoice this wallet issued, post it, and cancel the
  invoice while it awaits its answer. Finishing, posting or cancelling a send still needs `full`.
- `invoice issue` and `contact invoice` take `--slate-id`.
- `api client list` and `api client add` print each client's role.

### Removed

- The `/v1` owner routes (`/v1/status`, `/v1/wallet`, `/v1/transactions`, and the rest) and
  `GET /v1/openapi.json`, without a compatibility layer. The generated `utoipa` document is gone.
- Pairing by card and by spoken pairing words: `contact show-card`, `contact scan-card`,
  `contact invite --pairing-words`, the words form of `contact enter`, the owner API routes
  `/v1/contacts/card` and `/v1/contacts/cards/scan`, and the matching library and binding
  functions (`pairing_show_card`, `pairing_scan_card`, `pairing_find_words`, `FoundInvite`,
  `PairingCard`, the `offer_words` and meeting-relay arguments of `pairing_invite`).
  Pairing by invite, reply and confirm link and the four SAS words stay.
- The pairing-words primitive in `lepic-contact` (`PairingWords`, `WordsKey`, `WordsError`),
  `ContactError::Words`, the `pair_words` fuzz target and `testdata/vectors/pairing/words.json`.
  The binding's error kinds 65, 71 and 72 keep their numbers; 72 is no longer produced.
- `epic1 pay --proof`, the `proof` field of the owner API's `epic1/pay` body and the `proof`
  parameter of the binding's `epic1Pay`. Payment proofs a stock wallet puts in a slate are still
  kept.

### Fixed

- A connect to an onion is tried again after a wait when tor answers that the onion is not found
  yet or an introduction or rendezvous failed, within twice the connect timeout, as the first
  circuit to a fresh onion can fail while its descriptor spreads. Each retry is logged.
- An Epicbox address a chat app made into a link (`https://<address>@<relay>/`) is read as the
  Epicbox address, not as a wallet URL: `inspect`, `tx send --to`, a resend (which no longer allows
  plain HTTP for it) and the old wallet's history import. A wallet URL with a port, a path or no
  address in its user part is unchanged.

- Pair requests: a second request from the same wallet in the same second was dropped; the newer
  one now replaces the one kept. A request from a contact this wallet is still paired with was
  dropped too; it now ends that pairing as unpaired (`ContactUnpaired`) and is kept, when the
  contact was heard from and the pairing is older than the request. An answer its sender never
  confirmed no longer blocks a new request from that sender until it expires. A dropped request
  is logged at info with a `reason`.
- A new pair request from a contact ends the old pairing even when the contact's clock is behind
  the wallet's. An invite-link pairing is ended so too when the wallet held an earlier request
  from that contact.
- API creates (payment send, invoice, address, link) answer 200 with the same object when
  repeated after serve stopped between making the object and recording its `id`.
- Links issued by the CLI list with their text at `GET /api/v1/links`.
- An expired invoice opened again answers 422 `payment_expired` and is not held.
- A refused `PATCH /api/v1/profile` changes nothing; the name was checked after the flags were
  applied.
- A contact's API invite link, label and refused relay are removed with the contact however it
  is removed, not only by the API's delete.
- `tx send --json` and `tx resend --json` report the listener's `/api/v1/inbox` as the
  `destination` of a native send instead of its `/v2/foreign` URL.

## [0.4.0] - 2026-11-10

### Fixed

- A native `lepic.v1` proposal was refused with `FeeBelowMinimum` when the sender spent several
  inputs. It carries no inputs, so the legacy check priced it at five base fees. A V2 or V3 S1 or
  S2 without inputs now needs one base fee at least; the sender's finalize and the node enforce
  the real minimum. Slates with an input are checked as before.
- `lepic-console`: the API reference works. The console's own styles reached into it and
  clipped its examples and buttons, it scrolled away from its sidebar, and a reload or Back
  inside it landed on the overview. The reference now names serve's socket as the server; the
  console's proxy, which passes read routes only, is no longer offered as one.

### Changed

- `lepic-console` has a new page. The overview opens with one sentence on the wallet's state,
  the balance and a checklist of the services; payments, outputs and events are lists in plain
  words with amounts without trailing zeros and times as "3 minutes ago". The routine balance
  event is hidden unless asked for, repeated events fold into one row, and a payment's raw
  fields sit under "Technical details". Dark by default, with a light theme and a phone layout.
- The legacy formats have crates of their own (ADR 0052). `lepic-foreign` is renamed
  `lepic-legacy-rpc`; the V2 and V3 JSON codecs move from `lepic-slate`'s `codec::legacy` to
  the new `lepic-legacy-slate`, with the slate marker codecs from `lepic-transport::marker`,
  which re-exports them. `lepic-transport` and `lepic-methods` gain a default `legacy` feature;
  without it they build with no legacy crate and the default codecs decode nothing, which
  `cargo xtask no-legacy` checks, also as a step of `cargo xtask check`. The OpenAPI document
  lists `/v2/foreign` under a `legacy` tag. Codec ids, transport ids, paths and method names do
  not change.
- `lepic serve` answers the wallet API, HTTP/1.1 on its socket (ADR 0050): status, events as
  server-sent events, wallet info, address, outputs and password, node status, transactions,
  Epicbox sends, and slate receive and finalize. Bodies are the commands' JSON reports, errors
  RFC 9457 problem details. `docs/api/openapi.json` describes it, with the payment endpoint.
  `lepic --service`, its line protocol and the `service_unavailable` error kind are removed;
  `GET /v1/status` replaces `lepic --service serve status`.
- The wallet's onion has a key of its own, the namespace key `lepic-wallet onion key v1`, and is
  no longer the payment-proof address in onion form (ADR 0044). Updated installs show a new
  onion; a restore from the phrase gives the same one. Epicbox and payment-proof addresses do
  not change. A payment proof asked for over the onion names the onion's key and is signed with
  it; `ReceiveRequest` takes the key as `proof_key` (`ProofKey::Payments` by default), and a
  proof for the other key's address is refused with `ForeignProofAddress`.
- The FFI's `start_http_listener` takes a `coinbase` flag; pass `false` to keep the old
  behaviour.
- The FFI reports the slate format of every call that sends or answers a slate: `format`
  (`SlateWire`) on `ReceivedSlate`, `SentTx`, `PaidInvoice`, `PaidInvoiceSlate`, `SealedAnswer`,
  `InPersonCode`, `InPersonReply`, `Epic1Paid`, `HttpSentTx` and `HttpResentTx`. `resend_epicbox`,
  `contact_post_slate`, `contact_outbox_resend`, `in_person_post` and `epic1_post_answer` return
  the `SlateWire` instead of nothing; so do `Wallet::resend`, `ContactBook::direct_resend`,
  `contact_post_slate` and `contact_outbox_resend` in the engine, and `contact_pay_invoice`
  returns the format with the paid invoice. `in_person_send` takes `ttl_blocks`, as
  `in_person_invoice` does.
- A wallet database written by a newer version is refused with the new error kind
  `WalletTooNew` (113) instead of `Io`.
- With native slates off, an RFC 0002 slate envelope is sealed without padding and a pairing
  claims no native slates (bit 7), as before this branch (ADR 0052). Both are claimed and padded
  only while `native_direct` is on. A contact paired while it was off learns the claim at the
  next pairing or contact update.
- A native send to `localhost` or an address literal of this device is refused with
  `ThisComputer` before anything is stored, and carries `origin`. A name that only resolves to
  this device is still refused after the send was stored.
- A code keeps at most 16 different answers; a new one past that is dropped and logged.

### Added

- `lepic in-person` and `/v1/in-person/…`: invoices made face to face (RFC 0003 §9). The payee
  shows a raw `lepic.v1` I1 for one scan, with no payment proof, a TTL of 30 blocks unless set (more than 10, or refused),
  the reply key and, online, a mailbox on its own relay. The payer reads it, pays it, and seals
  the I2 to the reply key in an anonymous type `0A` envelope, posted to the mailbox with
  `--relay-ok` or shown back for `in-person take`. `contact collect` watches each open code's
  mailbox until its TTL. Nothing is finalized on its own: each answer that checks is listed with
  its check code, from the payer's public excess, a later answer with the same code is flagged,
  and `in-person finalize` finalizes the one picked. A host from a code is reported with its
  address class and relay-list flag, and a loopback or unspecified host is refused, on the
  resolved addresses when connecting directly and by name through Tor.
- `lepic in-person send` and `receive`, `POST /v1/in-person/sends` and `/v1/in-person/receive`:
  sends made face to face (RFC 0003 §9). The sender shows a raw `lepic.v1` S1 with no payment
  proof, a TTL of 30 blocks unless set (more than 10), the reply key and, online, a mailbox on its own relay;
  the send is stored and its inputs locked. The receiver reads and receives it, and seals the S2
  as an answer to an invoice code is sealed. Each answer is listed with its check code, from the
  receiver's public excess, a later answer with the same code is flagged, and
  `in-person finalize` finalizes the one picked. Past its TTL the send expires at refresh and
  its inputs are released.
- `lepic epic1` and `/v1/epic1/…`: payments at an epic1 address through links (RFC 0003
  §5.19). `epic1 link` issues an on-screen link, or with `--printed` one kept until `epic1
  retire`, each with a mailbox of its own on the wallet's relay or the `--epicbox` hosts given.
  `contact collect` takes the payments there and stores the answers; `epic1 answers` lists them
  with the payer's relay and `epic1 post-answer --relay-ok` posts one. `epic1 restore` reads the
  link mailboxes of a restored seed. `epic1 read` shows what a link asks and its relays, `epic1
  pay --hosts-ok` pays it, the amount it asks unless one is given, and `epic1 post-next`
  tries the next relay of the link. The payer's `contact collect` finalizes the answer.
- Numbered epic1 addresses (RFC 0003 §5.13). Each account has many epic1 addresses, numbered
  from 0; index 0 is the address earlier builds show, with the same keys. `epic1 new-address`
  issues the next, `epic1 address --index` shows one, `epic1 addresses` lists them, and a
  received transaction shows the index it came to. The onion, web and Epicbox seal keys and the
  adverts peers pinned do not change. A wallet restored from its recovery phrase tries 50
  indexes past the highest one known and issues no new address until `epic1 issue-here` makes
  it the install that issues. Listeners open payments sealed to an epic1 address only where
  `epic1_web_listener` or `epic1_onion_listener` is on (FFI `set_epic1_at_listener`); both are
  off by default.
- `lepic epictx open` and `POST /v1/epictx/open`: shows the slate in an `.epictx` file as JSON,
  a `lepic.v1` slate with its network, kernel features, header version and tail (§5.10), and
  takes nothing.
- Contact files go native when the contact takes native slates; the answer to an `.epictx`
  request is written to `<stem>-reply.epictx`. Every file or paste read is classified first: a
  transaction another wallet saved is refused as one, and nothing is written into a
  `saved_txs` directory.
- `lepic-epic1`: the epic1 address (bech32m, hrp `epic` and `tepic`, proof key and seal key) and
  the epic1 payment link with up to three Epicbox transport entries, amount, message and label
  (RFC 0003 §5.13, §5.14). An Epicbox link is not read as an epic1 link. A link with no usable
  transport reads and reports that it cannot be paid.
- `lepic_transport::host_rule`: classifies a relay host from untrusted input as public or on
  the local network and refuses loopback and unspecified hosts, by name before resolving and by
  address for each resolved address.
- `ur:epic-slate` payload version 2 (RFC 0003 §5.18): `encode_ur_binary` and `decode_ur_parts`
  carry a native slate or an envelope as bytes, uncompressed. Version 1 codes are unchanged.
- Golden vectors for the epic1 address and link (`testdata/vectors/keys/epic1_*`) from an
  independent bech32m, and the `epic1_link` fuzz target.
- `lepic-native-slate`, the native slate codec `lepic.v1` of EPICTX: a binary slate with the
  network and block header version in its header, a TLV tail for reply records, a JSON view, and
  `NativeV1Codec` for the codec registry (media type `application/vnd.lepic.slate`). Paired
  contacts use it when both claim native slates (below). Golden vectors in
  `testdata/vectors/slates_native` and a `slate_native` fuzz target cover it.
- `lepic-seal`, the sealed envelope format in a crate of its own (RFC 0003, ADR 0052).
  `lepic-contact` re-exports the envelope, its armor and contact cards at their former paths. New
  in it: envelope type `0A` with a reply mailbox (tag `09`); slate envelopes padded to at least
  768 bytes (tag `FE`), which readers of RFC 0002 open as before; the seal, epic1 and listener key
  classes (`KeyClass`, `seal_tx`, `open_tx`); the `BEGINEPICTX.` armor beside `BEGINEPICSEALED.`
  (`armor_tx`, `dearmor_marked`); and `classify` for payment files. A body over 65,535 bytes is
  refused with `EncodeError::BodyTooLarge`, which carries the limit and the size and replaces
  `FieldTooLong` for the body. The engine uses type `0A`, the padding and the `BEGINEPICTX.` armor
  for paired contacts (below); the reply mailbox, the new key classes and `classify` are not used
  by it yet.
- Native slates between paired contacts (RFC 0003 §6.1, step 6), off by default. A wallet with
  `native_direct = true` (`WalletConfig::native_direct`, the CLI setting `native_direct` or
  `LEPIC_NATIVE_DIRECT`) seals a new S1 or I1 to a contact as `lepic.v1` in envelope type `0A`
  when the contact's pairing claims native slates, over the contact mailbox, armored with
  `BEGINEPICTX.`; the mailbox reader takes both marker pairs. A wallet claims native slates in
  its pairing and contact updates (feature bit 7, `NATIVE_SLATES`) only while `native_direct` is on,
  and reads them always; a reply uses the format of its
  request, and private pairings and contacts without the claim get V3 JSON in type `01` as before.
  A `0A` that does not decode is reported as an undecodable slate, and a native slate over the
  65,535-byte body limit is refused before it is stored. The kernel excess of an answered slate
  comes from the participants' public excesses, so an answer without the proposal's body
  finalizes. The contact report and `lepic contact list` gain `native_slates`. The binding sets
  `native_direct` to `false`.
- Native slates over Epicbox payments addresses (RFC 0003 §5.15, step 11), off by default with
  `native_direct`. Each account has an Epicbox seal key (seal key kind `03`, `KeyClass::Epicbox`,
  `TxKey::Epicbox`), separate from the epic1 seal key. With `native_direct` on, every marked
  Epicbox slate claims native slates (marker bit 7) and carries that key in the marker's `reply`
  field; with it off the marker is unchanged. The wallet keeps a peer's claimed key in its
  capability row (record version 2, written only when `native_direct` is on), and sends an S1 as a
  type `0A` envelope armored `BEGINEPICTX.` once the peer is LEPIC lately and its latest marked
  slate claimed the bit with a valid key; otherwise it sends JSON as before. A wallet always opens
  such a slate with its Epicbox seal key and answers it sealed to the request's reply key. A slate
  that does not open, and a native invoice to a payments address, are refused with nothing stored.
  `lepic tx send` reports `format` (`legacy` or `native`) and `lepic epicbox peer` reports
  `native_slates`.
- Local quarantine and an early-notice buffer, both off by default (ADR 0049).
  `quarantine_max_bytes` keeps contact messages that opened and could not be taken, with
  `contact_quarantine`, `contact_quarantine_retry`, `contact_quarantine_discard` and
  `lepic contact quarantine`. `early_notice_max_count` with `early_notice_max_age_s` keeps a
  notice that came before its slate and applies it when the slate arrives. The inbox and contact
  reports count `buffered`, and the contact report `quarantined` and `quarantine_dropped`.
- `Wallet::previous_onion_key`, `lepic tor address --previous` and the binding's
  `previous_onion_address`: the onion of LEPIC 0.3.1 and earlier, the one `epic-wallet` and the
  GUI wallet publish.
- `lepic tor listen --previous-onion` and `HostPolicy::publish_previous_onion` (default off)
  publish the previous onion too, on a listener of its own whose proofs are signed with the
  payment-proof key, so senders that saved it still reach the wallet.
- `lepic_tor::TorProcess::add_onion_to` adds a further onion to a running tor.
- Two wallet policy switches, off by default (ADR 0045): `refuse_unsolicited_payments` refuses an
  S1 nobody asked for over Epicbox, HTTP, Tor or a contact's mailbox, and
  `refuse_unsolicited_invoices` refuses a contact's I1. A refused slate is answered with the
  `declined` notice where the sender can take one; over HTTP and Tor the request fails. The CLI
  takes them as settings (`LEPIC_REFUSE_UNSOLICITED_PAYMENTS`,
  `LEPIC_REFUSE_UNSOLICITED_INVOICES`) and the binding's `HostPolicy` as two optional fields.
- A send whose receiver declines it is cancelled, which frees its inputs, and raises
  `PaymentDeclined`. `TransactionDetails` gains `receiver_declined_at` (the binding
  `receiver_declined_at_ms`), and `lepic tx show` prints it.
- Block rewards for a mining node, ADR 0046: `Wallet::build_coinbase` builds the coinbase output
  and kernel from the wallet's keys, and a refresh records a mined one as an incoming
  transaction. `lepic-foreign` answers `build_coinbase` when the host turns it on with
  `ListenSettings::with_coinbase`, `lepic http listen --coinbase` does, and the FFI's
  `start_http_listener` takes `coinbase` (`HttpCoinbase`). Only loopback callers are served,
  with `CoinbaseAccess::Remote` (`--coinbase-remote`) every caller (ADR 0048). A candidate stays
  until a refresh finds it more than 50 blocks from the tip, or built for height 0, and deletes
  it; past 4,096 the one built longest ago goes. Store schema 15.
- `TransactionDetails::coinbase` (engine and FFI) marks an incoming transaction whose output is
  a coinbase output; `lepic tx show` prints it as `Kind mining reward`.
- `WalletPolicy::listener_held_rounds` and `HostPolicy::listener_held_rounds` (1 to 64, default
  none): a listener moves to a fresh socket after this many rounds that began with a message
  held, counted per socket and not reset by an acknowledgement. The held message is taken up
  again on the new socket. Drains are not affected. `EpicboxClient::listen_with_held_rounds`
  takes the limit.
- `CollectReport` and the FFI's `ContactCollectReport` count mailboxes by how their drain ended:
  `capped`, `kept`, `refused`, `timed_out` and `not_reached`. `lepic contact collect` prints
  them.
- `ChainParams::block_total_reward`, `foundation_levy`, `mining_reward` and `coinbase_value`,
  with vectors for the reward schedule.

### Fixed

- `lepic wallet info` reports the height its balances are at, and says `catching_up` with
  `node_height` when the chain outgrew it.
- The FFI builds the previous onion lookup without the `tor` feature.

## [0.3.1] - 2026-11-06

### Added

- `lepic-wallet-contacts` re-exports `DomainName`, `VerifyingKey` and the contact `Network` (as
  `ContactNetwork`), so the CLI no longer depends on `lepic-contact` directly.

### Changed

- `lepic profile domain file` takes the file's path as `--path PATH`, not `--out`: `--out`
  elsewhere means "write to this file instead of printing".

### Fixed

- The in-memory store refuses a contact's domain proof over 4,096 bytes, as SQLite already did.

## [0.3.0] - 2026-11-06

### Added

- The domain claim, ADR 0043: envelope extension `0x83` carries a domain and an Ed25519
  signature by a domain key over the pairing's signing key, in a reply, a confirm and a contact
  update. `lepic-contact` gains `DomainClaim`, `DomainName` and `DomainKey`;
  `lepic-wallet-contacts` derives the key from the contact root (`epic-domain/1`) and gains the
  pure `ContactBook::domain_verify`, which takes the file bytes the host fetched and answers
  `Proven` or `Refused` with a reason, and `contacts_tell_domain`, which sends paired contacts the
  claim. `WalletConfig.domain` sets the domain. Schema 14 adds `peer_domain` and
  `peer_domain_attestation` to contacts, stored as received; backups carry them as optional
  fields, so schema 13 stores and v1 backups still load. `ContactView.peer_domain` and
  `peer_domain_attestation` give the contact's claim. Vectors: `pairing/domain.json`. Core does
  no fetching and keeps no verification state; a wallet that predates the extension ignores it.
- `lepic` domain settings: `domain` in the config file, `LEPIC_DOMAIN` and `--domain`, and
  `lepic profile domain show|file|attach`, which print the domain key, write the
  `epic-wallet.json` file and send the claim to paired contacts.
- `lepic-ffi` gains `contact_domain_verify`, `DomainVerdict`, `WalletConfig.domain` and the
  claim on `ContactView`.
- Draining the old home after moving one's own, ADR 0042: `ContactBook::contacts_move_home`
  takes a `drain` (at most `MAX_HOME_DRAIN`, a year), and for that long every collect still
  reads the old mailboxes and answers contact checks there with the new card. FFI
  `contacts_move_home(relay, drain_days)`; CLI `lepic contact move-home HOST --drain-days N`
  (0 to 365, default 0), with `drain_until` in the report.
- `ContactView.peer_enc_key` (`lepic-wallet-contacts` and `lepic-ffi`): the contact's card
  encryption key (tag 05), so a host can recognise a service by its key.

### Changed

- `PairingExtras` (`lepic-contact`) is `Clone` and no longer `Copy`.

### Fixed

- A collect with more than 50 pairings in progress on one relay no longer drains nothing on that
  relay: pairings in progress now take turns across cycles as contacts do, and while they are
  more than fit, contacts keep up to half of a cycle's 50 mailboxes.
- On more than three relays, a foreground collect no longer drops the previous home of a quiet
  contact while its drain lasts.

## [0.2.0] - 2026-11-06

### Added

- The owner's profile, ADR 0041: bits 16 to 31 of the envelope feature word (tag `0x82`,
  `HOST_PROFILE` and `PROFILE_SHIFT` in `lepic-epicbox`) carry a host-defined profile to every
  paired contact. `WalletConfig.profile` (`lepic-wallet` and `lepic-ffi`) sets it, with
  `WalletConfig::pairing_features`; `ContactBook::contacts_set_own_profile` sends paired contacts
  a card update when it changes; `ContactView.peer_profile` (`lepic-wallet-contacts` and
  `lepic-ffi`) gives the contact's. Core gives the bits no meaning. A wallet that predates it
  reads zero.
- `lepic` profile settings: `profile = "no-payments,automated"` in the config file,
  `LEPIC_PROFILE`, `--profile <NAMES>` and `--profile-bits <N>`, `lepic profile show` and
  `lepic profile set`, also through `--service`. The CLI names bit 0 `no-payments` and bit 1
  `automated`; contact views show the contact's profile.
- Policy values as host parameters, ADR 0036: `WalletPolicy` in `lepic-wallet`'s
  `WalletConfig`, `HostPolicy` in `lepic-ffi`'s `WalletConfig` and `PinSettings` with
  `LepicRuntime::with_pin_settings`. They cover the default strategy, the send and invoice
  TTLs, the change and exclusion limits, the Epicbox invoice window, the payer's TTL lead
  cap, the open receipt caps, the default minimum confirmations and the PIN rules. Every
  default is the value used before.
- One send to self, ADR 0037: `Wallet::send_to_self` and `Wallet::estimate_send_to_self`
  take a `SelfSendRequest` of inputs (`All`, `Smallest`, `Named`) and outputs (`Count`,
  `Amounts`, the rest as one more output), 1 to 10 outputs; the estimate's fee equals the
  send's. `lepic-ffi` gains `EpicWallet::send_to_self` and `EpicWallet::estimate_send_to_self`
  with `SelfSendRequest`, `SelfInputs` and `SelfOutputs`.
- `lepic-ffi`'s `node_tip` takes a `NodeRoute`: directly, or through the host's SOCKS5 proxy
  with no fallback to a direct connection.

- Restore from a start height, ADR 0035: `Wallet::restore_from_height` scans from a chosen
  height, and the wallet creates outputs once a scan from that height or below completes; its
  key counters move past the keys that scan found. `Wallet::restore_scan_start` tells where a
  pending restore scan starts. `lepic-cli` gains `lepic wallet restore --from-height`.
- `InvitePreview::own` (`lepic-wallet-contacts` and `lepic-ffi`): the invite is one this
  wallet made, standing, waiting or cancelled, so an app refuses its own invite before asking
  "Pair with …?", also after a restart. `ContactBook::pairing_preview` is now async and reads
  the store, so it needs an open session.
- `lepic-ffi` gains `EpicWallet::set_http_over_tor` and `EpicWallet::http_over_tor`: HTTP
  sends can reach the other wallet directly while the wallet's tor runs, as the node and the
  relay already can (`set_node_over_tor`, `set_epicbox_over_tor`), for an app that runs tor
  only to be paid at its onion and to send to onions. On by default: nothing changes until
  the app turns it off.
- The wallet database moves to encryption at rest at its first open (ADR 0032): a plain
  `wallet.sqlite3` is copied into `wallet.enc.sqlite3`, checked, switched to and kept aside as
  `wallet.sqlite3.pre-encryption`; a failed copy runs the session on the plain file and is tried
  again. `lepic-ffi` gains `EpicWallet::store_at_rest`, `EpicWallet::retire_plain_store`,
  `LepicRuntime::store_migration_progress` and `WalletErrorKind::WrongKey` (code 90).

- Repository setup: licence, architecture and build settings.
- `lepic-cli` reads its servers from `settings.toml` (`--settings`, `LEPIC_SETTINGS`,
  `settings_file`), in the layout of the Epic Cash wallet app's user file (`[node] servers`,
  `[epicbox] servers`), and writes the shipped default to `~/.lepic/settings.toml` on first
  use. Timeouts, ports, limits, the default address server and the onions come from its
  built-in `lepic-config.toml`.
- An offline session for cold wallets, ADR 0031: `WalletConfig::offline` makes the session's
  node and relay ports refuse every call (`NodeError::Offline`, `lepic-ffi`'s
  `WalletErrorKind::Offline`), the payment stages work on the last confirmed tip, and finalizing
  stores the transaction without posting it (`FinalizedTx::posted` false).
  `finished_payment` returns its final slate as legacy V3 JSON.
- `lepic-ffi`'s `start_tor` takes `publish_onion`: false starts tor for its SOCKS routes only,
  without publishing the wallet's onion or running the listener behind it.
- A refused post whose inputs are gone says whose they were: `FinalizeError` and
  `InvoiceError` gain `InputsSpentByOwnTransaction` (another transaction of this wallet, such
  as a cancelled payment mined before its coins were moved back, spent them; no other wallet is
  recorded) and `PeerInputsSpent` (the other party's inputs are spent). `lepic-ffi`'s
  `WalletErrorKind` gains both (codes 79 and 80). The transaction is cancelled and its kernel
  stays watched.
- A refresh ends a finalized or posted transaction that can never be mined: an input it spends
  is gone in two answers and neither the node's pool nor its chain holds its kernel. It is
  cancelled with its kernel watched, so a refused move back to the wallet is no longer posted
  again forever. An invoice this wallet issued and finalized expires at its cutoff.
- `Event::NotPosted` (`lepic-wallet`) and `WalletEventKind::NotPosted` (`lepic-ffi`, with
  `tx_id`, `slate_id` and `message`): a finalized transaction the node refused or could not be
  reached for, also on the Epicbox answer and invoice paths that only logged it. The
  transaction stays finalized; core retries nothing, and the host calls `repost_transaction`
  when it chooses.
- `PairingFailure::KindDiffers`, `ContactError::KindDiffers`, `PairingFailureReason::KindDiffers`
  and `WalletErrorKind::PairingKindDiffers` (code 91): a pairing whose invite and card name
  different contact kinds is refused when the confirm arrives, and nothing is stored.
- `WalletError.tx_id` (`lepic-ffi`) and `ContactError::NotCancelled` (`lepic-wallet-contacts`):
  a paste-slate send or a contact send that stored a transaction and then failed is cancelled;
  when the cancel fails too, the error names the transaction, which stays stored with its
  inputs locked, and the failed cancel. A stored-but-undelivered send also sets `tx_id`.

- The contact check, ADR 0040: envelope type `09` asks a paired contact for its current card,
  and the contact answers with a contact update through its outbox. `ContactBook::contact_check`,
  `EpicWallet::contact_check` and `lepic contact check <CONTACT>` send one. Answers are paced per
  contact by `contact_check_answers_per_hour` (default 1) and `contact_check_answers_per_day`
  (default 3, at most 24) in `WalletPolicy` and `HostPolicy`; checks beyond them are taken and
  dropped. A wallet that predates type `09` drops the check as malformed and does not answer.
- A move of the wallet's own home relay, ADR 0040: `ContactBook::contacts_move_home`,
  `EpicWallet::contacts_move_home` and `lepic contact move-home <HOST>` send every paired contact
  our card naming our mailbox on the new relay once, in a contact update, and move our mailboxes
  there at once. The old mailboxes are not read again; there is no drain.
- `lepic --service serve status` shows, for serve's wallet refresh and contact collect, the
  failures since the last success, the last error and the time of the last success.

### Deprecated

- The contact kind, ADR 0041: new invites and cards write person whatever the request names,
  so an invite and its cards always agree; existing pairings keep their kind. The `kind`
  fields stay in the card, the invite, the requests and the views, and are not to be read for
  meaning. `lepic contact invite --kind` and `lepic contact show-card --kind` are hidden and
  ignored, with a note.

### Removed

- `lepic-cli`'s minimum of 8 characters for a new wallet password (an empty one is still
  refused) and its cap of 48 hours on `invoice_expiry_hours`: limits belong to the consumer,
  not the CLI. `lepic contact move --apply` stays.
- `Password::MIN_NEW_LEN` and `Password::is_long_enough_to_set` (`lepic-wallet`), the password
  length check of `lepic-ffi`, `MINIMUM_CONFIRMATIONS_RANGE` and its upper bound of 30, and
  `WalletConfig.transports` (ADR 0036). The host checks the password length and the depth it
  allows.
- `Wallet::self_send`, `Wallet::spend_outputs_to_self`, `Wallet::estimate_self_send`,
  `SelfSendShape` and `SplitCount` in `lepic-wallet`, and `estimate_split`, `split_outputs`,
  `estimate_consolidate`, `consolidate_outputs` and `spend_outputs_to_self` in `lepic-ffi`:
  `send_to_self` replaces them (ADR 0037).

### Changed

- Shared helpers replace copies in the core crates; behaviour is unchanged. `lepic-store`
  gains `file::write_owner_only_atomic` (owner-only temp file, sync, rename, folder sync),
  which the CLI now uses for the vault, slate files and contact backups, and an async
  `lock_data_dir` with `try_lock_data_dir`, `DataDirLock` and `DataDirLockError`, which the
  CLI and the binding both use for the data-directory claim. `lepic-primitives` gains
  `error_chain::ErrorChain`, and the wallet, relay, node and contact crates use it.
  `lepic_crypto::hex` replaces the local hex readers and writers in the contact and relay
  crates. The PIN and password code in `lepic-ffi` shares one `blocking()` and `rng()`, and
  `lepic-wallet` calls `codecs::legacy` directly.
- **Breaking:** a contact's move to another relay is the host's choice, ADR 0039. The
  collector no longer reads a contact's kind: an update whose card names a mailbox on the same
  relay applies as before, and one naming another relay stores the newer card, keeps the
  mailbox in use and raises `Event::ContactRelayMoveRequested` (contact id and `domain:port`)
  once per card. `ContactBook::apply_relay_move` applies the move, and is refused with
  `ContactError::RelayMoveNotRequested` for any other relay or when no move waits;
  `ContactView::requested_relay` shows a waiting move. The rule that let only services move,
  and only to a meeting relay or a named host on the default port, is gone. Existing contacts'
  mailboxes are not touched. `lepic-ffi` gains `WalletEventKind::ContactRelayMoveRequested`
  (`contact_id`, `relay`), `EpicWallet::contact_apply_relay_move`,
  `ContactView::requested_relay` and `WalletErrorKind::RelayMoveNotRequested` (code 92).
  The CLI's contact list shows a waiting move, and `lepic contact move <ID> --apply <HOST>`
  applies it.
- A contact mailbox message held on a passing error (the store, a relay or the node did not
  answer, or the wallet is locked) is kept and its tries are not counted; only messages that fail for other reasons are
  dropped after `contact_hold_attempts` tries (default 3, at most 10) over
  `contact_hold_patience` (default 180 s, at most a day), now host parameters in `WalletPolicy`
  and `HostPolicy` (`contact_hold_patience_s`).
- `lepic serve` no longer drops requests still running at shutdown: it interrupts each one as
  Ctrl-C would, so a `tx send` that stored its transaction answers with its `tx_id`, and it waits
  for every reply.
- A contact mailbox message's hold count is forgotten a day after it was first held, also when
  the message never comes back. `SettingsRepository` gains `settings_with_prefix`.
- A contact payment whose receive was stored but not linked to its contact is linked when the
  sender repeats it, instead of being dropped and acknowledged. A mailbox message the handler
  holds with `Later` is held at most 3 times or 3 minutes, as the payments inbox bounds its
  holds; errors the collector dropped at debug level are logged at warn.
- `delete_wallet` also removes scratch slate files, `tor-expected` and the `tor/` directory.
  Pasted slates are decoded in memory instead of through a scratch file.
- `lepic-ffi`'s `EpicWallet::create` and `EpicWallet::create_with_pin` take
  `restore_from_height: Option<u64>` after the mnemonic; `None` or 0 restores from genesis, and a
  height without a mnemonic is refused with `InvalidArgument`. `scan` without a start, while a
  restore is pending, starts where that restore starts, and `lepic wallet scan` does the same.
- The library crates hold no host name, onion or URL: the default Epicbox domain, the meeting
  relays for pairing words and the onion routes all come from the caller. An Epicbox address
  without `@domain` is refused unless a default domain is given. In `lepic-ffi`,
  `WalletConfig` gains `onion_routes`, `meeting_relays` is a required list, and
  `built_in_pairing_relays` is gone.
- All configuration in settings.toml (no hardcoded configuration), ADR 0030: the library crates
  hold no timeout, retry, port or server limit either. The settings types of `lepic-node`,
  `lepic-epicbox`, `lepic-foreign` and `lepic-tor` lost their defaults and take every value from
  the caller; in `lepic-ffi`, `WalletConfig` gains `tuning: NetTuning`.
- A posted send to the wallet itself counts its coins once, as awaiting confirmation, instead of
  its inputs as locked and its output as awaiting finalization.
- `lepic-cli` exits with the rejected code (7) for a post refused because its inputs were
  spent, instead of the internal one.
