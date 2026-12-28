# Logging and diagnostics

LEPIC logs with `tracing`. Library crates emit spans and events; the CLI and the mobile runtime
install the subscriber. This page lists how to emit a record, the field names, the levels, the
device log ring and what is never logged.

## Mechanics

- Library crates only emit. They never install a subscriber.
- `lepic-telemetry` builds the subscribers:
  - `CliTelemetry` writes to stderr in `pretty`, `compact` or `json` format. It can also write a
    rotating file (`FileLog`); the CLI does not enable the file.
  - `host_dispatch` forwards each record to a `LogSink` of the host app. The FFI runtime
    (`lepic-ffi`) uses it, and the app sends the records to Logcat or os_log and to its own log
    export.
- `LogFilter` takes `tracing-subscriber` env-filter syntax, for example
  `info,lepic_epicbox=debug`. Anything a directive does not cover is recorded at `info` and above.
  `LogFilter::from_env` reads `LEPIC_LOG`.
- Instrument operations, not helpers: `#[instrument(skip_all, fields(...))]` on an engine
  operation, a transport session or a node call. Use `skip_all` and list the fields to record, so
  arguments are never debug-printed.

### CLI settings

| Setting | Environment variable | Default |
|---|---|---|
| `log_level` | `LEPIC_LOG_LEVEL` | `warn` |
| `log_format` | `LEPIC_LOG_FORMAT` | `compact` |

`log_level` takes a level or filter directives. `log_format` is `pretty`, `compact` or `json`.
A JSON line is one flattened event: its fields at the top level and a `spans` list of the
enclosing spans.

```sh
LEPIC_LOG_LEVEL=info,lepic_epicbox=debug LEPIC_LOG_FORMAT=json lepic wallet info
```

### Mobile settings

The app picks a `LogLevel` (`error` to `trace`) when it starts the runtime. The app logs through
`LepicRuntime::log_message(level, tag, message)`. Those records use the target `dart`. The tag
keeps ASCII letters, digits and `_`, at most 32 characters. The message is cut at 1,024 bytes.

## Field names

A message is a short lowercase statement of fact, in the past tense: `"slate received"`,
`"epicbox subscribed"`. Context goes into fields, never into the message. Use these names; add a
new name to this table in the same change.

| Field | Meaning |
|---|---|
| `wallet` | wallet instance id (not the seed, not an address) |
| `account` | account label |
| `tx_id` | local transaction log id |
| `slate_id` | slate UUID |
| `stage` | slate stage, for example `S1` |
| `codec` | slate codec id |
| `transport` | transport id: `epicbox`, `file` |
| `relay` | Epicbox relay host of the wallet itself |
| `mailbox_host` | host (`domain` or `domain:port`) of the mailbox a session or a post concerns |
| `peer_relay` | host of a mailbox of the list or of a contact's card |
| `node` | node host |
| `msg_id` | relay message id |
| `reason` | why a message was dropped or quarantined, an operation ended or a transaction changed state: a stable name or a short sentence |
| `loss` | why a mailbox session ended: a code from the list under "Loss codes" |
| `group` | session group a mailbox socket belongs to, as the host named it (`main`, `pay`, `contacts`) |
| `owner` | who claims mailboxes on a session: `payments`, `contacts` or `contacts+payments` |
| `up_s` | seconds a lost socket was up; absent when it never opened |
| `rest_s` | seconds an unreachable mailbox rests before it is tried again |
| `hold_s` | seconds a mailbox another socket of the wallet took over stays with that socket (its hold-off) |
| `replaced` | number of mailboxes a newer socket took over at attach |
| `refused` | number of mailboxes a relay refused at attach |
| `sockets` | number of mailbox sockets open when the app paused the network |
| `lepic_version` | version of the LEPIC core; written each time the ring opens |
| `height` | block height |
| `skipped` | payments a refresh left for the next one because the node failed an answer about them |
| `tip` | chain tip height |
| `event_id` | id of an API event |
| `attempt` | retry number, starting at 1 |
| `retry_in_ms` | delay before the next attempt |
| `paused_ms` | length of a process pause, after which Tor deadlines moved |
| `rounds` | rounds a listener held, or challenge intervals it waited without a challenge, before it moved to a fresh socket |
| `interval_s` | seconds between the relay's challenges as a listener learned them; absent until learned |
| `code` | close code a relay sent, a node's error code, or the problem code of a payment request that was not finalized |
| `mailbox` | index a mux/1 session gave a mailbox |
| `attach_per_frame`, `mailboxes_per_socket`, `inflight_per_socket` | the limits a relay granted a mux/1 session |
| `set_aside` | file name a damaged database was moved to, in the data directory (`wallet.enc.sqlite3.damaged-<unix seconds>`) |
| `wait_secs` | seconds left of the hold on a mailbox that could not be reached, when a post skips it |
| `retry`, `wait_s` | retry number and wait in seconds while an onion is not reachable yet |
| `elapsed_ms` | duration of the operation |
| `error` | the error with its source chain (`ErrorChain`) |
| `tag` | app-chosen tag of a line logged under target `dart` |
| `txid` | Epicbox relay transaction id (a UUID, not the slate id) of a cancellation |
| `txid_sent` | whether a post carried a relay transaction id (true on a 3.1.0 relay) |
| `outcome` | how a relay cancel request ended, or how a direct route took an in-person answer: `accepted`, `refused` or `failed`; for a push to the node, the class of its answer (see "A payment's life") |
| `via` | how a relay cancel request went: `mux` (a mux/1 session with `txcancel/1`) or `socket` (a short classic connection) |
| `applied` | what the wallet did with a relay cancellation: `Kept` (the transaction stays as it is) or `Unknown` (no such transaction). A relay cancellation cancels nothing in the wallet |
| `changed` | whether a relay cancellation changed the transaction; a wallet of this version never does |
| `status` | outcome of an operation that reports one instead of failing, or an HTTP status |
| `count` | number of records an operation handled |
| `cleared` | number of quarantined messages cleared by a retry |
| `kind` | kind of a link envelope, of a node's rejection, or of a watched mailbox |
| `origin` | origin of a native endpoint |
| `online` | whether an in-person code was made with a relay host |
| `shared_slot` | whether an in-person code uses the account's shared reply slot (checkout requests) |
| `answer`, `same_code` | answer number of an in-person code, and whether an earlier answer had the same check code |
| `amount` | value of a coinbase output; `debug` only |
| `row` | id of an outbox row |
| `route`, `method` | method of a link entry, an outbox row or a direct route: `epicbox`, `http` or `tor`; for a node's rejection, the node API method it answered |
| `state` | state of an outbox row: `Queued`, `Posted`, `Uncertain` or `Failed`; or the state a transaction moved to, in lowercase (`posted`, `confirmed`, `expired`, ...) |
| `posted` | index of the link entry a payment was posted to; absent when none was |
| `payment` | slate id of the payment a copy of a post belonged to, when a mailbox is asked to cancel it |
| `mailboxes` | number of mailboxes a mux/1 session bound or bound again |
| `bytes` | size of a slate or a post in bytes |
| `limit` | the limit a value was checked against: the relay's string size, or a receive-rate limit |
| `size`, `inflight_bytes` | size of a mail held back, and bytes in flight on the socket, when a mux/1 session passes its byte cap |
| `attempts` | delivery attempts a webhook entry has had |
| `sent` | how many posts of a message went out before a post failed |
| `port` | port a listener bound |
| `exposure` | exposure setting of a listener: how far it is reachable |
| `v2`, `v3` | whether a node or listener answered the foreign API version 2 or 3 |
| `transient` | whether a Tor error is worth retrying |
| `network_changed` | whether a Tor refresh was asked because the network changed |
| `relays` | hosts a pairing mail is owed to |
| `pruned` | number of outbox rows removed because the relay would have dropped them anyway |
| `deleted` | number of stale unconfirmed outputs removed |
| `taken`, `not_read` | after a restore: epic1 messages taken, and mailboxes that could not be read |
| `features` | feature flags a peer claims |
| `source` | what a count or an error came from, for example the table a fill skipped records of |
| `setting` | prefix of a stored transaction record that could not be read |
| `sent_tx` | id of the transaction a stored recovery belongs to |
| `excess` | kernel excess looked up on the chain; `debug` only |

The ring keeps the values of the fields listed in "The log ring" and redacts the rest.

### Loss codes

`loss` is one of: `connect:dns`, `connect:refused`, `connect:reset`, `connect:unreachable`,
`connect:timeout`, `connect:aborted`, `connect:other`, `tls`, `handshake`, `rate_limited`,
`closed_by_server`, `shutdown`, `reset`, `aborted`, `timeout`, `stalled`, `rerouted`,
`protocol`, `replaced`, `io`, `other`, `paused`, `reconnect`.

`paused` and `reconnect` end a socket the app closed on purpose (a pause of the network, or a
reconnect after a change of network). They are logged at `debug` and count no lost socket.

## Levels

| Level | Use for |
|---|---|
| `error` | The operation failed and the user or operator must act. |
| `warn` | Degraded or retrying; the wallet recovers on its own. |
| `info` | State changes a user recognises: transaction stages, sync progress, connection up or down. |
| `debug` | Protocol steps and decisions useful to a developer. |
| `trace` | Wire-level detail. Off by default. |

Log an error once, where it is handled, not at every layer it passes through.

### A warning to watch

`confirmed transaction no longer on chain` (`warn`, fields `tx_id` and `height`, the confirmation
height that was cleared) is logged when a refresh finds that a reorganisation took the block of a
confirmed transaction. The transaction is open again; see [states.md](compat/states.md).

`block reward no longer on chain` (`warn`, fields `tx_id` and `height`) is the same for a block
reward: a refresh or scan found its block replaced, and the reward is `expired`. `block reward
back on chain` (`info`, same fields) is logged when its block comes back. See ADR 0070. A scan
expires a reward only when two answers miss its kernel and the node's tip is at or above the
scan's; `node behind the scan, rewards kept` (`info`, fields `height`, the node's tip, and
`count`, the rewards whose kernel the first answer missed) is logged when the tip is lower.

`inputs reorged, waiting` (`warn`, fields `tx_id` and `inputs`, the number of inputs gone) is
logged when a refresh keeps a posted send whose inputs a reorganisation took: the transactions
that made them lost their block. The wallet does not push the send again by itself. `inputs
reorged, expired` (`warn`, same fields) is logged when such a send is still waiting 60 blocks
after the wallet first saw it waiting: it ends `expired` and its coins go back to the
transactions that made them. See ADR 0071.

### A payment's life

A support report shows each push of a payment, each chain verdict on it and each change of its
state, all at `info` with `tx_id`:

- `transaction pushed` (`outcome`, `attempt`, the push number from 1): `outcome` is the class of
  the node's answer: `accepted`, `already_on_chain`, `spent_inputs` (the node refused it and its
  inputs are gone), `held` (the pool holds it already), `over_capacity` (the pool is full),
  `chain_unread` (the node could not read its chain), `refused` (the pool refused it for cause)
  or `unreachable` (no answer, or one the wallet does not know). Only `refused` and `spent_inputs`
  count as a refusal. No push is repeated by the wallet itself. The push is recorded as
  `unreachable` before it goes out and the answer replaces it after, so a stop in between reads as a
  push with no answer.
- `transaction not pushed` (`outcome` `not_ready`): the node said it does not take
  transactions yet, so nothing went out and nothing is recorded.
- `push not recorded` (`warn`, `error`): the store could not record the node's answer to a
  push; the stored push stays `unreachable`.
- `transaction looked up at the node` (`held`): a refresh asked the node for a payment it was
  given; `held` is false when neither its pool nor its chain has it and the stem window is over.

- `kernel found in the node pool`: a refresh, a re-post, a cancel or a spend back found the
  payment in the pool.
- `transaction within the stem window`: its last push, not refused, is under 5 minutes and 10
  blocks old, so the node may hold it in its stempool, which it does not list. A refresh does
  not expire it and a cancel or a spend back counts it as in the pool.
- `kernel found on chain` (`height`): the block that holds the payment's kernel.
- `transaction that can never be mined ended`: its inputs are gone from the chain.
- `transaction state changed` (`state`, `reason`): `state` is the new state; `reason` the verdict
  behind it: `kernel_on_chain`, `outputs_on_chain`, `cutoff_passed` (no pool or chain holds it past
  its cutoff), `inputs_spent`, `inputs_reorged`, `block_replaced` (a reorganisation took the block
  of a confirmed payment), `superseded` (another transaction spent the inputs of a payment
  waiting for its sender) or `recovery_settled`.

The node's text is never logged; a failed kernel lookup after a refused push is logged at `debug`.

### Node rejections and failed calls

`node rejected the call` (`warn`, `method`, `kind`, `reason`) is logged when the node answers a
call with a handler error; a bare `not found` is routine and logs at `debug`. `kind` is the
node's error variant (`internal error`, `bad arguments`, ...). `reason` names the node's text by
class, never the text itself, which is untrusted and may hold amounts: `duplicate` (the pool
already holds the transaction), `low_fee`, `immature`, `lock_height`, `invalid`, `pool_refused`
(the pool's general refusal), `over_capacity` (the pool is full), `dandelion` (the Dandelion
relay refused), `chain_head` (the node could not read its chain head), `not_found`, `other`, or
`none` when the error came without text.

`node answered with a json-rpc error` (`warn`, `method`, `code`, `reason`) is logged for an RPC
layer error object. `reason` is the standard code's name: `parse error` (-32700), `invalid
request` (-32600), `method not found` (-32601, at `debug`: an older node answers
`ready_for_txs` so), `invalid params` (-32602), `internal error` (-32603) or `other`.
`node answered with something that is not json` (`warn`, `method`, `reason=not_json`) is logged
for an answer that is no JSON object, such as the page of a proxy or a captive portal; the error
is not retried. `node answered with another request id` (`warn`, `method`,
`reason=id_mismatch`) is logged when a result carries no id or another one.

`node call failed` (`warn`, `attempts`, `elapsed_ms`, `kind`, `error`) is logged once when a
call ends in a transport failure, after any retries (`node call failed, retrying` logs each
retry). `kind` is `connect`, `timeout`, `unauthorized`, `http_status`, `too_large`, `offline`,
`switched` or `request`. `node listed spent outputs as unspent, dropped` (`warn`, `method`,
`outputs`) is logged when `get_outputs` lists outputs as spent; they count as missing.

### Mailbox hold-off

`epicbox mailbox replaced by another socket` (`info`, `mailbox`, `group`, `mailbox_host`,
`hold_s`) starts a hold-off: the mailbox stays with the other socket for `hold_s` seconds,
across reconnects, resumes and pauses. A socket that opens while some are held off logs `epicbox
mux mailboxes still held off for another socket` (`info`, `group`, `mailbox_host`, `mailboxes`,
`hold_s`: seconds until the last ends). `epicbox mux hold-off ended` (`info`, `group`,
`mailbox_host`, `mailboxes`, `reason`: `expired`, or `taken_back` when the app took them back
on a start or a return to the app) ends it.

`epicbox relay could not attach a mailbox, retrying` (`info`, `mailbox`, `group`,
`mailbox_host`, `code=internal`, `retry_in_ms`) is logged when the relay answered an attach with
a store error; the same socket asks again after `retry_in_ms`. `epicbox mailbox rest ended
early` (`info`, `group`, `mailbox_host`, `reason=woken`) is logged when an open, unlock, resume
or pull to refresh ends a rest of an unreachable mailbox.

### Network pause

`network paused` (`info`, fields `sockets`: the mailbox sockets attached at the time, and
`count`: the mailbox sessions) is logged when the app pauses the network: every relay socket
closes and stays closed. It is followed by `network paused a mailbox session` (`info`,
`mailbox_host`, `group`, `state`: what the pause cut short, `attached`, `connecting`, `waiting`,
`not_offered`, `stopped` or `paused`), one line per session. A call that changes nothing logs
`network pause ignored`, `network resume ignored` or `network reconnect ignored` (`info`,
`reason`: `locked`, `already_paused`, `not_paused`, or `paused` for a reconnect while paused). `network resumed`
(`info`) is logged when it resumes, and `network reconnect` (`info`) when the app makes every
socket dial again after a change of network. The listener logs `epicbox listener paused`
(`info`, `state=paused`) when its connection closes for the pause, and `epicbox listener
subscribed` when it is back.

## The log ring

`LogRing` keeps redacted records on the device for a problem report. The app opens it with
`LepicRuntime::open_log_ring(dir, max_bytes)`. `max_bytes` is between 4 KiB and 16 MiB; the
default limit is 1 MiB. The ring writes four segment files, `lepic.0.log` to `lepic.3.log`, each a
quarter of the limit, and reuses the oldest when all are full. The app attaches the files to a
report as they are, so the ring's redaction is the last one before a report leaves the device.
Redaction runs before a record reaches the disk.

A line has the form:

```text
<timestamp> <level> <target>[:span...]: <message> name=value ...
```

A line holds at most 4 KiB. `log ring opened lepic_version=<core version>` is written at `info`
each time the ring opens (in a reused ring it lands mid-file), whatever the app's log level, so a
report states the version.

### Fields

The ring keeps the values of these fields: `wallet`, `account`, `tx_id`, `slate_id`, `stage`,
`codec`, `transport`, `msg_id`, `height`, `attempt`, `elapsed_ms`, `retry_in_ms`, `code`, `error`,
`tag`, `reason`, `relay`, `peer_relay`, `node`, `mailbox_host`, `loss`, `group`, `owner`, `up_s`,
`rest_s`, `mailboxes`, `replaced`, `refused`, `sockets`, `via`, `state`, `outcome`, `count`,
`status`, `lepic_version`, `mailbox`, `method`, `kind` and `hold_s`. Every other field, the amounts among them, is written as
`name=[redacted]`. Hosts and reasons are in clear: a support report must show which host a
session used and why it ended. The values still go through the text redaction below.

`loss` is kept only when it matches `^[a-z_]+(:[a-z_]+)?$` and is at most 32 characters;
anything else is `loss=[redacted]`.

Targets, span names and field names are written as they are, so they never carry values.

### Text redaction

Messages (LEPIC's own and the app's), kept values and `error` texts go through one text redaction:

| What | Written as |
|---|---|
| A slate (JSON with a slate key), from its first `{` on | `[slate]` |
| An armoured slatepack | `[slatepack]` |
| 8 or more recovery-phrase words in a row, any case and separators; one other word per 8 is allowed as a typo | `[words]` |
| The value after a key-like name (`password`, `pin`, `seed`, `mnemonic`, `phrase`, `token`, `secret`, `key`, `nonce`, `mask`, `blind`, `commit`, `excess`, `signature`, `slate`, `cookie`, `authorization` and the like), also inside longer names (`wallet_password`, `apiKey`) unless the name ends in `id`, `len`, `count` or similar; after `:` or `=`, up to the end of the line or the next `,` or `;` | `[redacted]` |
| `Bearer` and `Basic` credentials, `--password` arguments, 4 to 8 digits after `pin` | `[redacted]` |
| A number before `EPIC` or `nanoEPIC` (also glued: `1.5EPIC`), an amount bucket such as `[<10 EPIC]`, a number after `amount`, `fee`, `balance`, `spendable` and the like, a bare decimal such as `1.5` (not `v4.1`, `1.5s` or `99.5%`) | `[amount]` |
| A number after `port` | `[redacted]` |
| Text quoted with `"` or `` ` `` | `[redacted]` |
| A URL | its scheme, host and port, without user, path, query or fragment (they can carry tokens); an onion address becomes its fingerprint |
| An email address | `[email]` |
| An IP address or host name, with its port | kept as written |
| A home folder: `/home/<user>`, `/Users/<user>`, `C:\Users\<user>`, `/root`; a UNC host | `~`; `\\[host]\` |
| An Epicbox, onion, slatepack or other base58 address or key | its first 6 and last 4 characters: `esWWab…K3oa@epicbox.example.com` (the relay in clear), `abcdef…wxyz.onion`, `epic1qpzr45…4khc` (the prefix kept too) |
| A UUID, such as a slate id | its first 8 characters: `0436430c…` |
| 32 or more hex digits | `[hex]` |
| Base64 of 40 or more characters, or any other run of 64 or more token characters that is not a URL or a path (`/…`, `~/…`) | `[redacted]` |

A fingerprint the app wrote is kept as it is.

The redaction reads at most four times the line limit of each message or value. A cut there also
drops the last 512 bytes of what the redaction produced, so no piece of a value cut in two is
written.

## Never log

Seeds, mnemonics, passwords, private keys, blinding factors, nonces, keychain masks, decrypted
Epicbox payloads, full slates, range proofs and signatures. Amounts and addresses appear at
`debug` and below only. Secret types wrap their contents so `Debug` and `Display` print
`[redacted]`. `lepic_telemetry::capture` and `assert_no_secrets` let a test check captured output
for known secrets.
