# ADR 0072: Matching payments to orders and deposits

Status: accepted
Date: 2026-11-27

## Terms

This record uses the glossary of ADR 0066: Epicmail is the protocol, a mailbox is a server that
runs it, a slot is the box of one key on a mailbox. An epic1 request link is the payment link
with an amount, a message or both; an invoice is a payment request the payer opens or a paired
contact pushes; a checkout request is the in-person invoice code a shop's `lepic serve` issues
(ADR 0068). A stock payer is a wallet that is not LEPIC: the `epic-wallet` CLI and GUI, Stack
Wallet.

## Context

Shops and exchanges must match each incoming payment to their own order or deposit, and a point
of sale must see the exact amount. Two things were asked for: a "Payment ID" field in place of the
message, and the amount and ID locked for the payer.

A request link only fills in the payer's Send screen (ADR 0066 §2). Any wallet, or the CLI, can
send any amount with any message to the same address, so a field locked in one wallet's screen
does not bind the payment. What does bind a payment:

- **The issuer's own output.** In an invoice the issuer builds its output for the amount, so the
  amount and the slate id are fixed by Mimblewimble. LEPIC refuses an I2 that differs from the
  I1 (`crates/lepic-wallet/src/invoice.rs`).
- **The receiver's signature.** In a normal send the receiver signs S2. A receiver that does not
  sign stops the payment before any funds move.
- **The destination.** Monero exchanges moved from payment-ID fields to one address per deposit
  for this reason: the ID is where the coins go, which no payer screen can drop or retype.

The owner set two limits: no wallet field per use case, and limits, quotas and policy live in the
consumer, never in LEPIC (ADR 0036). LEPIC gives the mechanism; the service decides.

## Decision

### 1. Invoices: the strong path for LEPIC payers

Built (ADR 0068). A shop's `lepic serve` issues a checkout request per order (`POST /payments`,
`kind: invoice`, `via: in_person`). The payment id is the slate id. The shop keeps
`payment id → order number` itself, or in the payment's `metadata`. The I1's `message` is signed
by the shop and cannot be changed by the payer; the shop puts its order number there so the
buyer sees it.

- Stock payers cannot pay invoices over Epicbox. This path covers BT Wallet and LEPIC payers.
- The app shows the message of an invoice the payer opened read-only, under the label
  "Order / Payment ID". Copy only; the value could already not change.

### 2. The payment check: the receiver's veto, for every payer

New. One hook in `lepic-wallet`, asked before the wallet signs a new S1 that nobody asked for:

```rust
pub struct IncomingPayment {
    pub slate_id: SlateId,
    pub account: AccountIndex,
    pub amount: Amount,          // what this wallet would receive
    pub message: Option<String>, // the payer's signed slate message
    pub via: Via,                // Epicbox, Http, Tor, Epic1, Contact
    pub from: Option<String>,    // the sender's Epicbox address, or the contact id
}

pub enum Verdict { Take, Refuse { note: Option<String> } }

pub trait PaymentCheck: Send + Sync + 'static {
    fn check<'a>(&'a self, payment: &'a IncomingPayment) -> BoxFuture<'a, Verdict>;
}

impl Wallet { pub fn set_payment_check(&self, check: Option<Arc<dyn PaymentCheck>>); }
```

- **When.** Once per new slate id, on each of the four lanes that take an S1: the legacy
  Epicbox address, the HTTP and Tor foreign API, the epic1 address and a contact's slot. After
  `refuse_unsolicited_payments` and the open receipt caps, before anything is signed or stored.
  An S1 answered before gets its stored S2 again without a second check. With no check set, the
  wallet takes payments as it does today.
- **Not asked.** The wallet's own sends and invoices and their answers, listing S1s, and slates
  the user takes by hand.
- **Verdicts on each lane.**

  | Lane | `Take` | `Refuse` |
  |---|---|---|
  | Legacy Epicbox | signed and answered | acknowledged, nothing sent back (ADR 0062) |
  | HTTP, Tor | signed and answered | the request fails at once with the note, as a top-level JSON-RPC `error` (code -32001, message `slate refused: <note>`) that a stock wallet prints |
  | epic1 | signed and answered | a sealed `declined` with the note goes to the payer's reply slot (ADR 0045) |
  | Contact slot | signed and answered | a sealed `declined` with the note goes to the contact |

- **No answer is `Take`.** A check that gives no verdict within 10 s counts as `Take`, and so
  does any answer serve cannot use (below). A consumer that is down leaves the wallet taking
  payments as it does with no check set: no payment waits on it and no payer's coins are held.
  The consumer settles by hand what it would have refused.
- **Refused once.** An epic1 payment the wallet refused is refused again from the stored
  refusal when another mailbox offers a copy of it; the check is not asked twice, and the copy is
  not taken later.
- **The note.** At most 120 bytes of UTF-8 without control characters; a longer one is cut at a
  character boundary. It travels as a new optional `note` key of the `declined` notice and in the
  HTTP error text. Readers that predate it ignore the key and cancel as before. A payer on this
  version keeps the note beside `receiver_declined_at` and shows it as the receiver's words.
  The note reaches the payer over HTTP, Tor, an epic1 reply slot and a contact slot. It does not
  reach a legacy Epicbox payer, who gets nothing back, nor an epic1 payer on the direct route,
  whose refusal carries no text. Log lines and error messages leave it out
  (`docs/logging.md`). A declined send is erased, so the payer reads the note from the
  `payment_declined` event (`DeclinedPayment.note`, serve `declined_note`), from the 404
  `payment_declined` problem and from the CLI error; the error's own accessor holds it only for
  the request that failed. Over HTTP and Tor the send is not erased: the payer reads the note
  in that error, and serve in the payment's `delivery.error`. Bidirectional controls and
  invisible format characters (U+200B–200F, U+202A–202E, U+2060, U+2066–2069, U+FEFF) are
  dropped with the control characters.
- **Serve.** The setting `payment_check_url` makes serve ask the consumer. Serve posts the
  payment to the URL, signed as its webhooks are (ADR 0058 §2: Standard Webhooks headers, the
  same secret file, the same address rules, `payment_check_allow_private` for a receiver on the
  same host):

  ```json
  {"type": "payment.check",
   "data": {"id": "<slate id>", "account": "default", "amount": "12.50000000",
            "their_message": "order 1042", "via": "epicbox",
            "counterparty": {"address": "es…@epicbox.example"}}}
  ```

  The consumer answers within 10 s with `200 {"decision": "take"}` or
  `200 {"decision": "refuse", "note": "Order 1042 is 12.5 EPIC"}`. Anything else (another
  status, a timeout, a body serve cannot read, a consumer that is down) is `Take`, logged as a
  warning. Unset, serve takes every payment, as today.

LEPIC decides nothing here. Matching, amounts, expiry and duplicates are the consumer's rules.

### 3. Stock payers over Epicbox

A wallet has one legacy Epicbox address, the default account's. A stock payer sends a plain S1
there, with the message its wallet lets it type.

- **What works.** The payment check sees the amount and the message and can refuse. Over HTTP or
  Tor the payer sees the refusal at once, with the note: a stock `epic-wallet` prints
  `Error: -32001, Message: slate refused: <note>`.
- **What does not.** Over Epicbox a refusal is silent: stock wallets read no notices, so the
  payer's send waits, with its coins locked, until the payer cancels it. Nothing locks the amount
  or the ID in a stock wallet, and nothing makes the payer type the order number.
- **Advice for services.** Over Epicbox, take a payment whose message does not match and settle
  it by hand or refund it, rather than refuse it. Refuse over Epicbox only what must never be
  taken. A wallet per customer gives each customer an Epicbox address of their own; it suits a
  few large accounts, not one deposit per order.

### 4. The request link stays as it is

No "Payment ID" field and no tag. The amount and message of an epic1 request link stay editable
in the payer's Send screen and keep their labels (ADR 0066 §2). A link key LEPIC does not know,
such as `t`, is ignored and the link is paid as the same link without it.

## Consequences

- One wire addition, ignorable: the `note` key of `declined`. Vectors are generated for the
  notice.
- No store migration. The refusal note is a settings row.
- A service with a check sees every new payment before it is signed and can refuse it. While its
  consumer is down, payments are taken unchecked, as with no check set.
- A paired contact's S1 is checked like any other.

## Alternatives considered

- **A "Payment ID" field locked in the wallet.** Binds nothing: any other wallet sends what it
  likes.
- **A held S1 approved later through the API** (`POST /payments/{id}/accept`). Needs stored
  pending S1s, a new state and a route back for the answer; an HTTP payer cannot wait for it.
- **A slot per order or per customer** (ADR 0054 link tags, ADR 0063 §7). A slot per tag costs a
  watched slot each; ADR 0066 removed it for that reason.
- **An account per customer.** Gives each an epic1 address today, but splits the balance across
  accounts and costs a slot each.
- **A tag in the HTTP path** (`https://host/<tag>/v2/foreign`) for stock HTTP payers. Possible
  later; most stock payers use Epicbox.
- **An epic1 link tag (`t=`, tail record `0x82`) and a `Wait` verdict.** Built, then removed
  before release: the tag repeated what an invoice's message does; `Wait` held payers' coins.

## Related

- ADR 0036: policy values are host parameters.
- ADR 0045: the `declined` notice and the epic1 refusal.
- ADR 0058: webhooks, whose signing and address rules the check reuses.
- ADR 0062: nothing goes back on the legacy Epicbox address.
- ADR 0066: one epic1 address per account; this record leaves its §2 as it is.
- ADR 0068: checkout requests.
