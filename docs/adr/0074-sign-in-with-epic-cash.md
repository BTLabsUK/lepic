# ADR 0074: Sign in with Epic Cash

Status: accepted
Date: 2026-12-10

## Context

A website wants to know that a visitor holds an Epic Cash wallet, and to know the same visitor
again later, without a password or an email address. The wallet already holds a seed; a key
derived from it can sign a challenge from the site. Three things make this harder than signing a
string:

- The key must never be a funds key, and a signature must never be usable as anything else: a
  slate signature, an Epicbox challenge answer, a listing signature.
- A site must not be able to replay a signature made for another site, or made for itself
  earlier.
- The keys live in the phone or desktop app. A browser can carry the request and the answer, but
  it holds no seed.

ADR 0033 sets the rules for any new seed-derived key and tag: no new BIP32 use, one key per
purpose, tagged digests, fixed-width contexts. The October 2026 spike
(`archive/wasm-extension-spike-2026-10-31`) drafted an LNURL-auth style login with one key per
site; this record keeps that shape and moves its key out of the BIP32 tree.

## Decision

### The sign-in key

The wallet signs with one secp256k1 key per account, network and key origin:

```
sign-in key = first_valid_key(seed,
    "lepic-wallet sign-in key v1",
    account(u32 BE) ‖ net(1) ‖ SHA-256(key origin)(32) ‖ ctr)
```

This is the namespace construction of ADR 0033: keyed BLAKE2b-256 of the BIP39 entropy, with a
counter byte that takes the first valid secp256k1 scalar. `net` is `00` mainnet, `01` floonet.
The context is 37 bytes before the counter, so rule 4 holds. The key sits on no BIP32 path, so
no other wallet on the phrase reaches it, and it is not a funds key: an output's blinding factor
comes from `m/<a>/0/<c>`, and nothing in a sign-in key, its public key or its signatures says
anything about those.

The key origin is the site's own origin, or its primary origin when the site is a related origin
of another (below). The key signs only sign-in messages, under the tag below. It does no ECDH and
receives no payments (rule 1). Its compressed public key, 33 bytes in lowercase hex, is the
visitor's account id on that site. Two sites see two unrelated keys, so they cannot link a
visitor by key.

The identity is per account: two accounts of one wallet are two visitors to a site.
`lepic_wallet::namespace::sign_in_key` derives the key.

### The origin

The origin is the site, as a browser defines it: `https://` followed by the host in lowercase
ASCII (an internationalised name in its `xn--` form, labels of letters, digits and inner
hyphens), then `:port` only when the port is not 443. The host is a domain name: at least two
labels, the last one starting with a letter, and never `localhost` or a name under it. An IP
address over HTTPS is refused, so a link cannot point the wallet's fetch (below) at an address on
the user's own network. Nothing follows it: no path, no query, no trailing slash. On floonet the
wallet also takes `http://localhost` and `http://127.0.0.1`, with `:port` only when the port is
not 80, so a developer can test without a certificate; on mainnet a local origin is refused. Any
other form or scheme is refused. The wallet hashes this exact string for the key.

### Related origins

A site that moves to a new domain, or runs on several, keeps its users' account ids by naming a
primary origin. The primary serves its list of related origins at
`https://<primary>/.well-known/epic-signin`:

```json
{"v": 1, "origins": ["https://epicdex.app"]}
```

- The file is JSON, at most 16 KiB, `v` is 1 and `origins` holds at most 256 origins, each one
  valid under the rules above. Other fields are ignored. The wallet stops reading at 16 KiB and
  treats a longer answer as no answer.
- A local primary (`http://localhost` or `http://127.0.0.1`, floonet only) may list only local
  origins: a request from an `https://` origin that names a local primary is refused.
- A request from a related origin names the primary in its `primary` parameter. The wallet
  fetches the file from the primary over HTTPS (plain HTTP for a floonet local origin), follows no
  redirect, and goes on only if the file lists the requesting origin exactly.
- The wallet then derives the key for the primary origin and signs both: the requesting origin
  and the key origin. The site checks both (below).
- Only the primary's file counts. A file on the requesting origin, or on any other host, proves
  nothing, because the owner of a new domain could otherwise take the identities of any site.
- A request whose `primary` equals its own origin is a plain request: no fetch.
- With no network the wallet cannot fetch the file, so it refuses a related request offline.

For E*DEX the primary is `https://fjcnn-syaaa-aaaao-bbvrq-cai.icp0.io`; `https://epicdex.app`
signs in with the same account ids once the primary lists it.

### The message

The wallet signs this UTF-8 text, eight lines joined by `\n` with no newline at the end:

```
epic-signin/1
origin: https://epicdex.app
key-origin: https://fjcnn-syaaa-aaaao-bbvrq-cai.icp0.io
network: mainnet
key: 02<64 hex digits>
nonce: <the site's nonce>
issued-at: 2026-12-09T10:00:00Z
expires-at: 2026-12-09T10:05:00Z
```

- `origin` is the requesting origin; `key-origin` is the origin the key is derived for, equal to
  `origin` when the request names no primary.
- `network` is `mainnet` or `floonet`.
- `key` is the sign-in public key, so a signature names the key it is for.
- `nonce` is chosen by the site: 22 to 86 characters of `A-Z a-z 0-9 - _` (16 to 64 random bytes
  in base64url without padding).
- `issued-at` is the wallet's clock when the user approves; `expires-at` is copied from the
  request. Both are `YYYY-MM-DDTHH:MM:SSZ`, UTC to the second. The wallet refuses a request that
  has already expired or that expires more than 10 minutes ahead of its clock, when it reads the
  link and again when it signs.

The digest is the tagged hash LEPIC uses for the listing signature, without the domain field:

```
digest = SHA-256(SHA-256(tag) ‖ SHA-256(tag) ‖ message)    tag = "lepic/sign-in/v1"
```

The signature is ECDSA over the digest with the sign-in key, RFC 6979 nonces, low-S, in DER,
sent as lowercase hex. A verifier rejects a high-S signature, as `lepic_crypto::EcdsaSignature`
does.

The tag is new and prefix-free with every other tag (rule 3). The first line, `epic-signin/1`,
lets a person reading the text see what it is, and makes the message start differently from
every other text LEPIC signs.

### The request

The site starts a sign-in with a link, or the same link in a QR code:

```
epic-signin:?v=1&origin=https%3A%2F%2Fepicdex.app&net=mainnet
    &nonce=<nonce>&exp=2026-12-09T10%3A05%3A00Z
    &cb=https%3A%2F%2Fepicdex.app%2Fepic%2Fsignin
    &primary=https%3A%2F%2Ffjcnn-syaaa-aaaao-bbvrq-cai.icp0.io&ret=redirect
```

- The link is at most 2048 bytes. Values are form-encoded: `%XX` is a byte and `+` a space.
- `v` is 1, `net` is `mainnet` or `floonet`; the wallet refuses another value, and refuses a
  request for the other network than its own.
- `cb` starts with `origin` followed by `/`, is at most 1024 bytes of visible ASCII and holds no
  `#` and no `\`. So it names no other host and no user info.
- `primary` is optional: the primary origin of a related origin.
- `ret` is optional: `post` (the default) or `redirect`.
- Every parameter appears once; an unknown parameter is refused.

### The approval

The app shows the site's name (the origin without its scheme), large, and, for a related origin,
the primary it signs in as. The user approves or declines. Sign-in asks for no PIN: it moves no
funds and reveals only the per-site key. A request that came from a QR scan carries a short note
under the name asking the user to check it is the site they are on.

The app keeps a "Signed-in sites" list: the sites this wallet answered, by name, with the account
id and the time. "Remove site" deletes the entry from the wallet; it does not sign the user out at
the site, and a new sign-in derives the same key again.

### The answer

The answer is JSON, fields in this order:

```json
{
  "v": 1,
  "origin": "https://epicdex.app",
  "key_origin": "https://fjcnn-syaaa-aaaao-bbvrq-cai.icp0.io",
  "network": "mainnet",
  "key": "02…",
  "nonce": "…",
  "issued_at": "2026-12-09T10:00:00Z",
  "expires_at": "2026-12-09T10:05:00Z",
  "signature": "3044…"
}
```

- `ret=post`: the wallet posts it to `cb` as `application/json`. The post carries no cookie and
  no other wallet data, and follows no redirect. The wallet reads only the status: it shows
  whether the site accepted the answer (2xx) or not, and never reads the body. A post needs the network, so an offline wallet
  refuses such a request.
- `ret=redirect`: the wallet opens `cb` in the browser with `epic_signin=<answer>` added to its
  query (`?` or `&`), the answer being the JSON in base64url without padding. This suits a site
  with no server push, and works offline as long as the browser is online.

### How a site verifies

1. Look the nonce up among the ones it issued. Refuse an unknown, used or expired nonce.
2. Check `origin` equals the site's own origin, `key_origin` the origin it expects keys for (its
   primary when it has one, else its own origin), and `network` the one it asked for.
3. Check `expires_at` equals the expiry it stored with the nonce, and that `issued_at` is no
   later than now plus a small allowance for clock skew.
4. Rebuild the eight-line message from the fields, compute the digest, parse `key` as a
   compressed secp256k1 point and `signature` as DER, and verify. Refuse on any failure.
5. Mark the nonce used, in the same step that accepts it, so a second answer with the same nonce
   fails even when both arrive at once.
6. The visitor is the account with id `key`. Tie the session that asked for the nonce to it.

A site that does not run Rust can verify with any secp256k1 ECDSA library. The verifier in
`wasm/signin-verifier/` runs steps 2 and 4 in a browser; it shows that the check needs nothing
but LEPIC's pure crates, and it is not a substitute for the server checking the nonce.

### Who signs, who forwards

The seed and the sign-in keys stay in the app. Three routes carry a request to it:

- **Same device.** The site's page opens the `epic-signin:` link, or the `https` App Link
  `https://epiccash.btlabs.uk/signin?<same query>` on Android. The operating system hands it to
  the app, which signs and answers.
- **Another device.** The page shows the link as a QR code. The phone app scans it, signs and
  answers. The page learns the result from its own server.
- **Browser forwarder.** A browser extension, or a web page the app trusts, passes the request to
  the app and the answer back. The browser holds no key and signs nothing. When the browser
  forwards, the origin the app signs comes from the browser (the tab's origin), not from text the
  page wrote, so a page cannot ask for another site's signature. Not built yet.

### Replay and phishing

- A signature names its origin, key origin, network, nonce and expiry. A site accepts each nonce
  once and only before it expires, and only for its own origin and key origin. A signature for
  one site is useless at another, and the key differs too.
- A related origin gets the primary's key only when the primary lists it, so a new domain cannot
  claim another site's users by naming it as primary.
- The tag and the key keep sign-in signatures apart from every other LEPIC signature: no
  sign-in signature verifies as a slate, Epicbox or listing signature, and no other key signs a
  sign-in message.
- The QR route cannot stop a relay. A phishing page can fetch a real request from
  `shop.example` and show its QR code; the user who scans it signs in the phisher's session at
  `shop.example`. The wallet shows the origin it signs for and, on this route, asks the user to
  check it. The same-device and forwarder routes do not have this gap, because the origin comes
  from the operating system's link handler or from the browser.

### Where it lives

- `lepic-wallet::sign_in`: request parsing and checks, the related-origins check, the message,
  digest, signature and answer, and delivery through a host HTTP port.
- `lepic-ffi`: `EpicWallet::sign_in_check(link)` returns what the approval screen shows;
  `sign_in_approve(link)` signs and answers. Error kinds 129 to 135: `SignInBadLink`,
  `SignInExpired`, `SignInWrongNetwork`, `SignInNotRelated`, `SignInRelatedUnavailable`,
  `SignInSiteRefused`, `SignInSiteUnreachable`; an offline session gets `Offline` for a related
  request and for a post.
- `lepic sign-in check|approve <link>`: the same two steps on the command line, for core testing.

### Registry

ADR 0033 holds these rows:

| Entry | Type | Purpose | Owner | Status |
|---|---|---|---|---|
| `lepic-wallet sign-in key v1` ‖ account(u32 BE) ‖ net ‖ SHA-256(key origin)(32) ‖ ctr | secp256k1 | Signs sign-in messages for one key origin | `lepic-wallet::namespace` | live |
| `lepic/sign-in/v1` | ECDSA, sign-in key; digest `SHA256(SHA256(tag) ‖ SHA256(tag) ‖ message)` | The eight-line `epic-signin/1` message | `lepic-wallet::sign_in` | live |

### Vectors

`testdata/vectors/keys/sign_in_key_seed32.json` and `sign_in_key_seed16.json` give the key for
two accounts, both networks and three key origins (a plain one, the E*DEX primary and a floonet
`http://localhost:8080`). `sign_in_answers.json` gives, for four requests (plain with post, a
related origin with redirect, a primary that names itself, and a floonet local origin), the
link, the key, the message, the digest, the signature, the answer JSON and the redirect URL. The
conformance generator derives and signs on its own code path; `lepic-wallet` and the wasm
verifier replay them.

## Decisions on the open questions

The product owner decided these on 2026-12-09:

1. A payout address per site: not now. When it comes it gets its own key (rule 1).
2. Identity scope: one identity per account.
3. Domain moves: related origins, listed on the primary origin only, as above.
4. The QR route: offered, with a short note on the approval screen to check the site name.
5. Return through the browser: offered, as `ret=redirect`.
6. Local development: `http://localhost` and `http://127.0.0.1` on floonet only.
7. Names: `epic-signin:` and `epic-signin/1` as written; the `https` App Link on
   `epiccash.btlabs.uk/signin`, which already serves the app's pairing links.

## Prior art

- **Sign-In with Ethereum (EIP-4361).** A text message with domain, address, URI, version,
  chain id, nonce, issued-at and optional expiry, signed with the account's own key. This record
  takes its fields and the rule that the site checks domain and nonce. It differs in the key:
  SIWE signs with the one address that also holds funds, so every site sees the same id and can
  link a user across sites, and a signing bug touches the funds key. Here each site gets its own
  non-funds key.
- **Internet Identity (ICP).** The user's principal differs per origin, so dapps cannot link
  users, and a dapp can name a `derivationOrigin` so that a move to a new domain keeps the same
  principal, listed in `/.well-known/ii-alternative-origins` on the primary. This record takes
  both: the per-origin identity and the list on the primary.
- **LNURL-auth (LUD-04, LUD-05).** A per-site key derived from a wallet secret and the site's
  domain, signing a site-chosen `k1` that is posted to a callback. This record keeps that flow
  and the callback, and adds the origin, network and expiry to what is signed, and the domain
  separation of a tag.

## Consequences

- A site gets a stable, unlinkable account id per visitor with no password, and verifies it
  with an ordinary secp256k1 library.
- A site that moves keeps its users by listing the new origin on the old one, which must stay
  served for as long as users sign in through the new one.
- The app gains a link handler, a QR route, an approval screen and a list of signed-in sites.
- The QR route carries the relay risk above for as long as it is offered.
- With Tor on, the wallet fetches the related file and posts the answer over Tor, so a site
  reachable only on a private network cannot be reached. The CLI reaches sites directly and
  refuses with Tor expected unless `http_direct` is set (ADR 0021).

## Alternatives considered

- **A BIP32 path.** The spike put site keys at a hardened index under `m/0/1`. ADR 0033 retires
  that branch for LEPIC use: other wallets walk it.
- **One key for all sites.** As SIWE. Simpler, but sites could link users, and the one key's
  leak would sign in everywhere.
- **The Epicbox address key.** The visitor would be the address, so a site could pay or message
  them. It breaks rule 1 (that key does ECDH and holds a mailbox) and links users across sites.
- **Ed25519.** Browsers verify it through WebCrypto with no wasm. LEPIC's mailbox, listing and
  delivery keys are secp256k1, so one curve keeps one signer and one verifier.
- **Hashing the host alone.** A site on two ports or on `http` would share a key with its
  `https` self. The full origin follows the browser's own boundary.
- **The related list on the new origin.** Simpler for the site, but anyone could claim any site's
  users by serving such a file on a domain of their own.
