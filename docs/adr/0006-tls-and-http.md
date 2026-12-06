# ADR 0006: rustls with aws-lc-rs, hyper for HTTP, tokio-tungstenite for websockets

Status: accepted

## Context

LEPIC needs TLS for the node API and for Epicbox. The constraints are no OpenSSL, small
binaries, and cross-compiles for Android and iOS.

Traffic recorded today can be decrypted later by a quantum computer unless the key exchange
resists it. rustls offers the hybrid group X25519MLKEM768 (X25519 combined with ML-KEM-768) with
its aws-lc-rs provider. rustls marks its ring provider deprecated from 0.23.48. aws-lc-sys 0.47
builds AWS-LC with the `cc` crate and a C compiler on every target LEPIC builds; it ships
pregenerated bindings for them, and on Windows prebuilt NASM objects, so a build needs no CMake,
NASM or bindgen.

A reqwest stack with a platform certificate verifier needs host-app work on Android (a Kotlin
component and a JVM call before the first handshake) and fails there when that work is missing.
A hyper stack with bundled roots needs none.

## Decision

- TLS is rustls with the `aws_lc_rs` provider and `prefer-post-quantum`, with
  `default-features = false`. A client offers X25519MLKEM768 first and X25519 as well, so it
  agrees a hybrid key with a server that supports it and a classical one with any other server.
  No crate in the product graph enables ring, OpenSSL or native-tls; `deny.toml` bans the
  OpenSSL and native-tls crates (ADR 0010).
- aws-lc-sys builds with its `cc` builder. Its CMake builder serves only FIPS, no-asm and
  sanitizer builds, which LEPIC does not make.
- Certificates are verified against the Mozilla roots in `webpki-roots`.
- HTTP uses `hyper` 1.x with the `hyper-util` client and `hyper-rustls` (`aws-lc-rs`,
  `http1`, `tls12`). HTTP/1.1 is the only HTTP version.
- Websockets use `tokio-tungstenite` with only the `handshake` feature, on a stream from
  `tokio-rustls`. Its built-in TLS features stay off.
- A rustls `ClientConfig` is built where it is needed (`lepic-node`'s `webpki_tls_config`), from
  an explicit `rustls::crypto::aws_lc_rs::default_provider()`, and handed to the HTTP and
  websocket clients as an explicit parameter. LEPIC installs no process-wide default provider
  (ADR 0011). `lepic serve` builds its TLS server config and its self-signed certificate
  (`rcgen`) on the same provider.
- `lepic-node` takes a node URL with `https`. Plain `http` is accepted only to a loopback host
  (`localhost`, 127.0.0.0/8, `::1`) or, when the connection runs through Tor, to an onion
  address. Any other plain-http URL fails with `PlainHttpToRemoteHost`, because a node API
  secret is sent as Basic auth on every request and plain http elsewhere would put it on the
  wire unencrypted.
- The node client sets body-size caps (8 MiB per answer) and timeouts itself on top of hyper.

## Consequences

- The host app needs no TLS setup on Android or iOS.
- Roots change only when `webpki-roots` is updated; Dependabot proposes updates (ADR 0010).
- Certificates from user-installed or enterprise CAs are not trusted. A node or mailbox with a
  private CA needs an explicit trust-anchor setting, which does not exist.
- The node client carries more code than reqwest would.
- aws-lc-rs adds to binary size and to the C build time.
- The hybrid key share adds about 1.2 KB to each ClientHello.

## Plain http to a node on the local network

Epic's node API answers plain http, and people run a node on a home network or reach it through
a tailnet. LEPIC still refuses plain http to anything but loopback and onion hosts. An app that
wants to support such a node mailboxes it itself: it listens on loopback and hands LEPIC
`http://127.0.0.1:<port>/<token>`, then passes each request on to the node. The traffic and any
node API secret cross the local network in plain http, so the app warns the user. LEPIC takes no
part in deciding what counts as local, and no other host of LEPIC gets the exception by accident.

## Related

- ADR 0010: dependency policy.
- ADR 0011: no process-wide state.
