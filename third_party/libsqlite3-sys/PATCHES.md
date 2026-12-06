# Vendored libsqlite3-sys, built from SQLite3 Multiple Ciphers

LEPIC's rusqlite links this crate instead of crates.io's `libsqlite3-sys` (root `Cargo.toml`
`[patch.crates-io]`, ADR 0032). It compiles the SQLite3 Multiple Ciphers (SQLite3MC) amalgamation
in place of SQLite's, so every wallet database can be sealed page by page.

## Origin

- Rust bindings: crates.io `libsqlite3-sys` 0.38.2 (rusqlite 0.40.2's), MIT. Kept as published:
  `LICENSE`, `src/error.rs`, `sqlite3/bindgen_bundled_version.rs` and `_ext.rs` (generated for
  SQLite 3.53.2).
- C source: crates.io `sqlite3mc-src` 207.1.0+sqlite3mc-2.7.1-sqlite-3.54.1, a copy of the
  SQLite3MC 2.7.1 release amalgamation. `build.rs` patches one line of it (below). The crate's
  files:
  - `sqlite3mc_amalgamation.c` `065561274c387230cb32443e830b2da0bb91f3c92f495b39308e416464488a4d`
  - `sqlite3mc_amalgamation.h` `9404d6d1974fc29fdb67089dc396ae84f89e5e85cd5ba07e94cae459a51c872b`
  - `sqlite3ext.h` `48963abfefb41ac329ef9d706acb5eadba952a99a748285c9ded6b5e0942721b`

The 3.53.2 bindings serve SQLite 3.54.1: SQLite only adds to its C API, and rusqlite checks at run
time that the library is not older than its bindings.

## Changes against libsqlite3-sys 0.38.2

- `build.rs` is rewritten. It compiles `sqlite3mc_amalgamation.c` with every option 0.38.2 gives
  its bundled SQLite, plus:
  - `HAVE_CIPHER_CHACHA20=1`, `CODEC_TYPE=CODEC_TYPE_CHACHA20` and every other scheme set to 0
    (AES-128-CBC, AES-256-CBC, SQLCipher, RC4, Ascon-128, AEGIS);
  - `SQLITE_TEMP_STORE=3`: temporary tables, indices and sorts stay in memory on every target.
  - `SQLITE3MC_SECURE_MEMORY=1`: compiles SQLite3MC's secure memory, which wipes every freed
    allocation once a connection sets `PRAGMA memory_security = fill` (LEPIC's keyed connections
    do). Memory locking stays off, as SQLite3MC builds it.
  - `__STDC_NO_ATOMICS__=1`: clang refuses SQLite3MC 2.7.1's C11 atomics on a plain `int` in secure
    memory (upstream issue 321); its `__atomic` builtins do the same. Drop it with SQLite3MC 2.8.0.
  It refuses the features that would link or build anything else (system SQLite, SQLCipher,
  bindgen, loadable extensions, sessions).
- `build.rs` copies the amalgamation to `OUT_DIR` and compiles the copy with one change, in
  `chacha20_xor`: the condition
  `n >= CHACHA20_THRESHOLD && sqlite3mcChaCha20HwAccelerated() && !chacha20_counter_wraps(counter, n)`
  loses its last test. The build fails if that text is not found exactly once.
  - Why: SQLite3MC 2.6.1 encrypted a page of at least 512 bytes with libsodium's ChaCha20 when the
    CPU has SSSE3, AVX2, AVX-512 or NEON. When a page's random nonce puts its 32-bit block counter
    within a page of the wrap (about one page write in 70 million), libsodium and SQLite3MC's
    portable ChaCha20 give different key streams after the wrap. 2.7.1 takes the portable code for
    such a call, so it would read a page 2.6.1 wrote that way as corrupt. Without the test, 2.7.1
    takes libsodium for every call of at least 1024 bytes, which gives the same key stream as 2.6.1
    at every counter. This holds for pages of 1024 bytes or more: a 512-byte page that 2.6.1 sealed
    on a wrapping counter still reads as corrupt. LEPIC sets 4096-byte pages, so its databases hold
    no such page.
  - New pages are not affected: 2.7.1 draws a new nonce until the counter does not wrap.
  - Proof: `testdata/store-encrypted/sqlite3mc-2.6.1`, a database 2.6.1 wrote with every page
    sealed on a wrapping counter. Stock 2.7.1 reads it as "database disk image is malformed";
    the patched build opens it (`crates/lepic-store/tests/store/encrypted.rs`).
  - Drop the patch only when every database 2.6.1 wrote has been rewritten, or when SQLite3MC
    reads such pages itself.
- `Cargo.toml` is rewritten: the same feature names (rusqlite refers to all of them), build
  dependencies `cc` and `sqlite3mc-src` only. No OpenSSL, no bindgen.
- `src/lib.rs`: the `openssl-sys` link is removed, and `sqlite3_key_v2` and `sqlite3_rekey_v2`
  are declared, as SQLite3MC's header declares them.
- Removed: `sqlcipher/`, SQLite's own `sqlite3.c`, `sqlite3.h` and `sqlite3ext.h`, the bindgen
  wrappers, the 3.34.1 prebuilt bindings, `README.md`, `Upgrade.md`.

## Upgrading

Move rusqlite, then take the matching libsqlite3-sys release, re-apply the changes above, and pin
the newest `sqlite3mc-src` whose SQLite is not older than the bindings' version. Check that the
ChaCha20 patch still applies and that the 2.6.1 fixture test passes.
