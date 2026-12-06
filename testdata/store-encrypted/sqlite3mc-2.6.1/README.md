# A database written by SQLite3MC 2.6.1

`wallet.enc.sqlite3` and its `.check` file were written by LEPIC `9ab9a926b`, which links
SQLite3MC 2.6.1 (`sqlite3mc-src` 206.1.0). Every encrypted wallet made before the 2.7.1 upgrade was
written by that version. `a_database_written_by_sqlite3mc_2_6_1_opens_with_every_page` in
`crates/lepic-store/tests/store/encrypted.rs` opens it with the current build, twice, and checks
every row.

The store key is 32 bytes of `0x5a`. The database holds one account, the `counterparty` setting and
300 settings `fixture.0000` … `fixture.0299`, enough for 116 pages of 4096 bytes.

## Why every page is sealed again

SQLite3MC 2.6.1 encrypts a page with libsodium's ChaCha20 when the CPU has SSSE3, AVX2, AVX-512 or
NEON and the page is at least 512 bytes. On a random nonce whose 32-bit block counter wraps inside
the page (about one page write in 70 million), that code and the portable code produce different key
streams. SQLite3MC 2.7.1 switches to the portable code for a wrapping counter, so a page 2.6.1 wrote
that way reads as "database disk image is malformed". LEPIC patches that switch out at build time
(`third_party/libsqlite3-sys/build.rs`, `PATCHES.md`).

A database written normally almost never holds such a page, so `generator/wrap_pages.c` seals every
page again, with 2.6.1's own cipher code, on a nonce whose counter wraps. 2.6.1 reads the result; a
stock 2.7.1 does not; the patched 2.7.1 does.

## Making it again

1. On a build that links `sqlite3mc-src` 206.1.0:
   `LEPIC_FIXTURE_OUT=<dir> cargo test -p lepic-store --test store -- --ignored write_fixture_261`.
2. Build the sealer against the 2.6.1 amalgamation from the cargo registry, with the cipher flags
   `third_party/libsqlite3-sys/build.rs` passes:

   ```sh
   A=~/.cargo/registry/src/index.crates.io-*/sqlite3mc-src-206.1.0+*/sqlite3mc/sqlite3mc_amalgamation.c
   cc -O1 -std=gnu17 -DSQLITE_CORE -DSQLITE_THREADSAFE=1 -DSQLITE_TEMP_STORE=3 \
     -DHAVE_CIPHER_AES_128_CBC=0 -DHAVE_CIPHER_AES_256_CBC=0 -DHAVE_CIPHER_SQLCIPHER=0 \
     -DHAVE_CIPHER_RC4=0 -DHAVE_CIPHER_ASCON128=0 -DHAVE_CIPHER_AEGIS=0 -DHAVE_CIPHER_CHACHA20=1 \
     -DCODEC_TYPE=CODEC_TYPE_CHACHA20 -DAMALG="\"$(echo $A)\"" generator/wrap_pages.c \
     -o wrap_pages -lpthread -lm
   ```

3. `./wrap_pages <dir>/wallet.enc.sqlite3 5a5a…5a` (64 hex digits) on an x86-64 machine with SSSE3.
   It prints `hardware chacha20: 1` and the number of pages sealed; every page must read
   differently with the portable code, or the hardware path was not used.
