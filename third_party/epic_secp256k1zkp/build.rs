// Bitcoin secp256k1-zkp bindings
// Written in 2015 by
//   Andrew Poelstra
//
// To the extent possible under law, the author(s) have dedicated all
// copyright and related and neighboring rights to this software to
// the public domain worldwide. This software is distributed without
// any warranty.
//
// You should have received a copy of the CC0 Public Domain Dedication
// along with this software.
// If not, see <http://creativecommons.org/publicdomain/zero/1.0/>.
//

//! # Build script

// Coding conventions
#![deny(non_upper_case_globals)]
#![deny(non_camel_case_types)]
#![deny(non_snake_case)]
#![deny(unused_mut)]
#![warn(missing_docs)]

fn main() {
    let mut base_config = cc::Build::new();
    base_config.include("depend/secp256k1-zkp/")
               .include("depend/secp256k1-zkp/include")
               .include("depend/secp256k1-zkp/src")
               // Upstream's configure.ac builds with -Wno-unused-function: the unity build of
               // secp256k1.c defines static helpers that no enabled module calls.
               .flag_if_supported("-Wno-unused-function")
               // Upstream compiles the library with -DSECP256K1_BUILD (Makefile.am,
               // libsecp256k1_la_CPPFLAGS). Without it include/secp256k1.h marks the API
               // arguments __nonnull__, and the compiler may then drop the library's own
               // ARG_CHECK null checks (bitcoin-core/secp256k1 ae9e648 defines it in
               // secp256k1.c for the same reason). SECP256K1_API is emptied as
               // rust-secp256k1-sys does, so the static library carries no dllexport or
               // visibility attributes into the Rust cdylib.
               .define("SECP256K1_BUILD", Some("1"))
               .define("SECP256K1_API", Some(""))
               // TODO these three should be changed to use libgmp, at least until secp PR 290 is merged
               .define("USE_NUM_NONE", Some("1"))
               .define("USE_FIELD_INV_BUILTIN", Some("1"))
               .define("USE_SCALAR_INV_BUILTIN", Some("1"))
               // TODO these should use 64-bit variants on 64-bit systems
               .define("USE_FIELD_10X26", Some("1"))
               .define("USE_SCALAR_8X32", Some("1"))
               .define("USE_ENDOMORPHISM", Some("1"))
               // These all are OK.
               .define("ENABLE_MODULE_ECDH", Some("1"))
               .define("ENABLE_MODULE_GENERATOR", Some("1"))
               .define("ENABLE_MODULE_RECOVERY", Some("1"))
               .define("ENABLE_MODULE_RANGEPROOF", Some("1"))
               .define("ENABLE_MODULE_BULLETPROOF", Some("1"))
               .define("ENABLE_MODULE_AGGSIG", Some("1"))
               .define("ENABLE_MODULE_SCHNORRSIG", Some("1"));

    // wasm32-unknown-unknown has no libc: the C code gets the declarations it needs from
    // wasm-sysroot/, and the allocator from src/wasm_alloc.rs. Other targets are unchanged.
    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_arch == "wasm32" && target_os == "unknown" {
        base_config
            .include("wasm-sysroot")
            .flag("-ffreestanding")
            .flag("-fno-builtin-malloc")
            .flag("-Wno-unused-parameter");
    }

    // secp256k1-zkp
    base_config
        .file("depend/secp256k1-zkp/contrib/lax_der_parsing.c")
        .file("depend/secp256k1-zkp/src/secp256k1.c")
        .compile("libsecp256k1.a");
}
