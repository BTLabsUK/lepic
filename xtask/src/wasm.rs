// SPDX-License-Identifier: Apache-2.0
//! The pure crates build for `wasm32-unknown-unknown`, the target a browser verifier or
//! extension runs on (ADR 0074). A build only: nothing runs, and native builds are untouched.
//!
//! The vendored secp256k1-zkp compiles its C code with clang for that target (its `build.rs`
//! and `PATCHES.md` item 9), so the check needs `clang` and an `llvm-ar`. getrandom has no
//! backend on that target unless one is chosen; the pure crates draw no OS randomness, so the
//! check picks `unsupported`, which fails at run time and only if something asks for it.

use std::{
    env,
    ffi::OsString,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};

use crate::{cargo, deps_check::PURE_CRATES};

const TARGET: &str = "wasm32-unknown-unknown";
const CC_VAR: &str = "CC_wasm32_unknown_unknown";
const AR_VAR: &str = "AR_wasm32_unknown_unknown";
const RUSTFLAGS_VAR: &str = "CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS";
const GETRANDOM_CFG: &str = "--cfg getrandom_backend=\"unsupported\"";

pub(crate) fn run(root: &Path) -> Result<()> {
    let mut command = cargo();
    command
        .args(["build", "--locked", "--target", TARGET])
        .current_dir(root);
    for package in PURE_CRATES {
        command.args(["-p", package]);
    }
    if env::var_os(CC_VAR).is_none() {
        command.env(CC_VAR, "clang");
    }
    if env::var_os(AR_VAR).is_none() {
        let path = env::var_os("PATH").unwrap_or_default();
        let ar = find_llvm_ar(env::split_paths(&path))
            .with_context(|| format!("no llvm-ar on PATH; install LLVM or set {AR_VAR} to one"))?;
        command.env(AR_VAR, ar);
    }
    command.env(RUSTFLAGS_VAR, rustflags(env::var_os(RUSTFLAGS_VAR)));
    eprintln!(
        "xtask wasm-check: {} crates for {TARGET}",
        PURE_CRATES.len()
    );
    let status = command
        .status()
        .context("could not start `cargo build --target wasm32-unknown-unknown`")?;
    if !status.success() {
        bail!(
            "the pure crates do not build for {TARGET} (needs clang, llvm-ar and \
             `rustup target add {TARGET}`)"
        );
    }
    Ok(())
}

/// The caller's flags for the target, with the getrandom backend added when they choose none.
fn rustflags(existing: Option<OsString>) -> OsString {
    let existing = existing.unwrap_or_default();
    if existing.to_string_lossy().contains("getrandom_backend") {
        return existing;
    }
    let mut flags = existing;
    if !flags.is_empty() {
        flags.push(" ");
    }
    flags.push(GETRANDOM_CFG);
    flags
}

/// `llvm-ar`, or else the highest versioned `llvm-ar-<n>`, from the first directory that has one.
fn find_llvm_ar(dirs: impl IntoIterator<Item = PathBuf>) -> Option<PathBuf> {
    for dir in dirs {
        let plain = dir.join("llvm-ar");
        if plain.is_file() {
            return Some(plain);
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let best = entries
            .filter_map(|entry| {
                let name = entry.ok()?.file_name().into_string().ok()?;
                let version: u32 = name.strip_prefix("llvm-ar-")?.parse().ok()?;
                Some(version)
            })
            .max();
        if let Some(version) = best {
            return Some(dir.join(format!("llvm-ar-{version}")));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_the_getrandom_backend_unless_one_is_chosen() {
        assert_eq!(rustflags(None), OsString::from(GETRANDOM_CFG));
        assert_eq!(
            rustflags(Some("-C opt-level=s".into())),
            OsString::from(format!("-C opt-level=s {GETRANDOM_CFG}"))
        );
        let chosen = OsString::from("--cfg getrandom_backend=\"custom\"");
        assert_eq!(rustflags(Some(chosen.clone())), chosen);
    }

    #[test]
    fn finds_plain_or_the_highest_versioned_llvm_ar() {
        let scratch = tempfile::tempdir().unwrap();
        let versioned = scratch.path().join("versioned");
        let plain = scratch.path().join("plain");
        let empty = scratch.path().join("empty");
        for dir in [&versioned, &plain, &empty] {
            std::fs::create_dir_all(dir).unwrap();
        }
        for name in ["llvm-ar-18", "llvm-ar-20", "llvm-ar-x"] {
            std::fs::write(versioned.join(name), b"").unwrap();
        }
        std::fs::write(plain.join("llvm-ar"), b"").unwrap();

        assert_eq!(
            find_llvm_ar([empty.clone(), versioned.clone(), plain.clone()]),
            Some(versioned.join("llvm-ar-20"))
        );
        assert_eq!(
            find_llvm_ar([plain.clone(), versioned.clone()]),
            Some(plain.join("llvm-ar"))
        );
        assert_eq!(find_llvm_ar([empty]), None);
    }
}
