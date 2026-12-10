// SPDX-License-Identifier: Apache-2.0
//! Keys of the LEPIC namespace: the keys LEPIC adds that `epic-wallet` has no use for, each the
//! keyed BLAKE2b-256 of the seed over its own versioned label and a fixed-width context. Nothing
//! here sits on a BIP32 path, so no key of this module can equal an output or address key.
//!
//! Each key has one function and one label here; nothing else derives them.

use blake2::Blake2bMac;
use blake2::digest::consts::U32;
use blake2::digest::{FixedOutput, KeyInit, Update};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use lepic_contact::{EncSecretKey, Network};
use lepic_crypto::{PublicKey, SecretKey};
use lepic_keychain::Seed;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::WalletError;

/// The key of a listing address: context `service_key (33) || generation (u32 BE) || counter (u8)`,
/// the counter from 0 up to the first output that is a valid secp256k1 key.
pub const LISTING_KEY_LABEL: &[u8] = b"lepic-wallet listing key v1";

/// The Ed25519 key that signs a device-link hello: no context. Every install of one phrase
/// derives the same key, so a valid signature proves the same phrase.
pub const DEVICE_LINK_KEY_LABEL: &[u8] = b"lepic-wallet device link key v1";

/// The Ed25519 seed of the wallet's onion service (ADR 0044): no context. It is off the
/// payment-proof key, so the Epicbox and payment-proof addresses do not give the onion.
pub const ONION_KEY_LABEL: &[u8] = b"lepic-wallet onion key v1";

/// The Ed25519 seed of the certificate key of `serve`'s owner TLS listener (ADR 0050): no
/// context. A restore from the phrase gives the same key, so clients keep their pin.
pub const API_TLS_KEY_LABEL: &[u8] = b"lepic-wallet api tls v1";

/// What device-link signatures are made over: this tag, then the transcript.
pub const DEVICE_LINK_TAG: &[u8] = b"lepic/device-link/v1";

/// The X25519 key that opens envelopes sealed to one address of an account: context
/// `account (u32 BE) || net || kind`, 6 bytes ([`SealKeyKind`]). For the epic1 kind it is the key
/// of the address at index 0.
pub const SEAL_KEY_LABEL: &[u8] = b"lepic-wallet seal key v1";

/// The X25519 key of the epic1 address at index 1 and up: context
/// `account (u32 BE) || net || index (u32 BE)`, 9 bytes. Index 0 takes [`SEAL_KEY_LABEL`].
pub const EPIC1_SEAL_KEY_LABEL: &[u8] = b"lepic-wallet epic1 seal key v1";

/// The secp256k1 delivery key of an epic1 address, at every index: context
/// `account (u32 BE) || net || index (u32 BE) || counter (u8)`, 10 bytes. The counter counts from
/// 0 to the first valid key.
pub const EPIC1_DELIVERY_KEY_LABEL: &[u8] = b"lepic-wallet epic1 delivery key v1";

/// The throwaway Epicbox mailbox for the answer to one slate: context
/// `account (u32 BE) || net || slate_id (16) || counter (u8)`, 22 bytes.
pub const REPLY_MAILBOX_LABEL: &[u8] = b"lepic-wallet reply mailbox v1";

/// The Epicbox key of the one reply mailbox slot an account shares among its shared-slot
/// in-person codes: context `account (u32 BE) || net`, 5 bytes. No slate id, so every such code
/// of the account names the same slot.
pub const SHARED_REPLY_MAILBOX_LABEL: &[u8] = b"lepic-wallet shared reply mailbox v1";

/// The payer's one-time key of one epic1 payment, which the payee's receipt names: context
/// `account (u32 BE) || net || slate_id (16) || counter (u8)`, 22 bytes.
pub const RECEIPT_PAYER_KEY_LABEL: &[u8] = b"lepic-wallet receipt payer key v1";

/// The Epicbox `from` key of the posts of one payment to another party's mailbox: context
/// `account (u32 BE) || net || payment_id (16) || role || counter (u8)`, 23 bytes
/// ([`PostRole`]).
pub const POST_KEY_LABEL: &[u8] = b"lepic-wallet post key v1";

/// The key an account signs in to one site with (ADR 0074): context
/// `account (u32 BE) || net || SHA-256(key origin) (32) || counter (u8)`, 38 bytes. The key
/// origin is the site's origin, or the primary origin that lists it.
pub const SIGN_IN_KEY_LABEL: &[u8] = b"lepic-wallet sign-in key v1";

/// What a check code hashes: this tag, then the receiver's public excess (33 bytes, compressed).
pub const CHECK_CODE_TAG: &[u8] = b"epic-check/1";

/// Which address of an account a seal key opens envelopes for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SealKeyKind {
    /// The account's epic1 address.
    Epic1,
    /// The onion listener.
    Onion,
    /// The plain web listener.
    Web,
    /// The account's Epicbox payments address: its marker advertises the public key, which is
    /// not the epic1's, so the two addresses are not linkable.
    Epicbox,
}

impl SealKeyKind {
    /// The byte of the derivation context.
    pub fn byte(self) -> u8 {
        match self {
            Self::Epic1 => 0x00,
            Self::Onion => 0x01,
            Self::Web => 0x02,
            Self::Epicbox => 0x03,
        }
    }
}

/// Which side of a slate a post key posts for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PostRole {
    /// The party that started the slate.
    Initiator,
    /// The party that answers it.
    Responder,
}

impl PostRole {
    /// The byte of the derivation context.
    pub fn byte(self) -> u8 {
        match self {
            Self::Initiator => 0x00,
            Self::Responder => 0x01,
        }
    }
}

/// A listing of this wallet with a name service: the service's key and the generation of the
/// listing, raised after each leave so a new listing gets a new key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Listing {
    service_key: PublicKey,
    generation: u32,
}

impl Listing {
    pub fn new(service_key: PublicKey, generation: u32) -> Self {
        Self {
            service_key,
            generation,
        }
    }

    /// Fails with [`WalletError::InvalidListing`] unless `service_key` is a compressed secp256k1 key.
    pub fn from_bytes(service_key: &[u8], generation: u32) -> Result<Self, WalletError> {
        if service_key.len() != 33 {
            return Err(WalletError::InvalidListing);
        }
        let service_key =
            PublicKey::from_bytes(service_key).map_err(|_| WalletError::InvalidListing)?;
        Ok(Self::new(service_key, generation))
    }

    /// [`Self::from_bytes`] of `service_key` written as 66 hex digits.
    pub fn from_hex(service_key: &str, generation: u32) -> Result<Self, WalletError> {
        let bytes = lepic_crypto::hex::decode_array::<33>(service_key)
            .map_err(|_| WalletError::InvalidListing)?;
        Self::from_bytes(&bytes, generation)
    }

    pub fn service_key(&self) -> &PublicKey {
        &self.service_key
    }

    pub fn generation(&self) -> u32 {
        self.generation
    }

    pub(crate) fn to_stored(self) -> lepic_store::ReceiveListing {
        lepic_store::ReceiveListing {
            service_key: self.service_key.to_bytes(),
            generation: self.generation,
        }
    }

    /// The listing `stored` names; a stored service key that is no curve point is damage,
    /// reported as such rather than read as no listing.
    pub(crate) fn from_stored(
        stored: &lepic_store::ReceiveListing,
    ) -> Result<Self, lepic_store::StoreError> {
        PublicKey::from_bytes(&stored.service_key)
            .map(|service_key| Self::new(service_key, stored.generation))
            .map_err(|_| lepic_store::StoreError::Corrupt {
                record: lepic_store::Record::Transaction,
                field: "receive listing",
            })
    }
}

/// BLAKE2b-256 keyed by the seed over `label` and then each part of `context`.
fn namespace_hash(
    seed: &Seed,
    label: &[u8],
    context: &[&[u8]],
) -> Result<Zeroizing<[u8; 32]>, WalletError> {
    let mut mac =
        <Blake2bMac<U32> as KeyInit>::new_from_slice(seed.expose_bytes()).map_err(|_| {
            WalletError::StoredSeed(lepic_keychain::MnemonicError::EntropyLength {
                actual: seed.expose_bytes().len(),
            })
        })?;
    mac.update(label);
    for part in context {
        mac.update(part);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    mac.finalize_into((&mut *out).into());
    Ok(out)
}

/// The secret key of `listing`'s address.
pub(crate) fn listing_key(seed: &Seed, listing: &Listing) -> Result<SecretKey, WalletError> {
    let service_key = listing.service_key.to_bytes();
    let generation = listing.generation.to_be_bytes();
    for counter in 0..=u8::MAX {
        let bytes = namespace_hash(
            seed,
            LISTING_KEY_LABEL,
            &[&service_key, &generation, &[counter]],
        )?;
        if let Ok(key) = SecretKey::from_array(*bytes) {
            return Ok(key);
        }
    }
    Err(WalletError::InvalidListing)
}

/// The device-link key of the wallet of `seed`.
pub(crate) fn device_link_key(seed: &Seed) -> Result<SigningKey, WalletError> {
    let bytes = namespace_hash(seed, DEVICE_LINK_KEY_LABEL, &[])?;
    Ok(SigningKey::from_bytes(&bytes))
}

/// The seed of the onion key of the wallet of `seed`.
pub(crate) fn onion_seed(seed: &Seed) -> Result<Zeroizing<[u8; 32]>, WalletError> {
    namespace_hash(seed, ONION_KEY_LABEL, &[])
}

/// The seed of the owner TLS certificate key of the wallet of `seed`.
pub(crate) fn api_tls_seed(seed: &Seed) -> Result<Zeroizing<[u8; 32]>, WalletError> {
    namespace_hash(seed, API_TLS_KEY_LABEL, &[])
}

/// The first valid secp256k1 key of `label` and `context`, followed by a counter from 0 up.
fn first_valid_key(seed: &Seed, label: &[u8], context: &[&[u8]]) -> Result<SecretKey, WalletError> {
    for counter in 0..=u8::MAX {
        let counter = [counter];
        let parts: Vec<&[u8]> = context.iter().copied().chain([&counter[..]]).collect();
        let bytes = namespace_hash(seed, label, &parts)?;
        if let Ok(key) = SecretKey::from_array(*bytes) {
            return Ok(key);
        }
    }
    Err(WalletError::NoValidKey)
}

/// The seal key of `kind` for `account` on `network`; its public key is X25519 of the secret
/// and the base point. For [`SealKeyKind::Epic1`] it is the address at index 0;
/// [`epic1_seal_key`] gives every index.
pub fn seal_key(
    seed: &Seed,
    account: u32,
    network: Network,
    kind: SealKeyKind,
) -> Result<EncSecretKey, WalletError> {
    let bytes = namespace_hash(
        seed,
        SEAL_KEY_LABEL,
        &[&account.to_be_bytes(), &[network.byte()], &[kind.byte()]],
    )?;
    Ok(EncSecretKey::from_bytes(*bytes))
}

/// The seal key of the epic1 address `index` of `account` on `network`. Index 0 is
/// [`seal_key`] of [`SealKeyKind::Epic1`], the address earlier builds show.
pub fn epic1_seal_key(
    seed: &Seed,
    account: u32,
    network: Network,
    index: u32,
) -> Result<EncSecretKey, WalletError> {
    if index == 0 {
        return seal_key(seed, account, network, SealKeyKind::Epic1);
    }
    let bytes = namespace_hash(
        seed,
        EPIC1_SEAL_KEY_LABEL,
        &[
            &account.to_be_bytes(),
            &[network.byte()],
            &index.to_be_bytes(),
        ],
    )?;
    Ok(EncSecretKey::from_bytes(*bytes))
}

/// The delivery key of the epic1 address `index` of `account` on `network`.
pub fn epic1_delivery_key(
    seed: &Seed,
    account: u32,
    network: Network,
    index: u32,
) -> Result<SecretKey, WalletError> {
    first_valid_key(
        seed,
        EPIC1_DELIVERY_KEY_LABEL,
        &[
            &account.to_be_bytes(),
            &[network.byte()],
            &index.to_be_bytes(),
        ],
    )
}

/// The reply mailbox key of `account` on `network` for the slate `slate_id`.
pub fn reply_mailbox_key(
    seed: &Seed,
    account: u32,
    network: Network,
    slate_id: &[u8; 16],
) -> Result<SecretKey, WalletError> {
    first_valid_key(
        seed,
        REPLY_MAILBOX_LABEL,
        &[&account.to_be_bytes(), &[network.byte()], slate_id],
    )
}

/// The payer key of `account` on `network` for the epic1 payment of the slate `slate_id`.
pub fn receipt_payer_key(
    seed: &Seed,
    account: u32,
    network: Network,
    slate_id: &[u8; 16],
) -> Result<SecretKey, WalletError> {
    first_valid_key(
        seed,
        RECEIPT_PAYER_KEY_LABEL,
        &[&account.to_be_bytes(), &[network.byte()], slate_id],
    )
}

/// The key of the reply mailbox slot `account` on `network` shares among its shared-slot
/// in-person codes.
pub fn shared_reply_mailbox_key(
    seed: &Seed,
    account: u32,
    network: Network,
) -> Result<SecretKey, WalletError> {
    first_valid_key(
        seed,
        SHARED_REPLY_MAILBOX_LABEL,
        &[&account.to_be_bytes(), &[network.byte()]],
    )
}

/// The sign-in key of `account` on `network` for the site whose key origin is `key_origin`
/// (ADR 0074). Each origin gets its own key, so two sites cannot link one wallet's sign-ins.
pub fn sign_in_key(
    seed: &Seed,
    account: u32,
    network: Network,
    key_origin: &str,
) -> Result<SecretKey, WalletError> {
    let origin_hash: [u8; 32] = Sha256::digest(key_origin.as_bytes()).into();
    first_valid_key(
        seed,
        SIGN_IN_KEY_LABEL,
        &[&account.to_be_bytes(), &[network.byte()], &origin_hash],
    )
}

/// The post key of `account` on `network` for the payment `payment_id` in `role`.
pub fn post_key(
    seed: &Seed,
    account: u32,
    network: Network,
    payment_id: &[u8; 16],
    role: PostRole,
) -> Result<SecretKey, WalletError> {
    first_valid_key(
        seed,
        POST_KEY_LABEL,
        &[
            &account.to_be_bytes(),
            &[network.byte()],
            payment_id,
            &[role.byte()],
        ],
    )
}

/// The four-digit check code of an answer: the first 4 bytes of
/// `SHA-256("epic-check/1" || excess)`, big-endian, modulo 10,000, with leading zeros. `excess`
/// is the 33-byte public excess of the party that answered: the payer's in an I2, the
/// receiver's in an S2.
pub fn check_code(excess: &PublicKey) -> String {
    let digest = Sha256::new()
        .chain_update(CHECK_CODE_TAG)
        .chain_update(excess.to_bytes())
        .finalize();
    let first = digest.first_chunk::<4>().copied().unwrap_or_default();
    format!("{:04}", u32::from_be_bytes(first) % 10_000)
}

fn device_link_message(transcript: &[u8]) -> Vec<u8> {
    [DEVICE_LINK_TAG, transcript].concat()
}

/// The device-link signature of `transcript` by the wallet of `seed`.
pub(crate) fn device_link_sign(seed: &Seed, transcript: &[u8]) -> Result<[u8; 64], WalletError> {
    Ok(device_link_key(seed)?
        .sign(&device_link_message(transcript))
        .to_bytes())
}

/// Whether `signature` is the device-link signature of `transcript` by `key`.
pub fn device_link_verifies(key: &VerifyingKey, transcript: &[u8], signature: &[u8]) -> bool {
    let Ok(signature) = Signature::from_slice(signature) else {
        return false;
    };
    key.verify_strict(&device_link_message(transcript), &signature)
        .is_ok()
}

#[cfg(test)]
mod tests {
    // Tests may unwrap and panic (docs/rules.md).
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;

    fn seed(byte: u8) -> Seed {
        Seed::from_entropy(&[byte; 32]).unwrap()
    }

    fn service_key(byte: u8) -> PublicKey {
        PublicKey::from_secret_key(&SecretKey::from_array([byte; 32]).unwrap()).unwrap()
    }

    #[test]
    fn a_stored_listing_reads_back_and_a_damaged_service_key_is_reported() {
        let listing = Listing::new(service_key(9), 3);
        assert_eq!(Listing::from_stored(&listing.to_stored()).unwrap(), listing);
        let damaged = lepic_store::ReceiveListing {
            service_key: [0; 33],
            generation: 3,
        };
        assert!(matches!(
            Listing::from_stored(&damaged),
            Err(lepic_store::StoreError::Corrupt {
                field: "receive listing",
                ..
            })
        ));
    }

    #[test]
    fn a_listing_key_is_the_keyed_hash_of_its_label_and_context() {
        let listing = Listing::new(service_key(9), 3);
        let mut mac = <Blake2bMac<U32> as KeyInit>::new_from_slice(&[1; 32]).unwrap();
        mac.update(b"lepic-wallet listing key v1");
        mac.update(&service_key(9).to_bytes());
        mac.update(&[0, 0, 0, 3]);
        mac.update(&[0]);
        let expected: [u8; 32] = mac.finalize_fixed().into();
        assert_eq!(
            listing_key(&seed(1), &listing).unwrap().expose_bytes(),
            &expected
        );
    }

    #[test]
    fn listing_keys_differ_by_seed_service_and_generation() {
        let key = |seed_byte, key_byte, generation| {
            *listing_key(
                &seed(seed_byte),
                &Listing::new(service_key(key_byte), generation),
            )
            .unwrap()
            .expose_bytes()
        };
        let base = key(1, 9, 0);
        assert_eq!(base, key(1, 9, 0));
        assert_ne!(base, key(2, 9, 0));
        assert_ne!(base, key(1, 8, 0));
        assert_ne!(base, key(1, 9, 1));
    }

    #[test]
    fn a_listing_needs_a_compressed_curve_point() {
        assert!(Listing::from_bytes(&service_key(9).to_bytes(), 0).is_ok());
        assert!(matches!(
            Listing::from_bytes(&[2; 32], 0),
            Err(WalletError::InvalidListing)
        ));
        let mut off_curve = [0u8; 33];
        off_curve[0] = 2;
        off_curve[32] = 7;
        assert!(Listing::from_bytes(&off_curve, 0).is_err());
    }

    #[test]
    fn device_link_signatures_verify_only_for_the_same_phrase_and_transcript() {
        let signature = device_link_sign(&seed(1), b"hello").unwrap();
        let own = device_link_key(&seed(1)).unwrap().verifying_key();
        let other = device_link_key(&seed(2)).unwrap().verifying_key();
        assert!(device_link_verifies(&own, b"hello", &signature));
        assert!(!device_link_verifies(&own, b"hellp", &signature));
        assert!(!device_link_verifies(&other, b"hello", &signature));
        assert!(!device_link_verifies(&own, b"hello", &signature[..63]));
        // The tag is part of what is signed: the bare transcript does not verify.
        let bare = device_link_key(&seed(1)).unwrap().sign(b"hello").to_bytes();
        assert!(!device_link_verifies(&own, b"hello", &bare));
    }

    #[test]
    fn the_device_link_key_is_the_keyed_hash_of_its_label() {
        let mut mac = <Blake2bMac<U32> as KeyInit>::new_from_slice(&[1; 32]).unwrap();
        mac.update(b"lepic-wallet device link key v1");
        let expected: [u8; 32] = mac.finalize_fixed().into();
        assert_eq!(device_link_key(&seed(1)).unwrap().to_bytes(), expected);
    }

    #[test]
    fn the_onion_seed_is_the_keyed_hash_of_its_label() {
        let mut mac = <Blake2bMac<U32> as KeyInit>::new_from_slice(&[1; 32]).unwrap();
        mac.update(b"lepic-wallet onion key v1");
        let expected: [u8; 32] = mac.finalize_fixed().into();
        assert_eq!(*onion_seed(&seed(1)).unwrap(), expected);
        assert_ne!(*onion_seed(&seed(2)).unwrap(), expected);
    }

    #[test]
    fn the_api_tls_seed_is_the_keyed_hash_of_its_label() {
        let mut mac = <Blake2bMac<U32> as KeyInit>::new_from_slice(&[1; 32]).unwrap();
        mac.update(b"lepic-wallet api tls v1");
        let expected: [u8; 32] = mac.finalize_fixed().into();
        assert_eq!(*api_tls_seed(&seed(1)).unwrap(), expected);
        assert_ne!(*api_tls_seed(&seed(2)).unwrap(), expected);
    }

    fn keyed(label: &[u8], context: &[&[u8]]) -> [u8; 32] {
        let mut mac = <Blake2bMac<U32> as KeyInit>::new_from_slice(&[1; 32]).unwrap();
        mac.update(label);
        for part in context {
            mac.update(part);
        }
        mac.finalize_fixed().into()
    }

    #[test]
    fn a_seal_key_is_the_keyed_hash_of_its_label_and_context() {
        let key = seal_key(&seed(1), 7, Network::Floonet, SealKeyKind::Onion).unwrap();
        let expected = keyed(b"lepic-wallet seal key v1", &[&[0, 0, 0, 7], &[1], &[1]]);
        assert_eq!(
            key.public_key(),
            EncSecretKey::from_bytes(expected).public_key()
        );
        let at = epic1_seal_key(&seed(1), 7, Network::Floonet, 0x0102_0304).unwrap();
        let expected = keyed(
            b"lepic-wallet epic1 seal key v1",
            &[&[0, 0, 0, 7], &[1], &[1, 2, 3, 4]],
        );
        assert_eq!(
            at.public_key(),
            EncSecretKey::from_bytes(expected).public_key()
        );
        let public = |account, network, kind| {
            *seal_key(&seed(1), account, network, kind)
                .unwrap()
                .public_key()
                .as_bytes()
        };
        let base = public(0, Network::Mainnet, SealKeyKind::Epic1);
        assert_ne!(base, public(1, Network::Mainnet, SealKeyKind::Epic1));
        assert_ne!(base, public(0, Network::Floonet, SealKeyKind::Epic1));
        assert_ne!(base, public(0, Network::Mainnet, SealKeyKind::Onion));
        assert_ne!(base, public(0, Network::Mainnet, SealKeyKind::Web));
        assert_ne!(base, public(0, Network::Mainnet, SealKeyKind::Epicbox));
    }

    #[test]
    fn epic1_seal_key_index_0_is_the_seal_key_and_each_index_its_own() {
        let public = |account, network, index| {
            *epic1_seal_key(&seed(1), account, network, index)
                .unwrap()
                .public_key()
                .as_bytes()
        };
        let base = public(0, Network::Mainnet, 0);
        assert_eq!(
            base,
            *seal_key(&seed(1), 0, Network::Mainnet, SealKeyKind::Epic1)
                .unwrap()
                .public_key()
                .as_bytes()
        );
        let index_0 = keyed(b"lepic-wallet seal key v1", &[&[0, 0, 0, 0], &[0], &[0]]);
        assert_eq!(
            base,
            *EncSecretKey::from_bytes(index_0).public_key().as_bytes()
        );
        let indexes = [1, 2, 50, u32::MAX];
        for index in indexes {
            let key = public(0, Network::Mainnet, index);
            assert_ne!(key, base);
            assert_ne!(key, public(1, Network::Mainnet, index));
            assert_ne!(key, public(0, Network::Floonet, index));
        }
        let all: std::collections::BTreeSet<_> = indexes
            .iter()
            .map(|index| public(0, Network::Mainnet, *index))
            .collect();
        assert_eq!(all.len(), indexes.len());
        // Account 1 index 0 and account 0 index 1 are apart: the fields have a fixed width.
        assert_ne!(
            public(1, Network::Mainnet, 0),
            public(0, Network::Mainnet, 1)
        );
    }

    #[test]
    fn the_epic1_delivery_key_is_the_keyed_hash_of_its_label_and_context() {
        let label = b"lepic-wallet epic1 delivery key v1";
        for index in [0u32, 9] {
            let key = epic1_delivery_key(&seed(1), 2, Network::Floonet, index).unwrap();
            let expected = keyed(label, &[&[0, 0, 0, 2], &[1], &index.to_be_bytes(), &[0]]);
            assert_eq!(key.expose_bytes(), &expected);
        }
        let first = *epic1_delivery_key(&seed(1), 2, Network::Floonet, 0)
            .unwrap()
            .expose_bytes();
        for other in [
            epic1_delivery_key(&seed(1), 2, Network::Mainnet, 0),
            epic1_delivery_key(&seed(1), 3, Network::Floonet, 0),
            epic1_delivery_key(&seed(1), 2, Network::Floonet, 1),
        ] {
            assert_ne!(other.unwrap().expose_bytes(), &first);
        }
    }

    #[test]
    fn mailbox_keys_are_the_keyed_hash_of_their_label_and_context() {
        let slate_id = [0x5a; 16];
        let reply = reply_mailbox_key(&seed(1), 1, Network::Floonet, &slate_id).unwrap();
        let expected = keyed(
            b"lepic-wallet reply mailbox v1",
            &[&[0, 0, 0, 1], &[1], &slate_id, &[0]],
        );
        assert_eq!(reply.expose_bytes(), &expected);

        let shared = shared_reply_mailbox_key(&seed(1), 1, Network::Floonet).unwrap();
        let expected = keyed(
            b"lepic-wallet shared reply mailbox v1",
            &[&[0, 0, 0, 1], &[1], &[0]],
        );
        assert_eq!(shared.expose_bytes(), &expected);
        for other in [
            shared_reply_mailbox_key(&seed(1), 2, Network::Floonet),
            shared_reply_mailbox_key(&seed(1), 1, Network::Mainnet),
        ] {
            assert_ne!(other.unwrap().expose_bytes(), shared.expose_bytes());
        }

        let post = post_key(
            &seed(1),
            1,
            Network::Floonet,
            &slate_id,
            PostRole::Responder,
        )
        .unwrap();
        let expected = keyed(
            b"lepic-wallet post key v1",
            &[&[0, 0, 0, 1], &[1], &slate_id, &[1], &[0]],
        );
        assert_eq!(post.expose_bytes(), &expected);
    }

    #[test]
    fn post_keys_differ_by_role() {
        let key = |role| {
            *post_key(&seed(1), 0, Network::Mainnet, &[1; 16], role)
                .unwrap()
                .expose_bytes()
        };
        assert_ne!(key(PostRole::Initiator), key(PostRole::Responder));
    }

    #[test]
    fn a_check_code_is_four_digits_of_the_tagged_hash() {
        let excess = service_key(9);
        let digest = Sha256::new()
            .chain_update(b"epic-check/1")
            .chain_update(excess.to_bytes())
            .finalize();
        let number = u32::from_be_bytes(*digest.first_chunk::<4>().unwrap());
        let code = check_code(&excess);
        assert_eq!(code.len(), 4);
        assert_eq!(code.parse::<u32>().unwrap(), number % 10_000);
    }

    #[test]
    fn a_sign_in_key_is_the_keyed_hash_of_account_network_and_origin_hash() {
        let public = |account, network, origin: &str| {
            PublicKey::from_secret_key(&sign_in_key(&seed(1), account, network, origin).unwrap())
                .unwrap()
        };
        let origin = "https://shop.example";
        let origin_hash: [u8; 32] = Sha256::digest(origin.as_bytes()).into();
        let expected = keyed(
            b"lepic-wallet sign-in key v1",
            &[&[0, 0, 0, 7], &[1], &origin_hash, &[0]],
        );
        let base = public(7, Network::Floonet, origin);
        assert_eq!(
            base,
            PublicKey::from_secret_key(&SecretKey::from_array(expected).unwrap()).unwrap()
        );
        assert_ne!(base, public(8, Network::Floonet, origin));
        assert_ne!(base, public(7, Network::Mainnet, origin));
        assert_ne!(
            base,
            public(7, Network::Floonet, "https://shop.example:8443")
        );
    }
}
