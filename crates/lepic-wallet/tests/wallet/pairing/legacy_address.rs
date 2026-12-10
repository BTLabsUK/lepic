// SPDX-License-Identifier: Apache-2.0
//! The payments address of a contact card (tag 09) is the wallet's Legacy Epicbox address
//! (ADR 0065): changing the mailbox list leaves it alone, changing the Legacy Epicbox server sends
//! it once. A wallet with no Legacy Epicbox server has none to name, so a new card names the host
//! of its first mailbox in its place, as before, and no address update is queued.

// Test helpers may unwrap, index and panic (docs/rules.md).
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use super::helpers::{accept, invite_request, mail_rows};
use crate::epicbox_world::{self as world, Party, World};
use lepic_contact::{ContactCard, MailboxAddress, Network as ContactNetwork};
use lepic_epicbox::{Domain, EpicboxAddress, Network as RelayNetwork, RelayEndpoint, Security};
use lepic_methods::epicbox::Epicbox;
use lepic_store::ContactId;
use lepic_wallet_contacts::{
    AcceptRequest, CollectTrigger, ContactRelays, InviteRequest, MailboxList, RelayMode,
    WalletContacts,
};

const FIRST: &str = "relay.test";
const SECOND: &str = "relay2.test";
const LEGACY: &str = "legacy.test";
const OTHER_LEGACY: &str = "legacy2.test";
/// What a host with no Legacy Epicbox server passes.
const NO_SERVER: &str = "epicbox.invalid";

fn endpoint(host: &str) -> RelayEndpoint {
    RelayEndpoint::new(Domain::parse(host).unwrap(), Some(80), Security::Plain)
}

/// `party`'s relays with `legacy` as its Legacy Epicbox server and `mailboxes` as its list.
fn lists(world: &World, legacy: &str, mailboxes: &[&str]) -> ContactRelays {
    let mut settings = world::settings();
    settings.endpoint = endpoint(legacy);
    let epicbox = Epicbox::new(settings, RelayNetwork::Floonet, world.relay.connector());
    let list =
        MailboxList::shipped_only(mailboxes.iter().map(|host| endpoint(host)).collect()).unwrap();
    ContactRelays::new(epicbox, RelayMode::Online).with_mailboxes(list)
}

fn collect(world: &World, party: &Party, relays: &ContactRelays) {
    world
        .block_on(
            party
                .wallet
                .contact_book()
                .contacts_collect(relays, CollectTrigger::Open),
        )
        .unwrap();
}

/// `inviter` invites on its list, `invitee` answers on its own, and both collect. Returns the
/// two contact ids, the inviter's first.
fn pair(
    world: &World,
    inviter: (&Party, &ContactRelays),
    invitee: (&Party, &ContactRelays),
) -> (ContactId, ContactId) {
    pair_expecting(world, (inviter, None), (invitee, None))
}

/// [`pair`] where each side may expect the other's payments address.
fn pair_expecting(
    world: &World,
    ((inviter, inviter_list), inviter_expects): ((&Party, &ContactRelays), Option<String>),
    ((invitee, invitee_list), invitee_expects): ((&Party, &ContactRelays), Option<String>),
) -> (ContactId, ContactId) {
    let before = world.contact_ids(inviter);
    let link = world
        .block_on(inviter.wallet.contact_book().pairing_invite(
            inviter_list,
            InviteRequest {
                expect_address: inviter_expects,
                ..invite_request("Anna")
            },
        ))
        .unwrap()
        .link;
    let answered = world
        .block_on(invitee.wallet.contact_book().pairing_accept(
            invitee_list,
            AcceptRequest {
                expect_address: invitee_expects,
                ..accept(&link, "Ben", false)
            },
        ))
        .unwrap();
    collect(world, inviter, inviter_list);
    collect(world, invitee, invitee_list);
    collect(world, inviter, inviter_list);
    let ours = world
        .contact_ids(inviter)
        .into_iter()
        .find(|id| !before.contains(id))
        .unwrap();
    (ours, answered.contact_id)
}

/// The address text of `party`'s payments key on `host`, as a card names it.
fn address_on(party: &Party, host: &str) -> String {
    EpicboxAddress::new(
        *party.address.public_key(),
        RelayNetwork::Floonet,
        Domain::parse(host).unwrap(),
        Some(80),
    )
    .to_string()
}

fn own_card(party: &Party, contact: ContactId) -> ContactCard {
    let record = party.read(|repos| repos.contact(contact)).unwrap();
    ContactCard::decode(&record.own_card, ContactNetwork::Floonet).unwrap()
}

fn own_seq(party: &Party, contact: ContactId) -> u32 {
    own_card(party, contact).fields().seq
}

/// The address `party` proved for its contact `contact`.
fn proven(world: &World, party: &Party, contact: ContactId) -> Option<String> {
    world
        .block_on(party.wallet.contact_book().contact(contact))
        .unwrap()
        .payments_address
}

fn card_address(party: &Party, contact: ContactId) -> Option<String> {
    own_card(party, contact)
        .fields()
        .payments_address
        .as_ref()
        .map(|address| address.as_str().to_owned())
}

#[test]
fn a_pairing_names_the_legacy_server_and_not_the_first_mailbox() {
    let world = World::new();
    let anna = lists(&world, LEGACY, &[FIRST, SECOND]);
    let ben = lists(&world, OTHER_LEGACY, &[SECOND, FIRST]);

    let (anna_side, ben_side) = pair(&world, (&world.issuer, &anna), (&world.payer, &ben));

    assert_eq!(
        proven(&world, &world.payer, ben_side),
        Some(address_on(&world.issuer, LEGACY))
    );
    assert_eq!(
        proven(&world, &world.issuer, anna_side),
        Some(address_on(&world.payer, OTHER_LEGACY))
    );
    assert_eq!(
        card_address(&world.issuer, anna_side),
        Some(address_on(&world.issuer, LEGACY))
    );
    // The home mailbox stays the first of the list.
    let record = world.issuer.read(|repos| repos.contact(anna_side)).unwrap();
    let own = ContactCard::decode(&record.own_card, ContactNetwork::Floonet).unwrap();
    assert!(own.fields().mailbox.as_str().ends_with("@relay.test:80"));
}

#[test]
fn removing_or_reordering_the_first_mailbox_sends_no_card_and_keeps_the_address() {
    let world = World::new();
    let anna = lists(&world, LEGACY, &[FIRST, SECOND]);
    let ben = lists(&world, OTHER_LEGACY, &[FIRST, SECOND]);
    let (anna_side, ben_side) = pair(&world, (&world.issuer, &anna), (&world.payer, &ben));
    let seq = own_seq(&world.issuer, anna_side);
    let card = world
        .issuer
        .read(|repos| repos.contact(anna_side))
        .unwrap()
        .own_card;

    for changed in [
        lists(&world, LEGACY, &[SECOND, FIRST]),
        lists(&world, LEGACY, &[SECOND]),
    ] {
        collect(&world, &world.issuer, &changed);
        collect(&world, &world.payer, &ben);
    }

    assert_eq!(own_seq(&world.issuer, anna_side), seq);
    let record = world.issuer.read(|repos| repos.contact(anna_side)).unwrap();
    assert_eq!(record.own_card, card);
    assert_eq!(
        proven(&world, &world.payer, ben_side),
        Some(address_on(&world.issuer, LEGACY))
    );
}

/// Leaves the pairing as an install before this change left it: the card names the issuer's
/// payments key on the first mailbox, which is also what the contact proved and what was last
/// sent.
fn as_named_by_the_first_mailbox(world: &World, anna_side: ContactId, ben_side: ContactId) {
    let old = address_on(&world.issuer, "relay.test");
    let keys = super::contact_keys(&world.issuer, anna_side);
    world.issuer.write(|repos| {
        let mut record = repos.contact(anna_side)?.unwrap();
        let own = ContactCard::decode(&record.own_card, ContactNetwork::Floonet).unwrap();
        let mut fields = own.fields().clone();
        fields.payments_address = Some(MailboxAddress::new(&old).unwrap());
        let signer = lepic_contact::SigningKey::from_bytes(&keys.expose_signing_key().to_bytes());
        record.own_card = ContactCard::sign(ContactNetwork::Floonet, fields, &signer)
            .unwrap()
            .as_bytes()
            .to_vec();
        repos.put_contact(&record)
    });
    world.payer.write(|repos| {
        let mut record = repos.contact(ben_side)?.unwrap();
        record.facts.payments_address = Some(old.clone());
        repos.put_contact(&record)
    });
}

#[test]
fn a_card_naming_the_first_mailbox_is_corrected_with_exactly_one_update() {
    let world = World::new();
    let anna = lists(&world, LEGACY, &[FIRST, SECOND]);
    let ben = lists(&world, OTHER_LEGACY, &[FIRST, SECOND]);
    let (anna_side, ben_side) = pair(&world, (&world.issuer, &anna), (&world.payer, &ben));
    as_named_by_the_first_mailbox(&world, anna_side, ben_side);
    let seq = own_seq(&world.issuer, anna_side);

    collect(&world, &world.issuer, &anna);
    collect(&world, &world.payer, &ben);

    assert_eq!(own_seq(&world.issuer, anna_side), seq + 1);
    assert_eq!(
        card_address(&world.issuer, anna_side),
        Some(address_on(&world.issuer, LEGACY))
    );
    assert_eq!(
        proven(&world, &world.payer, ben_side),
        Some(address_on(&world.issuer, LEGACY))
    );
    // The next collect has nothing more to say.
    collect(&world, &world.issuer, &anna);
    collect(&world, &world.payer, &ben);
    assert_eq!(own_seq(&world.issuer, anna_side), seq + 1);
}

#[test]
fn a_wallet_with_no_legacy_server_names_its_first_mailbox_in_a_new_card() {
    let world = World::new();
    let anna = lists(&world, NO_SERVER, &[FIRST, SECOND]);
    let ben = lists(&world, LEGACY, &[FIRST, SECOND]);
    let named = address_on(&world.issuer, FIRST);

    let (anna_side, ben_side) = pair(&world, (&world.issuer, &anna), (&world.payer, &ben));

    // The card names the first mailbox with its proof, so the contact holds the key.
    assert_eq!(card_address(&world.issuer, anna_side), Some(named.clone()));
    assert_eq!(proven(&world, &world.payer, ben_side), Some(named.clone()));
    assert_eq!(
        proven(&world, &world.issuer, anna_side),
        Some(address_on(&world.payer, LEGACY))
    );
    // The same as the invitee.
    let (ben_side, anna_side) = pair(&world, (&world.payer, &ben), (&world.issuer, &anna));
    assert_eq!(card_address(&world.issuer, anna_side), Some(named.clone()));
    assert_eq!(proven(&world, &world.payer, ben_side), Some(named));
}

#[test]
fn a_wallet_with_no_legacy_server_passes_a_pairing_that_expects_its_address() {
    let world = World::new();
    let anna = lists(&world, NO_SERVER, &[FIRST, SECOND]);
    let ben = lists(&world, LEGACY, &[FIRST, SECOND]);
    let expected = Some(address_on(&world.issuer, FIRST));

    // The contact answers an invite and expects the address of the wallet without a server.
    let (_, ben_side) = pair_expecting(
        &world,
        ((&world.issuer, &anna), None),
        ((&world.payer, &ben), expected.clone()),
    );
    assert_eq!(proven(&world, &world.payer, ben_side), expected);

    // And the contact invites, expecting it from the one who answers.
    let (ben_side, _) = pair_expecting(
        &world,
        ((&world.payer, &ben), expected.clone()),
        ((&world.issuer, &anna), None),
    );
    assert_eq!(proven(&world, &world.payer, ben_side), expected);
}

#[test]
fn removing_the_legacy_server_queues_no_update_and_the_peers_address_stays() {
    let world = World::new();
    let anna = lists(&world, LEGACY, &[FIRST, SECOND]);
    let ben = lists(&world, OTHER_LEGACY, &[FIRST, SECOND]);
    let (anna_side, ben_side) = pair(&world, (&world.issuer, &anna), (&world.payer, &ben));
    let had = address_on(&world.issuer, LEGACY);
    let seq = own_seq(&world.issuer, anna_side);

    // No server: no address update.
    let none = lists(&world, NO_SERVER, &[FIRST, SECOND]);
    collect(&world, &world.issuer, &none);
    collect(&world, &world.payer, &ben);
    assert_eq!(own_seq(&world.issuer, anna_side), seq);

    // A card update for another reason still goes out, and the contact keeps the address.
    let queued = world
        .block_on(
            world
                .issuer
                .wallet
                .contact_book()
                .contacts_set_own_name(&none, "Anna B"),
        )
        .unwrap();
    assert_eq!(queued, 1);
    collect(&world, &world.issuer, &none);
    collect(&world, &world.payer, &ben);
    assert_eq!(own_seq(&world.issuer, anna_side), seq + 1);
    assert_eq!(proven(&world, &world.payer, ben_side), Some(had.clone()));
    let named = card_address(&world.issuer, anna_side).unwrap();
    assert!(!named.contains("invalid"), "{named}");
    assert_eq!(named, had);

    // The same server back: the address was already sent, so nothing is.
    collect(&world, &world.issuer, &anna);
    collect(&world, &world.payer, &ben);
    assert_eq!(own_seq(&world.issuer, anna_side), seq + 1);
    assert_eq!(proven(&world, &world.payer, ben_side), Some(had));
}

#[test]
fn changing_the_legacy_server_sends_one_update_to_each_contact() {
    let world = World::new();
    let anna = lists(&world, LEGACY, &[FIRST, SECOND]);
    let ben = lists(&world, OTHER_LEGACY, &[FIRST, SECOND]);
    let stranger = world.stranger();
    let (anna_ben, ben_side) = pair(&world, (&world.issuer, &anna), (&world.payer, &ben));
    let (anna_stranger, stranger_side) = pair(&world, (&world.issuer, &anna), (&stranger, &ben));
    let seqs = (
        own_seq(&world.issuer, anna_ben),
        own_seq(&world.issuer, anna_stranger),
    );

    let moved = lists(&world, OTHER_LEGACY, &[FIRST, SECOND]);
    collect(&world, &world.issuer, &moved);
    collect(&world, &world.payer, &ben);
    collect(&world, &stranger, &ben);
    collect(&world, &world.issuer, &moved);
    collect(&world, &world.payer, &ben);
    collect(&world, &stranger, &ben);

    assert_eq!(own_seq(&world.issuer, anna_ben), seqs.0 + 1);
    assert_eq!(own_seq(&world.issuer, anna_stranger), seqs.1 + 1);
    let now = address_on(&world.issuer, OTHER_LEGACY);
    assert_eq!(proven(&world, &world.payer, ben_side), Some(now.clone()));
    assert_eq!(proven(&world, &stranger, stranger_side), Some(now));
}

// Mixed versions. A build before this change names `key@first-mailbox` and this one names
// `key@legacy-server`; the two differ only in the host of tag 09. A wallet whose Legacy server is
// also its first mailbox sends exactly what the old build sent, so it stands for one here.

fn peer_seq(party: &Party, contact: ContactId) -> u32 {
    party
        .read(|repos| repos.contact(contact))
        .unwrap()
        .peer
        .unwrap()
        .seq
}

#[test]
fn an_old_style_wallet_and_a_new_one_pair_and_update_each_other_both_ways() {
    for old_invites in [true, false] {
        let world = World::new();
        // The issuer's Legacy server is its first mailbox, so its cards are what an old build
        // sends; the payer names its Legacy server, as this build does.
        let old = lists(&world, FIRST, &[FIRST, SECOND]);
        let new = lists(&world, OTHER_LEGACY, &[FIRST, SECOND]);
        let (old_side, new_side) = if old_invites {
            pair(&world, (&world.issuer, &old), (&world.payer, &new))
        } else {
            let (new_side, old_side) = pair(&world, (&world.payer, &new), (&world.issuer, &old));
            (old_side, new_side)
        };
        // Both proofs verified: each side holds the other's address, host and all.
        assert_eq!(
            proven(&world, &world.payer, new_side),
            Some(address_on(&world.issuer, FIRST))
        );
        assert_eq!(
            proven(&world, &world.issuer, old_side),
            Some(address_on(&world.payer, OTHER_LEGACY))
        );
        assert_eq!(
            card_address(&world.issuer, old_side),
            Some(address_on(&world.issuer, FIRST))
        );

        // An update from each side is accepted by the other, in both directions.
        let seqs = (
            peer_seq(&world.payer, new_side),
            peer_seq(&world.issuer, old_side),
        );
        for (party, relays, name) in [
            (&world.issuer, &old, "Anna B"),
            (&world.payer, &new, "Ben B"),
        ] {
            let queued = world
                .block_on(
                    party
                        .wallet
                        .contact_book()
                        .contacts_set_own_name(relays, name),
                )
                .unwrap();
            assert!(queued >= 1);
        }
        collect(&world, &world.issuer, &old);
        collect(&world, &world.payer, &new);
        collect(&world, &world.issuer, &old);
        assert_eq!(peer_seq(&world.payer, new_side), seqs.0 + 1);
        assert_eq!(peer_seq(&world.issuer, old_side), seqs.1 + 1);
        // Each update carried a proof for the address its card names; both stay as they were.
        assert_eq!(
            proven(&world, &world.payer, new_side),
            Some(address_on(&world.issuer, FIRST))
        );
        assert_eq!(
            proven(&world, &world.issuer, old_side),
            Some(address_on(&world.payer, OTHER_LEGACY))
        );
    }
}

#[test]
fn an_address_update_changes_only_the_proven_address_of_the_contact_record() {
    let world = World::new();
    let anna = lists(&world, LEGACY, &[FIRST, SECOND]);
    let ben = lists(&world, OTHER_LEGACY, &[FIRST, SECOND]);
    let (anna_side, ben_side) = pair(&world, (&world.issuer, &anna), (&world.payer, &ben));
    as_named_by_the_first_mailbox(&world, anna_side, ben_side);
    let before = world.payer.read(|repos| repos.contact(ben_side)).unwrap();
    let key = before.facts.payments_key;

    collect(&world, &world.issuer, &anna);
    collect(&world, &world.payer, &ben);

    let after = world.payer.read(|repos| repos.contact(ben_side)).unwrap();
    assert_eq!(
        after.facts.payments_address,
        Some(address_on(&world.issuer, LEGACY))
    );
    // The key is the one proven before: only its host moved.
    assert_eq!(after.facts.payments_key, key);
    // Nothing else of our record of the contact changed but the card we hold from it.
    let mut same = after.clone();
    same.facts.payments_address = before.facts.payments_address.clone();
    same.peer = before.peer.clone();
    same.updated_at = before.updated_at;
    // The time of the last sealed mail is bookkeeping of any mail read, not an address.
    same.last_sealed_in = before.last_sealed_in;
    assert_eq!(same, before);
    assert_eq!(
        peer_seq(&world.payer, ben_side),
        before.peer.unwrap().seq + 1
    );
}

/// Posts the issuer's next card for its pairing `anna_side`, as `edit` changes it, with `proof`,
/// and keeps the issuer's record of its own card in step with it.
fn post_update(
    world: &World,
    anna_side: ContactId,
    edit: impl FnOnce(&mut lepic_contact::CardFields),
    proof: Option<[u8; 32]>,
) {
    let record = world.issuer.read(|repos| repos.contact(anna_side)).unwrap();
    let keys = super::contact_keys(&world.issuer, anna_side);
    let own = ContactCard::decode(&record.own_card, ContactNetwork::Floonet).unwrap();
    let signer = lepic_contact::SigningKey::from_bytes(&keys.expose_signing_key().to_bytes());
    let mut fields = own.fields().clone();
    fields.seq += 1;
    edit(&mut fields);
    let card = ContactCard::sign(ContactNetwork::Floonet, fields, &signer).unwrap();
    let peer =
        ContactCard::decode(&record.peer.clone().unwrap().bytes, ContactNetwork::Floonet).unwrap();
    let envelope = lepic_contact::seal_contact_update_with(
        &peer,
        &card,
        &signer,
        &lepic_contact::PairingExtras {
            address_proof: proof,
            features: None,
            domain: None,
        },
        &mut <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(u64::from(card.fields().seq)),
    )
    .unwrap();
    super::post_sealed(world, &world.issuer, anna_side, &envelope);
    world.issuer.write(|repos| {
        let mut record = record;
        record.own_card = card.as_bytes().to_vec();
        repos.put_contact(&record)
    });
}

fn peer_key(party: &Party, contact: ContactId) -> Option<[u8; 33]> {
    party
        .read(|repos| repos.contact(contact))
        .unwrap()
        .facts
        .payments_key
}

#[test]
fn an_update_naming_another_key_without_a_valid_proof_leaves_the_stored_address_and_key() {
    let world = World::new();
    let anna = lists(&world, LEGACY, &[FIRST, SECOND]);
    let ben = lists(&world, OTHER_LEGACY, &[FIRST, SECOND]);
    let (anna_side, ben_side) = pair(&world, (&world.issuer, &anna), (&world.payer, &ben));
    let held = proven(&world, &world.payer, ben_side);
    let key = peer_key(&world.payer, ben_side);
    assert_eq!(held, Some(address_on(&world.issuer, LEGACY)));
    assert!(key.is_some());
    let seq = peer_seq(&world.payer, ben_side);
    // Another key than the one the pairing proved, on a host of the contact's choice.
    let other = address_on(&world.stranger(), LEGACY);

    for (step, proof) in [(1, None), (2, Some([9; 32]))] {
        post_update(
            &world,
            anna_side,
            |fields| fields.payments_address = Some(MailboxAddress::new(&other).unwrap()),
            proof,
        );
        collect(&world, &world.payer, &ben);
        // The card was read; the address and the key stayed.
        assert_eq!(peer_seq(&world.payer, ben_side), seq + step);
        assert_eq!(proven(&world, &world.payer, ben_side), held);
        assert_eq!(peer_key(&world.payer, ben_side), key);
    }
}

#[test]
fn an_update_naming_the_proven_key_on_another_host_is_believed_without_a_proof() {
    let world = World::new();
    let anna = lists(&world, LEGACY, &[FIRST, SECOND]);
    let ben = lists(&world, OTHER_LEGACY, &[FIRST, SECOND]);
    let (anna_side, ben_side) = pair(&world, (&world.issuer, &anna), (&world.payer, &ben));
    let key = peer_key(&world.payer, ben_side);
    let moved = address_on(&world.issuer, OTHER_LEGACY);

    post_update(
        &world,
        anna_side,
        |fields| fields.payments_address = Some(MailboxAddress::new(&moved).unwrap()),
        None,
    );
    collect(&world, &world.payer, &ben);

    assert_eq!(proven(&world, &world.payer, ben_side), Some(moved));
    assert_eq!(peer_key(&world.payer, ben_side), key);
}

#[test]
fn a_pairing_with_no_proven_key_still_needs_the_proof_for_an_update() {
    let world = World::new();
    let anna = lists(&world, LEGACY, &[FIRST, SECOND]);
    let ben = lists(&world, OTHER_LEGACY, &[FIRST, SECOND]);
    let (anna_side, ben_side) = pair(&world, (&world.issuer, &anna), (&world.payer, &ben));
    // A pairing made before address proofs: no address and no key held.
    world.payer.write(|repos| {
        let mut record = repos.contact(ben_side)?.unwrap();
        record.facts.payments_address = None;
        record.facts.payments_key = None;
        repos.put_contact(&record)
    });
    let named = address_on(&world.issuer, OTHER_LEGACY);

    post_update(
        &world,
        anna_side,
        |fields| fields.payments_address = Some(MailboxAddress::new(&named).unwrap()),
        None,
    );
    collect(&world, &world.payer, &ben);

    assert_eq!(proven(&world, &world.payer, ben_side), None);
    assert_eq!(peer_key(&world.payer, ben_side), None);
}

#[test]
fn both_peers_update_before_either_reads_and_both_get_the_new_address() {
    let world = World::new();
    let old = lists(&world, FIRST, &[FIRST, SECOND]);
    let (anna_side, ben_side) = pair(&world, (&world.issuer, &old), (&world.payer, &old));
    let anna = lists(&world, LEGACY, &[FIRST, SECOND]);
    let ben = lists(&world, OTHER_LEGACY, &[FIRST, SECOND]);

    // The payer re-signs its card before it reads the issuer's update, so the issuer's proof is
    // for the card the payer no longer has.
    world
        .block_on(
            world
                .payer
                .wallet
                .contact_book()
                .contacts_set_own_name(&ben, "Ben B"),
        )
        .unwrap();
    collect(&world, &world.issuer, &anna);
    for _ in 0..3 {
        collect(&world, &world.payer, &ben);
        collect(&world, &world.issuer, &anna);
    }

    assert_eq!(
        proven(&world, &world.payer, ben_side),
        Some(address_on(&world.issuer, LEGACY))
    );
    assert_eq!(
        proven(&world, &world.issuer, anna_side),
        Some(address_on(&world.payer, OTHER_LEGACY))
    );
}

#[test]
fn both_peers_move_to_their_legacy_servers_one_after_the_other() {
    let world = World::new();
    let old = lists(&world, FIRST, &[FIRST, SECOND]);
    let (anna_side, ben_side) = pair(&world, (&world.issuer, &old), (&world.payer, &old));
    collect(&world, &world.payer, &old);
    let anna = lists(&world, LEGACY, &[FIRST, SECOND]);
    let ben = lists(&world, OTHER_LEGACY, &[FIRST, SECOND]);

    for _ in 0..4 {
        collect(&world, &world.issuer, &anna);
        collect(&world, &world.payer, &ben);
    }

    assert_eq!(
        proven(&world, &world.payer, ben_side),
        Some(address_on(&world.issuer, LEGACY))
    );
    assert_eq!(
        proven(&world, &world.issuer, anna_side),
        Some(address_on(&world.payer, OTHER_LEGACY))
    );
}

#[test]
fn an_invite_made_before_the_change_is_repaired_after_it_is_answered() {
    let world = World::new();
    let old = lists(&world, FIRST, &[FIRST, SECOND]);
    let anna = lists(&world, LEGACY, &[FIRST, SECOND]);
    let ben = lists(&world, OTHER_LEGACY, &[FIRST, SECOND]);
    let standing = |relays: &ContactRelays| {
        world
            .block_on(world.issuer.wallet.contact_book().pairing_standing_invite(
                relays,
                lepic_store::AccountIndex(0),
                "Anna",
            ))
            .unwrap()
            .link
    };
    // The invite was made, and the wallet changed, before anyone answered it.
    let link = standing(&old);
    collect(&world, &world.issuer, &anna);
    let ben_side = world
        .block_on(
            world
                .payer
                .wallet
                .contact_book()
                .pairing_accept(&ben, accept(&link, "Ben", false)),
        )
        .unwrap()
        .contact_id;

    for _ in 0..4 {
        collect(&world, &world.issuer, &anna);
        collect(&world, &world.payer, &ben);
    }

    assert_eq!(
        proven(&world, &world.payer, ben_side),
        Some(address_on(&world.issuer, LEGACY))
    );
}

#[test]
fn a_wallet_paired_without_a_server_tells_its_contact_once_it_has_one() {
    let world = World::new();
    let none = lists(&world, NO_SERVER, &[FIRST, SECOND]);
    let anna = lists(&world, LEGACY, &[FIRST, SECOND]);
    let ben = lists(&world, OTHER_LEGACY, &[FIRST, SECOND]);
    let (anna_side, ben_side) = pair(&world, (&world.issuer, &none), (&world.payer, &ben));
    assert_eq!(
        proven(&world, &world.payer, ben_side),
        Some(address_on(&world.issuer, FIRST))
    );
    let seq = own_seq(&world.issuer, anna_side);

    for _ in 0..4 {
        collect(&world, &world.issuer, &anna);
        collect(&world, &world.payer, &ben);
    }

    assert_eq!(
        proven(&world, &world.payer, ben_side),
        Some(address_on(&world.issuer, LEGACY))
    );
    assert_eq!(own_seq(&world.issuer, anna_side), seq + 1);
}

#[test]
fn repeated_collects_queue_nothing_after_the_one_update() {
    let world = World::new();
    let old = lists(&world, FIRST, &[FIRST, SECOND]);
    let anna = lists(&world, LEGACY, &[FIRST, SECOND]);
    let ben = lists(&world, OTHER_LEGACY, &[FIRST, SECOND]);
    let (anna_side, _) = pair(&world, (&world.issuer, &old), (&world.payer, &ben));
    let seq = own_seq(&world.issuer, anna_side);

    collect(&world, &world.issuer, &anna);
    assert_eq!(own_seq(&world.issuer, anna_side), seq + 1);
    let rows = mail_rows(&world.issuer, anna_side).len();
    for _ in 0..3 {
        collect(&world, &world.issuer, &anna);
        collect(&world, &world.payer, &ben);
    }

    assert_eq!(own_seq(&world.issuer, anna_side), seq + 1);
    assert!(mail_rows(&world.issuer, anna_side).len() <= rows);
}

#[test]
fn a_contact_with_an_undecodable_card_is_skipped_and_the_others_still_get_their_update() {
    let world = World::new();
    let old = lists(&world, FIRST, &[FIRST, SECOND]);
    let anna = lists(&world, LEGACY, &[FIRST, SECOND]);
    let ben = lists(&world, OTHER_LEGACY, &[FIRST, SECOND]);
    let stranger = world.stranger();
    let (anna_ben, ben_side) = pair(&world, (&world.issuer, &old), (&world.payer, &ben));
    let (anna_stranger, stranger_side) = pair(&world, (&world.issuer, &old), (&stranger, &ben));
    let seqs = (
        own_seq(&world.issuer, anna_ben),
        own_seq(&world.issuer, anna_stranger),
    );
    let rows = mail_rows(&world.issuer, anna_ben).len();
    // The stored card of one contact cannot be read any more.
    world.issuer.write(|repos| {
        let mut record = repos.contact(anna_ben)?.unwrap();
        record.peer.as_mut().unwrap().bytes = vec![0xFF; 7];
        repos.put_contact(&record)
    });
    // The other contact writes to the wallet in the same collect.
    let renamed = world
        .block_on(
            stranger
                .wallet
                .contact_book()
                .contacts_set_own_name(&ben, "Stranger B"),
        )
        .unwrap();
    assert_eq!(renamed, 1);
    let stranger_seq = peer_seq(&world.issuer, anna_stranger);
    collect(&world, &stranger, &ben);

    collect(&world, &world.issuer, &anna);
    collect(&world, &stranger, &ben);

    // The good contact got its update and its address.
    assert_eq!(own_seq(&world.issuer, anna_stranger), seqs.1 + 1);
    assert_eq!(
        proven(&world, &stranger, stranger_side),
        Some(address_on(&world.issuer, LEGACY))
    );
    // Mail was read: the other contact's rename arrived.
    assert!(peer_seq(&world.issuer, anna_stranger) > stranger_seq);
    // The broken one left no change and queued nothing.
    assert_eq!(own_seq(&world.issuer, anna_ben), seqs.0);
    assert_eq!(mail_rows(&world.issuer, anna_ben).len(), rows);
    assert_eq!(
        proven(&world, &world.payer, ben_side),
        Some(address_on(&world.issuer, FIRST))
    );
}

#[test]
fn a_legacy_host_too_long_for_a_card_queues_nothing_and_the_collect_goes_on() {
    let world = World::new();
    let anna = lists(&world, LEGACY, &[FIRST, SECOND]);
    let ben = lists(&world, OTHER_LEGACY, &[FIRST, SECOND]);
    let (anna_side, ben_side) = pair(&world, (&world.issuer, &anna), (&world.payer, &ben));
    let seq = own_seq(&world.issuer, anna_side);
    let had = address_on(&world.issuer, LEGACY);
    let label = "a".repeat(50);
    let long = format!("{label}.{label}.{label}.test");
    let too_long = lists(&world, &long, &[FIRST, SECOND]);

    for _ in 0..2 {
        collect(&world, &world.issuer, &too_long);
        collect(&world, &world.payer, &ben);
    }

    assert_eq!(own_seq(&world.issuer, anna_side), seq);
    assert_eq!(card_address(&world.issuer, anna_side), Some(had.clone()));
    assert_eq!(proven(&world, &world.payer, ben_side), Some(had));
}
