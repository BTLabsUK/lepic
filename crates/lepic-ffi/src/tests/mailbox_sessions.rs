// SPDX-License-Identifier: Apache-2.0
//! The mailbox (mux/1) sessions across a lock, an unlock and a relay change: no late task
//! opens a socket on a closed set, and each slot keeps one socket. A mailbox that cannot be
//! reached rests through the mail checks.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lepic_epicbox::mock_mux::MuxMockRelay;
use lepic_epicbox::{Connector, RelayEndpoint, RelayStream};
use lepic_wallet_contacts::{CollectTrigger, ContactRelays, RelayMode, WalletContacts as _};
use tracing::instrument::WithSubscriber as _;

use super::{Fixture, eventually};
use crate::api::secret_store::AppSecretStore;
use crate::api::types::{
    ContactRelayMode, ListenVia, ListenerEvent, ListenerEventKind, WalletConfig,
};
use crate::api::wallet::EpicWallet;
use crate::node::NodeSecret;
use crate::session::{SeedOrigin, Session};

type Listening = tokio::task::JoinHandle<Result<(), crate::api::error::WalletError>>;

/// A relay the test can take down: while down, every connect fails at once with the error the
/// field report saw (`ECONNABORTED`), and each try is noted.
struct Gate {
    inner: Arc<dyn Connector>,
    down: AtomicBool,
    tries: Mutex<Vec<Instant>>,
}

impl Gate {
    fn new(relay: &MuxMockRelay) -> Arc<Self> {
        Arc::new(Self {
            inner: relay.connector(),
            down: AtomicBool::new(false),
            tries: Mutex::new(Vec::new()),
        })
    }

    fn set_down(&self, down: bool) {
        self.down.store(down, Ordering::SeqCst);
    }

    /// The connects tried while the relay was down.
    fn tries(&self) -> usize {
        self.tries.lock().unwrap().len()
    }
}

impl Connector for Gate {
    fn connect<'a>(
        &'a self,
        endpoint: &'a RelayEndpoint,
    ) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn RelayStream>>> + Send + 'a>> {
        if self.down.load(Ordering::SeqCst) {
            self.tries.lock().unwrap().push(Instant::now());
            return Box::pin(async { Err(io::Error::from(io::ErrorKind::ConnectionAborted)) });
        }
        self.inner.connect(endpoint)
    }
}

/// Two relays by domain; any other domain refuses.
struct Relays(HashMap<String, Arc<Gate>>);

impl Connector for Relays {
    fn connect<'a>(
        &'a self,
        endpoint: &'a RelayEndpoint,
    ) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn RelayStream>>> + Send + 'a>> {
        match self.0.get(endpoint.domain().as_str()) {
            Some(relay) => relay.connect(endpoint),
            None => Box::pin(async { Err(io::Error::from(io::ErrorKind::ConnectionRefused)) }),
        }
    }
}

const ONE: &str = "one.example";
const TWO: &str = "two.example";

struct World {
    one: MuxMockRelay,
    two: MuxMockRelay,
    gate: Arc<Gate>,
    fixture: Fixture,
    store: AppSecretStore,
}

impl World {
    fn new() -> Self {
        let one = MuxMockRelay::new(lepic_epicbox::Network::Floonet);
        let two = MuxMockRelay::new(lepic_epicbox::Network::Floonet);
        let gate = Gate::new(&one);
        let mut fixture = Fixture::new();
        Arc::get_mut(&mut fixture.runtime.inner).unwrap().relay =
            Some(Arc::new(Relays(HashMap::from([
                (ONE.to_owned(), Arc::clone(&gate)),
                (TWO.to_owned(), Gate::new(&two)),
            ]))));
        Self {
            one,
            two,
            gate,
            fixture,
            store: AppSecretStore::in_memory(),
        }
    }

    /// The same, with the log ring open, for tests that read the lines.
    fn logged() -> Self {
        let world = Self::new();
        world
            .fixture
            .runtime
            .open_log_ring(world.logs().to_string_lossy().into_owned(), 1024 * 1024)
            .unwrap();
        world
    }

    fn logs(&self) -> std::path::PathBuf {
        self.fixture.dir.path().join("logs")
    }

    /// The text of the log ring, oldest file first.
    fn log_text(&self) -> String {
        (0..8)
            .rev()
            .filter_map(|index| {
                std::fs::read_to_string(self.logs().join(format!("lepic.{index}.log"))).ok()
            })
            .collect()
    }

    fn config(&self, relay: &str) -> WalletConfig {
        WalletConfig {
            epicbox_domain: relay.to_owned(),
            ..self.fixture.config()
        }
    }

    async fn session(&self) -> Arc<Session> {
        self.session_with(self.config(ONE)).await
    }

    async fn session_with(&self, mut config: WalletConfig) -> Arc<Session> {
        let secret = NodeSecret::take(&mut config);
        Arc::new(
            Session::new(
                &self.fixture.runtime.inner,
                &config,
                &secret,
                self.store.clone(),
            )
            .await
            .unwrap(),
        )
    }

    async fn created(&self) -> Arc<Session> {
        let session = self.session().await;
        session
            .create(SeedOrigin::Generate, password())
            .await
            .unwrap();
        session
    }

    async fn opened(&self) -> Arc<Session> {
        let session = self.session().await;
        session.open(password()).await.unwrap();
        session
    }

    async fn switch_to(&self, session: &Session, relay: &str) {
        let mut config = self.config(relay);
        let secret = NodeSecret::take(&mut config);
        session.set_servers(&config, &secret).await.unwrap();
    }
}

fn password() -> zeroize::Zeroizing<String> {
    zeroize::Zeroizing::new("password".to_owned())
}

fn listen_via(session: &Arc<Session>, group: &str) -> (Arc<Mutex<Vec<ListenerEvent>>>, Listening) {
    let handle = session
        .claim_listener_via(ListenVia {
            group: group.to_owned(),
            waiting_every_s: None,
        })
        .unwrap()
        .unwrap();
    let heard = Arc::new(Mutex::new(Vec::new()));
    let listening = tokio::spawn({
        let (session, heard) = (Arc::clone(session), Arc::clone(&heard));
        async move {
            session
                .listen(&handle, |event| heard.lock().unwrap().push(event))
                .await
        }
    });
    (heard, listening)
}

fn connected(heard: &Mutex<Vec<ListenerEvent>>) -> usize {
    heard
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event.kind == ListenerEventKind::Connected)
        .count()
}

/// Delivery Online and a listener via `group`, as the app runs them, once the first collect
/// has claimed the contacts mailboxes.
async fn running(
    session: &Arc<Session>,
    group: &str,
) -> (Arc<Mutex<Vec<ListenerEvent>>>, Listening) {
    session.set_delivery(ContactRelayMode::Online).unwrap();
    let (heard, listening) = listen_via(session, group);
    assert!(eventually(|| connected(&heard) > 0).await);
    assert!(eventually(|| session.epicbox().unwrap().pushed().contacts().is_some()).await);
    let tick = session.delivery_tick(CollectTrigger::Foreground).await;
    assert!(tick.is_ok(), "{tick:?}");
    (heard, listening)
}

/// Whether `relay` keeps `open` sockets for a while: no late task adds or drops one.
async fn stays_at(relay: &MuxMockRelay, open: usize) -> bool {
    for _ in 0..20 {
        if relay.sockets_open() != open {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    relay.sockets_open() == open
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_a_lock_a_claim_or_a_tick_starts_no_socket() {
    let world = World::new();
    let session = world.created().await;
    let (_, listening) = running(&session, "main").await;
    // A pairing's background claim keeps the relays it captured before the lock.
    let relays = ContactRelays::new(session.epicbox().unwrap(), RelayMode::Online);

    session.lock();
    let _ = tokio::time::timeout(Duration::from_secs(5), listening).await;
    assert!(eventually(|| world.one.sockets_open() == 0).await);
    let made = world.one.sockets_made();

    session
        .engine_wallet()
        .contact_book()
        .claim_pushed(&relays)
        .await;
    // A delivery tick already past its checks when the lock came.
    let _ = session.delivery_tick(CollectTrigger::Pull).await;

    assert!(stays_at(&world.one, 0).await);
    assert_eq!(
        world.one.sockets_made(),
        made,
        "a socket was dialled after the lock"
    );
    assert!(session.epicbox().unwrap().pushed().infos().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lock_and_an_unlock_leave_one_socket_per_slot() {
    let world = World::new();
    let old = world.created().await;
    let (_, listening) = running(&old, "main").await;
    let open_before = world.one.sockets_open();
    assert_eq!(
        open_before, 1,
        "the listener and the contacts share the main slot"
    );

    old.lock();
    let _ = tokio::time::timeout(Duration::from_secs(5), listening).await;
    assert!(eventually(|| world.one.sockets_open() == 0).await);
    // The app keeps the old handle until Dart collects it.
    let new = world.opened().await;
    let (_, _listening) = running(&new, "main").await;

    assert!(stays_at(&world.one, open_before).await);
    drop(old);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_change_ends_the_old_sockets_and_a_late_claim_starts_none_there() {
    let world = World::new();
    let session = world.created().await;
    let (_, _listening) = running(&session, "main").await;
    let relays = ContactRelays::new(session.epicbox().unwrap(), RelayMode::Online);

    world.switch_to(&session, TWO).await;
    assert!(eventually(|| world.one.sockets_open() == 0).await);
    let made = world.one.sockets_made();
    session
        .engine_wallet()
        .contact_book()
        .claim_pushed(&relays)
        .await;
    let tick = session.delivery_tick(CollectTrigger::Foreground).await;
    assert!(tick.is_ok(), "{tick:?}");

    assert!(stays_at(&world.one, 0).await);
    assert_eq!(
        world.one.sockets_made(),
        made,
        "a socket was dialled on the old relay"
    );
    assert!(eventually(|| world.two.sockets_open() == 1).await);
    assert!(stays_at(&world.two, 1).await);
    drop(relays);
}

/// Which of the two the app starts first after an unlock.
#[derive(Clone, Copy, Debug)]
enum First {
    Listener,
    Delivery,
}

/// How the wallet reaches the relay; the app picks the groups from it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Route {
    Direct,
    Tor,
}

/// A listener via `group`, once it has connected.
async fn listen(session: &Arc<Session>, group: &str) -> Listening {
    let (heard, listening) = listen_via(session, group);
    assert!(eventually(|| connected(&heard) > 0).await);
    listening
}

/// Delivery Online, once the loop's first tick has pointed the contacts sessions.
async fn deliver(session: &Arc<Session>) {
    session.set_delivery(ContactRelayMode::Online).unwrap();
    assert!(eventually(|| session.epicbox().unwrap().pushed().contacts().is_some()).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listener_and_the_delivery_loop_open_one_socket() {
    // The app's groups: without tor the two share `main`; over tor each has its own.
    let routes = [
        (Route::Direct, "main", "main", 1),
        (Route::Tor, "pay", "contacts", 2),
    ];
    for (route, listener_group, contacts_group, sockets) in routes {
        for first in [First::Listener, First::Delivery] {
            let world = World::new();
            let config = WalletConfig {
                tor_wanted: route == Route::Tor,
                ..world.config(ONE)
            };
            let session = world.session_with(config).await;
            session
                .create(SeedOrigin::Generate, password())
                .await
                .unwrap();
            let _listening = match first {
                First::Listener => {
                    let listening = listen(&session, listener_group).await;
                    deliver(&session).await;
                    listening
                }
                First::Delivery => {
                    deliver(&session).await;
                    listen(&session, listener_group).await
                }
            };
            let tick = session.delivery_tick(CollectTrigger::Foreground).await;
            assert!(tick.is_ok(), "{tick:?}");

            let case = format!("{route:?}, {first:?} first");
            let contacts = session.epicbox().unwrap().pushed().contacts();
            assert_eq!(
                contacts.map(|config| config.group).as_deref(),
                Some(contacts_group),
                "{case}"
            );
            assert!(stays_at(&world.one, sockets).await, "{case}");
            assert_eq!(
                usize::try_from(world.one.sockets_made()).unwrap(),
                sockets,
                "{case}"
            );
        }
    }
}

/// Whether a mailbox of `world`'s sessions rests.
fn resting(session: &Session) -> bool {
    session
        .epicbox()
        .unwrap()
        .pushed()
        .health()
        .values()
        .any(|health| health.resting_until.is_some())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreachable_mailbox_rests_through_the_mail_checks_until_a_wake() {
    let world = World::logged();
    let wallet = EpicWallet::create(
        &world.fixture.runtime,
        world.config(ONE),
        &world.store,
        None,
        None,
        password().to_string(),
    )
    .await
    .unwrap();
    let session = wallet.session();
    // As the delivery loop runs them: under the runtime's log subscriber, which the sessions
    // they start keep.
    let tick = |trigger| {
        session
            .delivery_tick(trigger)
            .with_subscriber(world.fixture.runtime.inner.boundary.dispatch.clone())
    };
    session.set_delivery(ContactRelayMode::Online).unwrap();
    let ticked = tick(CollectTrigger::Foreground).await;
    assert!(ticked.is_ok(), "{ticked:?}");
    assert!(eventually(|| world.one.sockets_open() == 1).await);

    world.gate.set_down(true);
    world.one.drop_sockets();
    for _ in 0..6 {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let _ = tick(CollectTrigger::Foreground).await;
    }
    let tries = world.gate.tries();
    assert!((1..=2).contains(&tries), "{tries} connects while down");
    assert!(resting(session));
    let text = world.log_text();
    assert_eq!(
        text.matches("epicbox mailbox unreachable, resting").count(),
        1,
        "{text}"
    );
    let told = text
        .lines()
        .filter(|line| line.contains("warn") && line.contains("home relay not answering"))
        .count();
    assert!(told <= 1, "{text}");

    // Back up, the mail check still keeps the rest.
    world.gate.set_down(false);
    let _ = tick(CollectTrigger::Foreground).await;
    assert!(stays_at(&world.one, 0).await);
    assert!(resting(session));

    // A pull to refresh ends it.
    let woken = Instant::now();
    wallet.delivery_wake(false).await.unwrap();
    assert!(eventually(|| world.one.sockets_open() == 1).await);
    assert!(woken.elapsed() < Duration::from_secs(5));
    assert!(eventually(|| !resting(session)).await);
    assert_eq!(world.gate.tries(), tries);

    // So do an open, an unlock and a resume.
    world.gate.set_down(true);
    world.one.drop_sockets();
    assert!(eventually(|| resting(session)).await);
    world.gate.set_down(false);
    let woken = Instant::now();
    wallet.delivery_wake(true).await.unwrap();
    assert!(eventually(|| world.one.sockets_open() == 1).await);
    assert!(woken.elapsed() < Duration::from_secs(5));
    assert!(eventually(|| !resting(session)).await);
}
