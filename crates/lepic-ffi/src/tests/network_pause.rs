// SPDX-License-Identifier: Apache-2.0
//! The app's pause, resume and reconnect of the relay sockets: the listener and the mailbox
//! sessions report `Paused` and no loss, nothing dials while paused, and a resume connects and
//! runs a delivery tick at once.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lepic_epicbox::mock_mux::MuxMockRelay;
use lepic_epicbox::mock_relay::MockRelay;
use lepic_epicbox::{
    Connector, Domain, EpicboxAddress, Network, Nonce, RelayEndpoint, RelayStream, Salt,
    SignedMessage,
};

use super::{CapturedLogs, Fixture, eventually};
use crate::api::secret_store::AppSecretStore;
use crate::api::types::{
    ContactRelayMode, EpicboxSessionState, ListenVia, ListenerEvent, ListenerEventKind,
    WalletConfig,
};
use crate::api::wallet::EpicWallet;
use crate::session::Session;
use lepic_wallet::inbox::ListenHandle;

type Listening = tokio::task::JoinHandle<Result<(), crate::api::error::WalletError>>;
type Heard = Arc<Mutex<Vec<ListenerEvent>>>;

const ONE: &str = "one.example";
const TWO: &str = "two.example";

/// The relays by domain; any other domain refuses.
struct Relays(HashMap<&'static str, Arc<dyn Connector>>);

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

/// A wallet on relay one, with the lines its runtime logs.
struct Net {
    fixture: Fixture,
    store: AppSecretStore,
    logs: Arc<CapturedLogs>,
}

impl Net {
    fn new(relays: Relays) -> Self {
        let mut fixture = Fixture::new();
        let logs = Arc::new(CapturedLogs(Mutex::default()));
        let filter = lepic_telemetry::LogFilter::parse("info,lepic_wallet_contacts=debug").unwrap();
        let inner = Arc::get_mut(&mut fixture.runtime.inner).unwrap();
        inner.relay = Some(Arc::new(relays));
        inner.boundary.dispatch = lepic_telemetry::host_dispatch(logs.clone(), filter);
        Self {
            fixture,
            store: AppSecretStore::in_memory(),
            logs,
        }
    }

    fn config(&self, relay: &str, collect_every_s: u32) -> WalletConfig {
        let mut config = WalletConfig {
            epicbox_domain: relay.to_owned(),
            ..self.fixture.config()
        };
        config.tuning.epicbox.collect_every_s = collect_every_s;
        config
    }

    /// A new wallet whose delivery loop ticks every `collect_every_s`.
    async fn wallet(&self, collect_every_s: u32) -> EpicWallet {
        EpicWallet::create(
            &self.fixture.runtime,
            self.config(ONE, collect_every_s),
            &self.store,
            None,
            None,
            "password".to_owned(),
        )
        .await
        .unwrap()
    }

    /// The wallet opened again, as the app unlocks it.
    async fn opened(&self) -> EpicWallet {
        EpicWallet::open(
            &self.fixture.runtime,
            self.config(ONE, 30),
            &self.store,
            "password".to_owned(),
        )
        .await
        .unwrap()
    }

    /// How many lines with `message` were logged.
    fn logged(&self, message: &str) -> usize {
        let records = self.logs.0.lock().unwrap();
        records
            .iter()
            .filter(|record| record.message == message)
            .count()
    }

    /// The delivery ticks that reached the relays.
    fn ticks(&self) -> usize {
        self.logged("contact mailboxes collected")
    }

    /// The `sockets` field of the first `network paused` line.
    fn paused_sockets(&self) -> Option<String> {
        let records = self.logs.0.lock().unwrap();
        records
            .iter()
            .find(|record| record.message == "network paused")
            .and_then(|record| {
                record
                    .fields
                    .iter()
                    .find(|(name, _)| *name == "sockets")
                    .map(|(_, value)| value.clone())
            })
    }
}

/// Two mux/1 relays and a wallet on the first.
struct World {
    one: MuxMockRelay,
    two: MuxMockRelay,
    net: Net,
}

impl World {
    fn new() -> Self {
        let one = MuxMockRelay::new(Network::Floonet);
        let two = MuxMockRelay::new(Network::Floonet);
        let net = Net::new(Relays(HashMap::from([
            (ONE, one.connector()),
            (TWO, two.connector()),
        ])));
        Self { one, two, net }
    }
}

fn listen_via(session: &Arc<Session>, group: &str) -> (Heard, Listening) {
    let handle = session
        .claim_listener_via(ListenVia {
            group: group.to_owned(),
            waiting_every_s: None,
        })
        .unwrap()
        .unwrap();
    listen(session, handle)
}

fn listen(session: &Arc<Session>, handle: ListenHandle) -> (Heard, Listening) {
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

fn count(heard: &Mutex<Vec<ListenerEvent>>, kind: ListenerEventKind) -> usize {
    heard
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event.kind == kind)
        .count()
}

/// Delivery Online and a listener via the shared group, as the app runs them, once the
/// sessions are attached and the loop's first tick has run.
async fn running(world: &World, wallet: &EpicWallet) -> (Heard, Listening) {
    let session = wallet.session();
    session.set_delivery(ContactRelayMode::Online).unwrap();
    let (heard, listening) = listen_via(session, "main");
    assert!(eventually(|| count(&heard, ListenerEventKind::Connected) > 0).await);
    assert!(eventually(|| world.net.ticks() > 0).await);
    assert!(eventually(|| attached(session)).await);
    (heard, listening)
}

/// Whether the wallet has sessions and every one is attached.
fn attached(session: &Session) -> bool {
    let sessions = session.epicbox_sessions();
    !sessions.is_empty()
        && sessions
            .iter()
            .all(|session| session.state == EpicboxSessionState::Attached)
}

/// Whether `holds` stays true for a second. Only for what the delivery loop and the relay
/// change of this crate do: the epicbox tests pin the sessions' own holds in paused time.
async fn keeps(holds: impl Fn() -> bool) -> bool {
    for _ in 0..10 {
        if !holds() {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    holds()
}

/// Pauses `wallet` and waits until the listener and the sockets are down.
async fn pause(world: &World, wallet: &EpicWallet, heard: &Mutex<Vec<ListenerEvent>>) {
    wallet.pause_network().unwrap();
    assert!(eventually(|| count(heard, ListenerEventKind::Paused) == 1).await);
    assert!(eventually(|| world.one.sockets_open() == 0).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pause_reports_paused_and_no_loss() {
    let world = World::new();
    let wallet = world.net.wallet(30).await;
    let (heard, _listening) = running(&world, &wallet).await;
    let open = world.one.sockets_open();

    pause(&world, &wallet, &heard).await;

    let sessions = wallet.session().epicbox_sessions();
    assert!(!sessions.is_empty());
    assert!(
        sessions
            .iter()
            .all(|session| session.state == EpicboxSessionState::Paused),
        "{sessions:?}"
    );
    assert_eq!(count(&heard, ListenerEventKind::Disconnected), 0);
    assert_eq!(world.net.paused_sockets(), Some(open.to_string()));
    assert_eq!(world.net.logged("epicbox mux session lost, retrying"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resume_reports_connected_and_wakes_delivery() {
    let world = World::new();
    let wallet = world.net.wallet(30).await;
    let (heard, _listening) = running(&world, &wallet).await;
    pause(&world, &wallet, &heard).await;
    let ticks = world.net.ticks();

    wallet.resume_network().unwrap();

    assert!(eventually(|| count(&heard, ListenerEventKind::Connected) == 2).await);
    assert!(eventually(|| attached(wallet.session())).await);
    assert!(eventually(|| world.net.ticks() > ticks).await);
    assert_eq!(world.net.logged("network resumed"), 1);
    assert_eq!(count(&heard, ListenerEventKind::Disconnected), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_delivery_loop_does_no_work_while_paused() {
    let world = World::new();
    let wallet = world.net.wallet(1).await;
    let (heard, _listening) = running(&world, &wallet).await;
    assert!(
        eventually(|| world.net.ticks() >= 3).await,
        "the loop ticks every second while running"
    );
    pause(&world, &wallet, &heard).await;
    let (ticks, made) = (world.net.ticks(), world.one.sockets_made());

    assert!(keeps(|| world.net.ticks() == ticks && world.one.sockets_open() == 0).await);
    assert_eq!(world.one.sockets_made(), made);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_payment_waiting_at_the_relay_is_received_after_the_resume() {
    let world = World::new();
    let wallet = world.net.wallet(30).await;
    let (heard, _listening) = running(&world, &wallet).await;
    pause(&world, &wallet, &heard).await;
    let to = EpicboxAddress::parse(
        &wallet.session().epicbox_address().unwrap(),
        Network::Floonet,
    )
    .unwrap();
    let sender = lepic_keychain::ExtendedPrivKey::new_master(&[7; 32]).unwrap();
    let from = EpicboxAddress::new(
        sender.public_key().unwrap(),
        Network::Floonet,
        Domain::parse(ONE).unwrap(),
        None,
    );
    let vector: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../testdata/vectors/slates/send_epicbox_plain_s1_v3.json"
    ))
    .unwrap();
    let sealed = SignedMessage::seal(
        vector["expected"]["json"].as_str().unwrap(),
        &to,
        sender.secret_key(),
        Salt::from([4; 8]),
        Nonce::from([5; 12]),
    )
    .unwrap();
    world.one.store(&from, &to, &sealed);
    assert_eq!(count(&heard, ListenerEventKind::Received), 0);

    wallet.resume_network().unwrap();

    assert!(eventually(|| count(&heard, ListenerEventKind::Received) == 1).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_change_while_paused_resumes_on_the_new_relay() {
    let world = World::new();
    let wallet = world.net.wallet(30).await;
    let (heard, _listening) = running(&world, &wallet).await;
    pause(&world, &wallet, &heard).await;
    let made = world.one.sockets_made();

    let mut moved = world.net.config(TWO, 30);
    let secret = crate::node::NodeSecret::take(&mut moved);
    tokio::time::timeout(
        Duration::from_secs(10),
        wallet.session().set_servers(&moved, &secret),
    )
    .await
    .expect("the switch ended")
    .unwrap();

    assert!(keeps(|| world.one.sockets_open() == 0 && world.two.sockets_open() == 0).await);
    assert_eq!(world.two.sockets_made(), 0);
    wallet.resume_network().unwrap();
    assert!(eventually(|| world.two.sockets_open() == 1).await);
    assert!(eventually(|| attached(wallet.session())).await);
    assert_eq!(world.one.sockets_open(), 0);
    assert_eq!(world.one.sockets_made(), made);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lock_ends_the_pause() {
    let world = World::new();
    let old = world.net.wallet(30).await;
    let (heard, listening) = running(&world, &old).await;
    pause(&world, &old, &heard).await;

    old.lock();
    let _ = tokio::time::timeout(Duration::from_secs(5), listening).await;
    assert!(!old.session().network_paused());
    // The app keeps the old handle until Dart collects it.
    let new = world.net.opened().await;
    let (heard, _listening) = listen_via(new.session(), "main");

    assert!(eventually(|| count(&heard, ListenerEventKind::Connected) == 1).await);
    assert!(eventually(|| world.one.sockets_open() == 1).await);
    drop(old);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pause_and_resume_are_idempotent_and_do_nothing_when_locked() {
    let world = World::new();
    let wallet = world.net.wallet(30).await;
    let (heard, listening) = running(&world, &wallet).await;

    pause(&world, &wallet, &heard).await;
    wallet.pause_network().unwrap();
    wallet.resume_network().unwrap();
    wallet.resume_network().unwrap();
    assert!(eventually(|| count(&heard, ListenerEventKind::Connected) == 2).await);
    assert_eq!(
        (
            world.net.logged("network paused"),
            world.net.logged("network resumed")
        ),
        (1, 1)
    );

    wallet.lock();
    let _ = tokio::time::timeout(Duration::from_secs(5), listening).await;
    wallet.pause_network().unwrap();
    assert!(!wallet.session().network_paused());
    wallet.resume_network().unwrap();
    wallet.reconnect_network().unwrap();
    assert_eq!(
        (
            world.net.logged("network paused"),
            world.net.logged("network resumed"),
            world.net.logged("network reconnect")
        ),
        (1, 1, 0)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnect_reattaches_every_session() {
    let world = World::new();
    let wallet = world.net.wallet(30).await;
    let (heard, _listening) = running(&world, &wallet).await;
    let sessions = wallet.session().epicbox_sessions().len();
    let made = world.one.sockets_made();

    wallet.reconnect_network().unwrap();

    assert!(eventually(|| world.one.sockets_made() == made + sessions as u64).await);
    assert!(eventually(|| attached(wallet.session())).await);
    assert_eq!(world.one.sockets_open(), sessions);

    // A reconnect while paused changes nothing: the epicbox tests pin that no session dials.
    pause(&world, &wallet, &heard).await;
    wallet.reconnect_network().unwrap();
    assert_eq!(world.net.logged("network reconnect"), 1);
    assert!(wallet.session().network_paused());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listener_without_mux_reports_paused_then_connected() {
    let relay = MockRelay::new(Network::Floonet);
    let net = Net::new(Relays(HashMap::from([(ONE, relay.connector())])));
    let wallet = net.wallet(30).await;
    let handle = wallet.session().claim_listener().unwrap().unwrap();
    let (heard, _listening) = listen(wallet.session(), handle);
    assert!(eventually(|| count(&heard, ListenerEventKind::Connected) == 1).await);

    wallet.pause_network().unwrap();
    assert!(eventually(|| count(&heard, ListenerEventKind::Paused) == 1).await);
    assert!(eventually(|| relay.connections() == 0).await);

    wallet.resume_network().unwrap();
    assert!(eventually(|| count(&heard, ListenerEventKind::Connected) == 2).await);
    assert_eq!(relay.connections(), 1);
    assert_eq!(count(&heard, ListenerEventKind::Disconnected), 0);
}
