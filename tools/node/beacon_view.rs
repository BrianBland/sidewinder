use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Condvar;
use std::sync::mpsc::{sync_channel, Receiver, Sender, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use beacon::Network;
use beaconchain::{Chain, Head, Root};
use beaconjson::names;
use beaconjson::Plan;
use beaconstate::place::blob;
use beaconstate::{Config, Fork, Forms};
use beaconstore::{Kind, Place, Reader};
use forkchoice::{Node, Status};
use gossiprules::epochs::Epochs;
use keyed::HashMap;

use crate::beacon_chain::{unframed, Disk, Event, Gate};

const MOST_LINKS: usize = 16_384;
const WORK_LONG: Duration = Duration::from_millis(2);
const WORK_EVERY: Duration = Duration::from_secs(60);
const MOST_HELD: usize = 48;
const MOST_HELD_BYTES: usize = 64 << 20;

pub use beaconrun::Step;

pub trait Job: Send {
    fn step(&mut self, chain: &mut Chain<Disk>, until: Instant) -> Step;
}

#[derive(Clone, Copy)]
pub struct Link {
    pub root: Root,
    pub slot: u64,
    pub parent: Root,
    pub optimistic: bool,
}

pub struct Picture {
    pub head: Head,
    pub links: Vec<Link>,
    pub since: u64,
    pub checkpoints: Option<[(u64, Root); 3]>,
    pub epochs: Arc<Epochs>,
    pub engine: bool,
}

pub enum Slot {
    Block(Root),
    Empty,
    Unknown,
}

impl Picture {
    pub fn final_slot(&self) -> u64 {
        self.links.last().filter(|link| link.root == self.head.finalized.root).map_or(0, |link| link.slot)
    }

    pub fn link(&self, root: &Root) -> Option<&Link> {
        self.links.iter().find(|link| link.root == *root)
    }

    pub fn at(&self, slot: u64) -> Slot {
        let Some(last) = self.links.last() else { return Slot::Unknown };
        if slot > self.head.slot || slot < last.slot {
            return Slot::Unknown;
        }
        match self.links.binary_search_by(|link| slot.cmp(&link.slot)) {
            Ok(at) => self.links.get(at).map_or(Slot::Unknown, |link| Slot::Block(link.root)),
            Err(_) => Slot::Empty,
        }
    }

    pub fn before(&self, slot: u64) -> Option<&Link> {
        self.links.iter().find(|link| link.slot <= slot)
    }
}

#[derive(Default)]
struct Index {
    blocks: HashMap<Root, Place>,
    envelopes: HashMap<Root, Place>,
    slots: BTreeMap<u64, Vec<Root>>,
}

pub struct Held {
    pub root: Root,
    pub slot: u64,
    pub gloas: bool,
    pub ssz: Vec<u8>,
    body_root: Mutex<Option<Root>>,
}

pub struct Shapes {
    pub forms: Arc<Forms>,
    pub plan: Plan,
    pub name: &'static str,
}

pub struct Readers {
    blocks: Reader,
    columns: Reader,
}

pub const TOPICS: [&str; 24] = [
    "head",
    "block",
    "block_gossip",
    "finalized_checkpoint",
    "chain_reorg",
    "data_column_sidecar",
    "execution_payload_available",
    "head_v2",
    "attestation",
    "single_attestation",
    "voluntary_exit",
    "bls_to_execution_change",
    "proposer_slashing",
    "attester_slashing",
    "contribution_and_proof",
    "light_client_finality_update",
    "light_client_optimistic_update",
    "payload_attributes",
    "execution_payload",
    "execution_payload_gossip",
    "execution_payload_bid",
    "payload_attestation_message",
    "fast_confirmation",
    "proposer_preferences",
];
pub const TOLD: usize = 7;
const MOST_LISTENERS: usize = 256;
const MOST_WAITING: usize = 1_024;

#[derive(Default)]
pub struct Bus {
    wanted: AtomicU32,
    listeners: Mutex<Vec<(u32, SyncSender<Arc<Vec<u8>>>)>>,
}

impl Bus {
    pub fn wants(&self, topic: usize) -> bool {
        self.wanted.load(Ordering::Relaxed) & (1 << topic) != 0
    }

    pub fn listen(&self, mask: u32) -> Option<Receiver<Arc<Vec<u8>>>> {
        let mut listeners = self.listeners.lock().ok()?;
        if listeners.len() >= MOST_LISTENERS {
            return None;
        }
        let (sender, receiver) = sync_channel(MOST_WAITING);
        listeners.push((mask, sender));
        self.wanted.fetch_or(mask, Ordering::Relaxed);
        Some(receiver)
    }

    pub fn tell(&self, topic: usize, body: &[u8]) {
        let mut text = Vec::with_capacity(body.len() + 48);
        text.extend_from_slice(b"event: ");
        text.extend_from_slice(TOPICS.get(topic).map_or(&[], |name| name.as_bytes()));
        text.extend_from_slice(b"\ndata: ");
        text.extend_from_slice(body);
        text.extend_from_slice(b"\n\n");
        let text = Arc::new(text);
        let Ok(mut listeners) = self.listeners.lock() else { return };
        let before = listeners.len();
        listeners.retain(|(mask, sender)| mask & (1 << topic) == 0 || !matches!(sender.try_send(Arc::clone(&text)), Err(TrySendError::Full(_) | TrySendError::Disconnected(_))));
        if listeners.len() != before {
            self.wanted.store(listeners.iter().fold(0, |all, (mask, _)| all | mask), Ordering::Relaxed);
        }
    }

    pub fn listeners(&self) -> usize {
        self.listeners.lock().map_or(0, |listeners| listeners.len())
    }
}

pub type Change = (Option<Arc<Picture>>, Arc<Picture>);

pub const LOCAL: u64 = 1 << 62;
const MOST_LOCAL: usize = 4_096;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Said {
    Accepted,
    Ignored,
    Rejected,
}

#[derive(Default)]
pub struct Saying {
    pub held: Mutex<Option<Said>>,
    pub ready: Condvar,
}

struct Local {
    kind: beaconnet::kinds::Kind,
    bytes: Vec<u8>,
    saying: Arc<Saying>,
}

pub struct Guest {
    pub peer_id: Vec<u8>,
    pub enr: Option<Vec<u8>>,
    pub ip: [u8; 4],
    pub port: u16,
    pub outbound: bool,
    pub established: bool,
}

#[derive(Default)]
pub struct NetFacts {
    pub peer_id: Vec<u8>,
    pub enr: Vec<u8>,
    pub tcp: Option<([u8; 4], u16)>,
    pub udp: Option<([u8; 4], u16)>,
    pub seq: u64,
    pub attnets: u64,
    pub syncnets: u8,
    pub custody: u64,
    pub guests: Vec<Guest>,
}

pub struct Hub {
    pub network: Network,
    pub name: &'static str,
    pub config: Config,
    pub chain_id: u64,
    pub folder: String,
    pub shapes: [Shapes; 2],
    pub engine: bool,
    picture: Mutex<Option<Arc<Picture>>>,
    index: Mutex<Index>,
    held: Mutex<VecDeque<Arc<Held>>>,
    jobs: Mutex<Option<Gate>>,
    net: Mutex<Option<Arc<NetFacts>>>,
    pub bus: Bus,
    changes: Mutex<Option<Sender<Change>>>,
    local: Mutex<HashMap<u64, Local>>,
    next_local: AtomicU64,
    work: [AtomicU64; 4],
    told_work: Mutex<Option<Instant>>,
}

fn shapes_of(config: &Config, fork: Fork) -> Result<Shapes, String> {
    let forms = Forms::new(&config.preset, fork);
    let table = if fork.is_gloas() { names::GLOAS } else { names::FULU };
    let mut plan = Plan::new();
    for (name, id) in &forms.named {
        let record = matches!(forms.schema.kind(*id), beacon::schema::Kind::Container(_) | beacon::schema::Kind::ProgressiveContainer(_));
        if record && !plan.cover(&forms.schema, *id, name, table) {
            return Err(format!("the fields of {name} in {} have no names", fork.name()));
        }
    }
    Ok(Shapes { forms: Arc::new(forms), plan, name: fork.name() })
}

impl Hub {
    pub fn new(network: &Network, name: &'static str, chain_id: u64, folder: &str, engine: bool) -> Result<Hub, String> {
        let config = Config::of(network).ok_or("this node does not know the rules of that network")?;
        let shapes = [shapes_of(&config, Fork::Fulu)?, shapes_of(&config, Fork::Gloas)?];
        Ok(Hub {
            network: network.clone(),
            name,
            config,
            chain_id,
            folder: folder.to_string(),
            shapes,
            engine,
            picture: Mutex::new(None),
            index: Mutex::new(Index::default()),
            held: Mutex::new(VecDeque::new()),
            jobs: Mutex::new(None),
            net: Mutex::new(None),
            bus: Bus::default(),
            changes: Mutex::new(None),
            local: Mutex::new(HashMap::default()),
            next_local: AtomicU64::new(0),
            work: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
            told_work: Mutex::new(None),
        })
    }

    pub fn shapes_at(&self, slot: u64) -> &Shapes {
        let [before, since] = &self.shapes;
        if self.is_gloas(slot) { since } else { before }
    }

    pub fn is_gloas(&self, slot: u64) -> bool {
        self.network.fork_of_slot(slot).at_least(beacon::Fork::Gloas)
    }

    pub fn picture(&self) -> Option<Arc<Picture>> {
        self.picture.lock().ok().and_then(|held| held.clone())
    }

    pub fn join(&self, events: Gate) {
        if let Ok(mut jobs) = self.jobs.lock() {
            *jobs = Some(events);
        }
    }

    pub fn worked(&self, took: Duration) {
        let micros = took.as_micros() as u64;
        self.work[0].fetch_add(1, Ordering::Relaxed);
        self.work[1].fetch_add(micros, Ordering::Relaxed);
        self.work[2].fetch_max(micros, Ordering::Relaxed);
        if took > WORK_LONG {
            self.work[3].fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn work_told(&self) -> Option<String> {
        let mut told = self.told_work.lock().ok()?;
        if told.is_some_and(|when| when.elapsed() < WORK_EVERY) || self.work[0].load(Ordering::Relaxed) == 0 {
            return None;
        }
        *told = Some(Instant::now());
        let [slices, micros, longest, long] = self.work.each_ref().map(|held| held.swap(0, Ordering::Relaxed));
        Some(format!("I\tbeacon_api\tstate_work\tslices={slices}\tsum_us={micros}\tlongest_us={longest}\tover_2ms={long}"))
    }

    pub fn ask(&self, job: Box<dyn Job>) -> bool {
        self.jobs.lock().ok().and_then(|jobs| jobs.as_ref().map(|events| events.send(Event::Job(job)).is_ok())).unwrap_or(false)
    }

    pub fn net(&self) -> Option<Arc<NetFacts>> {
        self.net.lock().ok().and_then(|held| held.clone())
    }

    pub fn show_net(&self, facts: NetFacts) {
        if let Ok(mut held) = self.net.lock() {
            *held = Some(Arc::new(facts));
        }
    }

    pub fn readers(&self) -> Readers {
        Readers { blocks: Reader::new(format!("{}/blocks-", self.folder).as_bytes(), self.chain_id), columns: Reader::new(format!("{}/columns-", self.folder).as_bytes(), self.chain_id) }
    }

    pub fn submit(&self, kind: beaconnet::kinds::Kind, gloas: bool, bytes: Vec<u8>) -> Option<Arc<Saying>> {
        let ticket = LOCAL + self.next_local.fetch_add(1, Ordering::Relaxed);
        let saying = Arc::new(Saying::default());
        {
            let mut local = self.local.lock().ok()?;
            if local.len() >= MOST_LOCAL {
                return None;
            }
            local.insert(ticket, Local { kind, bytes: bytes.clone(), saying: Arc::clone(&saying) });
        }
        let heard = crate::beacon_checks::Heard { ticket, kind: crate::beacon_net::topic_of(kind), gloas, bytes };
        let sent = self.jobs.lock().ok().and_then(|jobs| jobs.as_ref().map(|events| events.send(Event::Heard(heard)).is_ok())).unwrap_or(false);
        if !sent {
            self.forget(ticket);
            return None;
        }
        Some(saying)
    }

    fn forget(&self, ticket: u64) -> Option<Local> {
        self.local.lock().ok()?.remove(&ticket)
    }

    pub fn judged(&self, ticket: u64, said: Said) -> Option<(beaconnet::kinds::Kind, Vec<u8>)> {
        let local = self.forget(ticket)?;
        if let Ok(mut held) = local.saying.held.lock() {
            *held = Some(said);
        }
        local.saying.ready.notify_all();
        (said == Said::Accepted).then_some((local.kind, local.bytes))
    }

    pub fn watch(&self, changes: Sender<Change>) {
        if let Ok(mut held) = self.changes.lock() {
            *held = Some(changes);
        }
    }

    fn told(&self, topic: usize, place: &Place, more: &str) {
        if self.bus.wants(topic) {
            let mut root = Vec::with_capacity(66);
            beaconjson::text::put_hex(&mut root, &place.root);
            let root = String::from_utf8(root).unwrap_or_default();
            let name = if topic == 1 || topic == 2 { "block" } else { "block_root" };
            self.bus.tell(topic, format!("{{\"slot\":\"{}\",\"{name}\":\"{root}\"{more}}}", place.slot).as_bytes());
        }
    }

    pub fn stored(&self, place: Place) {
        match place.kind {
            Kind::Block => {
                let fresh = self.index.lock().is_ok_and(|mut index| {
                    let fresh = index.blocks.insert(place.root, place).is_none();
                    if fresh {
                        index.slots.entry(place.slot).or_default().push(place.root);
                    }
                    fresh
                });
                if fresh {
                    self.told(2, &place, "");
                    self.told(1, &place, if self.engine { ",\"execution_optimistic\":false" } else { ",\"execution_optimistic\":true" });
                }
            }
            Kind::Envelope => {
                if self.index.lock().is_ok_and(|mut index| index.envelopes.insert(place.root, place).is_none()) {
                    self.told(6, &place, "");
                }
            }
            Kind::Column(column) => self.told(5, &place, &format!(",\"index\":\"{column}\"")),
        }
    }

    pub fn orphaned(&self, slot: u64, root: &Root) {
        let Ok(mut index) = self.index.lock() else { return };
        index.blocks.remove(root);
        index.envelopes.remove(root);
        let emptied = index.slots.get_mut(&slot).is_some_and(|roots| {
            roots.retain(|held| held != root);
            roots.is_empty()
        });
        if emptied {
            index.slots.remove(&slot);
        }
    }

    pub fn place(&self, root: &Root, kind: Kind) -> Option<Place> {
        let index = self.index.lock().ok()?;
        match kind {
            Kind::Block => index.blocks.get(root).copied(),
            Kind::Envelope => index.envelopes.get(root).copied(),
            Kind::Column(_) => None,
        }
    }

    pub fn stored_at(&self, slot: u64) -> Vec<Root> {
        self.index.lock().ok().and_then(|index| index.slots.get(&slot).cloned()).unwrap_or_default()
    }

    pub fn stored_after(&self, slot: u64) -> Option<(u64, Root)> {
        let index = self.index.lock().ok()?;
        index.slots.range(slot + 1..).next().and_then(|(slot, roots)| roots.first().map(|root| (*slot, *root)))
    }

    pub fn stored_before(&self, slot: u64) -> Option<(u64, Root)> {
        let index = self.index.lock().ok()?;
        index.slots.range(..=slot).next_back().and_then(|(slot, roots)| roots.first().map(|root| (*slot, *root)))
    }

    pub fn block(&self, root: &Root, readers: &mut Readers) -> Option<Arc<Held>> {
        if let Some(held) = self.held.lock().ok()?.iter().find(|held| held.root == *root) {
            return Some(Arc::clone(held));
        }
        let place = self.place(root, Kind::Block)?;
        let mut framed = Vec::new();
        if !readers.blocks.read(&place, &mut framed).ok()? {
            return None;
        }
        let ssz = unframed(&framed)?;
        let held = Arc::new(Held { root: *root, slot: place.slot, gloas: self.is_gloas(place.slot), ssz, body_root: Mutex::new(None) });
        let mut all = self.held.lock().ok()?;
        all.push_back(Arc::clone(&held));
        while all.len() > MOST_HELD || all.iter().map(|held| held.ssz.len()).sum::<usize>() > MOST_HELD_BYTES {
            let _ = all.pop_front();
        }
        Some(held)
    }

    pub fn envelope(&self, root: &Root, readers: &mut Readers) -> Option<Vec<u8>> {
        let place = self.place(root, Kind::Envelope)?;
        let mut framed = Vec::new();
        if !readers.blocks.read(&place, &mut framed).ok()? {
            return None;
        }
        unframed(&framed)
    }

    pub fn column(&self, place: &Place, readers: &mut Readers) -> Option<Vec<u8>> {
        let mut framed = Vec::new();
        if !readers.columns.read(place, &mut framed).ok()? {
            return None;
        }
        unframed(&framed)
    }

    pub fn show(&self, chain: &Chain<Disk>, head: &Head, since: u64) {
        let facts = chain.facts();
        let store = chain.store();
        let before = self.picture();
        let mut links = Vec::new();
        let mut root = head.node.root;
        while let Some(record) = facts.find(&root) {
            let status = if store.payload_known(&root) { Status::Full } else { Status::Pending };
            let optimistic = store.is_optimistic(&Node { root, status }).unwrap_or(true);
            links.push(Link { root, slot: record.slot, parent: record.parent, optimistic });
            if root == head.finalized.root || links.len() >= MOST_LINKS {
                break;
            }
            root = record.parent;
        }
        let walker = chain.walker();
        let state = walker.state();
        let pair = |id: usize| {
            let held = state.blob(id);
            (beaconstate::bytes::u64_at(held, 0), beaconstate::bytes::root_at(held, 8))
        };
        let checkpoints = if walker.root() == head.node.root && walker.slot() == head.slot {
            Some([pair(blob::PREVIOUS_JUSTIFIED), pair(blob::CURRENT_JUSTIFIED), pair(blob::FINALIZED)])
        } else {
            before.as_ref().filter(|before| before.head.node.root == head.node.root).and_then(|before| before.checkpoints)
        };
        let picture = Arc::new(Picture { head: *head, links, since, checkpoints, epochs: Arc::clone(&chain.known().head), engine: self.engine });
        if let Ok(mut held) = self.picture.lock() {
            *held = Some(Arc::clone(&picture));
        }
        if let Ok(changes) = self.changes.lock() {
            if let Some(changes) = changes.as_ref() {
                let _ = changes.send((before, picture));
            }
        }
    }
}

impl Held {
    pub fn message<'a>(&'a self, shapes: &Shapes) -> Option<&'a [u8]> {
        Some(shapes.forms.schema.fields(shapes.forms.signed_block, &self.ssz)?.first()?.of(&self.ssz))
    }

    pub fn body_root(&self, shapes: &Shapes) -> Option<Root> {
        if let Some(root) = *self.body_root.lock().ok()? {
            return Some(root);
        }
        let message = self.message(shapes)?;
        let body = shapes.forms.schema.fields(shapes.forms.block, message)?.get(4)?.of(message);
        let root = shapes.forms.schema.root(shapes.forms.body, body)?;
        *self.body_root.lock().ok()? = Some(root);
        Some(root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::TryRecvError;

    fn bus() -> Bus {
        Bus { wanted: AtomicU32::new(0), listeners: Mutex::new(Vec::new()) }
    }

    #[test]
    fn a_reader_that_stops_reading_is_dropped_and_the_other_hears_everything() {
        let bus = bus();
        let slow = bus.listen(0b11).unwrap();
        let quick = bus.listen(0b01).unwrap();
        let mut heard = 0;
        for at in 0..MOST_WAITING + 50 {
            bus.tell(0, format!("{at}").as_bytes());
            while let Ok(event) = quick.try_recv() {
                assert_eq!(event.as_slice(), format!("event: head\ndata: {heard}\n\n").as_bytes());
                heard += 1;
            }
        }
        assert_eq!(heard, MOST_WAITING + 50);
        assert_eq!(bus.listeners(), 1);
        assert!(bus.wants(0) && !bus.wants(1));
        assert_eq!(slow.try_iter().count(), MOST_WAITING);
        assert!(matches!(slow.try_recv(), Err(TryRecvError::Disconnected)));
    }

    #[test]
    fn an_event_reaches_only_who_asked_for_its_topic_and_readers_have_a_most() {
        let bus = bus();
        let blocks = bus.listen(1 << 1).unwrap();
        assert!(!bus.wants(0) && bus.wants(1));
        bus.tell(0, b"{}");
        assert!(matches!(blocks.try_recv(), Err(TryRecvError::Empty)));
        bus.tell(1, b"{\"slot\":\"1\"}");
        assert_eq!(blocks.try_recv().unwrap().as_slice(), b"event: block\ndata: {\"slot\":\"1\"}\n\n");
        let held: Vec<_> = (1..MOST_LISTENERS).map(|_| bus.listen(1).unwrap()).collect();
        assert!(bus.listen(1).is_none());
        drop(held);
        bus.tell(0, b"{}");
        assert_eq!(bus.listeners(), 1);
        assert!(bus.listen(1).is_some());
    }
}
