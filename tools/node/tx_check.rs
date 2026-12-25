use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use elnet::{Config, Node};
use evm::B256;
use keyed::HashMap;

use crate::halt;
use crate::run::now_ns;
use crate::tx_gossip::{hash_of, Arrival, Fault, Gossip, Note, Pool};

const BLOB_BYTES: usize = 131_072;

#[derive(Default)]
struct Shelf {
    held: HashMap<B256, Vec<u8>>,
    order: Vec<B256>,
    again: u64,
    strange: u64,
    lie: Option<B256>,
    ears: Vec<Box<dyn Fn(&[Note]) + Send + Sync>>,
}

#[derive(Default)]
struct TestPool {
    shelf: Mutex<Shelf>,
}

fn note_of(raw: &[u8], origin: u64) -> Option<Note> {
    let (hash, kind) = hash_of(raw)?;
    Some(Note { hash, kind, size: raw.len() as u32, slim: raw.len() as u32, columns: u128::MAX, origin, local: origin == 0 })
}

impl TestPool {
    fn add(&self, raws: Vec<(Vec<u8>, u64)>, size_lie: u32) -> usize {
        let mut shelf = self.shelf.lock().expect("a shelf");
        let mut notes = Vec::new();
        for (raw, origin) in raws {
            let Some(mut note) = note_of(&raw, origin) else {
                shelf.strange += 1;
                continue;
            };
            if shelf.held.contains_key(&note.hash) {
                shelf.again += 1;
                continue;
            }
            note.size += size_lie;
            shelf.held.insert(note.hash, raw);
            shelf.order.push(note.hash);
            notes.push(note);
        }
        for ear in shelf.ears.iter() {
            ear(&notes);
        }
        notes.len()
    }

    fn count(&self) -> usize {
        self.shelf.lock().expect("a shelf").held.len()
    }

    fn holds(&self, hash: &B256) -> bool {
        self.shelf.lock().expect("a shelf").held.contains_key(hash)
    }
}

impl Pool for TestPool {
    fn offer(&self, arrivals: Vec<Arrival>) -> usize {
        self.add(arrivals.into_iter().map(|arrival| (arrival.raw, arrival.peer)).collect(), 0)
    }

    fn wants(&self, hashes: &[B256]) -> Vec<bool> {
        let shelf = self.shelf.lock().expect("a shelf");
        hashes.iter().map(|hash| !shelf.held.contains_key(hash)).collect()
    }

    fn write(&self, hash: &B256, _slim: bool, out: &mut Vec<u8>) -> bool {
        let shelf = self.shelf.lock().expect("a shelf");
        match shelf.held.get(hash) {
            Some(raw) => {
                out.extend_from_slice(raw);
                true
            }
            None => false,
        }
    }

    fn cells(&self, _hash: &B256, _mask: u128) -> Option<(u128, Vec<u8>)> {
        None
    }

    fn known(&self, most: usize) -> Vec<Note> {
        let shelf = self.shelf.lock().expect("a shelf");
        shelf.order.iter().rev().take(most).filter_map(|hash| note_of(&shelf.held[hash], 0).map(|mut note| {
            note.size += if shelf.lie == Some(*hash) { 100 } else { 0 };
            note
        })).collect()
    }

    fn listen(&self, ear: Box<dyn Fn(&[Note]) + Send + Sync>) {
        self.shelf.lock().expect("a shelf").ears.push(ear);
    }

    fn complain(&self, _ear: Box<dyn Fn(u64, Fault) + Send + Sync>) {}

    fn follows(&self) -> bool {
        true
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn fill(&mut self, size: usize) -> Vec<u8> {
        (0..size).map(|_| self.next() as u8).collect()
    }
}

fn transaction(rng: &mut Rng, kind: u8, size: usize) -> Vec<u8> {
    let mut out = if kind == 0 { Vec::new() } else { vec![kind] };
    let whole = rlp::begin_list(&mut out);
    rlp::encode_u64(&mut out, rng.next());
    rlp::encode_bytes(&mut out, &rng.fill(size));
    rlp::end_list(&mut out, whole);
    out
}

fn blob_transaction(rng: &mut Rng, blobs: usize) -> Vec<u8> {
    let mut out = vec![3u8];
    let whole = rlp::begin_list(&mut out);
    let payload = rlp::begin_list(&mut out);
    rlp::encode_u64(&mut out, rng.next());
    rlp::encode_bytes(&mut out, &rng.fill(180));
    rlp::end_list(&mut out, payload);
    rlp::encode_u64(&mut out, 1);
    for width in [BLOB_BYTES, 48, 48] {
        let list = rlp::begin_list(&mut out);
        for _ in 0..blobs {
            rlp::encode_bytes(&mut out, &rng.fill(width));
        }
        rlp::end_list(&mut out, list);
    }
    rlp::end_list(&mut out, whole);
    out
}

struct Member {
    node: Node,
    gossip: Gossip,
    pool: Arc<TestPool>,
}

fn member(tag: u8) -> Member {
    let (secret, seed) = ([tag; 32], [tag ^ 0x5a; 32]);
    let mut config = Config::hoodi(&secret, &seed, 1_800_000_000);
    config.bind_ip = [127, 0, 0, 1];
    config.tcp_port = Some(0);
    config.status_wait_ms = 400;
    config.relay = true;
    config.pool = true;
    let node = Node::new(config).unwrap_or_else(|error| halt::stop(&format!("a node on the loopback: {:?}", error)));
    let pool = Arc::new(TestPool::default());
    let gossip = Gossip::new(pool.clone(), u64::from(tag) * 77);
    Member { node, gossip, pool }
}

fn turn(members: &mut [Member]) {
    for member in members.iter_mut() {
        let _ = member.node.poll(1);
        for ask in member.node.take_asks() {
            let _ = member.gossip.takes(&mut member.node, &ask);
        }
        for reply in member.node.take_replies() {
            member.gossip.reply(&mut member.node, reply.peer, reply.code, &reply.data);
        }
        let ready: Vec<(u64, u64)> = member.node.peers().iter().filter(|peer| peer.ready).map(|peer| (peer.id, peer.version)).collect();
        member.gossip.step(&mut member.node, &ready, now_ns() / 1_000_000);
    }
}

fn until(members: &mut [Member], what: &str, done: impl Fn(&[Member]) -> bool) {
    let began = Instant::now();
    while !done(members) {
        if began.elapsed() > Duration::from_secs(40) {
            for member in members.iter() {
                eprintln!("{:?} {:?} holds {}", member.gossip.tally, member.gossip.counts(), member.pool.count());
            }
            halt::stop(&format!("tx_check: {} did not happen in time", what));
        }
        turn(members);
    }
}

fn ready(member: &Member) -> usize {
    member.node.peers().iter().filter(|peer| peer.ready).count()
}

pub fn main(_args: Vec<String>) {
    let mut members = vec![member(0x51), member(0x52), member(0x53)];
    for (from, to) in [(1usize, 0usize), (2, 0), (2, 1)] {
        let (key, port) = (*members[to].node.public_key(), members[to].node.tcp_port());
        if !members[from].node.add_peer(&key, [127, 0, 0, 1], port) {
            halt::stop("tx_check: a peer could not be added");
        }
    }
    until(&mut members, "three connected nodes", |members| members.iter().all(|member| ready(member) == 2));
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    let mut made: Vec<Vec<u8>> = Vec::new();
    for at in 0..300usize {
        made.push(transaction(&mut rng, [0u8, 1, 2, 4][at % 4], 100 + at % 200));
    }
    for at in 0..20usize {
        made.push(transaction(&mut rng, 2, 5_000 + at * 700));
    }
    for at in 0..3usize {
        made.push(blob_transaction(&mut rng, 1 + at));
    }
    members[0].pool.add(made.iter().map(|raw| (raw.clone(), 0)).collect(), 0);
    let total = made.len();
    until(&mut members, "all transactions at all nodes", |members| members.iter().all(|member| member.pool.count() == total));
    for (at, member) in members.iter().enumerate() {
        let shelf = member.pool.shelf.lock().expect("a shelf");
        for raw in made.iter() {
            let (hash, _) = hash_of(raw).expect("a hash");
            if shelf.held.get(&hash) != Some(raw) {
                halt::stop(&format!("tx_check: node {} holds other bytes than were sent", at));
            }
        }
        let tally = member.gossip.tally;
        if tally.liars != 0 || shelf.strange != 0 || tally.whole_out_bytes > tally.whole_out * u64::from(elnet::fetch::WHOLE_UP_TO) {
            halt::stop(&format!("tx_check: node {} saw a broken rule: {:?} strange {}", at, tally, shelf.strange));
        }
        println!("TX\tnode={}\theld={}\t{:?}\t{:?}\toffered_again={}", at, shelf.held.len(), tally, member.gossip.counts(), shelf.again);
    }
    let first = members[0].gossip.tally;
    if first.whole_out == 0 || first.announced_out == 0 || first.served < 23 {
        halt::stop(&format!("tx_check: the first node did not both broadcast and announce and serve the large ones: {:?}", first));
    }
    for member in members[1..].iter() {
        let (tally, counts) = (member.gossip.tally, member.gossip.counts());
        if tally.fetched < 23 || tally.fetched > counts.delivered || counts.asked > counts.delivered + counts.missing + counts.late * 256 || counts.mismatched != 0 {
            halt::stop(&format!("tx_check: fetching went wrong: {:?} {:?}", tally, counts));
        }
    }
    let asked: u64 = members[1..].iter().map(|member| member.gossip.counts().asked).sum();
    println!("TX\tforward\ttransactions={}\tasked_by_two_nodes={}\tneeded_at_least={}", total, asked, 46);

    let mut back: Vec<Vec<u8>> = Vec::new();
    for at in 0..50usize {
        back.push(transaction(&mut rng, [0u8, 1, 2, 4][at % 4], 150 + 90 * (at % 60)));
    }
    members[1].pool.add(back.iter().map(|raw| (raw.clone(), 0)).collect(), 0);
    until(&mut members, "the transactions of the second node at all nodes", |members| members.iter().all(|member| member.pool.count() == total + 50));
    println!("TX\tback\ttransactions={}", back.len());

    let mut late = member(0x54);
    for to in 0..3usize {
        let (key, port) = (*members[to].node.public_key(), members[to].node.tcp_port());
        let _ = late.node.add_peer(&key, [127, 0, 0, 1], port);
    }
    members.push(late);
    until(&mut members, "a node that joined later having everything", |members| members[3].pool.count() == total + 50);
    let counts = members[3].gossip.counts();
    if counts.asked != counts.delivered || counts.delivered != (total + 50) as u64 {
        halt::stop(&format!("tx_check: the late node asked {} times for {} transactions and got {}", counts.asked, total + 50, counts.delivered));
    }
    println!("TX\tlate_joiner\ttransactions={}\tasked={}\tdelivered={}\tfrom_three_announcers_each", total + 50, counts.asked, counts.delivered);

    let lie = transaction(&mut rng, 2, 9_000);
    let (lie_hash, _) = hash_of(&lie).expect("a hash");
    let before: Vec<u64> = members.iter().map(|member| member.gossip.tally.liars).collect();
    members[2].pool.shelf.lock().expect("a shelf").lie = Some(lie_hash);
    members[2].pool.add(vec![(lie, 0)], 100);
    until(&mut members, "the nodes dropping the one that lied about a size", |members| [0usize, 1, 3].iter().all(|at| members[*at].gossip.tally.liars == before[*at] + 1));
    if [0usize, 1, 3].iter().any(|at| members[*at].pool.holds(&lie_hash)) {
        halt::stop("tx_check: a transaction that was lied about was taken");
    }
    println!("TX\tliar\tdropped_by=3\ttaken=0");

    let loud = member(0x55);
    let (key, port) = (*members[0].node.public_key(), members[0].node.tcp_port());
    members.push(loud);
    let _ = members[4].node.add_peer(&key, [127, 0, 0, 1], port);
    until(&mut members, "a fifth node being connected", |members| ready(&members[4]) == 1);
    let blob = blob_transaction(&mut rng, 1);
    let (blob_hash, _) = hash_of(&blob).expect("a hash");
    let mut whole = Vec::new();
    ethwire::message::encode_transactions(&[blob.as_slice()], &mut whole);
    let (to, before) = (members[4].node.peers()[0].id, members[0].gossip.tally.liars);
    if !members[4].node.request(to, false, ethwire::message::TRANSACTIONS, &whole) {
        halt::stop("tx_check: the blob transaction could not be sent");
    }
    until(&mut members, "the node dropping the one that sent a blob transaction whole", |members| members[0].gossip.tally.liars == before + 1);
    if members.iter().any(|member| member.pool.holds(&blob_hash)) {
        halt::stop("tx_check: a blob transaction that was sent whole was taken");
    }
    println!("TX\tblob_sent_whole\tdropped_by=1\ttaken=0");
    println!("TX\tdone");
}
