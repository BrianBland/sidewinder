use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use beaconchain::walker::Walker;
use beaconchain::Root;
use beaconstate::place::blob;
use beaconstate::BeaconState;
use gossiprules::epochs::{committees_of_state, sync_members, Committees, SyncMembers};
use statetransition::{access, Checks, Context};

use crate::beacon_door::{Client, Reply};
use crate::beacon_routes::{refusal, Api, Found};
use crate::beacon_states::Kept;
use crate::beacon_view::Picture;

pub const MOST_BLOCKS: usize = if cfg!(test) { 16 } else { 512 };
const MOST_SLOTS: u64 = 2 * MOST_BLOCKS as u64;
const MOST_TIME: Duration = Duration::from_secs(30);
const LOOK: Duration = Duration::from_millis(250);
const HOLD: Duration = Duration::from_secs(180);
const THREADS: usize = 2;
const CHECKS: Checks = Checks { signatures: false, state_root: true, execution_valid: true };

pub struct Built {
    pub slot: u64,
    pub root: Root,
    pub bytes: Arc<Vec<u8>>,
}

pub struct Seats {
    pub slot: u64,
    pub root: Root,
    pub committees: Vec<Arc<Committees>>,
    pub sync_current: Arc<SyncMembers>,
    pub sync_next: Arc<SyncMembers>,
}

#[derive(Default)]
struct Bench {
    busy: bool,
    last: Option<(Arc<Built>, Instant)>,
    seats: Option<(Arc<Seats>, Instant)>,
    watched: bool,
}

pub struct Replays {
    bench: Arc<Mutex<Bench>>,
    free: Condvar,
    hold: Duration,
}

impl Default for Replays {
    fn default() -> Replays {
        Replays::holding(HOLD)
    }
}

fn let_go(bench: &Mutex<Bench>) {
    loop {
        let left = {
            let Ok(mut bench) = bench.lock() else { return };
            let now = Instant::now();
            if bench.last.as_ref().is_some_and(|(_, until)| *until <= now) {
                bench.last = None;
            }
            if bench.seats.as_ref().is_some_and(|(_, until)| *until <= now) {
                bench.seats = None;
            }
            let ends = [bench.last.as_ref().map(|(_, until)| *until), bench.seats.as_ref().map(|(_, until)| *until)];
            match ends.into_iter().flatten().min() {
                Some(first) => first.saturating_duration_since(now).max(Duration::from_millis(1)),
                None => {
                    bench.watched = false;
                    return;
                }
            }
        };
        std::thread::sleep(left);
    }
}

struct Turn<'a>(&'a Replays);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        if let Ok(mut bench) = self.0.bench.lock() {
            bench.busy = false;
        }
        self.0.free.notify_one();
    }
}

impl Replays {
    fn holding(hold: Duration) -> Replays {
        Replays { bench: Arc::new(Mutex::new(Bench::default())), free: Condvar::new(), hold }
    }

    fn last(&self, slot: u64, root: &Root) -> Option<Arc<Built>> {
        let bench = self.bench.lock().ok()?;
        bench.last.as_ref().map(|(built, _)| built).filter(|built| built.slot == slot && built.root == *root).cloned()
    }

    fn turn(&self, until: Instant, client: &Client) -> Option<Turn<'_>> {
        let mut bench = self.bench.lock().ok()?;
        while bench.busy {
            let left = until.checked_duration_since(Instant::now()).filter(|left| !left.is_zero())?;
            if client.gone() {
                return None;
            }
            bench = self.free.wait_timeout(bench, left.min(LOOK)).ok()?.0;
        }
        bench.busy = true;
        Some(Turn(self))
    }

    fn watch(&self, bench: &mut Bench) {
        if (bench.last.is_some() || bench.seats.is_some()) && !bench.watched {
            let watched = Arc::clone(&self.bench);
            bench.watched = std::thread::Builder::new().name(String::from("beacon-replay-hold")).spawn(move || let_go(&watched)).is_ok();
        }
    }

    fn keep(&self, built: Option<&Arc<Built>>) {
        let Ok(mut bench) = self.bench.lock() else { return };
        bench.last = built.map(|built| (Arc::clone(built), Instant::now() + self.hold));
        self.watch(&mut bench);
    }

    fn seats(&self, slot: u64, root: &Root) -> Option<Arc<Seats>> {
        let bench = self.bench.lock().ok()?;
        bench.seats.as_ref().map(|(seats, _)| seats).filter(|seats| seats.slot == slot && seats.root == *root).cloned()
    }

    fn keep_seats(&self, seats: &Arc<Seats>) {
        let Ok(mut bench) = self.bench.lock() else { return };
        bench.seats = Some((Arc::clone(seats), Instant::now() + self.hold));
        self.watch(&mut bench);
    }
}

fn kept_slots(folder: &str, below: u64) -> Vec<u64> {
    let Ok(entries) = std::fs::read_dir(folder) else { return Vec::new() };
    let named = entries.filter_map(|entry| entry.ok()?.file_name().to_str()?.strip_prefix("state-")?.strip_suffix(".state")?.parse::<u64>().ok());
    let mut slots: Vec<u64> = named.filter(|slot| *slot < below && below - *slot <= MOST_SLOTS).collect();
    slots.sort_unstable();
    slots
}

fn committees_at(context: &mut Context, state: &BeaconState, slot: u64) -> Result<Vec<Arc<Committees>>, Reply> {
    let now = slot / context.preset().slots_per_epoch;
    let epochs = [now.checked_sub(1), Some(now), now.checked_add(1)];
    let mut committees = Vec::with_capacity(epochs.len());
    for epoch in epochs.into_iter().flatten() {
        committees.push(committees_of_state(context, state, epoch, &[0; 32], None).map_err(|why| {
            refusal(500, &format!("beacon state at slot {slot}: committees of epoch {epoch}: {}", why.reason))
        })?);
    }
    Ok(committees)
}

impl Api {
    fn way_to(&self, picture: &Picture, slot: u64) -> Option<(Kept, Vec<Found>)> {
        for from in kept_slots(&self.hub.folder, slot).into_iter().rev() {
            let Some(kept) = Kept::open(&self.hub.folder, from) else { continue };
            let there = self.at_slot(picture, from);
            if there.is_some_and(|found| found.root != kept.root) {
                continue;
            }
            let blocks: Vec<Found> = (from + 1..=slot).filter_map(|at| self.at_slot(picture, at)).collect();
            if blocks.len() > MOST_BLOCKS || (blocks.is_empty() && there.is_none() && from > picture.final_slot()) {
                return None;
            }
            return Some((kept, blocks));
        }
        None
    }

    fn replay(&self, base: &Kept, blocks: &[Found], slot: u64, until: Instant, client: &Client) -> Result<Vec<u8>, Reply> {
        let broken = |what: &str| refusal(500, &format!("beacon state at slot {slot}: {what}"));
        let read = base.with(|bytes| beaconchain::anchor::read(&self.hub.network, bytes, THREADS));
        let anchor = read.and_then(|read| read.ok()).ok_or_else(|| broken("a kept state could not be read"))?;
        let mut seed = [0u8; 32];
        let _ = sys::file::fill_random(&mut seed);
        let mut walker = Walker::new(anchor, &self.hub.config, &seed);
        for found in blocks {
            if Instant::now() >= until {
                return Err(refusal(503, &format!("beacon state at slot {slot}: {} stored blocks after the kept state of slot {} took too long", blocks.len(), base.slot)));
            }
            if client.gone() {
                return Err(refusal(503, "the client left"));
            }
            let held = self.held(found)?;
            if let Err(why) = walker.apply(&found.root, &held.ssz, &CHECKS) {
                return Err(broken(&format!("the stored block of slot {} does not follow the kept state of slot {}: {}", found.slot, base.slot, why.reason)));
            }
            walker.settle(&found.root);
        }
        if let Err(why) = walker.go_ahead(slot) {
            return Err(broken(&format!("the slots after the last block: {}", why.reason)));
        }
        Ok(walker.state().encode())
    }

    fn seats_of(&self, kept: &Kept) -> Result<Seats, Reply> {
        let broken = || refusal(500, &format!("beacon state at slot {}: the state could not be read", kept.slot));
        let forms = &self.hub.shapes_at(kept.slot).forms;
        let mut state = kept.with(|bytes| BeaconState::decode(forms, bytes, THREADS)).flatten().ok_or_else(broken)?;
        if access::slot(&state) != kept.slot || state.blob(blob::GENESIS_VALIDATORS_ROOT) != self.hub.network.genesis_validators_root {
            return Err(broken());
        }
        let mut context = Context::new(&self.hub.config);
        let committees = committees_at(&mut context, &state, kept.slot)?;
        let sync_current = Arc::new(sync_members(&mut state, blob::CURRENT_SYNC_COMMITTEE));
        let sync_next = Arc::new(sync_members(&mut state, blob::NEXT_SYNC_COMMITTEE));
        Ok(Seats { slot: kept.slot, root: kept.root, committees, sync_current, sync_next })
    }

    pub fn seated(&self, kept: &Kept, client: &Client) -> Result<Arc<Seats>, Reply> {
        if let Some(seats) = self.replays.seats(kept.slot, &kept.root) {
            return Ok(seats);
        }
        let busy = || refusal(503, &format!("beacon state at slot {}: another state is being built from stored blocks", kept.slot));
        let _turn = self.replays.turn(Instant::now() + MOST_TIME, client).ok_or_else(busy)?;
        if let Some(seats) = self.replays.seats(kept.slot, &kept.root) {
            return Ok(seats);
        }
        let started = Instant::now();
        let work = || {
            sys::thread::lowest_priority();
            self.seats_of(kept)
        };
        let lost = || refusal(500, &format!("beacon state at slot {}: the thread that reads it could not run", kept.slot));
        let seats = std::thread::scope(|scope| match std::thread::Builder::new().name(String::from("beacon-replay")).spawn_scoped(scope, work) {
            Ok(thread) => thread.join().unwrap_or_else(|_| Err(lost())),
            Err(_) => Err(lost()),
        })?;
        say!("I\tapi-committees\tslot={}\tepochs={}\tms={}", kept.slot, seats.committees.len(), started.elapsed().as_millis());
        let seats = Arc::new(seats);
        self.replays.keep_seats(&seats);
        Ok(seats)
    }

    pub fn built(&self, picture: &Picture, slot: u64, client: &Client) -> Result<Arc<Built>, Reply> {
        let none = || refusal(404, &format!("beacon state at slot {slot}: this node keeps the state of the head and a finalized one now and then, and builds another from at most {MOST_BLOCKS} stored blocks after a kept one"));
        let (base, blocks) = self.way_to(picture, slot).ok_or_else(none)?;
        let root = blocks.last().map_or(base.root, |found| found.root);
        if let Some(built) = self.replays.last(slot, &root) {
            return Ok(built);
        }
        let until = Instant::now() + MOST_TIME;
        let busy = || refusal(503, &format!("beacon state at slot {slot}: another state is being built from stored blocks"));
        let _turn = self.replays.turn(until, client).ok_or_else(busy)?;
        if let Some(built) = self.replays.last(slot, &root) {
            return Ok(built);
        }
        self.replays.keep(None);
        let started = Instant::now();
        let work = || {
            sys::thread::lowest_priority();
            self.replay(&base, &blocks, slot, until, client)
        };
        let lost = || refusal(500, &format!("beacon state at slot {slot}: the thread that builds it could not run"));
        let bytes = std::thread::scope(|scope| match std::thread::Builder::new().name(String::from("beacon-replay")).spawn_scoped(scope, work) {
            Ok(thread) => thread.join().unwrap_or_else(|_| Err(lost())),
            Err(_) => Err(lost()),
        })?;
        say!("I\tapi-state\tslot={slot}\tfrom={}\tblocks={}\tbytes={}\tms={}", base.slot, blocks.len(), bytes.len(), started.elapsed().as_millis());
        let built = Arc::new(Built { slot, root, bytes: Arc::new(bytes) });
        self.replays.keep(Some(&built));
        Ok(built)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    use beaconmaker::{Maker, Setup, Who};

    use super::*;
    use crate::beacon_chain::Event;
    use crate::beacon_full::{Full, Wish};
    use crate::run::hex;

    const OCTETS: &str = "application/octet-stream";
    const JSON: &str = "application/json";

    fn free_port() -> u16 {
        TcpListener::bind("127.0.0.1:0").expect("a port").local_addr().expect("its address").port()
    }

    fn ask(port: u16, target: &str, accept: &str) -> Option<(u16, Vec<u8>)> {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
        write!(stream, "GET {target} HTTP/1.1\r\nHost: x\r\nAccept: {accept}\r\nConnection: close\r\n\r\n").ok()?;
        let mut data = Vec::new();
        stream.read_to_end(&mut data).ok()?;
        let end = data.windows(4).position(|window| window == b"\r\n\r\n")?;
        let status = std::str::from_utf8(data.get(9..12)?).ok()?.parse().ok()?;
        Some((status, data.split_off(end + 4)))
    }

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let ours = TcpStream::connect(listener.local_addr().expect("its address")).expect("a connection");
        (ours, listener.accept().expect("the other end").0)
    }

    #[test]
    fn a_state_between_the_kept_ones_is_the_one_the_chain_had_and_the_limit_of_blocks_holds() {
        const LAST: u64 = 24;
        const EMPTY: u64 = 16;
        let mut setup = Setup::minimal(64);
        setup.slot_ms = 3_600_000;
        setup.genesis_time = crate::beacon_chain::unix_ms() / 1_000 - LAST * 3_600 - 600;
        let mut maker = Maker::new(&setup).expect("a maker");
        let network = maker.network.clone();
        let mut roots = vec![maker.genesis_root()];
        for slot in 1..=LAST {
            let before = *roots.last().expect("a root");
            roots.push(if slot == EMPTY { before } else { maker.extend(&before, slot, &Who::All).expect("a block") });
        }
        let base = format!("{}/sw-beacon-replay-{}", std::env::temp_dir().display(), std::process::id());
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("a folder");
        let state = format!("{base}/genesis.ssz");
        std::fs::write(&state, maker.genesis()).expect("a file");
        let port = free_port();
        let wish = Wish { network, name: "replay", chain_id: 77, folder: format!("{base}/node"), sources: vec![state], blocks_from: String::new(), port: free_port(), peers: 0, api: Some(([127, 0, 0, 1], port)), statics: Vec::new() };
        let full = Full::start(wish, None).expect("a whole client");
        let vouched = beacon::follow::Confirmed { hash: [0; 32], slot: 0, beacon_root: roots[0], signers: 0 };
        full.hear(&crate::consensus::Sight::Head(lightclient::HeadEvent::Finalized(vouched)));
        for slot in (1..=LAST).filter(|slot| *slot != EMPTY) {
            full.events.send(Event::Block(maker.signed(&roots[slot as usize]).to_vec())).expect("the client listens");
        }
        let started = Instant::now();
        loop {
            let told = ask(port, &format!("/eth/v1/beacon/blocks/{LAST}/root"), JSON);
            if told.as_ref().is_some_and(|(status, _)| *status == 200) {
                break;
            }
            assert!(started.elapsed() < Duration::from_secs(30), "the client has no block of slot {LAST}: {:?}", told.map(|(status, body)| (status, String::from_utf8_lossy(&body).into_owned())));
            std::thread::sleep(Duration::from_millis(50));
        }
        let state_of = |slot: u64| ask(port, &format!("/eth/v2/debug/beacon/states/{slot}"), OCTETS).expect("an answer");
        for slot in [12, EMPTY, 17, 1, 0] {
            let (status, bytes) = state_of(slot);
            assert_eq!(status, 200, "slot {slot}: {}", String::from_utf8_lossy(&bytes));
            assert!(bytes == maker.state_bytes(&roots[slot as usize], slot).expect("the state the chain had"), "slot {slot}");
        }
        let block = maker.signed(&roots[17]).to_vec();
        let claimed = format!("\"0x{}\"", hex(&block[100 + 48..100 + 80]));
        let (status, told) = ask(port, "/eth/v1/beacon/states/17/root", JSON).expect("an answer");
        assert!(status == 200 && String::from_utf8_lossy(&told).contains(&claimed), "{}", String::from_utf8_lossy(&told));
        let (status, told) = ask(port, &format!("/eth/v1/beacon/states/{}/finality_checkpoints", claimed.trim_matches('"')), JSON).expect("an answer");
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&told));
        let data_of = |path: &str| {
            let (status, told) = ask(port, path, JSON).expect("an answer");
            let text = String::from_utf8_lossy(&told).into_owned();
            assert_eq!(status, 200, "{path}: {text}");
            text.split_once("\"data\":").map(|(_, data)| data.to_string()).expect("data")
        };
        for epoch in [2, 3] {
            let built = data_of(&format!("/eth/v1/beacon/states/17/committees?epoch={epoch}"));
            assert!(built.len() > 200 && built == data_of(&format!("/eth/v1/beacon/states/head/committees?epoch={epoch}")), "epoch {epoch}: {built}");
        }
        assert!(data_of("/eth/v1/beacon/states/17/committees?slot=17") == data_of("/eth/v1/beacon/states/head/committees?epoch=2&slot=17"));
        assert!(data_of("/eth/v1/beacon/states/17/committees?epoch=1") != data_of("/eth/v1/beacon/states/17/committees?epoch=2"));
        assert!(data_of("/eth/v1/beacon/states/0/committees").len() > 200, "the kept state has committees as well");
        let members = data_of("/eth/v1/beacon/states/17/sync_committees");
        assert!(members.len() > 200 && members == data_of("/eth/v1/beacon/states/head/sync_committees"), "{members}");
        assert_eq!(data_of(&format!("/eth/v1/beacon/states/{EMPTY}/committees?slot={EMPTY}")), data_of(&format!("/eth/v1/beacon/states/17/committees?slot={EMPTY}")));
        assert_eq!(data_of(&format!("/eth/v1/beacon/states/{EMPTY}/sync_committees")), members);
        for part in ["committees", "sync_committees"] {
            assert_eq!(ask(port, &format!("/eth/v1/beacon/states/{}/{part}", LAST + 40), JSON).expect("an answer").0, 404);
        }
        for (path, wanted) in [("17/committees?epoch=4", 400), ("17/committees?epoch=0", 404), ("17/sync_committees?epoch=4000", 400)] {
            assert_eq!(ask(port, &format!("/eth/v1/beacon/states/{path}"), JSON).expect("an answer").0, wanted, "{path}");
        }
        let (status, told) = state_of(18);
        assert!(status == 404 && String::from_utf8_lossy(&told).contains("at most 16 stored blocks"), "{status} {}", String::from_utf8_lossy(&told));
        assert_eq!(state_of(LAST).0, 200);
        assert_eq!(state_of(LAST + 40).0, 404);
        full.stop();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_failure_to_compute_committees_is_reported() {
        let maker = Maker::new(&Setup::minimal(64)).expect("a maker");
        let mut config = beaconstate::Config::of(&maker.network).expect("a config");
        let anchor = beaconchain::anchor::read(&maker.network, maker.genesis(), THREADS).expect("a state");
        config.preset.target_committee_size = 0;
        let reply = committees_at(&mut Context::new(&config), &anchor.state, 0).err().expect("committee computation must fail");
        assert_eq!(reply.status, 500);
        let crate::beacon_door::Body::Whole(body) = reply.body else { panic!("a JSON error") };
        let message = String::from_utf8_lossy(&body);
        assert!(message.contains("committees of epoch 0") && message.contains("division by zero"), "{message}");
    }

    #[test]
    fn one_replay_at_a_time_and_who_waits_gives_up_at_its_time_or_when_its_client_left() {
        let replays = Replays::default();
        let soon = |ms: u64| Instant::now() + Duration::from_millis(ms);
        let first = replays.turn(soon(10), &Client::none()).expect("nobody else is at work");
        let started = Instant::now();
        assert!(replays.turn(soon(120), &Client::none()).is_none());
        assert!(started.elapsed() >= Duration::from_millis(120) && started.elapsed() < Duration::from_secs(5));
        let (ours, theirs) = pair();
        assert!(!Client::of(&theirs).gone());
        drop(ours);
        let started = Instant::now();
        assert!(replays.turn(soon(20_000), &Client::of(&theirs)).is_none());
        assert!(started.elapsed() < Duration::from_secs(5));
        let built = Arc::new(Built { slot: 7, root: [1; 32], bytes: Arc::new(vec![1, 2, 3]) });
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| replays.turn(soon(20_000), &Client::none()).is_some_and(|_turn| replays.last(7, &[1; 32]).is_some()));
            std::thread::sleep(Duration::from_millis(50));
            replays.keep(Some(&built));
            drop(first);
            assert!(waiting.join().expect("the one who waited"), "the turn passes on, and what was built before it is there");
        });
        assert!(replays.last(7, &[2; 32]).is_none() && replays.last(8, &[1; 32]).is_none());
        assert!(replays.turn(soon(10), &Client::none()).is_some());
    }

    #[test]
    fn what_was_built_is_held_for_its_time_and_then_let_go() {
        let hold = Duration::from_secs(1);
        let replays = Replays::holding(hold);
        let built = |slot: u64| Arc::new(Built { slot, root: [1; 32], bytes: Arc::new(vec![0; 1 << 20]) });
        let gone = |built: &Arc<Built>, since: Instant| {
            while Arc::strong_count(built) > 1 {
                assert!(since.elapsed() < Duration::from_secs(30), "what was built is never let go");
                std::thread::sleep(Duration::from_millis(20));
            }
            since.elapsed()
        };
        let (first, second) = (built(7), built(8));
        replays.keep(Some(&first));
        replays.keep(Some(&second));
        let began = Instant::now();
        assert_eq!(Arc::strong_count(&first), 1, "one is held at a time");
        assert!(gone(&second, began) >= hold - Duration::from_millis(50));
        assert!(replays.last(8, &[1; 32]).is_none());
        let began = Instant::now();
        replays.keep(Some(&first));
        assert!(gone(&first, began) >= hold, "the one built after the first was let go is held for its time as well");
        let seats = Arc::new(Seats { slot: 7, root: [1; 32], committees: Vec::new(), sync_current: Arc::new(SyncMembers { members: Vec::new() }), sync_next: Arc::new(SyncMembers { members: Vec::new() }) });
        let began = Instant::now();
        replays.keep_seats(&seats);
        replays.keep(Some(&second));
        assert!(replays.seats(7, &[1; 32]).is_some() && replays.seats(7, &[2; 32]).is_none() && replays.seats(8, &[1; 32]).is_none());
        while Arc::strong_count(&seats) > 1 || Arc::strong_count(&second) > 1 {
            assert!(began.elapsed() < Duration::from_secs(30), "committees or a state are never let go");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(began.elapsed() >= hold);
    }

    #[test]
    fn a_client_that_is_silent_or_has_sent_more_is_still_there() {
        let (mut ours, theirs) = pair();
        assert!(!Client::of(&theirs).gone());
        ours.write_all(b"GET").expect("a write");
        std::thread::sleep(Duration::from_millis(50));
        assert!(!Client::of(&theirs).gone());
        drop(ours);
        assert!(!Client::of(&theirs).gone(), "what it sent before it left is still to be read");
        let mut read = [0u8; 3];
        (&theirs).read_exact(&mut read).expect("the bytes");
        assert!(Client::of(&theirs).gone());
    }
}
