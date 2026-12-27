use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use beacon::Network;
use beaconchain::{Anchor, Root};
use lightclient::HeadEvent;

use crate::beacon_api::Shelf;
use crate::beacon_chain::{unix_ms, Disk, Event, Runner, Word};
use crate::beacon_door::Door;
use crate::beacon_routes::Api;
use crate::beacon_view::Hub;
use crate::beacon_exec::{Feeder, Tell};
use crate::beacon_http;
use crate::beacon_net::{Bell, Net, Plan, Running};
use crate::beacon_serve::{self, Errand};
use crate::checkpoint::{self, Finals, Search, Standing};
use crate::consensus::{self, Sight};
use crate::run::hex;
use crate::halt;

pub struct Wish {
    pub network: Network,
    pub name: &'static str,
    pub chain_id: u64,
    pub folder: String,
    pub sources: Vec<String>,
    pub blocks_from: String,
    pub port: u16,
    pub peers: usize,
    pub api: Option<([u8; 4], u16)>,
    pub statics: Vec<([u8; 4], u16)>,
}

pub struct Full {
    pub events: Sender<Event>,
    pub shelf: Arc<OnceLock<Shelf>>,
    finals: Arc<Finals>,
    head: Arc<AtomicU64>,
    stopping: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
    started: Instant,
}

struct Start {
    wish: Wish,
    shelf: Arc<OnceLock<Shelf>>,
    feeder: Option<Feeder>,
    events: Sender<Event>,
    arrivals: Receiver<Event>,
    finals: Arc<Finals>,
    head: Arc<AtomicU64>,
    stopping: Arc<AtomicBool>,
    started: Instant,
}

impl Full {
    pub fn start(wish: Wish, tell: Option<Tell>) -> Result<Full, String> {
        std::fs::create_dir_all(&wish.folder).map_err(|error| format!("{}: {error}", wish.folder))?;
        let (events, arrivals) = channel();
        let (finals, head, stopping, started) = (Arc::new(Finals::default()), Arc::new(AtomicU64::new(0)), Arc::new(AtomicBool::new(false)), Instant::now());
        let feeder = tell.map(|tell| Feeder::new(&wish.network, tell));
        let shelf = Arc::new(OnceLock::new());
        let start = Start { wish, shelf: Arc::clone(&shelf), feeder, events: events.clone(), arrivals, finals: Arc::clone(&finals), head: Arc::clone(&head), stopping: Arc::clone(&stopping), started };
        let work = move || {
            if let Err(reason) = start.run() {
                halt::stop(&reason);
            }
        };
        let thread = std::thread::Builder::new().name(String::from("beacon-chain")).spawn(work).map_err(|error| error.to_string())?;
        Ok(Full { events, shelf, finals, head, stopping, thread: Mutex::new(Some(thread)), started })
    }

    pub fn hear(&self, sight: &Sight) {
        match sight {
            Sight::Head(HeadEvent::Finalized(last)) => {
                say!("I\tfinal\tslot={}\t0x{}\tafter_ms={}", last.slot, hex(&last.beacon_root), self.started.elapsed().as_millis());
                self.finals.add(last.slot, last.beacon_root);
                let _ = self.events.send(Event::Final(last.slot, last.beacon_root));
            }
            Sight::Head(HeadEvent::Confirmed(confirmed)) => self.head.store(confirmed.slot, Ordering::Relaxed),
            _ => {}
        }
    }

    pub fn stop(&self) {
        self.stopping.store(true, Ordering::Release);
        let _ = self.events.send(Event::Stop);
        if let Some(thread) = self.thread.lock().ok().and_then(|mut thread| thread.take()) {
            let _ = thread.join();
        }
    }
}

impl Start {
    fn run(self) -> Result<(), String> {
        let wish = self.wish;
        let mut disk = Disk::open(&wish.folder, &wish.network, wish.chain_id)?;
        let mut doors = None;
        if let Some((ip, port)) = wish.api {
            let hub = Arc::new(Hub::new(&wish.network, wish.name, wish.chain_id, &wish.folder, self.feeder.is_some())?);
            disk.show_to(Arc::clone(&hub));
            let api = Arc::new(Api::new(Arc::clone(&hub), self.shelf));
            crate::beacon_events::start(Arc::clone(&api))?;
            let door = Door::start(ip, port, api)?;
            say!("I\tbeacon_api\tport={}", door.port());
            doors = Some((hub, door));
        }
        let hub = doors.as_ref().map(|(hub, _)| Arc::clone(hub));
        let threads = std::thread::available_parallelism().map_or(4, |count| count.get().min(16));
        let mut fresh = false;
        let anchor = match disk.newest_state(threads) {
            Some(anchor) => {
                say!("I\tanchor\tslot={}\troot=0x{}\tfrom our own disk\tafter_ms={}", anchor.slot, hex(&anchor.root), self.started.elapsed().as_millis());
                anchor
            }
            None => {
                let sources = if wish.sources.is_empty() { checkpoint::servers_of(wish.name) } else { wish.sources.clone() };
                let Some(anchor) = fetched(&wish.network, sources, &self.finals, &self.head, self.started, &self.stopping)? else { return Ok(()) };
                disk.begin(anchor.slot + 1)?;
                fresh = true;
                anchor
            }
        };
        let (words, heard) = channel();
        let bell = Bell::new()?;
        let (ringing, wire) = (bell.clone(), words.clone());
        let told = Box::new(move |word| {
            let _ = words.send(word);
            ringing.ring();
        });
        let began = Instant::now();
        let readers = disk.readers();
        let mut runner = Runner::new(anchor, &wish.network, disk, &crate::run::random(), (self.events.clone(), self.arrivals), told, self.feeder)?;
        if let Some(hub) = &hub {
            hub.join(runner.gate());
        }
        if fresh {
            runner.keep_start()?;
        }
        let last = runner.replay()?;
        say!("I\tready\tms={}", began.elapsed().as_millis());
        if !wish.blocks_from.is_empty() {
            let (events, stopping) = (runner.gate(), Arc::clone(&self.stopping));
            let work = move || beacon_http::follow(&wish.blocks_from, &wish.network, last, &events, &heard, &stopping);
            let follower = std::thread::Builder::new().name(String::from("beacon-http")).spawn(work).map_err(|error| error.to_string())?;
            let end = runner.run();
            let _ = follower.join();
            return end;
        }
        let plan = Plan { network: wish.network.clone(), bootnodes: consensus::bootnodes_of(wish.chain_id), port: wish.port, peers: wish.peers, seed: key_in(&wish.folder)?, hub, statics: wish.statics };
        let errands = beacon_serve::start(readers, wire, bell.clone())?;
        let mut net = joined(plan, &mut runner, errands, heard, bell)?;
        let end = runner.run();
        net.stop();
        end
    }
}

fn joined(plan: Plan, runner: &mut Runner, errands: Sender<Errand>, words: Receiver<Word>, bell: Bell) -> Result<Running, String> {
    let (head, since) = runner.standing()?;
    let net = Net::new(plan, &head, since, words, runner.gate(), errands.clone(), &bell)?;
    runner.join(&net.sampled(), net.custody(), errands);
    net.start(bell)
}

fn key_in(folder: &str) -> Result<[u8; 32], String> {
    let path = format!("{folder}/beacon-key");
    match std::fs::read(&path) {
        Ok(bytes) => bytes.try_into().map_err(|_| format!("{path} does not hold 32 bytes")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let key = crate::run::random();
            let written = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).and_then(|mut file| file.write_all(&key));
            written.map(|()| key).map_err(|error| format!("{path}: {error}"))
        }
        Err(error) => Err(format!("{path}: {error}")),
    }
}

fn fetched(network: &Network, sources: Vec<String>, finals: &Arc<Finals>, head: &AtomicU64, started: Instant, stopping: &AtomicBool) -> Result<Option<Anchor>, String> {
    let search = Search::start(network.clone(), sources, Arc::clone(finals))?;
    let found = loop {
        if let Some(found) = search.wait(Duration::from_millis(200)) {
            break found;
        }
        if stopping.load(Ordering::Acquire) {
            return Ok(None);
        }
    };
    let standing = match found.standing {
        Standing::Vouched => String::from("vouched"),
        Standing::Below(slot, _) => format!("below {slot}"),
        other => format!("{other:?}"),
    };
    say!("I\tanchor\tslot={}\troot=0x{}\t{}\thead={}\tafter_ms={}", found.anchor.slot, hex(&found.anchor.root), standing, head.load(Ordering::Relaxed), started.elapsed().as_millis());
    Ok(Some(found.anchor))
}
