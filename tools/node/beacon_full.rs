use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::Instant;

use beacon::Network;
use beaconchain::Anchor;
use lightclient::HeadEvent;

use crate::beacon_chain::{Disk, Ends, Event, Runner, Word};
use crate::beacon_exec::{Feeder, Tell};
use crate::beacon_net::{Bell, Net, Plan};
use crate::beacon_serve::{self, Errand};
use crate::checkpoint::{self, Finals};
use crate::consensus::Sight;
use crate::network::EthereumNetwork;
use crate::worker::{Hands, Worker};
use crate::run::hex;
use crate::halt;

pub struct Wish {
    pub network: Network,
    pub name: &'static str,
    pub chain_id: u64,
    pub folder: String,
    pub state: Option<String>,
    pub port: u16,
    pub peers: usize,
    pub statics: Vec<([u8; 4], u16)>,
}

pub struct Ear {
    pub events: Sender<Event>,
    finals: Finals,
    head: AtomicU64,
    started: Instant,
}

pub struct Full {
    pub ear: Arc<Ear>,
    worker: Worker,
}

impl Ear {
    pub fn hear(&self, sight: &Sight) {
        match sight {
            Sight::Head(HeadEvent::Finalized(last)) => {
                say!("I\tfinal\tslot={}\t0x{}\tafter_ms={}", last.slot, hex(&last.beacon_root), self.started.elapsed().as_millis());
                self.finals.add(last.slot, last.beacon_root);
                let _ = self.events.send(Event::Final(last.slot, last.beacon_root));
            }
            Sight::Head(HeadEvent::Confirmed(confirmed)) => self.head.store(confirmed.slot, Ordering::Relaxed),
            Sight::Payload { .. } | Sight::Chosen { .. } | Sight::Peers(_) | Sight::Contradiction => {}
        }
    }
}

impl Full {
    pub fn start(wish: Wish, tell: Option<Tell>) -> Result<Full, String> {
        std::fs::create_dir_all(&wish.folder).map_err(|error| format!("{}: {error}", wish.folder))?;
        let (events, arrivals) = channel();
        let ear = Arc::new(Ear { events, finals: Finals::default(), head: AtomicU64::new(0), started: Instant::now() });
        let (ours, feeder) = (Arc::clone(&ear), tell.map(|tell| Feeder::new(&wish.network, tell)));
        let worker = Worker::start("beacon-chain", move |stopping| {
            if let Err(reason) = run(wish, feeder, &ours, arrivals, stopping) {
                halt::stop(&reason);
            }
        })?;
        Ok(Full { ear, worker })
    }

    pub fn stop(&mut self) {
        let _ = self.ear.events.send(Event::Stop);
        self.worker.stop();
    }
}

fn run(wish: Wish, feeder: Option<Feeder>, ear: &Ear, arrivals: Receiver<Event>, stopping: &AtomicBool) -> Result<(), String> {
    let disk = Disk::open(&wish.folder, &wish.network, wish.chain_id)?;
    let threads = std::thread::available_parallelism().map_or(4, |count| count.get().min(16));
    let kept = disk.newest_state(threads);
    let fresh = kept.is_none();
    let anchor = match kept {
        Some(anchor) => {
            say!("I\tanchor\tslot={}\troot=0x{}\tfrom our own disk\tafter_ms={}", anchor.slot, hex(&anchor.root), ear.started.elapsed().as_millis());
            anchor
        }
        None => {
            let Some(anchor) = given(&wish, ear, stopping)? else { return Ok(()) };
            disk.begin(anchor.slot + 1)?;
            anchor
        }
    };
    let (words, heard) = channel();
    let bell = Bell::new()?;
    let (ringing, wire) = (bell.clone(), words.clone());
    let tell = Box::new(move |word| {
        let _ = words.send(word);
        ringing.ring();
    });
    let (began, readers) = (Instant::now(), disk.readers());
    let hands = Hands::Threads(std::thread::available_parallelism().map_or(2, |count| (count.get() / 4).clamp(2, 8)));
    let mut runner = Runner::new(anchor, disk, &crate::run::random(), Ends { events: (ear.events.clone(), arrivals), tell, feeder, hands })?;
    if fresh {
        runner.keep_start()?;
    }
    runner.replay()?;
    say!("I\tready\tms={}", began.elapsed().as_millis());
    let bootnodes = EthereumNetwork::of_chain(wish.chain_id).map_or(Vec::new(), EthereumNetwork::beacon_bootnodes);
    let plan = Plan { network: wish.network, bootnodes, port: wish.port, peers: wish.peers, seed: key_in(&wish.folder)?, statics: wish.statics };
    let errands = beacon_serve::start(readers, wire, bell.clone())?;
    let mut net = joined(plan, &mut runner, errands, heard, &bell)?;
    let end = runner.run();
    net.stop();
    end
}

fn joined(plan: Plan, runner: &mut Runner, errands: Sender<Errand>, words: Receiver<Word>, bell: &Bell) -> Result<Worker, String> {
    let (head, since) = runner.standing()?;
    let net = Net::new(plan, &head, since, words, runner.gate(), errands.clone(), bell)?;
    runner.join(&net.sampled(), net.custody(), errands);
    net.start()
}

fn key_in(folder: &str) -> Result<[u8; 32], String> {
    let path = format!("{folder}/beacon-key");
    match std::fs::read(&path) {
        Ok(bytes) => bytes.try_into().map_err(|_| format!("{path} does not hold 32 bytes")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let key = crate::run::random();
            crate::run::write_secret(&path, &key).map(|()| key).map_err(|error| format!("{path}: {error}"))
        }
        Err(error) => Err(format!("{path}: {error}")),
    }
}

fn given(wish: &Wish, ear: &Ear, stopping: &AtomicBool) -> Result<Option<Anchor>, String> {
    let Some(path) = &wish.state else {
        return Err(format!("no beacon state younger than a day is kept here: get one with ./sidewinder state {} FILE and pass --checkpoint-state FILE", wish.name));
    };
    let found = checkpoint::read(&wish.network, path, &ear.finals, stopping)?;
    let Some((anchor, above)) = found else { return Ok(None) };
    let standing = above.map_or(String::from("vouched"), |slot| format!("below {slot}"));
    say!("I\tanchor\tslot={}\troot=0x{}\t{}\thead={}\tafter_ms={}", anchor.slot, hex(&anchor.root), standing, ear.head.load(Ordering::Relaxed), ear.started.elapsed().as_millis());
    Ok(Some(anchor))
}
