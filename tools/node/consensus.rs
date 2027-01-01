use std::sync::atomic::Ordering;
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use beacon::columns::{Assembled, Assembler};
use clnet::reactor::{clock, Wires};
use lightclient::{BlobFault, HeadEvent, LightClient, Note, Parts, Settings};
use discv5::Enr;
use evm::B256;

use crate::run::{hex, unhex32, write_atomic};
use crate::blob_fetch::{Lack, Order};
use crate::worker::{bench, Bench, Hands, Worker};

pub struct Consensus(Worker);

pub enum Sight {
    Head(HeadEvent),
    Payload { hash: B256, header: Vec<u8>, body: Vec<u8>, list: Vec<u8> },
    Chosen { head: B256, safe: B256, finalized: B256 },
    Peers(usize),
    Contradiction,
}

const MOST_EPOCHS_OLD: u64 = 1_024;
const MOST_ORDERS: usize = 16;
const MOST_JOINERS: usize = 8;
const MOST_REMEMBERED: usize = 64;
const REMEMBERED_EVERY: Duration = Duration::from_secs(60);

struct Remembered {
    path: String,
    records: Vec<Enr>,
    due: Instant,
}

pub struct Trust {
    directory: String,
    path: String,
    given: String,
    slots_per_epoch: u64,
}

pub fn root(name: &str, text: &str) -> B256 {
    let digits = text.trim().trim_start_matches("0x");
    if digits.len() != 64 || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        crate::halt::stop(&format!("{} takes the root of a finalized beacon block, 32 bytes in hex, not {}", name, text));
    }
    unhex32(digits)
}

fn listed(roots: &[B256]) -> String {
    roots.iter().map(|root| hex(root)).collect::<Vec<String>>().join(",")
}

impl Trust {
    pub fn read(directory: &str, given: &[B256], slots_per_epoch: u64, slot_now: u64) -> Result<(Trust, Vec<B256>), String> {
        let path = format!("{}/checkpoint", directory);
        let mut trust = Trust { directory: directory.to_string(), path, given: listed(given), slots_per_epoch };
        let Ok(text) = std::fs::read_to_string(&trust.path) else { return Ok((trust, given.to_vec())) };
        let words: Vec<&str> = text.split_whitespace().collect();
        let [root, slot, before] = words.as_slice() else { return Ok((trust, given.to_vec())) };
        let (true, Ok(slot)) = (root.len() == 64 && root.bytes().all(|digit| digit.is_ascii_hexdigit()), slot.parse::<u64>()) else { return Ok((trust, given.to_vec())) };
        if !given.is_empty() && trust.given != *before {
            return Ok((trust, given.to_vec()));
        }
        let epochs = slot_now.saturating_sub(slot) / slots_per_epoch;
        if epochs > MOST_EPOCHS_OLD {
            return Err(format!("the last final block that this node followed is {} days old: pass a newer --checkpoint", epochs * slots_per_epoch * 12 / 86_400));
        }
        trust.given = before.to_string();
        Ok((trust, vec![unhex32(root)]))
    }

    fn see(&self, sight: &Sight) {
        match sight {
            Sight::Head(HeadEvent::Finalized(last)) if last.slot % self.slots_per_epoch == 0 => {
                if let Err(error) = write_atomic(&self.path, format!("{} {}\n{}\n", hex(&last.beacon_root), last.slot, self.given).as_bytes()) {
                    crate::say::alarm(&format!("E\tlight_client\t{}: {}", self.path, error));
                }
            }
            Sight::Contradiction => {
                let _ = std::fs::remove_file(&self.path);
            }
            _ => {}
        }
    }
}

fn line_of(note: &Note) -> Option<String> {
    Some(match note {
        Note::Following { slot } => format!("I\tlight_client\tfollowing\tslot={}", slot),
        Note::StaleCheckpoint { slot, epochs } => format!("E\tlight_client\tthe checkpoint is old: slot {}, {} epochs ago", slot, epochs),
        Note::NoBootstrap { .. } => String::from("E\tlight_client\tno peer has sent what the checkpoint needs. Asking on. Is it the root of a finalized block of this network?"),
        Note::Contradiction(_) => String::from("E\tlight_client\tthe checkpoints or their followers contradict each other: no block is confirmed from here on. Start again with a checkpoint that you trust"),
        Note::Disputed { agree, disagree } => format!("E\tlight_client\tthe checkpoints disagree\tagree={}\tdisagree={}", agree, disagree),
        Note::Settled { agree, disagree } => format!("I\tlight_client\tsettled\tagree={}\tdisagree={}", agree, disagree),
        _ => return None,
    })
}

impl Remembered {
    fn read(directory: &str) -> Remembered {
        let path = format!("{}/beacon-peers", directory);
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let records = text.lines().filter_map(|line| Enr::from_text_by::<keyops::Native>(line.trim().as_bytes()).ok()).take(MOST_REMEMBERED).collect();
        Remembered { path, records, due: Instant::now() + REMEMBERED_EVERY }
    }

    fn see(&mut self, here: Vec<Enr>) {
        let gone: Vec<Enr> = self.records.iter().filter(|old| here.iter().all(|new| new.node_id() != old.node_id())).cloned().collect();
        let records: Vec<Enr> = here.into_iter().chain(gone).take(MOST_REMEMBERED).collect();
        let mut text = Vec::new();
        for record in &records {
            record.to_text(&mut text);
            text.push(b'\n');
        }
        self.records = records;
        if let Err(error) = write_atomic(&self.path, &text) {
            crate::say::alarm(&format!("E\tbeacon_peers\t{}: {}", self.path, error));
        }
    }
}

struct Joiners {
    parts: Bench<Parts>,
    done: Receiver<(u64, Assembled)>,
}

impl Joiners {
    fn start() -> Result<Joiners, String> {
        let (tell, done) = channel();
        let assembler = Arc::new(OnceLock::new());
        let cores = std::thread::available_parallelism().map_or(1, |cores| cores.get());
        let parts = bench("blobs", Hands::Threads((cores / 2).clamp(1, MOST_JOINERS)), &tell, || {
            let assembler = Arc::clone(&assembler);
            move |parts: Parts| (parts.id, parts.join(assembler.get_or_init(Assembler::new)))
        })?;
        Ok(Joiners { parts, done })
    }

    fn serve(&mut self, node: &mut LightClient) {
        while let Ok((id, outcome)) = self.done.try_recv() {
            node.give_back(id, outcome, clock());
        }
        for parts in node.take_parts() {
            let _ = (self.parts)(parts);
        }
    }
}

fn serve(node: &mut LightClient, orders: &Receiver<Order>, open: &mut Vec<(u64, Order)>) {
    while let Some(done) = node.take_blobs() {
        let Some((_, order)) = open.extract_if(.., |(id, _)| *id == done.id).next() else { continue };
        let answer = done.result.map_err(|fault| match fault {
            BlobFault::UnknownHash | BlobFault::NoBlobs => Lack::Unknown,
            BlobFault::Timeout { held } => Lack::Late(format!("only {} columns of slot {} were found in time", held, order.slot)),
            BlobFault::Stopped => Lack::Late(String::from("the light client has stopped")),
        });
        let _ = order.reply.send(answer);
    }
    while open.len() < MOST_ORDERS {
        let Ok(order) = orders.try_recv() else { return };
        if order.versioned.is_empty() {
            let _ = order.reply.send(Ok(Vec::new()));
        } else {
            open.push((node.want_blobs(order.slot, order.beacon_root, &order.versioned, clock()), order));
        }
    }
}

impl Consensus {
    pub fn start(mut settings: Settings, seed: B256, port: u16, orders: Receiver<Order>, trust: Trust, tell: Box<dyn Fn(Sight) + Send>) -> Result<Consensus, String> {
        let mut remembered = Remembered::read(&trust.directory);
        settings.bootnodes.splice(..0, remembered.records.iter().cloned());
        let tell = move |sight: Sight| {
            trust.see(&sight);
            tell(sight);
        };
        let node = LightClient::new(settings, &seed, clock()).ok_or("the light client needs --checkpoint")?;
        let any = [0; 4];
        let mut wires = Wires::new(node, (any, port), Some((any, port))).map_err(|error| format!("--beacon-port {}: {:?}", port, error))?;
        let mut joiners = Joiners::start()?;
        Worker::start("light-client", move |stopping| {
            let mut peers = 0;
            let mut open = Vec::new();
            while !stopping.load(Ordering::Acquire) {
                joiners.serve(wires.node_mut());
                serve(wires.node_mut(), &orders, &mut open);
                wires.run_once(20);
                for event in wires.node_mut().take_heads() {
                    if let HeadEvent::Confirmed(head) = &event {
                        println!("I\tconfirmed\tslot={}\t0x{}\tsigners={}", head.slot, hex(&head.hash), head.signers);
                    }
                    tell(Sight::Head(event));
                }
                for note in wires.node_mut().take_notes() {
                    match line_of(&note) {
                        Some(line) if line.starts_with('E') => crate::say::alarm(&line),
                        Some(line) => println!("{}", line),
                        None => {}
                    }
                    if matches!(note, Note::Contradiction(_)) {
                        tell(Sight::Contradiction);
                    }
                }
                if Instant::now() >= remembered.due {
                    remembered.due = Instant::now() + REMEMBERED_EVERY;
                    let here = wires.node().friend_records();
                    if !here.is_empty() {
                        remembered.see(here);
                    }
                }
                let now = wires.node().friend_count();
                if now != peers {
                    peers = now;
                    tell(Sight::Peers(peers));
                }
            }
            wires.node_mut().farewell();
            wires.run_once(0);
            wires.shutdown();
        })
        .map(Consensus)
    }

    pub fn stop(&mut self) {
        self.0.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lightclient::Confirmed;

    #[test]
    fn beacon_peers_are_remembered_newest_first_and_once_each() {
        let directory = format!("{}/sw-beacon-peers-{}", std::env::temp_dir().display(), std::process::id());
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let all: Vec<Enr> = crate::network::EthereumNetwork::ALL.into_iter().flat_map(crate::network::EthereumNetwork::beacon_bootnodes).collect();
        let ids = |records: &[Enr]| records.iter().map(|record| *record.node_id()).collect::<Vec<B256>>();
        assert!(all.len() > 8);
        let mut first = Remembered::read(&directory);
        assert!(first.records.is_empty());
        first.see(all[..5].to_vec());
        first.see(vec![all[6].clone(), all[2].clone()]);
        let again = Remembered::read(&directory);
        assert_eq!(ids(&again.records), ids(&[6, 2, 0, 1, 3, 4].map(|at: usize| all[at].clone())));
        std::fs::write(format!("{}/beacon-peers", directory), "enr:nothing\n\n").unwrap();
        assert!(Remembered::read(&directory).records.is_empty());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_restart_goes_on_from_the_last_final_block_until_another_checkpoint_is_given() {
        let directory = format!("{}/sw-trust-{}", std::env::temp_dir().display(), std::process::id());
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let read = |given: &[B256], slot: u64| Trust::read(&directory, given, 32, slot);
        let last = |slot: u64, root: u8| Sight::Head(HeadEvent::Finalized(Confirmed { hash: [1; 32], slot, beacon_root: [root; 32], signers: 400 }));
        assert_eq!(read(&[], 700).unwrap().1, Vec::<B256>::new());
        let (trust, roots) = read(&[[5; 32], [6; 32]], 700).unwrap();
        assert_eq!(roots, [[5; 32], [6; 32]]);
        trust.see(&last(640, 7));
        trust.see(&last(671, 8));
        assert_eq!(read(&[[5; 32], [6; 32]], 700).unwrap().1, [[7; 32]]);
        assert_eq!(read(&[[9; 32]], 700).unwrap().1, [[9; 32]]);
        let (trust, roots) = read(&[], 640 + 32 * 1_024).unwrap();
        assert_eq!(roots, [[7; 32]]);
        trust.see(&last(672, 9));
        assert_eq!(read(&[[5; 32], [6; 32]], 700).unwrap().1, [[9; 32]]);
        assert!(read(&[], 672 + 32 * 1_025).is_err());
        trust.see(&Sight::Contradiction);
        assert_eq!(read(&[[5; 32], [6; 32]], 700).unwrap().1, [[5; 32], [6; 32]]);
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
