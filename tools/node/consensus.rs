use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;

use beacon::columns::{Assembled, Assembler};
use lightclient::{BlobFault, LightClient, HeadEvent, HeadSource, Note, Parts, Service, Settings};
use evm::B256;

use crate::run::{hex, unhex32, write_atomic};
use crate::blob_fetch::{Lack, Order};

pub struct Consensus {
    stopping: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

pub enum Sight {
    Head(HeadEvent),
    Peers(usize),
    Contradiction,
}

const MOST_EPOCHS_OLD: u64 = 1_024;
const MOST_ORDERS: usize = 16;
const MOST_JOINERS: usize = 8;

pub struct Trust {
    path: String,
    kept: String,
    given: String,
    slots_per_epoch: u64,
}

pub fn network_of(chain_id: u64) -> Option<(beacon::Network, &'static str)> {
    match chain_id {
        1 => Some((beacon::Network::mainnet(), "mainnet")),
        11_155_111 => Some((beacon::Network::sepolia(), "sepolia")),
        560_048 => Some((beacon::Network::hoodi(), "hoodi")),
        _ => None,
    }
}

pub fn bootnodes_of(chain_id: u64) -> Vec<discv5::Enr> {
    match chain_id {
        1 => clnet::bootnodes::parse(&clnet::ethereum_bootnodes::MAINNET),
        11_155_111 => clnet::bootnodes::parse(&clnet::ethereum_bootnodes::SEPOLIA),
        560_048 => clnet::bootnodes::parse(&clnet::ethereum_bootnodes::HOODI),
        _ => Vec::new(),
    }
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
        let mut trust = Trust { path, kept: format!("{}/given", directory), given: listed(given), slots_per_epoch };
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
                    crate::halt::say(&format!("E\tlight_client\t{}: {}", self.path, error));
                }
            }
            Sight::Contradiction => {
                let _ = std::fs::remove_file(&self.path);
                if std::fs::metadata(&self.kept).is_ok() {
                    let _ = write_atomic(&self.kept, b"contradicted\n");
                }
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

struct Joiners {
    parts: Sender<Parts>,
    done: Receiver<(u64, Assembled)>,
}

impl Joiners {
    fn start() -> std::io::Result<Joiners> {
        let (parts, waiting) = channel::<Parts>();
        let (tell, done) = channel();
        let waiting = Arc::new(Mutex::new(waiting));
        let assembler = Arc::new(OnceLock::new());
        let cores = std::thread::available_parallelism().map_or(1, |cores| cores.get());
        for number in 0..(cores / 2).clamp(1, MOST_JOINERS) {
            let (waiting, assembler, tell) = (Arc::clone(&waiting), Arc::clone(&assembler), tell.clone());
            std::thread::Builder::new().name(format!("blobs-{}", number)).spawn(move || loop {
                let next = waiting.lock().map(|waiting| waiting.recv());
                let Ok(Ok(parts)) = next else { return };
                let outcome = parts.join(assembler.get_or_init(Assembler::new));
                if tell.send((parts.id, outcome)).is_err() {
                    return;
                }
            })?;
        }
        Ok(Joiners { parts, done })
    }

    fn serve(&self, service: &mut Service) {
        while let Ok((id, outcome)) = self.done.try_recv() {
            service.give_back(id, outcome);
        }
        while let Some(parts) = service.take_parts() {
            let _ = self.parts.send(parts);
        }
    }
}

fn serve(service: &mut Service, orders: &Receiver<Order>, open: &mut Vec<(u64, Order)>) {
    while let Some(done) = service.take_blobs() {
        let Some(at) = open.iter().position(|(id, _)| *id == done.id) else { continue };
        let (_, order) = open.remove(at);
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
            open.push((service.want_blobs(order.slot, &order.beacon_root, &order.versioned), order));
        }
    }
}

impl Consensus {
    pub fn start(settings: Settings, seed: B256, port: u16, orders: Receiver<Order>, trust: Trust, tell: Box<dyn Fn(Sight) + Send>) -> Result<Consensus, String> {
        let tell = move |sight: Sight| {
            trust.see(&sight);
            tell(sight);
        };
        let node = LightClient::new(settings, &seed, clnet::reactor::clock()).ok_or("the light client needs --checkpoint")?;
        let any = [0; 4];
        let mut service = Service::new(node, (any, port), Some((any, port))).map_err(|error| format!("--beacon-port {}: {:?}", port, error))?;
        let joiners = Joiners::start().map_err(|error| format!("blob threads {}", error))?;
        service.hand_out_parts();
        let stopping = Arc::new(AtomicBool::new(false));
        let told = Arc::clone(&stopping);
        let thread = std::thread::Builder::new()
            .name(String::from("light-client"))
            .spawn(move || {
                let mut peers = 0;
                let mut open = Vec::new();
                while !told.load(Ordering::Acquire) {
                    joiners.serve(&mut service);
                    serve(&mut service, &orders, &mut open);
                    while let Some(event) = service.poll() {
                        if let HeadEvent::Confirmed(head) | HeadEvent::Revealed(head) = &event {
                            let word = if matches!(event, HeadEvent::Revealed(_)) { "revealed" } else { "confirmed" };
                            println!("I\t{}\tslot={}\t0x{}\tsigners={}", word, head.slot, hex(&head.hash), head.signers);
                        }
                        tell(Sight::Head(event));
                    }
                    for note in service.take_notes() {
                        match line_of(&note) {
                            Some(line) if line.starts_with('E') => crate::halt::say(&line),
                            Some(line) => println!("{}", line),
                            None => {}
                        }
                        if matches!(note, Note::Contradiction(_)) {
                            tell(Sight::Contradiction);
                        }
                    }
                    let now = service.node().friend_count();
                    if now != peers {
                        peers = now;
                        tell(Sight::Peers(peers));
                    }
                }
                service.shutdown();
            })
            .map_err(|error| format!("light client thread {}", error))?;
        Ok(Consensus { stopping, thread: Some(thread) })
    }

    pub fn stop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lightclient::Confirmed;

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
        let kept = format!("{}/given", directory);
        trust.see(&Sight::Contradiction);
        assert!(std::fs::metadata(&kept).is_err());
        std::fs::write(&kept, "root 1").unwrap();
        trust.see(&Sight::Contradiction);
        assert_eq!(std::fs::read_to_string(&kept).unwrap(), "contradicted\n");
        assert_eq!(read(&[[5; 32], [6; 32]], 700).unwrap().1, [[5; 32], [6; 32]]);
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
