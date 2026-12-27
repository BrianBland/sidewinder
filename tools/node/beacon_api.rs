use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use json::Writer;

use crate::blobs::{BlobStore, Hash, Kept};

const LIMITS: http::Limits = http::Limits { max_head_bytes: 64 * 1024, max_headers: 64, max_body_bytes: 0 };
const PATIENCE: Duration = Duration::from_secs(30);
const MOST_CONNECTIONS: usize = 16;
const MOST_HASHES: usize = 4096;
const JSON: &[u8] = b"application/json";
const BYTES: &[u8] = b"application/octet-stream";

#[derive(Clone)]
pub struct Constants {
    pub name: &'static str,
    pub genesis_time: u64,
    pub genesis_validators_root: Hash,
    pub genesis_fork_version: [u8; 4],
    pub seconds_per_slot: u64,
    pub slots_per_epoch: u64,
    pub chain_id: u64,
    pub deposit_contract: [u8; 20],
}

pub enum Answer {
    Blobs(Vec<Vec<u8>>),
    Missing(&'static str),
    Failed(String),
}

pub trait Library: Send + Sync {
    fn fetch(&self, slot: u64, wanted: &[Hash]) -> Answer;
    fn is_final(&self, slot: u64) -> bool;
}

pub struct Shelf {
    pub store: Option<Arc<BlobStore>>,
    pub library: Box<dyn Library>,
}

impl Shelf {
    pub fn blobs(&self, slot: u64, wanted: &[Hash]) -> Answer {
        match self.store.as_ref().map_or(Kept::Nothing, |store| store.find(slot, wanted)) {
            Kept::Whole(blobs) => Answer::Blobs(blobs),
            _ => self.library.fetch(slot, wanted),
        }
    }
}

struct Shared {
    constants: Constants,
    shelf: Shelf,
    stopping: AtomicBool,
    open: AtomicUsize,
}

pub struct Beacon {
    shared: Arc<Shared>,
    address: SocketAddr,
    door: Option<JoinHandle<()>>,
}

struct Reply {
    status: u16,
    kind: &'static [u8],
    body: Vec<u8>,
}

fn refusal(status: u16, message: &str) -> Reply {
    let mut out = Writer::new();
    out.begin_object();
    out.key(b"code");
    out.number_u64(status as u64);
    out.key(b"message");
    out.string(message.as_bytes());
    out.end_object();
    Reply { status, kind: JSON, body: out.into_bytes() }
}

fn decimal(out: &mut Writer, key: &[u8], value: u64) {
    out.key(key);
    out.string(value.to_string().as_bytes());
}

fn data(fill: impl FnOnce(&mut Writer)) -> Reply {
    let mut out = Writer::new();
    out.begin_object();
    out.key(b"data");
    out.begin_object();
    fill(&mut out);
    out.end_object();
    out.end_object();
    Reply { status: 200, kind: JSON, body: out.into_bytes() }
}

fn wanted_in(query: &[u8]) -> Option<Vec<Hash>> {
    let mut wanted = Vec::new();
    for pair in query.split(|byte| *byte == b'&').filter(|pair| !pair.is_empty()) {
        let Some(list) = pair.strip_prefix(b"versioned_hashes=") else { continue };
        for text in list.split(|byte| *byte == b',') {
            if wanted.len() >= MOST_HASHES || !hex::has_prefix(text) {
                return None;
            }
            wanted.push(hex::decode_into_array::<32>(text).ok()?);
        }
    }
    Some(wanted)
}

fn number(text: &[u8]) -> Option<u64> {
    if text.is_empty() || !text.iter().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    std::str::from_utf8(text).ok()?.parse().ok()
}

impl Shared {
    fn blobs(&self, slot: &[u8], query: &[u8], raw: bool) -> Reply {
        let Some(slot) = number(slot) else { return refusal(400, "Invalid block ID: only slots are known here") };
        let Some(wanted) = wanted_in(query) else { return refusal(400, "Invalid versioned_hashes") };
        match self.shelf.blobs(slot, &wanted) {
            Answer::Blobs(blobs) if raw => Reply { status: 200, kind: BYTES, body: blobs.concat() },
            Answer::Blobs(blobs) => {
                let mut out = Writer::with_capacity(blobs.iter().map(|blob| blob.len() * 2 + 8).sum::<usize>() + 128);
                out.begin_object();
                out.key(b"execution_optimistic");
                out.boolean(false);
                out.key(b"finalized");
                out.boolean(self.shelf.library.is_final(slot));
                out.key(b"data");
                out.begin_array();
                for blob in blobs.iter() {
                    out.hex_bytes(blob);
                }
                out.end_array();
                out.end_object();
                Reply { status: 200, kind: JSON, body: out.into_bytes() }
            }
            Answer::Missing(reason) => refusal(404, reason),
            Answer::Failed(reason) => refusal(503, &reason),
        }
    }

    fn answer(&self, target: &[u8], accept: Option<&[u8]>) -> Reply {
        let (path, query) = match target.iter().position(|byte| *byte == b'?') {
            Some(at) => (target.get(..at).unwrap_or_default(), target.get(at + 1..).unwrap_or_default()),
            None => (target, &[][..]),
        };
        let known = &self.constants;
        match path {
            b"/eth/v1/beacon/genesis" => data(|out| {
                decimal(out, b"genesis_time", known.genesis_time);
                out.key(b"genesis_validators_root");
                out.hex_bytes(&known.genesis_validators_root);
                out.key(b"genesis_fork_version");
                out.hex_bytes(&known.genesis_fork_version);
            }),
            b"/eth/v1/config/spec" => data(|out| {
                out.key(b"PRESET_BASE");
                out.string(b"mainnet");
                out.key(b"CONFIG_NAME");
                out.string(known.name.as_bytes());
                decimal(out, b"SECONDS_PER_SLOT", known.seconds_per_slot);
                decimal(out, b"SLOT_DURATION_MS", known.seconds_per_slot * 1000);
                decimal(out, b"SLOTS_PER_EPOCH", known.slots_per_epoch);
                out.key(b"GENESIS_FORK_VERSION");
                out.hex_bytes(&known.genesis_fork_version);
                decimal(out, b"DEPOSIT_CHAIN_ID", known.chain_id);
                decimal(out, b"DEPOSIT_NETWORK_ID", known.chain_id);
                out.key(b"DEPOSIT_CONTRACT_ADDRESS");
                out.hex_bytes(&known.deposit_contract);
            }),
            b"/eth/v1/node/version" => data(|out| {
                out.key(b"version");
                out.string(b"sidewinder");
            }),
            _ => match path.strip_prefix(b"/eth/v1/beacon/blobs/") {
                Some(slot) => {
                    let takes = |kind: &[u8]| accept.is_some_and(|list| list.windows(kind.len()).any(|part| part.eq_ignore_ascii_case(kind)));
                    if accept.is_some_and(|list| !list.is_empty()) && !takes(JSON) && !takes(BYTES) && !takes(b"*/*") && !takes(b"application/*") {
                        return refusal(406, "Accepted media types are application/json and application/octet-stream");
                    }
                    self.blobs(slot, query, takes(BYTES) && !takes(JSON))
                }
                None => refusal(404, "Not found: this is not a whole beacon node, it serves genesis, spec and blobs"),
            },
        }
    }

    fn serve(&self, mut stream: TcpStream) {
        let _ = stream.set_read_timeout(Some(PATIENCE));
        let _ = stream.set_write_timeout(Some(PATIENCE));
        let _ = stream.set_nodelay(true);
        let mut input: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        while !self.stopping.load(Ordering::Acquire) {
            let (reply, keep, used) = match http::parse_request(&input, &LIMITS) {
                Ok(None) => {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(got) => input.extend_from_slice(chunk.get(..got).unwrap_or_default()),
                    }
                    continue;
                }
                Ok(Some(request)) if request.method_name.of(&input) == b"GET" => (self.answer(request.target.of(&input), request.headers.value(&input, b"accept")), request.keep_alive, request.total_len),
                Ok(Some(_)) => (refusal(405, "Only GET"), false, input.len()),
                Err(error) => (refusal(http::status_for_error(error), "Malformed request"), false, input.len()),
            };
            let mut head = Vec::new();
            http::write_response_head(&mut head, reply.status, reply.kind, reply.body.len(), keep);
            if stream.write_all(&head).and_then(|_| stream.write_all(&reply.body)).is_err() || !keep {
                return;
            }
            match input.get(used..) {
                Some(rest) if !rest.is_empty() => input = rest.to_vec(),
                _ => input.clear(),
            }
        }
    }
}

impl Beacon {
    pub fn start(ip: [u8; 4], port: u16, constants: Constants, shelf: Shelf) -> Result<Beacon, String> {
        let listener = TcpListener::bind(SocketAddr::from((ip, port))).map_err(|error| format!("--beacon-listen {}: {}", port, error))?;
        let address = listener.local_addr().map_err(|error| format!("--beacon-listen {}", error))?;
        let shared = Arc::new(Shared { constants, shelf, stopping: AtomicBool::new(false), open: AtomicUsize::new(0) });
        let inside = Arc::clone(&shared);
        let door = std::thread::Builder::new()
            .name(String::from("beacon-door"))
            .spawn(move || {
                for stream in listener.incoming() {
                    if inside.stopping.load(Ordering::Acquire) {
                        return;
                    }
                    let Ok(stream) = stream else {
                        std::thread::sleep(Duration::from_millis(50));
                        continue;
                    };
                    if inside.open.fetch_add(1, Ordering::AcqRel) >= MOST_CONNECTIONS {
                        inside.open.fetch_sub(1, Ordering::AcqRel);
                        continue;
                    }
                    let guest = Arc::clone(&inside);
                    let begun = std::thread::Builder::new().name(String::from("beacon")).spawn(move || {
                        let leaving = Arc::clone(&guest);
                        crate::halt::survive(Box::new(move |_| {
                            leaving.open.fetch_sub(1, Ordering::AcqRel);
                        }));
                        guest.serve(stream);
                        guest.open.fetch_sub(1, Ordering::AcqRel);
                    });
                    if begun.is_err() {
                        inside.open.fetch_sub(1, Ordering::AcqRel);
                    }
                }
            })
            .map_err(|error| format!("beacon thread {}", error))?;
        Ok(Beacon { shared, address, door: Some(door) })
    }

    pub fn port(&self) -> u16 {
        self.address.port()
    }

    pub fn stop(&mut self) {
        self.shared.stopping.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], self.address.port())), Duration::from_secs(1));
        if let Some(door) = self.door.take() {
            let _ = door.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blobs::tests::{blob, room};

    struct BlobFetch {
        there: (Hash, Vec<u8>),
    }

    impl Library for BlobFetch {
        fn fetch(&self, slot: u64, wanted: &[Hash]) -> Answer {
            match slot {
                300 if wanted == [self.there.0] => Answer::Blobs(vec![self.there.1.clone()]),
                301 => Answer::Failed(String::from("no peer has it")),
                _ => Answer::Missing("No block at this slot"),
            }
        }

        fn is_final(&self, slot: u64) -> bool {
            slot < 250
        }
    }

    fn constants() -> Constants {
        Constants { name: "mainnet", genesis_time: 1_606_824_023, genesis_validators_root: [0x4b; 32], genesis_fork_version: [0, 0, 0, 1], seconds_per_slot: 12, slots_per_epoch: 32, chain_id: 1, deposit_contract: [7; 20] }
    }

    fn ask(stream: &mut TcpStream, target: &str, accept: &str) -> (u16, Vec<u8>) {
        write!(stream, "GET {} HTTP/1.1\r\nHost: x\r\nAccept: {}\r\n\r\n", target, accept).unwrap();
        let mut data = Vec::new();
        let mut chunk = vec![0u8; 1 << 16];
        loop {
            if let Some(response) = http::parse_response(&data, &http::DEFAULT_LIMITS).unwrap() {
                return (response.status, response.body.of(&data).to_vec());
            }
            let got = stream.read(&mut chunk).unwrap();
            assert!(got > 0);
            data.extend_from_slice(&chunk[..got]);
        }
    }

    #[test]
    fn what_base_asks_is_answered() {
        let place = room("beacon");
        let store = Arc::new(BlobStore::open(&place, 1 << 30).unwrap());
        let (a, b, c) = (blob(1), blob(2), blob(3));
        store.keep(200, &[1; 32], &[a.0, b.0], &[a.clone(), b.clone()]).unwrap();
        store.keep(260, &[2; 32], &[a.0, b.0], &[a.clone()]).unwrap();
        let mut beacon = Beacon::start([127, 0, 0, 1], 0, constants(), Shelf { store: Some(store), library: Box::new(BlobFetch { there: c.clone() }) }).unwrap();
        let mut stream = TcpStream::connect(("127.0.0.1", beacon.port())).unwrap();
        let json = "application/json";
        let genesis = ask(&mut stream, "/eth/v1/beacon/genesis", json).1;
        assert_eq!(l1rpc::decode_genesis_time(&genesis).ok(), Some(1_606_824_023));
        assert_eq!(l1rpc::decode_seconds_per_slot(&ask(&mut stream, "/eth/v1/config/spec", json).1).ok(), Some(12));
        let name = |hash: &Hash| {
            let mut text = Vec::new();
            hex::encode_into(hash, &mut text);
            String::from_utf8(text).unwrap()
        };
        let both = format!("/eth/v1/beacon/blobs/200?versioned_hashes=0x{}&versioned_hashes=0x{}", name(&b.0), name(&a.0));
        let (status, reply) = ask(&mut stream, &both, json);
        assert_eq!(status, 200);
        assert!(l1rpc::decode_blobs(&reply).ok() == Some(vec![a.1.clone(), b.1.clone()]));
        assert!(reply.windows(16).any(|part| part == b"\"finalized\":true"));
        assert!(ask(&mut stream, "/eth/v1/beacon/blobs/200", BYTES_TEXT).1 == [a.1.clone(), b.1.clone()].concat());
        let list = format!("/eth/v1/beacon/blobs/300?versioned_hashes=0x{}", name(&c.0));
        assert!(l1rpc::decode_blobs(&ask(&mut stream, &list, json).1).ok() == Some(vec![c.1.clone()]));
        for (target, accept, wanted) in [
            ("/eth/v1/beacon/blobs/260", json, 404),
            ("/eth/v1/beacon/blobs/301", json, 503),
            ("/eth/v1/beacon/blobs/head", json, 400),
            ("/eth/v1/beacon/blobs/99999999999999999999999", json, 400),
            ("/eth/v1/beacon/blobs/200?versioned_hashes=0x12", json, 400),
            ("/eth/v1/beacon/blobs/200?versioned_hashes=12", json, 400),
            ("/eth/v1/beacon/blobs/200", "text/html", 406),
            ("/eth/v1/beacon/headers", json, 404),
        ] {
            assert_eq!(ask(&mut stream, target, accept).0, wanted, "{}", target);
        }
        beacon.stop();
        assert!(TcpStream::connect(("127.0.0.1", beacon.port())).is_err());
        let _ = std::fs::remove_dir_all(&place);
    }

    const BYTES_TEXT: &str = "application/octet-stream";
}
