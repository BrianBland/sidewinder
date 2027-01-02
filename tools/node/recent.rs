use std::sync::Arc;

use evm::B256;
use keyed::HashMap;

use crate::halt::{self, OrStop};
use crate::run::{hex, unhex, unhex32, write_atomic};

const SEEN: u64 = 256;
const KEPT: u64 = (1 << 14) + SEEN;

#[derive(Clone, Copy)]
pub struct Anchor {
    pub number: u64,
    pub hash: B256,
    pub time: u64,
}

type Named = (u64, B256, Option<u64>);

impl Anchor {
    fn read(line: &str) -> Option<Named> {
        let mut fields = line.split_whitespace();
        let (number, hash) = (fields.next()?.parse().ok()?, unhex32(fields.next()?));
        Some((number, hash, fields.next().map(str::parse).transpose().ok()?))
    }

    pub fn saved(prefix: &str) -> Option<(Anchor, Kept)> {
        let (_, tops) = rootd::Images::open(prefix.as_bytes()).unwrap_or_else(|error| halt::stop(&format!("the saved tops {} cannot be read: {:?}", prefix, error)));
        let number = tops.map(|tops| tops.block());
        if number.is_none() && !std::fs::exists(format!("{}.head", prefix)).or_stop("the headers of the saved blocks") {
            return None;
        }
        let text = std::fs::read_to_string(format!("{}.hashes", prefix)).unwrap_or_else(|error| halt::stop(&format!("{}.hashes, which names the saved blocks, cannot be read: {}", prefix, error)));
        let names: HashMap<B256, Named> = text.lines().filter_map(Anchor::read).filter(|(at, ..)| number.is_none_or(|number| *at <= number)).map(|name| (name.1, name)).collect();
        let starts = Kept::all(prefix).or_stop("the headers of the saved blocks").into_iter().filter_map(|kept| {
            let (number, hash, time) = *names.get(&keccak::keccak256(kept.header.as_slice()))?;
            Some((Anchor { number, hash, time: time? }, kept))
        });
        let start = match number {
            Some(_) => starts.max_by_key(|(anchor, _)| anchor.number),
            None => starts.last(),
        };
        Some(start.or_stop(&format!("{}.hashes and {}.head name no block to start from, at or below {:?}", prefix, prefix, number)))
    }

    pub fn last_of(path: &str) -> Anchor {
        let text = std::fs::read_to_string(path).or_stop("--hashes");
        match text.lines().last().and_then(Anchor::read) {
            Some((number, hash, Some(time))) => Anchor { number, hash, time },
            Some((_, _, None)) | None => halt::stop("--hashes: the last line must hold the number, the hash and the time of a block"),
        }
    }
}

pub type Deposit = (u64, Option<u64>);

#[derive(Clone)]
pub struct Body {
    pub raw: Arc<Vec<u8>>,
    pub deposits: Vec<Deposit>,
}

impl Body {
    pub fn new(raw: &Arc<Vec<u8>>, facts: impl Iterator<Item = (Option<u64>, Option<u64>)>) -> Body {
        Body { raw: Arc::clone(raw), deposits: facts.filter_map(|(nonce, version)| Some((nonce?, version))).collect() }
    }

    fn read(raw: &str, deposits: &str) -> Option<Body> {
        let deposit = |text: &str| {
            let (nonce, version) = text.split_once(':')?;
            Some((nonce.parse().ok()?, if version.is_empty() { None } else { Some(version.parse().ok()?) }))
        };
        Some(Body { raw: Arc::new(unhex(raw)), deposits: deposits.split_terminator(',').map(deposit).collect::<Option<_>>()? })
    }

    fn line(&self) -> String {
        let deposits: Vec<String> = self.deposits.iter().map(|(nonce, version)| format!("{}:{}", nonce, version.map_or(String::new(), |version| version.to_string()))).collect();
        format!("{} {}", hex(&self.raw), deposits.join(","))
    }
}

pub struct Kept {
    pub header: Vec<u8>,
    pub body: Option<Body>,
}

impl Kept {
    fn read(line: &str) -> Option<Kept> {
        let mut fields = line.split_whitespace().skip(1);
        let header = unhex(fields.next()?);
        Some(Kept { header, body: fields.next().and_then(|raw| Body::read(raw, fields.next().unwrap_or_default())) })
    }

    fn all(prefix: &str) -> std::io::Result<Vec<Kept>> {
        let text = std::fs::read_to_string(format!("{}.head", prefix))?;
        Ok(text.lines().filter_map(Kept::read).collect())
    }

    pub fn saved(prefix: &str, hash: &B256) -> Option<Kept> {
        Kept::all(prefix).ok()?.into_iter().find(|kept| keccak::keccak256(kept.header.as_slice()) == *hash)
    }
}

pub struct Recent {
    hashes: HashMap<u64, B256>,
    times: HashMap<u64, u64>,
    headers: HashMap<u64, Vec<u8>>,
    bodies: HashMap<u64, Body>,
    first: u64,
}

impl Recent {
    pub fn starting_at(anchor: Anchor) -> Recent {
        let mut recent = Recent { hashes: HashMap::default(), times: HashMap::default(), headers: HashMap::default(), bodies: HashMap::default(), first: anchor.number };
        recent.recall(anchor.number, anchor.hash, Some(anchor.time));
        recent
    }

    pub fn read(path: &str, anchor: Anchor, head: u64) -> Recent {
        let text = std::fs::read_to_string(path).unwrap_or_else(|error| halt::stop(&format!("{} cannot be read: {}", path, error)));
        let mut recent = Recent::starting_at(anchor);
        for line in text.lines() {
            let (number, hash, time) = Anchor::read(line).unwrap_or_else(|| halt::stop(&format!("{} has a line that is not a number, a hash and a time: {}", path, line)));
            if number <= head {
                recent.recall(number, hash, time);
            }
        }
        if let Some((first, last)) = recent.missing(anchor.number) {
            news!("I\thashes_missing\t{}..{}\ta contract that asks for the hash of one of these blocks stops the node", first, last);
        }
        recent
    }

    pub fn hashes(&self) -> &HashMap<u64, B256> {
        &self.hashes
    }

    pub fn hash(&self, number: u64) -> Option<B256> {
        self.hashes.get(&number).copied()
    }

    pub fn number_of(&self, hash: &B256) -> Option<u64> {
        self.hashes.iter().find(|(_, found)| *found == hash).map(|(number, _)| *number)
    }

    pub fn header(&self, number: u64) -> Option<&[u8]> {
        self.headers.get(&number).map(Vec::as_slice)
    }

    pub fn time(&self, number: u64) -> Option<u64> {
        self.times.get(&number).copied()
    }

    pub fn recall(&mut self, number: u64, hash: B256, time: Option<u64>) {
        self.hashes.entry(number).or_insert(hash);
        if let Some(time) = time {
            self.times.entry(number).or_insert(time);
        }
        self.first = self.first.min(number);
    }

    pub fn keep(&mut self, number: u64, kept: Kept, wanted: [u64; 2]) {
        self.headers.insert(number, kept.header);
        self.bodies.retain(|at, _| wanted.contains(at));
        if let Some(body) = kept.body {
            self.bodies.insert(number, body);
        }
    }

    pub fn add(&mut self, anchor: Anchor, saved: u64) {
        self.hashes.insert(anchor.number, anchor.hash);
        self.times.insert(anchor.number, anchor.time);
        let lowest = (anchor.number + 1).saturating_sub(KEPT).min((saved + 1).saturating_sub(SEEN));
        while self.first < lowest {
            self.hashes.remove(&self.first);
            self.times.remove(&self.first);
            self.headers.remove(&self.first);
            self.first += 1;
        }
    }

    pub fn cut_above(&mut self, last: u64) {
        self.hashes.retain(|number, _| *number <= last);
        self.times.retain(|number, _| *number <= last);
        self.headers.retain(|number, _| *number <= last);
        self.bodies.retain(|number, _| *number <= last);
    }

    fn missing(&self, head: u64) -> Option<(u64, u64)> {
        let missing = |number: &u64| !self.hashes.contains_key(number);
        let mut seen = (head + 1).saturating_sub(SEEN)..=head;
        let first = seen.find(missing)?;
        Some((first, seen.rfind(missing).unwrap_or(first)))
    }

    fn start_of(&self, saved: u64) -> Option<u64> {
        self.hashes.get(&saved)?;
        self.headers.keys().copied().filter(|number| *number <= saved && self.times.contains_key(number)).max()
    }

    pub fn image(&self, older: u64, newer: u64) -> Option<Image> {
        let newest = self.start_of(newer)?;
        let starts = self.start_of(older).filter(|start| *start != newest).into_iter().chain([newest]);
        let hashes = self.hashes.iter().map(|(number, hash)| (*number, *hash, self.time(*number))).collect();
        let kept = starts.filter_map(|number| Some((number, Kept { header: self.headers.get(&number)?.clone(), body: self.bodies.get(&number).cloned() }))).collect();
        Some(Image { hashes, kept })
    }
}

pub struct Image {
    hashes: Vec<Named>,
    kept: Vec<(u64, Kept)>,
}

impl Image {
    pub fn write(mut self, prefix: &str) -> Result<(), String> {
        self.hashes.sort_unstable();
        let hashes: String = self.hashes.iter().map(|(number, hash, time)| format!("{} 0x{} {}\n", number, hex(hash), time.map_or(String::new(), |time| time.to_string()))).collect();
        write_atomic(&format!("{}.hashes", prefix), hashes.as_bytes()).map_err(|error| format!("hashes file {}", error))?;
        let blocks: String = self.kept.iter().map(|(number, kept)| format!("{} {} {}\n", number, hex(&kept.header), kept.body.as_ref().map_or(String::new(), Body::line))).collect();
        write_atomic(&format!("{}.head", prefix), blocks.as_bytes()).map_err(|error| format!("head file {}", error))
    }
}

#[cfg(test)]
#[test]
fn a_node_that_falls_back_to_its_last_complete_save_knows_the_hashes_a_contract_can_ask_for() {
    let mut recent = Recent::starting_at(Anchor { number: 0, hash: [0; 32], time: 0 });
    let (mut saved, mut saving) = (0, 0);
    for head in 1..60_000u64 {
        recent.add(Anchor { number: head, hash: [1; 32], time: head }, saved);
        assert_eq!(recent.missing(head), None);
        assert_eq!(recent.missing(saved), None);
        if head % 20_000 == 0 {
            (saved, saving) = (saving, head);
        }
    }
    assert_eq!(recent.hashes.len() as u64, 60_000 - recent.first);
    assert_eq!(recent.times.len(), recent.hashes.len());
    assert!(recent.first > 19_000);
    recent.hashes.remove(&59_900);
    recent.hashes.remove(&59_950);
    assert_eq!(recent.missing(59_999), Some((59_900, 59_950)));
    assert_eq!(recent.missing(59_920), Some((59_900, 59_900)));
}

#[cfg(test)]
#[test]
fn a_block_is_read_back_as_it_was_saved_with_and_without_deposits() {
    let directory = std::env::temp_dir().join(format!("sw-recent-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("a directory");
    let prefix = directory.join("head").to_str().expect("a path").to_string();
    let body = |deposits: &[Deposit]| Some(Body { raw: Arc::new(vec![0xc3, 0xc0, 0xc0, 0xc0]), deposits: deposits.to_vec() });
    let bodies = [None, body(&[]), body(&[(7, None)]), body(&[(7, Some(1)), (8, None)])];
    let kept = bodies.iter().enumerate().map(|(at, body)| (at as u64, Kept { header: vec![at as u8 + 1], body: body.clone() })).collect();
    Image { hashes: Vec::new(), kept }.write(&prefix).expect("the files");
    for (at, body) in bodies.iter().enumerate() {
        let header = vec![at as u8 + 1];
        let found = Kept::saved(&prefix, &keccak::keccak256(&header)).expect("the block");
        assert_eq!(found.header, header);
        assert_eq!(found.body.map(|body| (body.raw, body.deposits)), body.clone().map(|body| (body.raw, body.deposits)));
    }
    std::fs::remove_dir_all(&directory).expect("the directory");
}
