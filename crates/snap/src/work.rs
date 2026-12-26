use crate::account;
use crate::account::Account;
use crate::header;
use crate::header::Header;
use crate::message as wire;
use crate::range::Cell;
use crate::range::Leaves;
use crate::range::Outcome;
use crate::range::Verifier;
use crate::range::NO_CELLS;
use crate::stream::depth_for;
use crate::stream::estimate;
use crate::stream::successor;
use crate::Error;
use keccak::keccak256;
use keccak::keccak256_batch;

const ZERO: [u8; 32] = [0u8; 32];
const HASH_BATCH: usize = 64;

#[derive(Clone, Copy)]
pub struct Rules {
    pub account_leaves: u64,
    pub storage_leaves: u64,
    pub deepest: usize,
    pub large_slots: u64,
}

pub struct Worker {
    pub verifier: Verifier,
    pub rules: Rules,
}

impl Worker {
    pub fn new(rules: Rules) -> Worker {
        Worker { verifier: Verifier::new(), rules: rules }
    }
}

pub fn slot_value(body: &[u8]) -> Option<[u8; 32]> {
    let item = match rlp::decode_exact(body) {
        Ok(item) => item,
        Err(_) => return None,
    };
    let bytes = match item.as_bytes() {
        Ok(bytes) => bytes,
        Err(_) => return None,
    };
    if bytes.len() == 0 || bytes.len() > 32 || bytes[0] == 0 {
        return None;
    }
    let mut out = [0u8; 32];
    out[32 - bytes.len()..32].copy_from_slice(bytes);
    Some(out)
}

pub enum Task {
    Survey { pivot: usize, root: [u8; 32] },
    Accounts { shard: usize, serial: u64, pivot: usize, root: [u8; 32], origin: [u8; 32], depth: usize },
    Storage { shard: usize, serial: u64, first: usize, keys: Vec<[u8; 32]>, roots: Vec<[u8; 32]>, large_slots: u64 },
    Tail { shard: usize, serial: u64, want: usize, root: [u8; 32], origin: [u8; 32], slots: Leaves },
    Part { large: usize, part: usize, pivot: usize, root: [u8; 32], origin: [u8; 32], depth: usize },
    Refetch { large: usize, pivot: usize, root: [u8; 32], key: [u8; 32] },
    Codes { hashes: Vec<[u8; 32]> },
    Headers { mark: usize, expect: [u8; 32], count: u64 },
    Lists { first: usize, wanted: Vec<[u8; 32]> },
}

pub struct Stored {
    pub slots: Leaves,
    pub cells: Vec<Cell>,
    pub depth: usize,
}

pub struct Opened {
    pub slots: Leaves,
    pub estimate: u64,
    pub large: Option<(Vec<Cell>, Outcome, usize)>,
}

pub enum Out {
    Nothing,
    Accounts { leaves: Leaves, accounts: Vec<Account>, cells: Vec<Cell>, outcome: Outcome, depth: usize, estimate: u64 },
    Storage { done: Vec<Stored>, open: Option<Opened> },
    Tail { slots: Leaves, added: usize, complete: Option<(Vec<Cell>, usize)>, next: [u8; 32] },
    Part { slots: Leaves, cells: Vec<Cell>, outcome: Outcome },
    Refetch { root: Option<[u8; 32]> },
    Codes { codes: Vec<(usize, Vec<u8>)> },
    Headers { headers: Vec<(Header, Vec<u8>)> },
    Lists { lists: Vec<Vec<u8>> },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    Good,
    Empty,
    Lie(Error),
}

pub struct Job {
    pub peer: u64,
    pub sent_at: u64,
    pub asked: u64,
    pub data: Vec<u8>,
    pub task: Task,
}

pub struct Done {
    pub peer: u64,
    pub sent_at: u64,
    pub asked: u64,
    pub bytes: u64,
    pub task: Task,
    pub verdict: Verdict,
    pub out: Out,
}

fn read_entries<'a>(entries: &mut wire::Entries<'a>, leaves: &mut Leaves) -> Result<(), Error> {
    loop {
        match entries.next() {
            None => return Ok(()),
            Some(Err(error)) => return Err(error),
            Some(Ok((key, body))) => leaves.push(&key, body),
        }
    }
}

fn read_accounts(data: &[u8], leaves: &mut Leaves, accounts: &mut Vec<Account>) -> Result<usize, Error> {
    let range = wire::decode_account_range(data)?;
    let mut entries = range.accounts;
    let mut full: Vec<u8> = Vec::new();
    loop {
        match entries.next() {
            None => break,
            Some(Err(error)) => return Err(error),
            Some(Ok((key, body))) => {
                let value = account::decode(body)?;
                full.clear();
                account::encode_full(&value, &mut full);
                leaves.push(&key, full.as_slice());
                accounts.push(value);
            }
        }
    }
    let mut proof: Vec<&[u8]> = Vec::new();
    range.proof.collect(&mut proof)?;
    Ok(proof.len())
}

fn proof_of<'a>(data: &'a [u8]) -> Result<Vec<&'a [u8]>, Error> {
    let range = wire::decode_account_range(data)?;
    let mut proof: Vec<&[u8]> = Vec::new();
    range.proof.collect(&mut proof)?;
    Ok(proof)
}

fn cut_of(depth: usize) -> usize {
    if depth == 0 { NO_CELLS } else { depth }
}

fn all_words(slots: &Leaves) -> bool {
    let mut index: usize = 0;
    while index < slots.len() {
        if slot_value(slots.value(index)).is_none() {
            return false;
        }
        index += 1;
    }
    true
}

fn accounts_task(worker: &mut Worker, data: &[u8], root: &[u8; 32], origin: &[u8; 32], fixed: Option<usize>) -> Result<Out, Verdict> {
    let mut leaves = Leaves::new();
    let mut accounts: Vec<Account> = Vec::new();
    let nodes = match read_accounts(data, &mut leaves, &mut accounts) {
        Ok(nodes) => nodes,
        Err(error) => return Err(Verdict::Lie(error)),
    };
    if leaves.len() == 0 && nodes == 0 {
        return Err(Verdict::Empty);
    }
    let proof = match proof_of(data) {
        Ok(proof) => proof,
        Err(error) => return Err(Verdict::Lie(error)),
    };
    let count = leaves.len() as u64;
    let guess = if nodes == 0 || count == 0 { count } else { estimate(count, &leaves.keys[leaves.len() - 1]) };
    let depth = match fixed {
        Some(depth) => depth,
        None => depth_for(guess, worker.rules.account_leaves, worker.rules.deepest),
    };
    let mut cells: Vec<Cell> = Vec::new();
    match worker.verifier.verify(root, origin, &leaves, proof.as_slice(), depth, &mut cells) {
        Ok(outcome) => Ok(Out::Accounts { leaves: leaves, accounts: accounts, cells: cells, outcome: outcome, depth: depth, estimate: guess }),
        Err(error) => Err(Verdict::Lie(error)),
    }
}

fn read_sets<'a>(data: &'a [u8], limit: usize) -> Result<(Vec<Leaves>, Vec<&'a [u8]>), Verdict> {
    let reply = match wire::decode_storage_ranges(data) {
        Ok(reply) => reply,
        Err(error) => return Err(Verdict::Lie(error)),
    };
    let mut sets: Vec<Leaves> = Vec::new();
    let mut lists = reply.slots;
    loop {
        match lists.next() {
            None => break,
            Some(Err(error)) => return Err(Verdict::Lie(error)),
            Some(Ok(mut entries)) => {
                if sets.len() == limit {
                    return Err(Verdict::Lie(Error::TrailingField));
                }
                let mut set = Leaves::new();
                match read_entries(&mut entries, &mut set) {
                    Ok(()) => {}
                    Err(error) => return Err(Verdict::Lie(error)),
                }
                if !all_words(&set) {
                    return Err(Verdict::Lie(Error::EmptyValue));
                }
                sets.push(set);
            }
        }
    }
    let mut proof: Vec<&[u8]> = Vec::new();
    match reply.proof.collect(&mut proof) {
        Ok(()) => {}
        Err(error) => return Err(Verdict::Lie(error)),
    }
    Ok((sets, proof))
}

fn whole_storage(worker: &mut Worker, root: &[u8; 32], slots: Leaves) -> Result<Stored, Verdict> {
    if slots.len() == 0 {
        return Err(Verdict::Lie(Error::Root));
    }
    let depth = depth_for(slots.len() as u64, worker.rules.storage_leaves, worker.rules.deepest);
    let mut cells: Vec<Cell> = Vec::new();
    match worker.verifier.whole(root, &slots, cut_of(depth), &mut cells) {
        Ok(()) => Ok(Stored { slots: slots, cells: cells, depth: depth }),
        Err(error) => Err(Verdict::Lie(error)),
    }
}

fn storage_task(worker: &mut Worker, data: &[u8], roots: &[[u8; 32]], large_slots: u64) -> Result<Out, Verdict> {
    let (mut sets, proof) = read_sets(data, roots.len())?;
    if sets.len() == 0 {
        return Err(Verdict::Empty);
    }
    let mut last: Option<Leaves> = None;
    if proof.len() > 0 {
        last = sets.pop();
    }
    let mut done: Vec<Stored> = Vec::new();
    let mut index: usize = 0;
    let mut taken: Vec<Leaves> = Vec::new();
    core::mem::swap(&mut taken, &mut sets);
    for set in taken.into_iter() {
        done.push(whole_storage(worker, &roots[index], set)?);
        index += 1;
    }
    let slots = match last {
        Some(slots) => slots,
        None => return Ok(Out::Storage { done: done, open: None }),
    };
    let root = &roots[index];
    let mut scratch: Vec<Cell> = Vec::new();
    let outcome = match worker.verifier.verify(root, &ZERO, &slots, proof.as_slice(), NO_CELLS, &mut scratch) {
        Ok(outcome) => outcome,
        Err(error) => return Err(Verdict::Lie(error)),
    };
    if !outcome.more {
        done.push(whole_storage(worker, root, slots)?);
        return Ok(Out::Storage { done: done, open: None });
    }
    if slots.len() == 0 {
        return Err(Verdict::Lie(Error::Stray));
    }
    let guess = estimate(slots.len() as u64, &slots.keys[slots.len() - 1]);
    if guess < large_slots {
        return Ok(Out::Storage { done: done, open: Some(Opened { slots: slots, estimate: guess, large: None }) });
    }
    let mut depth = depth_for(guess, worker.rules.storage_leaves, worker.rules.deepest);
    if depth < 2 {
        depth = 2;
    }
    let mut cells: Vec<Cell> = Vec::new();
    let outcome = match worker.verifier.verify(root, &ZERO, &slots, proof.as_slice(), depth, &mut cells) {
        Ok(outcome) => outcome,
        Err(error) => return Err(Verdict::Lie(error)),
    };
    Ok(Out::Storage { done: done, open: Some(Opened { slots: slots, estimate: guess, large: Some((cells, outcome, depth)) }) })
}

fn one_set<'a>(data: &'a [u8]) -> Result<(Leaves, Vec<&'a [u8]>), Verdict> {
    let (mut sets, proof) = read_sets(data, 1)?;
    match sets.pop() {
        Some(set) => Ok((set, proof)),
        None => {
            if proof.len() == 0 {
                return Err(Verdict::Empty);
            }
            Ok((Leaves::new(), proof))
        }
    }
}

fn tail_task(worker: &mut Worker, data: &[u8], root: &[u8; 32], origin: &[u8; 32], slots: &mut Leaves) -> Result<Out, Verdict> {
    let (set, proof) = one_set(data)?;
    let mut scratch: Vec<Cell> = Vec::new();
    let outcome = match worker.verifier.verify(root, origin, &set, proof.as_slice(), NO_CELLS, &mut scratch) {
        Ok(outcome) => outcome,
        Err(error) => return Err(Verdict::Lie(error)),
    };
    slots.append(&set);
    let mut all = Leaves::new();
    core::mem::swap(&mut all, slots);
    if outcome.more && set.len() > 0 {
        match successor(&set.keys[set.len() - 1]) {
            Some(next) => return Ok(Out::Tail { slots: all, added: set.len(), complete: None, next: next }),
            None => {}
        }
    }
    let stored = whole_storage(worker, root, all)?;
    Ok(Out::Tail { slots: stored.slots, added: set.len(), complete: Some((stored.cells, stored.depth)), next: ZERO })
}

fn part_task(worker: &mut Worker, data: &[u8], root: &[u8; 32], origin: &[u8; 32], depth: usize) -> Result<Out, Verdict> {
    let (set, proof) = one_set(data)?;
    let mut cells: Vec<Cell> = Vec::new();
    match worker.verifier.verify(root, origin, &set, proof.as_slice(), depth, &mut cells) {
        Ok(outcome) => Ok(Out::Part { slots: set, cells: cells, outcome: outcome }),
        Err(error) => Err(Verdict::Lie(error)),
    }
}

fn refetch_task(worker: &mut Worker, data: &[u8], root: &[u8; 32], key: &[u8; 32]) -> Result<Out, Verdict> {
    match accounts_task(worker, data, root, key, Some(NO_CELLS))? {
        Out::Accounts { leaves, accounts, .. } => {
            if leaves.len() > 0 && &leaves.keys[0] == key {
                return Ok(Out::Refetch { root: Some(accounts[0].storage_root) });
            }
            Ok(Out::Refetch { root: None })
        }
        _ => Err(Verdict::Empty),
    }
}

fn codes_task(data: &[u8], hashes: &[[u8; 32]]) -> Result<Out, Verdict> {
    let reply = match wire::decode_byte_codes(data) {
        Ok(reply) => reply,
        Err(error) => return Err(Verdict::Lie(error)),
    };
    let mut blobs: Vec<&[u8]> = Vec::new();
    match reply.codes.collect(&mut blobs) {
        Ok(()) => {}
        Err(error) => return Err(Verdict::Lie(error)),
    }
    if blobs.len() == 0 {
        return Err(Verdict::Empty);
    }
    if blobs.len() > hashes.len() {
        return Err(Verdict::Lie(Error::TrailingField));
    }
    let mut found: Vec<[u8; 32]> = Vec::new();
    found.resize(blobs.len(), ZERO);
    let mut start: usize = 0;
    while start < blobs.len() {
        let stop = if blobs.len() - start < HASH_BATCH { blobs.len() } else { start + HASH_BATCH };
        keccak256_batch(&blobs[start..stop], &mut found[start..stop]);
        start = stop;
    }
    let mut codes: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut at: usize = 0;
    let mut index: usize = 0;
    while index < blobs.len() {
        while at < hashes.len() && hashes[at] != found[index] {
            at += 1;
        }
        if at == hashes.len() {
            return Err(Verdict::Lie(Error::Root));
        }
        let mut code: Vec<u8> = Vec::new();
        code.extend_from_slice(blobs[index]);
        codes.push((at, code));
        at += 1;
        index += 1;
    }
    Ok(Out::Codes { codes: codes })
}

fn headers_task(data: &[u8], expect: &[u8; 32], count: u64) -> Result<Out, Verdict> {
    let reply = match wire::decode_headers(data) {
        Ok(reply) => reply,
        Err(error) => return Err(Verdict::Lie(error)),
    };
    let mut items = reply.headers;
    let mut headers: Vec<(Header, Vec<u8>)> = Vec::new();
    let mut wanted = *expect;
    let mut number: u64 = 0;
    loop {
        let raw = match items.next() {
            None => break,
            Some(Err(error)) => return Err(Verdict::Lie(error)),
            Some(Ok(raw)) => raw,
        };
        if headers.len() as u64 == count {
            return Err(Verdict::Lie(Error::TrailingField));
        }
        let decoded = match header::decode(raw) {
            Ok(decoded) => decoded,
            Err(error) => return Err(Verdict::Lie(error)),
        };
        if decoded.hash != wanted || (headers.len() > 0 && decoded.number + 1 != number) {
            return Err(Verdict::Lie(Error::Root));
        }
        wanted = decoded.parent_hash;
        number = decoded.number;
        let mut copy: Vec<u8> = Vec::new();
        copy.extend_from_slice(raw);
        headers.push((decoded, copy));
    }
    if headers.len() == 0 {
        return Err(Verdict::Empty);
    }
    Ok(Out::Headers { headers: headers })
}

fn lists_task(data: &[u8], wanted: &[[u8; 32]]) -> Result<Out, Verdict> {
    let reply = match wire::decode_block_access_lists(data) {
        Ok(reply) => reply,
        Err(error) => return Err(Verdict::Lie(error)),
    };
    let mut items = reply.lists;
    let mut lists: Vec<Vec<u8>> = Vec::new();
    loop {
        let raw = match items.next() {
            None => break,
            Some(Err(error)) => return Err(Verdict::Lie(error)),
            Some(Ok(raw)) => raw,
        };
        if raw.len() == 0 {
            break;
        }
        if lists.len() == wanted.len() {
            return Err(Verdict::Lie(Error::TrailingField));
        }
        if keccak256(raw) != wanted[lists.len()] {
            return Err(Verdict::Lie(Error::Root));
        }
        let mut copy: Vec<u8> = Vec::new();
        copy.extend_from_slice(raw);
        lists.push(copy);
    }
    if lists.len() == 0 {
        return Err(Verdict::Empty);
    }
    Ok(Out::Lists { lists: lists })
}

impl Job {
    pub fn run(self, worker: &mut Worker) -> Done {
        let mut task = self.task;
        let data = self.data;
        let result = match &mut task {
            Task::Survey { root, .. } => accounts_task(worker, data.as_slice(), root, &ZERO, None),
            Task::Accounts { root, origin, depth, .. } => accounts_task(worker, data.as_slice(), root, origin, Some(*depth)),
            Task::Storage { roots, large_slots, .. } => storage_task(worker, data.as_slice(), roots.as_slice(), *large_slots),
            Task::Tail { root, origin, slots, .. } => tail_task(worker, data.as_slice(), root, origin, slots),
            Task::Part { root, origin, depth, .. } => part_task(worker, data.as_slice(), root, origin, *depth),
            Task::Refetch { root, key, .. } => refetch_task(worker, data.as_slice(), root, key),
            Task::Codes { hashes } => codes_task(data.as_slice(), hashes.as_slice()),
            Task::Headers { expect, count, .. } => headers_task(data.as_slice(), expect, *count),
            Task::Lists { wanted, .. } => lists_task(data.as_slice(), wanted.as_slice()),
        };
        let (verdict, out) = match result {
            Ok(out) => (Verdict::Good, out),
            Err(verdict) => (verdict, Out::Nothing),
        };
        Done { peer: self.peer, sent_at: self.sent_at, asked: self.asked, bytes: data.len() as u64, task: task, verdict: verdict, out: out }
    }
}
