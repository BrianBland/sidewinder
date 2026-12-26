use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chainspec::EthereumConfig;
use elnet::Ask;
use ethwire::message;
use evm::B256;
use genesis::{Account, EthereumGenesis};
use u256::U256;

use crate::block_speed::{build, header_after, kind_of, name_of, transactions, world, FIRST_TIME};
use crate::chain::{Chain, Choice, Payload, Verdict};
use crate::ethereum::{self as node_of, Options};
use crate::halt;
use crate::rpc_service::Serving;
use crate::run::*;
use crate::serve::{Sizes, Worker};

const FILLERS: usize = 30_000;
const SLOTS: usize = 64;
const HUGE: u64 = 150_000;
const TXS: usize = 400;
const ZERO: B256 = [0u8; 32];
const LAST: B256 = [0xffu8; 32];
const ACCOUNT_WEIGHT: usize = 104;
const SLOT_WEIGHT: usize = 67;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, most: u64) -> u64 {
        self.next() % most.max(1)
    }

    fn key(&mut self) -> B256 {
        let mut key = [0u8; 32];
        for part in key.chunks_mut(8) {
            part.copy_from_slice(&self.next().to_be_bytes());
        }
        key
    }

    fn bytes(&mut self) -> u64 {
        [1, 90, 1_000, 20_000, 300_000, 2 << 20, 64 << 20][self.below(7) as usize]
    }
}

#[derive(Default)]
struct Tally {
    asked: u64,
    proved: u64,
    empty: u64,
    leaves: u64,
    dumped: u64,
}

struct Check {
    worker: Worker,
    verifier: snap::range::Verifier,
    tally: Tally,
    dump: Option<std::fs::File>,
    sample: u64,
    seen: [u64; 6],
    kept: [u64; 6],
}

fn copy(payload: &Payload) -> Payload {
    Payload { header: payload.header.clone(), body: payload.body.clone(), list: payload.list.clone(), ..*payload }
}

fn ask(snap: bool, code: u64, version: u64, data: Vec<u8>) -> Ask {
    Ask { peer: 1, ticket: 1, snap, code, version, data }
}

impl Check {
    fn new(serving: Serving, sizes: Sizes, dump: Option<std::fs::File>, sample: u64) -> Check {
        Check { worker: Worker::new(serving, sizes), verifier: snap::range::Verifier::new(), tally: Tally::default(), dump, sample, seen: [0; 6], kept: [0; 6] }
    }

    fn note(&mut self, kind: usize, small: bool, line: impl FnOnce() -> String) {
        const STRIDE: [u64; 6] = [12, 6, 4, 1, 1, 1];
        const MOST: [u64; 6] = [220, 220, 60, 6, 8, 2];
        if !small || self.dump.is_none() || self.sample == 0 {
            return;
        }
        self.seen[kind] += 1;
        if self.seen[kind] % STRIDE[kind] == 0 && self.kept[kind] < MOST[kind] {
            self.kept[kind] += 1;
            self.tally.dumped += 1;
            if let Some(file) = &mut self.dump {
                let _ = writeln!(file, "{}", line());
            }
        }
    }

    fn account_range(&mut self, root: &B256, origin: &B256, limit: &B256, bytes: u64) -> Result<Option<(Vec<(B256, snap::account::Account)>, bool)>, String> {
        let mut data = Vec::new();
        snap::message::encode_get_account_range(&snap::message::GetAccountRange { request_id: 5, root: *root, origin: *origin, limit: *limit, bytes }, &mut data);
        let answer = self.worker.answer(&ask(true, snap::message::GET_ACCOUNT_RANGE, 2, data));
        self.tally.asked += 1;
        let range = snap::message::decode_account_range(&answer).map_err(|error| format!("an account range that cannot be read: {:?}", error))?;
        let mut proof = Vec::new();
        range.proof.collect(&mut proof).map_err(|error| format!("proof {:?}", error))?;
        let (mut leaves, mut found, mut full) = (snap::range::Leaves::new(), Vec::new(), Vec::new());
        let mut entries = range.accounts;
        while let Some(entry) = entries.next() {
            let (key, slim) = entry.map_err(|error| format!("entry {:?}", error))?;
            let account = snap::account::decode(slim).map_err(|error| format!("account {:?}", error))?;
            full.clear();
            snap::account::encode_full(&account, &mut full);
            leaves.push(&key, &full);
            found.push((key, account));
        }
        if found.is_empty() && proof.is_empty() {
            self.tally.empty += 1;
            return Ok(None);
        }
        let outcome = self.verifier.verify(root, origin, &leaves, &proof, snap::range::NO_CELLS, &mut Vec::new()).map_err(|error| format!("account range of {} leaves from 0x{} does not prove: {:?}", found.len(), hex(origin), error))?;
        let cap = bytes.min(2 << 20) as usize;
        let count = found.len();
        if count > 1 && ((count - 1) * ACCOUNT_WEIGHT >= cap || found[count - 2].0 >= *limit) {
            return Err(format!("{} accounts are more than {} bytes or the limit allow", count, cap));
        }
        if outcome.more && count * ACCOUNT_WEIGHT < cap && found.last().is_none_or(|last| last.0 < *limit) {
            return Err(format!("the range stops after {} accounts without a reason", count));
        }
        if proof.is_empty() && *origin != ZERO {
            return Err(String::from("no proof for a range that does not start at zero"));
        }
        self.tally.proved += 1;
        self.tally.leaves += count as u64;
        self.note(0, answer.len() < 40_000, || format!("A\t{}\t{}\t{}\t{}\t{}", hex(root), hex(origin), hex(limit), u8::from(outcome.more), hex(&answer)));
        Ok(Some((found, outcome.more)))
    }

    fn account(&mut self, root: &B256, key: &B256) -> Result<Option<Option<snap::account::Account>>, String> {
        Ok(self.account_range(root, key, key, 1)?.map(|(found, _)| found.first().filter(|first| first.0 == *key).map(|first| first.1)))
    }

    fn storage_ranges(&mut self, root: &B256, accounts: &[B256], origin: &B256, limit: &B256, bytes: u64) -> Result<Option<(Vec<usize>, bool, Option<B256>)>, String> {
        let mut roots = Vec::new();
        for account in accounts {
            let Some(found) = self.account(root, account)? else { return Ok(None) };
            roots.push(found.map(|value| value.storage_root));
        }
        let mut data = Vec::new();
        snap::message::encode_get_storage_ranges(&snap::message::GetStorageRanges { request_id: 6, root: *root, accounts, origin: Some(*origin), limit: Some(*limit), bytes }, &mut data);
        let answer = self.worker.answer(&ask(true, snap::message::GET_STORAGE_RANGES, 2, data));
        self.tally.asked += 1;
        let ranges = snap::message::decode_storage_ranges(&answer).map_err(|error| format!("storage ranges that cannot be read: {:?}", error))?;
        let mut proof = Vec::new();
        ranges.proof.collect(&mut proof).map_err(|error| format!("proof {:?}", error))?;
        let (mut lists, mut slots) = (Vec::new(), ranges.slots);
        while let Some(list) = slots.next() {
            let (mut entries, mut leaves) = (list.map_err(|error| format!("list {:?}", error))?, snap::range::Leaves::new());
            while let Some(entry) = entries.next() {
                let (key, body) = entry.map_err(|error| format!("slot {:?}", error))?;
                leaves.push(&key, body);
            }
            lists.push(leaves);
        }
        if lists.is_empty() && proof.is_empty() {
            self.tally.empty += 1;
            return Ok(None);
        }
        if lists.len() > accounts.len() {
            return Err(String::from("more slot lists than accounts"));
        }
        let (cap, last) = (bytes.min(2 << 20) as usize, lists.len() - 1);
        let (mut counts, mut more, mut used) = (Vec::new(), false, 0);
        for (at, leaves) in lists.iter().enumerate() {
            let Some(storage_root) = roots[at] else { return Err(String::from("slots of an account that does not exist")) };
            let from = if at == 0 { *origin } else { ZERO };
            let nodes: &[&[u8]] = if at == last { proof.as_slice() } else { &[] };
            let outcome = self.verifier.verify(&storage_root, &from, leaves, nodes, snap::range::NO_CELLS, &mut Vec::new()).map_err(|error| format!("slot list {} of {} with {} slots does not prove: {:?}", at, lists.len(), leaves.len(), error))?;
            if nodes.is_empty() && from != ZERO {
                return Err(String::from("no proof for slots that do not start at zero"));
            }
            if at < last && used >= cap {
                return Err(String::from("slot lists continue beyond the byte limit"));
            }
            used += leaves.len() * SLOT_WEIGHT;
            let ends = if at == 0 { *limit } else { LAST };
            if outcome.more && used < cap && leaves.keys.last().is_none_or(|key| *key < ends) {
                return Err(format!("slot list {} stops after {} slots without a reason", at, leaves.len()));
            }
            more = outcome.more;
            counts.push(leaves.len());
            self.tally.leaves += leaves.len() as u64;
        }
        if !more && proof.is_empty() && lists.len() < accounts.len() && used < cap && roots[lists.len()].is_some() {
            return Err(format!("{} of {} storages were served without a reason to stop", lists.len(), accounts.len()));
        }
        self.tally.proved += 1;
        let ends = lists[last].keys.last().copied();
        let known: Vec<String> = roots.iter().map(|root| root.map_or(String::new(), |root| hex(&root))).collect();
        self.note(1, answer.len() < 40_000, || format!("S\t{}\t{}\t{}\t{}", known.join(","), hex(origin), u8::from(more), hex(&answer)));
        Ok(Some((counts, more, ends)))
    }

    fn all_accounts(&mut self, root: &B256, bytes: u64) -> Result<Option<Vec<(B256, snap::account::Account)>>, String> {
        let (mut all, mut origin) = (Vec::new(), ZERO);
        loop {
            let Some((found, more)) = self.account_range(root, &origin, &LAST, bytes)? else { return Ok(None) };
            let last = found.last().map(|last| last.0);
            all.extend(found);
            match last.filter(|_| more).and_then(|last| next_key(&last)) {
                Some(next) => origin = next,
                None => return Ok(Some(all)),
            }
        }
    }

    fn all_slots(&mut self, root: &B256, account: &B256, bytes: u64) -> Result<Option<u64>, String> {
        let (mut count, mut origin) = (0u64, ZERO);
        loop {
            let Some((counts, more, last)) = self.storage_ranges(root, &[*account], &origin, &LAST, bytes)? else { return Ok(None) };
            count += counts[0] as u64;
            match last.filter(|_| more).and_then(|last| next_key(&last)) {
                Some(next) => origin = next,
                None => return Ok(Some(count)),
            }
        }
    }
}

fn next_key(key: &B256) -> Option<B256> {
    let mut next = *key;
    for byte in next.iter_mut().rev() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            return Some(next);
        }
    }
    None
}

fn wait_for(serving: &Serving, hash: &B256) {
    let began = Instant::now();
    while serving.sight().hash != *hash {
        if began.elapsed() > Duration::from_secs(60) {
            halt::stop("the block was never shown");
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn stop(what: &str, error: String) -> ! {
    halt::stop(&format!("serve_check {}: {}", what, error))
}

fn random_ranges(check: &mut Check, rng: &mut Rng, roots: &[B256], contracts: &[B256], huge: &B256, rounds: u64) {
    for round in 0..rounds {
        let root = roots[rng.below(roots.len() as u64) as usize];
        let origin = match rng.below(8) {
            0 => ZERO,
            1 => LAST,
            2 => keccak::keccak256_20(&name_of(1, rng.below(FILLERS as u64) as usize)),
            3 => {
                let mut high = LAST;
                high[1] = rng.next() as u8;
                high
            }
            _ => rng.key(),
        };
        let limit = match rng.below(5) {
            0 => origin,
            1 => LAST,
            2 => ZERO,
            _ => {
                let mut limit = origin;
                let at = rng.below(4) as usize;
                limit[at] = limit[at].saturating_add(1 + rng.below(40) as u8);
                limit
            }
        };
        let bytes = rng.bytes();
        if round % 3 != 0 {
            match check.account_range(&root, &origin, &limit, bytes) {
                Ok(Some(_)) => {}
                Ok(None) => stop("accounts", format!("nothing for a root we hold, origin 0x{}", hex(&origin))),
                Err(error) => stop("accounts", error),
            }
            continue;
        }
        let mut accounts: Vec<B256> = (0..1 + rng.below(6)).map(|_| contracts[rng.below(contracts.len() as u64) as usize]).collect();
        match rng.below(6) {
            0 => accounts.insert(0, *huge),
            1 => accounts.push(*huge),
            2 => accounts.push(keccak::keccak256_20(&name_of(1, 3))),
            3 => accounts.push(rng.key()),
            _ => {}
        }
        let (origin, limit) = if rng.below(3) == 0 { (ZERO, LAST) } else { (origin, if limit < origin { LAST } else { limit }) };
        match check.storage_ranges(&root, &accounts, &origin, &limit, bytes) {
            Ok(Some(_)) => {}
            Ok(None) => stop("storage", String::from("nothing for a root we hold")),
            Err(error) => stop("storage", error),
        }
    }
}

fn blocks_check(check: &mut Check, made: &[Payload], first: &[u8]) {
    let head = made.len() as u64;
    let header_of = |number: u64| if number == 0 { first } else { made[number as usize - 1].header.as_slice() };
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for round in 0..400u64 {
        let (start, limit, skip, reverse) = (rng.below(head + 3), rng.below(12), rng.below(4), rng.below(2) == 1);
        let by_hash = round % 2 == 0 && start <= head;
        let id = if by_hash { message::BlockId::Hash(keccak::keccak256(header_of(start))) } else { message::BlockId::Number(start) };
        let mut data = Vec::new();
        message::encode_get_block_headers(&message::GetBlockHeaders { request_id: 9, start: id, limit, skip, reverse }, &mut data);
        let answer = check.worker.answer(&ask(false, message::GET_BLOCK_HEADERS, 71, data));
        let mut items = message::decode_response(&answer).unwrap_or_else(|error| stop("headers", format!("{:?}", error))).items;
        let (mut expected, mut number) = (Vec::new(), Some(start));
        while let Some(at) = number.filter(|at| *at <= head && (expected.len() as u64) < limit) {
            expected.push(header_of(at));
            number = if reverse { at.checked_sub(skip + 1) } else { at.checked_add(skip + 1) };
        }
        for (at, want) in expected.iter().enumerate() {
            match items.next() {
                Some(Ok(item)) if item.raw() == *want => {}
                _ => stop("headers", format!("header {} of start {} limit {} skip {} reverse {} is wrong or missing", at, start, limit, skip, reverse)),
            }
        }
        if items.next().is_some() {
            stop("headers", String::from("more headers than asked"));
        }
        check.tally.asked += 1;
        let names: Vec<String> = expected.iter().map(|header| hex(&keccak::keccak256(header))).collect();
        check.note(2, true, || format!("H\t{}\t{}\t{}\t{}", skip, u8::from(reverse), names.join(","), hex(&answer)));
    }
    for round in 0..200u64 {
        let picks: Vec<u64> = (0..1 + rng.below(6)).map(|_| 1 + rng.below(head + 2)).collect();
        let hashes: Vec<B256> = picks.iter().map(|pick| if *pick <= head { made[*pick as usize - 1].hash } else { rng.key() }).collect();
        let known: Vec<&Payload> = picks.iter().filter(|pick| **pick <= head).map(|pick| &made[*pick as usize - 1]).collect();
        let mut data = Vec::new();
        message::encode_hash_request(11, &hashes, &mut data);
        let answer = check.worker.answer(&ask(false, message::GET_BLOCK_BODIES, 71, data.clone()));
        let mut items = message::decode_response(&answer).unwrap_or_else(|error| stop("bodies", format!("{:?}", error))).items;
        for payload in known.iter() {
            match items.next() {
                Some(Ok(item)) if item.raw() == payload.body.as_slice() => {}
                _ => stop("bodies", format!("the body of block {} is wrong or missing", payload.number)),
            }
        }
        if items.next().is_some() {
            stop("bodies", String::from("more bodies than known blocks"));
        }
        let headers: Vec<String> = known.iter().map(|payload| hex(&payload.header)).collect();
        check.note(3, round < 6, || format!("B\t{}\t{}", headers.join(","), hex(&answer)));
        let answer = check.worker.answer(&ask(false, message::GET_BLOCK_ACCESS_LISTS, 71, data.clone()));
        let mut items = message::decode_response(&answer).unwrap_or_else(|error| stop("access lists", format!("{:?}", error))).items;
        for pick in picks.iter() {
            let want: &[u8] = if *pick <= head { made[*pick as usize - 1].list.as_deref().unwrap_or(&[0x80]) } else { &[0x80] };
            match items.next() {
                Some(Ok(item)) if item.raw() == want => {}
                _ => stop("access lists", format!("the list of block {} is wrong or missing", pick)),
            }
        }
        let mut snap_data = Vec::new();
        snap::message::encode_hash_request(11, &hashes, 1 << 20, &mut snap_data);
        let again = check.worker.answer(&ask(true, snap::message::GET_BLOCK_ACCESS_LISTS, 2, snap_data));
        if again != answer || snap::message::request_id_of(&again) != Ok(11) {
            stop("access lists", String::from("snap/2 gives other lists than eth/71"));
        }
        let first_known = picks.iter().take_while(|pick| **pick <= head).count();
        for version in [69u64, 70] {
            let mut data = Vec::new();
            let from = if version == 70 { rng.below(3) } else { 0 };
            if version == 70 {
                message::encode_get_receipts70(13, from, &hashes, &mut data);
            } else {
                message::encode_hash_request(13, &hashes, &mut data);
            }
            let answer = check.worker.answer(&ask(false, message::GET_RECEIPTS, version, data));
            let receipts = message::decode_receipts(&answer, version).unwrap_or_else(|error| stop("receipts", format!("{:?}", error)));
            let (mut blocks, mut seen) = (receipts.blocks, 0);
            while let Some(Ok(block)) = blocks.next() {
                let mut cursor = message::ReceiptCursor::over(&block, version).unwrap_or_else(|error| stop("receipts", format!("{:?}", error)));
                let (mut count, mut gas) = (0u64, 0u64);
                while let Some(receipt) = cursor.next() {
                    let receipt = receipt.unwrap_or_else(|error| stop("receipts", format!("{:?}", error)));
                    if receipt.cumulative_gas_used <= gas {
                        stop("receipts", String::from("gas does not rise"));
                    }
                    gas = receipt.cumulative_gas_used;
                    count += 1;
                }
                let payload = &made[picks[seen] as usize - 1];
                let header = types::decode_header(&payload.header).expect("a header");
                let skipped = if seen == 0 { from } else { 0 };
                if count + skipped != TXS as u64 || gas != header.gas_used || receipts.last_incomplete {
                    stop("receipts", format!("block {} gave {} receipts from {} ending at gas {} of {}", payload.number, count, skipped, gas, header.gas_used));
                }
                check.note(4, seen == 0 && skipped == 0 && round < 4, || format!("R\t{}\t{}", hex(&payload.header), hex(block.raw())));
                seen += 1;
            }
            if seen != first_known {
                stop("receipts", format!("{} receipt lists for {} known blocks before the first unknown one", seen, first_known));
            }
        }
        check.tally.asked += 4;
    }
}

fn partial_receipts(serving: &Serving, made: &[Payload]) -> u64 {
    let mut worker = Worker::new(serving.clone(), Sizes { soft: 500, hard: 1_500, check: false });
    let hashes: Vec<B256> = made.iter().rev().take(3).map(|payload| payload.hash).collect();
    let (mut got, mut gas) = (vec![0u64; hashes.len()], vec![0u64; hashes.len()]);
    let (mut at, mut parts) = (0usize, 0u64);
    while at < hashes.len() {
        let mut data = Vec::new();
        message::encode_get_receipts70(21, got[at], &hashes[at..], &mut data);
        let answer = worker.answer(&ask(false, message::GET_RECEIPTS, 70, data));
        if answer.len() > 1_800 {
            stop("partial receipts", format!("{} bytes for a limit of 1500", answer.len()));
        }
        let receipts = message::decode_receipts(&answer, 70).unwrap_or_else(|error| stop("partial receipts", format!("{:?}", error)));
        let (mut blocks, mut lists, mut news) = (receipts.blocks, 0usize, 0u64);
        while let Some(Ok(block)) = blocks.next() {
            let mut cursor = message::ReceiptCursor::over(&block, 70).unwrap_or_else(|error| stop("partial receipts", format!("{:?}", error)));
            let here = at + lists;
            if here >= hashes.len() {
                stop("partial receipts", String::from("more lists than blocks"));
            }
            while let Some(Ok(receipt)) = cursor.next() {
                if receipt.cumulative_gas_used <= gas[here] {
                    stop("partial receipts", String::from("a receipt came twice or out of order"));
                }
                gas[here] = receipt.cumulative_gas_used;
                got[here] += 1;
                news += 1;
            }
            lists += 1;
        }
        if lists == 0 || news == 0 {
            stop("partial receipts", String::from("no progress"));
        }
        parts += 1;
        at += if receipts.last_incomplete { lists - 1 } else { lists };
        for (block, count) in got.iter().enumerate() {
            if (block < at && *count != TXS as u64) || (block == at && receipts.last_incomplete && *count >= TXS as u64) || *count > TXS as u64 {
                stop("partial receipts", format!("block {} has {} receipts after {} answers", block, count, parts));
            }
        }
    }
    parts
}

fn speed(serving: &Serving, root: &B256) {
    for checked in [false, true] {
        let mut worker = Worker::new(serving.clone(), Sizes { check: checked, ..Sizes::usual() });
        let (mut origin, mut bytes, mut packed, mut squeezed, mut pack_nanos, mut squeeze_nanos) = (ZERO, 0usize, 0usize, 0usize, 0u64, 0u64);
        let began = Instant::now();
        let mut answers = Vec::new();
        for _ in 0..64 {
            let mut data = Vec::new();
            snap::message::encode_get_account_range(&snap::message::GetAccountRange { request_id: 5, root: *root, origin, limit: LAST, bytes: 2 << 20 }, &mut data);
            let answer = worker.answer(&ask(true, snap::message::GET_ACCOUNT_RANGE, 2, data));
            bytes += answer.len();
            origin[0] = origin[0].wrapping_add(4);
            answers.push(answer);
        }
        let spent = began.elapsed().as_nanos() as u64;
        for answer in answers.iter() {
            let (mut literal, mut tight) = (Vec::new(), Vec::new());
            let began = Instant::now();
            elnet::serve::pack_literal(answer, &mut literal);
            pack_nanos += began.elapsed().as_nanos() as u64;
            let began = Instant::now();
            let _ = snappy::compress(answer, &mut tight);
            squeeze_nanos += began.elapsed().as_nanos() as u64;
            packed += literal.len();
            squeezed += tight.len();
        }
        let rate = |nanos: u64| bytes as f64 / 1e6 / (nanos.max(1) as f64 / 1e9);
        println!("SPEED\taccount_range\tchecked={}\tanswers=64\tbytes={}\tbuild_mb_s={:.0}\tliteral_mb_s={:.0}\tliteral_bytes={}\tcompress_mb_s={:.0}\tcompressed_bytes={}", checked, bytes, rate(spent), rate(pack_nanos), packed, rate(squeeze_nanos), squeezed);
    }
}

fn body_speed(serving: &Serving, made: &[Payload]) {
    let mut worker = Worker::new(serving.clone(), Sizes::usual());
    let hashes: Vec<B256> = made.iter().map(|payload| payload.hash).collect();
    let (mut bytes, mut squeezed, mut squeeze_nanos, mut pack_nanos) = (0usize, 0usize, 0u64, 0u64);
    let began = Instant::now();
    let mut answers = Vec::new();
    for _ in 0..20 {
        for some in hashes.chunks(16) {
            let mut data = Vec::new();
            message::encode_hash_request(11, some, &mut data);
            let answer = worker.answer(&ask(false, message::GET_BLOCK_BODIES, 71, data));
            bytes += answer.len();
            answers.push(answer);
        }
    }
    let spent = began.elapsed().as_nanos() as u64;
    for answer in answers.iter() {
        let (mut literal, mut tight) = (Vec::new(), Vec::new());
        let began = Instant::now();
        elnet::serve::pack_literal(answer, &mut literal);
        pack_nanos += began.elapsed().as_nanos() as u64;
        let began = Instant::now();
        let _ = snappy::compress(answer, &mut tight);
        squeeze_nanos += began.elapsed().as_nanos() as u64;
        squeezed += tight.len();
    }
    let rate = |nanos: u64| bytes as f64 / 1e6 / (nanos.max(1) as f64 / 1e9);
    println!("SPEED\tbodies\tbytes={}\tbuild_mb_s={:.0}\tliteral_mb_s={:.0}\tcompress_mb_s={:.0}\tcompressed_bytes={}", bytes, rate(spent), rate(pack_nanos), rate(squeeze_nanos), squeezed);
}

pub fn main(args: Vec<String>) {
    let [datadir, blocks, rounds, dump] = args.as_slice() else { halt::stop("serve_check DATADIR BLOCKS ROUNDS DUMP") };
    let number = |text: &String| text.parse::<u64>().unwrap_or_else(|_| halt::stop(&format!("{} is not a number", text)));
    let (blocks, rounds) = (number(blocks).max(12) as usize, number(rounds));
    let options = Options {
        datadir: datadir.clone(),
        pool_mb: 1024,
        arena_mb: 1024,
        value_mb: 64,
        memo_mb: 64,
        root_lanes: 4,
        workers: 4,
        undo_blocks: 256,
        persist_every: 1 << 40,
        rpc_listen: String::from("127.0.0.1:0"),
        rpc_history_gb: 1,
        state_history_gb: 1,
        proof_history_gb: 1,
        ..Options::default()
    };
    let mut config = EthereumConfig::mainnet();
    let params = config.blobs_at(FIRST_TIME).expect("blob parameters");
    (config.shanghai, config.cancun, config.prague, config.osaka, config.amsterdam) = (Some(0), Some(0), Some(0), Some(0), Some(0));
    config.blobs = vec![(0, params)];
    let mut accounts = world("rewrites", FILLERS, SLOTS);
    let huge_name = name_of(3, 0);
    let word = |value: u64| U256::from_u64(value).to_be_bytes();
    accounts.push(Account { address: huge_name, nonce: 1, balance: U256::ZERO, code: vec![0x00], storage: (0..HUGE).map(|slot| (word(slot), word(slot + 1))).collect() });
    let people = accounts.len() as u64;
    let mut parent = header_after(0, [0; 32]);
    parent.state_root = genesis::state_root(&accounts);
    let mut first = Vec::new();
    parent.encode(&mut first);
    let first_root = parent.state_root;
    drop(node_of::from_genesis(datadir, EthereumGenesis { config: config.clone(), accounts, header: first.clone() }, ""));
    let mut start = node_of::from_genesis(datadir, EthereumGenesis { config: config.clone(), accounts: Vec::new(), header: first.clone() }, "");
    let mut run = node_of::open(&options, &start);
    let rpc = node_of::serve(&mut run, &mut start, node_of::rpc_config(&options));
    run.proof_files = rpc.proof_files();
    run.roots.keep_olds();
    let serving = rpc.serving();
    let mut chain = Chain::new(run, start.config, start.header.clone(), options.workers);
    chain.serve(rpc);
    let mut kind = kind_of("rewrites");
    kind.count = TXS;
    let mut made: Vec<Payload> = Vec::new();
    let mut roots: Vec<B256> = Vec::new();
    let mut extend = |chain: &mut Chain, made: &mut Vec<Payload>, roots: &mut Vec<B256>, most: usize| -> Payload {
        let before = made.last().map(|payload| payload.header.clone()).unwrap_or(first.clone());
        let parent = types::decode_header(&before).expect("a header");
        let all = transactions("rewrites", &kind, FILLERS, SLOTS, made.len());
        let side = build(chain, &parent, &all[..most]).unwrap_or_else(|_| halt::stop("the side block does not fit"));
        let payload = build(chain, &parent, &all).unwrap_or_else(|_| halt::stop("the block does not fit"));
        if chain.take(copy(&payload)) != Ok(Verdict::Valid) || chain.choose(&payload.hash, &[0; 32], &[0; 32]) != Ok(Choice::Valid) {
            halt::stop("the block was refused");
        }
        roots.push(types::decode_header(&payload.header).expect("a header").state_root);
        made.push(copy(&payload));
        side
    };
    for _ in 0..blocks {
        extend(&mut chain, &mut made, &mut roots, TXS / 2);
    }
    wait_for(&serving, &made[made.len() - 1].hash);
    if rounds == 0 {
        for _ in 0..6 {
            speed(&serving, &roots[roots.len() - 1]);
        }
        return;
    }
    let file = std::fs::File::create(dump).unwrap_or_else(|error| halt::stop(&format!("{}: {}", dump, error)));
    let mut check = Check::new(serving.clone(), Sizes::usual(), Some(file), 600);
    let contracts: Vec<B256> = (0..400).map(|at| keccak::keccak256_20(&name_of(2, at))).collect();
    let huge = keccak::keccak256_20(&huge_name);
    let head_root = roots[roots.len() - 1];
    let held: Vec<B256> = roots.iter().rev().take(10).copied().collect();

    let whole = check.all_accounts(&head_root, 2 << 20).unwrap_or_else(|error| stop("walk", error)).unwrap_or_else(|| stop("walk", String::from("the head state is not served")));
    let again = check.all_accounts(&head_root, 3_000).unwrap_or_else(|error| stop("walk", error)).map_or(0, |all| all.len());
    let older = check.all_accounts(&held[7], 50_000).unwrap_or_else(|error| stop("walk", error)).map_or(0, |all| all.len());
    if whole.len() as u64 != people + 1 || again != whole.len() || older != whole.len() {
        stop("walk", format!("{} accounts at the head, {} in small steps, {} seven blocks back, {} in the first block and the fee taker", whole.len(), again, older, people));
    }
    let slots_now = check.all_slots(&head_root, &huge, 2 << 20).unwrap_or_else(|error| stop("huge storage", error));
    let slots_then = check.all_slots(&held[5], &huge, 100_000).unwrap_or_else(|error| stop("huge storage", error));
    if slots_now != Some(HUGE) || slots_then != Some(HUGE) {
        stop("huge storage", format!("{:?} slots now and {:?} five blocks back of {}", slots_now, slots_then, HUGE));
    }
    let mut changed = 0;
    for (key, account) in whole.iter().filter(|(key, _)| contracts.contains(key)).take(40) {
        let then = check.account(&held[9], key).unwrap_or_else(|error| stop("older account", error)).flatten().unwrap_or_else(|| stop("older account", String::from("missing")));
        changed += u64::from(then.storage_root != account.storage_root);
        let now = check.all_slots(&head_root, key, 900).unwrap_or_else(|error| stop("contract storage", error));
        let before = check.all_slots(&held[9], key, 2 << 20).unwrap_or_else(|error| stop("contract storage", error));
        if now.is_none() || before.is_none() {
            stop("contract storage", String::from("a storage we hold was not served"));
        }
    }
    if changed == 0 {
        stop("older account", String::from("no contract changed its storage in nine blocks, so older states were not tested"));
    }
    println!("CHECK\twalks\taccounts={}\thuge_slots={}\tcontracts_changed={}\tasked={}\tproved={}", whole.len(), HUGE, changed, check.tally.asked, check.tally.proved);

    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    random_ranges(&mut check, &mut rng, &held, &contracts, &huge, rounds);
    for unknown in [rng.key(), first_root, ZERO] {
        let served = check.account_range(&unknown, &ZERO, &LAST, 1000).unwrap_or_else(|error| stop("unknown root", error)).is_some();
        if served && unknown != first_root {
            stop("unknown root", String::from("an answer for a root we do not hold"));
        }
        let slots = check.worker.answer(&ask(true, snap::message::GET_STORAGE_RANGES, 2, {
            let mut data = Vec::new();
            snap::message::encode_get_storage_ranges(&snap::message::GetStorageRanges { request_id: 6, root: unknown, accounts: &[huge], origin: None, limit: None, bytes: 1000 }, &mut data);
            data
        }));
        if !served && slots.len() > 12 {
            stop("unknown root", String::from("slots for a root we do not hold"));
        }
    }
    println!("CHECK\trandom\tasked={}\tproved={}\tempty={}\tleaves={}\tdumped={}", check.tally.asked, check.tally.proved, check.tally.empty, check.tally.leaves, check.tally.dumped);

    let codes: Vec<B256> = whole.iter().filter(|(_, account)| account.has_code()).map(|(_, account)| account.code_hash).take(5).chain([rng.key()]).collect();
    let codes: Vec<B256> = codes[..2].iter().copied().chain([snap::account::EMPTY_CODE_HASH]).chain(codes[2..].iter().copied()).collect();
    let mut data = Vec::new();
    snap::message::encode_hash_request(7, &codes, 1 << 20, &mut data);
    let answer = check.worker.answer(&ask(true, snap::message::GET_BYTE_CODES, 2, data));
    let mut found = snap::message::decode_byte_codes(&answer).unwrap_or_else(|error| stop("codes", format!("{:?}", error))).codes;
    let mut seen = 0;
    while let Some(Ok(code)) = found.next() {
        if keccak::keccak256(code) != codes[seen] || code.is_empty() != (seen == 2) {
            stop("codes", String::from("a code that was not asked for"));
        }
        seen += 1;
    }
    if seen != codes.len() - 1 {
        stop("codes", format!("{} codes for {} known hashes", seen, codes.len() - 1));
    }
    let asked: Vec<String> = codes.iter().map(|hash| hex(hash)).collect();
    check.note(5, true, || format!("C\t{}\t{}", asked.join(","), hex(&answer)));

    blocks_check(&mut check, &made, &first);
    let parts = partial_receipts(&serving, &made);
    println!("CHECK\tblocks\tasked={}\tpartial_receipt_answers={}", check.tally.asked, parts);
    if parts < 6 {
        stop("partial receipts", format!("{} answers for three blocks under a small limit", parts));
    }
    speed(&serving, &head_root);
    body_speed(&serving, &made);

    let (stopping, asked, proved, refused) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let why: Arc<[AtomicU64; 5]> = Arc::new([AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)]);
    let mut readers = Vec::new();
    for seed in 0..2u64 {
        let (serving, stopping, asked, proved, refused, why) = (serving.clone(), Arc::clone(&stopping), Arc::clone(&asked), Arc::clone(&proved), Arc::clone(&refused), Arc::clone(&why));
        let (contracts, known) = (contracts.clone(), Arc::new(std::sync::Mutex::new(held.clone())));
        let shared = Arc::clone(&known);
        readers.push((
            known,
            std::thread::spawn(move || {
                let mut check = Check::new(serving, Sizes::usual(), None, 0);
                let mut rng = Rng(0x1234_5678_9abc_def1 + seed);
                while !stopping.load(Ordering::Acquire) {
                    let root = {
                        let roots = shared.lock().expect("roots");
                        roots[rng.below(roots.len() as u64) as usize]
                    };
                    let origin = rng.key();
                    let outcome = if rng.below(2) == 0 {
                        check.account_range(&root, &origin, &LAST, rng.bytes()).map(|found| found.is_some())
                    } else {
                        let account = contracts[rng.below(contracts.len() as u64) as usize];
                        check.storage_ranges(&root, &[account], &ZERO, &LAST, rng.bytes()).map(|found| found.is_some())
                    };
                    asked.fetch_add(1, Ordering::AcqRel);
                    match outcome {
                        Ok(true) => proved.fetch_add(1, Ordering::AcqRel),
                        Ok(false) => refused.fetch_add(1, Ordering::AcqRel),
                        Err(error) => stop("while blocks are committed", error),
                    };
                }
                for (at, count) in check.worker.nothing.iter().enumerate() {
                    why[at].fetch_add(*count, Ordering::AcqRel);
                }
            }),
        ));
    }
    let mut side = None;
    for _ in 0..24 {
        side = Some(extend(&mut chain, &mut made, &mut roots, TXS / 2));
        for (known, _) in readers.iter() {
            known.lock().expect("roots").push(roots[roots.len() - 1]);
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    let side = side.expect("a side block");
    let side_root = types::decode_header(&side.header).expect("a header").state_root;
    let (main_hash, main_root) = (made[made.len() - 1].hash, roots[roots.len() - 1]);
    if chain.take(copy(&side)) != Ok(Verdict::Valid) {
        halt::stop("the side block was refused");
    }
    for (known, _) in readers.iter() {
        known.lock().expect("roots").push(side_root);
    }
    let mut flips = 0;
    for turn in 0..12 {
        let target = if turn % 2 == 0 { side.hash } else { main_hash };
        if chain.choose(&target, &[0; 32], &[0; 32]) != Ok(Choice::Valid) {
            halt::stop("the other block was not taken as head");
        }
        wait_for(&serving, &target);
        flips += 1;
        std::thread::sleep(Duration::from_millis(40));
    }
    stopping.store(true, Ordering::Release);
    for (_, reader) in readers {
        let _ = reader.join();
    }
    let mut check = Check::new(serving.clone(), Sizes::usual(), None, 0);
    let on_main = check.account_range(&main_root, &ZERO, &LAST, 1000).unwrap_or_else(|error| stop("after the reorg", error)).is_some();
    let on_side = check.account_range(&side_root, &ZERO, &LAST, 1000).unwrap_or_else(|error| stop("after the reorg", error)).is_some();
    let below = check.account_range(&roots[roots.len() - 2], &ZERO, &LAST, 1000).unwrap_or_else(|error| stop("after the reorg", error)).is_some();
    let deep = check.all_accounts(&roots[roots.len() - 20], 2 << 20).unwrap_or_else(|error| stop("after the reorg", error)).map_or(0, |all| all.len());
    if !on_main || on_side || !below || deep != whole.len() {
        stop("after the reorg", format!("head served {} abandoned block served {} parent served {} accounts twenty back {}", on_main, on_side, below, deep));
    }
    let mut reasons = Vec::new();
    for (at, name) in crate::serve::WHY_NOTHING.iter().enumerate() {
        reasons.push(format!("{}={}", name, why[at].load(Ordering::Acquire)));
    }
    println!(
        "CHECK\treorg\tflips={}\tasked_meanwhile={}\tproved={}\tempty={}\t{}\thead_served={}\tabandoned_served={}",
        flips,
        asked.load(Ordering::Acquire),
        proved.load(Ordering::Acquire),
        refused.load(Ordering::Acquire),
        reasons.join("\t"),
        on_main,
        on_side
    );
    if proved.load(Ordering::Acquire) < 50 {
        stop("while blocks are committed", String::from("fewer than fifty answers were proved"));
    }
    println!("CHECK\tdone");
    let _ = chain.close();
}
