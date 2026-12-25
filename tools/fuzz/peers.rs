use elnet::fetch::{Blame, Fetcher, Request, Told, MOST_BYTES, MOST_HASHES, MOST_PER_PEER, MOST_WAITING, WAIT_MS};
use elnet::serve::{self, Backlog, Cost, Desk, Limits, Seat, Verdict};
use ethwire::message;
use fuzz_engine::Digest;

const ASKED: [(bool, u64); 11] = [
    (false, message::GET_BLOCK_HEADERS),
    (false, message::GET_BLOCK_BODIES),
    (false, message::GET_RECEIPTS),
    (false, message::GET_BLOCK_ACCESS_LISTS),
    (false, message::GET_POOLED_TRANSACTIONS),
    (false, message::GET_CELLS),
    (true, snap::message::GET_ACCOUNT_RANGE),
    (true, snap::message::GET_STORAGE_RANGES),
    (true, snap::message::GET_BYTE_CODES),
    (true, snap::message::GET_TRIE_NODES),
    (true, snap::message::GET_BLOCK_ACCESS_LISTS),
];

fn list(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    let marker = rlp::begin_list(&mut out);
    for part in parts {
        out.extend_from_slice(part);
    }
    rlp::end_list(&mut out, marker);
    out
}

fn string(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    rlp::encode_bytes(&mut out, bytes);
    out
}

fn number(value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    rlp::encode_u64(&mut out, value);
    out
}

fn seed(selector: u8, version: u8, body: Vec<u8>) -> Vec<u8> {
    let mut out = vec![selector, version];
    out.extend_from_slice(&body);
    out
}

fn reply_id(snap: bool, code: u64, version: u64, reply: &[u8]) -> Option<(u64, bool)> {
    if snap {
        if code == snap::message::ACCOUNT_RANGE {
            let mut range = snap::message::decode_account_range(reply).ok()?;
            let mut proof = Vec::new();
            range.proof.collect(&mut proof).ok()?;
            return Some((range.request_id, range.accounts.next().is_none() && proof.is_empty()));
        }
        if code == snap::message::STORAGE_RANGES {
            let mut ranges = snap::message::decode_storage_ranges(reply).ok()?;
            let mut proof = Vec::new();
            ranges.proof.collect(&mut proof).ok()?;
            return Some((ranges.request_id, ranges.slots.next().is_none() && proof.is_empty()));
        }
        if code == snap::message::BLOCK_ACCESS_LISTS {
            let mut lists = snap::message::decode_block_access_lists(reply).ok()?;
            return Some((lists.request_id, lists.lists.next().is_none()));
        }
        let mut codes = snap::message::decode_byte_codes(reply).ok()?;
        return Some((codes.request_id, codes.codes.next().is_none()));
    }
    if code == message::RECEIPTS {
        let mut receipts = message::decode_receipts(reply, version).ok()?;
        return Some((receipts.request_id, receipts.blocks.next().is_none() && !receipts.last_incomplete));
    }
    if code == message::CELLS {
        let mut cells = message::decode_cells(reply).ok()?;
        return Some((cells.request_id, cells.hashes.next().is_none() && cells.groups.next().is_none() && cells.cells == 0));
    }
    let mut response = message::decode_response(reply).ok()?;
    Some((response.request_id, response.items.next().is_none()))
}

pub fn peer_requests(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    if input.len() < 2 {
        return 0;
    }
    let (snap, code) = ASKED[input[0] as usize % ASKED.len()];
    let version = if snap { 1 + u64::from(input[1] % 2) } else { 68 + u64::from(input[1] % 5) };
    let data = &input[2..];
    let kind = serve::kind_of(snap, code).expect("every request a peer may send has a kind");
    digest.word(kind as u64);
    let Some(id) = serve::request_id(snap, code, version, data) else { return digest.finish() };
    digest.word(id);
    let limits = Limits::of(100, 1);
    let mut desk = Desk::new(limits, 0);
    let mut seat = Seat::new(&limits, 0);
    let Verdict::Take(ticket) = desk.admit(&mut seat, kind, data.len().min(limits.request_bytes), Backlog { own: 0, all: 0 }, true, 0) else { panic!("the first request of a peer was refused") };
    let mut reply = Vec::new();
    let answer = serve::empty_reply(snap, code, version, id, &mut reply);
    assert_eq!(answer, code + 1);
    assert!(reply.len() <= 48, "an empty answer of {} bytes", reply.len());
    let (told, empty) = reply_id(snap, answer, version, &reply).expect("an empty answer that its reader refuses");
    assert_eq!(told, id);
    assert!(empty);
    assert!(desk.settle(&mut seat, ticket, reply.len(), Cost { reads: 0, micros: 0 }));
    assert_eq!(desk.waiting(), 0);
    if snap && code == snap::message::GET_ACCOUNT_RANGE {
        if let Ok(request) = snap::message::decode_get_account_range(data) {
            let mut again = Vec::new();
            snap::message::encode_get_account_range(&request, &mut again);
            let read = snap::message::decode_get_account_range(&again).expect("our own request");
            assert!(read.request_id == request.request_id && read.root == request.root && read.origin == request.origin && read.limit == request.limit && read.bytes == request.bytes);
            digest.bytes(&again);
        }
    } else if snap && code == snap::message::GET_STORAGE_RANGES {
        if let Ok(mut request) = snap::message::decode_get_storage_ranges(data) {
            let mut accounts = Vec::new();
            while let Some(Ok(account)) = request.accounts.next() {
                accounts.push(account);
            }
            assert!(accounts.len() * 33 <= data.len());
            let mut again = Vec::new();
            snap::message::encode_get_storage_ranges(&snap::message::GetStorageRanges { request_id: request.request_id, root: request.root, accounts: &accounts, origin: Some(request.origin), limit: Some(request.limit), bytes: request.bytes }, &mut again);
            let read = snap::message::decode_get_storage_ranges(&again).expect("our own request");
            assert!(read.origin == request.origin && read.limit == request.limit && read.bytes == request.bytes && read.root == request.root);
            digest.bytes(&again);
        }
    } else if snap {
        if let Ok(mut request) = snap::message::decode_hash_request(data) {
            let mut count = 0;
            while let Some(Ok(hash)) = request.hashes.next() {
                digest.bytes(&hash);
                count += 1;
            }
            assert!(count * 33 <= data.len());
            digest.word(request.bytes);
        }
    } else if code == message::GET_BLOCK_HEADERS {
        if let Ok(request) = message::decode_get_block_headers(data) {
            let mut again = Vec::new();
            message::encode_get_block_headers(&request, &mut again);
            assert!(message::decode_get_block_headers(&again) == Ok(request));
            digest.bytes(&again);
        }
    } else if code == message::GET_RECEIPTS && version >= message::ETH70 {
        if let Ok(mut request) = message::decode_get_receipts70(data) {
            let mut hashes = Vec::new();
            while let Some(Ok(hash)) = request.hashes.next() {
                hashes.push(hash);
            }
            let mut again = Vec::new();
            message::encode_get_receipts70(request.request_id, request.first_receipt, &hashes, &mut again);
            let read = message::decode_get_receipts70(&again).expect("our own request");
            assert!(read.request_id == request.request_id && read.first_receipt == request.first_receipt && read.hashes.count() == Ok(hashes.len()));
            digest.bytes(&again);
        }
    } else if code == message::GET_CELLS {
        if let Ok(mut request) = message::decode_get_cells(data) {
            let mut hashes = Vec::new();
            while let Some(Ok(hash)) = request.hashes.next() {
                hashes.push(hash);
            }
            let mut again = Vec::new();
            message::encode_get_cells(request.request_id, &hashes, request.cells, &mut again);
            let read = message::decode_get_cells(&again).expect("our own request");
            assert!(read.request_id == request.request_id && read.cells == request.cells && read.hashes.count() == Ok(hashes.len()));
            digest.bytes(&again);
        }
    } else if let Ok(mut request) = message::decode_hash_request(data) {
        let mut count = 0;
        while let Some(Ok(hash)) = request.hashes.next() {
            digest.bytes(&hash);
            count += 1;
        }
        assert!(count * 33 <= data.len());
    }
    digest.finish()
}

pub fn peer_request_seeds() -> Vec<Vec<u8>> {
    let hash = string(&[7u8; 32]);
    let hashes = list(&[hash.clone(), string(&[9u8; 32])]);
    vec![
        seed(0, 1, list(&[number(5), list(&[number(100), number(3), number(1), number(0)])])),
        seed(0, 3, list(&[number(5), list(&[hash.clone(), number(3), number(0), number(1)])])),
        seed(1, 1, list(&[number(6), hashes.clone()])),
        seed(2, 1, list(&[number(7), hashes.clone()])),
        seed(2, 2, list(&[number(7), number(3), hashes.clone()])),
        seed(3, 3, list(&[number(8), hashes.clone()])),
        seed(4, 0, list(&[number(9), hashes.clone()])),
        seed(5, 4, list(&[number(10), hashes.clone(), string(&[0xffu8; 16])])),
        seed(6, 0, list(&[number(11), hash.clone(), string(&[0u8; 32]), string(&[0xffu8; 32]), number(1 << 20)])),
        seed(7, 1, list(&[number(12), hash.clone(), hashes.clone(), string(&[]), string(&[]), number(1 << 20)])),
        seed(7, 1, list(&[number(12), hash.clone(), hashes.clone(), string(&[1u8; 32]), string(&[0xf0u8; 32]), number(500)])),
        seed(8, 0, list(&[number(13), hashes.clone(), number(1 << 20)])),
        seed(9, 0, list(&[number(14), hash.clone(), list(&[list(&[string(&[1, 2])])]), number(1 << 20)])),
        seed(10, 1, list(&[number(15), hashes, number(1 << 20)])),
    ]
}

fn told_of(heard: &mut message::PooledHashes, digest: &mut Digest) -> Option<(Vec<u8>, Vec<u64>, Vec<[u8; 32]>)> {
    let (mut sizes, mut hashes) = (Vec::new(), Vec::new());
    while let (Some(hash), Some(size)) = (heard.hashes.next(), heard.sizes.next()) {
        hashes.push(hash.ok()?);
        sizes.push(size.ok()?);
    }
    assert!(hashes.len() == heard.types.len(), "an announcement with other counts was read");
    digest.bytes(heard.types);
    Some((heard.types.to_vec(), sizes, hashes))
}

fn fetched(got: &[Told], digest: &mut Digest) {
    let mut fetcher = Fetcher::new(1);
    let taken = fetcher.told(5, got);
    assert!(taken <= got.len() && fetcher.waiting() <= taken);
    let (mut requests, mut blamed) = (Vec::new(), Vec::new());
    fetcher.plan(0, &mut requests, &mut blamed);
    assert!(blamed.is_empty() && requests.len() <= 1);
    for request in requests {
        assert!(request.hashes.len() <= MOST_HASHES);
        let mut fresh = Vec::new();
        let blame = fetcher.delivered(5, request.id, got, &mut fresh);
        assert!(blame == Blame::Nothing || blame == Blame::Unasked, "what was announced was delivered and called a lie");
        digest.word(fresh.iter().filter(|fresh| **fresh).count() as u64);
    }
    fetcher.left(5);
    assert_eq!(fetcher.waiting(), 0);
}

pub fn peer_transactions(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let Some((kind, data)) = input.split_first() else { return 0 };
    match kind % 6 {
        0 => {
            if let Ok(mut heard) = message::decode_new_pooled_transaction_hashes(data) {
                if let Some((types, sizes, hashes)) = told_of(&mut heard, &mut digest) {
                    let mut again = Vec::new();
                    message::encode_new_pooled_transaction_hashes(&types, &sizes, &hashes, &mut again).expect("what was read can be written");
                    assert!(message::decode_new_pooled_transaction_hashes(&again).is_ok());
                    let got: Vec<Told> = (0..hashes.len()).map(|at| Told { hash: hashes[at], kind: types[at], size: sizes[at].min(u32::MAX as u64) as u32 }).collect();
                    fetched(&got, &mut digest);
                }
            }
        }
        1 => {
            if let Ok((mut heard, mask)) = message::decode_new_pooled_transaction_hashes72(data) {
                if let Some((types, sizes, hashes)) = told_of(&mut heard, &mut digest) {
                    let mut again = Vec::new();
                    message::encode_new_pooled_transaction_hashes72(&types, &sizes, &hashes, mask, &mut again).expect("what was read can be written");
                    let (_, read) = message::decode_new_pooled_transaction_hashes72(&again).expect("our own announcement");
                    assert_eq!(read, mask);
                }
            }
        }
        2 | 3 => {
            let decoded = if kind % 6 == 2 { message::decode_transactions(data).map(|cursor| (0, cursor)) } else { message::decode_pooled_transactions(data) };
            if let Ok((id, mut cursor)) = decoded {
                digest.word(id);
                let mut envelopes = Vec::new();
                while let Some(Ok(envelope)) = cursor.next() {
                    if let Some((hash, kind)) = message::transaction_hash(envelope) {
                        assert!(kind < 0x80);
                        digest.bytes(&hash);
                    }
                    envelopes.push(envelope);
                }
                let mut again = Vec::new();
                message::encode_transactions(&envelopes, &mut again);
                let mut read = message::decode_transactions(&again).expect("our own transactions");
                for envelope in envelopes.iter() {
                    assert!(read.next() == Some(Ok(*envelope)));
                }
            }
        }
        4 => {
            if let Ok(mut reply) = message::decode_cells(data) {
                let (mut hashes, mut groups) = (Vec::new(), Vec::new());
                while let (Some(Ok(hash)), Some(Ok(group))) = (reply.hashes.next(), reply.groups.next()) {
                    let mut cells = Vec::new();
                    let Ok(count) = message::cells_in(group, &mut cells) else { return digest.finish() };
                    assert!(cells.len() == count * message::CELL_BYTES && cells.len() <= data.len());
                    hashes.push(hash);
                    groups.push(cells);
                }
                let parts: Vec<&[u8]> = groups.iter().map(|group| group.as_slice()).collect();
                let mut again = Vec::new();
                message::encode_cells(reply.request_id, &hashes, &parts, reply.cells, &mut again).expect("what was read can be written");
                let read = message::decode_cells(&again).expect("our own cells");
                assert!(read.request_id == reply.request_id && read.cells == reply.cells);
                digest.bytes(&again);
            }
        }
        _ => {
            if let Some((hash, kind)) = message::transaction_hash(data) {
                digest.bytes(&hash);
                digest.word(u64::from(kind));
                if kind == 0 || kind != message::BLOB_TRANSACTION {
                    assert!(hash == keccak::keccak256(data));
                }
            }
        }
    }
    digest.finish()
}

pub fn peer_transaction_seeds() -> Vec<Vec<u8>> {
    let hashes = list(&[string(&[7u8; 32]), string(&[9u8; 32])]);
    let sizes = list(&[number(300), number(131_500)]);
    let body = list(&[number(1), number(7), string(&[5u8; 20]), string(&[6u8; 40])]);
    let typed = |kind: u8, body: &[u8]| {
        let mut raw = vec![kind];
        raw.extend_from_slice(body);
        raw
    };
    let blob = typed(3, &list(&[body.clone(), number(1), list(&[string(&[1u8; 64])]), list(&[string(&[2u8; 48])]), list(&[string(&[3u8; 48])])]));
    let one = |selector: u8, body: Vec<u8>| {
        let mut out = vec![selector];
        out.extend_from_slice(&body);
        out
    };
    vec![
        one(0, list(&[string(&[2, 3]), sizes.clone(), hashes.clone()])),
        one(1, list(&[string(&[2, 3]), sizes, hashes.clone(), string(&[0xffu8; 16])])),
        one(2, list(&[body.clone(), string(&typed(2, &body))])),
        one(3, list(&[number(9), list(&[body.clone(), string(&typed(2, &body)), string(&blob)])])),
        one(4, list(&[number(9), list(&[string(&[7u8; 32])]), list(&[list(&[string(&[4u8; 2048])])]), string(&[1u8; 16])])),
        one(5, blob),
        one(5, typed(4, &body)),
        one(5, body),
    ]
}

pub fn tx_fetcher(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let mut fetcher = Fetcher::new(1);
    let mut open: Vec<(Request, u64)> = Vec::new();
    let mut now = 0u64;
    let name = |number: u8| {
        let mut hash = [number; 32];
        hash[0] = 0xa5;
        hash
    };
    let size_of = |number: u8| if number % 16 == 0 { 70_000 } else { 100 + u32::from(number) };
    for step in input.chunks_exact(3) {
        let (peer, argument) = (1 + u64::from(step[1] % 6), step[2]);
        match step[0] % 7 {
            0 | 1 => {
                let items: Vec<Told> = (0..1 + argument % 8).map(|at| argument.wrapping_mul(31).wrapping_add(at * 17)).map(|number| Told { hash: name(number), kind: 2, size: size_of(number) }).collect();
                assert!(fetcher.told(peer, &items) <= items.len());
            }
            2 => {
                if let Some(at) = open.iter().position(|(request, _)| request.peer == peer) {
                    let (request, _) = open.remove(at);
                    let got: Vec<Told> = request.hashes.iter().enumerate().filter(|(at, _)| argument >> (at % 8) & 1 == 1).map(|(_, hash)| Told { hash: *hash, kind: 2, size: size_of(hash[1]) }).collect();
                    let mut fresh = Vec::new();
                    assert_eq!(fetcher.delivered(peer, request.id, &got, &mut fresh), Blame::Nothing);
                    digest.word(fresh.iter().filter(|fresh| **fresh).count() as u64);
                }
            }
            3 => {
                fetcher.left(peer);
                open.retain(|(request, _)| request.peer != peer);
            }
            4 => now += u64::from(argument) * 100,
            5 => fetcher.arrived(&name(argument)),
            _ => {
                if let Some(at) = open.iter().position(|(request, _)| request.peer == peer) {
                    let (request, _) = open.remove(at);
                    fetcher.failed(peer, request.id);
                }
            }
        }
        open.retain(|(_, sent)| now - *sent < WAIT_MS);
        let (mut requests, mut blamed) = (Vec::new(), Vec::new());
        fetcher.plan(now, &mut requests, &mut blamed);
        for request in requests {
            let bytes: u64 = request.hashes.iter().map(|hash| u64::from(size_of(hash[1]))).sum();
            assert!(!request.hashes.is_empty() && request.hashes.len() <= MOST_HASHES);
            assert!(bytes <= MOST_BYTES || request.hashes.len() == 1, "a request for {} announced bytes", bytes);
            assert!(!open.iter().any(|(other, _)| other.peer == request.peer), "two requests to one peer");
            digest.word(request.id);
            open.push((request, now));
        }
        let mut seen: Vec<[u8; 32]> = open.iter().flat_map(|(request, _)| request.hashes.iter().copied()).collect();
        let all = seen.len();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(all, seen.len(), "a hash is asked of two peers at once");
        assert!(fetcher.flying() <= all && fetcher.waiting() <= MOST_WAITING && fetcher.waiting() <= 256);
        for peer in 1..=6 {
            assert!(fetcher.queued(peer) <= MOST_PER_PEER);
        }
    }
    for peer in 1..=6 {
        fetcher.left(peer);
    }
    assert_eq!((fetcher.waiting(), fetcher.flying()), (0, 0), "hashes are remembered when nobody is left to give them");
    digest.word(fetcher.counts.asked);
    digest.finish()
}

pub fn tx_fetcher_seeds() -> Vec<Vec<u8>> {
    vec![vec![0, 0, 9, 0, 1, 9, 4, 0, 60, 2, 1, 255, 0, 2, 16, 3, 0, 0, 2, 2, 1, 5, 0, 16], vec![1, 3, 200, 6, 3, 0, 4, 0, 10, 1, 4, 200, 4, 0, 50, 2, 4, 3]]
}

fn backlog_of(argument: u8) -> Backlog {
    let own = usize::from(argument >> 4) << 19;
    Backlog { own, all: own + (usize::from(argument & 15) << 20) }
}

fn may_answer(limits: &Limits, held: &[Vec<u64>], seat: usize, backlog: Backlog) -> bool {
    let open: usize = held.iter().map(|tickets| tickets.len()).sum();
    let owes_nothing = held[seat].is_empty() && backlog.own == 0;
    let most = if owes_nothing { limits.all_backlogs } else { limits.all_backlogs / 2 };
    backlog.own <= limits.backlog && backlog.all + (open + 1) * limits.answer <= most
}

pub fn peer_desk(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let mut limits = Limits::of(1, 1);
    limits.inflight = 3;
    limits.queued = 7;
    limits.refusals = 6;
    limits.held = 2;
    limits.held_bytes = 400;
    limits.answer = 1 << 20;
    limits.all_backlogs = 18 << 20;
    let mut desk = Desk::new(limits, 0);
    let mut seats: Vec<Seat> = (0..4).map(|_| Seat::new(&limits, 0)).collect();
    let mut held: Vec<Vec<u64>> = vec![Vec::new(); 4];
    let mut parked: Vec<Vec<(u64, usize)>> = vec![Vec::new(); 4];
    let (mut now, mut last, mut floods, mut marks) = (0u64, 0u64, 0u64, 0u64);
    for step in input.chunks_exact(3) {
        let (seat, argument) = (step[1] as usize % 4, step[2]);
        let waiting_before: usize = parked.iter().map(|marks| marks.len()).sum();
        match step[0] % 7 {
            0 | 1 => {
                let kind = argument as usize % serve::KINDS;
                let size = if argument == 255 { limits.request_bytes + 1 } else { usize::from(argument) };
                let backlog = backlog_of(argument);
                let resting: usize = parked[seat].iter().map(|kept| kept.1).sum();
                match desk.admit(&mut seats[seat], kind, size, backlog, waiting_before == 0, now) {
                    Verdict::Take(ticket) => {
                        assert!(may_answer(&limits, &held, seat, backlog));
                        assert!(ticket > last, "a ticket was given twice");
                        assert!(parked[seat].is_empty(), "a request passed the ones that wait");
                        assert!(size <= limits.request_bytes);
                        last = ticket;
                        held[seat].push(ticket);
                    }
                    Verdict::Hold => {
                        assert!(size <= limits.request_bytes && parked[seat].len() < limits.held && resting + size <= limits.held_bytes);
                        marks += 1;
                        let code = if kind < 5 { [message::GET_BLOCK_HEADERS, message::GET_BLOCK_BODIES, message::GET_RECEIPTS, message::GET_BLOCK_ACCESS_LISTS, message::GET_CELLS][kind] } else { message::GET_BLOCK_HEADERS };
                        desk.hold(&mut seats[seat], serve::Ask { peer: seat as u64, ticket: 0, snap: false, code: code, version: marks, data: vec![0; size] });
                        parked[seat].push((marks, size));
                    }
                    Verdict::Refuse => assert!(size > limits.request_bytes || parked[seat].len() == limits.held || resting + size > limits.held_bytes),
                    Verdict::Flood => floods += 1,
                }
            }
            2 => {
                let known = held[seat].first().copied();
                let ticket = if argument & 1 == 0 { known.unwrap_or(last + 1) } else { last + 1 + u64::from(argument) };
                let settled = desk.settle(&mut seats[seat], ticket, usize::from(argument) * 9_000, Cost { reads: u64::from(argument), micros: u64::from(argument) * 500 });
                assert_eq!(settled, known == Some(ticket));
                if settled {
                    held[seat].remove(0);
                }
            }
            3 => {
                desk.leave(&seats[seat]);
                seats[seat] = Seat::new(&limits, now);
                held[seat].clear();
                parked[seat].clear();
            }
            4 => now += u64::from(argument) * 40,
            5 => {
                let backlog = backlog_of(argument);
                if let Some(ask) = desk.release(&mut seats[seat], backlog, waiting_before == parked[seat].len(), now) {
                    assert!(may_answer(&limits, &held, seat, backlog));
                    assert!(ask.ticket > last, "a ticket was given twice");
                    assert_eq!(Some((ask.version, ask.data.len())), parked[seat].first().copied(), "requests that wait leave in the order they came");
                    last = ask.ticket;
                    held[seat].push(ask.ticket);
                    parked[seat].remove(0);
                }
            }
            _ => digest.word(u64::from(desk.hears(&mut seats[seat], usize::from(argument) * 100, now))),
        }
        let waiting: usize = held.iter().map(|tickets| tickets.len()).sum();
        let resting: usize = parked.iter().map(|marks| marks.len()).sum();
        assert_eq!(desk.waiting(), waiting);
        assert_eq!(desk.served.held, resting as u64);
        assert!(waiting <= limits.queued && held.iter().all(|tickets| tickets.len() <= limits.inflight as usize));
        assert_eq!(desk.served.floods, floods);
    }
    digest.word(desk.served.refused);
    digest.word(last);
    digest.finish()
}

pub fn peer_desk_seeds() -> Vec<Vec<u8>> {
    vec![vec![0, 0, 1, 0, 0, 2, 0, 0, 3, 0, 0, 4, 2, 0, 0, 4, 0, 200, 0, 1, 0, 3, 0, 0, 5, 1, 9], vec![1, 2, 255, 1, 2, 0, 2, 2, 1, 2, 2, 0, 4, 0, 255, 0, 2, 7]]
}

pub fn packed_frames(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let Some((kind, data)) = input.split_first() else { return 0 };
    if kind & 1 == 0 {
        let mut packed = Vec::new();
        serve::pack_literal(data, &mut packed);
        assert!(packed.len() <= data.len() + 8 + 4 * (data.len() / 65_536 + 1));
        let mut back = Vec::new();
        snappy::decompress(&packed, data.len().max(1), &mut back).expect("our own packing");
        assert!(back == data);
        digest.bytes(&packed);
    } else {
        let mut back = Vec::new();
        let most = data.len() * rlpx::p2p::MOST_GROWTH;
        if snappy::decompress(data, most, &mut back).is_ok() {
            assert!(back.len() <= most, "{} bytes out of {}", back.len(), data.len());
            digest.bytes(&back);
        }
    }
    digest.finish()
}

pub fn packed_seeds() -> Vec<Vec<u8>> {
    vec![vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9], vec![1, 0xff, 0xff, 0xff, 0x0f, 0x00], vec![1, 5, 0x10, b'a', b'b', b'c', b'd', b'e'], vec![0]]
}
