use crate::tail::{check_body, check_receipts, roots_of, Block, Dropped, Fault, Stats, Tail};
use ethwire::message as wire;

const FAIR: u8 = 0;
const SHORT: u8 = 1;
const SKIP: u8 = 2;
const SILENT: u8 = 3;
const PIECES: u8 = 4;
const LIE_HEADER: u8 = 10;
const LIE_TX: u8 = 11;
const LIE_WITHDRAWAL: u8 = 12;
const LIE_OMMERS: u8 = 13;
const LIE_ORDER: u8 = 14;
const LIE_JUNK: u8 = 15;
const LIE_GAS: u8 = 16;
const LIE_LOG: u8 = 17;
const LIE_STATUS: u8 = 18;
const LIE_KIND: u8 = 19;
const LIE_PIECE: u8 = 20;

struct Dice(u64);

impl Dice {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    fn bytes(&mut self, count: usize) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::with_capacity(count);
        while out.len() < count {
            out.push(self.next() as u8);
        }
        out
    }
}

#[derive(Clone)]
struct Log {
    address: Vec<u8>,
    topics: Vec<Vec<u8>>,
    data: Vec<u8>,
}

#[derive(Clone)]
struct Receipt {
    kind: u8,
    status: u64,
    gas: u64,
    logs: Vec<Log>,
}

#[derive(Clone)]
struct Withdrawal {
    index: u64,
    validator: u64,
    address: Vec<u8>,
    amount: u64,
}

#[derive(Clone)]
struct Model {
    transactions: Vec<Vec<u8>>,
    withdrawals: Option<Vec<Withdrawal>>,
    receipts: Vec<Receipt>,
    ommers: Vec<u8>,
}

struct Made {
    number: u64,
    hash: [u8; 32],
    parent: [u8; 32],
    header: Vec<u8>,
    model: Model,
}

fn list(payload: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    rlp::encode_list_header(&mut out, payload.len());
    out.extend_from_slice(payload);
    out
}

fn logs_of(receipt: &Receipt) -> Vec<u8> {
    let mut payload: Vec<u8> = Vec::new();
    for log in receipt.logs.iter() {
        let mut fields: Vec<u8> = Vec::new();
        rlp::encode_bytes(&mut fields, log.address.as_slice());
        let mut topics: Vec<u8> = Vec::new();
        for topic in log.topics.iter() {
            rlp::encode_bytes(&mut topics, topic.as_slice());
        }
        fields.extend_from_slice(list(topics.as_slice()).as_slice());
        rlp::encode_bytes(&mut fields, log.data.as_slice());
        payload.extend_from_slice(list(fields.as_slice()).as_slice());
    }
    list(payload.as_slice())
}

fn wire_receipt(receipt: &Receipt) -> Vec<u8> {
    let mut fields: Vec<u8> = Vec::new();
    rlp::encode_u64(&mut fields, receipt.kind as u64);
    rlp::encode_u64(&mut fields, receipt.status);
    rlp::encode_u64(&mut fields, receipt.gas);
    fields.extend_from_slice(logs_of(receipt).as_slice());
    list(fields.as_slice())
}

fn wire_receipts(receipts: &[Receipt]) -> Vec<u8> {
    let mut payload: Vec<u8> = Vec::new();
    for receipt in receipts.iter() {
        payload.extend_from_slice(wire_receipt(receipt).as_slice());
    }
    list(payload.as_slice())
}

fn receipts_root(receipts: &[Receipt]) -> [u8; 32] {
    let mut encoded: Vec<Vec<u8>> = Vec::new();
    for receipt in receipts.iter() {
        let mut members: Vec<&[u8]> = Vec::new();
        for log in receipt.logs.iter() {
            members.push(log.address.as_slice());
            for topic in log.topics.iter() {
                members.push(topic.as_slice());
            }
        }
        let mut bloom = [0u8; 256];
        types::bloom_add_many(&mut bloom, members.as_slice());
        let mut fields: Vec<u8> = Vec::new();
        rlp::encode_u64(&mut fields, receipt.status);
        rlp::encode_u64(&mut fields, receipt.gas);
        rlp::encode_bytes(&mut fields, &bloom);
        fields.extend_from_slice(logs_of(receipt).as_slice());
        let mut whole: Vec<u8> = Vec::new();
        if receipt.kind != 0 {
            whole.push(receipt.kind);
        }
        whole.extend_from_slice(list(fields.as_slice()).as_slice());
        encoded.push(whole);
    }
    let items: Vec<&[u8]> = encoded.iter().map(|item| item.as_slice()).collect();
    types::ordered_trie_root(items.as_slice())
}

fn withdrawal_of(withdrawal: &Withdrawal) -> Vec<u8> {
    let mut fields: Vec<u8> = Vec::new();
    rlp::encode_u64(&mut fields, withdrawal.index);
    rlp::encode_u64(&mut fields, withdrawal.validator);
    rlp::encode_bytes(&mut fields, withdrawal.address.as_slice());
    rlp::encode_u64(&mut fields, withdrawal.amount);
    list(fields.as_slice())
}

fn body_of(model: &Model) -> Vec<u8> {
    let mut transactions: Vec<u8> = Vec::new();
    for envelope in model.transactions.iter() {
        wire::put_transaction(&mut transactions, envelope.as_slice());
    }
    let mut payload = list(transactions.as_slice());
    payload.extend_from_slice(model.ommers.as_slice());
    match &model.withdrawals {
        Some(withdrawals) => {
            let mut items: Vec<u8> = Vec::new();
            for withdrawal in withdrawals.iter() {
                items.extend_from_slice(withdrawal_of(withdrawal).as_slice());
            }
            payload.extend_from_slice(list(items.as_slice()).as_slice());
        }
        None => {}
    }
    list(payload.as_slice())
}

fn make(dice: &mut Dice, parent: [u8; 32], number: u64) -> Made {
    let old = number % 7 == 0;
    let count = if number % 5 == 0 { 0 } else { 1 + dice.below(6) };
    let mut model = Model { transactions: Vec::new(), withdrawals: None, receipts: Vec::new(), ommers: vec![0xc0] };
    let mut gas: u64 = 0;
    let mut index: u64 = 0;
    while index < count {
        let kind = dice.below(3) as u8;
        let mut fields: Vec<u8> = Vec::new();
        rlp::encode_u64(&mut fields, number * 100 + index);
        let size = 1 + dice.below(90) as usize;
        rlp::encode_bytes(&mut fields, dice.bytes(size).as_slice());
        let mut envelope: Vec<u8> = Vec::new();
        if kind != 0 {
            envelope.push(kind);
        }
        envelope.extend_from_slice(list(fields.as_slice()).as_slice());
        model.transactions.push(envelope);
        gas += 21000 + dice.below(100000);
        let mut logs: Vec<Log> = Vec::new();
        let log_count = 1 + dice.below(2);
        let mut log: u64 = 0;
        while log < log_count {
            let mut topics: Vec<Vec<u8>> = Vec::new();
            let topic_count = 1 + dice.below(3);
            let mut topic: u64 = 0;
            while topic < topic_count {
                topics.push(dice.bytes(32));
                topic += 1;
            }
            let size = dice.below(70) as usize;
            logs.push(Log { address: dice.bytes(20), topics: topics, data: dice.bytes(size) });
            log += 1;
        }
        model.receipts.push(Receipt { kind: kind, status: dice.below(2), gas: gas, logs: logs });
        index += 1;
    }
    if !old {
        let mut withdrawals: Vec<Withdrawal> = Vec::new();
        let many = 1 + dice.below(4);
        let mut at: u64 = 0;
        while at < many {
            withdrawals.push(Withdrawal { index: number * 16 + at, validator: dice.below(1 << 20), address: dice.bytes(20), amount: 1 + dice.below(1 << 30) });
            at += 1;
        }
        model.withdrawals = Some(withdrawals);
    }
    let envelopes: Vec<&[u8]> = model.transactions.iter().map(|item| item.as_slice()).collect();
    let transactions_root = types::ordered_trie_root(envelopes.as_slice());
    let mut fields: Vec<u8> = Vec::new();
    rlp::encode_bytes(&mut fields, &parent);
    rlp::encode_bytes(&mut fields, &keccak::keccak256(&[0xc0]));
    rlp::encode_bytes(&mut fields, dice.bytes(20).as_slice());
    rlp::encode_bytes(&mut fields, dice.bytes(32).as_slice());
    rlp::encode_bytes(&mut fields, &transactions_root);
    rlp::encode_bytes(&mut fields, &receipts_root(model.receipts.as_slice()));
    rlp::encode_bytes(&mut fields, &[0u8; 256]);
    rlp::encode_u64(&mut fields, 0);
    rlp::encode_u64(&mut fields, number);
    rlp::encode_u64(&mut fields, 60_000_000);
    rlp::encode_u64(&mut fields, gas);
    rlp::encode_u64(&mut fields, 1_700_000_000 + number * 12);
    rlp::encode_bytes(&mut fields, b"tail");
    rlp::encode_bytes(&mut fields, dice.bytes(32).as_slice());
    rlp::encode_bytes(&mut fields, &[0u8; 8]);
    rlp::encode_u64(&mut fields, 7);
    match &model.withdrawals {
        Some(withdrawals) => {
            let encoded: Vec<Vec<u8>> = withdrawals.iter().map(withdrawal_of).collect();
            let items: Vec<&[u8]> = encoded.iter().map(|item| item.as_slice()).collect();
            rlp::encode_bytes(&mut fields, &types::ordered_trie_root(items.as_slice()));
            rlp::encode_u64(&mut fields, 0);
            rlp::encode_u64(&mut fields, 0);
            rlp::encode_bytes(&mut fields, dice.bytes(32).as_slice());
            rlp::encode_bytes(&mut fields, dice.bytes(32).as_slice());
            rlp::encode_bytes(&mut fields, dice.bytes(32).as_slice());
            rlp::encode_u64(&mut fields, number + 1000);
        }
        None => {}
    }
    let header = list(fields.as_slice());
    Made { number: number, hash: keccak::keccak256(header.as_slice()), parent: parent, header: header, model: model }
}

fn chain(dice: &mut Dice, world: &mut Vec<Made>, parent: [u8; 32], first: u64, count: u64) -> [u8; 32] {
    let mut parent = parent;
    let mut number = first;
    while number < first + count {
        let made = make(dice, parent, number);
        parent = made.hash;
        world.push(made);
        number += 1;
    }
    parent
}

fn find<'a>(world: &'a [Made], hash: &[u8; 32]) -> Option<&'a Made> {
    world.iter().find(|made| made.hash == *hash)
}

fn hashes_of(mut cursor: wire::HashCursor) -> Vec<[u8; 32]> {
    let mut out: Vec<[u8; 32]> = Vec::new();
    loop {
        match cursor.next() {
            Some(Ok(hash)) => out.push(hash),
            _ => return out,
        }
    }
}

fn thin(kind: u8, items: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut index: usize = 0;
    for item in items.into_iter() {
        let keep = match kind {
            SHORT => index < 5,
            SKIP => index % 3 != 1,
            _ => true,
        };
        if keep {
            out.push(item);
        }
        index += 1;
    }
    out
}

fn serve(world: &[Made], kind: u8, eth: u64, code: u64, payload: &[u8]) -> Option<(u64, Vec<u8>)> {
    if kind == SILENT {
        return None;
    }
    let mut out: Vec<u8> = Vec::new();
    if code == wire::GET_BLOCK_HEADERS {
        let request = wire::decode_get_block_headers(payload).expect("header request");
        assert!(request.reverse && request.skip == 0 && request.limit <= 1024);
        let mut cursor = match request.start {
            wire::BlockId::Hash(hash) => hash,
            wire::BlockId::Number(_) => panic!("asked by number"),
        };
        let limit = if kind == SHORT && request.limit > 40 { 40 } else { request.limit };
        let mut items: Vec<Vec<u8>> = Vec::new();
        while (items.len() as u64) < limit {
            match find(world, &cursor) {
                Some(made) => {
                    items.push(made.header.clone());
                    cursor = made.parent;
                }
                None => break,
            }
        }
        if kind == LIE_HEADER && items.len() > 0 {
            let last = items[0].len() - 1;
            items[0][last] ^= 1;
        }
        let slices: Vec<&[u8]> = items.iter().map(|item| item.as_slice()).collect();
        wire::encode_response(request.request_id, slices.as_slice(), &mut out);
        return Some((wire::BLOCK_HEADERS, out));
    }
    if code == wire::GET_BLOCK_BODIES {
        let request = wire::decode_hash_request(payload).expect("body request");
        let hashes = hashes_of(request.hashes);
        assert!(hashes.len() <= 1024);
        let mut items: Vec<Vec<u8>> = Vec::new();
        for hash in hashes.iter() {
            let made = find(world, hash).expect("asked for a block nobody has");
            let mut model = made.model.clone();
            if kind == LIE_TX && model.transactions.len() > 0 {
                let last = model.transactions[0].len() - 1;
                model.transactions[0][last] ^= 1;
            }
            if kind == LIE_WITHDRAWAL {
                match model.withdrawals.as_mut() {
                    Some(withdrawals) => withdrawals[0].amount += 1,
                    None => {}
                }
            }
            if kind == LIE_OMMERS {
                model.ommers = vec![0xc1, 0xc0];
            }
            if kind == LIE_JUNK {
                let mut junk: Vec<u8> = Vec::new();
                rlp::encode_bytes(&mut junk, b"not a block body");
                items.push(junk);
            } else {
                items.push(body_of(&model));
            }
        }
        if kind == LIE_ORDER {
            items.reverse();
        }
        let items = thin(kind, items);
        let slices: Vec<&[u8]> = items.iter().map(|item| item.as_slice()).collect();
        wire::encode_response(request.request_id, slices.as_slice(), &mut out);
        return Some((wire::BLOCK_BODIES, out));
    }
    assert_eq!(code, wire::GET_RECEIPTS);
    let (id, first, hashes) = if eth >= 70 {
        let request = wire::decode_get_receipts70(payload).expect("receipt request");
        (request.request_id, request.first_receipt as usize, hashes_of(request.hashes))
    } else {
        let request = wire::decode_hash_request(payload).expect("receipt request");
        (request.request_id, 0, hashes_of(request.hashes))
    };
    assert!(hashes.len() <= 1024);
    let mut items: Vec<Vec<u8>> = Vec::new();
    let mut incomplete = false;
    let mut budget: usize = 3;
    let mut position: usize = 0;
    for hash in hashes.iter() {
        let made = find(world, hash).expect("asked for receipts nobody has");
        let mut receipts = made.model.receipts.clone();
        if receipts.len() > 0 {
            if kind == LIE_GAS {
                receipts[0].gas += 1;
            }
            if kind == LIE_LOG {
                receipts[0].logs[0].topics[0][5] ^= 1;
            }
            if kind == LIE_STATUS {
                receipts[0].status ^= 1;
            }
            if kind == LIE_KIND {
                receipts[0].kind = (receipts[0].kind + 1) % 3;
            }
            if kind == LIE_PIECE && position == 0 && first > 0 {
                let last = receipts.len() - 1;
                receipts[last].gas += 1;
            }
        }
        let from = if position == 0 { first } else { 0 };
        assert!(from <= receipts.len());
        let rest = &receipts[from..];
        position += 1;
        if kind == PIECES || kind == LIE_PIECE {
            if rest.len() > budget {
                if budget > 0 {
                    items.push(wire_receipts(&rest[..budget]));
                    incomplete = true;
                }
                break;
            }
            budget -= rest.len();
        }
        items.push(wire_receipts(rest));
    }
    let items = if incomplete { items } else { thin(kind, items) };
    let slices: Vec<&[u8]> = items.iter().map(|item| item.as_slice()).collect();
    if eth >= 70 {
        wire::encode_receipts70(id, incomplete, slices.as_slice(), &mut out);
    } else {
        wire::encode_response(id, slices.as_slice(), &mut out);
    }
    Some((wire::RECEIPTS, out))
}

struct Mock {
    id: u64,
    eth: u64,
    kind: u8,
    delay: u64,
}

struct Parcel {
    due: u64,
    peer: u64,
    code: u64,
    data: Vec<u8>,
}

struct Bench {
    tail: Tail,
    now: u64,
    parcels: Vec<Parcel>,
    blocks: Vec<Block>,
    drops: Vec<Dropped>,
    most: usize,
}

fn bench(count: u64) -> Bench {
    Bench { tail: Tail::new(count, 1 << 40, 1000), now: 1, parcels: Vec::new(), blocks: Vec::new(), drops: Vec::new(), most: 0 }
}

fn turn(bench: &mut Bench, world: &[Made], mocks: &[Mock], until_drop: bool) {
    let mut ticks: u64 = 0;
    while ticks < 20000 {
        ticks += 1;
        bench.tail.poll(bench.now);
        for ask in bench.tail.take_asks().into_iter() {
            let mock = mocks.iter().find(|mock| mock.id == ask.peer).expect("asked a peer nobody added");
            match serve(world, mock.kind, mock.eth, ask.code, ask.payload.as_slice()) {
                Some((code, data)) => bench.parcels.push(Parcel { due: bench.now + mock.delay, peer: mock.id, code: code, data: data }),
                None => {}
            }
        }
        let parcels = core::mem::replace(&mut bench.parcels, Vec::new());
        for parcel in parcels.into_iter() {
            if parcel.due <= bench.now {
                bench.tail.reply(parcel.peer, parcel.code, parcel.data.as_slice());
            } else {
                bench.parcels.push(parcel);
            }
        }
        if bench.tail.held() > bench.most {
            bench.most = bench.tail.held();
        }
        bench.blocks.extend(bench.tail.take_blocks());
        bench.drops.extend(bench.tail.take_drops());
        bench.now += 10;
        if bench.tail.done() || bench.tail.fault().is_some() || (until_drop && bench.drops.len() > 0) {
            return;
        }
    }
}

fn assert_blocks(world: &[Made], blocks: &[Block], first: u64, last: u64) {
    assert_eq!(blocks.len() as u64, last - first + 1);
    let mut seen: Vec<bool> = vec![false; (last - first + 1) as usize];
    for block in blocks.iter() {
        assert!(block.number >= first && block.number <= last);
        assert!(!seen[(block.number - first) as usize]);
        seen[(block.number - first) as usize] = true;
        let made = find(world, &block.hash).expect("a block of no chain");
        assert_eq!(made.number, block.number);
        assert!(block.header == made.header);
        assert!(block.body == body_of(&made.model));
        assert!(block.receipts == wire_receipts(made.model.receipts.as_slice()));
    }
}

#[test]
fn each_lie_about_a_block_is_blamed_on_its_teller_and_the_blocks_still_arrive() {
    let lies: [(u8, u64, Fault); 11] = [
        (LIE_HEADER, 69, Fault::Header),
        (LIE_TX, 69, Fault::Body),
        (LIE_WITHDRAWAL, 70, Fault::Body),
        (LIE_OMMERS, 69, Fault::Body),
        (LIE_ORDER, 71, Fault::Body),
        (LIE_JUNK, 69, Fault::Malformed),
        (LIE_GAS, 69, Fault::Receipts),
        (LIE_LOG, 70, Fault::Receipts),
        (LIE_STATUS, 69, Fault::Receipts),
        (LIE_KIND, 71, Fault::Receipts),
        (LIE_PIECE, 70, Fault::Receipts),
    ];
    for (kind, eth, fault) in lies.iter() {
        let mut dice = Dice(0x5eed_0001 + *kind as u64);
        let mut world: Vec<Made> = Vec::new();
        let top = chain(&mut dice, &mut world, [9u8; 32], 1000, 150);
        let mocks = [Mock { id: 1, eth: *eth, kind: *kind, delay: 10 }, Mock { id: 2, eth: 69, kind: FAIR, delay: 10 }];
        let mut bench = bench(100);
        bench.tail.anchor(1149, top);
        bench.tail.peer_ready(1, *eth);
        turn(&mut bench, world.as_slice(), &mocks, true);
        assert_eq!(bench.drops, vec![Dropped { peer: 1, lied: true, fault: Some(*fault) }], "lie {}", kind);
        assert!(!bench.tail.done());
        bench.tail.peer_ready(2, 69);
        turn(&mut bench, world.as_slice(), &mocks, false);
        assert!(bench.tail.done(), "lie {}", kind);
        assert_eq!(bench.drops.len(), 1);
        assert_eq!(bench.tail.range(), Some((1050, 1149)));
        assert_blocks(world.as_slice(), bench.blocks.as_slice(), 1050, 1149);
        assert_eq!(bench.tail.stats().lies, 1);
    }
}

#[test]
fn peers_of_every_temper_deliver_the_last_blocks_and_a_moved_head_extends_them() {
    let mut dice = Dice(0x7a11_0002);
    let mut world: Vec<Made> = Vec::new();
    let genesis = [3u8; 32];
    chain(&mut dice, &mut world, genesis, 5000, 700);
    let mocks = [
        Mock { id: 1, eth: 69, kind: FAIR, delay: 10 },
        Mock { id: 2, eth: 69, kind: SHORT, delay: 30 },
        Mock { id: 3, eth: 69, kind: SKIP, delay: 20 },
        Mock { id: 4, eth: 69, kind: SILENT, delay: 0 },
        Mock { id: 5, eth: 70, kind: PIECES, delay: 10 },
        Mock { id: 6, eth: 71, kind: FAIR, delay: 50 },
        Mock { id: 7, eth: 69, kind: LIE_TX, delay: 10 },
        Mock { id: 8, eth: 70, kind: LIE_GAS, delay: 10 },
    ];
    let mut bench = bench(500);
    bench.tail.set_batches(16, 12);
    bench.tail.anchor(5599, world[599].hash);
    for mock in mocks.iter() {
        bench.tail.peer_ready(mock.id, mock.eth);
    }
    turn(&mut bench, world.as_slice(), &mocks, false);
    assert!(bench.tail.done());
    assert_eq!(bench.tail.range(), Some((5100, 5599)));
    assert_blocks(world.as_slice(), bench.blocks.as_slice(), 5100, 5599);
    let stats = bench.tail.stats();
    assert_eq!((stats.headers, stats.bodies, stats.receipts), (500, 500, 500));
    assert!(stats.short > 0 && stats.timeouts > 0 && stats.pieces > 0, "{:?}", stats);
    let mut liars: Vec<u64> = bench.drops.iter().filter(|dropped| dropped.lied).map(|dropped| dropped.peer).collect();
    liars.sort();
    assert_eq!(liars, vec![7, 8]);
    assert!(bench.drops.iter().all(|dropped| dropped.lied || dropped.peer == 4));

    bench.tail.anchor(5650, world[650].hash);
    bench.tail.anchor(5699, world[699].hash);
    assert!(!bench.tail.done());
    turn(&mut bench, world.as_slice(), &mocks, false);
    assert!(bench.tail.done());
    assert_eq!(bench.tail.range(), Some((5100, 5699)));
    assert_blocks(world.as_slice(), bench.blocks.as_slice(), 5100, 5699);

    let dropped = bench.drops.len();
    let branch = world[690].hash;
    let side = chain(&mut dice, &mut world, branch, 5691, 30);
    bench.tail.anchor(5720, side);
    turn(&mut bench, world.as_slice(), &mocks, false);
    assert_eq!(bench.tail.fault(), Some(Fault::Fork));
    assert!(!bench.tail.done());
    assert_eq!(bench.drops.len(), dropped);
}

#[test]
fn a_body_and_its_receipts_answer_to_the_roots_of_their_header() {
    let mut dice = Dice(0xb0d1_0003);
    let mut world: Vec<Made> = Vec::new();
    chain(&mut dice, &mut world, [1u8; 32], 2001, 12);
    assert!(roots_of(b"junk").is_err());
    assert!(roots_of(list(&[0x01, 0x02]).as_slice()).is_err());
    let mut shapes = (0u32, 0u32);
    for made in world.iter() {
        let roots = roots_of(made.header.as_slice()).expect("roots");
        let body = body_of(&made.model);
        assert_eq!(check_body(&roots, &rlp::decode_exact(body.as_slice()).expect("body")), Ok(()));
        let mut other = made.model.clone();
        match other.withdrawals.take() {
            Some(_) => shapes.0 += 1,
            None => {
                shapes.1 += 1;
                other.withdrawals = Some(Vec::new());
            }
        }
        let body = body_of(&other);
        assert_eq!(check_body(&roots, &rlp::decode_exact(body.as_slice()).expect("body")), Err(Fault::Body));
        let receipts = wire_receipts(made.model.receipts.as_slice());
        let stored = check_receipts(&roots, &rlp::decode_exact(receipts.as_slice()).expect("receipts"), 69).expect("receipts");
        assert!(stored == receipts);
        let mut fewer = made.model.receipts.clone();
        if fewer.len() > 0 {
            fewer.pop();
        } else {
            fewer.push(Receipt { kind: 0, status: 1, gas: 21000, logs: Vec::new() });
        }
        let receipts = wire_receipts(fewer.as_slice());
        assert_eq!(check_receipts(&roots, &rlp::decode_exact(receipts.as_slice()).expect("receipts"), 70).err(), Some(Fault::Receipts));
    }
    assert!(shapes.0 > 0 && shapes.1 > 0);
}

fn time_with_patience(ms: u64) -> (u64, u64) {
    let mut dice = Dice(0xb0d1_0006);
    let mut world: Vec<Made> = Vec::new();
    chain(&mut dice, &mut world, [6u8; 32], 7000, 300);
    let mocks = [
        Mock { id: 1, eth: 69, kind: FAIR, delay: 900 },
        Mock { id: 2, eth: 70, kind: PIECES, delay: 700 },
        Mock { id: 3, eth: 69, kind: SILENT, delay: 0 },
        Mock { id: 4, eth: 70, kind: PIECES, delay: 20 },
        Mock { id: 5, eth: 69, kind: SHORT, delay: 300 },
        Mock { id: 6, eth: 69, kind: FAIR, delay: 10 },
    ];
    let mut bench = bench(200);
    bench.tail.set_batches(4, 4);
    bench.tail.set_patience(ms);
    for mock in mocks.iter() {
        bench.tail.peer_ready(mock.id, mock.eth);
    }
    for last in [7199, 7239, 7299] {
        bench.tail.anchor(last, world[last as usize - 7000].hash);
        turn(&mut bench, world.as_slice(), &mocks, false);
    }
    assert!(bench.tail.done() && bench.tail.held() == 0);
    assert_blocks(world.as_slice(), bench.blocks.as_slice(), 7000, 7299);
    assert!(bench.drops.iter().all(|dropped| dropped.peer == 3 && !dropped.lied));
    let stats = bench.tail.stats();
    assert_eq!((stats.headers, stats.bodies, stats.receipts), (300, 300, 300));
    (bench.now, stats.requests)
}

#[test]
fn what_a_slow_peer_was_asked_for_is_asked_of_another() {
    let (patient, asked) = time_with_patience(1000);
    let (time, more) = time_with_patience(60);
    assert!(time * 3 < patient && more < 3 * asked, "{} {} {} {}", patient, time, asked, more);
}

fn held_at_most(limit: usize) -> (usize, usize, usize) {
    let mut dice = Dice(0xb0d1_0004);
    let mut world: Vec<Made> = Vec::new();
    chain(&mut dice, &mut world, [3u8; 32], 7000, 400);
    let mocks = [Mock { id: 1, eth: 69, kind: FAIR, delay: 10 }, Mock { id: 2, eth: 70, kind: FAIR, delay: 30 }, Mock { id: 3, eth: 69, kind: SILENT, delay: 0 }, Mock { id: 4, eth: 71, kind: FAIR, delay: 20 }];
    let mut bench = bench(400);
    bench.tail.set_batches(4, 4);
    bench.tail.set_held(limit);
    bench.tail.anchor(7399, world[399].hash);
    for mock in mocks.iter() {
        bench.tail.peer_ready(mock.id, mock.eth);
    }
    turn(&mut bench, world.as_slice(), &mocks, false);
    assert!(bench.tail.done() && bench.tail.held() == 0);
    assert_blocks(world.as_slice(), bench.blocks.as_slice(), 7000, 7399);
    let mut total: usize = 0;
    let mut largest: usize = 0;
    for block in bench.blocks.iter() {
        let size = block.body.len() + block.receipts.len();
        total += size;
        if size > largest {
            largest = size;
        }
    }
    (bench.most, total, largest)
}

#[test]
fn bodies_wait_for_their_receipts_only_up_to_a_limit() {
    let (free, total, largest) = held_at_most(usize::MAX);
    assert!(free * 4 > total, "{} {}", free, total);
    let limit = total / 40;
    let (most, again, _) = held_at_most(limit);
    assert!(again == total);
    assert!(most <= limit + 4 * 4 * largest, "{} {} {}", most, limit, largest);
    assert!(most * 3 < free, "{} {}", most, free);
}

#[test]
fn blocks_kept_from_an_earlier_run_are_extended_and_not_fetched_again() {
    let mut dice = Dice(0xb0d1_0005);
    let mut world: Vec<Made> = Vec::new();
    chain(&mut dice, &mut world, [5u8; 32], 9000, 300);
    let mocks = [Mock { id: 1, eth: 69, kind: FAIR, delay: 10 }, Mock { id: 2, eth: 70, kind: FAIR, delay: 20 }];
    let mut bench = bench(200);
    assert!(!bench.tail.adopt(9100, 9099, world[99].hash));
    assert!(bench.tail.adopt(9000, 9199, world[199].hash));
    assert!(!bench.tail.adopt(9000, 9199, world[199].hash));
    assert!(bench.tail.done());
    assert_eq!(bench.tail.range(), Some((9000, 9199)));
    for mock in mocks.iter() {
        bench.tail.peer_ready(mock.id, mock.eth);
    }
    bench.tail.anchor(9150, world[150].hash);
    assert!(bench.tail.done());
    bench.tail.anchor(9299, world[299].hash);
    assert!(!bench.tail.done());
    turn(&mut bench, world.as_slice(), &mocks, false);
    assert!(bench.tail.done());
    assert_eq!(bench.tail.range(), Some((9000, 9299)));
    assert_blocks(world.as_slice(), bench.blocks.as_slice(), 9200, 9299);
    assert_eq!(bench.tail.stats().headers, 100);

    let mut other = self::bench(200);
    assert!(other.tail.adopt(9000, 9199, world[198].hash));
    for mock in mocks.iter() {
        other.tail.peer_ready(mock.id, mock.eth);
    }
    other.tail.anchor(9299, world[299].hash);
    turn(&mut other, world.as_slice(), &mocks, false);
    assert_eq!(other.tail.fault(), Some(Fault::Fork));
    assert!(other.blocks.is_empty());
}

#[test]
fn receipt_pieces_without_an_end_are_refused_at_a_limit_and_their_sender_is_dropped() {
    let mut dice = Dice(0x5eed_0077);
    let mut world: Vec<Made> = Vec::new();
    let top = chain(&mut dice, &mut world, [9u8; 32], 1000, 20);
    let limit: usize = 1 << 20;
    let mut tail = Tail::new(10, 1 << 40, 1000);
    tail.set_pieces_held(limit);
    tail.anchor(1019, top);
    tail.peer_ready(1, 70);
    let filler = Receipt { kind: 0, status: 1, gas: 21000, logs: vec![Log { address: vec![7u8; 20], topics: Vec::new(), data: vec![0u8; 60_000] }] };
    let piece = wire_receipts(&[filler]);
    let mut now: u64 = 1;
    let mut most: usize = 0;
    let mut pieces: usize = 0;
    let mut drops: Vec<Dropped> = Vec::new();
    let mut rounds: usize = 0;
    while rounds < 400 && drops.is_empty() {
        rounds += 1;
        tail.poll(now);
        now += 10;
        for ask in tail.take_asks().into_iter() {
            if ask.code == wire::GET_RECEIPTS {
                let request = wire::decode_get_receipts70(ask.payload.as_slice()).expect("receipt request");
                let mut out: Vec<u8> = Vec::new();
                wire::encode_receipts70(request.request_id, true, &[piece.as_slice()], &mut out);
                pieces += 1;
                tail.reply(1, wire::RECEIPTS, out.as_slice());
            } else {
                match serve(world.as_slice(), FAIR, 70, ask.code, ask.payload.as_slice()) {
                    Some((code, data)) => tail.reply(1, code, data.as_slice()),
                    None => {}
                }
            }
        }
        if tail.pieces_held() > most {
            most = tail.pieces_held();
        }
        drops.extend(tail.take_drops());
    }
    assert_eq!(drops, vec![Dropped { peer: 1, lied: true, fault: Some(Fault::Receipts) }], "{} pieces taken", pieces);
    assert!(most > limit / 2 && most <= limit, "{} {}", most, limit);
    assert_eq!(tail.pieces_held(), 0);
    assert!(tail.fault().is_none());
}

fn false_start(world: &[Made], payload: &[u8]) -> Option<Vec<u8>> {
    let request = wire::decode_get_receipts70(payload).expect("receipt request");
    if request.first_receipt != 0 {
        return None;
    }
    let hashes = hashes_of(request.hashes);
    let made = find(world, &hashes[0]).expect("asked for receipts nobody has");
    if made.model.receipts.len() < 2 {
        return None;
    }
    let mut first = made.model.receipts[0].clone();
    first.gas += 1;
    let piece = wire_receipts(&[first]);
    let mut out: Vec<u8> = Vec::new();
    wire::encode_receipts70(request.request_id, true, &[piece.as_slice()], &mut out);
    Some(out)
}

fn against_false_starts(owns_up: bool) -> (Vec<Dropped>, Stats) {
    let mut dice = Dice(0x5eed_0088);
    let mut world: Vec<Made> = Vec::new();
    let top = chain(&mut dice, &mut world, [9u8; 32], 1000, 60);
    let mut tail = Tail::new(50, 1 << 40, 1000);
    tail.set_batches(4, 2);
    tail.anchor(1059, top);
    tail.peer_ready(2, 70);
    tail.peer_ready(3, 70);
    tail.peer_ready(4, 70);
    tail.peer_ready(1, 70);
    let mut now: u64 = 1;
    let mut drops: Vec<Dropped> = Vec::new();
    let mut blocks: Vec<Block> = Vec::new();
    let mut rounds: usize = 0;
    while rounds < 20000 && !tail.done() {
        rounds += 1;
        tail.poll(now);
        now += 10;
        for ask in tail.take_asks().into_iter() {
            let payload = ask.payload.as_slice();
            let answer = if ask.peer == 1 && ask.code == wire::GET_RECEIPTS {
                let request = wire::decode_get_receipts70(payload).expect("receipt request");
                if request.first_receipt == 0 {
                    match false_start(world.as_slice(), payload) {
                        Some(out) => Some((wire::RECEIPTS, out)),
                        None => serve(world.as_slice(), PIECES, 70, ask.code, payload),
                    }
                } else if owns_up && tail.stats().mixed > 0 {
                    serve(world.as_slice(), PIECES, 70, ask.code, payload)
                } else {
                    None
                }
            } else {
                serve(world.as_slice(), PIECES, 70, ask.code, payload)
            };
            match answer {
                Some((code, data)) => tail.reply(ask.peer, code, data.as_slice()),
                None => {}
            }
        }
        blocks.extend(tail.take_blocks());
        drops.extend(tail.take_drops());
    }
    assert!(tail.done() && tail.fault().is_none(), "{} rounds", rounds);
    assert_eq!(tail.pieces_held(), 0);
    assert_blocks(world.as_slice(), blocks.as_slice(), 1010, 1059);
    (drops, tail.stats())
}

#[test]
fn a_false_piece_that_another_peer_finished_is_blamed_on_nobody_and_the_block_still_arrives() {
    let (drops, stats) = against_false_starts(false);
    assert_eq!(drops, vec![Dropped { peer: 1, lied: false, fault: None }]);
    assert_eq!(stats.mixed, 1);
    assert_eq!(stats.lies, 0);
}

#[test]
fn after_one_mixed_block_the_next_false_piece_is_its_senders_alone() {
    let (drops, stats) = against_false_starts(true);
    assert_eq!(drops, vec![Dropped { peer: 1, lied: true, fault: Some(Fault::Receipts) }]);
    assert_eq!(stats.mixed, 1);
    assert_eq!(stats.lies, 1);
}

#[test]
fn pieces_of_other_blocks_give_way_to_a_piece_that_fits_and_its_sender_stays() {
    let mut dice = Dice(0x5eed_0099);
    let mut world: Vec<Made> = Vec::new();
    let top = chain(&mut dice, &mut world, [9u8; 32], 1000, 40);
    let base: u64 = 1001;
    let filler = Receipt { kind: 0, status: 1, gas: 21000, logs: vec![Log { address: vec![7u8; 20], topics: Vec::new(), data: vec![0u8; 60_000] }] };
    let hoard = wire_receipts(&[filler]);
    let mut tail = Tail::new(1039 - base + 1, 1 << 40, 1000);
    tail.set_batches(1024, 1);
    tail.set_pieces_held(hoard.len() + 10);
    tail.anchor(1039, top);
    tail.peer_ready(1, 70);
    tail.peer_ready(2, 70);
    let mut now: u64 = 1;
    let mut drops: Vec<Dropped> = Vec::new();
    let mut blocks: Vec<Block> = Vec::new();
    let mut gave_way = false;
    let mut hoarded = false;
    let mut rounds: usize = 0;
    while rounds < 20000 && !tail.done() {
        rounds += 1;
        tail.poll(now);
        now += 10;
        for ask in tail.take_asks().into_iter() {
            let payload = ask.payload.as_slice();
            if ask.code != wire::GET_RECEIPTS {
                match serve(world.as_slice(), FAIR, 70, ask.code, payload) {
                    Some((code, data)) => tail.reply(ask.peer, code, data.as_slice()),
                    None => {}
                }
                continue;
            }
            let request = wire::decode_get_receipts70(payload).expect("receipt request");
            if ask.peer == 1 {
                if !hoarded {
                    assert_eq!(request.first_receipt, 0);
                    let mut out: Vec<u8> = Vec::new();
                    wire::encode_receipts70(request.request_id, true, &[hoard.as_slice()], &mut out);
                    tail.reply(1, wire::RECEIPTS, out.as_slice());
                    assert!(tail.pieces_held() <= hoard.len() && tail.pieces_held() + 4 > hoard.len());
                    hoarded = true;
                }
                continue;
            }
            let hashes = hashes_of(request.hashes);
            let made = find(world.as_slice(), &hashes[0]).expect("asked for receipts nobody has");
            if hoarded && !gave_way && request.first_receipt == 0 && made.model.receipts.len() > 1 {
                let piece = wire_receipts(&made.model.receipts[..1]);
                let mut out: Vec<u8> = Vec::new();
                wire::encode_receipts70(request.request_id, true, &[piece.as_slice()], &mut out);
                tail.reply(2, wire::RECEIPTS, out.as_slice());
                assert!(tail.pieces_held() <= piece.len() && tail.pieces_held() + 4 > piece.len() && piece.len() < 30_000);
                assert!(tail.take_drops().is_empty());
                gave_way = true;
                continue;
            }
            match serve(world.as_slice(), PIECES, 70, ask.code, payload) {
                Some((code, data)) => tail.reply(ask.peer, code, data.as_slice()),
                None => {}
            }
        }
        blocks.extend(tail.take_blocks());
        drops.extend(tail.take_drops());
    }
    assert!(hoarded && gave_way);
    assert!(tail.done() && tail.fault().is_none(), "{} rounds", rounds);
    assert_eq!(drops, vec![Dropped { peer: 1, lied: false, fault: None }]);
    assert_eq!(tail.pieces_held(), 0);
    assert_blocks(world.as_slice(), blocks.as_slice(), base, 1039);
}

#[test]
fn a_block_that_comes_in_too_many_pieces_goes_to_another_peer_and_its_sender_is_slow_not_a_liar() {
    let mut dice = Dice(0x5eed_00aa);
    let mut world: Vec<Made> = Vec::new();
    let top = chain(&mut dice, &mut world, [9u8; 32], 1000, 20);
    let mut tail = Tail::new(10, 1 << 40, 1000);
    tail.set_batches(1024, 1);
    tail.anchor(1019, top);
    tail.peer_ready(1, 70);
    tail.peer_ready(2, 70);
    let drop = Receipt { kind: 0, status: 1, gas: 21000, logs: vec![Log { address: vec![7u8; 20], topics: Vec::new(), data: vec![0u8; 8] }] };
    let piece = wire_receipts(&[drop]);
    let mut now: u64 = 1;
    let mut drops: Vec<Dropped> = Vec::new();
    let mut blocks: Vec<Block> = Vec::new();
    let mut dripped: u32 = 0;
    let mut block: Option<[u8; 32]> = None;
    let mut most: usize = 0;
    let mut rounds: usize = 0;
    while rounds < 20000 && !tail.done() {
        rounds += 1;
        tail.poll(now);
        now += 10;
        for ask in tail.take_asks().into_iter() {
            let payload = ask.payload.as_slice();
            if ask.peer == 1 && ask.code == wire::GET_RECEIPTS && dripped <= crate::tail::PIECES_PER_BLOCK {
                let request = wire::decode_get_receipts70(payload).expect("receipt request");
                let first = hashes_of(request.hashes)[0];
                assert!(block.is_none() || block == Some(first));
                block = Some(first);
                let mut out: Vec<u8> = Vec::new();
                wire::encode_receipts70(request.request_id, true, &[piece.as_slice()], &mut out);
                dripped += 1;
                tail.reply(1, wire::RECEIPTS, out.as_slice());
            } else if ask.peer == 1 || dripped > crate::tail::PIECES_PER_BLOCK {
                if ask.peer == 1 && ask.code == wire::GET_RECEIPTS {
                    let request = wire::decode_get_receipts70(payload).expect("receipt request");
                    assert!(hashes_of(request.hashes).iter().all(|hash| Some(*hash) != block));
                }
                match serve(world.as_slice(), PIECES, 70, ask.code, payload) {
                    Some((code, data)) => tail.reply(ask.peer, code, data.as_slice()),
                    None => {}
                }
            }
        }
        if tail.pieces_held() > most {
            most = tail.pieces_held();
        }
        blocks.extend(tail.take_blocks());
        drops.extend(tail.take_drops());
    }
    assert!(tail.done() && tail.fault().is_none(), "{} rounds, {} pieces", rounds, dripped);
    assert_eq!(dripped, crate::tail::PIECES_PER_BLOCK + 1);
    assert!(tail.stats().timeouts > 0);
    assert!(most <= crate::tail::PIECES_PER_BLOCK as usize * piece.len());
    assert!(drops.iter().all(|dropped| dropped.peer == 1 && !dropped.lied), "{:?}", drops);
    assert_eq!(tail.stats().lies, 0);
    assert_eq!(tail.pieces_held(), 0);
    assert_blocks(world.as_slice(), blocks.as_slice(), 1010, 1019);
}
