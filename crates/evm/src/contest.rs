use std::rc::Rc;
use u256::U256;

use crate::amsterdam::moves_of;
use crate::chosen::choice;
use crate::interpreter::Choice;
use crate::precompile::{IdentityOnly, NoNatives};
use crate::types::{AccountInfo, Address, BlockEnv, Bytecode, Database, Env, Glimpse, Spec, TxEnv, Vision, B256};
use crate::amsterdam_tests::Nobody;
use crate::chosen::watch_tests::traced_apart;
use crate::{InMemoryDb, Journal, Machine, Message, Opening, Unwatched, Watch};

const WORLDS: usize = if cfg!(debug_assertions) { 1000 } else { 4000 };

pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub fn pick(&mut self, bound: usize) -> usize {
        (self.next() as usize) % bound
    }
    pub fn chance(&mut self, num: usize, den: usize) -> bool {
        self.pick(den) < num
    }
}

pub struct StallDb {
    pub inner: InMemoryDb,
    pub stall_pct: u64,
    pub seed: u64,
}

impl StallDb {
    fn mix(&self, address: &Address, slot: Option<&U256>) -> u64 {
        let mut mixed = self.seed;
        for byte in address.iter() {
            mixed = (mixed ^ (*byte as u64)).wrapping_mul(0x100_0000_01b3);
        }
        if let Some(slot) = slot {
            for limb in slot.0.iter() {
                mixed = (mixed ^ *limb).wrapping_mul(0x100_0000_01b3).rotate_left(23);
            }
        }
        (mixed >> 32) % 100
    }
}

impl Database for StallDb {
    fn basic(&mut self, address: &Address) -> Option<AccountInfo> {
        self.inner.basic(address)
    }
    fn code_by_hash(&mut self, code_hash: &B256) -> Rc<Bytecode> {
        self.inner.code_by_hash(code_hash)
    }
    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        self.inner.storage(address, slot)
    }
    fn block_hash(&mut self, number: u64) -> B256 {
        self.inner.block_hash(number)
    }
    fn has_storage(&mut self, address: &Address) -> bool {
        self.inner.has_storage(address)
    }
    fn stalls(&mut self, address: &Address, slot: Option<&U256>) -> bool {
        self.mix(address, slot) < self.stall_pct
    }
    fn landed(&mut self) -> bool {
        false
    }
    fn glimpse_account(&mut self, address: &Address) -> Glimpse {
        Glimpse::Known { info: self.inner.basic(address), balance_unknown: false }
    }
    fn glimpse_slot(&mut self, address: &Address, slot: &U256) -> Option<U256> {
        Some(self.inner.storage(address, slot))
    }
    fn glimpse_code(&mut self, code_hash: &B256) -> Option<Rc<Bytecode>> {
        Some(self.inner.code_by_hash(code_hash))
    }
    fn foreseen(&mut self, _vision: &Vision) {}
}

pub const CALLER: Address = [0x11; 20];
pub const NOBODY: Address = [0xee; 20];
pub const DELEG: Address = [0xd0; 20];

pub fn contract(i: usize) -> Address {
    [0xa0 + (i as u8); 20]
}

#[derive(Clone)]
pub struct Case {
    pub spec: Spec,
    pub codes: Vec<Vec<u8>>,
    pub input: Vec<u8>,
    pub gas: u64,
    pub state_gas: u64,
    pub value: u64,
    pub create: bool,
}

#[derive(PartialEq, Eq, Debug, Clone)]
pub struct Obs {
    pub status: String,
    pub gas_left: u64,
    pub refund: i64,
    pub output: Vec<u8>,
    pub created: Option<Address>,
    pub logs: Vec<(Address, Vec<B256>, Vec<u8>)>,
    pub accounts: Vec<(Address, String, Vec<([u64; 4], [u64; 4])>, bool)>,
    pub destroyed: Vec<Address>,
    pub code: Vec<B256>,
    pub reads_acc: String,
    pub reads_sto: String,
    pub env_reads: u8,
    pub state_gas: (u64, i64),
    pub touches: String,
}

fn build_db(case: &Case) -> InMemoryDb {
    let mut db = InMemoryDb::new();
    db.set_account(&CALLER, U256::from_u64(1_000_000_000_000), 1);
    let mut i = 0usize;
    while i < case.codes.len() {
        let a = contract(i);
        db.set_account(&a, U256::from_u64(1000 + i as u64), 1);
        if !case.create || i > 0 {
            db.set_code(&a, case.codes[i].as_slice());
        }
        db.set_storage(&a, U256::from_u64(1), U256::from_u64(42));
        db.set_storage(&a, U256::from_u64(2), U256::MAX);
        db.set_storage(&a, U256::from_u64(3), U256::from_u64(1));
        i += 1;
    }
    let mut designator = vec![0xef, 0x01, 0x00];
    designator.extend_from_slice(&contract(1));
    db.set_account(&DELEG, U256::from_u64(5), 1);
    db.set_code(&DELEG, designator.as_slice());
    db.set_block_hash(99, [0x99; 32]);
    db.set_block_hash(1, [0x01; 32]);
    db
}

pub fn env() -> Env {
    Env {
        chain_id: 8453,
        block: BlockEnv {
            number: 100,
            coinbase: [0x33; 20],
            timestamp: 1_700_000_000,
            gas_limit: 30_000_000,
            basefee: U256::from_u64(7),
            prevrandao: [0x44; 32],
            blob_basefee: U256::from_u64(3),
            slot_number: 11_111,
        },
        tx: TxEnv { origin: CALLER, gas_price: U256::from_u64(10), blob_hashes: vec![[0xb1; 32], [0xb2; 32]] },
    }
}

pub fn run_case(case: &Case, mode: Choice, stall_pct: u64) -> Obs {
    run_watched(case, mode, stall_pct, &mut Unwatched)
}

pub fn run_watched<W: Watch>(case: &Case, mode: Choice, stall_pct: u64, watch: &mut W) -> Obs {
    let db = StallDb { inner: build_db(case), stall_pct, seed: 0x5eed };
    let env = env();
    let pre = IdentityOnly { warm_low_addresses: 9, warm_p256: false };
    let mut machine = Machine::new(case.spec);
    let mut journal = Journal::new(db);
    let to = if case.create { None } else { Some(contract(0)) };
    let input: &[u8] = if case.create { case.codes[0].as_slice() } else { case.input.as_slice() };
    let msg = Message { caller: CALLER, to, value: U256::from_u64(case.value), input, gas_limit: case.gas };
    choice::set(mode);
    let res = if case.spec.amsterdam {
        journal.record_touches(true);
        let opening = Opening { state_gas: case.state_gas, authorizations: &[] };
        let res = machine.open_watched(&mut journal, &env, &pre, &NoNatives, &msg, &opening, &Nobody, watch);
        journal.bury();
        res
    } else {
        machine.transact_watched(&mut journal, &env, &pre, &NoNatives, &msg, watch)
    };
    choice::set(Choice::Natural);
    let touches = format!("{:?}", journal.take_touches());
    let mut logs = Vec::new();
    for log in journal.logs() {
        logs.push((log.address, log.topics().to_vec(), log.data.clone()));
    }
    let reads = journal.read_set();
    let reads_acc = format!("{:?}", reads.accounts);
    let reads_sto = format!("{:?}", reads.storage);
    let env_reads = journal.env_reads();
    let diff = journal.finalize();
    let mut accounts = Vec::new();
    for a in &diff.accounts {
        let mut storage: Vec<([u64; 4], [u64; 4])> = a.storage.iter().map(|(k, v)| (k.0, v.0)).collect();
        storage.sort();
        accounts.push((a.address, format!("{:?}", a.info), storage, a.storage_wiped));
    }
    accounts.sort();
    let mut destroyed = diff.destroyed.clone();
    destroyed.sort();
    let mut code: Vec<B256> = diff.code.iter().map(|c| c.0).collect();
    code.sort();
    Obs {
        status: format!("{:?}", res.status),
        gas_left: res.gas_left,
        refund: res.gas_refund,
        output: res.output,
        created: res.created_address,
        logs,
        accounts,
        destroyed,
        code,
        reads_acc,
        reads_sto,
        env_reads,
        state_gas: (res.state_gas_left, res.state_gas_used),
        touches,
    }
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn describe(case: &Case) -> String {
    let mut s = format!("fork={:?} gas={} value={} create={} input={}\n", case.spec.fork, case.gas, case.value, case.create, hex(&case.input));
    for (i, c) in case.codes.iter().enumerate() {
        s.push_str(&format!("  code[{}]={}\n", i, hex(c)));
    }
    s
}

pub fn first_diff(a: &Obs, b: &Obs) -> String {
    let mut out = String::new();
    macro_rules! f {
        ($name:ident) => {
            if a.$name != b.$name {
                let x = format!("{:?}", a.$name);
                let y = format!("{:?}", b.$name);
                out.push_str(&format!("  {}:\n    ref={}\n    got={}\n", stringify!($name), &x[..x.len().min(1500)], &y[..y.len().min(1500)]));
            }
        };
    }
    f!(status);
    f!(gas_left);
    f!(refund);
    f!(output);
    f!(created);
    f!(logs);
    f!(accounts);
    f!(destroyed);
    f!(code);
    f!(reads_acc);
    f!(reads_sto);
    f!(env_reads);
    f!(state_gas);
    f!(touches);
    out
}

pub fn check_case(case: &Case, with_stalls: bool) -> Vec<String> {
    let reference = run_case(case, Choice::Plain, 0);
    let mut bad = Vec::new();
    let mut configs: Vec<(&str, Choice, u64)> = vec![("engine", Choice::Engine, 0), ("natural", Choice::Natural, 0)];
    if with_stalls {
        configs.push(("plain+stall", Choice::Plain, 60));
        configs.push(("engine+stall", Choice::Engine, 60));
        configs.push(("natural+stall", Choice::Natural, 100));
    }
    for (name, mode, pct) in configs {
        let got = run_case(case, mode, pct);
        if got != reference {
            bad.push(format!("{}\n{}", name, first_diff(&reference, &got)));
        }
    }
    if let Some(told) = traced_apart(case, &reference) {
        bad.push(format!("traced\n{told}"));
    }
    bad
}

pub struct Gen<'a> {
    pub code: Vec<u8>,
    pub h: usize,
    pub rng: &'a mut Rng,
    fix: Vec<(usize, usize)>,
    labels: Vec<usize>,
    level: u8,
    pub budget: usize,
    depth: usize,
    ncontracts: usize,
    wild: bool,
}

const EDGE64: [u64; 24] = [
    0, 1, 2, 3, 4, 7, 8, 9, 31, 32, 33, 63, 64, 65, 127, 128, 255, 256, 257, 0xffff, 0xffff_ffff, 0x1_0000_0000,
    0x8000_0000_0000_0000, 0xffff_ffff_ffff_ffff,
];

pub fn edge_word(rng: &mut Rng) -> U256 {
    match rng.pick(16) {
        0 => U256::ZERO,
        1 => U256::MAX,
        2 => U256([0, 0, 0, 0x8000_0000_0000_0000]),
        3 => U256([u64::MAX, u64::MAX, u64::MAX, 0x7fff_ffff_ffff_ffff]),
        4 => U256([0, 1, 0, 0]),
        5 => U256([u64::MAX, 0, 0, 0]),
        6 => U256([u64::MAX, u64::MAX, 0, 0]),
        7 => U256([0, 0, 1, 0]),
        8 => U256([u64::MAX, u64::MAX, u64::MAX, 0]),
        9 => U256([0, 0, 0, 1]),
        10 => {
            let mut l = [0u64; 4];
            l[rng.pick(4)] = 1u64 << rng.pick(64);
            U256(l)
        }
        11 => {
            let mut l = [u64::MAX; 4];
            l[rng.pick(4)] ^= 1u64 << rng.pick(64);
            U256(l)
        }
        12 => U256([EDGE64[rng.pick(EDGE64.len())], 0, 0, 0]),
        13 => {
            let mut l = [0u64; 4];
            for x in l.iter_mut() {
                *x = match rng.pick(4) {
                    0 => 0,
                    1 => u64::MAX,
                    2 => EDGE64[rng.pick(EDGE64.len())],
                    _ => rng.next(),
                };
            }
            U256(l)
        }
        14 => U256([rng.next(), rng.next(), rng.next(), rng.next()]),
        _ => U256([rng.next() & 0xff, 0, 0, 0]),
    }
}

impl<'a> Gen<'a> {
    pub fn new(rng: &'a mut Rng, level: u8, budget: usize, ncontracts: usize) -> Gen<'a> {
        Gen { code: Vec::new(), h: 0, rng, fix: Vec::new(), labels: Vec::new(), level, budget, depth: 0, ncontracts, wild: false }
    }

    fn op(&mut self, b: u8) {
        self.code.push(b);
    }

    pub fn push_u64(&mut self, v: u64) {
        if v == 0 && self.level >= 1 && self.rng.chance(1, 2) {
            self.op(0x5f);
            self.h += 1;
            return;
        }
        let mut n = 1usize;
        while n < 8 && (v >> (8 * n)) != 0 {
            n += 1;
        }
        if self.rng.chance(1, 12) {
            n += self.rng.pick(33 - n);
        }
        self.op(0x5f + n as u8);
        let mut k = n;
        while k > 0 {
            k -= 1;
            self.op(if k >= 8 { 0 } else { (v >> (8 * k)) as u8 });
        }
        self.h += 1;
    }

    pub fn push_word(&mut self, v: U256) {
        if v.fits_u64() {
            self.push_u64(v.low_u64());
            return;
        }
        let bytes = v.to_be_bytes();
        let mut skip = 0usize;
        while bytes[skip] == 0 {
            skip += 1;
        }
        if self.rng.chance(1, 10) {
            skip = self.rng.pick(skip + 1);
        }
        self.op(0x5f + (32 - skip) as u8);
        self.code.extend_from_slice(&bytes[skip..]);
        self.h += 1;
    }

    fn push_addr(&mut self) {
        let a: Address = match self.rng.pick(10) {
            0 => {
                self.push_u64(4);
                return;
            }
            1 => NOBODY,
            2 => DELEG,
            3 => CALLER,
            4 => [0x33; 20],
            5 => {
                self.op(0x30);
                self.h += 1;
                return;
            }
            _ => contract(self.rng.pick(self.ncontracts)),
        };
        self.op(0x73);
        self.code.extend_from_slice(&a);
        self.h += 1;
    }

    pub fn operand(&mut self) {
        match self.rng.pick(20) {
            0..=3 if self.h >= 1 => {
                let n = 1 + self.rng.pick(self.h.min(16));
                self.op(0x7f + n as u8);
                self.h += 1;
            }
            4 => {
                self.op(0x58);
                self.h += 1;
            }
            5 => {
                self.op(0x38);
                self.h += 1;
            }
            6 => {
                let v = EDGE64[self.rng.pick(8)];
                self.push_u64(v);
                self.op(0x35);
            }
            7 => {
                let b = [0x30u8, 0x33, 0x34, 0x36, 0x3a, 0x3d, 0x59, 0x32][self.rng.pick(8)];
                self.op(b);
                self.h += 1;
            }
            8..=12 => {
                let v = EDGE64[self.rng.pick(EDGE64.len())];
                self.push_u64(v);
            }
            13 => {
                let v = self.rng.next() >> self.rng.pick(64);
                self.push_u64(v);
            }
            _ => {
                let w = edge_word(self.rng);
                self.push_word(w);
            }
        }
    }

    fn small_off(&mut self) {
        match self.rng.pick(if self.wild { 24 } else { 90 }) {
            0 => {
                let w = edge_word(self.rng);
                self.push_word(w);
            }
            1 => {
                let v = [0xffffu64, 0x1_0000_0000, 0xffff_ffff, 0x1_0000_0001, u64::MAX, u64::MAX - 31, u64::MAX - 32, 0x10000][self.rng.pick(8)];
                self.push_u64(v);
            }
            2 | 3 => {
                let k = self.rng.pick(70) as u64;
                self.push_u64(k);
                self.op(0x59);
                self.h += 1;
                self.op(0x03);
                self.h -= 1;
            }
            4 if self.h >= 1 => {
                let n = 1 + self.rng.pick(self.h.min(16));
                self.op(0x7f + n as u8);
                self.h += 1;
            }
            _ => {
                let v = [0u64, 1, 0x1f, 0x20, 0x21, 0x3f, 0x40, 0x60, 0x80, 0xa0, 0xff, 0x100, 0x11f, 0x200][self.rng.pick(14)];
                self.push_u64(v);
            }
        }
    }

    fn small_len(&mut self) {
        match self.rng.pick(if self.wild { 20 } else { 120 }) {
            0 => {
                let w = edge_word(self.rng);
                self.push_word(w);
            }
            1 => {
                let v = [0xffffu64, 0x1_0000_0000, u64::MAX, 0x2000][self.rng.pick(4)];
                self.push_u64(v);
            }
            _ => {
                let v = [0u64, 0, 1, 2, 0x1f, 0x20, 0x21, 0x40, 0x41, 0x60, 0x100][self.rng.pick(11)];
                self.push_u64(v);
            }
        }
    }

    fn new_label(&mut self) -> usize {
        self.labels.push(usize::MAX);
        self.labels.len() - 1
    }

    fn push_label(&mut self, l: usize) {
        self.op(0x61);
        self.fix.push((self.code.len(), l));
        self.op(0);
        self.op(0);
        self.h += 1;
    }

    fn place(&mut self, l: usize) {
        self.labels[l] = self.code.len();
        self.op(0x5b);
    }

    fn consume(&mut self) {
        if self.h == 0 {
            return;
        }
        match self.rng.pick(10) {
            0..=3 => {
                let v = [0u64, 0x20, 0x40, 0x60, 0x80][self.rng.pick(5)];
                self.push_u64(v);
                self.op(0x52);
                self.h -= 2;
            }
            4 => {
                let v = self.rng.pick(6) as u64;
                self.push_u64(v);
                self.op(0x55);
                self.h -= 2;
            }
            5 | 6 => {
                self.op(0x50);
                self.h -= 1;
            }
            7 if self.h >= 2 => {
                let n = 1 + self.rng.pick((self.h - 1).min(16));
                self.op(0x8f + n as u8);
                self.op(0x50);
                self.h -= 1;
            }
            _ => {}
        }
    }

    fn trim(&mut self) {
        if self.h > 14 || (self.h > 4 && self.rng.chance(1, 6)) {
            let n = 1 + self.rng.pick(self.h.min(6));
            let mut k = 0;
            while k < n {
                self.op(0x50);
                k += 1;
            }
            self.h -= n;
        }
    }

    pub fn arith(&mut self) {
        let kind = self.rng.pick(100);
        if kind < 62 {
            const OPS: [u8; 22] = [
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x0a, 0x0b, 0x10, 0x11, 0x12, 0x13, 0x14, 0x16, 0x17, 0x18, 0x1a,
                0x1b, 0x1c, 0x1d, 0x03,
            ];
            let op = OPS[self.rng.pick(OPS.len())];
            self.operand();
            match self.rng.pick(6) {
                0 | 1 => {
                    let v = EDGE64[self.rng.pick(EDGE64.len())];
                    self.push_u64(v);
                }
                2 => {
                    let v = self.rng.next() >> self.rng.pick(64);
                    self.push_u64(v);
                }
                _ => self.operand(),
            }
            if self.rng.chance(1, 3) {
                self.op(0x90);
                if self.rng.chance(1, 8) {
                    self.op(0x90);
                }
            }
            self.op(op);
            self.h -= 1;
        } else if kind < 72 {
            self.operand();
            let op = [0x15u8, 0x19, 0x1e, 0x15][self.rng.pick(4)];
            if op == 0x1e && self.level < 3 && !self.rng.chance(1, 10) {
                self.op(0x15);
            } else {
                self.op(op);
            }
        } else if kind < 78 {
            self.operand();
            self.operand();
            self.operand();
            let b = if self.rng.chance(1, 2) { 0x08 } else { 0x09 };
            self.op(b);
            self.h -= 2;
        } else if kind < 90 && self.h >= 1 {
            let n = 1 + self.rng.pick(self.h.min(16));
            if self.rng.chance(1, 3) {
                let v = EDGE64[self.rng.pick(EDGE64.len())];
                self.push_u64(v);
                let n2 = 1 + self.rng.pick(self.h.min(16));
                self.op(0x7f + n2 as u8);
                self.op(0x01);
            } else {
                let op = [0x01u8, 0x02, 0x03, 0x16, 0x17, 0x18, 0x04, 0x10][self.rng.pick(8)];
                self.op(0x7f + n as u8);
                self.op(op);
            }
        } else {
            match self.rng.pick(5) {
                0 => {
                    self.operand();
                    self.op(0x50);
                    self.h -= 1;
                    self.operand();
                }
                1 if self.h >= 1 => {
                    self.op(0x80);
                    self.op(0x50);
                    self.operand();
                }
                2 if self.h >= 2 => {
                    self.op(0x90);
                    self.op(0x90);
                    self.operand();
                }
                _ => {
                    let a = self.rng.next() >> (32 + self.rng.pick(32));
                    let b = self.rng.next() >> (32 + self.rng.pick(32));
                    self.push_u64(a);
                    self.push_u64(b);
                    self.op(0x01);
                    self.h -= 1;
                }
            }
        }
    }

    pub fn memory(&mut self) {
        match self.rng.pick(16) {
            0..=3 => {
                self.operand();
                self.small_off();
                self.op(0x52);
                self.h -= 2;
            }
            4 | 5 => {
                self.small_off();
                self.op(0x51);
            }
            6 => {
                self.operand();
                self.small_off();
                self.op(0x53);
                self.h -= 2;
            }
            7 => {
                self.small_len();
                self.small_off();
                self.op(0x20);
                self.h -= 1;
            }
            8 if self.level >= 2 || self.rng.chance(1, 10) => {
                self.small_len();
                self.small_off();
                self.small_off();
                self.op(0x5e);
                self.h -= 3;
            }
            9 => {
                self.small_len();
                self.small_off();
                self.small_off();
                let b = if self.wild { [0x37u8, 0x39, 0x3e][self.rng.pick(3)] } else { [0x37u8, 0x39][self.rng.pick(2)] };
                self.op(b);
                self.h -= 3;
            }
            10 => {
                self.small_len();
                self.small_off();
                self.small_off();
                self.push_addr();
                self.op(0x3c);
                self.h -= 4;
            }
            11 if self.h >= 1 => {
                let n = 1 + self.rng.pick(self.h.min(16));
                match self.rng.pick(3) {
                    0 => {
                        self.op(0x7f + n as u8);
                        self.op(0x51);
                        self.h += 1;
                    }
                    1 => {
                        self.op(0x7f + n as u8);
                        self.op(0x52);
                        self.h -= 1;
                    }
                    _ => {
                        let v = [0u64, 0x20, 0x40, 0x1000, 0x1_0000_0000, u64::MAX][self.rng.pick(6)];
                        self.push_u64(v);
                        self.op(0x80);
                        self.op(0x51);
                        self.h += 1;
                    }
                }
            }
            _ => {
                self.op(0x59);
                self.h += 1;
            }
        }
    }

    fn envop(&mut self) {
        match self.rng.pick(12) {
            0 | 1 => {
                self.push_addr();
                let b = [0x31u8, 0x3b, 0x3f][self.rng.pick(3)];
                self.op(b);
            }
            2 => {
                let v = [99u64, 100, 101, 1, 0, 1000][self.rng.pick(6)];
                self.push_u64(v);
                self.op(0x40);
            }
            3 => {
                let v = self.rng.pick(4) as u64;
                self.push_u64(v);
                let b = if self.level >= 2 || self.rng.chance(1, 8) { 0x49 } else { 0x15 };
                self.op(b);
            }
            4 => {
                self.op(0x5a);
                self.h += 1;
            }
            5 => {
                let ok = self.level >= 2 || self.rng.chance(1, 8);
                self.op(if ok { 0x4a } else { 0x48 });
                self.h += 1;
            }
            _ => {
                let b = [0x30u8, 0x32, 0x33, 0x34, 0x36, 0x38, 0x3a, 0x3d, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x58, 0x59][self.rng.pick(18)];
                self.op(b);
                self.h += 1;
            }
        }
    }

    fn storage(&mut self) {
        let key = |g: &mut Gen| {
            if g.rng.chance(1, 8) {
                g.operand();
            } else {
                let v = g.rng.pick(7) as u64;
                g.push_u64(v);
            }
        };
        let transient = (self.level >= 2 || self.rng.chance(1, 10)) && self.rng.chance(1, 4);
        match self.rng.pick(3) {
            0 => {
                key(self);
                self.op(if transient { 0x5c } else { 0x54 });
            }
            _ => {
                if self.rng.chance(1, 2) {
                    let v = [0u64, 0, 1, 42, 7][self.rng.pick(5)];
                    self.push_u64(v);
                } else {
                    self.operand();
                }
                key(self);
                self.op(if transient { 0x5d } else { 0x55 });
                self.h -= 2;
            }
        }
    }

    fn log(&mut self) {
        let n = self.rng.pick(5);
        let mut k = 0;
        while k < n {
            self.operand();
            k += 1;
        }
        self.small_len();
        self.small_off();
        self.op(0xa0 + n as u8);
        self.h -= n + 2;
    }

    fn call(&mut self) {
        let kind = [0xf1u8, 0xf1, 0xf2, 0xf4, 0xfa, 0xfa][self.rng.pick(6)];
        self.small_len();
        self.small_off();
        self.small_len();
        self.small_off();
        if kind == 0xf1 || kind == 0xf2 {
            let v = if self.rng.chance(1, 4) { 1 + self.rng.pick(3) as u64 } else { 0 };
            self.push_u64(v);
        }
        self.push_addr();
        match self.rng.pick(6) {
            0 | 1 | 2 => {
                self.op(0x5a);
                self.h += 1;
            }
            3 => {
                let v = [0u64, 100, 700, 2300, 5000, 30000][self.rng.pick(6)];
                self.push_u64(v);
            }
            4 => self.push_word(U256::MAX),
            _ => self.operand(),
        }
        self.op(kind);
        self.h -= if kind == 0xf1 || kind == 0xf2 { 6 } else { 5 };
        if self.rng.chance(1, 3) {
            self.op(0x3d);
            self.h += 1;
            self.consume();
        }
        if self.rng.chance(1, 4) {
            if self.wild {
                let l = [0u64, 1, 0x20, 0x21, 0x40][self.rng.pick(5)];
                self.push_u64(l);
            } else {
                self.op(0x3d);
                self.h += 1;
            }
            let s = [0u64, 0, 1, 0x20][self.rng.pick(4)];
            self.push_u64(s);
            self.small_off();
            self.op(0x3e);
            self.h -= 3;
        }
    }

    fn create(&mut self) {
        const INITS: [&[u8]; 8] = [
            &[0x00],
            &[0x60, 0x2a, 0x60, 0x00, 0x53, 0x60, 0x01, 0x60, 0x00, 0xf3],
            &[0xfe],
            &[0x60, 0x00, 0x60, 0x00, 0xfd],
            &[0x60, 0x01, 0x60, 0x01, 0x55, 0x00],
            &[0x60, 0xef, 0x60, 0x00, 0x53, 0x60, 0x01, 0x60, 0x00, 0xf3],
            &[0x60, 0x5b, 0x60, 0x00, 0x53, 0x60, 0x00, 0x51, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3],
            &[0x30, 0x31, 0x60, 0x00, 0x52, 0x33, 0xff],
        ];
        let init = INITS[self.rng.pick(INITS.len())];
        let mut word = [0u8; 32];
        word[..init.len()].copy_from_slice(init);
        self.op(0x7f);
        self.code.extend_from_slice(&word);
        self.h += 1;
        self.push_u64(0);
        self.op(0x52);
        self.h -= 2;
        let two = self.rng.chance(1, 2);
        if two {
            let s = self.rng.pick(3) as u64;
            self.push_u64(s);
        }
        let len = if self.rng.chance(1, 10) { self.rng.pick(40) } else { init.len() };
        self.push_u64(len as u64);
        self.push_u64(0);
        let v = if self.rng.chance(1, 4) { 1 } else { 0 };
        self.push_u64(v);
        self.op(if two { 0xf5 } else { 0xf0 });
        self.h -= if two { 3 } else { 2 };
    }

    fn cond(&mut self) -> usize {
        let l = self.new_label();
        match self.rng.pick(10) {
            0 | 1 => {
                self.operand();
                if self.rng.chance(1, 2) {
                    self.op(0x15);
                }
                self.push_label(l);
                self.op(0x57);
                self.h -= 2;
            }
            2..=5 => {
                self.operand();
                if self.rng.chance(1, 2) {
                    let v = EDGE64[self.rng.pick(EDGE64.len())];
                    self.push_u64(v);
                } else {
                    self.operand();
                }
                if self.rng.chance(1, 4) {
                    self.op(0x90);
                }
                let b = 0x10 + self.rng.pick(5) as u8;
                self.op(b);
                if self.rng.chance(1, 2) {
                    self.op(0x15);
                }
                self.push_label(l);
                self.op(0x57);
                self.h -= 3;
            }
            6..=8 if self.h >= 1 => {
                let n = 1 + self.rng.pick(self.h.min(16));
                self.op(0x7f + n as u8);
                if self.rng.chance(1, 2) {
                    self.op(0x15);
                }
                self.push_label(l);
                self.h -= 1;
                self.op(0x57);
            }
            _ => {
                self.operand();
                self.push_label(l);
                self.push_u64(0);
                self.op(0x01);
                self.h -= 1;
                self.op(0x57);
                self.h -= 2;
            }
        }
        l
    }

    fn terminator(&mut self) {
        match self.rng.pick(12) {
            0 | 1 => self.op(0x00),
            2..=5 => {
                self.small_len();
                self.small_off();
                self.op(0xf3);
                self.h -= 2;
            }
            6 | 7 => {
                self.small_len();
                self.small_off();
                self.op(0xfd);
                self.h -= 2;
            }
            8 => self.op(0xfe),
            9 => {
                self.push_addr();
                self.op(0xff);
                self.h -= 1;
            }
            10 => {
                match self.rng.pick(3) {
                    0 => self.push_u64(self.code.len() as u64 + 1),
                    1 => self.push_word(U256::MAX),
                    _ => self.push_u64(u64::MAX),
                }
                self.op(0x56);
                self.h -= 1;
            }
            _ => {
                let b = [0x0c, 0x21, 0xa5, 0xb0, 0xef, 0x4b, 0x5f, 0x5e, 0x1e][self.rng.pick(9)];
                self.op(b);
            }
        }
    }

    pub fn control(&mut self) {
        if self.depth >= 3 {
            self.arith();
            return;
        }
        let outer = self.depth;
        self.depth += 1;
        match self.rng.pick(10) {
            0..=3 => {
                let l = self.cond();
                let h0 = self.h;
                let n = self.rng.pick(4);
                self.block(n);
                self.balance(h0);
                self.place(l);
            }
            4 => {
                let l = self.cond();
                let h0 = self.h;
                self.terminator();
                self.h = h0;
                self.place(l);
            }
            5 | 6 => {
                let big = self.rng.chance(1, 14);
                let n = if big { 500 + self.rng.pick(60) as u64 } else { 1 + self.rng.pick(4) as u64 };
                self.push_u64(n);
                let l = self.new_label();
                self.place(l);
                let h0 = self.h;
                if big {
                    self.depth = 9;
                    let k = self.rng.pick(3);
                    let mut i = 0;
                    while i < k {
                        self.arith();
                        self.op(0x50);
                        self.h -= 1;
                        i += 1;
                    }
                    self.depth = 1;
                } else {
                    let n = 1 + self.rng.pick(3);
                    self.block(n);
                }
                self.balance(h0);
                match self.rng.pick(3) {
                    0 => {
                        self.push_u64(1);
                        self.op(0x90);
                        self.op(0x03);
                        self.h -= 1;
                        self.op(0x80);
                        self.h += 1;
                        self.push_label(l);
                        self.op(0x57);
                        self.h -= 2;
                    }
                    1 => {
                        self.push_u64(1);
                        self.op(0x90);
                        self.op(0x03);
                        self.h -= 1;
                        self.op(0x80);
                        self.h += 1;
                        self.op(0x15);
                        let out = self.new_label();
                        self.push_label(out);
                        self.op(0x57);
                        self.h -= 2;
                        self.push_label(l);
                        self.op(0x56);
                        self.h -= 1;
                        self.place(out);
                    }
                    _ => {
                        self.push_u64(1);
                        self.op(0x90);
                        self.op(0x03);
                        self.h -= 1;
                        self.push_u64(0);
                        self.op(0x81);
                        self.h += 1;
                        self.op(0x11);
                        self.h -= 1;
                        self.push_label(l);
                        self.op(0x57);
                        self.h -= 2;
                    }
                }
                self.op(0x50);
                self.h -= 1;
            }
            7 => {
                let l = self.new_label();
                self.push_label(l);
                match self.rng.pick(4) {
                    0 => {
                        self.push_u64(0);
                        self.op(0x01);
                        self.h -= 1;
                    }
                    1 => {
                        self.op(0x80);
                        self.op(0x50);
                    }
                    _ => {}
                }
                self.op(0x56);
                self.h -= 1;
                let junk = self.rng.pick(5);
                let mut i = 0;
                while i < junk {
                    let b = (self.rng.next() & 0xff) as u8;
                    self.op(if b >= 0x60 && b <= 0x7f { 0x01 } else { b });
                    i += 1;
                }
                self.place(l);
            }
            8 => {
                let a = self.new_label();
                let b = self.new_label();
                let end = self.new_label();
                self.push_label(a);
                self.push_label(b);
                self.operand();
                self.op(0x15);

                let h0 = self.h - 3;
                self.op(0x82);
                self.op(0x82);
                self.op(0x18);
                self.op(0x02);
                self.op(0x18);
                self.op(0x90);
                self.op(0x50);
                self.op(0x56);
                self.h = h0;
                self.place(a);
                self.block(1);
                self.balance(h0);
                self.push_label(end);
                self.op(0x56);
                self.h -= 1;
                self.place(b);
                self.block(1);
                self.balance(h0);
                self.place(end);
            }
            _ => {
                if self.rng.chance(1, 2) {
                    let l = self.cond();
                    self.place(l);
                } else {
                    let zero = !self.rng.chance(1, 6);
                    let form = self.rng.pick(4);
                    match form {
                        0 => {
                            self.push_u64(if zero { 0 } else { 1 });
                        }
                        1 => {
                            self.push_u64(if zero { 1 } else { 0 });
                            self.op(0x15);
                        }
                        2 => {
                            self.push_u64(5);
                            self.push_u64(if zero { 6 } else { 5 });
                            self.op(0x14);
                            self.h -= 1;
                        }
                        _ => {
                            self.push_u64(if zero { 0 } else { 3 });
                            self.op(0x80);
                            self.h += 1;
                        }
                    }
                    match self.rng.pick(4) {
                        0 => self.push_word(U256::MAX),
                        1 => self.push_u64(u64::MAX),
                        2 => self.push_u64(1),
                        _ => self.push_u64(self.code.len() as u64 + 2),
                    }
                    self.op(0x57);
                    self.h -= 2;
                    if form == 3 {
                        self.op(0x50);
                        self.h -= 1;
                    }
                }
            }
        }
        self.depth = outer;
    }

    fn balance(&mut self, target: usize) {
        while self.h > target {
            self.op(0x50);
            self.h -= 1;
        }
        while self.h < target {
            self.push_u64(0);
        }
    }

    fn block(&mut self, n: usize) {
        let mut i = 0;
        while i < n && self.code.len() < self.budget {
            self.snippet();
            i += 1;
        }
    }

    fn shuffle(&mut self) {
        let op = 0xe6 + self.rng.pick(3) as u8;
        let operand = if self.rng.chance(1, 4) {
            self.rng.next() as u8
        } else if op == 0xe8 {
            ((self.rng.pick(4) << 4 | self.rng.pick(16)) as u8) ^ 143
        } else {
            128 + self.rng.pick(4) as u8
        };
        if let Ok((_, lower)) = moves_of(op, operand, 512) {
            while !self.wild && self.h < lower + 1 {
                self.operand();
            }
        }
        self.code.extend_from_slice(&[op, operand]);
        self.h += (op == 0xe6) as usize;
        if self.rng.chance(1, 4) {
            self.op(0x4b);
            self.h += 1;
        }
    }

    pub fn snippet(&mut self) {
        let h_before = self.h;
        match self.rng.pick(100) {
            0..=37 => {
                self.arith();
                self.consume();
            }
            38..=52 => {
                self.memory();
                if self.h > h_before {
                    self.consume();
                }
            }
            53..=60 => {
                self.envop();
                self.consume();
            }
            61..=68 => {
                self.storage();
                if self.h > h_before {
                    self.consume();
                }
            }
            69..=71 => self.log(),
            72..=77 => {
                self.call();
                self.consume();
            }
            78 | 79 => {
                self.create();
                self.consume();
            }
            80..=94 => self.control(),
            95 | 96 if self.h >= 2 => {
                let n = 1 + self.rng.pick((self.h - 1).min(16));
                self.op(0x8f + n as u8);
            }
            97 => {
                let b = (self.rng.next() & 0xff) as u8;
                self.op(b);
            }
            _ if self.level >= 4 => self.shuffle(),
            _ => {
                self.operand();
            }
        }
        self.trim();
    }

    pub fn finish(mut self, epilogue: bool) -> Vec<u8> {
        if epilogue {
            let mut off = 0u64;
            let n = self.h.min(6);
            let mut i = 0;
            while i < n {
                self.push_u64(0x400 + off);
                self.op(0x52);
                self.h -= 2;
                off += 32;
                i += 1;
            }
            self.op(0x59);
            self.push_u64(0);
            self.op(0xf3);
        }
        for (pos, l) in self.fix.iter() {
            let target = self.labels[*l];
            let target = if target == usize::MAX { 0xffff } else { target };
            self.code[*pos] = (target >> 8) as u8;
            self.code[*pos + 1] = (target & 0xff) as u8;
        }
        self.code
    }
}

pub fn gen_program(rng: &mut Rng, level: u8, budget: usize, ncontracts: usize) -> Vec<u8> {
    let prelude = rng.pick(4);
    let epilogue = rng.chance(3, 4);
    let wild = rng.chance(1, 5);
    let mut g = Gen::new(rng, level, budget, ncontracts);
    g.wild = wild;
    let mut i = 0;
    while i < prelude {
        g.operand();
        i += 1;
    }
    while g.code.len() < g.budget {
        g.snippet();
    }
    if g.rng.chance(1, 6) {
        g.terminator();
    }
    g.finish(epilogue)
}

pub fn spec_for(i: usize) -> (Spec, u8) {
    match i % 10 {
        0 => (Spec::merge(), 0),
        1 => (Spec::shanghai(), 1),
        2 => (Spec::cancun(), 2),
        3 => (Spec::prague(), 2),
        4 => (Spec::base_current(), 3),
        6 | 8 | 9 => (Spec::amsterdam(), 4),
        _ => (Spec::osaka(), 3),
    }
}

pub fn gen_case(rng: &mut Rng) -> Case {
    let (spec, level) = spec_for(rng.pick(10));
    let n = 1 + rng.pick(4);
    let mut codes = Vec::new();
    let mut i = 0;
    while i < n {
        let budget = if i == 0 { 20 + rng.pick(400) } else { 10 + rng.pick(120) };
        codes.push(gen_program(rng, level, budget, n));
        i += 1;
    }
    let ilen = [0usize, 0, 4, 31, 32, 33, 64, 100][rng.pick(8)];
    let mut input = Vec::with_capacity(ilen);
    while input.len() < ilen {
        input.push((rng.next() & 0xff) as u8);
    }
    let gas = match rng.pick(16) {
        0 => rng.pick(300) as u64,
        1 => 300 + rng.pick(5000) as u64,
        2 | 3 => 5000 + rng.pick(100_000) as u64,
        4 => 21_000 + rng.pick(3000) as u64,
        5 => 100_000 + rng.pick(400_000) as u64,
        _ => 3_000_000,
    };
    let value = if rng.chance(1, 8) { 1 + rng.pick(3) as u64 } else { 0 };
    let create = rng.chance(1, 20);
    let state_gas = if spec.amsterdam { [0, 100_000, rng.pick(400_000), 5_000_000][rng.pick(4)] as u64 } else { 0 };
    Case { spec, codes, input, gas, state_gas, value, create }
}

#[test]
fn generated_worlds_run_alike_on_every_path() {
    let mut rng = Rng(1);
    for _ in 0..WORLDS {
        let seed = rng.next();
        let case = gen_case(&mut Rng(seed));
        let bad = check_case(&case, true);
        assert!(bad.is_empty(), "seed {seed:#x}\n{}{}", describe(&case), bad.concat());
    }
}

pub fn single(spec: Spec, code: Vec<u8>, gas: u64) -> Case {
    Case { spec, codes: vec![code], input: vec![0x12; 40], gas, state_gas: 300_000, value: 0, create: false }
}

fn push_raw(code: &mut Vec<u8>, v: U256) {
    let bytes = v.to_be_bytes();
    let mut skip = 0usize;
    while skip < 31 && bytes[skip] == 0 {
        skip += 1;
    }
    code.push(0x5f + (32 - skip) as u8);
    code.extend_from_slice(&bytes[skip..]);
}

fn push32(code: &mut Vec<u8>, v: U256) {
    code.push(0x7f);
    code.extend_from_slice(&v.to_be_bytes());
}

fn eval_program(forms: &[Vec<u8>]) -> Vec<u8> {
    let mut code = Vec::new();
    for (i, f) in forms.iter().enumerate() {
        code.extend_from_slice(f);
        let off = (i * 32) as u16;
        code.extend_from_slice(&[0x61, (off >> 8) as u8, off as u8, 0x52]);
    }
    let total = (forms.len() * 32) as u16;
    code.extend_from_slice(&[0x61, (total >> 8) as u8, total as u8, 0x60, 0x00, 0xf3]);
    code
}

fn expect_same(case: &Case, label: &str, failures: &mut usize) {
    let bad = check_case(case, false);
    if !bad.is_empty() {
        *failures += 1;
        if *failures <= 5 {
            println!("MISMATCH {}\n{}", label, describe(case));
            for b in &bad {
                println!(" config {}", b);
            }
        }
    }
}

fn limb_patterns() -> Vec<U256> {
    let limbs = [0u64, 1, 0x8000_0000_0000_0000, u64::MAX];
    let mut out = Vec::new();
    for a in limbs {
        for b in limbs {
            for c in limbs {
                for d in limbs {
                    out.push(U256([a, b, c, d]));
                }
            }
        }
    }
    out
}

const BINOPS: [u8; 21] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x0a, 0x0b, 0x10, 0x11, 0x12, 0x13, 0x14, 0x16, 0x17, 0x18, 0x1a, 0x1b, 0x1c, 0x1d,
];

#[test]
fn arithmetic_on_edge_words_matches() {
    let spec = Spec::osaka();
    let vals = limb_patterns();
    let mut failures = 0usize;
    let mut extra = Rng(77);
    let mut all = vals.clone();
    for _ in 0..64 {
        all.push(edge_word(&mut extra));
    }
    for a in all.iter() {
        for b in all.iter() {
            let mut forms = Vec::new();
            for op in BINOPS {
                let mut f = Vec::new();
                push32(&mut f, *b);
                push32(&mut f, *a);
                f.extend_from_slice(&[0x33, 0x50, op]);
                forms.push(f);

                let mut f = Vec::new();
                push32(&mut f, *b);
                push32(&mut f, *a);
                f.extend_from_slice(&[0x33, 0x50, 0x90, op]);
                forms.push(f);
            }
            for op in [0x01u8, 0x02, 0x03, 0x16, 0x17, 0x18] {
                let mut f = Vec::new();
                push32(&mut f, *b);
                push32(&mut f, *a);
                f.extend_from_slice(&[0x33, 0x50, 0x81, op, 0x90, 0x50]);
                forms.push(f);
            }
            let case = single(spec, eval_program(&forms), 10_000_000);
            expect_same(&case, "arith_grid", &mut failures);
        }
    }
    assert_eq!(failures, 0);
}

#[test]
fn arithmetic_with_immediates_matches() {
    let spec = Spec::osaka();
    let mut vals = limb_patterns();
    let mut extra = Rng(78);
    for _ in 0..200 {
        vals.push(edge_word(&mut extra));
    }
    let mut imms: Vec<u64> = EDGE64.to_vec();
    for k in 0..64u32 {
        imms.push(1u64 << k);
        imms.push((1u64 << k).wrapping_sub(1));
        imms.push((1u64 << k).wrapping_add(1));
    }
    for _ in 0..40 {
        imms.push(extra.next() >> extra.pick(64));
    }
    for s in 0..=260u64 {
        imms.push(s);
    }
    let mut failures = 0usize;
    for a in vals.iter() {
        for chunk in imms.chunks(8) {
            let mut forms = Vec::new();
            for imm in chunk {
                let immw = U256::from_u64(*imm);
                for op in BINOPS {
                    let mut f = Vec::new();
                    push32(&mut f, *a);
                    f.extend_from_slice(&[0x33, 0x50]);
                    push_raw(&mut f, immw);
                    f.push(op);
                    forms.push(f);
                    let mut f = Vec::new();
                    push32(&mut f, *a);
                    f.extend_from_slice(&[0x33, 0x50]);
                    push_raw(&mut f, immw);
                    f.extend_from_slice(&[0x90, op]);
                    forms.push(f);
                }

                let mut f = Vec::new();
                push32(&mut f, *a);
                f.extend_from_slice(&[0x33, 0x50]);
                push_raw(&mut f, immw);
                f.extend_from_slice(&[0x81, 0x01, 0x90, 0x50, 0x90, 0x50]);
                forms.push(f);
            }
            let case = single(spec, eval_program(&forms), 50_000_000);
            expect_same(&case, "arith_imm", &mut failures);
        }
    }

    for a in vals.iter() {
        let mut forms = Vec::new();
        for _ in 0..24 {
            let d = edge_word(&mut extra);
            for op in [0x04u8, 0x06] {
                let mut f = Vec::new();
                push32(&mut f, *a);
                f.extend_from_slice(&[0x33, 0x50]);
                push_raw(&mut f, d);
                f.extend_from_slice(&[0x90, op]);
                forms.push(f);
            }
        }
        let case = single(spec, eval_program(&forms), 50_000_000);
        expect_same(&case, "arith_wide_div", &mut failures);
    }
    assert_eq!(failures, 0);
}

#[test]
fn fused_comparisons_and_jumps_match() {
    let spec = Spec::osaka();
    let mut vals = limb_patterns();
    let mut extra = Rng(79);
    for _ in 0..64 {
        vals.push(edge_word(&mut extra));
    }
    let mut failures = 0usize;
    for a in vals.iter() {
        for b in vals.iter() {
            let mut code: Vec<u8> = Vec::new();
            let mut idx = 0u16;
            for cmp in 0x10u8..=0x14 {
                for variant in 0..6u8 {
                    push32(&mut code, *b);
                    push32(&mut code, *a);
                    code.extend_from_slice(&[0x33, 0x50]);
                    if variant & 1 != 0 {
                        code.push(0x90);
                    }
                    let dupform = variant >= 4;
                    if dupform {
                        code.push(cmp);
                        code.push(0x80);
                        if variant == 5 {
                            code.push(0x15);
                        }
                    } else {
                        code.push(cmp);
                        if variant & 2 != 0 {
                            code.push(0x15);
                        }
                    }
                    let here = code.len();
                    let target = here + 3 + 1 + 2 + 3 + 1 + if dupform { 0 } else { 0 };
                    code.extend_from_slice(&[0x61, (target >> 8) as u8, target as u8, 0x57]);
                    code.extend_from_slice(&[0x60, 0x01, 0x61, (idx >> 8) as u8, idx as u8, 0x53]);
                    assert_eq!(code.len(), target);
                    code.push(0x5b);
                    if dupform {
                        code.push(0x50);
                    }
                    idx += 1;
                }
            }
            code.extend_from_slice(&[0x61, (idx >> 8) as u8, idx as u8, 0x60, 0x00, 0xf3]);
            let case = single(spec, code, 10_000_000);
            expect_same(&case, "cmp_jumpi", &mut failures);
        }
    }
    assert_eq!(failures, 0);
}

#[test]
fn every_opcode_matches_on_every_fork() {
    let mut failures = 0usize;
    for f in 0..7usize {
        let (spec, _) = spec_for(if f == 5 { 7 } else { f });
        for op in 0..=255u8 {
            for depth in [0usize, 1, 3, 8, 17] {
                for tail in 0..3u8 {
                    let mut code = Vec::new();
                    for k in 0..depth {
                        code.extend_from_slice(&[0x60, (k as u8) * 3 + 1]);
                    }
                    code.push(0x33);
                    code.push(0x50);
                    code.push(op);
                    if op >= 0x60 && op <= 0x7f && tail == 1 {
                    } else {
                        if op >= 0x60 && op <= 0x7f {
                            for k in 0..(op - 0x5f) {
                                code.push(0x40 + k);
                            }
                        }
                        match tail {
                            0 => code.extend_from_slice(&[0x60, 0x00, 0x52, 0x59, 0x60, 0x00, 0xf3]),
                            1 => code.extend_from_slice(&[0x5a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]),
                            _ => {}
                        }
                    }
                    for gas in [3_000_000u64, 40_000, 60] {
                        let case = single(spec, code.clone(), gas);
                        expect_same(&case, "every_opcode", &mut failures);
                    }
                }
            }
        }
    }
    assert_eq!(failures, 0);
}

#[test]
fn jumps_across_long_code_match() {
    let mut failures = 0usize;
    for spec in [Spec::osaka(), Spec::cancun(), Spec::shanghai()] {
        for total in [59_990usize, 59_999, 60_000, 60_001, 60_010, 65_535, 65_600, 70_000, 24_576, 49_152] {
            for variant in 0..6u8 {
                let mut code: Vec<u8> = Vec::new();
                let far = total - 40;
                code.extend_from_slice(&[0x60, 0x07, 0x60, 0x09]);
                code.extend_from_slice(&[0x62, (far >> 16) as u8, (far >> 8) as u8, far as u8, 0x56]);
                let back = code.len();
                code.push(0x5b);
                code.extend_from_slice(&[0x60, 0x00, 0x52, 0x60, 0x20, 0x52, 0x5a, 0x60, 0x40, 0x52, 0x60, 0x60, 0x60, 0x00, 0xf3]);
                while code.len() < far {
                    code.push(if variant % 2 == 0 { 0x5b } else if code.len() % 2 == 0 { 0x5f } else { 0x50 });
                }
                if variant % 2 == 1 && code[far - 1] == 0x5f {
                    code[far - 1] = 0x5b;
                }
                code.push(0x5b);
                match variant / 2 {
                    0 => {
                        code.extend_from_slice(&[0x62, (back >> 16) as u8, (back >> 8) as u8, back as u8, 0x56]);
                    }
                    1 => {
                        code.extend_from_slice(&[0x81, 0x81, 0x10, 0x15]);
                        code.extend_from_slice(&[0x62, (back >> 16) as u8, (back >> 8) as u8, back as u8, 0x57]);
                    }
                    _ => {
                        code.extend_from_slice(&[0x80]);
                        code.extend_from_slice(&[0x62, (back >> 16) as u8, (back >> 8) as u8, back as u8, 0x57]);
                    }
                }
                while code.len() < total {
                    code.push(0x00);
                }
                for gas in [10_000_000u64, 30_000, 61_000, 63_000] {
                    let case = single(spec, code.clone(), gas);
                    expect_same(&case, "long_code", &mut failures);
                }
            }
        }
    }
    assert_eq!(failures, 0);
}

#[test]
fn stacks_near_the_limit_match() {
    let seed = 5u64;
    let cases = 2000u64;
    let mut rng = Rng(seed ^ 0xdee9);
    let mut failures = 0usize;
    let mut n = 0u64;
    while n < cases {
        let (spec, level) = spec_for(rng.pick(10));
        let fill = 1000 + rng.pick(25);
        let mut pre: Vec<u8> = Vec::new();
        let mut k = 0usize;
        while k < fill {
            match rng.pick(4) {
                0 => pre.push(0x33),
                1 => pre.extend_from_slice(&[0x60, k as u8]),
                2 if k > 0 => pre.push(0x80 + rng.pick(k.min(16)) as u8),
                _ => pre.push(0x30),
            }
            k += 1;
        }
        let budget = pre.len() + 20 + rng.pick(200);
        let epilogue = rng.chance(3, 4);
        let ncontracts = 1 + rng.pick(2);
        let mut g = Gen::new(&mut rng, level, budget, ncontracts);
        g.code = pre;
        g.h = fill;

        while g.code.len() < g.budget {
            match g.rng.pick(8) {
                0..=4 => g.arith(),
                5 => g.memory(),
                6 => g.control(),
                _ => g.snippet(),
            }
            if g.h + 20 < fill {
                while g.h < fill {
                    g.operand();
                }
            }
        }
        let main = g.finish(epilogue);
        let mut codes = vec![main];
        if ncontracts > 1 {
            codes.push(gen_program(&mut rng, level, 60, ncontracts));
        }
        let case = Case { spec, codes, input: vec![7; 33], gas: 3_000_000, state_gas: 300_000, value: 0, create: false };
        expect_same(&case, "deep_stack", &mut failures);
        n += 1;
    }
    assert_eq!(failures, 0);
}

#[test]
fn a_callee_that_turns_hot_matches() {
    let seed = 5u64;
    let cases = 2000u64;
    let mut rng = Rng(seed ^ 0xca11);
    let mut failures = 0usize;
    let mut n = 0u64;
    while n < cases {
        let (spec, level) = spec_for(rng.pick(10));

        let count = 28 + rng.pick(12) as u8;
        let kind = [0xf1u8, 0xf2, 0xf4, 0xfa][rng.pick(4)];
        let mut main: Vec<u8> = vec![0x60, count, 0x5b];
        main.extend_from_slice(&[0x60, 0x20, 0x60, 0x40, 0x60, 0x04, 0x60, 0x1c]);
        if kind == 0xf1 || kind == 0xf2 {
            main.extend_from_slice(&[0x60, 0x00]);
        }
        main.push(0x73);
        main.extend_from_slice(&contract(1));
        main.push(0x5a);
        main.push(kind);

        main.extend_from_slice(&[0x60, 0x40, 0x51, 0x01, 0x81, 0x55]);

        main.extend_from_slice(&[0x80, 0x60, 0x00, 0x52]);
        main.extend_from_slice(&[0x60, 0x01, 0x90, 0x03, 0x80, 0x60, 0x02, 0x57, 0x50]);
        main.extend_from_slice(&[0x59, 0x60, 0x00, 0xf3]);
        let callee_budget = 20 + rng.pick(150);
        let callee = gen_program(&mut rng, level, callee_budget, 2);
        let gas = if rng.chance(1, 4) { 200_000 + rng.pick(400_000) as u64 } else { 5_000_000 };
        let case = Case { spec, codes: vec![main, callee], input: vec![1, 2, 3, 4], gas, state_gas: 300_000, value: 0, create: false };
        let bad = check_case(&case, true);
        if !bad.is_empty() {
            failures += 1;
            if failures <= 5 {
                println!("MISMATCH hot_callee\n{}", describe(&case));
                for b in &bad {
                    println!(" config {}", b);
                }
            }
        }
        n += 1;
    }
    assert_eq!(failures, 0);
}

#[test]
fn the_densest_code_matches() {
    let mut failures = 0usize;
    for spec in [Spec::osaka(), Spec::prague()] {
        for total in [59_000usize, 59_990, 60_000, 60_001, 61_000] {
            for filler in [0x5au8, 0x55, 0x57, 0xfe, 0x00] {
                let mut code: Vec<u8> = Vec::new();
                let far = total - 30;
                code.extend_from_slice(&[0x60, 0x03]);
                code.extend_from_slice(&[0x62, (far >> 16) as u8, (far >> 8) as u8, far as u8, 0x56]);
                let back = code.len();
                code.push(0x5b);
                code.extend_from_slice(&[0x80, 0x60, 0x00, 0x52, 0x5a, 0x60, 0x20, 0x52, 0x60, 0x40, 0x60, 0x00, 0xf3]);
                while code.len() < far {
                    code.push(filler);
                }
                code.push(0x5b);

                code.extend_from_slice(&[0x60, 0x01, 0x90, 0x03, 0x80]);
                code.extend_from_slice(&[0x62, (far >> 16) as u8, (far >> 8) as u8, far as u8, 0x57]);
                code.extend_from_slice(&[0x62, (back >> 16) as u8, (back >> 8) as u8, back as u8, 0x56]);
                while code.len() < total {
                    code.push(0x00);
                }
                for gas in [1_000_000u64, 60, 100] {
                    let case = single(spec, code.clone(), gas);
                    expect_same(&case, "long_jump_density", &mut failures);
                }
            }
        }
    }
    assert_eq!(failures, 0);
}

fn tx_sequence(case: &Case, mode: Choice, stall_pct: u64, count: usize) -> Vec<String> {
    let mut db = StallDb { inner: build_db(case), stall_pct, seed: 0x5eed };
    let env = env();
    let pre = IdentityOnly { warm_low_addresses: 9, warm_p256: false };
    let mut machine = Machine::new(case.spec);
    let mut out = Vec::new();
    let mut k = 0usize;
    while k < count {
        let mut journal = Journal::new(db);
        let mut input = case.input.clone();
        input.push(k as u8);
        let msg = Message { caller: CALLER, to: Some(contract(k % case.codes.len())), value: U256::ZERO, input: input.as_slice(), gas_limit: case.gas };
        choice::set(mode);
        let res = machine.transact(&mut journal, &env, &pre, &NoNatives, &msg);
        choice::set(Choice::Natural);
        let nlogs = journal.logs().len();
        let reads = format!("{:?}{:?}", journal.read_set().accounts, journal.read_set().storage);
        let diff = journal.finalize();
        let mut accounts = Vec::new();
        for a in &diff.accounts {
            let mut storage: Vec<([u64; 4], [u64; 4])> = a.storage.iter().map(|(k, v)| (k.0, v.0)).collect();
            storage.sort();
            accounts.push((a.address, format!("{:?}", a.info), storage, a.storage_wiped));
        }
        accounts.sort();
        out.push(format!("{:?} {} {} {} {} {} {:?} {:?} {}", res.status, res.gas_left, res.gas_refund, res.state_gas_used, hex(&res.output), nlogs, accounts, diff.destroyed, reads));
        db = journal.into_db();
        db.inner.apply(&diff);
        k += 1;
    }
    out
}

#[test]
fn a_machine_reused_across_transactions_matches() {
    let cases = 40;
    let mut rng = Rng(0x7e52);
    let mut failures = 0usize;
    let mut n = 0u64;
    while n < cases {
        let mut case = gen_case(&mut rng);
        case.create = false;
        if case.gas < 50_000 {
            case.gas = 3_000_000;
        }
        let count = 36 * case.codes.len();
        let reference = tx_sequence(&case, Choice::Plain, 0, count);
        for (name, mode, pct) in [("natural", Choice::Natural, 0u64), ("engine", Choice::Engine, 0), ("natural+stall", Choice::Natural, 30)] {
            let got = tx_sequence(&case, mode, pct, count);
            if got != reference {
                failures += 1;
                if failures <= 4 {
                    let at = (0..count).find(|i| got[*i] != reference[*i]).unwrap();
                    println!("MISMATCH tx_sequence {} at tx {}\n{}\n ref={}\n got={}", name, at, describe(&case), &reference[at][..reference[at].len().min(800)], &got[at][..got[at].len().min(800)]);
                }
            }
        }
        n += 1;
    }
    assert_eq!(failures, 0);
}

