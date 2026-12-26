use keyed::HashSet;
use std::cell::Cell;
use std::rc::Rc;
use u256::U256;

use crate::amsterdam_tests::Nobody;
use crate::branch::{dead_end, dead_end_reach, effect, guess, observe, Guess};
use crate::shade::Shade;
use crate::tests::{run_call, vector_db, vector_env, CaseVector};
use crate::vectors::{CANCUN_CASES, CASES, PRAGUE_CASES};
use crate::{
    AccountInfo, Address, Aside, Bytecode, CallKind, Database, Errand, ExitStatus, FrameResult, Glimpse, IdentityOnly, InMemoryDb, Journal, Log,
    Machine, Message, NoNatives, Opening, PrecompileResult, PrecompileSet, PrecompileStatus, Spec, StateDiff, Vision, B256,
};

type Read = (Address, Option<[u64; 4]>);

pub struct StallDb {
    inner: InMemoryDb,
    stalling: bool,
    pending_of: u64,
    seed: u64,
    blocked: Option<Read>,
    blocked_known: bool,
    posted: Vec<Read>,
    real: HashSet<Read>,
    visions: Vec<Vision>,
    hashes_read: bool,
    lands: bool,
    stops: u32,
    scouts_from: u32,
    sent: Vec<(Vec<Errand>, Aside)>,
}

impl StallDb {
    fn new(inner: InMemoryDb, pending_of: u64, seed: u64) -> StallDb {
        StallDb {
            inner,
            stalling: true,
            pending_of,
            seed,
            blocked: None,
            blocked_known: pending_of == 0,
            posted: Vec::new(),
            real: HashSet::default(),
            visions: Vec::new(),
            hashes_read: false,
            lands: false,
            stops: 0,
            scouts_from: u32::MAX,
            sent: Vec::new(),
        }
    }

    fn with_scouts(mut self, from: u32) -> StallDb {
        self.scouts_from = from;
        self
    }

    fn withheld(&mut self, read: Read) -> bool {
        if self.pending_of == 0 && self.blocked != Some(read) {
            return false;
        }
        let mut mixed = self.seed;
        for byte in read.0.iter() {
            mixed = (mixed ^ (*byte as u64)).wrapping_mul(0x100_0000_01b3);
        }
        if let Some(slot) = read.1 {
            for limb in slot.iter() {
                mixed = (mixed ^ *limb).wrapping_mul(0x100_0000_01b3).rotate_left(23);
            }
        }
        if self.blocked == Some(read) || (mixed >> 32) % 100 < self.pending_of {
            self.posted.push(read);
            return true;
        }
        false
    }
}

impl Database for StallDb {
    fn basic(&mut self, address: &Address) -> Option<AccountInfo> {
        self.real.insert((*address, None));
        self.inner.basic(address)
    }

    fn code_by_hash(&mut self, code_hash: &B256) -> Rc<Bytecode> {
        self.inner.code_by_hash(code_hash)
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        self.real.insert((*address, Some(slot.0)));
        self.inner.storage(address, slot)
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        self.hashes_read = true;
        self.inner.block_hash(number)
    }

    fn has_storage(&mut self, address: &Address) -> bool {
        self.inner.has_storage(address)
    }

    fn stalls(&mut self, address: &Address, slot: Option<&U256>) -> bool {
        self.stops += 1;
        self.blocked = if self.blocked_known { None } else { Some((*address, slot.map(|slot| slot.0))) };
        self.stalling
    }

    fn landed(&mut self) -> bool {
        self.lands
    }

    fn glimpse_account(&mut self, address: &Address) -> Glimpse {
        if self.withheld((*address, None)) {
            return Glimpse::Pending;
        }
        Glimpse::Known { info: self.inner.basic(address), balance_unknown: false }
    }

    fn glimpse_slot(&mut self, address: &Address, slot: &U256) -> Option<U256> {
        if self.withheld((*address, Some(slot.0))) {
            return None;
        }
        Some(self.inner.storage(address, slot))
    }

    fn glimpse_code(&mut self, code_hash: &B256) -> Option<Rc<Bytecode>> {
        Some(self.inner.code_by_hash(code_hash))
    }

    fn foreseen(&mut self, vision: &Vision) {
        self.visions.push(vision.clone());
    }

    fn scouts(&mut self) -> bool {
        self.stops >= self.scouts_from
    }

    fn dispatch(&mut self, errands: Vec<Errand>, aside: Aside) {
        self.sent.push((errands, aside));
    }
}

struct Tally {
    visions: usize,
    compared: usize,
    refused: usize,
    work: usize,
    errands: usize,
}

fn compare_visions(name: &str, db: &mut StallDb, result: &FrameResult, tally: &mut Tally) {
    let success = result.status == ExitStatus::Success;
    for vision in db.visions.iter() {
        tally.visions += 1;
        tally.work += vision.work as usize;
        assert_eq!(vision.guesses, 0, "{name} guessed with every value known");
        if vision.skips > 0 {
            tally.refused += 1;
            assert!(name.ends_with("_initcode_size_at_limit"), "{name}");
            continue;
        }
        if db.hashes_read {
            continue;
        }
        if let Some(ending) = &vision.ending {
            tally.compared += 1;
            assert_eq!(ending.success, success, "{name} status");
            assert_eq!(ending.gas_left, result.gas_left, "{name} gas");
            assert!(ending.output == result.output, "{name} output");
        }
    }
    db.visions.clear();
    db.hashes_read = false;
}

fn foresee_cases(cases: &[CaseVector], spec: &Spec, tally: &mut Tally) {
    for case in cases.iter() {
        let env = vector_env(case.1);
        let mut machine = Machine::new(*spec);
        let mut journal = Journal::new(StallDb::new(vector_db(case.2), 0, 1));
        for call in case.3.iter() {
            let (matches, result) = run_call(&mut machine, &mut journal, &env, case.1, call);
            assert!(matches, "{} left the oracle result", case.0);
            compare_visions(case.0, &mut journal.db, &result, tally);
            journal.end_tx();
        }
    }
}

#[test]
fn a_copy_that_knows_everything_foresees_the_oracle_result() {
    let mut tally = Tally { visions: 0, compared: 0, refused: 0, work: 0, errands: 0 };
    foresee_cases(CASES, &Spec::base_current(), &mut tally);
    foresee_cases(PRAGUE_CASES, &Spec::prague(), &mut tally);
    foresee_cases(CANCUN_CASES, &Spec::cancun(), &mut tally);
    assert!(tally.compared > 500, "{} of {}", tally.compared, tally.visions);
    assert!(tally.refused > 0);
}

#[test]
fn an_unguessed_copy_posts_only_reads_the_transaction_makes() {
    let mut posted: usize = 0;
    let mut settled: usize = 0;
    let spec = Spec::base_current();
    let mut seed: u64 = 1;
    while seed <= 30 {
        for case in CASES.iter() {
            let env = vector_env(case.1);
            let mut machine = Machine::new(spec);
            let mut journal = Journal::new(StallDb::new(vector_db(case.2), 40, seed));
            for call in case.3.iter() {
                let (matches, _) = run_call(&mut machine, &mut journal, &env, case.1, call);
                assert!(matches, "{} left the oracle result", case.0);
                let certain = journal.db.visions.iter().all(|vision| vision.guesses == 0 && vision.skips == 0);
                if certain {
                    settled += journal.db.visions.len();
                    for read in journal.db.posted.iter() {
                        assert!(journal.db.real.contains(read), "{} posted a read nobody made", case.0);
                        posted += 1;
                    }
                }
                journal.db.visions.clear();
                journal.db.posted.clear();
                journal.end_tx();
            }
        }
        seed += 1;
    }
    assert!(posted > 200 && settled > 150, "{posted} {settled}");
}

struct Dice {
    state: u64,
}

impl Dice {
    fn next(&mut self) -> u64 {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        self.state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 16
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

const PARTIES: usize = 5;

fn party(index: usize) -> Address {
    let mut address = [0x40u8 + index as u8; 20];
    address[0] = 0xc0;
    address
}

fn emit_push(code: &mut Vec<u8>, value: u64) {
    if value < 256 {
        code.push(0x60);
        code.push(value as u8);
    } else {
        code.push(0x63);
        code.extend_from_slice(&(value as u32).to_be_bytes());
    }
}

fn emit_party(code: &mut Vec<u8>, dice: &mut Dice) {
    let which = dice.below(PARTIES as u64 + 3) as usize;
    if which < PARTIES {
        code.push(0x73);
        code.extend_from_slice(&party(which));
    } else {
        emit_push(code, if which == PARTIES { 4 } else { 0x9000 + which as u64 });
    }
}

fn emit_masked(code: &mut Vec<u8>, mask: u64) {
    emit_push(code, mask);
    code.push(0x16);
}

fn emit_body(code: &mut Vec<u8>, dice: &mut Dice) {
    let mut height: usize = 0;
    let mut left = 3 + dice.below(24);
    while left > 0 {
        left -= 1;
        if height < 3 {
            match dice.below(8) {
                0 => code.push([0x30, 0x32, 0x33, 0x34, 0x36, 0x3d, 0x47, 0x58, 0x59, 0x5a][dice.below(10) as usize]),
                1 => {
                    emit_push(code, dice.below(6) * 32);
                    code.push(0x35);
                }
                2 => {
                    emit_push(code, dice.below(6));
                    code.push(0x54);
                }
                _ => emit_push(code, dice.below(300)),
            }
            height += 1;
            continue;
        }
        match dice.below(26) {
            0..=6 => {
                let ops = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x0a, 0x0b, 0x10, 0x11, 0x12, 0x13, 0x14, 0x16, 0x17, 0x18, 0x1a, 0x1b, 0x1c, 0x1d];
                code.push(ops[dice.below(ops.len() as u64) as usize]);
                height -= 1;
            }
            7 => {
                code.push(if dice.below(2) == 0 { 0x08 } else { 0x09 });
                height -= 2;
            }
            8 => code.push([0x15, 0x19, 0x1e][dice.below(3) as usize]),
            9 | 10 => {
                emit_masked(code, 7);
                code.push(0x54);
            }
            11 => {
                emit_masked(code, 7);
                code.push(0x55);
                height -= 2;
            }
            12 => {
                emit_masked(code, 3);
                code.push(0x5c);
            }
            13 => {
                emit_masked(code, 3);
                code.push(0x5d);
                height -= 2;
            }
            14 => {
                emit_masked(code, 0xff);
                code.push(if dice.below(3) == 0 { 0x53 } else { 0x52 });
                height -= 2;
            }
            15 => {
                emit_masked(code, 0xff);
                code.push(0x51);
            }
            16 => {
                emit_push(code, dice.below(97));
                emit_push(code, dice.below(64));
                code.push(0x20);
                height += 1;
            }
            17 => {
                emit_push(code, dice.below(80));
                emit_push(code, dice.below(120));
                emit_push(code, dice.below(120));
                code.push([0x5e, 0x37, 0x39][dice.below(3) as usize]);
            }
            18 => {
                emit_party(code, dice);
                code.push([0x31, 0x3b, 0x3f][dice.below(3) as usize]);
                height += 1;
            }
            19 => {
                code.push(if dice.below(2) == 0 { 0x81 } else { 0x91 });
                if code[code.len() - 1] == 0x81 {
                    height += 1;
                }
            }
            20 => {
                emit_push(code, dice.below(64));
                emit_push(code, dice.below(64));
                code.push(0xa1);
                height -= 1;
            }
            21 => {
                emit_push(code, dice.below(48));
                emit_push(code, dice.below(64));
                emit_push(code, dice.below(64));
                emit_party(code, dice);
                code.push(0x3c);
            }
            22 => {
                emit_push(code, if dice.below(6) == 0 { 40 } else { 0 });
                emit_push(code, 0);
                emit_push(code, dice.below(64));
                code.push(0x3e);
            }
            _ => {
                emit_push(code, dice.below(40));
                emit_push(code, dice.below(128));
                emit_push(code, dice.below(100));
                emit_push(code, dice.below(64));
                let op = [0xf1u8, 0xf1, 0xf2, 0xf4, 0xfa][dice.below(5) as usize];
                if op == 0xf1 || op == 0xf2 {
                    emit_push(code, if dice.below(3) == 0 { dice.below(900) } else { 0 });
                }
                emit_party(code, dice);
                if dice.below(3) == 0 {
                    emit_push(code, 3000 + dice.below(60_000));
                } else {
                    code.push(0x5a);
                }
                code.push(op);
                height += 1;
            }
        }
    }
    while height > 1 {
        code.push(if dice.below(2) == 0 { 0x18 } else { 0x01 });
        height -= 1;
    }
}

fn emit_program(dice: &mut Dice) -> Vec<u8> {
    let segments = 2 + dice.below(5) as usize;
    let mut code: Vec<u8> = Vec::new();
    let mut fixes: Vec<(usize, usize)> = Vec::new();
    let mut starts: Vec<usize> = Vec::new();
    let mut index: usize = 0;
    while index < segments {
        starts.push(code.len());
        code.push(0x5b);
        emit_body(&mut code, dice);
        if index + 1 < segments {
            emit_masked(&mut code, 1);
            code.push(0x61);
            fixes.push((code.len(), index + 1 + dice.below((segments - index - 1) as u64) as usize));
            code.extend_from_slice(&[0, 0]);
            code.push(0x57);
            if dice.below(7) == 0 {
                code.extend_from_slice(&[0x5f, 0x5f, 0xfd]);
            }
        }
        index += 1;
    }
    match dice.below(9) {
        0 => {
            emit_push(&mut code, dice.below(64));
            code.extend_from_slice(&[0x5f, 0xfd]);
        }
        1 => code.push(0xfe),
        2 => code.push(0x00),
        3 => {
            emit_party(&mut code, dice);
            code.push(0xff);
        }
        4 => {
            code.extend_from_slice(&[0x60, 0x20, 0x5f, 0x5f]);
            code.push(if dice.below(2) == 0 { 0xf0 } else { 0x50 });
            code.extend_from_slice(&[0x5f, 0x52, 0x60, 0x40, 0x5f, 0xf3]);
        }
        _ => {
            emit_push(&mut code, 0);
            code.push(0x52);
            emit_push(&mut code, dice.below(128));
            code.extend_from_slice(&[0x5f, 0xf3]);
        }
    }
    for (at, segment) in fixes.iter() {
        let target = starts[*segment] as u16;
        code[*at] = (target >> 8) as u8;
        code[*at + 1] = target as u8;
    }
    code
}

fn arena(dice: &mut Dice, wild: bool) -> InMemoryDb {
    let mut db = InMemoryDb::new();
    let mut index: usize = 0;
    while index < PARTIES {
        let address = party(index);
        db.set_account(&address, U256::from_u64(dice.below(2000)), 1);
        let code = if wild {
            (0..40 + dice.below(200)).map(|_| dice.next() as u8).collect::<Vec<u8>>()
        } else {
            emit_program(dice)
        };
        db.set_code(&address, code.as_slice());
        let mut slot: u64 = 0;
        while slot < 8 {
            if dice.below(2) == 0 {
                db.set_storage(&address, U256::from_u64(slot), U256::from_u64(dice.below(400)));
            }
            slot += 1;
        }
        index += 1;
    }
    db.set_account(&[0x11; 20], U256::from_u64(1 << 40), 5);
    db
}

struct Ending {
    status: ExitStatus,
    gas_left: u64,
    gas_refund: i64,
    output: Vec<u8>,
    logs: Vec<Log>,
    diff: Vec<(Address, AccountInfo, Vec<(U256, U256)>)>,
    destroyed: Vec<Address>,
    accounts_read: Vec<crate::AccountRead>,
    storage_read: Vec<crate::StorageRead>,
    state_gas: (u64, i64),
    touches: (Vec<Address>, Vec<(Address, U256)>),
}

fn flatten(diff: &StateDiff) -> Vec<(Address, AccountInfo, Vec<(U256, U256)>)> {
    let mut out: Vec<(Address, AccountInfo, Vec<(U256, U256)>)> = Vec::new();
    for account in diff.accounts.iter() {
        out.push((account.address, account.info, account.storage.clone()));
    }
    out
}

fn play<D: Database>(db: D, input: &[u8], gas_limit: u64) -> (Ending, D) {
    play_under(Spec::base_current(), db, input, gas_limit)
}

fn play_under<D: Database>(spec: Spec, db: D, input: &[u8], gas_limit: u64) -> (Ending, D) {
    play_with(spec, db, &IdentityOnly { warm_low_addresses: 0x11, warm_p256: true }, input, gas_limit)
}

fn play_with<D: Database, P: PrecompileSet>(spec: Spec, db: D, precompiles: &P, input: &[u8], gas_limit: u64) -> (Ending, D) {
    let env = vector_env(0);
    let mut machine = Machine::new(spec);
    let mut journal = Journal::new(db);
    journal.record_touches(spec.amsterdam);
    let message = Message { caller: [0x11; 20], to: Some(party(0)), value: U256::from_u64(7), input, gas_limit };
    let opening = Opening { state_gas: 400_000, authorizations: &[] };
    let result = if spec.amsterdam {
        machine.open(&mut journal, &env, precompiles, &NoNatives, &message, &opening, &Nobody)
    } else {
        machine.transact(&mut journal, &env, precompiles, &NoNatives, &message)
    };
    journal.bury();
    let touches = journal.take_touches();
    let logs = journal.take_logs();
    let reads = journal.read_set().clone();
    let diff = journal.finalize();
    let ending = Ending {
        status: result.status,
        gas_left: result.gas_left,
        gas_refund: result.gas_refund,
        output: result.output,
        logs,
        diff: flatten(&diff),
        destroyed: diff.destroyed,
        accounts_read: reads.accounts,
        storage_read: reads.storage,
        state_gas: (result.state_gas_left, result.state_gas_used),
        touches,
    };
    (ending, journal.into_db())
}

fn assert_same_ending(seed: u64, plain: &Ending, stalled: &Ending) {
    assert_eq!(plain.status, stalled.status, "seed {seed}");
    assert_eq!(plain.gas_left, stalled.gas_left, "seed {seed}");
    assert_eq!(plain.gas_refund, stalled.gas_refund, "seed {seed}");
    assert!(plain.output == stalled.output, "seed {seed}");
    assert!(plain.logs == stalled.logs, "seed {seed}");
    assert!(plain.diff == stalled.diff, "seed {seed}");
    assert!(plain.destroyed == stalled.destroyed, "seed {seed}");
    assert!(plain.accounts_read == stalled.accounts_read, "seed {seed}");
    assert!(plain.storage_read == stalled.storage_read, "seed {seed}");
    assert_eq!(plain.state_gas, stalled.state_gas, "seed {seed}");
    assert!(plain.touches == stalled.touches, "seed {seed}");
}

fn fuzz(spec: Spec, seeds: std::ops::Range<u64>, wild: bool) -> (Tally, u64, u64) {
    let mut tally = Tally { visions: 0, compared: 0, refused: 0, work: 0, errands: 0 };
    let mut guesses: u64 = 0;
    let mut skips: u64 = 0;
    for seed in seeds {
        let start = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut input: Vec<u8> = Vec::new();
        let mut dice = Dice { state: start ^ 0x5555 };
        while input.len() < 150 {
            input.push(if dice.below(3) == 0 { dice.next() as u8 } else { 0 });
        }
        let gas_limit = if dice.below(4) == 0 { 20_000 + dice.below(80_000) } else { 3_000_000 };
        let (plain, _) = play_under(spec, arena(&mut Dice { state: start }, wild), input.as_slice(), gas_limit);
        let known = StallDb::new(arena(&mut Dice { state: start }, wild), 0, seed);
        let (stalled, mut db) = play_under(spec, known, input.as_slice(), gas_limit);
        assert_same_ending(seed, &plain, &stalled);
        let result = FrameResult {
            status: stalled.status,
            gas_left: stalled.gas_left,
            gas_refund: 0,
            state_gas_left: 0,
            state_gas_used: 0,
            impossible: false,
            output: stalled.output,
            created_address: None,
        };
        if wild {
            db.hashes_read = true;
        }
        if spec.amsterdam {
            tally.visions += db.visions.len();
        } else {
            compare_visions(&format!("seed {seed}"), &mut db, &result, &mut tally);
        }
        for pending in [15u64, 60, 100] {
            let hidden = StallDb::new(arena(&mut Dice { state: start }, wild), pending, seed).with_scouts(dice.below(4) as u32);
            let (stalled, db) = play_under(spec, hidden, input.as_slice(), gas_limit);
            assert_same_ending(seed, &plain, &stalled);
            for (errands, aside) in db.sent.iter() {
                for errand in errands.iter() {
                    let _ = walk_errand(arena(&mut Dice { state: start }, wild), aside, std::slice::from_ref(errand));
                    tally.errands += 1;
                }
            }
            for vision in db.visions.iter() {
                guesses += vision.guesses as u64;
                skips += vision.skips as u64;
            }
        }
    }
    (tally, guesses, skips)
}

#[test]
fn generated_programs_end_as_foreseen_and_never_feel_the_copy() {
    let (tally, guesses, skips) = fuzz(Spec::base_current(), 1..1500, false);
    assert!(tally.compared > 5000, "{} {}", tally.compared, tally.visions);
    assert!(guesses > 5000 && skips > 1000, "{guesses} {skips}");
    assert!(tally.errands > 500, "{}", tally.errands);
}

#[test]
fn random_bytes_never_break_the_copy() {
    let _ = fuzz(Spec::base_current(), 1..1500, true);
}

#[test]
fn a_stalled_amsterdam_run_ends_like_one_that_never_waited() {
    let (tally, guesses, skips) = fuzz(Spec::amsterdam(), 1..1000, false);
    assert!(tally.visions > 2000, "{}", tally.visions);
    assert!(guesses > 2000 && skips > 500, "{guesses} {skips}");
    let _ = fuzz(Spec::amsterdam(), 1..500, true);
}

#[test]
fn a_copy_follows_deep_shuffles_and_the_slot_number() {
    let mut code: Vec<u8> = vec![0x60, 1, 0x54, 0x50];
    for slot in 100..140u8 {
        code.extend_from_slice(&[0x60, slot]);
    }
    let read = [0x54u8, 0x50];
    let (depth_20, depth_18, third_and_fourth) = (131u8, 129, 143 ^ 0x12);
    code.extend_from_slice(&[0xe6, depth_20]);
    code.extend_from_slice(&read);
    code.extend_from_slice(&[0xe7, depth_18]);
    code.extend_from_slice(&read);
    code.extend_from_slice(&[0xe8, third_and_fourth, 0x50, 0x50]);
    code.extend_from_slice(&read);
    code.extend_from_slice(&[0x4b, 0x61, 1, 0, 0x01]);
    code.extend_from_slice(&read);
    code.push(0x00);
    let (ending, db) = play_under(Spec::amsterdam(), StallDb::new(stage(&code), 100, 3), &[], 1_000_000);
    assert_eq!(ending.status, ExitStatus::Success);
    let slots = vec![1, 120, 121, 135, 0x100 + vector_env(0).block.slot_number];
    assert_eq!(slots_posted(&db), slots);
    for slot in slots {
        assert!(db.real.contains(&(party(0), Some([slot, 0, 0, 0]))), "{slot}");
    }
}

fn walk_errand(mut db: InMemoryDb, aside: &Aside, errands: &[Errand]) -> (ExitStatus, HashSet<Read>) {
    for (address, info) in aside.accounts.iter() {
        db.set_account(address, info.balance, info.nonce);
        if let Some(code) = aside.codes.get(&info.code_hash) {
            assert_eq!(db.set_code(address, code.as_slice()), info.code_hash);
        }
    }
    for ((address, key), value) in aside.slots.iter() {
        db.set_storage(address, U256(*key), *value);
    }
    let mut machine = Machine::new(Spec::base_current());
    let mut journal = Journal::new(db);
    for (address, key, value) in aside.transient.iter() {
        journal.tstore(address, U256(*key), *value);
    }
    let precompiles = IdentityOnly { warm_low_addresses: 0x11, warm_p256: true };
    let status = machine.scout(&mut journal, &aside.env, &precompiles, &NoNatives, errands.iter());
    let read = journal.read_set();
    let slots = read.storage.iter().map(|read| (read.address, Some(read.slot.0)));
    (status, read.accounts.iter().map(|read| (read.address, None)).chain(slots).collect())
}

const BATCH: &[u8] = &[
    0x5f, 0x5b, 0x80, 0x36, 0x11, 0x15, 0x60, 0x2d, 0x57, 0x80, 0x60, 0x40, 0x01, 0x35, 0x5f, 0x52, 0x5f, 0x5f, 0x60, 0x20,
    0x5f, 0x84, 0x60, 0x20, 0x01, 0x35, 0x85, 0x35, 0x5a, 0xf1, 0x3d, 0x5f, 0x60, 0x40, 0x3e, 0x15, 0x60, 0x2f, 0x57, 0x60,
    0x60, 0x01, 0x60, 0x01, 0x56, 0x5b, 0x00, 0x5b, 0x5f, 0x5f, 0xfd,
];
const GUARDED: &[u8] = &[
    0x5f, 0x54, 0x60, 0x12, 0x57, 0x60, 0x01, 0x5f, 0x55, 0x5f, 0x35, 0x54, 0x54, 0x50, 0x5f, 0x5f, 0x55, 0x00, 0x5b, 0x5f,
    0x5f, 0xfd,
];

fn batch_stage() -> (InMemoryDb, Vec<u8>) {
    let mut db = InMemoryDb::new();
    db.set_account(&party(0), U256::from_u64(100), 1);
    db.set_code(&party(0), BATCH);
    db.set_account(&party(1), U256::ZERO, 1);
    db.set_code(&party(1), GUARDED);
    db.set_account(&[0x11; 20], U256::from_u64(1 << 40), 5);
    let mut input: Vec<u8> = Vec::new();
    for call in 0..4u64 {
        db.set_storage(&party(1), U256::from_u64(10 + call), U256::from_u64(20 + call));
        input.extend_from_slice(&crate::address_to_word(&party(1)).to_be_bytes());
        input.extend_from_slice(&U256::from_u64(call).to_be_bytes());
        input.extend_from_slice(&U256::from_u64(10 + call).to_be_bytes());
    }
    (db, input)
}

#[test]
fn a_survey_lists_the_calls_still_to_come_on_the_state_from_before_the_one_under_way() {
    let slot = |number: u64| (party(1), Some(U256::from_u64(number).0));
    for (from, first) in [(1, 1u64), (2, 1), (3, 1), (4, 1), (5, 2), (7, 3)] {
        let (db, input) = batch_stage();
        let (plain, _) = play(db, input.as_slice(), 1_000_000);
        assert_eq!(plain.status, ExitStatus::Success);
        let (ending, db) = play(StallDb::new(batch_stage().0, 100, 3).with_scouts(from), input.as_slice(), 1_000_000);
        assert_same_ending(from as u64, &plain, &ending);
        assert_eq!(db.sent.len(), 1, "from stop {from}");
        let (errands, aside) = &db.sent[0];
        assert_eq!(errands.len() as u64, 4 - first, "from stop {from}");
        for (call, errand) in (first..).zip(errands.iter()) {
            assert_eq!((errand.kind, errand.address, errand.target), (CallKind::Call, party(0), party(1)));
            assert_eq!((errand.amount, errand.input.as_slice()), (U256::from_u64(call), U256::from_u64(10 + call).to_be_bytes().as_slice()));
            assert!(errand.gas_limit > 500_000, "{}", errand.gas_limit);
            let (status, read) = walk_errand(batch_stage().0, aside, std::slice::from_ref(errand));
            assert_eq!(status, ExitStatus::Success, "from stop {from}");
            for wanted in [slot(0), slot(10 + call), slot(20 + call)] {
                assert!(read.contains(&wanted) && db.real.contains(&wanted));
            }
        }
    }
}

#[test]
fn a_survey_gets_past_a_check_it_guessed_wrong_and_calls_on_with_what_it_expects_back() {
    let mut code = checks(1..=1);
    let call = |input: u8| {
        let mut call = vec![0x60, 0x20, 0x5f, 0x60, 0x20, 0x60, input, 0x5f, 0x73];
        call.extend_from_slice(&party(1));
        call.extend_from_slice(&[0x5a, 0xf1, 0x50]);
        call
    };
    code.extend_from_slice(&[0x60, 0x09, 0x60, 0x20, 0x52]);
    code.extend_from_slice(call(0x20).as_slice());
    code.extend_from_slice(call(0x00).as_slice());
    code.push(0x00);
    let mut db = stage(&code);
    db.set_account(&party(1), U256::ZERO, 1);
    db.set_code(&party(1), &[0x5f, 0x35, 0x54, 0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3]);
    db.set_storage(&party(1), U256::from_u64(9), U256::from_u64(77));
    let (_, db) = play(StallDb::new(db, 100, 3).with_scouts(1), &[], 1_000_000);
    let sent: Vec<u64> = db.sent.iter().flat_map(|(errands, _)| errands.iter()).map(|errand| U256::from_be_slice(&errand.input).low_u64()).collect();
    assert_eq!(sent, vec![9, 1]);
}

fn stage(code: &[u8]) -> InMemoryDb {
    let mut db = InMemoryDb::new();
    db.set_account(&party(0), U256::from_u64(100), 1);
    db.set_code(&party(0), code);
    db.set_storage(&party(0), U256::ONE, U256::from_u64(5));
    db.set_account(&[0x11; 20], U256::from_u64(1 << 40), 5);
    db
}

fn run_program(code: &[u8], pending: u64) -> StallDb {
    let (_, db) = play(StallDb::new(stage(code), pending, 3), &[], 1_000_000);
    db
}

fn detour(body: &[u8]) -> Vec<u8> {
    let mut code: Vec<u8> = vec![0x60, 1, 0x54, 0x60, 0, 0x57, 0x60, 10, 0x5b];
    code.extend_from_slice(body);
    code.extend_from_slice(&[0x80, 0x54, 0x50, 0x60, 1, 0x01, 0x60, 8, 0x56]);
    code[4] = code.len() as u8;
    code.extend_from_slice(&[0x5b, 0x00]);
    code
}

struct Priced {
    worked: Cell<u64>,
    refused: Cell<u32>,
}

impl PrecompileSet for Priced {
    fn contains(&self, address: &Address) -> bool {
        address[0..19] == [0u8; 19] && (address[19] == 5 || address[19] == 6)
    }

    fn run(&self, address: &Address, _input: &[u8], gas_limit: u64, _spec: &Spec) -> PrecompileResult {
        let price: u64 = if address[19] == 5 { 400_000 } else { 3000 };
        if gas_limit < price {
            self.refused.set(self.refused.get() + 1);
            return PrecompileResult { status: PrecompileStatus::OutOfGas, gas_used: gas_limit, output: Vec::new() };
        }
        self.worked.set(self.worked.get() + price);
        PrecompileResult { status: PrecompileStatus::Success, gas_used: price, output: vec![1u8; 32] }
    }
}

#[test]
fn a_detour_through_bulk_hashing_ends_the_copy_early() {
    let db = run_program(&detour(&[0x61, 0x20, 0x00, 0x5f, 0x20, 0x50]), 100);
    let reached = slots_posted(&db).len();
    assert!(reached > 5 && reached < 14, "{reached}");
}

#[test]
fn a_hash_too_long_for_a_copy_is_an_unknown_value() {
    let mut code: Vec<u8> = vec![0x60, 1, 0x54, 0x50];
    code.extend_from_slice(&[0x61, 0x20, 0x00, 0x5f, 0x20, 0x54, 0x50]);
    code.extend_from_slice(&[0x61, 0x20, 0x20, 0x5f, 0x20, 0x54, 0x50]);
    code.extend_from_slice(&[0x60, 7, 0x54, 0x50, 0x00]);
    let db = run_program(&code, 100);
    let first = db.posted.iter().filter(|read| read.1.is_some()).take(3).map(|read| read.1).collect::<Vec<_>>();
    let short = U256::from_be_bytes(&keccak::keccak256(&vec![0u8; 0x2000]));
    assert_eq!(first, vec![Some(U256::ONE.0), Some(short.0), Some(U256::from_u64(7).0)]);
}

#[test]
fn a_detour_through_calls_with_huge_return_areas_ends_the_copy_early() {
    let mut body: Vec<u8> = vec![0x62, 0x01, 0x00, 0x00, 0x5f, 0x5f, 0x5f, 0x5f, 0x73];
    body.extend_from_slice(&party(1));
    body.extend_from_slice(&[0x5a, 0xf1, 0x50]);
    let db = run_program(&detour(&body), 100);
    let reached = slots_posted(&db).len();
    assert!(reached > 5 && reached < 14, "{reached}");
}

#[test]
fn a_copy_does_not_replay_a_long_journal_to_revert_it() {
    let last_ending = |writes: u16| {
        let mut child: Vec<u8> = Vec::new();
        for key in 0..writes {
            child.extend_from_slice(&[0x60, 1, 0x61, (key >> 8) as u8, key as u8, 0x5d]);
        }
        child.extend_from_slice(&[0x60, 1, 0x54, 0x50, 0x5f, 0x5f, 0xfd]);
        let mut parent: Vec<u8> = vec![0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x73];
        parent.extend_from_slice(&party(1));
        parent.extend_from_slice(&[0x5a, 0xf1, 0x00]);
        let mut inner = stage(&parent);
        inner.set_account(&party(1), U256::ZERO, 1);
        inner.set_code(&party(1), &child);
        let (ending, db) = play(StallDb::new(inner, 100, 3), &[], 1_000_000);
        assert_eq!(ending.status, ExitStatus::Success);
        db.visions.last().map(|vision| vision.ending.is_some())
    };
    assert_eq!(last_ending(200), Some(true));
    assert_eq!(last_ending(300), Some(false));
}

#[test]
fn a_detour_through_precompiles_buys_no_free_work() {
    let call = |index: u8| [0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x60, index, 0x5a, 0xf1, 0x50];
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(&call(5));
    body.extend_from_slice(&call(6));
    let precompiles = Priced { worked: Cell::new(0), refused: Cell::new(0) };
    let (ending, db) = play_with(Spec::base_current(), StallDb::new(stage(&detour(&body)), 100, 3), &precompiles, &[], 1_000_000);
    assert_eq!(ending.status, ExitStatus::Success);
    assert!(precompiles.worked.get() >= 3000 && precompiles.worked.get() <= 30_000, "{}", precompiles.worked.get());
    assert!(precompiles.refused.get() > 0);
    assert!(slots_posted(&db).len() > 2);
}

#[test]
fn a_landed_read_ends_a_copy_that_hops_between_short_frames() {
    let mut body: Vec<u8> = vec![0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x73];
    body.extend_from_slice(&party(1));
    body.extend_from_slice(&[0x5a, 0xf1, 0x50]);
    let mut inner = stage(&detour(&body));
    inner.set_account(&party(1), U256::ZERO, 1);
    inner.set_code(&party(1), &[0x00]);
    let mut db = StallDb::new(inner, 0, 3);
    db.blocked_known = false;
    db.lands = true;
    let (_, db) = play(db, &[], 1_000_000);
    let longest = db.visions.iter().map(|vision| vision.work).max();
    assert!(longest.is_some_and(|work| work >= 32 && work < 48), "{longest:?}");
}

fn slots_posted(db: &StallDb) -> Vec<u64> {
    let mut out: Vec<u64> = Vec::new();
    for (_, slot) in db.posted.iter() {
        if let Some(slot) = slot {
            if !out.contains(&slot[0]) {
                out.push(slot[0]);
            }
        }
    }
    out.sort();
    out
}

fn payout(last_payee: u8, offset: [u8; 3]) -> InMemoryDb {
    let mut code: Vec<u8> = Vec::new();
    for payee in 0..3u8 {
        code.extend_from_slice(&[0x60, last_payee + payee, 0x62, offset[0], offset[1], offset[2] + 32 * payee, 0x52]);
    }
    for payee in 0..3u8 {
        code.extend_from_slice(&[0x5f, 0x5f, 0x60, 32, 0x62, offset[0], offset[1], offset[2] + 32 * payee, 0x5f, 0x73]);
        code.extend_from_slice(&party(1));
        code.extend_from_slice(&[0x5a, 0xf1, 0x50]);
    }
    code.push(0x00);
    let mut db = stage(&code);
    db.set_account(&party(1), U256::ZERO, 1);
    db.set_code(&party(1), &[0x5f, 0x35, 0x54, 0x50, 0x00]);
    db
}

#[test]
fn a_copy_starts_below_callers_with_much_memory_and_reads_it_when_it_gets_back() {
    let run = |offset: [u8; 3], pending: u64| play(StallDb::new(payout(7, offset), pending, 3), &[], 50_000_000);
    let (ending, db) = run([6, 0, 0], 0);
    assert_eq!(ending.status, ExitStatus::Success);
    assert_eq!(db.visions.len(), 3);
    for vision in db.visions.iter() {
        assert_eq!((vision.guesses, vision.ending.as_ref().map(|end| (end.success, end.gas_left))), (0, Some((true, ending.gas_left))));
    }
    assert_eq!(slots_posted(&run([6, 0, 0], 100).1), vec![7, 8, 9]);
    assert!(run([64, 0, 0], 100).1.visions.is_empty());
}

#[test]
fn a_read_whose_key_is_missing_is_not_posted() {
    let independent = [0x60, 1, 0x54, 0x50, 0x60, 2, 0x54, 0x50, 0x60, 3, 0x54, 0x00];
    let mut db = run_program(&independent, 100);
    assert_eq!(slots_posted(&db), vec![1, 2, 3]);
    let chained = [0x60, 1, 0x54, 0x54, 0x50, 0x60, 9, 0x54, 0x00];
    db = run_program(&chained, 100);
    assert_eq!(slots_posted(&db), vec![1, 5, 9]);
    assert_eq!(db.visions.len(), 3);
    let hashed = [0x60, 1, 0x54, 0x5f, 0x52, 0x60, 0x40, 0x5f, 0x20, 0x54, 0x00];
    db = run_program(&hashed, 100);
    let mut unhashed = 0usize;
    for (_, slot) in db.posted.iter() {
        if let Some(slot) = slot {
            if slot[0] != 1 {
                unhashed += 1;
                assert!(db.real.contains(&(party(0), Some(*slot))));
            }
        }
    }
    assert_eq!(unhashed, 1);
}

#[test]
fn a_repeated_guess_leaves_the_loop() {
    let looping = [0x60, 1, 0x54, 0x50, 0x5b, 0x60, 1, 0x54, 0x15, 0x60, 4, 0x57, 0x60, 7, 0x54, 0x00];
    let identity = Bytecode::new(&looping).identity();
    observe(identity, 11, true);
    observe(identity, 11, true);
    let db = run_program(&looping, 100);
    assert_eq!(db.visions[0].guesses, 65);
    assert!(db.visions[0].ending.is_some());
    assert_eq!(slots_posted(&db), vec![1, 7]);
}

fn checks(slots: std::ops::RangeInclusive<u8>) -> Vec<u8> {
    let mut code: Vec<u8> = Vec::new();
    for slot in slots {
        let next = code.len() as u8 + 13;
        code.extend_from_slice(&[0x60, slot, 0x54, 0x60, next, 0x57, 0x5f, 0x60, next, 0x57, 0x5f, 0x5f, 0xfd, 0x5b]);
    }
    code
}

#[test]
fn a_guess_that_sinks_the_frame_is_taken_back_and_remembered() {
    let code = checks(1..=4);
    let bytecode = Bytecode::new(&code);
    let foretold = |slot: usize| guess(bytecode.identity(), 14 * slot + 5, bytecode.padded(), bytecode.len(), 14 * slot + 13, 14 * slot + 6);
    assert_eq!(foretold(3), Guess::Unseen);
    let mut db = stage(&code);
    for slot in 1..=4 {
        db.set_storage(&party(0), U256::from_u64(slot), U256::from_u64(7));
    }
    let (_, db) = play(StallDb::new(db, 100, 3), &[], 1_000_000);
    let first = &db.visions[0];
    assert_eq!((first.guesses, first.ending.as_ref().map(|ending| ending.success)), (4, Some(true)));
    assert!((0..4).all(|slot| foretold(slot) == Guess::Learned(true)));
}

#[test]
fn a_frame_that_reverts_whatever_is_guessed_ends_the_copy_after_a_few_tries() {
    let mut code = checks(1..=15);
    code.extend_from_slice(&[0x5f, 0x5f, 0xfd]);
    let db = run_program(&code, 100);
    assert!(db.visions[0].work < 3000, "{}", db.visions[0].work);
}

#[test]
fn the_side_that_only_reverts_is_avoided() {
    let taken_reverts = Bytecode::new(&[0x5f, 0x60, 6, 0x57, 0x00, 0xfe, 0x5b, 0x5f, 0x5f, 0xfd]);
    assert_eq!(guess(11, 3, taken_reverts.padded(), taken_reverts.len(), 6, 4), Guess::Forced(false));
    let fall_reverts = Bytecode::new(&[0x5f, 0x60, 7, 0x57, 0x5f, 0x5f, 0xfd, 0x5b, 0x00]);
    assert_eq!(guess(12, 3, fall_reverts.padded(), fall_reverts.len(), 7, 4), Guess::Forced(true));
    let neither = Bytecode::new(&[0x5f, 0x60, 5, 0x57, 0x00, 0x5b, 0x00]);
    assert_eq!(guess(13, 3, neither.padded(), neither.len(), 5, 4), Guess::Unseen);
    observe(13, 3, true);
    assert_eq!(guess(13, 3, neither.padded(), neither.len(), 5, 4), Guess::Learned(true));
    observe(13, 3, false);
    observe(13, 3, false);
    assert_eq!(guess(13, 3, neither.padded(), neither.len(), 5, 4), Guess::Learned(false));
    assert_eq!(guess(14, 3, neither.padded(), neither.len(), 5, 4), Guess::Unseen);
    let circling = Bytecode::new(&[0x5b, 0x5f, 0x56]);
    assert!(!dead_end(circling.padded(), circling.len(), 0));
}

#[test]
fn a_dead_end_reports_how_deep_it_reads() {
    let table = crate::opcode::build_table(&crate::Spec::osaka());
    for op in 0..=255u8 {
        let info = table[op as usize];
        if info.valid {
            assert_eq!(effect(op), (info.pops as u32, info.pushes as u32), "{op:#x}");
        }
    }
    let reach = |code: &[u8]| {
        let code = Bytecode::new(code);
        dead_end_reach(code.padded(), code.len(), 0)
    };
    assert_eq!(reach(&[0x5f, 0x5f, 0xfd]), Some(0));
    assert_eq!(reach(&[0x5b, 0x01, 0x5f, 0x52, 0x5f, 0xfd]), Some(3));
    assert_eq!(reach(&[0x82, 0x50, 0x60, 0x06, 0x56, 0x00, 0x5b, 0x90, 0x50, 0xfe]), Some(3));
    assert_eq!(reach(&[0x5f, 0x5f, 0x55, 0x5f, 0x5f, 0xfd]), None);
}

#[test]
fn shade_matches_a_byte_model() {
    let mut dice = Dice { state: 77 };
    let mut round = 0;
    while round < 300 {
        round += 1;
        let mut shade = Shade::new();
        let mut other = Shade::new();
        let mut model = vec![false; 700];
        let mut other_model = vec![false; 700];
        let mut op = 0;
        while op < 60 {
            op += 1;
            let start = dice.below(500) as usize;
            let len = dice.below(200) as usize;
            let to = dice.below(500) as usize;
            match dice.below(6) {
                0 => {
                    let unknown = dice.below(2) == 0;
                    shade.set(start, len, unknown);
                    model[start..start + len].fill(unknown);
                }
                1 => {
                    other.set(start, len, true);
                    other_model[start..start + len].fill(true);
                }
                2 => {
                    shade.copy_within(start, to, len);
                    model.copy_within(start..start + len, to);
                }
                3 => {
                    shade.copy_from(&other, start, to, len);
                    model[to..to + len].copy_from_slice(&other_model[start..start + len]);
                }
                4 if dice.below(4) == 0 => {
                    shade.truncate(start);
                    model[start..].fill(false);
                }
                _ => {}
            }
            assert_eq!(shade.covers(start, len), model[start..start + len].contains(&true));
        }
        let mut at = 0;
        while at < 700 {
            assert_eq!(shade.covers(at, 1), model[at]);
            at += 1;
        }
    }
}
