use evm::{AccountInfo, Address, BlockEnv, NoNatives, Spec, B256};
use executor::{BlockContext, Simulation};
use json::{Document, Kind, Value};
use keyed::HashMap;
use sched::StateReader;
use u256::U256;

use crate::vectors::{cases, Case, COINBASE, OPTIONS, SENDER};
use crate::{list_accesses, write_list, Bench, Call, Location, Pulse, Seeing, Seen, Steady, Tracer, Trouble, Unit, Versions};

const NOWHERE: Location = Location { block: None, transaction: None };

#[derive(Default)]
struct World {
    accounts: HashMap<Address, AccountInfo>,
    slots: HashMap<(Address, [u64; 4]), U256>,
    codes: HashMap<B256, Vec<u8>>,
}

impl StateReader for World {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        Some(self.accounts.get(address).copied())
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        Some(self.slots.get(&(*address, slot.0)).copied().unwrap_or(U256::ZERO))
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        Some(self.codes.get(code_hash).cloned().unwrap_or_default())
    }

    fn block_hash(&self, _number: u64) -> Option<B256> {
        Some([0; 32])
    }
}

fn bytes(text: &str) -> Vec<u8> {
    hex::decode(&text.as_bytes()[2..]).unwrap()
}

fn address(text: &str) -> Address {
    hex::decode_into_array::<20>(&text.as_bytes()[2..]).unwrap()
}

fn word(text: &str) -> U256 {
    let mut padded = vec![b'0'; 66 - text.len()];
    padded.extend_from_slice(&text.as_bytes()[2..]);
    U256::from_be_bytes(&hex::decode_into_array::<32>(&padded).unwrap())
}

fn world_of(case: &Case) -> World {
    let mut world = World::default();
    for line in case.accounts.split('\n') {
        let mut parts = line.split(' ');
        let mut part = || parts.next().unwrap();
        let (place, balance, nonce, code) = (part(), part(), part(), bytes(part()));
        let code_hash = keccak::keccak256(&code);
        world.accounts.insert(address(place), AccountInfo { balance: word(balance), nonce: word(nonce).low_u64(), code_hash });
        world.codes.insert(code_hash, code);
        for pair in parts {
            let (slot, value) = pair.split_once('=').unwrap();
            world.slots.insert((address(place), word(slot).0), word(value));
        }
    }
    world
}

fn context_of(case: &Case) -> BlockContext {
    let spec = match case.fork {
        "Shanghai" => Spec::shanghai(),
        "Prague" => Spec::prague(),
        "Amsterdam" => Spec::amsterdam(),
        _ => Spec::osaka(),
    };
    let block = BlockEnv {
        number: 16,
        coinbase: address(COINBASE),
        timestamp: 1000,
        gas_limit: 30_000_000,
        basefee: U256::from_u64(7),
        prevrandao: [0x5a; 32],
        blob_basefee: U256::ONE,
        slot_number: 0,
    };
    BlockContext::ethereum(1, spec, block)
}

fn simulation_of(case: &Case) -> Simulation {
    let to = if case.to.is_empty() { None } else { Some(address(case.to)) };
    Simulation { from: address(SENDER), to, value: U256::from_u64(case.value), input: bytes(case.input), gas_price: U256::from_u64(case.gas_price) }
}

fn list_of(case: &Case) -> Vec<(Address, Vec<U256>)> {
    let entries = case.list.split('\n').filter(|line| !line.is_empty());
    entries.map(|line| (address(&line[..42]), line[42..].split(' ').skip(1).map(word).collect())).collect()
}

fn tracer_of(text: &str) -> Tracer {
    let document = Document::parse(text.as_bytes()).unwrap();
    Tracer::parse(Some(&document.root())).map_err(|text| String::from_utf8_lossy(&text).to_string()).unwrap()
}

fn traced(case: &Case, tracer: &Tracer, most_bytes: usize) -> Result<Vec<u8>, Trouble> {
    let (context, world, simulation, list) = (context_of(case), world_of(case), simulation_of(case), list_of(case));
    let mut bench = Bench::new(&context, &NoNatives, &Steady, most_bytes);
    if case.raw.len() > 2 {
        let raw = bytes(case.raw);
        let unit = Unit { tx: types::decode(&raw).unwrap(), sender: simulation.from, hash: [0; 32] };
        return bench.trace(&world, &unit, tracer, 0, &NOWHERE).map(|(_, text)| text);
    }
    let call = Call { call: &simulation, gas_limit: case.gas, list: &list };
    bench.trace_call(&world, &call, tracer, &NOWHERE).map(|(_, text)| text)
}

const PLACES: [&[u8]; 4] = [b"blockHash", b"blockNumber", b"transactionHash", b"transactionPosition"];

fn text_of(value: Value) -> Vec<u8> {
    let mut text = Vec::new();
    assert!(value.unescape_into(&mut text));
    text
}

fn differs(ours: Value, theirs: Value, path: String) -> Option<String> {
    let told = |why: &str| Some(format!("{path}: {why}: {:.200} is not {:.200}", String::from_utf8_lossy(ours.raw()), String::from_utf8_lossy(theirs.raw())));
    if ours.kind() != theirs.kind() {
        return told("another kind");
    }
    match ours.kind() {
        Kind::Object => {
            let mut held = 0;
            let mut entries = ours.iter_object();
            while let Some((key, value)) = entries.next() {
                let name = text_of(key);
                if PLACES.contains(&name.as_slice()) {
                    continue;
                }
                held += 1;
                let place = format!("{path}.{}", String::from_utf8_lossy(&name));
                let Some(other) = theirs.get(&name) else { return Some(format!("{place} is only in ours")) };
                if let Some(found) = differs(value, other, place) {
                    return Some(found);
                }
            }
            if held == theirs.len() { None } else { told("missing keys") }
        }
        Kind::Array => {
            if ours.len() != theirs.len() {
                return told("another length");
            }
            (0..ours.len()).find_map(|at| differs(ours.index(at).unwrap(), theirs.index(at).unwrap(), format!("{path}[{at}]")))
        }
        Kind::String => if text_of(ours) == text_of(theirs) { None } else { told("another text") },
        _ => if ours.raw() == theirs.raw() { None } else { told("another value") },
    }
}

#[test]
fn every_tracer_answers_like_go_ethereum() {
    let mut wrong = Vec::new();
    for case in &cases() {
        assert_eq!(case.answers.len(), OPTIONS.len());
        for (options, want) in OPTIONS.iter().zip(case.answers) {
            let text = traced(case, &tracer_of(options), 64 << 20).unwrap();
            let (ours, theirs) = (Document::parse(&text).unwrap(), Document::parse(want.as_bytes()).unwrap());
            if let Some(difference) = differs(ours.root(), theirs.root(), String::new()) {
                wrong.push(format!("{}, {options}: {difference}", case.name));
            }
        }
    }
    assert!(wrong.is_empty(), "{} of {}\n{}", wrong.len(), cases().len() * OPTIONS.len(), wrong.join("\n"));
}

#[test]
fn frames_alone_give_what_the_steps_give() {
    for case in &cases() {
        for name in ["callTracer", "flatCallTracer", "4byteTracer"] {
            let alone = traced(case, &tracer_of(&format!("{{\"tracer\":\"{name}\"}}")), 64 << 20).unwrap();
            let both = traced(case, &tracer_of(&format!("{{\"tracer\":\"muxTracer\",\"tracerConfig\":{{\"{name}\":{{}},\"prestateTracer\":{{}}}}}}")), 64 << 20).unwrap();
            let document = Document::parse(&both).unwrap();
            assert_eq!(document.root().get(name.as_bytes()).unwrap().raw(), alone, "{} {name}", case.name);
        }
    }
}

#[test]
fn an_answer_never_grows_past_its_bound() {
    let mut refused = 0;
    for case in &cases() {
        for options in OPTIONS {
            let tracer = tracer_of(options);
            let whole = traced(case, &tracer, 64 << 20).unwrap();
            for most in [0, 100, 1000, whole.len() - 1] {
                match traced(case, &tracer, most) {
                    Ok(text) => assert!(text.len() <= most && text == whole, "{} {options} {most}", case.name),
                    Err(trouble) => {
                        assert_eq!(trouble, Trouble::TooLarge);
                        refused += 1;
                    }
                }
            }
        }
    }
    assert!(refused >= cases().len() * OPTIONS.len());
}

struct Two;

impl evm::NativeSet for Two {
    fn contains(&self, address: &Address) -> bool {
        address[0] == 0xb2
    }

    fn prewarmed(&self, address: &Address) -> bool {
        *address == [0xb2; 20]
    }

    fn run<D: evm::Database>(&self, _journal: &mut evm::Journal<D>, _env: &evm::Env, _spec: &Spec, _call: &evm::NativeCall, _input: &[u8]) -> evm::PrecompileResult {
        evm::PrecompileResult { status: evm::PrecompileStatus::Success, gas_used: 9, output: vec![1] }
    }
}

#[test]
fn a_native_contract_that_is_not_warm_from_the_start_has_a_frame_of_its_own() {
    let cases = cases();
    let case = &cases[0];
    let (context, mut world, mut simulation) = (context_of(case), world_of(case), simulation_of(case));
    let mut other = [0xb2; 20];
    other[19] = 1;
    let mut code = Vec::new();
    for (place, value) in [(&[0xb2; 20], 0), (&other, 0), (&[0xb2; 20], 1)] {
        code.extend_from_slice(&[0x5f, 0x5f, 0x5f, 0x5f, 0x60, value, 0x73]);
        code.extend_from_slice(place);
        code.extend_from_slice(&[0x5a, 0xf1, 0x50]);
    }
    let code_hash = keccak::keccak256(&code);
    let place = [0x77; 20];
    world.accounts.insert(place, AccountInfo { balance: U256::from_u64(5), nonce: 1, code_hash });
    world.codes.insert(code_hash, code);
    simulation.to = Some(place);
    let mut bench = Bench::new(&context, &Two, &Steady, 1 << 20);
    let call = Call { call: &simulation, gas_limit: 200_000, list: &[] };
    let mut count = |options: &str, name: &[u8], tracer: Option<Tracer>| {
        let (_, text) = bench.trace_call(&world, &call, &tracer.unwrap_or_else(|| tracer_of(options)), &NOWHERE).unwrap();
        let document = Document::parse(&text).unwrap();
        if name.is_empty() { document.root().len() } else { document.root().get(name).unwrap().len() }
    };
    assert_eq!(count("{\"tracer\":\"callTracer\"}", b"calls", None), 3);
    assert_eq!(count("{\"tracer\":\"flatCallTracer\"}", b"", None), 2);
    assert_eq!(count("", b"trace", Some(Tracer::Parity(crate::Families { trace: true, state_diff: false, vm_trace: false }))), 3);
    simulation.input = vec![1; 36];
    for (to, selectors) in [([0xb2; 20], 0), (other, 1)] {
        simulation.to = Some(to);
        let call = Call { call: &simulation, gas_limit: 200_000, list: &[] };
        let (_, text) = bench.trace_call(&world, &call, &tracer_of("{\"tracer\":\"4byteTracer\"}"), &NOWHERE).unwrap();
        assert_eq!(Document::parse(&text).unwrap().root().len(), selectors);
    }
}

struct Never;

impl Pulse for Never {
    fn beat(&self) -> bool {
        false
    }
}

#[test]
fn a_late_trace_stops() {
    let cases = cases();
    let case = &cases[2];
    let (context, world, simulation) = (context_of(case), world_of(case), simulation_of(case));
    let mut bench = Bench::new(&context, &NoNatives, &Never, 1 << 20);
    let call = Call { call: &simulation, gas_limit: case.gas, list: &[] };
    for options in OPTIONS {
        assert_eq!(bench.trace_call(&world, &call, &tracer_of(options), &NOWHERE).err(), Some(Trouble::Late));
    }
}

#[test]
fn an_access_list_makes_a_second_run_find_nothing_new() {
    for case in cases().iter().filter(|case| case.raw.len() == 2) {
        let (context, world, simulation) = (context_of(case), world_of(case), simulation_of(case));
        let listed = list_accesses(&context, &world, &NoNatives, &Steady, &simulation, 1_000_000, &[]).unwrap();
        let again = list_accesses(&context, &world, &NoNatives, &Steady, &simulation, 1_000_000, &listed.list).unwrap();
        let sorted = |list: &[(Address, Vec<U256>)]| {
            let mut found: Vec<(Address, Vec<[u8; 32]>)> = list.iter().map(|(place, keys)| (*place, keys.iter().map(|key| key.to_be_bytes()).collect())).collect();
            found.iter_mut().for_each(|(_, keys)| keys.sort());
            found.sort();
            found
        };
        assert_eq!(sorted(&listed.list), sorted(&again.list), "{}", case.name);
        assert_eq!(listed.gas_used, again.gas_used, "{}", case.name);
        assert!(listed.list.iter().all(|(place, keys)| *place != simulation.from && (Some(*place) != simulation.to || !keys.is_empty())));
        assert!(listed.list.iter().all(|(place, keys)| simulation.to.is_some() || !keys.is_empty() || *place != evm::create_address(&simulation.from, world.accounts[&simulation.from].nonce)));
        let mut out = json::Writer::new();
        write_list(&mut out, &listed);
        let document = Document::parse(out.as_slice()).unwrap();
        assert_eq!(document.root().get(b"accessList").unwrap().len(), listed.list.len());
        assert_eq!(document.root().get(b"error").is_some(), !listed.error.is_empty());
    }
}

#[test]
fn later_units_see_what_earlier_ones_wrote() {
    let place = [0x11; 20];
    let mut world = World::default();
    world.accounts.insert(place, AccountInfo { balance: U256::from_u64(5), nonce: 1, code_hash: keccak::keccak256(b"") });
    world.slots.insert((place, U256::ONE.0), U256::from_u64(8));
    let write = |balance: u64, value: u64, cleared: bool| executor::AccountWrite {
        address: place,
        balance: Some(U256::from_u64(balance)),
        nonce: None,
        code: None,
        cleared,
        storage: if value == 0 { Vec::new() } else { vec![executor::SlotWrite { key: U256::from_u64(2), value: U256::from_u64(value), start: Some(U256::ZERO), from_base: true }] },
    };
    let mut versions = Versions::new();
    versions.record(1, &[write(6, 60, false)], &[]);
    versions.record(3, &[write(7, 0, true)], &[]);
    versions.record(4, &[write(8, 80, false)], &[]);
    let seen = |index: u32| {
        let past = versions.at(index, &world);
        let read = |slot: u64| past.storage(&place, &U256::from_u64(slot)).unwrap().low_u64();
        (past.account(&place).unwrap().unwrap().balance.low_u64(), read(1), read(2))
    };
    assert_eq!([0, 1, 2, 3, 4, 5].map(seen), [(5, 8, 0), (5, 8, 0), (6, 8, 60), (6, 8, 60), (7, 0, 0), (8, 0, 80)]);
}

#[test]
fn a_read_value_is_not_asked_for_again() {
    struct Once(World, std::cell::Cell<u32>);
    impl StateReader for Once {
        fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
            self.1.set(self.1.get() + 1);
            self.0.account(address)
        }
        fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
            self.1.set(self.1.get() + 1);
            self.0.storage(address, slot)
        }
        fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
            self.0.code(code_hash)
        }
        fn block_hash(&self, number: u64) -> Option<B256> {
            self.0.block_hash(number)
        }
    }
    let cases = cases();
    let case = &cases[6];
    let nothing = Seen::default();
    let first = Seeing::keeping(&nothing, Once(world_of(case), std::cell::Cell::new(0)));
    let (place, slot) = (address(case.to), U256::from_u64(2));
    let want = (first.account(&place), first.storage(&place, &slot));
    assert_eq!((first.account(&place), first.storage(&place, &slot)), want);
    let held = first.into_fresh();
    assert!(held.size() > 0 && want.0.unwrap().is_some() && want.1 == Some(U256::from_u64(8)));
    let second = Seeing::through(&held, Once(World::default(), std::cell::Cell::new(0)));
    assert_eq!((second.account(&place), second.storage(&place, &slot)), want);
}

#[test]
fn out_of_bounds_plan_indices_do_not_panic() {
    struct NoReaders;
    impl crate::Readers for NoReaders {
        type Reader = World;
        fn reader(&self) -> Option<World> {
            Some(World::default())
        }
    }
    let cases = cases();
    let context = context_of(&cases[0]);
    let config = &chainspec::BASE_MAINNET;
    let input = executor::BlockInput {
        number: 1,
        timestamp: 1000,
        gas_limit: 30_000_000,
        base_fee: U256::from_u64(7),
        coinbase: [0; 20],
        prevrandao: [0; 32],
        parent_hash: [0; 32],
        parent_beacon_block_root: None,
        transactions: &[],
        senders: executor::Senders::Unknown,
    };
    let plan = crate::Plan {
        chain: crate::Chain::Base { config, input: &input },
        context,
        units: Vec::new(),
        hash: Some([0x22; 32]),
    };
    assert_eq!(plan.location(0).transaction, None);
    assert_eq!(plan.location(usize::MAX).transaction, None);
    let readers = NoReaders;
    let job = crate::Job { readers: &readers, natives: &NoNatives, pulse: &Steady, most_bytes: 1 << 20, workers: 1 };
    let ledger = crate::Ledger::default();
    assert_eq!(crate::build(&plan, &job, 1).err(), Some(Trouble::Missing));
    assert_eq!(crate::trace_one(&plan, &job, &ledger, 0, &Tracer::Noop, &NOWHERE).err(), Some(Trouble::Missing));
    assert_eq!(crate::frames_of_one(&plan, &job, &ledger, 0, None).err(), Some(Trouble::Missing));
}

#[test]
fn malformed_frames_fail_instead_of_serializing_a_different_trace() {
    use crate::calls::write_calls;
    use crate::flat::{write_flat, write_frames, Wanted};
    use crate::frames::Frames;
    use crate::run::Settled;
    use evm::{Entered, FrameKind};
    use json::Writer;

    let root = Entered {
        kind: FrameKind::Call, depth: 0, from: address(SENDER), to: address(COINBASE), input: &[],
        value: U256::ZERO, gas: 100_000, state_gas: 0, native: false, logs: 0,
    };
    let child = Entered { depth: 1, input: b"child", ..root };
    let settled = Settled {
        gas_limit: 100_000, gas_used: 20_000, amsterdam: false,
        block_execution: 20_000, block_state: 0, refund: 0, first_log: 0,
    };
    let mut frames = Frames::new(4096, false);
    frames.enter(&root);
    frames.enter(&child);
    frames.all[1].parent = 2;

    assert_eq!(write_flat(&mut Writer::new(), &frames, true, false, &settled, &NOWHERE), Err(Trouble::BadFrame));
    assert_eq!(write_frames(&mut Writer::new(), &frames, &Wanted::all(), &settled, &NOWHERE, &mut Vec::new()), Err(Trouble::BadFrame));
    assert_eq!(write_calls(&mut Writer::new(), &frames, &[], false, false, &settled), Err(Trouble::BadFrame));

    let mut other = Frames::new(4096, false);
    other.enter(&root);
    other.all[0].output = frames.all[1].input;
    assert_eq!(write_flat(&mut Writer::new(), &other, true, false, &settled, &NOWHERE), Err(Trouble::BadFrame));
    assert_eq!(write_frames(&mut Writer::new(), &other, &Wanted::all(), &settled, &NOWHERE, &mut Vec::new()), Err(Trouble::BadFrame));
    assert_eq!(write_calls(&mut Writer::new(), &other, &[], false, false, &settled), Err(Trouble::BadFrame));
}
