use evm::{AccountInfo, Address, B256};
use json::Document;
use sched::StateReader;
use tracer::{Chain, Families, Job, Plan, Prestate, Steady, StepOptions, Tracer, Trouble};
use u256::U256;

use crate::blocks::{Call, Scene};
use crate::chain::LATEST;
use crate::world::{programs, State, Take};

const MOST_BYTES: usize = 2 << 20;
const DEEPEST: usize = 8192;

struct Handle<'s>(&'s State);

impl StateReader for Handle<'_> {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        self.0.account(address)
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        self.0.storage(address, slot)
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        self.0.code(code_hash)
    }

    fn block_hash(&self, number: u64) -> Option<B256> {
        self.0.block_hash(number)
    }
}

impl<'s> tracer::Readers for Handle<'s> {
    type Reader = Handle<'s>;

    fn reader(&self) -> Option<Handle<'s>> {
        Some(Handle(self.0))
    }
}

fn tracer_from(kind: u8, bits: u8) -> Tracer {
    let bit = |at: u8| bits >> at & 1 == 1;
    match kind % 9 {
        0 | 1 => Tracer::Steps(StepOptions { disable_stack: bit(0), disable_storage: bit(1), enable_memory: bit(2), enable_return_data: bit(3), limit: if bit(4) { 5000 } else { 0 } }),
        2 => Tracer::Calls { top_only: bit(0), with_log: bit(1) },
        3 => Tracer::Flat { natives: bit(0), convert: bit(1) },
        4 => Tracer::Selectors,
        5 => Tracer::Prestate(Prestate { diff: bit(0), disable_code: bit(1), disable_storage: bit(2), include_empty: bit(3) && !bit(0) }),
        6 | 7 => Tracer::Parity(Families { trace: bit(0), state_diff: bit(1), vm_trace: bit(2) }),
        _ => Tracer::Mux(vec![(b"callTracer".to_vec(), Tracer::Calls { top_only: bit(0), with_log: bit(1) }), (b"4byteTracer".to_vec(), Tracer::Selectors), (b"noopTracer".to_vec(), Tracer::Noop)]),
    }
}

pub fn hostile_code(input: &[u8]) -> u64 {
    let mut take = Take(input);
    let tracer = tracer_from(take.byte(), take.byte());
    let split = take.byte() as usize;
    let other = take.piece(split);
    let mut state = State::new();
    state.put([0xc0; 20], 5000, 1, take.0);
    state.put([0xc1; 20], 5000, 1, other);
    let call = |data: Vec<u8>| Call { to: Some([0xc0; 20]), value: 3, data, gas: 1_000_000, tip: 1 };
    let scene = Scene::new(state, &[call(vec![1, 2, 3, 4, 5]), call(Vec::new())]);
    let serial = match scene.serial() {
        Ok(output) => output,
        Err(error) => panic!("a valid transaction was refused: {error:?}"),
    };
    let config = &chainspec::BASE_MAINNET;
    let raws: Vec<&[u8]> = scene.raws.iter().map(Vec::as_slice).collect();
    let block = scene.input(&raws);
    let natives = native::BaseNatives::for_chain(config, LATEST);
    let plan = Plan::new(Chain::Base { config, input: &block }, Some([9; 32]), &scene.senders).expect("a block that ran has a plan");
    let base = Handle(&scene.state);
    let job = Job { readers: &base, natives: &natives, pulse: &Steady, most_bytes: MOST_BYTES, workers: 1 };
    let first = tracer::trace_all(&plan, &job, None, &tracer);
    let ledger = tracer::build(&plan, &job, plan.units.len()).expect("a block that ran runs again");
    let mut digest = fuzz_engine::Digest::new();
    let mut logs = 0;
    for (at, receipt) in serial.receipts.iter().enumerate() {
        assert_eq!(ledger.first_log(at), logs, "logs before {at}");
        logs += receipt.logs.len() as u64;
        let past = ledger.versions.at(at as u32 + 1, &base);
        let mut bench = tracer::Bench::new(&plan.context, &natives, &Steady, MOST_BYTES);
        match bench.trace(&past, &plan.units[at], &tracer, ledger.first_log(at), &plan.location(at)) {
            Ok((ran, _)) => {
                assert_eq!((ran.success, ran.gas_used), (receipt.success, receipt.gas_used), "a traced transaction ends differently");
                assert!(ran.logs == receipt.logs, "a traced transaction logs differently");
            }
            Err(Trouble::TooLarge) => digest.word(1),
            Err(trouble) => panic!("{trouble:?}"),
        }
    }
    let again = tracer::trace_all(&plan, &job, Some(&ledger), &tracer);
    match (first, again) {
        (Ok((first, _)), Ok((again, _))) => {
            for (at, (one, two)) in first.iter().zip(&again).enumerate() {
                assert!(one.text == two.text, "the first trace of {at} differs from the second");
                assert!(one.text.len() <= MOST_BYTES);
                assert!(Document::parse_with_max_depth(&one.text, DEEPEST).is_ok(), "the trace of {at} is not JSON");
                digest.bytes(&one.text);
            }
        }
        (Err(Trouble::TooLarge), Err(Trouble::TooLarge)) => digest.word(2),
        (first, again) => panic!("{:?} and {:?}", first.err(), again.err()),
    }
    digest.finish()
}

pub fn code_seeds() -> Vec<Vec<u8>> {
    let mut codes = programs();
    let deep = [vec![0x5f; 5], vec![0x73], vec![0xc0; 20], vec![0x5a, 0xf1, 0x00]].concat();
    let bomb = [vec![0x62, 0x01, 0x00, 0x00, 0x5f, 0x5f, 0x5f, 0x5f, 0x73], vec![0xc1; 20], vec![0x5a, 0xf1, 0x5b, 0x59, 0x5f, 0xfd]].concat();
    let memory = vec![0x5b, 0x59, 0x51, 0x50, 0x5f, 0x56];
    let founds = vec![0x5b, 0x36, 0x5f, 0x5f, 0x39, 0x59, 0x5f, 0x5f, 0xf0, 0x50, 0x33, 0xff];
    codes.extend([deep, bomb, memory, founds]);
    let mut seeds = Vec::new();
    for (index, code) in codes.iter().enumerate() {
        for kind in 0..9u8 {
            let other = &codes[(index + 1) % codes.len()];
            let other = &other[..other.len().min(255)];
            seeds.push([&[kind, 0x07u8.rotate_left(index as u32), other.len() as u8], other, code].concat());
        }
    }
    seeds
}

pub fn options(input: &[u8]) -> u64 {
    let Ok(document) = Document::parse(input) else { return 0 };
    let root = document.root();
    let mut digest = fuzz_engine::Digest::new();
    digest.word(match Tracer::parse(Some(&root)) {
        Ok(tracer) => 1 + tracer.steps() as u64,
        Err(text) => {
            assert!(std::str::from_utf8(&text).is_ok() && text.len() < input.len() + 100);
            3
        }
    });
    digest.word(Tracer::families(&root).is_ok() as u64);
    digest.finish()
}

pub const WORDS: &[&[u8]] = &[
    b"\"tracer\"", b"\"tracerConfig\"", b"\"callTracer\"", b"\"prestateTracer\"", b"\"muxTracer\"", b"\"flatCallTracer\"", b"\"4byteTracer\"", b"\"noopTracer\"", b"\"withLog\"",
    b"\"diffMode\"", b"\"includeEmpty\"", b"\"limit\"", b"\"trace\"", b"\"vmTrace\"", b"\"stateDiff\"", b"true", b"null", b"{}", b"function",
];

pub fn option_seeds() -> Vec<Vec<u8>> {
    [
        &b"{\"tracer\":\"callTracer\",\"tracerConfig\":{\"withLog\":true,\"onlyTopCall\":false}}"[..],
        b"{\"tracer\":\"muxTracer\",\"tracerConfig\":{\"muxTracer\":{\"callTracer\":{}},\"prestateTracer\":{\"diffMode\":true}}}",
        b"{\"enableMemory\":true,\"limit\":10,\"disableStack\":null}",
        b"{\"tracer\":\"{data: [], step: function(log) {}}\"}",
        b"[\"trace\",\"vmTrace\",\"stateDiff\"]",
    ]
    .iter()
    .map(|seed| seed.to_vec())
    .collect()
}
