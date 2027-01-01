use evm::{AccountInfo, Address, B256};
use json::Document;
use sched::StateReader;
use tracer::{Chain, Job, Plan, Prestate, Steady, StepOptions, Task, Tracer, Trouble};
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

fn tracer_from(kind: u8, bits: u8) -> Tracer {
    let bit = |at: u8| bits >> at & 1 == 1;
    match kind % 7 {
        0 | 1 => Tracer::Steps(StepOptions { disable_stack: bit(0), disable_storage: bit(1), enable_memory: bit(2), enable_return_data: bit(3), limit: if bit(4) { 5000 } else { 0 } }),
        2 => Tracer::Calls { top_only: bit(0), with_log: bit(1) },
        3 => Tracer::Flat { natives: bit(0), convert: bit(1) },
        4 => Tracer::Selectors,
        5 => Tracer::Prestate(Prestate { diff: bit(0), disable_code: bit(1), disable_storage: bit(2), include_empty: bit(3) && !bit(0) }),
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
    let job = Job { reader: &base, natives: &natives, pulse: &Steady, most_bytes: MOST_BYTES };
    let whole = job.trace_all(&plan, &tracer);
    let ledger = job.build(&plan, plan.units.len()).expect("a block that ran runs again");
    let mut digest = fuzz_engine::Digest::new();
    let mut logs = 0;
    for (at, receipt) in serial.receipts.iter().enumerate() {
        assert_eq!(ledger.first_log(at), logs, "logs before {at}");
        logs += receipt.logs.len() as u64;
        let past = ledger.versions.at(at as u32 + 1, &base);
        let mut bench = tracer::Bench::new(&plan.context, &natives, &Steady, MOST_BYTES);
        match bench.trace(&past, &Task::Unit(&plan.units[at]), &tracer) {
            Ok((ran, _)) => {
                assert_eq!((ran.success, ran.gas_used), (receipt.success, receipt.gas_used), "a traced transaction ends differently");
                assert!(ran.logs == receipt.logs, "a traced transaction logs differently");
            }
            Err(Trouble::TooLarge) => digest.word(1),
            Err(trouble) => panic!("{trouble:?}"),
        }
    }
    match whole {
        Ok((texts, _)) => {
            for (at, text) in texts.iter().enumerate() {
                assert!(job.trace_one(&plan, &ledger, at, &tracer).as_ref() == Ok(text), "transaction {at} alone is traced differently");
                assert!(text.len() <= MOST_BYTES);
                assert!(Document::parse_with_max_depth(text, DEEPEST).is_ok(), "the trace of {at} is not JSON");
                digest.bytes(text);
            }
        }
        Err(Trouble::TooLarge) => digest.word(2),
        Err(trouble) => panic!("{trouble:?}"),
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
        for kind in 0..7u8 {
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
    digest.finish()
}

pub const WORDS: &[&[u8]] = &[
    b"\"tracer\"", b"\"tracerConfig\"", b"\"callTracer\"", b"\"prestateTracer\"", b"\"muxTracer\"", b"\"flatCallTracer\"", b"\"4byteTracer\"", b"\"noopTracer\"", b"\"withLog\"",
    b"\"diffMode\"", b"\"includeEmpty\"", b"\"limit\"", b"true", b"null", b"{}", b"function",
];

pub fn option_seeds() -> Vec<Vec<u8>> {
    [
        &b"{\"tracer\":\"callTracer\",\"tracerConfig\":{\"withLog\":true,\"onlyTopCall\":false}}"[..],
        b"{\"tracer\":\"muxTracer\",\"tracerConfig\":{\"muxTracer\":{\"callTracer\":{}},\"prestateTracer\":{\"diffMode\":true}}}",
        b"{\"enableMemory\":true,\"limit\":10,\"disableStack\":null}",
        b"{\"tracer\":\"{data: [], step: function(log) {}}\"}",
    ]
    .iter()
    .map(|seed| seed.to_vec())
    .collect()
}
