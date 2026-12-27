use std::rc::Rc;
use std::time::{Duration, Instant};

use eest::{decode_fixture_file, run_post, spec_for, L1Precompiles, MemoryState, PostEntry, StateAccount, StateTest};
use evm::{intrinsic_gas, BlockEnv, Env, ExitStatus, IntrinsicGas, Journal, Machine, Message, NativeSet, NoNatives, Spec, TxEnv};
use forge::{Compiled, Engine};
use u256::U256;

struct Case<'a> {
    test: &'a StateTest,
    spec: Spec,
    env: Env,
    precompiles: L1Precompiles,
    prepared: MemoryState,
    intrinsic: IntrinsicGas,
    gas_limit: u64,
    price: U256,
}

fn copy(state: &MemoryState) -> MemoryState {
    let mut out = MemoryState::new();
    out.accounts = state
        .accounts
        .iter()
        .map(|account| StateAccount {
            address: account.address,
            info: account.info,
            live: account.live,
            slots: account.slots.clone(),
            slot_index: account.slot_index.clone(),
        })
        .collect();
    out.index = state.index.clone();
    out.codes = state.codes.iter().map(|(hash, code)| (*hash, Rc::clone(code))).collect();
    out
}

impl<'a> Case<'a> {
    fn new(test: &'a StateTest, post: &PostEntry) -> Case<'a> {
        let spec = spec_for(post.fork);
        let template = &test.transaction;
        let price = template.gas_price.unwrap_or(U256::ZERO);
        let env = Env {
            chain_id: test.chain_id,
            block: BlockEnv {
                number: test.env.number,
                coinbase: test.env.coinbase,
                timestamp: test.env.timestamp,
                gas_limit: test.env.gas_limit,
                basefee: test.env.basefee,
                prevrandao: test.env.prevrandao,
                blob_basefee: U256::ONE,
                slot_number: 0,
            },
            tx: TxEnv { origin: template.sender, gas_price: price, blob_hashes: Vec::new() },
        };
        let intrinsic = intrinsic_gas(&spec, template.data[0].as_slice(), template.to.is_none(), 0, 0, 0);
        Case {
            test,
            spec,
            env,
            precompiles: L1Precompiles::new(post.fork),
            prepared: MemoryState::from_accounts(test.pre.as_slice()),
            intrinsic,
            gas_limit: template.gas_limits[0].low_u64(),
            price,
        }
    }

    fn run<N: NativeSet>(&self, machine: &mut Machine, journal: &mut Journal<MemoryState>, natives: &N) -> (u64, ExitStatus) {
        let template = &self.test.transaction;
        let (sender, _) = journal.warm_address(&template.sender);
        let nonce = journal.nonce(sender);
        assert!(journal.sub_balance(sender, self.price.mul(U256::from_u64(self.gas_limit))));
        if template.to.is_some() {
            journal.set_nonce(sender, nonce + 1);
        }
        let message = Message {
            caller: template.sender,
            to: template.to,
            value: template.values[0],
            input: template.data[0].as_slice(),
            gas_limit: self.gas_limit - self.intrinsic.standard,
        };
        let result = machine.transact(journal, &self.env, &self.precompiles, natives, &message);
        let mut used = self.gas_limit - result.gas_left;
        if result.status == ExitStatus::Success && result.gas_refund > 0 {
            used -= (result.gas_refund as u64).min(used / 5);
        }
        used = used.max(self.intrinsic.floor);
        journal.add_balance(sender, self.price.mul(U256::from_u64(self.gas_limit - used)));
        let (coinbase, _) = journal.warm_address(&self.env.block.coinbase);
        journal.add_balance(coinbase, self.price.sub(self.env.block.basefee).mul(U256::from_u64(used)));
        std::hint::black_box(journal.finalize());
        (used, result.status)
    }

    fn measure<N: NativeSet>(&self, budget: Duration, natives: &N) -> (u64, ExitStatus, f64, f64, usize) {
        let mut machine = Machine::new(self.spec);
        let mut first = Journal::new(copy(&self.prepared));
        let started = Instant::now();
        let (used, status) = self.run(&mut machine, &mut first, natives);
        let batch = (Duration::from_micros(200).as_nanos() / started.elapsed().as_nanos().max(1)).clamp(1, 64) as usize;
        let mut samples: Vec<f64> = Vec::new();
        let opened = Instant::now();
        while samples.len() < 11 || opened.elapsed() < budget {
            let mut journals: Vec<Journal<MemoryState>> = (0..batch).map(|_| Journal::new(copy(&self.prepared))).collect();
            let started = Instant::now();
            for journal in &mut journals {
                std::hint::black_box(self.run(&mut machine, journal, natives));
            }
            samples.push(started.elapsed().as_nanos() as f64 / batch as f64);
        }
        samples.sort_by(f64::total_cmp);
        (used, status, samples[samples.len() / 2], samples[0], samples.len() * batch)
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let budget = Duration::from_millis(args.next().and_then(|text| text.parse().ok()).unwrap());
    let threshold: Option<u16> = std::env::var("SW_JIT").ok().and_then(|text| text.parse().ok());
    for file in args {
        let bytes = std::fs::read(&file).unwrap();
        let stem = std::path::Path::new(&file).file_stem().unwrap().to_string_lossy().to_string();
        for decoded in decode_fixture_file(bytes.as_slice()).unwrap() {
            let name = String::from_utf8(decoded.name).unwrap();
            let test = match decoded.test {
                Ok(test) => test,
                Err(error) => panic!("{} {}: {}", stem, name, error),
            };
            let post = &test.posts[0];
            let case = Case::new(&test, post);
            let (passed, (gas, status, median, best, samples)) = match threshold {
                Some(threshold) => {
                    let engine: &'static Engine = Box::leak(Box::new(Engine::new(256 << 20, threshold).unwrap()));
                    let natives = Compiled { inner: NoNatives, engine: Some(engine) };
                    let measured = (run_post(&test, post, 0, &natives).passed, case.measure(budget, &natives));
                    let tally = engine.tally();
                    eprintln!("{}\t{} contracts, {} traces, {} bytes, {} refused, {} us", stem, tally.contracts, tally.traces, tally.bytes, tally.refused, tally.nanos / 1000);
                    measured
                }
                None => (run_post(&test, post, 0, &NoNatives).passed, case.measure(budget, &NoNatives)),
            };
            let checked = if passed { "ok" } else { "differs" };
            println!("{}\t{}\t{}\t{:?}\t{}\t{:.1}\t{:.1}\t{}", stem, name, checked, status, gas, median, best, samples);
        }
    }
}
