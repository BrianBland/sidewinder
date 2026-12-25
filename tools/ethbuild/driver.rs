mod stage;

use std::time::{Duration, Instant};

use ethbuilder::Built;
use ethsim::{Chain, Era, Mood, World};
use json::Writer;
use stage::{until, within, Stage, RECIPIENT};

fn millis(time: Duration) -> f64 {
    time.as_secs_f64() * 1e3
}

fn middle(mut times: Vec<f64>) -> f64 {
    times.sort_by(f64::total_cmp);
    times.get(times.len() / 2).copied().unwrap_or(f64::NAN)
}

fn speed(era: Era, megagas: u64, rounds: usize, workers: usize, pool: usize) {
    let gas_limit = megagas * 1_000_000;
    let mut stage = Stage::new(era, Mood::Calm, 7, gas_limit, 20_000.max(pool as u32), 16, workers);
    let each = (megagas * 40) as usize;
    let first = pool.max(each * 2);
    let (taken, spent) = stage.fill(first);
    println!("pool\ttaken={}\tus_each={:.2}", taken, spent.as_secs_f64() * 1e6 / first as f64);
    for ahead in [Duration::ZERO, Duration::from_millis(1_500)] {
        let mut columns: Vec<Vec<f64>> = vec![Vec::new(); 15];
        let (mut gas, mut count, mut value) = (0, 0, 0);
        for _ in 0..rounds {
            stage.stand();
            std::thread::sleep(ahead);
            let began = Instant::now();
            let id = stage.order();
            let (_, empty) = until(&stage.maker, &id, |_| true);
            let (first, _) = until(&stage.maker, &id, |built| !built.transactions.is_empty());
            let full = began.elapsed();
            let known = first.value;
            let better = loop {
                let _ = stage.fill(each / 50);
                if let Some((better, _)) = within(&stage.maker, &id, Duration::from_millis(400), |built| known.lt(built.value)) {
                    break better;
                }
            };
            let improved = stage.maker.counts().improve_nanos.load(std::sync::atomic::Ordering::Relaxed) as f64 / 1e6;
            let asked = Instant::now();
            let fetched = stage.maker.payload(&id).expect("a payload");
            let fetch = asked.elapsed();
            let parts = [first.times.read, first.times.run, first.times.plan, first.times.open, first.times.commit, first.times.close, first.times.root, first.times.seal];
            let again = better.times.commit + better.times.close + better.times.root;
            for (column, value) in columns.iter_mut().zip([millis(empty), millis(full), improved, millis(fetch) * 1e3].into_iter().chain(parts.map(millis)).chain([first.times.again as f64, millis(again)])) {
                column.push(value);
            }
            let verdict = stage.judge(&fetched, &RECIPIENT);
            (gas, count, value) = (gas + fetched.gas_used / 1_000_000, count + fetched.transactions.len(), value + fetched.value.low_u128() / 1_000_000_000_000);
            stage.go_on(&fetched, verdict.chain);
            let _ = stage.fill(each);
        }
        let names = ["empty_ms", "full_ms", "improve_ms", "get_us", "read", "run", "plan", "open", "commit", "close", "root", "seal", "again", "improved_parts_ms"];
        print!("build\t{era:?}\tgas={megagas}M\tahead_ms={}\tfilled={}M\ttxs={}\tvalue={}", ahead.as_millis(), gas / rounds as u64, count / rounds, value / rounds as u128);
        names.iter().zip(columns).for_each(|(name, times)| print!("\t{name}={:.2}/{:.2}", times.iter().copied().fold(f64::INFINITY, f64::min), middle(times)));
        println!();
    }
}

fn alloc(out: &mut Writer, world: &World) {
    out.begin_object();
    world.each(|address, info, code, slots| {
        out.key(format!("0x{}", hex(address)).as_bytes());
        out.begin_object();
        out.key(b"nonce");
        out.quantity_u64(info.nonce);
        out.key(b"balance");
        out.hex_bytes(&info.balance.to_be_bytes());
        out.key(b"code");
        out.hex_bytes(code);
        out.key(b"storage");
        out.begin_object();
        for (slot, value) in slots {
            out.key(format!("0x{}", hex(&slot.to_be_bytes())).as_bytes());
            out.hex_bytes(&value.to_be_bytes());
        }
        out.end_object();
        out.end_object();
    });
    out.end_object();
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn case(before: &Chain, era: Era, built: &Built) -> Vec<u8> {
    let raws: Vec<&[u8]> = built.transactions.iter().map(|tx| tx.raw.as_slice()).collect();
    let header = types::decode_header(&built.header).expect("header");
    let mut block: Vec<u8> = Vec::new();
    ethereum::EthBlock::assemble(header, raws, built.withdrawals.clone()).encode(&mut block);
    let mut out = Writer::new();
    out.begin_object();
    out.key(b"era");
    out.string(format!("{era:?}").as_bytes());
    for (name, bytes) in [(&b"parent"[..], before.header.as_slice()), (b"block", &block), (b"list", built.list.as_deref().unwrap_or(&[])), (b"hash", &built.hash), (b"value", &built.value.to_be_bytes())] {
        out.key(name);
        out.hex_bytes(bytes);
    }
    out.key(b"requests");
    out.begin_array();
    built.requests.iter().for_each(|request| out.hex_bytes(request));
    out.end_array();
    out.key(b"alloc");
    alloc(&mut out, &before.world);
    out.end_object();
    out.into_bytes()
}

fn cases(directory: &str, count: usize, seed: u64) {
    let mut total = 0;
    for index in 0..count {
        let era = Era::ALL[index % 3];
        let gas_limit = [3_000_000, 12_000_000, 36_000_000][index / 3 % 3];
        let mut stage = Stage::new(era, Mood::Hostile, seed + index as u64, gas_limit, 24, 2, 2);
        for turn in 0..3 {
            stage.stand();
            let _ = stage.fill(60);
            let id = stage.order();
            let _ = until(&stage.maker, &id, |built| !built.transactions.is_empty());
            std::thread::sleep(Duration::from_millis(25));
            let built = stage.maker.payload(&id).expect("a payload");
            std::fs::write(format!("{directory}/{index:03}-{turn}.json"), case(&stage.chain, era, &built)).expect("the directory of the cases");
            total += built.transactions.len();
            let verdict = stage.judge(&built, &RECIPIENT);
            stage.go_on(&built, verdict.chain);
        }
    }
    println!("cases={}\ttransactions={}", count * 3, total);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let number = |at: usize, otherwise: u64| args.get(at).and_then(|text| text.parse().ok()).unwrap_or(otherwise);
    let era = |at: usize| match args.get(at).map(String::as_str) {
        Some("prague") => Era::Prague,
        Some("osaka") => Era::Osaka,
        _ => Era::Amsterdam,
    };
    match args.first().map(String::as_str) {
        Some("speed") => speed(era(1), number(2, 60), number(3, 9) as usize, number(4, 4) as usize, number(5, 0) as usize),
        Some("cases") => cases(args.get(1).map_or(".", String::as_str), number(2, 9) as usize, number(3, 1)),
        _ => println!("ethbuild speed prague|osaka|amsterdam MEGAGAS ROUNDS WORKERS POOL | ethbuild cases DIRECTORY COUNT SEED"),
    }
}
