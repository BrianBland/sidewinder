use coil::store::Store;
use rootd::{Config, RootState};
use std::io::Write;
use std::time::Instant;
use sysraw::PageBacking;

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

fn unhex(text: &str, out: &mut [u8]) {
    let text = text.trim_start_matches("0x");
    let bytes = text.as_bytes();
    assert!(bytes.len() == out.len() * 2, "bad hex length: {}", text);
    for index in 0..out.len() {
        out[index] = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap();
    }
}

fn text(flags: &[String], name: &str) -> Option<String> {
    let at = flags.iter().position(|flag| flag == name)?;
    Some(flags.get(at + 1).unwrap_or_else(|| panic!("{name} needs a value")).clone())
}

fn required(flags: &[String], name: &str) -> String {
    text(flags, name).unwrap_or_else(|| panic!("{name} is missing"))
}

fn number(flags: &[String], name: &str, default: u64) -> u64 {
    match text(flags, name) {
        Some(value) => value.parse().unwrap_or_else(|_| panic!("{name} needs a number")),
        None => default,
    }
}

fn store_config(pool_pages: usize) -> coil::Config {
    let mut config = coil::Config::new();
    config.pool_pages = pool_pages;
    config.backing = PageBacking::Transparent;
    config
}

fn open_store(prefix: &str, overlay: &str, pool_pages: usize) -> Store {
    let started = Instant::now();
    let store = Store::open_overlay(prefix.as_bytes(), overlay.as_bytes(), store_config(pool_pages)).expect("open overlay");
    println!("store open {:.2}s pages {}", started.elapsed().as_secs_f64(), store.allocated_pages().expect("invalid page accounting"));
    store
}

fn resident_megabytes() -> u64 {
    let text = std::fs::read_to_string("/proc/self/status").expect("/proc/self/status");
    for line in text.lines() {
        if line.starts_with("VmRSS:") {
            let digits: String = line.chars().filter(|c| c.is_ascii_digit()).collect();
            return digits.parse::<u64>().unwrap_or(0) / 1024;
        }
    }
    0
}

fn report_state(label: &str, state: &RootState) {
    println!(
        "{} root 0x{} block {} account_depth {} account_count {} tracked_storage_tries {} arena_used_mb {} rss_mb {}",
        label,
        hex(&state.root()),
        state.block(),
        state.account_trie().depth,
        state.account_trie().count,
        state.tracked_storage_tries(),
        state.arena_used() >> 20,
        resident_megabytes()
    );
    std::io::stdout().flush().unwrap();
}

fn main() {
    let flags: Vec<String> = std::env::args().skip(1).collect();
    let prefix = required(&flags, "--store");
    let overlay = required(&flags, "--overlay");
    let snapshot = required(&flags, "--snapshot");
    let mut wanted = [0u8; 32];
    unhex(&required(&flags, "--expected"), &mut wanted);
    let mut config = Config::new();
    config.account_leaves = 1;
    config.storage_leaves = 8;
    config.arena_bytes = (number(&flags, "--arena-gb", 16) as usize) << 30;
    config.backing = PageBacking::Transparent;
    config.root_lanes = number(&flags, "--threads", 1) as usize;
    let mut store = open_store(&prefix, &overlay, (number(&flags, "--pool-gb", 8) as usize) << 18);
    let head = store.head();
    println!("store head {} hash 0x{} account_buckets {}", head.number, hex(&head.hash), store.account_buckets());
    let started = Instant::now();
    let mut state = RootState::build(&mut store, config, head.number).expect("build");
    println!("build wall {:.1}s", started.elapsed().as_secs_f64());
    report_state("built", &state);
    let same = wanted == state.root();
    println!("frontier root equals header state root: {same}");
    if !same {
        println!("RESULT FAILED");
        std::process::exit(1);
    }
    let started = Instant::now();
    state.persist(snapshot.as_bytes()).expect("save");
    println!("snapshot save {:.2}s", started.elapsed().as_secs_f64());
    println!("RESULT ok");
}
