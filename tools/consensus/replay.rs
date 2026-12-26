use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use beacon::config::Network;
use beaconstate::preset::MAINNET;
use beaconstate::{BeaconState, Config, Fork, Forms};
use statetransition::{access, context, Checks, Context};

use crate::yaml::hex;

pub fn config_for(state: &BeaconState) -> Result<(Config, &'static str), String> {
    let root = access::genesis_validators_root(state);
    let found = [("mainnet", Network::mainnet()), ("sepolia", Network::sepolia()), ("hoodi", Network::hoodi())]
        .into_iter()
        .find(|entry| entry.1.genesis_validators_root == root)
        .ok_or_else(|| format!("unknown network, genesis validators root {}", hex(&root)))?;
    let config = Config::of(&found.1).ok_or("the network has another preset or other forks")?;
    Ok((config, found.0))
}

pub fn numbered(folder: &Path, prefix: &str) -> Vec<(u64, PathBuf)> {
    let mut out: Vec<(u64, PathBuf)> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(folder) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(slot) = name.strip_prefix(prefix).and_then(|rest| rest.strip_suffix(".ssz")).and_then(|slot| slot.parse().ok()) {
                out.push((slot, entry.path()));
            }
        }
    }
    out.sort();
    out
}

fn peak_memory_mb() -> u64 {
    memory_mb("VmHWM:")
}

pub fn resident_memory_mb() -> u64 {
    memory_mb("VmRSS:")
}

fn memory_mb(key: &str) -> u64 {
    let text = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    text.lines()
        .find(|line| line.starts_with(key))
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse::<u64>().ok())
        .map(|kb| kb / 1024)
        .unwrap_or(0)
}

fn spread(label: &str, times: &mut Vec<f64>) {
    if times.is_empty() {
        println!("{label}: none");
        return;
    }
    times.sort_by(|left, right| left.total_cmp(right));
    let at = |share: f64| times[((times.len() - 1) as f64 * share).round() as usize];
    println!("{label}: {} samples, p50 {:.3} ms, p99 {:.3} ms, max {:.3} ms", times.len(), at(0.5), at(0.99), times[times.len() - 1]);
}

fn pass(folder: &Path, signatures: bool, threads: usize, undo: bool, most: usize) -> Result<bool, String> {
    let states = numbered(folder, "state-");
    let (start_slot, state_path) = states.first().ok_or("no state-<slot>.ssz in the folder")?;
    let bytes = std::fs::read(state_path).map_err(|fault| fault.to_string())?;
    let loading = Instant::now();
    let mut loaded: Option<BeaconState> = None;
    for fork in [Fork::Fulu, Fork::Gloas] {
        let forms = Arc::new(Forms::new(&MAINNET, fork));
        if let Some(state) = BeaconState::decode(&forms, &bytes, threads) {
            loaded = Some(state);
            break;
        }
    }
    let mut state = loaded.ok_or("the state decodes as neither Fulu nor Gloas")?;
    let first_root = state.root();
    drop(bytes);
    let (config, network) = config_for(&state)?;
    println!(
        "{network} {} state of slot {start_slot}: {} validators, loaded and hashed in {:.0} ms, root {}",
        state.fork().name(),
        state.validator_count(),
        loading.elapsed().as_secs_f64() * 1000.0,
        hex(&first_root)
    );
    println!("  resident memory with the state and its hash trees {} MB", resident_memory_mb());
    let mut ctx = Context::new(&config);
    ctx.set_seed(crate::fresh_seed());
    ctx.verify = signatures;
    if signatures {
        let warming = Instant::now();
        let epoch = access::current_epoch(&config.preset, &state);
        let mut wanted = context::active_indices(&state, epoch);
        wanted.extend(context::active_indices(&state, epoch + 1));
        wanted.sort_unstable();
        wanted.dedup();
        state.warm_points(&wanted);
        println!("public keys of {} active validators decompressed and checked in {:.0} ms", wanted.len(), warming.elapsed().as_secs_f64() * 1000.0);
        println!("  resident memory with these keys {} MB", resident_memory_mb());
    }
    let checks = Checks { signatures, state_root: true, execution_valid: true };
    let mark = state.mark();
    let mut block_times: Vec<f64> = Vec::new();
    let mut slot_times: Vec<f64> = Vec::new();
    let mut boundary_times: Vec<f64> = Vec::new();
    let mut first_times: Vec<f64> = Vec::new();
    let mut after_times: Vec<f64> = Vec::new();
    let mut cold_ms: Option<f64> = None;
    let mut fine = true;
    let mut applied = 0usize;
    for (slot, path) in numbered(folder, "block-") {
        if slot <= *start_slot {
            continue;
        }
        if applied == most {
            break;
        }
        let block = std::fs::read(&path).map_err(|fault| fault.to_string())?;
        let before = access::slot(&state);
        let slots_started = Instant::now();
        if let Err(fault) = statetransition::process_slots(&mut ctx, &mut state, slot) {
            println!("slot {slot}: the slots before the block are refused: {}", fault.reason);
            fine = false;
            break;
        }
        let slots_ms = slots_started.elapsed().as_secs_f64() * 1000.0;
        let crossed = slot / config.preset.slots_per_epoch != before / config.preset.slots_per_epoch;
        if crossed {
            boundary_times.push(slots_ms);
            let hashing = Instant::now();
            state.root();
            after_times.push(hashing.elapsed().as_secs_f64() * 1000.0);
        } else {
            slot_times.push(slots_ms);
        }
        let started = Instant::now();
        match statetransition::block_transition(&mut ctx, &mut state, &block, &checks) {
            Ok(()) => {
                let ms = started.elapsed().as_secs_f64() * 1000.0;
                if cold_ms.is_none() {
                    cold_ms = Some(ms);
                } else if crossed {
                    first_times.push(ms);
                } else {
                    block_times.push(ms);
                }
                applied += 1;
            }
            Err(fault) => {
                println!("slot {slot}: refused: {}", fault.reason);
                fine = false;
                break;
            }
        }
    }
    spread("  state root after an epoch boundary, before the block", &mut after_times);
    println!("signatures {}: {applied} blocks applied, every state root as in the block: {}", if signatures { "on" } else { "off" }, fine);
    spread("  block (operations, state root, signatures if on)", &mut block_times);
    spread("  first block of an epoch", &mut first_times);
    println!("  first block after loading (nothing cached): {:.3} ms", cold_ms.unwrap_or(0.0));
    spread("  slots before a block, within an epoch", &mut slot_times);
    spread("  slots before a block, over an epoch boundary", &mut boundary_times);
    println!("  journal entries {}, resident memory {} MB, peak {} MB", state.journal_len(), resident_memory_mb(), peak_memory_mb());
    if undo {
        let undoing = Instant::now();
        let undone = state.undo_to(mark);
        let back = undone && state.root() == first_root;
        println!("  undo of all blocks in {:.0} ms, first root back: {back}", undoing.elapsed().as_secs_f64() * 1000.0);
        fine = fine && back;
    }
    Ok(fine)
}

pub fn run(words: &[String]) -> bool {
    let mut folder: Option<PathBuf> = None;
    let mut modes = vec![false, true];
    let mut threads = 8usize;
    let mut undo = true;
    let mut profile = false;
    let mut most = usize::MAX;
    let mut at = 0;
    while at < words.len() {
        match words[at].as_str() {
            "--signatures" => {
                at += 1;
                modes = match words.get(at).map(|word| word.as_str()) {
                    Some("on") => vec![true],
                    Some("off") => vec![false],
                    _ => vec![false, true],
                };
            }
            "--threads" => {
                at += 1;
                threads = words.get(at).and_then(|word| word.parse().ok()).unwrap_or(8);
            }
            "--blocks" => {
                at += 1;
                most = words.get(at).and_then(|word| word.parse().ok()).unwrap_or(usize::MAX);
            }
            "--no-undo" => undo = false,
            "--profile" => profile = true,
            path => folder = Some(PathBuf::from(path)),
        }
        at += 1;
    }
    let Some(folder) = folder else {
        eprintln!("usage: consensus_driver replay FOLDER [--signatures on|off|both] [--threads N] [--blocks N] [--no-undo] [--profile]");
        return false;
    };
    if profile {
        return match crate::profile::run(&folder, threads) {
            Ok(fine) => fine,
            Err(fault) => {
                println!("profile: {fault}");
                false
            }
        };
    }
    let mut fine = true;
    for signatures in modes {
        match pass(&folder, signatures, threads, undo, most) {
            Ok(passed) => fine = fine && passed,
            Err(fault) => {
                println!("replay: {fault}");
                fine = false;
            }
        }
    }
    fine
}
