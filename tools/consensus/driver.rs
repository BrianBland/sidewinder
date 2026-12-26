mod archive;
mod cases;
mod chain;
mod fork_choice;
mod gossip;
mod profile;
mod replay;
mod source;
mod speed;
mod steps;
mod tree;
mod walk;
mod yaml;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex};

use beaconstate::preset::{MAINNET, MINIMAL};
use beaconstate::{Config, Fork, Forms};

use cases::{Env, Outcome};
use source::{Case, Keep};

const WAITING_AT_MOST: usize = 256;

struct Queue {
    held: Mutex<(VecDeque<Case>, bool)>,
    ready: Condvar,
    room: Condvar,
}

impl Queue {
    fn new() -> Queue {
        Queue { held: Mutex::new((VecDeque::new(), false)), ready: Condvar::new(), room: Condvar::new() }
    }

    fn push(&self, case: Case) {
        let mut held = self.held.lock().unwrap();
        while held.0.len() >= WAITING_AT_MOST {
            held = self.room.wait(held).unwrap();
        }
        held.0.push_back(case);
        self.ready.notify_one();
    }

    fn close(&self) {
        self.held.lock().unwrap().1 = true;
        self.ready.notify_all();
    }

    fn pop(&self) -> Option<Case> {
        let mut held = self.held.lock().unwrap();
        loop {
            if let Some(case) = held.0.pop_front() {
                self.room.notify_one();
                return Some(case);
            }
            if held.1 {
                return None;
            }
            held = self.ready.wait(held).unwrap();
        }
    }
}

#[derive(Default, Clone, Copy)]
struct Count {
    run: usize,
    passed: usize,
    failed: usize,
    not_covered: usize,
}

fn usage() -> ! {
    eprintln!("usage: consensus_driver cases FOLDER|ARCHIVE.tar.gz... [--only RUNNER[/HANDLER]] [--fork NAME] [--preset NAME] [--threads N] [--show N]");
    eprintln!("       consensus_driver walk FOLDER [HOPS]");
    eprintln!("       consensus_driver chain FOLDER");
    eprintln!("       consensus_driver gossip-speed [--block FILE.ssz_snappy] [--count N] [--threads N]");
    std::process::exit(2);
}

fn envs() -> BTreeMap<(String, String), Env> {
    let mut out = BTreeMap::new();
    for (preset_name, preset, config) in [("mainnet", MAINNET, Config::mainnet()), ("minimal", MINIMAL, Config::minimal())] {
        let fulu = Arc::new(Forms::new(&preset, Fork::Fulu));
        let gloas = Arc::new(Forms::new(&preset, Fork::Gloas));
        out.insert((preset_name.to_string(), "fulu".to_string()), Env { forms: fulu.clone(), config: config.clone(), earlier: None });
        out.insert((preset_name.to_string(), "gloas".to_string()), Env { forms: gloas, config: config.clone(), earlier: Some(fulu) });
    }
    out
}

fn run_cases(words: &[String]) -> bool {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut only: Option<String> = None;
    let mut fork: Option<String> = None;
    let mut preset: Option<String> = None;
    let mut name: Option<String> = None;
    let mut threads = std::thread::available_parallelism().map(|count| count.get()).unwrap_or(4);
    let mut show: usize = 40;
    let mut at = 0;
    while at < words.len() {
        let word = words[at].clone();
        let mut option = |target: &mut Option<String>| {
            at += 1;
            *target = words.get(at).cloned();
        };
        match word.as_str() {
            "--only" => option(&mut only),
            "--fork" => option(&mut fork),
            "--preset" => option(&mut preset),
            "--case" => option(&mut name),
            "--threads" => {
                at += 1;
                threads = words.get(at).and_then(|word| word.parse().ok()).unwrap_or_else(|| usage());
            }
            "--show" => {
                at += 1;
                show = words.get(at).and_then(|word| word.parse().ok()).unwrap_or_else(|| usage());
            }
            path => paths.push(PathBuf::from(path)),
        }
        at += 1;
    }
    if paths.is_empty() {
        usage();
    }
    let envs = envs();
    let sort = |parts: &[&str]| -> Keep {
        if !envs.contains_key(&(parts[0].to_string(), parts[1].to_string())) {
            return Keep::OtherFork;
        }
        if fork.as_ref().is_some_and(|fork| fork != parts[1]) || preset.as_ref().is_some_and(|preset| preset != parts[0]) {
            return Keep::Skip;
        }
        if let Some(only) = &only {
            let wanted = match only.split_once('/') {
                Some((runner, handler)) => parts[2] == runner && parts[3] == handler,
                None => parts[2] == only,
            };
            if !wanted {
                return Keep::Skip;
            }
        }
        if name.as_ref().is_some_and(|name| !parts[5].contains(name.as_str())) {
            return Keep::Skip;
        }
        Keep::Run
    };
    let queue = Queue::new();
    let tally: Mutex<BTreeMap<(String, String, String, String), Count>> = Mutex::new(BTreeMap::new());
    let failures: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let reasons: Mutex<BTreeMap<String, usize>> = Mutex::new(BTreeMap::new());
    let (other, read) = std::thread::scope(|scope| {
        for _ in 0..threads.max(1) {
            scope.spawn(|| {
                while let Some(case) = queue.pop() {
                    let case = &case;
                    let env = &envs[&(case.preset.clone(), case.fork.clone())];
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cases::run_case(case, env)));
                    let key = (case.fork.clone(), case.preset.clone(), case.runner.clone(), case.handler.clone());
                    let mut tally = tally.lock().unwrap();
                    let count = tally.entry(key).or_default();
                    match result {
                        Ok(Outcome::Passed) => {
                            count.run += 1;
                            count.passed += 1;
                        }
                        Ok(Outcome::NotCovered(reason)) => {
                            count.not_covered += 1;
                            *reasons.lock().unwrap().entry(format!("{} {}: {reason}", case.fork, case.runner)).or_default() += 1;
                        }
                        Ok(Outcome::Failed(fault)) => {
                            count.run += 1;
                            count.failed += 1;
                            failures.lock().unwrap().push(format!("{}: {fault}", case.label()));
                        }
                        Err(_) => {
                            count.run += 1;
                            count.failed += 1;
                            failures.lock().unwrap().push(format!("{}: panic", case.label()));
                        }
                    }
                }
            });
        }
        let mut other: BTreeMap<String, usize> = BTreeMap::new();
        let mut read = true;
        for path in &paths {
            let mut count_other = |preset: &str, fork: &str| *other.entry(format!("{preset} {fork}")).or_default() += 1;
            if path.is_file() {
                if let Err(fault) = source::archive_cases(path, &sort, &mut |case| queue.push(case), &mut count_other) {
                    println!("FAILED {}: {fault}", path.display());
                    read = false;
                }
                continue;
            }
            let mut all: Vec<Case> = Vec::new();
            source::folder_cases(path, &mut all);
            for case in all {
                match sort(&[case.preset.as_str(), case.fork.as_str(), case.runner.as_str(), case.handler.as_str(), case.suite.as_str(), case.name.as_str()]) {
                    Keep::Run => queue.push(case),
                    Keep::OtherFork => count_other(&case.preset, &case.fork),
                    Keep::Skip => {}
                }
            }
        }
        queue.close();
        (other, read)
    });
    let tally = tally.into_inner().unwrap();
    let mut total = Count::default();
    let mut runners: BTreeMap<(String, String, String), Count> = BTreeMap::new();
    for ((fork, preset, runner, handler), count) in &tally {
        if runner != "ssz_static" || count.failed > 0 {
            println!(
                "{fork:6} {preset:8} {:48} run {:6} passed {:6} failed {:6} not covered {:6}",
                format!("{runner}/{handler}"),
                count.run,
                count.passed,
                count.failed,
                count.not_covered
            );
        }
        let sum = runners.entry((fork.clone(), preset.clone(), runner.clone())).or_default();
        for target in [sum, &mut total] {
            target.run += count.run;
            target.passed += count.passed;
            target.failed += count.failed;
            target.not_covered += count.not_covered;
        }
    }
    println!();
    for ((fork, preset, runner), count) in &runners {
        let handlers = tally.keys().filter(|key| key.0 == *fork && key.1 == *preset && key.2 == *runner).count();
        println!(
            "{fork:6} {preset:8} {:48} run {:6} passed {:6} failed {:6} not covered {:6}",
            format!("{runner} ({handlers} handlers)"),
            count.run,
            count.passed,
            count.failed,
            count.not_covered
        );
    }
    println!();
    for (reason, count) in reasons.into_inner().unwrap() {
        println!("not covered: {reason}: {count} cases");
    }
    for (kind, count) in &other {
        println!("other fork, not run: {kind}: {count} cases");
    }
    let mut failures = failures.into_inner().unwrap();
    failures.sort();
    for failure in failures.iter().take(show) {
        println!("FAILED {failure}");
    }
    if failures.len() > show {
        println!("... and {} more failures", failures.len() - show);
    }
    let accepted = cases::ENVELOPES_ACCEPTED.load(Ordering::Relaxed);
    let refused = cases::ENVELOPES_REFUSED.load(Ordering::Relaxed);
    if accepted + refused > 0 {
        println!("envelopes in the gloas fork_choice cases: {accepted} accepted and {refused} refused, as the cases say");
    }
    let bent_refused = cases::BENT_REFUSED.load(Ordering::Relaxed);
    let bent_applied = cases::BENT_APPLIED.load(Ordering::Relaxed);
    if bent_refused + bent_applied > 0 {
        println!("bent copies of the blocks: {bent_refused} refused, {bent_applied} applied and undone, the state as before after each");
    }
    println!("total: run {} passed {} failed {} not covered {}", total.run, total.passed, total.failed, total.not_covered);
    read && total.failed == 0 && total.run > 0
}

pub fn fresh_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    if sys::file::fill_random(&mut seed).is_err() {
        eprintln!("no random bytes from the system");
        std::process::exit(2);
    }
    seed
}

fn main() {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let fine = match words.first().map(|word| word.as_str()) {
        Some("cases") => run_cases(&words[1..]),
        Some("replay") => replay::run(&words[1..]),
        Some("walk") if words.len() > 1 => walk::run(&words[1..]),
        Some("chain") if words.len() > 1 => chain::run(&words[1..]),
        Some("gossip-speed") => speed::run(&words[1..]),
        _ => usage(),
    };
    std::process::exit(if fine { 0 } else { 1 });
}
