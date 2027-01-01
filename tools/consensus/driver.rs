mod cases;
mod fork_choice;
mod gossip;
mod light;
mod names;
mod replay;
mod source;
mod yaml;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex};

use beacon::preset::{MAINNET, MINIMAL};
use beaconstate::{Config, Fork};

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
    eprintln!("usage: consensus_driver cases ARCHIVE.tar.gz... [--only RUNNER[/HANDLER]] [--fork NAME] [--preset NAME] [--threads N] [--show N]");
    eprintln!("       consensus_driver replay FOLDER [--signatures on|off|both] [--threads N] [--blocks N] [--no-undo]");
    std::process::exit(2);
}

fn envs() -> BTreeMap<(String, String), Env> {
    let mut out = BTreeMap::new();
    for (preset_name, preset, config) in [("mainnet", MAINNET, Config::mainnet()), ("minimal", MINIMAL, Config::minimal())] {
        let (fulu, fulu_names) = names::named(&preset, Fork::Fulu);
        let (gloas, gloas_names) = names::named(&preset, Fork::Gloas);
        let fulu = Arc::new(fulu);
        out.insert((preset_name.to_string(), "fulu".to_string()), Env { forms: fulu.clone(), names: fulu_names, config: config.clone(), earlier: None });
        out.insert((preset_name.to_string(), "gloas".to_string()), Env { forms: Arc::new(gloas), names: gloas_names, config, earlier: Some(fulu) });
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
    let sort = |case: &Case| -> Keep {
        if !envs.contains_key(&(case.preset.clone(), case.fork.clone())) {
            return Keep::OtherFork;
        }
        let wanted = fork.as_ref().is_none_or(|fork| *fork == case.fork)
            && preset.as_ref().is_none_or(|preset| *preset == case.preset)
            && only.as_ref().is_none_or(|only| *only == case.runner || *only == format!("{}/{}", case.runner, case.handler))
            && name.as_ref().is_none_or(|name| case.name.contains(name.as_str()));
        if wanted { Keep::Run } else { Keep::Skip }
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
            let mut emit = |case: Case, keep: Keep| match keep {
                Keep::Run => queue.push(case),
                Keep::OtherFork => *other.entry(format!("{} {}", case.preset, case.fork)).or_default() += 1,
                Keep::Skip => {}
            };
            if let Err(fault) = source::cases(path, &sort, &mut emit) {
                println!("FAILED {}: {fault}", path.display());
                read = false;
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
        _ => usage(),
    };
    std::process::exit(if fine { 0 } else { 1 });
}
