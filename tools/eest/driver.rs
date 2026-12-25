mod steps;

use std::io::Write;
use std::panic::{catch_unwind, AssertUnwindSafe};

use eest::{decode_fixture_file, explain_state, run_post_by, watch_post, ForkName, PostEntry, StateTest, Way};
use evm::NoNatives;
use forge::{Compiled, Engine};

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2 + 2);
    out.push_str("0x");
    for byte in bytes {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

fn run_one(way: Way, test: &StateTest, post: &PostEntry, explain: bool, haze: u64, engine: Option<&'static Engine>, steps: Option<&str>) -> (bool, String) {
    let outcome = match engine {
        _ if steps.is_some() => {
            let mut watch = steps::Steps::new();
            let outcome = watch_post(test, post, &NoNatives, &mut watch);
            watch.append(steps.unwrap_or(""), &outcome.state_root);
            outcome
        }
        Some(engine) => run_post_by(way, test, post, haze, &Compiled { inner: NoNatives, engine: Some(engine) }),
        None => run_post_by(way, test, post, haze, &NoNatives),
    };
    let mut detail = String::new();
    match &outcome.result {
        Ok(receipt) => {
            detail.push_str(&format!("success={} gas={:?}", receipt.success, receipt.gas));
        }
        Err(rejection) => {
            detail.push_str(&format!("rejected={}", rejection.label()));
        }
    }
    match &post.expect_exception {
        Some(expected) => {
            detail.push_str(&format!(" expect_exception={}", String::from_utf8_lossy(expected)));
        }
        None => {}
    }
    if outcome.state_root != post.hash {
        detail.push_str(&format!(" root={} want={}", hex(&outcome.state_root), hex(&post.hash)));
    }
    if outcome.logs_hash != post.logs {
        detail.push_str(&format!(" logs={} want={}", hex(&outcome.logs_hash), hex(&post.logs)));
    }
    if explain && !outcome.passed {
        let text = explain_state(post.state.as_slice(), &outcome.state);
        detail.push_str(" explain=");
        detail.push_str(&String::from_utf8_lossy(text.as_slice()).replace('\n', "|"));
    }
    (outcome.passed, detail)
}

fn main() {
    let mut explain = false;
    let mut haze: u64 = 0;
    let mut way = Way::Direct;
    let mut engine: Option<&'static Engine> = None;
    let mut only: Option<String> = None;
    let mut steps: Option<String> = None;
    let mut fork_filter: Option<ForkName> = None;
    let mut files: Vec<String> = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--explain" {
            explain = true;
        } else if arg == "--haze" {
            haze = args.next().and_then(|seed| seed.parse().ok()).unwrap();
        } else if arg == "--way" {
            way = match args.next().as_deref() {
                Some("direct") => Way::Direct,
                Some("absolute") => Way::Absolute,
                Some("committed") => Way::Committed,
                Some("traced") => Way::Traced,
                other => panic!("--way {other:?}: not one of direct, absolute, committed, traced"),
            };
        } else if arg == "--jit" {
            let threshold = args.next().and_then(|text| text.parse().ok()).unwrap();
            engine = Engine::new(512 << 20, threshold).map(|engine| &*Box::leak(Box::new(engine)));
        } else if arg == "--steps" {
            steps = args.next();
        } else if arg == "--only" {
            only = args.next();
        } else if arg == "--fork" {
            fork_filter = args.next().and_then(|label| ForkName::from_label(label.as_bytes()));
        } else {
            files.push(arg);
        }
    }
    std::panic::set_hook(Box::new(|_| {}));
    let stdout = std::io::stdout();
    for file in &files {
        let mut out = stdout.lock();
        writeln!(out, "B\t{}", file).unwrap();
        out.flush().unwrap();
        let bytes = match std::fs::read(file) {
            Ok(bytes) => bytes,
            Err(error) => {
                writeln!(out, "R\tFAIL\t-\t{}\t-\t0\tread error: {}", file, error).unwrap();
                continue;
            }
        };
        let tests = match decode_fixture_file(bytes.as_slice()) {
            Ok(tests) => tests,
            Err(error) => {
                writeln!(out, "R\tFAIL\t-\t{}\t-\t0\tdecode error: {}", file, error).unwrap();
                continue;
            }
        };
        for decoded in &tests {
            let name = String::from_utf8_lossy(decoded.name.as_slice()).to_string();
            if let Some(needle) = &only {
                if !name.contains(needle.as_str()) {
                    continue;
                }
            }
            let test = match &decoded.test {
                Ok(test) => test,
                Err(error) => {
                    writeln!(out, "R\tFAIL\t-\t{}\t{}\t0\tdecode error: {}", file, name, error).unwrap();
                    continue;
                }
            };
            for (label, cases) in &test.skipped {
                writeln!(out, "S\t{}\t{}", String::from_utf8_lossy(label), cases).unwrap();
            }
            let mut ordinals = [0usize; eest::FORKS];
            for post in &test.posts {
                let ordinal = ordinals[post.fork.ordinal()];
                ordinals[post.fork.ordinal()] += 1;
                if let Some(wanted) = fork_filter {
                    if wanted != post.fork {
                        continue;
                    }
                }
                let attempt = catch_unwind(AssertUnwindSafe(|| run_one(way, test, post, explain, haze, engine, steps.as_deref())));
                let (passed, detail) = match attempt {
                    Ok(found) => found,
                    Err(payload) => {
                        let message = if let Some(text) = payload.downcast_ref::<&str>() {
                            text.to_string()
                        } else if let Some(text) = payload.downcast_ref::<String>() {
                            text.clone()
                        } else {
                            String::from("unknown")
                        };
                        (false, format!("panic: {}", message))
                    }
                };
                writeln!(
                    out,
                    "R\t{}\t{}\t{}\t{}\t{}\t{}",
                    if passed { "PASS" } else { "FAIL" },
                    post.fork.label(),
                    file,
                    name,
                    ordinal,
                    detail
                )
                .unwrap();
            }
        }
        writeln!(out, "E\t{}", file).unwrap();
        out.flush().unwrap();
    }
}
