mod steps;

use std::io::Write;
use std::panic::{catch_unwind, AssertUnwindSafe};

use chainspec::EthereumFork;
use eest::{decode_fixture_file, explain_state, fork_named, run_post, watch_post, PostEntry, StateTest, Way};
use evm::NoNatives;
use forge::{Compiled, Engine};

struct Options {
    way: Way,
    engine: Option<&'static Engine>,
    steps: Option<String>,
    explain: bool,
    only: String,
    fork: Option<EthereumFork>,
    files: Vec<String>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold("0x".to_string(), |text, byte| format!("{text}{byte:02x}"))
}

fn run_one(options: &Options, test: &StateTest, post: &PostEntry) -> (bool, String) {
    let outcome = match (&options.steps, options.engine) {
        (None, None) => run_post(options.way, test, post, &NoNatives),
        (None, engine) => run_post(options.way, test, post, &Compiled { inner: NoNatives, engine }),
        (Some(path), _) => {
            let mut watch = steps::Steps::new();
            let outcome = watch_post(test, post, &NoNatives, &mut watch);
            watch.append(path, &outcome.state_root);
            outcome
        }
    };
    let mut detail = match &outcome.result {
        Ok((ran, gas)) => format!("success={} gas={:?}", ran.success, gas),
        Err(error) => format!("rejected={error:?}"),
    };
    if let Some(expected) = &post.expect_exception {
        detail += &format!(" expect_exception={expected}");
    }
    for (what, found, want) in [("root", outcome.state_root, post.hash), ("logs", outcome.logs_hash, post.logs)] {
        if found != want {
            detail += &format!(" {what}={} want={}", hex(&found), hex(&want));
        }
    }
    if options.explain && !outcome.passed {
        detail += &format!(" explain={}", explain_state(&post.state, outcome.state).replace('\n', "|"));
    }
    (outcome.passed, detail)
}

fn options() -> Options {
    let mut options = Options { way: Way::Direct, engine: None, steps: None, explain: false, only: String::new(), fork: None, files: Vec::new() };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || match args.next() {
            Some(value) => value,
            None => panic!("{arg} takes a value"),
        };
        match arg.as_str() {
            "--explain" => options.explain = true,
            "--way" => {
                let name = value();
                let way = [Way::Direct, Way::Absolute, Way::Committed, Way::Traced].into_iter().find(|way| format!("{way:?}").eq_ignore_ascii_case(&name));
                options.way = way.expect("one of direct, absolute, committed, traced");
            }
            "--jit" => {
                let engine = Engine::new(512 << 20, value().parse().expect("a number of visits")).expect("room for machine code");
                options.engine = Some(Box::leak(Box::new(engine)));
            }
            "--steps" => options.steps = Some(value()),
            "--only" => options.only = value(),
            "--fork" => options.fork = Some(fork_named(value().as_bytes()).expect("the name of a fork")),
            _ => options.files.push(arg),
        }
    }
    options
}

fn message(payload: Box<dyn std::any::Any + Send>) -> String {
    let text = payload.downcast_ref::<&str>().map(|text| text.to_string());
    text.or_else(|| payload.downcast_ref::<String>().cloned()).unwrap_or_else(|| "unknown".to_string())
}

fn run_file(options: &Options, file: &str, out: &mut impl Write) -> std::io::Result<()> {
    let found = std::fs::read(file).map_err(|error| error.to_string()).and_then(|bytes| decode_fixture_file(&bytes));
    let tests = match found {
        Ok(tests) => tests,
        Err(error) => return writeln!(out, "R\tFAIL\t-\t{file}\t-\t0\t{error}"),
    };
    for decoded in &tests {
        let name = String::from_utf8_lossy(&decoded.name);
        if !name.contains(&options.only) {
            continue;
        }
        let test = match &decoded.test {
            Ok(test) => test,
            Err(error) => {
                writeln!(out, "R\tFAIL\t-\t{file}\t{name}\t0\tdecode error: {error}")?;
                continue;
            }
        };
        for (label, cases) in &test.skipped {
            writeln!(out, "S\t{}\t{cases}", String::from_utf8_lossy(label))?;
        }
        for (at, post) in test.posts.iter().enumerate().filter(|(_, post)| options.fork.is_none_or(|wanted| wanted == post.fork)) {
            let ordinal = test.posts[..at].iter().filter(|earlier| earlier.fork == post.fork).count();
            let ran = catch_unwind(AssertUnwindSafe(|| run_one(options, test, post)));
            let (passed, detail) = match ran {
                Ok(judged) => judged,
                Err(payload) => (false, format!("panic: {}", message(payload))),
            };
            writeln!(out, "R\t{}\t{:?}\t{file}\t{name}\t{ordinal}\t{detail}", if passed { "PASS" } else { "FAIL" }, post.fork)?;
        }
    }
    Ok(())
}

fn main() {
    let options = options();
    std::panic::set_hook(Box::new(|_| {}));
    let mut out = std::io::stdout().lock();
    for file in &options.files {
        run_file(&options, file, &mut out).and_then(|()| out.flush()).expect("an open output");
    }
}
