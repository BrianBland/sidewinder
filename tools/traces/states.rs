use std::io::Write as _;

use eest::{PostEntry, StateTest};
use evm::{AccountInfo, NoNatives};
use json::{Document, Writer};
use tracer::{Bench, Location, Steady, Tracer, Trouble, Unit};

use crate::{World, MOST_BYTES};

fn world_of(test: &StateTest) -> World {
    let mut world = World::default();
    for account in test.pre.iter() {
        let code_hash = keccak::keccak256(&account.code);
        world.accounts.insert(account.address, AccountInfo { balance: account.balance, nonce: account.nonce, code_hash });
        world.codes.insert(code_hash, account.code.clone());
        for (slot, value) in account.storage.iter() {
            world.slots.insert((account.address, slot.0), *value);
        }
    }
    world
}

fn answers(test: &StateTest, post: &PostEntry, tracers: &[Tracer]) -> Result<Vec<Vec<u8>>, String> {
    let (context, _) = eest::block_context(test, post.fork);
    let world = world_of(test);
    let raw = post.tx_bytes.as_ref().ok_or("no transaction")?;
    let tx = types::decode(raw).map_err(|error| format!("{error:?}"))?;
    let sender = executor::recover_sender(&tx).ok_or("no sender")?;
    let unit = Unit { tx, sender, hash: keccak::keccak256(raw) };
    let mut bench = Bench::new(&context, &NoNatives, &Steady, MOST_BYTES);
    let nowhere = Location { block: None, transaction: None };
    let mut texts = Vec::new();
    for tracer in tracers {
        match bench.trace(&world, &unit, tracer, 0, &nowhere) {
            Ok((_, text)) => texts.push(text),
            Err(Trouble::Refused(error)) => return Err(format!("refused: {error:?}")),
            Err(trouble) => return Err(format!("{trouble:?}")),
        }
    }
    Ok(texts)
}

pub fn run(path: &str, options: &[String], posts: &[usize]) {
    let bytes = std::fs::read(path).expect("a fixture file");
    let tests = eest::decode_fixture_file(&bytes).expect("a fixture");
    let mut tracers = Vec::new();
    for text in options {
        let document = Document::parse(text.as_bytes()).expect("tracer options");
        match Tracer::parse(Some(&document.root())) {
            Ok(tracer) => tracers.push(tracer),
            Err(text) => panic!("{}", String::from_utf8_lossy(&text)),
        }
    }
    let mut at = 0;
    let mut out = std::io::stdout().lock();
    for decoded in tests.iter() {
        let Ok(test) = &decoded.test else { continue };
        for post in test.posts.iter() {
            let wanted = posts.is_empty() || posts.contains(&at);
            at += 1;
            if !wanted {
                continue;
            }
            let mut writer = Writer::new();
            writer.begin_object();
            writer.key(b"at");
            writer.number_u64(at as u64 - 1);
            writer.key(b"name");
            writer.string(&decoded.name);
            match answers(test, post, &tracers) {
                Ok(texts) => {
                    writer.key(b"answers");
                    writer.begin_array();
                    texts.iter().for_each(|text| writer.raw(text));
                    writer.end_array();
                }
                Err(reason) => {
                    writer.key(b"refused");
                    writer.string(reason.as_bytes());
                }
            }
            writer.end_object();
            out.write_all(writer.as_slice()).and_then(|()| out.write_all(b"\n")).expect("an open output");
        }
    }
}
