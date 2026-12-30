use super::{op_invalid, table_for};
use crate::opcode::build_table;
use crate::chosen::contest::{contract, run_case, single};
use crate::interpreter::Choice;
use crate::types::{Bytecode, HaltReason, Spec};
use crate::{ExitStatus, InMemoryDb, NoNatives, NoPrecompiles};
use u256::U256;

const CALLER: u8 = 0x33;
const POP: u8 = 0x50;
const LEAVES: [u8; 17] =
    [0x00, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xfa, 0xfd, 0xff];

#[test]
fn calldataload_matches_plain_at_every_word_boundary() {
    for size in [0, 1, 31, 32, 33, 64] {
        for offset in (0..=size + 1).map(U256::from_u64).chain([U256([0, 1, 0, 0]), U256::MAX]) {
            let mut code = vec![0x7f];
            code.extend_from_slice(&offset.to_be_bytes());
            code.extend_from_slice(&[0x35, 0x5f, 0x52, 0x60, 32, 0x5f, 0xf3]);
            let mut case = single(Spec::osaka(), code, 100_000);
            case.input = (1..=size as u8).collect();
            assert_eq!(run_case(&case, Choice::Natural, 0), run_case(&case, Choice::Plain, 0), "{size} {offset:?}");
        }
    }
}

#[test]
fn nested_call_address_words_match_plain() {
    let mut parent = vec![0x60, 96, 0x5f, 0x5f, 0x5f, 0x5f, 0x73];
    parent.extend_from_slice(&contract(1));
    parent.extend_from_slice(&[0x61, 0xff, 0xff, 0xf1, 0x50, 0x60, 96, 0x5f, 0xf3]);
    let mut case = single(Spec::osaka(), parent, 200_000);
    case.codes.push(vec![0x30, 0x5f, 0x52, 0x32, 0x60, 32, 0x52, 0x33, 0x60, 64, 0x52, 0x60, 96, 0x5f, 0xf3]);
    let plain = run_case(&case, Choice::Plain, 0);
    assert_eq!(plain.output.len(), 96);
    assert_eq!(run_case(&case, Choice::Natural, 0), plain);
}

struct Loop {
    code: Vec<u8>,
}

impl Loop {
    fn new(filler: u8) -> Loop {
        let mut code = Vec::new();
        for _ in 0..17 {
            code.extend_from_slice(&[0x60, filler, CALLER, POP]);
        }
        code.push(0x5b);
        Loop { code }
    }

    fn put(mut self, bytes: &[u8]) -> Loop {
        self.code.extend_from_slice(bytes);
        self
    }

    fn hop(mut self, before: &[u8], jump: u8) -> Loop {
        let target = (self.code.len() + 2 + before.len() + 1) as u8;
        self.code.extend_from_slice(&[0x60, target]);
        self.code.extend_from_slice(before);
        self.code.extend_from_slice(&[jump, 0x5b]);
        self
    }

    fn close(mut self) -> Vec<u8> {
        self.code.extend_from_slice(&[0x60, 17 * 4, 0x56]);
        self.code
    }
}

fn plain_loops(spec: &Spec, filler: u8, out: &mut Vec<Vec<u8>>) {
    let table = build_table(spec);
    for op in 0x01..=0xa4u8 {
        let info = table[op as usize];
        if !info.valid || (0x56..=0x57).contains(&op) || op == 0x5b || (0x60..=0x9f).contains(&op) {
            continue;
        }
        let argument = if op == 0x3e { 0 } else { 0x20 };
        let mut body = Vec::new();
        for _ in 0..info.pops {
            body.extend_from_slice(&[0x60, argument, CALLER, POP]);
        }
        body.push(op);
        for _ in 0..info.pushes {
            body.extend_from_slice(&[CALLER, POP, POP]);
        }
        out.push(Loop::new(filler).put(&body).close());
    }
    out.push(Loop::new(filler).put(&[0x5f, CALLER, POP, POP]).close());
    out.push(Loop::new(filler).put(&[0x60, 9, CALLER, POP, POP]).close());
    out.push(Loop::new(filler).put(&[0x60, 9, 0x60, 8, CALLER, POP, POP, POP]).close());
    out.push(Loop::new(filler).put(&[0x68, 1, 2, 3, 4, 5, 6, 7, 8, 9, CALLER, POP, POP]).close());
}

fn shuffle_loops(filler: u8, out: &mut Vec<Vec<u8>>) {
    out.push(Loop::new(filler).put(&[0xe6, 128, CALLER, POP, POP]).close());
    out.push(Loop::new(filler).put(&[0x60, filler, 0xe7, 128, CALLER, POP, POP]).close());
    out.push(Loop::new(filler).put(&[0xe8, 143 ^ 0x12, CALLER, POP]).close());
}

fn push_loops(filler: u8, out: &mut Vec<Vec<u8>>) {
    for size in 1..=32u8 {
        let mut body = vec![0x5f + size];
        body.extend(std::iter::repeat_n(filler, size as usize));
        body.extend_from_slice(&[CALLER, POP, POP]);
        out.push(Loop::new(filler).put(&body).close());
    }
}

fn paired_loops(filler: u8, out: &mut Vec<Vec<u8>>) {
    for op in [0x01, 0x02, 0x03, 0x10, 0x11, 0x14, 0x16, 0x17, 0x18, 0x1b, 0x1c, 0x1d] {
        out.push(Loop::new(filler).put(&[CALLER, 0x60, 7, op, CALLER, POP, POP]).close());
    }
    for op in [0x03, 0x04, 0x06, 0x10, 0x11] {
        out.push(Loop::new(filler).put(&[CALLER, 0x60, 7, 0x90, op, CALLER, POP, POP]).close());
    }
    out.push(Loop::new(filler).put(&[CALLER, 0x5f, 0x90, 0x04, CALLER, POP, POP]).close());
    out.push(Loop::new(filler).put(&[0x60, 0x20, 0x51, CALLER, POP, POP]).close());
    out.push(Loop::new(filler).put(&[CALLER, 0x60, 0x20, 0x52]).close());
    out.push(Loop::new(filler).put(&[0x60, 0x20, 0x80, 0x51, CALLER, POP, POP, POP]).close());
    for depth in 0..16u8 {
        let dup = 0x80 + depth;
        out.push(Loop::new(filler).put(&[dup, CALLER, POP, POP]).close());
        out.push(Loop::new(filler).put(&[0x90 + depth, CALLER, POP]).close());
        out.push(Loop::new(filler).put(&[0x60, filler, CALLER, POP, 0x90 + depth, POP]).close());
        for op in [0x01, 0x02, 0x03, 0x16, 0x17, 0x18] {
            out.push(Loop::new(filler).put(&[dup, op]).close());
        }
        out.push(Loop::new(filler).put(&[dup, 0x51, CALLER, POP, POP]).close());
        out.push(Loop::new(filler).put(&[0x60, 0x20, CALLER, POP, dup, 0x52]).close());
        if depth > 0 {
            out.push(Loop::new(filler).put(&[0x60, 7, dup, 0x01, CALLER, POP, POP]).close());
        }
        out.push(Loop::new(filler).put(&[dup]).hop(&[], 0x57).close());
        out.push(Loop::new(filler).put(&[dup, 0x15]).hop(&[], 0x57).close());
    }
}

fn branch_loops(filler: u8, out: &mut Vec<Vec<u8>>) {
    out.push(Loop::new(filler).hop(&[CALLER, POP], 0x56).close());
    for value in [0u8, 1] {
        let held = [0x60, value, CALLER, POP];
        out.push(Loop::new(filler).put(&held).hop(&[], 0x57).close());
        out.push(Loop::new(filler).put(&held).hop(&[CALLER, POP], 0x57).close());
        out.push(Loop::new(filler).put(&held).put(&[0x15]).hop(&[], 0x57).close());
        for compare in 0x10..=0x14u8 {
            let pair = [0x60, value, CALLER, POP, 0x60, 1 - value, CALLER, POP, compare];
            out.push(Loop::new(filler).put(&pair).hop(&[], 0x57).close());
            out.push(Loop::new(filler).put(&pair).put(&[0x15]).hop(&[], 0x57).close());
        }
    }
    out.push(Loop::new(filler).put(&[0x5f, CALLER, POP, 0x60, 0xff, 0x57]).close());
}

#[test]
fn every_handler_hands_over_without_growing_the_stack() {
    let mut met = [false; 256];
    let mut runs: Vec<(Spec, Vec<u8>)> = Vec::new();
    for spec in [Spec::osaka(), Spec::amsterdam()] {
        let mut loops = Vec::new();
        for filler in [0u8, 0x20] {
            plain_loops(&spec, filler, &mut loops);
            push_loops(filler, &mut loops);
            if spec.amsterdam {
                shuffle_loops(filler, &mut loops);
            } else {
                paired_loops(filler, &mut loops);
                branch_loops(filler, &mut loops);
            }
        }
        let table = build_table(&spec);
        for code in loops {
            let image = Bytecode::new(&code);
            let (text, _) = image.script(&table, spec.fork).unwrap();
            let mut pc = 0;
            while pc < code.len() {
                met[text[pc] as usize] = true;
                pc += if (0x60..=0x7f).contains(&text[pc]) { text[pc] as usize - 0x5e } else { 1 };
            }
            runs.push((spec, code));
        }
    }
    let row = table_for::<InMemoryDb, NoPrecompiles, NoNatives, false>(&Spec::amsterdam());
    for op in 0..=255u8 {
        let known = unsafe { (*row.add(op as usize)).0 as usize } != op_invalid as usize;
        assert!(met[op as usize] || !known || LEAVES.contains(&op), "no loop reaches {op:#x}");
    }
    std::thread::scope(|scope| {
        for share in runs.chunks(runs.len().div_ceil(8)) {
            let narrow = std::thread::Builder::new().stack_size(256 << 10);
            let run = narrow.spawn_scoped(scope, move || {
                for (spec, code) in share {
                    let end = run_case(&single(*spec, code.clone(), 20_000_000), Choice::Natural, 0);
                    assert_eq!(end.status, format!("{:?}", ExitStatus::Halt(HaltReason::OutOfGas)), "{code:02x?}");
                }
            });
            assert!(run.is_ok());
        }
    });
}

#[test]
fn a_word_added_or_taken_carries_through_every_limb() {
    let high = u64::MAX;
    let values = [
        [0, 0, 0, 0],
        [1, 0, 0, 0],
        [high, 0, 0, 0],
        [high, high, 0, 0],
        [high, high, high, 0],
        [high; 4],
        [0, 1, 0, 0],
        [0, 0, 1, 0],
        [0, 0, 0, 1],
        [high - 6, high, 5, high],
        [6, 0, high, 0],
    ];
    for word in [1u64, 7, high] {
        let mut code = Vec::new();
        for (tail, at) in [(&[0x01][..], 0u8), (&[0x90, 0x03], 0x20), (&[0x81, 0x01], 0x40)] {
            code.extend_from_slice(&[0x5f, 0x35, 0x67]);
            code.extend_from_slice(&word.to_be_bytes());
            code.extend_from_slice(tail);
            code.extend_from_slice(&[0x60, at, 0x52]);
        }
        code.extend_from_slice(&[0x60, 0x60, 0x5f, 0xf3]);
        for limbs in values {
            let value = U256(limbs);
            let mut case = single(Spec::osaka(), code.clone(), 100_000);
            case.input = value.to_be_bytes().to_vec();
            let sum = value.add(U256::from_u64(word)).to_be_bytes();
            let rest = value.sub(U256::from_u64(word)).to_be_bytes();
            assert_eq!(run_case(&case, Choice::Natural, 0).output, [sum, rest, sum].concat(), "{limbs:x?} {word:x}");
        }
    }
}
