use crate::asm::{At, Code, ABOVE, ABOVE_EQUAL, ADC, ADD, AND, BELOW, BELOW_EQUAL, CMP, EQUAL, LESS, NOT_EQUAL, OR, SAR, SBB, SHL, SHR, SUB, XOR};
use crate::vectors::ENCODINGS;

const SOME: [u8; 9] = [0, 3, 4, 5, 7, 8, 12, 13, 15];
const DISPS: [i32; 7] = [0, 8, -128, 127, 128, -129, 0x3fff_fff8];
const OPS: [u8; 8] = [ADD, OR, ADC, SBB, AND, SUB, XOR, CMP];

fn places() -> Vec<At> {
    let mut out: Vec<At> = Vec::new();
    for base in SOME {
        for disp in DISPS {
            out.push(At::Base { base, disp });
        }
    }
    for base in [0u8, 5, 12, 13] {
        for index in [1u8, 5, 8, 13] {
            for scale in 0..4u8 {
                out.push(At::Index { base, index, scale, disp: DISPS[(base + index + scale) as usize % 7] });
            }
        }
    }
    out.push(At::Fixed(0));
    out
}

fn pairs(code: &mut Code, emit: fn(&mut Code, u8, u8)) {
    for a in SOME {
        for b in SOME {
            emit(code, a, b);
        }
    }
}

fn spots(code: &mut Code, emit: fn(&mut Code, u8, At)) {
    for at in places() {
        for reg in [0u8, 7, 9, 13] {
            emit(code, reg, at);
        }
    }
}

fn emit(name: &str, code: &mut Code) {
    match name {
        "mov" => pairs(code, |code, a, b| code.mov(a, b)),
        "mov32" => pairs(code, |code, a, b| code.mov32(a, b)),
        "set" => {
            for values in [&[0, 1, 0xffff_ffff][..], &[u64::MAX, 0xffff_ffff_8000_0000], &[1 << 32, 1 << 63]] {
                for reg in 0..16u8 {
                    for value in values {
                        code.set(reg, *value);
                    }
                }
            }
        }
        "load" => spots(code, |code, reg, at| code.load(reg, at)),
        "load32" => spots(code, |code, reg, at| code.load32(reg, at)),
        "load8" => spots(code, |code, reg, at| code.load8(reg, at)),
        "store" => spots(code, |code, reg, at| code.store(at, reg)),
        "store32" => spots(code, |code, reg, at| code.store32(at, reg)),
        "store8" => spots(code, |code, reg, at| code.store8(at, reg)),
        "load_swapped" => spots(code, |code, reg, at| code.load_swapped(reg, at)),
        "load32_swapped" => spots(code, |code, reg, at| code.load32_swapped(reg, at)),
        "store_swapped" => spots(code, |code, reg, at| code.store_swapped(at, reg)),
        "lea" => spots(code, |code, reg, at| code.lea(reg, at)),
        "imul" => pairs(code, |code, a, b| code.imul(a, b)),
        "imul_at" => spots(code, |code, reg, at| code.imul_at(reg, at)),
        "mulx" => pairs(code, |code, a, b| code.mulx(a, (a + b) % 16, b)),
        "wide" => {
            for x in 0..8u8 {
                code.wide_zero(x);
                for reg in SOME {
                    code.wide_from(x, reg);
                }
            }
        }
        "wide_at" => {
            for (index, at) in places().into_iter().enumerate() {
                let x = (index % 8) as u8;
                code.wide_from_at(x, at);
                code.store_half(at, x);
                code.store_wide(at, x);
            }
        }
        "bits" => pairs(code, |code, a, b| {
            code.shift_left_by(a, b, (a + b) % 16);
            code.count_ones(a, b);
            code.test_bit(a, b);
        }),
        "mulx_at" => spots(code, |code, reg, at| code.mulx_at(reg, (reg + 3) % 16, at)),
        "test" => pairs(code, |code, a, b| code.test(a, b)),
        "low_byte" => pairs(code, |code, a, b| code.low_byte(a, b)),
        "store_set" => {
            for at in places() {
                if !matches!(at, At::Fixed(_)) {
                    code.store_set(at, -1);
                    code.store_set(at, 77);
                }
            }
        }
        "alu_at" => {
            for (index, at) in places().into_iter().enumerate() {
                for (step, reg) in [0u8, 7, 9, 13].into_iter().enumerate() {
                    code.alu_at(OPS[(index * 4 + step) % 8], reg, at);
                }
            }
        }
        "alu_set" => {
            for op in OPS {
                for reg in SOME {
                    for value in [-128, 127, 128, i32::MIN] {
                        if reg != 0 {
                            code.alu_set(op, reg, value);
                        }
                    }
                }
            }
        }
        "alu_at_set" => {
            for (index, at) in places().into_iter().enumerate() {
                if !matches!(at, At::Fixed(_)) {
                    code.alu_at_set(OPS[index % 8], at, 5);
                    code.alu_at_set(OPS[index % 8], at, 1000);
                }
            }
        }
        "one" => {
            for reg in 0..16u8 {
                code.not(reg);
                code.div(reg);
            }
            for reg in 0..16u8 {
                code.swap(reg);
            }
        }
        "shift" => {
            for op in [SHL, SHR, SAR] {
                for reg in 0..16u8 {
                    code.shift(op, reg, 2);
                    code.shift(op, reg, 63);
                }
            }
        }
        "flag" => {
            for reg in 0..16u8 {
                for condition in [BELOW, ABOVE_EQUAL, EQUAL, NOT_EQUAL, BELOW_EQUAL, ABOVE, LESS] {
                    code.flag(condition, reg);
                }
            }
        }
        "leave" => {
            for at in places() {
                code.jump_at(at);
                code.call_at(at);
            }
            for reg in 0..16u8 {
                code.jump_reg(reg);
            }
        }
        "stack" => {
            for reg in 0..16u8 {
                code.push(reg);
                code.pop(reg);
            }
            code.back();
        }
        _ => {
            let names = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];
            let op = OPS[names.iter().position(|known| *known == name).unwrap()];
            for a in SOME {
                for b in SOME {
                    code.alu(op, a, b);
                }
            }
        }
    }
}

#[test]
fn encodings_match_gnu_as() {
    for (name, expected) in ENCODINGS {
        let mut code = Code::new();
        emit(name, &mut code);
        let mut found = String::new();
        for byte in code.bytes().iter() {
            for half in [byte >> 4, byte & 15] {
                found.push(char::from(if half < 10 { b'0' + half } else { b'a' + half - 10 }));
            }
        }
        let same = found.bytes().zip(expected.bytes()).take_while(|(a, b)| a == b).count();
        assert!(found == expected, "{} differs at byte {}", name, same / 2);
    }
}

#[test]
fn boundary_inputs_do_not_panic() {
    let (bytes, stub_table) = crate::stubs(u64::MAX);
    assert!(!bytes.is_empty());

    let mut code = Code::new();
    code.align(0);
    code.patch(usize::MAX, 0);
    let mut linked = Vec::new();
    crate::asm::link(&code, &code, u64::MAX, &mut linked);

    let mut joints = crate::Joints { first: u32::MAX, room: 4, made: Vec::new() };
    let first = joints.cell(10);
    let second = joints.cell(20);
    assert_eq!(first, u32::MAX);
    assert_eq!(second, 0);
    assert_eq!(joints.cell(10), u32::MAX);

    let mut pool = crate::pool::Pool::new();
    pool.drop_limb(crate::pool::ZERO);

    struct Probe {
        stubs: crate::Stubs,
        ran: core::sync::atomic::AtomicBool,
    }
    impl evm::NativeSet for Probe {
        const COMPILES: bool = true;
        fn ready(&self, script: &evm::Script, _cell: u32) -> u32 {
            let facts = crate::frame::Facts {
                address: 0,
                caller: 0,
                value: 0,
                origin: 0,
                gas_price: 0,
                chain: 0,
                number: 0,
                coinbase: 0,
                timestamp: 0,
                gas_limit: 0,
                base_fee: 0,
                randomness: 0,
                blob_base_fee: 0,
                slot_number: 0,
            };
            let made = |_: u32| false;
            let unpadded = [0x7f, 0xaa];
            let plan = crate::Plan {
                code: &unpadded,
                source: &unpadded,
                len: unpadded.len(),
                blocks: script.blocks,
                clz: false,
                amsterdam: false,
                heat: &[],
                counted: 0,
                fates: &[],
                stubs: self.stubs,
                cells: u64::MAX,
                doors: u64::MAX,
                origin: u64::MAX,
                facts,
                made: &made,
            };
            let mut joints = crate::Joints { first: u32::MAX, room: 4, made: Vec::new() };
            let mut scratch = crate::Scratch::default();
            let _ = crate::compile(&plan, &mut joints, 0, &mut scratch);
            assert!(crate::compile(&plan, &mut joints, 99, &mut scratch).is_none());
            self.ran.store(true, core::sync::atomic::Ordering::Relaxed);
            0
        }
        fn board<D: evm::Database>(&self, script: &evm::Script, _gate: &mut evm::Gate) -> bool {
            self.ready(script, 1);
            false
        }
        fn contains(&self, _address: &evm::Address) -> bool {
            false
        }
        fn run<D: evm::Database>(
            &self,
            _journal: &mut evm::Journal<D>,
            _env: &evm::Env,
            _spec: &evm::Spec,
            _call: &evm::NativeCall,
            _input: &[u8],
        ) -> evm::NativeResult {
            evm::NativeResult { status: evm::PrecompileStatus::Failure, gas_used: 0, gas_refund: 0, output: Vec::new() }
        }
    }

    let mut db = evm::InMemoryDb::new();
    let target = [0x22u8; 20];
    let caller = [0x11u8; 20];
    db.set_account(&target, u256::U256::ZERO, 1);
    db.set_code(&target, &[0x7f, 0xaa]);
    let mut journal = evm::Journal::new(db);
    let env = evm::Env {
        chain_id: 1,
        block: evm::BlockEnv {
            number: 1,
            coinbase: [0u8; 20],
            timestamp: 1,
            gas_limit: 30_000_000,
            basefee: u256::U256::ZERO,
            prevrandao: [0u8; 32],
            blob_basefee: u256::U256::ZERO,
            slot_number: 0,
        },
        tx: evm::TxEnv { origin: caller, gas_price: u256::U256::ZERO, blob_hashes: Vec::new() },
    };
    let spec = evm::Spec::osaka();
    let probe = Probe { stubs: stub_table, ran: core::sync::atomic::AtomicBool::new(false) };
    let msg = evm::Message {
        caller,
        to: Some(target),
        value: u256::U256::ZERO,
        input: &[],
        gas_limit: 100_000,
    };
    let _ = evm::Machine::new(spec).transact(&mut journal, &env, &evm::NoPrecompiles, &probe, &msg);
    assert!(probe.ran.load(core::sync::atomic::Ordering::Relaxed));
}
