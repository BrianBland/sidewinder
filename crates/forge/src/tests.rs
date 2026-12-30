use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Barrier;

use evm::{
    Address, Bytecode, Database, Desk, Env, Flight, FrozenCode, Gate, InMemoryDb, Journal, Landing, NativeCall, NativeSet, NoNatives,
    PrecompileResult, Script, Spec, B256,
};

use jit::{Joints, Plan, Scratch};

use crate::engine::{Context, FACTS};
use crate::weave::{agree, contest, contest_by, perform, scene, world, Dice, Scene};
use crate::{Compiled, Engine, Forge, Lent, Tally};

fn engine(threshold: u16) -> &'static Engine {
    Box::leak(Box::new(Engine::new(192 << 20, threshold).unwrap()))
}

fn sweep(threshold: u16, seeds: std::ops::Range<u64>) {
    let engine = engine(threshold);
    for seed in seeds {
        let found = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| agree(&mut Dice(seed.wrapping_mul(0x2545_f491_4f6c_dd1d)), engine)));
        if let Err(cause) = found {
            eprintln!("seed {seed} threshold {threshold}");
            std::panic::resume_unwind(cause);
        }
    }
    assert!(engine.tally().traces > 0);
}

#[test]
fn compiled_programs_match_the_interpreter_from_the_first_visit() {
    sweep(1, 0..1500);
}

#[test]
fn compiled_programs_match_the_interpreter_once_warm() {
    sweep(3, 1500..3000);
}

#[test]
fn loop_exits_match_at_every_gas_limit() {
    let engine = engine(1);
    for seed in 0..4 {
        let scene = crate::weave::loop_limits(&mut Dice(seed));
        contest(&scene, engine).unwrap();
    }
    assert!(engine.tally().traces > 0);
}

#[test]
fn threads_share_one_engine() {
    let engine = engine(2);
    std::thread::scope(|scope| {
        for lane in 0..4u64 {
            scope.spawn(move || {
                for seed in 0..200u64 {
                    agree(&mut Dice((seed ^ lane % 2).wrapping_mul(0x2545_f491_4f6c_dd1d)), engine);
                }
            });
        }
    });
}

#[test]
fn a_product_by_zero_divided_by_zero_is_zero() {
    let engine = engine(1);
    let mut undo = vec![0x5b, 0x5f, 0x35, 0x60, 0x20, 0x35];
    undo.extend_from_slice(&[0x73, 0x40]);
    undo.extend_from_slice(&[0; 19]);
    undo.extend_from_slice(&[0x02, 0x81, 0x81, 0x02, 0x04, 0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3]);
    for (y, x) in [(1u8, 0u8), (0, 0), (0, 1), (5, 3), (255, 255)] {
        let mut input = vec![0u8; 64];
        (input[31], input[63]) = (y, x);
        let scene = Scene { programs: vec![undo.clone()], spec: evm::Spec::osaka(), input, limits: vec![(100_000, 0), (100_000, 0)] };
        contest(&scene, engine).unwrap();
    }
}

fn mostly_older(seed: u64) -> Scene {
    let tries = (0..64u64).map(|turn| scene(&mut Dice((seed + (turn << 32)).wrapping_mul(0x2545_f491_4f6c_dd1d))));
    tries.into_iter().find(|scene| seed % 8 == 0 || !scene.spec.amsterdam).unwrap()
}

fn compiles_to_much(scene: &Scene) -> bool {
    let engine = Engine::new(1 << 20, 1).unwrap();
    contest(scene, &engine).unwrap();
    engine.tally().bytes > 3 * scene.programs.iter().map(|program| program.len()).sum::<usize>()
}

#[test]
fn a_full_engine_gives_up_on_each_block_once() {
    let engine: &'static Engine = Box::leak(Box::new(Engine::new(112 << 10, 12).unwrap()));
    let scenes: Vec<Scene> = (0..2000).map(mostly_older).filter(compiles_to_much).take(60).collect();
    let round = || {
        for scene in &scenes {
            contest(scene, engine).unwrap();
        }
        engine.tally()
    };
    let mut before = round();
    let mut after = round();
    let mut rounds = 0;
    while (after.traces, after.crowded) != (before.traces, before.crowded) && rounds < 12 {
        before = after;
        after = round();
        rounds += 1;
    }
    assert!(after.traces > 0 && after.crowded > 10, "{after:?}");
    assert!(rounds < 12, "{before:?} {after:?}");
}

#[test]
fn code_memory_goes_only_to_contracts_that_get_hot() {
    let cold = engine(u16::MAX);
    let fresh = cold.tally().used;
    for seed in 0..50u64 {
        let mut scene = scene(&mut Dice(seed.wrapping_mul(0x2545_f491_4f6c_dd1d)));
        scene.limits.truncate(1);
        contest(&scene, cold).unwrap();
    }
    let after = cold.tally();
    assert!(after.contracts > 0);
    assert_eq!((after.furnished, after.used), (0, fresh));
    let hot = engine(1);
    for seed in 0..50u64 {
        agree(&mut Dice(seed.wrapping_mul(0x2545_f491_4f6c_dd1d)), hot);
    }
    assert!(hot.tally().furnished > 0 && hot.tally().used > fresh);
}

fn helped(bytes: usize, threshold: u16) -> &'static Forge {
    let forge: &'static Forge = Box::leak(Box::new(Forge::new(bytes, threshold).unwrap()));
    std::thread::spawn(|| forge.work());
    forge
}

fn work_until(forge: &'static Forge, seeds: u64, enough: impl Fn(&Tally) -> bool) -> Tally {
    let began = std::time::Instant::now();
    let scenes: Vec<Scene> = (0..seeds).map(mostly_older).collect();
    loop {
        for scene in &scenes {
            contest_by(scene, || forge.engine().unwrap()).unwrap();
        }
        let tally = forge.engine().unwrap().tally();
        if enough(&tally) {
            return tally;
        }
        assert!(began.elapsed().as_secs() < 200, "{tally:?}");
    }
}

#[test]
fn a_helper_thread_does_the_compiling() {
    work_until(helped(192 << 20, 2), 150, |tally| tally.traces >= 200);
}

#[test]
fn a_full_engine_hands_its_best_traces_to_a_fresh_one() {
    let tally = work_until(helped(512 << 10, 2), 400, |tally| tally.swaps >= 6 && tally.wakes >= 1000);
    assert!(tally.kept > 0 && tally.crowded * 100 < tally.traces, "{tally:?}");
}

#[test]
fn rested_traces_serve_the_next_visit() {
    let engine = engine(1);
    for seed in 0..300u64 {
        let scene = scene(&mut Dice(seed.wrapping_mul(0x2545_f491_4f6c_dd1d)));
        contest(&scene, engine).unwrap();
        let built = engine.tally().traces;
        engine.rest_all();
        contest(&scene, engine).unwrap();
        assert_eq!(engine.tally().traces, built);
    }
    engine.rest_all();
    engine.rest_all();
    assert!(engine.tally().wakes > 300);
}

fn keeps_the_hot_eighth(visit: impl Fn(&Engine, &[Scene], &[Scene])) {
    let forge = Forge::new(256 << 10, 1).unwrap();
    let engine = forge.engine().unwrap();
    let mut scenes: Vec<Scene> = Vec::new();
    while engine.tally().used < 200 << 10 {
        assert!(scenes.len() < 3000, "{:?}", engine.tally());
        scenes.push(mostly_older(scenes.len() as u64));
        contest(&scenes[scenes.len() - 1], &engine).unwrap();
    }
    let (hot, cold) = scenes.split_at(scenes.len() / 8);
    visit(&engine, hot, cold);
    let heir = engine.heir().unwrap();
    heir.dismiss();
    let first = heir.tally();
    assert!(first.kept > 0 && first.used < 160 << 10, "{first:?}");
    let added = |scenes: &[Scene]| {
        let before = heir.tally().traces;
        scenes.iter().for_each(|scene| assert!(contest(scene, &heir).is_ok()));
        heir.tally().traces - before
    };
    let (hot, cold) = (added(hot), added(cold));
    assert!(hot * 10 < cold, "{hot} {cold} {first:?}");
}

#[test]
fn an_heir_keeps_the_traces_that_come_back() {
    keeps_the_hot_eighth(|engine, hot, _| {
        for _ in 0..6 {
            engine.rest_all();
            hot.iter().for_each(|scene| assert!(contest(scene, engine).is_ok()));
        }
    });
}

#[test]
fn an_heir_keeps_the_traces_that_come_back_soonest() {
    keeps_the_hot_eighth(|engine, hot, cold| {
        engine.rest_all();
        hot.iter().for_each(|scene| assert!(contest(scene, engine).is_ok()));
        std::thread::sleep(std::time::Duration::from_millis(100));
        cold.iter().for_each(|scene| assert!(contest(scene, engine).is_ok()));
    });
}

#[test]
fn a_thread_compiles_for_itself_when_the_helper_is_late() {
    let deserted = Forge::new(16 << 20, 1).unwrap().engine().unwrap().heir().unwrap();
    let scene = scene(&mut Dice(7));
    contest(&scene, &deserted).unwrap();
    assert_eq!(deserted.tally().traces, 0);
    for _ in 0..300 {
        contest(&scene, &deserted).unwrap();
    }
    assert!(deserted.tally().traces > 0);
}

struct Forgetful(Compiled<NoNatives>);

impl NativeSet for Forgetful {
    const COMPILES: bool = true;

    fn ready(&self, script: &Script, cell: u32) -> u32 {
        let ready = self.0.ready(script, cell);
        script.handle.store(0, Ordering::Relaxed);
        ready
    }

    fn fly<D: Database>(&self, flight: Flight, desk: &mut Desk<D>) -> Option<Landing> {
        self.0.fly(flight, desk)
    }

    fn board<D: Database>(&self, script: &Script, gate: &mut Gate) -> bool {
        let boards = self.0.board::<D>(script, gate);
        script.handle.store(0, Ordering::Relaxed);
        boards
    }

    fn settle(&self, script: &Script, cell: u32, gate: &mut Gate) -> u64 {
        let entry = self.0.settle(script, cell, gate);
        script.handle.store(0, Ordering::Relaxed);
        entry
    }

    fn contains(&self, address: &Address) -> bool {
        self.0.contains(address)
    }

    fn run<D: Database>(&self, journal: &mut Journal<D>, env: &Env, spec: &Spec, call: &NativeCall, input: &[u8]) -> PrecompileResult {
        self.0.run(journal, env, spec, call, input)
    }
}

#[test]
fn deep_shuffles_agree_for_every_operand() {
    let engine = engine(1);
    for op in 0xe6..=0xe8u8 {
        for operand in 0..=255u8 {
            let depth = evm::moves_of(op, operand, 240).map_or(0, |(_, lower)| lower as u8);
            for height in [depth, depth + 1] {
                let mut code: Vec<u8> = (0..height).flat_map(|value| [0x60, value]).collect();
                code.extend_from_slice(&[op, operand, 0x5f, 0x52, 0x5f, 0x51, 0x5f, 0x52, 0x60, 32, 0x5f, 0xf3]);
                let scene = Scene { programs: vec![code], spec: Spec::amsterdam(), input: Vec::new(), limits: vec![(100_000, 0); 2] };
                contest(&scene, engine).unwrap();
            }
            let mut code: Vec<u8> = (0..240u8).flat_map(|value| [0x60, value]).collect();
            code.extend_from_slice(&[op, operand, 0x5f, 0x52, 0x60, 1, 0x52, 0x60, 2, 0x52, 0x4b, 0x60, 3, 0x52, 0x5a, 0x60, 4, 0x52]);
            code.extend_from_slice(&[op, operand, 0x60, 5, 0x52, 0x59, 0x5f, 0xf3]);
            let scene = Scene { programs: vec![code], spec: Spec::amsterdam(), input: Vec::new(), limits: vec![(100_000, 0); 3] };
            if let Err(difference) = contest(&scene, engine) {
                panic!("{difference}");
            }
        }
    }
}

#[test]
fn losing_a_handle_between_check_and_entry_changes_nothing() {
    let natives = Forgetful(Compiled { inner: NoNatives, engine: Some(Lent(engine(1))) });
    for seed in 0..200u64 {
        let scene = scene(&mut Dice(seed.wrapping_mul(0x2545_f491_4f6c_dd1d)));
        for limit in scene.limits.iter() {
            let plain = perform(world(&scene.programs), &NoNatives, scene.spec, &scene.input, *limit).0;
            let fast = perform(world(&scene.programs), &natives, scene.spec, &scene.input, *limit).0;
            assert_eq!(plain.text, fast.text, "seed {seed}");
        }
    }
}

fn frozen(db: &InMemoryDb) -> Vec<(B256, FrozenCode)> {
    db.codes.iter().map(|(hash, code)| (*hash, Bytecode::new(code.bytes()).freeze())).collect()
}

#[test]
fn threads_meeting_a_code_object_for_the_first_time_agree() {
    const LANES: usize = 6;
    let natives = Compiled { inner: NoNatives, engine: Some(Lent(engine(2))) };
    let scenes: Vec<Scene> = (0..24u64).map(|seed| scene(&mut Dice(seed.wrapping_mul(0x2545_f491_4f6c_dd1d)))).collect();
    let expected: Vec<String> = scenes
        .iter()
        .map(|scene| perform(world(&scene.programs), &NoNatives, scene.spec, &scene.input, scene.limits[0]).0.text)
        .collect();
    let shared: Vec<Vec<(B256, FrozenCode)>> = (0..2400).map(|round| frozen(&world(&scenes[round % scenes.len()].programs))).collect();
    let gate = Barrier::new(LANES);
    let wrong: usize = std::thread::scope(|scope| {
        let lanes: Vec<_> = (0..LANES)
            .map(|_| {
                scope.spawn(|| {
                    let mut wrong = 0;
                    for (round, codes) in shared.iter().enumerate() {
                        let at = round % scenes.len();
                        let scene = &scenes[at];
                        let mut db = world(&scene.programs);
                        for (hash, code) in codes {
                            db.codes.insert(*hash, Rc::new(Bytecode::thaw(code)));
                        }
                        gate.wait();
                        let seen = perform(db, &natives, scene.spec, &scene.input, scene.limits[0]).0;
                        wrong += (seen.text != expected[at]) as usize;
                    }
                    wrong
                })
            })
            .collect();
        lanes.into_iter().map(|lane| lane.join().unwrap()).sum()
    });
    assert_eq!(wrong, 0);
}

struct Blueprint(RefCell<Vec<(Vec<u32>, usize)>>);

impl NativeSet for Blueprint {
    const COMPILES: bool = true;

    fn ready(&self, script: &Script, _cell: u32) -> u32 {
        let first = script.blocks.count() as u32 + 1;
        let heat: Vec<AtomicU16> = (0..first + 8).map(|_| AtomicU16::new(100)).collect();
        let mut scratch = Scratch::default();
        let (_, stubs) = jit::stubs(1 << 20);
        *self.0.borrow_mut() = (0..script.blocks.count() as u32).map(|block| {
            let plan = Plan {
                code: script.code,
                source: script.source,
                len: script.len,
                blocks: script.blocks,
                clz: script.clz,
                amsterdam: script.amsterdam,
                heat: heat.as_slice(),
                counted: u16::MAX,
                fates: &[],
                stubs,
                cells: 1 << 21,
                doors: 1 << 22,
                origin: 1 << 23,
                facts: FACTS,
                made: &|_| false,
            };
            let ops = jit::compile(&plan, &mut Joints { first, room: 8, made: Vec::new() }, script.blocks.start_of(block).unwrap(), &mut scratch).unwrap();
            (scratch.follow.clone(), ops)
        }).collect();
        0
    }

    fn board<D: Database>(&self, script: &Script, _gate: &mut Gate) -> bool {
        self.ready(script, 1);
        false
    }

    fn contains(&self, _address: &Address) -> bool {
        false
    }

    fn run<D: Database>(&self, journal: &mut Journal<D>, env: &Env, spec: &Spec, call: &NativeCall, input: &[u8]) -> PrecompileResult {
        NoNatives.run(journal, env, spec, call, input)
    }
}

#[test]
fn a_trace_that_starts_inside_a_loop_leaves_it_to_the_trace_of_the_loop_header() {
    let countdown = [0x60, 9, 0x5b, 0x80, 0x15, 0x60, 0x0f, 0x57, 0x60, 1, 0x90, 0x03, 0x60, 2, 0x56, 0x5b, 0x00];
    let blueprint = Blueprint(RefCell::new(Vec::new()));
    perform(world(&[countdown.to_vec()]), &blueprint, Spec::osaka(), &[], (100_000, 0));
    let traces = blueprint.0.take();
    let (header, body) = (&traces[1], &traces[2]);
    assert_eq!((header.0.as_slice(), header.1), (&[][..], 9));
    assert_eq!((body.0.as_slice(), body.1), (&[2][..], 5));
}

fn host_flags() -> Vec<String> {
    let text = std::fs::read_to_string("/proc/cpuinfo").unwrap();
    let line = text.lines().find(|line| line.starts_with("flags")).unwrap();
    line.split(':').nth(1).unwrap().split_whitespace().map(|flag| flag.to_string()).collect()
}

#[test]
fn the_probe_reads_what_the_kernel_reports_about_this_cpu() {
    let cpu = crate::cpu::Cpu::read().unwrap();
    let flags = host_flags();
    let has = |name: &str| flags.iter().any(|flag| flag == name);
    assert_eq!(cpu.basic & crate::cpu::AVX != 0 && cpu.enabled_state & crate::cpu::VECTOR_STATE == crate::cpu::VECTOR_STATE, has("avx"));
    assert_eq!(cpu.basic & crate::cpu::POPCNT != 0, has("popcnt"));
    assert_eq!(cpu.basic & crate::cpu::MOVBE != 0, has("movbe"));
    assert_eq!(cpu.leaves >= 7 && cpu.extended & crate::cpu::BMI2 != 0, has("bmi2"));
    assert_eq!(cpu.extended & (1 << 5) != 0, has("avx2"));
    assert_eq!(cpu.extended & (1 << 16) != 0, has("avx512f"));
    let wanted = has("avx") && has("popcnt") && has("movbe") && has("bmi2");
    assert_eq!(cpu.runs_compiled_code(), wanted);
    assert_eq!(Engine::new(1 << 20, 1).is_some(), wanted);
    assert_eq!(crate::cpu::Cpu::read().unwrap(), cpu);
}

#[test]
fn a_cpu_lacking_any_instruction_the_compiler_emits_gets_no_engine() {
    use crate::cpu::{Cpu, AVX, BMI2, MOVBE, OSXSAVE, POPCNT};
    let whole = Cpu { basic: MOVBE | POPCNT | OSXSAVE | AVX | 1, extended: BMI2 | 1 << 5, enabled_state: 7, leaves: 13 };
    assert!(whole.runs_compiled_code());
    for bit in [MOVBE, POPCNT, OSXSAVE, AVX] {
        assert!(!Cpu { basic: whole.basic & !bit, ..whole }.runs_compiled_code());
    }
    assert!(!Cpu { extended: whole.extended & !BMI2, ..whole }.runs_compiled_code());
    assert!(!Cpu { enabled_state: 3, ..whole }.runs_compiled_code());
    assert!(!Cpu { enabled_state: 5, ..whole }.runs_compiled_code());
    assert!(!Cpu { leaves: 6, ..whole }.runs_compiled_code());
    assert!(Cpu { enabled_state: 0xe7, ..whole }.runs_compiled_code());
}

#[test]
fn compiled_code_and_the_runtime_agree_on_the_context() {
    use core::mem::offset_of;
    use jit::frame;
    let places = [
        (offset_of!(Context, stack_top), frame::STACK_TOP),
        (offset_of!(Context, stack_start), frame::STACK_START),
        (offset_of!(Context, gas), frame::GAS),
        (offset_of!(Context, memory), frame::MEMORY),
        (offset_of!(Context, memory_limit), frame::MEMORY_LIMIT),
        (offset_of!(Context, memory_len), frame::MEMORY_LEN),
        (offset_of!(Context, input), frame::INPUT),
        (offset_of!(Context, input_limit), frame::INPUT_LIMIT),
        (offset_of!(Context, input_len), frame::INPUT_LEN),
        (offset_of!(Context, return_len), frame::RETURN_LEN),
        (offset_of!(Context, frame), frame::FRAME),
        (offset_of!(Context, env), frame::ENV),
        (offset_of!(Context, desk), frame::DESK),
        (offset_of!(Context, helpers), frame::HELPERS),
        (offset_of!(Context, env_reads), frame::ENV_READS),
        (offset_of!(Context, exit_pc), frame::EXIT_PC),
        (offset_of!(Context, exit_next), frame::EXIT_NEXT),
        (offset_of!(Context, exit_kind), frame::EXIT_KIND),
        (offset_of!(Context, arguments), frame::ARGUMENTS),
        (offset_of!(Context, result), frame::RESULT),
        (offset_of!(Context, spills), frame::SPILLS),
        (offset_of!(Context, landings), frame::LANDINGS),
        (offset_of!(Context, first), frame::FIRST),
    ];
    for (index, (held, emitted)) in places.into_iter().enumerate() {
        assert_eq!(held, emitted as usize, "place {index}");
    }
}
