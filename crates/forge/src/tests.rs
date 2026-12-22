use crate::weave::{agree, contest, Dice, Scene};
use crate::Engine;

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
        let scene = Scene { programs: vec![undo.clone()], spec: evm::Spec::osaka(), input, limits: vec![100_000, 100_000] };
        contest(&scene, engine).unwrap();
    }
}

#[test]
fn a_full_engine_gives_up_on_each_block_once() {
    let engine: &'static Engine = Box::leak(Box::new(Engine::new(256 << 10, 12).unwrap()));
    let round = || {
        for seed in 0..120u64 {
            agree(&mut Dice(seed.wrapping_mul(0x2545_f491_4f6c_dd1d)), engine);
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
    assert!(after.traces > 0 && after.crowded > 20, "{after:?}");
    assert!(rounds < 12, "{before:?} {after:?}");
}

#[test]
fn code_memory_goes_only_to_contracts_that_get_hot() {
    let cold = engine(u16::MAX);
    let fresh = cold.tally().used;
    for seed in 0..50u64 {
        agree(&mut Dice(seed.wrapping_mul(0x2545_f491_4f6c_dd1d)), cold);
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
