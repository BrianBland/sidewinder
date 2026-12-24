use std::vec::Vec;

use gas::Spec;
use u256::U256;

use crate::opcode::build_table;
use crate::step;

struct Ran {
    stack: Vec<U256>,
    memory: Vec<u8>,
    gas: u64,
}

fn run(program: &[u8], memory: &[u8], gas: u64) -> Option<Ran> {
    let mut code = program.to_vec();
    code.resize(program.len() + 33, 0);
    let mut slots = [U256::ZERO; 1024];
    let mut frames = [0xeeu8; 7].to_vec();
    frames.extend_from_slice(memory);
    let (mut sp, mut pc, mut left) = (0usize, 0usize, gas);
    while pc < program.len() {
        (sp, pc, left) = step(code[pc], &code, &mut slots, sp, pc + 1, &mut frames, 7, left)?;
    }
    assert_eq!(&frames[..7], &[0xee; 7]);
    Some(Ran { stack: slots[..sp].iter().rev().copied().collect(), memory: frames[7..].to_vec(), gas: left })
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
}

fn words(expected: &[u64]) -> Vec<U256> {
    expected.iter().map(|&word| U256::from_u64(word)).collect()
}

#[test]
fn copies_as_the_vectors_of_eip_5656() {
    let mut memory = [0u8; 32].to_vec();
    memory.extend(0u8..32);
    let ran = run(&hex("6020602060005e"), &memory, 100).unwrap();
    assert_eq!(ran.memory[..32], memory[32..]);
    assert_eq!(ran.gas, 100 - 3);
    let ones = [1u8; 32].to_vec();
    assert_eq!(run(&hex("6020600060005e"), &ones, 3).unwrap().memory, ones);
    let line: Vec<u8> = (0u8..32).collect();
    let down = run(&hex("6008600160005e"), &line, 3).unwrap();
    assert_eq!(down.memory[..10], [1, 2, 3, 4, 5, 6, 7, 8, 8, 9]);
    let up = run(&hex("6008600060015e"), &line, 3).unwrap();
    assert_eq!(up.memory[..10], [0, 0, 1, 2, 3, 4, 5, 6, 7, 9]);
    assert!(run(&hex("6008600060015e"), &line, 2).is_none());
}

#[test]
fn pays_for_the_farther_end_of_a_copy() {
    let far = run(&hex("602060605f5e"), &[], 100).unwrap();
    assert_eq!((far.memory.len(), far.gas), (128, 100 - 12 - 3));
    let nothing = run(&hex("5f61ffff61ffff5e"), &[], 0).unwrap();
    assert_eq!((nothing.memory.len(), nothing.gas), (0, 0));
}

#[test]
fn stores_and_loads_across_words() {
    let ran = run(&hex("7f0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f206003526000516023515960ff604153"), &[], 1000).unwrap();
    assert_eq!(ran.memory.len(), 96);
    assert_eq!(ran.memory[3..35], (1u8..33).collect::<Vec<u8>>()[..]);
    assert_eq!(ran.memory[0x41], 0xff);
    assert_eq!(ran.stack[0], U256::from_u64(96));
    assert_eq!(ran.stack[1], U256::ZERO);
    assert_eq!(ran.stack[2].to_be_bytes()[..6], [0, 0, 0, 1, 2, 3]);
    assert_eq!(ran.gas, 1000 - 9);
}

#[test]
fn halts_when_the_memory_costs_too_much() {
    assert!(run(&hex("5f620ffffe51"), &[], 98304 + 2097152 - 1).is_none());
    assert!(run(&hex("5f7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff52"), &[], u64::MAX).is_none());
    assert!(run(&hex("5f67ffffffffffffffff53"), &[], u64::MAX).is_none());
}

#[test]
fn moves_the_stack() {
    let ran = run(&hex("600160026003600482915058"), &[], 0).unwrap();
    assert_eq!(ran.stack, words(&[11, 4, 2, 2, 1]));
    let cut = run(&hex("6101"), &[], 0).unwrap();
    assert_eq!(cut.stack, words(&[0x100]));
}

#[test]
fn shifts_as_the_vectors_of_eip_145() {
    let top = "7f8000000000000000000000000000000000000000000000000000000000000000";
    assert_eq!(run(&hex(&[top, "60ff1d"].concat()), &[], 0).unwrap().stack, [U256::MAX]);
    assert_eq!(run(&hex(&[top, "6101001d"].concat()), &[], 0).unwrap().stack, [U256::MAX]);
    assert_eq!(run(&hex(&[top, "60ff1c"].concat()), &[], 0).unwrap().stack, words(&[1]));
    assert_eq!(run(&hex(&[top, "6101001c"].concat()), &[], 0).unwrap().stack, words(&[0]));
    assert_eq!(run(&hex(&[top, "60011b"].concat()), &[], 0).unwrap().stack, words(&[0]));
}

#[test]
fn charges_for_each_byte_of_an_exponent() {
    assert_eq!(run(&hex("60ff60020a"), &[], 50).unwrap().gas, 0);
    assert_eq!(run(&hex("61010060020a"), &[], 100).unwrap().gas, 0);
    assert!(run(&hex("61010060020a"), &[], 99).is_none());
    assert_eq!(run(&hex("5f60020a"), &[], 0).unwrap().stack, words(&[1]));
}

#[test]
fn knows_the_instructions_of_a_fork() {
    let count = |spec: Spec| build_table(&spec).iter().filter(|info| info.valid).count();
    assert_eq!([count(Spec::merge()), count(Spec::shanghai()), count(Spec::cancun()), count(Spec::osaka())], [142, 143, 148, 149]);
}
