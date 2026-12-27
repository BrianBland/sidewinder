use crate::vectors::Case;
use crate::vectors::BASELINE;
use crate::vectors::CASES;
use crate::vectors::CONTROL;
use crate::BasePrecompiles;
use chainspec::Fork;
use evm::PrecompileStatus;

fn hex_digit(byte: u8) -> u8 {
    if byte >= 0x30 && byte <= 0x39 {
        byte - 0x30
    } else {
        byte - 0x61 + 10
    }
}

fn unhex(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len() / 2);
    let mut index: usize = 0;
    while index + 1 < bytes.len() {
        out.push((hex_digit(bytes[index]) << 4) | hex_digit(bytes[index + 1]));
        index += 2;
    }
    out
}

fn find(name: &str, rank: u8) -> &'static Case {
    let mut index: usize = 0;
    while index < CASES.len() {
        if CASES[index].0 == name && CASES[index].1 == rank {
            return &CASES[index];
        }
        index += 1;
    }
    panic!("missing oracle case");
}

fn case_matches(case: &Case) -> bool {
    let fork = match Fork::from_rank(case.1) {
        Some(fork) => fork,
        None => return false,
    };
    let precompiles = BasePrecompiles::new(fork);
    let mut input = unhex(case.4);
    input.resize(input.len() + case.5, 0u8);
    let baseline = find(BASELINE, case.1);
    if !precompiles.contains_index(case.2) {
        let control = find(CONTROL, case.1);
        return case.6 && case.8.len() == 0 && case.7 == control.7;
    }
    let baseline_run = precompiles.run_index(baseline.2, &[], baseline.3);
    let result = precompiles.run_index(case.2, input.as_slice(), case.3);
    let succeeded = result.status == PrecompileStatus::Success;
    let consumed = if succeeded { result.gas_used } else { case.3 };
    if succeeded != case.6 {
        return false;
    }
    if consumed + baseline.7 != case.7 + baseline_run.gas_used {
        return false;
    }
    let expected = unhex(case.8);
    if succeeded {
        result.output == expected
    } else {
        expected.len() == 0
    }
}

fn mismatches(rank: u8) -> Vec<&'static str> {
    let mut failed: Vec<&'static str> = Vec::new();
    let mut seen: usize = 0;
    let mut index: usize = 0;
    while index < CASES.len() {
        if CASES[index].1 == rank {
            seen += 1;
            if !case_matches(&CASES[index]) {
                failed.push(CASES[index].0);
            }
        }
        index += 1;
    }
    assert!(seen > 50);
    failed
}

#[test]
fn denim_oracle_cases_match_base_node() {
    assert_eq!(mismatches(Fork::Denim.rank()), Vec::<&'static str>::new());
}

#[test]
fn azul_oracle_cases_match_base_node() {
    assert_eq!(mismatches(Fork::Azul.rank()), Vec::<&'static str>::new());
}

#[test]
fn jovian_oracle_cases_match_base_node() {
    assert_eq!(mismatches(Fork::Jovian.rank()), Vec::<&'static str>::new());
}

#[test]
fn isthmus_oracle_cases_match_base_node() {
    assert_eq!(mismatches(Fork::Isthmus.rank()), Vec::<&'static str>::new());
}

#[test]
fn granite_oracle_cases_match_base_node() {
    assert_eq!(mismatches(Fork::Granite.rank()), Vec::<&'static str>::new());
}

#[test]
fn fjord_oracle_cases_match_base_node() {
    assert_eq!(mismatches(Fork::Fjord.rank()), Vec::<&'static str>::new());
}

#[test]
fn fork_rules_change_oracle_outcomes() {
    let p256_fjord = find("p256_fjord_gas_exact", Fork::Fjord.rank());
    let p256_azul = find("p256_fjord_gas_exact", Fork::Azul.rank());
    assert!(p256_fjord.6 && !p256_azul.6);
    let pairing_fjord = find("bn254_pairing_587_pairs", Fork::Fjord.rank());
    let pairing_granite = find("bn254_pairing_587_pairs", Fork::Granite.rank());
    let pairing_granite_allowed = find("bn254_pairing_586_pairs", Fork::Granite.rank());
    let pairing_jovian = find("bn254_pairing_428_pairs", Fork::Jovian.rank());
    assert!(pairing_fjord.6 && !pairing_granite.6 && pairing_granite_allowed.6 && !pairing_jovian.6);
    let msm_isthmus = find("bls_g1_msm_3211_items", Fork::Isthmus.rank());
    let msm_jovian = find("bls_g1_msm_3211_items", Fork::Jovian.rank());
    assert!(msm_isthmus.6 && !msm_jovian.6);
    let modexp_jovian = find("modexp_base_1025", Fork::Jovian.rank());
    let modexp_azul = find("modexp_base_1025", Fork::Azul.rank());
    assert!(modexp_jovian.6 && !modexp_azul.6);
}

#[test]
fn memoized_results_match_fresh_computation_and_respect_the_gas_limit() {
    crate::memo::enable();
    let set = BasePrecompiles::new(Fork::Isthmus);
    let input = unhex("0000000000000000000000000000000002c23f3db7c3f38fc1d6017c21cae530c0df0164fb6945a3148d65deca22eb0e26b81cbaeeb2cf68c34ebb9c325b35f500000000000000000000000000000000035fa55df26d4e73184555d011eea6824962e9a0a540c1ad4f5e87d5f3b0d8cc32f6e92239bcdeba72ea0fbf86c3e215");
    let fresh = set.run_index(0x11, input.as_slice(), 1_000_000);
    assert!(fresh.status == PrecompileStatus::Success);
    let hits = crate::memo::hits();
    let again = set.run_index(0x11, input.as_slice(), fresh.gas_used);
    assert!(crate::memo::hits() > hits);
    assert!(again.status == PrecompileStatus::Success && again.gas_used == fresh.gas_used && again.output == fresh.output);
    let starved = set.run_index(0x11, input.as_slice(), fresh.gas_used - 1);
    let direct = set.compute::<crate::Native>(0x11, input.as_slice(), fresh.gas_used - 1);
    assert!(starved.status != PrecompileStatus::Success);
    assert!(starved.status == direct.status && starved.gas_used == direct.gas_used && starved.output == direct.output);
    let mut other = input.clone();
    other[100] ^= 1;
    let changed = set.run_index(0x11, other.as_slice(), 1_000_000);
    assert!(changed.status == PrecompileStatus::Success && changed.output != fresh.output);
    let earlier = BasePrecompiles::new(Fork::Ecotone).run_index(0x11, input.as_slice(), 1_000_000);
    assert!(earlier.status == PrecompileStatus::Failure);
}

#[test]
fn a_set_without_memo_neither_stores_nor_needs_results() {
    crate::memo::enable();
    let fork = Fork::Jovian;
    let mut input = unhex("0000000000000000000000000000000002c23f3db7c3f38fc1d6017c21cae530c0df0164fb6945a3148d65deca22eb0e26b81cbaeeb2cf68c34ebb9c325b35f500000000000000000000000000000000035fa55df26d4e73184555d011eea6824962e9a0a540c1ad4f5e87d5f3b0d8cc32f6e92239bcdeba72ea0fbf86c3e215");
    input[100] ^= 1;
    let apart = BasePrecompiles::new(fork).without_memo().run_index(0x11, input.as_slice(), 1_000_000);
    assert!(crate::memo::lookup(0x11, fork.rank(), input.as_slice(), 1_000_000).is_none());
    let kept = BasePrecompiles::new(fork).run_index(0x11, input.as_slice(), 1_000_000);
    assert!(crate::memo::lookup(0x11, fork.rank(), input.as_slice(), 1_000_000).is_some());
    assert!(apart.status == PrecompileStatus::Success && apart.gas_used == kept.gas_used && apart.output == kept.output);
}

#[test]
fn too_little_gas_is_told_from_a_wrong_input() {
    let set = BasePrecompiles::new(Fork::Jovian);
    let cases: [(u16, usize, u64); 12] = [
        (0x08, 193, 79000),
        (0x08, 384 * 500, 45000 + 34000 * 1000),
        (0x0a, 192, 50000),
        (0x0b, 256, 375),
        (0x0b, 7, 375),
        (0x0c, 160, 12000),
        (0x0c, 320 + 9, 22776),
        (0x0d, 512, 600),
        (0x0e, 288, 22500),
        (0x0f, 384, 70300),
        (0x0f, 100, 37700),
        (0x10, 64, 5500),
    ];
    for (address, length, price) in cases {
        let mut input = vec![0u8; length];
        input[0] = 1;
        let poor = set.run_index(address, input.as_slice(), price - 1);
        let rich = set.run_index(address, input.as_slice(), price);
        assert!(poor.status == PrecompileStatus::OutOfGas, "{address} {length}");
        assert!(rich.status == PrecompileStatus::Failure, "{address} {length}");
        assert!(poor.gas_used == price - 1 && rich.gas_used == 0);
    }
    let empty = set.run_index(0x0c, &[], 0);
    assert!(empty.status == PrecompileStatus::Failure);
    let mut long = vec![0u8; 96];
    long[30] = 4;
    long[31] = 1;
    let azul = BasePrecompiles::new(Fork::Azul);
    let price = 2 * 129 * 129;
    assert!(azul.run_index(5, long.as_slice(), price - 1).status == PrecompileStatus::OutOfGas);
    assert!(azul.run_index(5, long.as_slice(), price).status == PrecompileStatus::Failure);
    long[2] = 1;
    assert!(set.run_index(5, long.as_slice(), 1 << 60).status == PrecompileStatus::OutOfGas);
}

#[test]
fn word_price_of_the_longest_input_saturates() {
    assert_eq!(crate::word_priced(15, 3, 64), 21);
    assert_eq!(crate::word_priced(600, 120, usize::MAX), u64::MAX);
}

struct Overlong;

impl crate::Foreign for Overlong {
    fn ecrecover(_input: &[u8]) -> Option<[u8; 32]> {
        None
    }

    fn bn254_add_gas() -> u64 {
        0
    }

    fn bn254_mul_gas() -> u64 {
        0
    }

    fn bn254_pairing_gas(_input_len: usize) -> u64 {
        0
    }

    fn bn254_pairing_len_allowed(_rules: bn254::Rules, _input_len: usize) -> bool {
        false
    }

    fn bn254_add(_input: &[u8]) -> Option<[u8; 64]> {
        None
    }

    fn bn254_mul(_input: &[u8]) -> Option<[u8; 64]> {
        None
    }

    fn bn254_pairing(_input: &[u8], _rules: bn254::Rules) -> Option<[u8; 32]> {
        None
    }

    fn kzg(_input: &[u8], _gas_limit: u64) -> Option<(u64, [u8; 64])> {
        None
    }

    fn p256_gas(_pricing: p256::Pricing) -> u64 {
        0
    }

    fn p256(_input: &[u8]) -> Option<[u8; 32]> {
        None
    }

    fn bls(_address: u8, _input: &[u8], _gas_limit: u64, _limits: &bls12_381::InputLimits, _output: &mut [u8; 256]) -> Option<(u64, usize)> {
        Some((1, 257))
    }

    fn bls_declared_gas(_address: u8, _input_len: usize) -> u64 {
        0
    }
}

#[test]
fn a_curve_that_claims_more_output_than_fits_fails_the_call() {
    let set = BasePrecompiles::new(Fork::Isthmus);
    let result = set.compute::<Overlong>(0x0b, &[], 100);
    assert!(result.status == PrecompileStatus::Failure && result.output.is_empty());
}
