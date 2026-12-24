use chainspec::Fork;

use crate::vectors::CANDIDATES;
use crate::vectors::CONSTANTS;
use crate::vectors::DATA_GAS_CASES;
use crate::vectors::FIRST_ECOTONE_CASES;
use crate::vectors::FIRST_ECOTONE_INFO;
use crate::vectors::INFO_CASES;
use crate::vectors::INFO_WORDS;
use crate::vectors::LARGE_TX_CASES;
use crate::vectors::NO_FOOTPRINT;
use crate::vectors::OPERATOR_FEE_CASES;
use crate::vectors::OPERATOR_REFUND_CASES;
use crate::vectors::RAW_PARTS;
use crate::vectors::SELECTORS;
use crate::vectors::SYNTHETIC_CASES;
use crate::vectors::TX_CASES;
use crate::L1BlockInfo;
use crate::L1InfoError;
use crate::L1InfoVersion;

fn raw_bytes(offset: usize, length: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(length);
    let mut skipped: usize = 0;
    for part in RAW_PARTS {
        let mut index: usize = 0;
        while index < part.len() {
            let position = skipped + index;
            if position >= offset && position < offset + length {
                out.push(part[index]);
            }
            index += 1;
        }
        skipped += part.len();
    }
    assert!(out.len() == length);
    out
}

fn same_bytes(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

fn word_of(value: u128) -> [u8; 32] {
    let mut word = [0u8; 32];
    let mut index = 0;
    while index < 16 {
        word[16 + index] = (value >> (120 - 8 * index)) as u8;
        index += 1;
    }
    word
}

fn fork_of(rank: u8) -> Fork {
    match Fork::from_rank(rank) {
        Some(fork) => fork,
        None => panic!(),
    }
}

fn version_of(rank: u8) -> L1InfoVersion {
    match rank {
        0 => L1InfoVersion::Bedrock,
        1 => L1InfoVersion::Ecotone,
        2 => L1InfoVersion::Isthmus,
        3 => L1InfoVersion::Jovian,
        _ => panic!(),
    }
}

fn parsed(offset: usize, length: usize) -> L1BlockInfo {
    match crate::parse_l1_info(raw_bytes(offset, length).as_slice()) {
        Ok(info) => info,
        Err(_) => panic!(),
    }
}

fn info_at(index: usize) -> L1BlockInfo {
    let (_, _, offset, length, _, _) = INFO_CASES[index];
    parsed(offset, length)
}

#[test]
fn constants_match_reference() {
    assert!(crate::DEPOSIT_TX_TYPE as u64 == CONSTANTS[0]);
    assert!(crate::STANDARD_TOKEN_COST == CONSTANTS[1]);
    assert!(crate::NON_ZERO_BYTE_MULTIPLIER_ISTANBUL == CONSTANTS[2]);
    assert!(crate::NON_ZERO_BYTE_COST == CONSTANTS[3]);
    assert!(crate::PRE_REGOLITH_SIGNATURE_BYTES == CONSTANTS[4]);
    assert!(crate::OPERATOR_FEE_SCALAR_DECIMAL == CONSTANTS[5]);
    assert!(crate::OPERATOR_FEE_JOVIAN_MULTIPLIER == CONSTANTS[6]);
    assert!(crate::L1_COST_FASTLZ_COEF == CONSTANTS[7]);
    assert!(crate::L1_COST_INTERCEPT == CONSTANTS[8]);
    assert!(crate::MIN_TX_SIZE_SCALED == CONSTANTS[9]);
    assert!(same_bytes(&crate::BEDROCK_SELECTOR, &SELECTORS[0].0));
    assert!(same_bytes(&crate::ECOTONE_SELECTOR, &SELECTORS[1].0));
    assert!(same_bytes(&crate::ISTHMUS_SELECTOR, &SELECTORS[2].0));
    assert!(same_bytes(&crate::JOVIAN_SELECTOR, &SELECTORS[3].0));
    assert!(crate::BEDROCK_CALLDATA_LEN == SELECTORS[0].1);
    assert!(crate::ECOTONE_CALLDATA_LEN == SELECTORS[1].1);
    assert!(crate::ISTHMUS_CALLDATA_LEN == SELECTORS[2].1);
    assert!(crate::JOVIAN_CALLDATA_LEN == SELECTORS[3].1);
}

#[test]
fn l1_info_parses_mainnet_deposits_of_every_version() {
    assert!(INFO_CASES.len() == INFO_WORDS.len());
    let mut seen = [0usize; 4];
    let mut index = 0;
    while index < INFO_CASES.len() {
        let (_, _, offset, length, version, numbers) = INFO_CASES[index];
        let words = INFO_WORDS[index];
        let info = parsed(offset, length);
        assert!(info.version.rank() == version);
        assert!(info.version == version_of(version));
        assert!(info.number == numbers[0]);
        assert!(info.time == numbers[1]);
        assert!(info.sequence_number == numbers[2]);
        assert!(info.base_fee_scalar as u64 == numbers[3]);
        assert!(info.blob_base_fee_scalar as u64 == numbers[4]);
        assert!(info.operator_fee_scalar as u64 == numbers[5]);
        assert!(info.operator_fee_constant == numbers[6]);
        assert!(info.da_footprint_gas_scalar as u64 == numbers[7]);
        assert!(same_bytes(&info.base_fee, &words[0]));
        assert!(same_bytes(&info.blob_base_fee, &words[1]));
        assert!(same_bytes(&info.block_hash, &words[2]));
        assert!(same_bytes(&info.batcher_hash, &words[3]));
        assert!(same_bytes(&info.l1_fee_overhead, &words[4]));
        assert!(same_bytes(&info.l1_fee_scalar, &words[5]));
        assert!(info.empty_ecotone_scalars == (version == 0 || (numbers[3] == 0 && numbers[4] == 0)));
        seen[version as usize] += 1;
        index += 1;
    }
    assert!(seen[0] > 0 && seen[1] > 0 && seen[2] > 0 && seen[3] > 0);
}

#[test]
fn l1_info_rejects_malformed_calldata() {
    let mut done = [false; 4];
    let mut index = 0;
    while index < INFO_CASES.len() {
        let (_, _, offset, length, version, _) = INFO_CASES[index];
        if !done[version as usize] {
            done[version as usize] = true;
            let mut cut = 0;
            while cut < length {
                match crate::parse_l1_info(raw_bytes(offset, cut).as_slice()) {
                    Ok(_) => panic!(),
                    Err(error) => {
                        if cut < 4 {
                            assert!(error == L1InfoError::MissingSelector);
                        } else {
                            assert!(error == L1InfoError::InvalidLength);
                        }
                    }
                }
                cut += 1;
            }
            let mut longer = [0u8; 261];
            let whole = raw_bytes(offset, length);
            let mut copy = 0;
            while copy < length {
                longer[copy] = whole[copy];
                copy += 1;
            }
            match crate::parse_l1_info(&longer[0..length + 1]) {
                Ok(_) => panic!(),
                Err(error) => assert!(error == L1InfoError::InvalidLength),
            }
            let mut other = 0;
            while other < 4 {
                if other != version as usize {
                    let mut swapped = longer;
                    swapped[0] = SELECTORS[other].0[0];
                    swapped[1] = SELECTORS[other].0[1];
                    swapped[2] = SELECTORS[other].0[2];
                    swapped[3] = SELECTORS[other].0[3];
                    match crate::parse_l1_info(&swapped[0..length]) {
                        Ok(_) => panic!(),
                        Err(error) => assert!(error == L1InfoError::InvalidLength),
                    }
                }
                other += 1;
            }
            let mut unknown = longer;
            unknown[3] ^= 0x80;
            match crate::parse_l1_info(&unknown[0..length]) {
                Ok(_) => panic!(),
                Err(error) => assert!(error == L1InfoError::UnknownSelector),
            }
            if version == 0 {
                let mut padded = longer;
                padded[4] = 0xff;
                padded[36] = 0xff;
                padded[132] = 0xff;
                match crate::parse_l1_info(&padded[0..length]) {
                    Ok(info) => {
                        let plain = parsed(offset, length);
                        assert!(info.number == plain.number);
                        assert!(info.time == plain.time);
                        assert!(info.sequence_number == plain.sequence_number);
                    }
                    Err(_) => panic!(),
                }
            }
        }
        index += 1;
    }
    assert!(done[0] && done[1] && done[2] && done[3]);
}

#[test]
fn receipts_of_mainnet_transactions_are_reproduced() {
    assert!(TX_CASES.len() > 400);
    let mut priced = 0;
    let mut footprints = 0;
    let mut tolls = 0;
    let mut index = 0;
    while index < TX_CASES.len() {
        let (info_index, offset, length, fee, gas_used, footprint) = TX_CASES[index];
        let info = info_at(info_index);
        let fork = fork_of(INFO_CASES[info_index].1);
        let owned = raw_bytes(offset, length);
        let raw = owned.as_slice();
        assert!(!crate::is_fee_exempt(raw));
        assert!(crate::l1_data_fee_u128(&info, raw, fork) == fee);
        assert!(same_bytes(&crate::l1_data_fee(&info, raw, fork), &word_of(fee)));
        assert!(crate::l1_gas_used(&info, raw, fork) == gas_used);
        assert!(same_bytes(&crate::tx_additional_cost(&info, raw, 30000000, fork), &word_of(fee)));
        if fork.is_at_least(Fork::Fjord) {
            let size = fastlz::flz_compress_len(raw);
            assert!(same_bytes(&crate::l1_data_fee_from_fastlz_size(&info, raw, size), &word_of(fee)));
        }
        match crate::Tariff::new(&info, fork) {
            Some(tariff) => {
                let expected = if footprint == NO_FOOTPRINT { 0 } else { footprint };
                assert_eq!(tariff.toll(crate::fastlz_size(raw)), crate::Toll { l1: fee, da_footprint: expected });
                tolls += 1;
            }
            None => assert!(!fork.is_at_least(Fork::Fjord)),
        }
        if footprint != NO_FOOTPRINT {
            assert!(crate::da_footprint(raw, info.da_footprint_gas_scalar) == footprint);
            footprints += 1;
        }
        if fee > 0 {
            priced += 1;
        }
        index += 1;
    }
    assert!(priced > 100);
    assert!(footprints > 300);
    assert!(tolls > 300);
}

#[test]
fn receipts_of_large_mainnet_transactions_are_reproduced_from_fastlz_lengths() {
    assert!(LARGE_TX_CASES.len() > 100);
    let stand_in = [2u8, 1, 2, 3];
    let mut index = 0;
    while index < LARGE_TX_CASES.len() {
        let (info_index, size, fee, gas_used, footprint) = LARGE_TX_CASES[index];
        let info = info_at(info_index);
        assert!(same_bytes(&crate::l1_data_fee_from_fastlz_size(&info, &stand_in, size), &word_of(fee)));
        assert!(crate::data_gas_from_fastlz_size(size) as u128 == gas_used);
        if footprint != NO_FOOTPRINT {
            assert!(crate::da_footprint_from_fastlz_size(size, info.da_footprint_gas_scalar) == footprint);
        }
        index += 1;
    }
}

#[test]
fn deposits_and_empty_input_are_exempt() {
    let deposit = [0x7eu8, 1, 2, 3];
    let zero = [0u8; 32];
    let mut index = 0;
    while index < INFO_CASES.len() {
        let info = info_at(index);
        let fork = fork_of(INFO_CASES[index].1);
        assert!(same_bytes(&crate::l1_data_fee(&info, &deposit, fork), &zero));
        assert!(same_bytes(&crate::l1_data_fee(&info, &deposit[0..0], fork), &zero));
        assert!(same_bytes(&crate::l1_data_fee_from_fastlz_size(&info, &deposit, 500), &zero));
        assert!(crate::operator_fee_charge(&info, &deposit, 21000, fork) == 0);
        assert!(same_bytes(&crate::tx_additional_cost(&info, &deposit, 21000, fork), &zero));
        index += 1;
    }
}

fn synthetic_info(version: u8, words: &[[u8; 32]; 4], scalars: &[u32; 2]) -> L1BlockInfo {
    L1BlockInfo {
        version: version_of(version),
        number: 0,
        time: 0,
        sequence_number: 0,
        base_fee: words[0],
        block_hash: [0u8; 32],
        batcher_hash: [0u8; 32],
        l1_fee_overhead: words[2],
        l1_fee_scalar: words[3],
        blob_base_fee: words[1],
        base_fee_scalar: scalars[0],
        blob_base_fee_scalar: scalars[1],
        operator_fee_scalar: 0,
        operator_fee_constant: 0,
        da_footprint_gas_scalar: 0,
        empty_ecotone_scalars: version == 0 || (scalars[0] == 0 && scalars[1] == 0),
    }
}

#[test]
fn wide_inputs_saturate_like_the_reference() {
    let saturated = [0xffu8; 32];
    let mut hit_ceiling = 0;
    let mut index = 0;
    while index < SYNTHETIC_CASES.len() {
        let (version, fork_rank, candidate, words, scalars, fee, gas_used) = SYNTHETIC_CASES[index];
        let info = synthetic_info(version, &words, &scalars);
        let (offset, length) = CANDIDATES[candidate];
        let owned = raw_bytes(offset, length);
        let raw = owned.as_slice();
        let fork = fork_of(fork_rank);
        let got = crate::l1_data_fee(&info, raw, fork);
        assert!(same_bytes(&got, &fee));
        assert!(crate::l1_gas_used(&info, raw, fork) == gas_used);
        if same_bytes(&crate::l1_fee_scaled(&info), &saturated) {
            hit_ceiling += 1;
        }
        index += 1;
    }
    assert!(hit_ceiling > 0);
}

#[test]
fn first_ecotone_block_uses_bedrock_pricing() {
    let info = parsed(FIRST_ECOTONE_INFO.0, FIRST_ECOTONE_INFO.1);
    assert!(info.version == L1InfoVersion::Bedrock);
    assert!(info.empty_ecotone_scalars);
    let mut index = 0;
    while index < FIRST_ECOTONE_CASES.len() {
        let (offset, length, fee) = FIRST_ECOTONE_CASES[index];
        let owned = raw_bytes(offset, length);
        let raw = owned.as_slice();
        assert!(crate::l1_data_fee_u128(&info, raw, Fork::Ecotone) == fee);
        assert!(crate::l1_data_fee_u128(&info, raw, Fork::Canyon) == fee);
        let mut scalars_set = info;
        scalars_set.empty_ecotone_scalars = false;
        assert!(crate::l1_data_fee_u128(&scalars_set, raw, Fork::Ecotone) != fee);
        index += 1;
    }
    assert!(FIRST_ECOTONE_CASES.len() > 0);
}

#[test]
fn data_gas_matches_reference_cases() {
    let mut index = 0;
    while index < DATA_GAS_CASES.len() {
        let (offset, length, fork_rank, expected) = DATA_GAS_CASES[index];
        assert!(crate::data_gas(raw_bytes(offset, length).as_slice(), fork_of(fork_rank)) == expected);
        index += 1;
    }
    assert!(DATA_GAS_CASES.len() >= 4);
}

#[test]
fn operator_fee_matches_reference_formulas() {
    let base = info_at(INFO_CASES.len() - 1);
    let payer = [2u8, 1];
    let mut index = 0;
    while index < OPERATOR_FEE_CASES.len() {
        let (scalar, constant, gas, fork_rank, expected) = OPERATOR_FEE_CASES[index];
        let mut info = base;
        info.operator_fee_scalar = scalar;
        info.operator_fee_constant = constant;
        let fork = fork_of(fork_rank);
        assert!(crate::operator_fee(&info, gas, fork) == expected);
        assert!(crate::operator_fee_charge(&info, &payer, gas, fork) == expected);
        index += 1;
    }
    index = 0;
    while index < OPERATOR_REFUND_CASES.len() {
        let (scalar, constant, gas_limit, gas_spent, fork_rank, expected) = OPERATOR_REFUND_CASES[index];
        let mut info = base;
        info.operator_fee_scalar = scalar;
        info.operator_fee_constant = constant;
        assert!(crate::operator_fee_refund(&info, gas_limit, gas_spent, fork_of(fork_rank)) == expected);
        assert!(crate::operator_fee_refund(&info, gas_limit, gas_spent, Fork::Holocene) == 0);
        assert!(crate::operator_fee_refund(&info, gas_limit, gas_limit, fork_of(fork_rank)) == 0);
        index += 1;
    }
    assert!(OPERATOR_REFUND_CASES.len() > 0);
}

#[test]
fn additional_cost_adds_the_operator_fee_from_isthmus() {
    let (info_index, offset, length, fee, _, _) = TX_CASES[TX_CASES.len() - 1];
    assert!(fee > 0);
    let owned = raw_bytes(offset, length);
    let raw = owned.as_slice();
    let mut info = info_at(info_index);
    let (scalar, constant, gas, _, _) = OPERATOR_FEE_CASES[0];
    info.operator_fee_scalar = scalar;
    info.operator_fee_constant = constant;
    let fork = fork_of(INFO_CASES[info_index].1);
    let charge = crate::operator_fee_charge(&info, raw, gas, fork);
    assert!(charge > 0);
    assert!(same_bytes(&crate::tx_additional_cost(&info, raw, gas, fork), &word_of(fee + charge)));
    let before_isthmus = crate::l1_data_fee(&info, raw, Fork::Holocene);
    assert!(same_bytes(&crate::tx_additional_cost(&info, raw, gas, Fork::Holocene), &before_isthmus));
}

#[test]
fn same_fees_checks_all_eleven_fee_fields() {
    let base = info_at(INFO_CASES.len() - 1);
    let mut non_fee = base;
    non_fee.number = base.number.wrapping_add(1);
    non_fee.time = base.time.wrapping_add(1);
    non_fee.sequence_number = base.sequence_number.wrapping_add(1);
    non_fee.block_hash[0] ^= 1;
    non_fee.batcher_hash[0] ^= 1;
    assert!(base.same_fees(&non_fee));

    let mut changed = base;
    changed.version = L1InfoVersion::Bedrock;
    assert!(!base.same_fees(&changed));

    let mut changed = base;
    changed.base_fee[31] ^= 1;
    assert!(!base.same_fees(&changed));

    let mut changed = base;
    changed.l1_fee_overhead[0] ^= 1;
    assert!(!base.same_fees(&changed));

    let mut changed = base;
    changed.l1_fee_scalar[31] ^= 1;
    assert!(!base.same_fees(&changed));

    let mut changed = base;
    changed.blob_base_fee[31] ^= 1;
    assert!(!base.same_fees(&changed));

    let mut changed = base;
    changed.base_fee_scalar = base.base_fee_scalar.wrapping_add(1);
    assert!(!base.same_fees(&changed));

    let mut changed = base;
    changed.blob_base_fee_scalar = base.blob_base_fee_scalar.wrapping_add(1);
    assert!(!base.same_fees(&changed));

    let mut changed = base;
    changed.operator_fee_scalar = base.operator_fee_scalar.wrapping_add(1);
    assert!(!base.same_fees(&changed));

    let mut changed = base;
    changed.operator_fee_constant = base.operator_fee_constant.wrapping_add(1);
    assert!(!base.same_fees(&changed));

    let mut changed = base;
    changed.da_footprint_gas_scalar = base.da_footprint_gas_scalar.wrapping_add(1);
    assert!(!base.same_fees(&changed));

    let mut changed = base;
    changed.empty_ecotone_scalars = !base.empty_ecotone_scalars;
    assert!(!base.same_fees(&changed));
}
