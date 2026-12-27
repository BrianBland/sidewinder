use crate::vectors::BASE_FEE_CASES;
use crate::vectors::BASE_TIME_SELECTORS;
use crate::vectors::CHAIN_ADDRESSES;
use crate::vectors::CHAIN_HASHES;
use crate::vectors::CHAIN_NUMBERS;
use crate::vectors::DENIM_BLOCKS;
use crate::vectors::DENIM_CONSTANTS;
use crate::vectors::EVM_SPECS;
use crate::vectors::EXECUTION_LADDER;
use crate::vectors::FEATURE_FORKS;
use crate::vectors::FORK_TIMES;
use crate::vectors::NAMED_ADDRESSES;
use crate::vectors::NAMED_HASHES;
use crate::vectors::NODE_GENESIS_HASH;
use crate::vectors::PREDEPLOY_TABLE;
use crate::BaseFeeParams;
use crate::BaseTimeCalldataError;
use crate::Chain;
use crate::ChainConfig;
use crate::DenimTimestampError;
use crate::ExtraDataError;
use crate::Feature;
use crate::Fork;
use crate::HeaderFields;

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

fn same_time(left: Option<u64>, right: Option<u64>) -> bool {
    match left {
        Some(a) => match right {
            Some(b) => a == b,
            None => false,
        },
        None => match right {
            Some(_) => false,
            None => true,
        },
    }
}

fn config_of(index: u8) -> &'static ChainConfig {
    if index == 0 {
        crate::chain_config(Chain::BaseMainnet).unwrap()
    } else {
        crate::chain_config(Chain::BaseSepolia).unwrap()
    }
}

fn fork_of(rank: u8) -> Fork {
    match Fork::from_rank(rank) {
        Some(fork) => fork,
        None => panic!(),
    }
}

#[test]
fn fork_times_match_reference_config() {
    assert!(FORK_TIMES.len() == 30);
    let mut index = 0;
    while index < FORK_TIMES.len() {
        let (chain, rank, time) = FORK_TIMES[index];
        let fork = fork_of(rank);
        assert!(fork.rank() == rank);
        assert!(same_time(config_of(chain).activation(fork), time));
        index += 1;
    }
}

#[test]
fn chain_numbers_match_reference_config() {
    let mut index = 0;
    while index < CHAIN_NUMBERS.len() {
        let (chain, numbers) = CHAIN_NUMBERS[index];
        let config = config_of(chain);
        assert!(config.chain_id == numbers[0]);
        assert!(config.l1_chain_id == numbers[1]);
        assert!(config.block_time == numbers[2]);
        assert!(config.seq_window_size == numbers[3]);
        assert!(config.max_sequencer_drift == numbers[4]);
        assert!(config.channel_timeout == numbers[5]);
        assert!(config.bedrock_block == numbers[6]);
        assert!(config.genesis_l1_number == numbers[7]);
        assert!(config.genesis_l2_number == numbers[8]);
        assert!(config.genesis_l2_time == numbers[9]);
        assert!(config.genesis_gas_limit == numbers[10]);
        assert!(config.eip1559_elasticity == numbers[11]);
        assert!(config.eip1559_denominator == numbers[12]);
        assert!(config.eip1559_denominator_canyon == numbers[13]);
        assert!(config.genesis_overhead == numbers[14]);
        assert!(config.genesis_scalar == numbers[15]);
        match crate::chain_config_by_id(numbers[0]) {
            Some(found) => assert!(found.chain_id == config.chain_id),
            None => panic!(),
        }
        index += 1;
    }
    assert!(crate::chain_config_by_id(1).is_none());
}

#[test]
fn chain_addresses_and_hashes_match_reference_config() {
    let mut index = 0;
    while index < CHAIN_ADDRESSES.len() {
        let (chain, addresses) = CHAIN_ADDRESSES[index];
        let config = config_of(chain);
        assert!(same_bytes(&config.genesis_batcher_address, &addresses[0]));
        assert!(same_bytes(&config.batch_inbox_address, &addresses[1]));
        assert!(same_bytes(&config.deposit_contract_address, &addresses[2]));
        assert!(same_bytes(&config.system_config_address, &addresses[3]));
        assert!(same_bytes(&config.protocol_versions_address, &addresses[4]));
        match config.unsafe_block_signer {
            Some(signer) => assert!(same_bytes(&signer, &addresses[5])),
            None => panic!(),
        }
        match config.activation_registry_admin {
            Some(admin) => assert!(same_bytes(&admin, &addresses[6])),
            None => panic!(),
        }
        index += 1;
    }
    index = 0;
    while index < CHAIN_HASHES.len() {
        let (chain, hashes) = CHAIN_HASHES[index];
        let config = config_of(chain);
        assert!(same_bytes(&config.genesis_l1_hash, &hashes[0]));
        assert!(same_bytes(&config.genesis_l2_hash, &hashes[1]));
        index += 1;
    }
    assert!(same_bytes(&crate::BASE_MAINNET.genesis_l2_hash, &NODE_GENESIS_HASH));
}

#[test]
fn predeploys_match_reference() {
    assert!(PREDEPLOY_TABLE.len() == crate::PREDEPLOY_COUNT);
    let mut index = 0;
    while index < PREDEPLOY_TABLE.len() {
        assert!(same_bytes(&crate::PREDEPLOYS[index], &PREDEPLOY_TABLE[index]));
        index += 1;
    }
    assert!(same_bytes(&crate::SEQUENCER_FEE_VAULT, &NAMED_ADDRESSES[0]));
    assert!(same_bytes(&crate::BASE_FEE_VAULT, &NAMED_ADDRESSES[1]));
    assert!(same_bytes(&crate::L1_FEE_VAULT, &NAMED_ADDRESSES[2]));
    assert!(same_bytes(&crate::OPERATOR_FEE_VAULT, &NAMED_ADDRESSES[3]));
    assert!(same_bytes(&crate::L1_BLOCK_INFO, &NAMED_ADDRESSES[4]));
    assert!(same_bytes(&crate::GAS_PRICE_ORACLE, &NAMED_ADDRESSES[5]));
    assert!(same_bytes(&crate::L2_TO_L1_MESSAGE_PASSER, &NAMED_ADDRESSES[6]));
    assert!(same_bytes(&crate::BASE_TIME, &NAMED_ADDRESSES[7]));
    assert!(same_bytes(&crate::DEPOSITOR_ACCOUNT, &NAMED_ADDRESSES[8]));
    assert!(same_bytes(&crate::BASE_TIME_IMPLEMENTATION, &NAMED_ADDRESSES[9]));
    assert!(same_bytes(&crate::BASE_TIME_IMPLEMENTATION_CODE_HASH, &NAMED_HASHES[0]));
    assert!(same_bytes(&crate::BASE_TIME_PROXY_CODE_HASH, &NAMED_HASHES[1]));
    assert!(same_bytes(&crate::BASE_TIME_SET_SELECTOR, &BASE_TIME_SELECTORS[0]));
    assert!(same_bytes(&crate::BASE_TIME_TIMESTAMP_MILLIS_PART_SELECTOR, &BASE_TIME_SELECTORS[1]));
    assert!(same_bytes(&crate::BASE_TIME_TIMESTAMP_MS_SELECTOR, &BASE_TIME_SELECTORS[2]));
    assert!(crate::DENIM_GAS_PARAMETER_SCALING_FACTOR as u64 == DENIM_CONSTANTS[0]);
    assert!(crate::DENIM_MAX_SEQUENCER_DRIFT == DENIM_CONSTANTS[1]);
    assert!(crate::DENIM_BLOCK_INTERVAL_MILLIS == DENIM_CONSTANTS[2]);
    let mainnet = config_of(0);
    assert!(same_bytes(&mainnet.l1_fee_vault, &NAMED_ADDRESSES[2]));
    assert!(same_bytes(&mainnet.base_fee_vault, &NAMED_ADDRESSES[1]));
    assert!(same_bytes(&mainnet.sequencer_fee_vault, &NAMED_ADDRESSES[0]));
    assert!(same_bytes(&mainnet.operator_fee_vault, &NAMED_ADDRESSES[3]));
    assert!(same_bytes(&mainnet.base_time, &NAMED_ADDRESSES[7]));
    assert!(same_bytes(&mainnet.base_time_implementation, &NAMED_ADDRESSES[9]));
    assert!(same_bytes(&mainnet.depositor_account, &NAMED_ADDRESSES[8]));
}

#[test]
fn features_map_to_reference_forks() {
    assert!(FEATURE_FORKS.len() == crate::FEATURE_COUNT);
    let mut index = 0;
    while index < FEATURE_FORKS.len() {
        let (position, rank) = FEATURE_FORKS[index];
        match Feature::from_ordinal(position) {
            Some(feature) => {
                assert!(feature.ordinal() == position);
                assert!(feature.fork().rank() == rank);
                let mut probe = 0u8;
                while (probe as usize) < crate::FORK_COUNT {
                    assert!(fork_of(probe).has(feature) == (probe >= rank));
                    probe += 1;
                }
            }
            None => panic!(),
        }
        index += 1;
    }
    assert!(Feature::from_ordinal(crate::FEATURE_COUNT).is_none());
}

#[test]
fn evm_specs_match_reference_table() {
    assert!(EVM_SPECS.len() == crate::FORK_COUNT);
    let mut index = 0;
    while index < EVM_SPECS.len() {
        let (rank, spec) = EVM_SPECS[index];
        assert!(fork_of(rank).evm_spec().rank() == spec);
        index += 1;
    }
    assert!(Fork::from_rank(crate::FORK_COUNT as u8).is_none());
}

fn on_ladder(rank: u8) -> bool {
    let mut index = 0;
    while index < EXECUTION_LADDER.len() {
        if EXECUTION_LADDER[index] == rank {
            return true;
        }
        index += 1;
    }
    false
}

#[test]
fn fork_at_walks_the_execution_ladder() {
    let mut rank = 0u8;
    while (rank as usize) < crate::FORK_COUNT {
        assert!(fork_of(rank).is_execution() == on_ladder(rank));
        rank += 1;
    }
    let mut chain = 0u8;
    while chain < 2 {
        let config = config_of(chain);
        let mut previous = Fork::Bedrock;
        let mut previous_time = 0u64;
        let mut step = 1;
        while step < EXECUTION_LADDER.len() {
            let fork = fork_of(EXECUTION_LADDER[step]);
            match config.activation(fork) {
                Some(time) => {
                    assert!(time >= previous_time);
                    assert!(config.fork_at(time).rank() == fork.rank());
                    assert!(config.is_active(fork, time));
                    assert!(config.evm_spec(time).rank() == fork.evm_spec().rank());
                    if time > previous_time {
                        assert!(config.fork_at(time - 1).rank() == previous.rank());
                        assert!(!config.is_active(fork, time - 1));
                        assert!(config.is_activation_block(fork, time, time - 1));
                        assert!(!config.is_activation_block(fork, time + 1, time));
                    }
                    previous = fork;
                    previous_time = time;
                }
                None => {
                    assert!(!config.is_active(fork, 0xffff_ffff_ffff_ffff));
                }
            }
            step += 1;
        }
        assert!(config.fork_at(0xffff_ffff_ffff_ffff).rank() == previous.rank());
        assert!(config.is_active(Fork::Bedrock, 0));
        chain += 1;
    }
    let mainnet = config_of(0);
    assert!(mainnet.fork_at(mainnet.delta_timestamp).rank() == Fork::Canyon.rank());
    assert!(mainnet.is_active(Fork::Delta, mainnet.delta_timestamp));
    assert!(!mainnet.is_active(Fork::Delta, mainnet.delta_timestamp - 1));
    assert!(mainnet.is_feature_active(Feature::SpanBatches, mainnet.delta_timestamp));
    assert!(!mainnet.is_active(Fork::PectraBlobSchedule, 0xffff_ffff_ffff_ffff));
    let sepolia = config_of(1);
    match sepolia.pectra_blob_schedule_timestamp {
        Some(time) => {
            assert!(sepolia.is_active(Fork::PectraBlobSchedule, time));
            assert!(sepolia.fork_at(time).rank() == Fork::Holocene.rank());
        }
        None => panic!(),
    }
}

#[test]
fn next_base_fee_matches_mainnet_headers() {
    assert!(BASE_FEE_CASES.len() >= 400);
    let config = config_of(0);
    let mut jovian_floor_hits = 0;
    let mut footprint_driven = 0;
    let mut index = 0;
    while index < BASE_FEE_CASES.len() {
        let (_, timestamp, gas_limit, gas_used, base_fee, blob_gas_used, extra_len, extra, child_timestamp, expected) =
            BASE_FEE_CASES[index];
        let parent = HeaderFields {
            timestamp: timestamp,
            gas_limit: gas_limit,
            gas_used: gas_used,
            base_fee_per_gas: Some(base_fee),
            blob_gas_used: blob_gas_used,
            extra_data: &extra[0..extra_len],
        };
        match config.next_base_fee(&parent, child_timestamp) {
            Some(next) => assert!(next == expected),
            None => panic!(),
        }
        if config.is_active(Fork::Jovian, timestamp) {
            let ignoring_footprint = HeaderFields {
                timestamp: timestamp,
                gas_limit: gas_limit,
                gas_used: gas_used,
                base_fee_per_gas: Some(base_fee),
                blob_gas_used: Some(0),
                extra_data: &extra[0..extra_len],
            };
            match config.next_base_fee(&ignoring_footprint, child_timestamp) {
                Some(next) => {
                    if next != expected {
                        footprint_driven += 1;
                    }
                }
                None => panic!(),
            }
            match crate::decode_jovian_extra_data(&extra[0..extra_len]) {
                Ok(decoded) => match decoded.min_base_fee {
                    Some(floor) => {
                        if floor > 0 && floor == expected {
                            jovian_floor_hits += 1;
                        }
                    }
                    None => panic!(),
                },
                Err(_) => panic!(),
            }
        }
        index += 1;
    }
    assert!(jovian_floor_hits > 0);
    assert!(footprint_driven > 0);
}

#[test]
fn next_base_fee_rejects_malformed_extra_data() {
    let config = config_of(0);
    let jovian_time = config.jovian_timestamp;
    let holocene_time = config.holocene_timestamp;
    let good_jovian = [1u8, 0, 0, 0, 250, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0];
    let good_holocene = [0u8, 0, 0, 0, 250, 0, 0, 0, 6];
    let mut length = 0;
    while length <= 17 {
        let parent = HeaderFields {
            timestamp: jovian_time,
            gas_limit: 60000000,
            gas_used: 1,
            base_fee_per_gas: Some(1000),
            blob_gas_used: None,
            extra_data: &good_jovian[0..length],
        };
        assert!(config.next_base_fee(&parent, jovian_time + 2).is_some() == (length == 17));
        let older = HeaderFields {
            timestamp: holocene_time,
            gas_limit: 60000000,
            gas_used: 1,
            base_fee_per_gas: Some(1000),
            blob_gas_used: None,
            extra_data: &good_jovian[0..length],
        };
        assert!(config.next_base_fee(&older, holocene_time + 2).is_none());
        if length <= 9 {
            let holocene = HeaderFields {
                timestamp: holocene_time,
                gas_limit: 60000000,
                gas_used: 1,
                base_fee_per_gas: Some(1000),
                blob_gas_used: None,
                extra_data: &good_holocene[0..length],
            };
            assert!(config.next_base_fee(&holocene, holocene_time + 2).is_some() == (length == 9));
        }
        length += 1;
    }
    let holocene_after_jovian = HeaderFields {
        timestamp: jovian_time,
        gas_limit: 60000000,
        gas_used: 1,
        base_fee_per_gas: Some(1000),
        blob_gas_used: None,
        extra_data: &good_holocene,
    };
    assert!(config.next_base_fee(&holocene_after_jovian, jovian_time + 2).is_none());
    let zero_elasticity = [1u8, 0, 0, 0, 250, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let zero_denominator = [1u8, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0];
    let both_zero = [1u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let bad_version = [2u8, 0, 0, 0, 250, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut variant = 0;
    while variant < 4 {
        let extra: &[u8] = if variant == 0 {
            &zero_elasticity
        } else if variant == 1 {
            &zero_denominator
        } else if variant == 2 {
            &both_zero
        } else {
            &bad_version
        };
        let parent = HeaderFields {
            timestamp: jovian_time,
            gas_limit: 60000000,
            gas_used: 10000000,
            base_fee_per_gas: Some(1000),
            blob_gas_used: None,
            extra_data: extra,
        };
        let outcome = config.next_base_fee(&parent, jovian_time + 2);
        if variant == 2 {
            match outcome {
                Some(next) => assert!(next == 1000),
                None => panic!(),
            }
        } else {
            assert!(outcome.is_none());
        }
        variant += 1;
    }
    match crate::decode_jovian_extra_data(&bad_version) {
        Ok(_) => panic!(),
        Err(error) => assert!(error == ExtraDataError::InvalidVersion(2)),
    }
    match crate::decode_holocene_extra_data(&good_jovian) {
        Ok(_) => panic!(),
        Err(error) => assert!(error == ExtraDataError::InvalidLength),
    }
    match crate::decode_extra_data(&good_holocene, Fork::Isthmus) {
        Ok(decoded) => {
            assert!(decoded.denominator == 250);
            assert!(decoded.elasticity == 6);
            assert!(decoded.min_base_fee.is_none());
        }
        Err(_) => panic!(),
    }
    assert!(crate::decode_extra_data(&good_holocene, Fork::Jovian).is_err());
    let before_base_fee = HeaderFields {
        timestamp: config.regolith_timestamp,
        gas_limit: 30000000,
        gas_used: 0,
        base_fee_per_gas: None,
        blob_gas_used: None,
        extra_data: &good_holocene[0..0],
    };
    assert!(config.next_base_fee(&before_base_fee, config.regolith_timestamp + 2).is_none());
}

#[test]
fn extra_data_encoders_reproduce_mainnet_headers() {
    let config = config_of(0);
    let mut seen_holocene = 0;
    let mut seen_jovian = 0;
    let mut index = 0;
    while index < BASE_FEE_CASES.len() {
        let (_, timestamp, _, _, _, _, extra_len, extra, _, _) = BASE_FEE_CASES[index];
        let defaults = config.base_fee_params(timestamp);
        if extra_len == 9 {
            match crate::decode_holocene_extra_data(&extra[0..9]) {
                Ok(decoded) => match crate::encode_holocene_extra_data(decoded.denominator, decoded.elasticity, defaults) {
                    Some(encoded) => assert!(same_bytes(&encoded, &extra[0..9])),
                    None => panic!(),
                },
                Err(_) => panic!(),
            }
            seen_holocene += 1;
        }
        if extra_len == 17 {
            match crate::decode_jovian_extra_data(&extra[0..17]) {
                Ok(decoded) => {
                    let floor = match decoded.min_base_fee {
                        Some(floor) => floor,
                        None => panic!(),
                    };
                    match crate::encode_jovian_extra_data(decoded.denominator, decoded.elasticity, defaults, floor) {
                        Some(encoded) => assert!(same_bytes(&encoded, &extra)),
                        None => panic!(),
                    }
                }
                Err(_) => panic!(),
            }
            seen_jovian += 1;
        }
        index += 1;
    }
    assert!(seen_holocene > 0);
    assert!(seen_jovian > 0);
    let defaults = BaseFeeParams { max_change_denominator: 250, elasticity_multiplier: 6 };
    match crate::encode_holocene_extra_data(0, 0, defaults) {
        Some(encoded) => match crate::decode_holocene_extra_data(&encoded) {
            Ok(decoded) => {
                assert!(decoded.denominator == 250);
                assert!(decoded.elasticity == 6);
            }
            Err(_) => panic!(),
        },
        None => panic!(),
    }
    let oversized = BaseFeeParams { max_change_denominator: 0x1_0000_0000, elasticity_multiplier: 6 };
    assert!(crate::encode_holocene_extra_data(0, 0, oversized).is_none());
    assert!(crate::encode_jovian_extra_data(0, 0, oversized, 1).is_none());
}

#[test]
fn denim_schedule_matches_mainnet_blocks() {
    let config = config_of(0);
    let schedule = match config.denim_schedule() {
        Some(schedule) => schedule,
        None => panic!(),
    };
    let activation_time = match config.denim_timestamp {
        Some(time) => time,
        None => panic!(),
    };
    let mut first_with_deposit = 0u64;
    let mut seen_before = 0;
    let mut seen_after = 0;
    let mut index = 0;
    while index < DENIM_BLOCKS.len() {
        let (number, timestamp, calldata) = DENIM_BLOCKS[index];
        let (seconds, millis_part) = schedule.timestamp_parts_for_block(number);
        assert!(seconds == timestamp);
        assert!(schedule.millis_for_block(number) == timestamp * 1000 + (millis_part as u64));
        assert!(schedule.validate_header_timestamp(number, timestamp).is_ok());
        match calldata {
            Some(bytes) => {
                if first_with_deposit == 0 {
                    first_with_deposit = number;
                }
                assert!(schedule.is_subsecond_active_at_block(number));
                assert!(config.is_active(Fork::Denim, timestamp));
                match crate::decode_base_time_calldata(&bytes) {
                    Ok(decoded) => assert!(decoded == millis_part),
                    Err(_) => panic!(),
                }
                match crate::encode_base_time_calldata(millis_part) {
                    Some(encoded) => assert!(same_bytes(&encoded, &bytes)),
                    None => panic!(),
                }
                assert!(schedule.validate_block_timestamp(number, timestamp, millis_part).is_ok());
                match schedule.validate_block_timestamp(number, timestamp, (millis_part + 200) % 1000) {
                    Ok(_) => panic!(),
                    Err(error) => assert!(
                        error
                            == DenimTimestampError::InvalidTimestampMillisPart {
                                expected: millis_part,
                                actual: (millis_part + 200) % 1000,
                            }
                    ),
                }
                match schedule.validate_header_timestamp(number, timestamp + 1) {
                    Ok(_) => panic!(),
                    Err(error) => assert!(
                        error == DenimTimestampError::InvalidTimestamp { expected: timestamp, actual: timestamp + 1 }
                    ),
                }
                seen_after += 1;
            }
            None => {
                assert!(!schedule.is_subsecond_active_at_block(number));
                assert!(!config.is_active(Fork::Denim, timestamp));
                assert!(millis_part == 0);
                assert!(schedule.validate_header_timestamp(number, timestamp + 1).is_ok());
                seen_before += 1;
            }
        }
        if index > 0 {
            let (previous_number, previous_timestamp, _) = DENIM_BLOCKS[index - 1];
            if previous_number + 1 == number {
                assert!(config.is_timestamp_valid_after_parent(timestamp, previous_timestamp));
                assert!(!config.is_timestamp_valid_after_parent(previous_timestamp, timestamp + 1));
                if timestamp == previous_timestamp {
                    assert!(config.is_active(Fork::Denim, previous_timestamp));
                }
            }
        }
        index += 1;
    }
    assert!(seen_before > 0);
    assert!(seen_after > 0);
    assert!(schedule.activation_block_number() == first_with_deposit);
    assert!(schedule.millis_for_block(first_with_deposit) >= activation_time * 1000);
    assert!(schedule.millis_for_block(first_with_deposit - 1) < activation_time * 1000);
    assert!(!config.is_timestamp_valid_after_parent(activation_time - 10, activation_time - 10));
    assert!(config.is_timestamp_valid_after_parent(activation_time + 10, activation_time + 10));
}

#[test]
fn base_time_calldata_rejects_malformed_input() {
    let good = match crate::encode_base_time_calldata(400) {
        Some(encoded) => encoded,
        None => panic!(),
    };
    let mut length = 0;
    while length < 36 {
        match crate::decode_base_time_calldata(&good[0..length]) {
            Ok(_) => panic!(),
            Err(error) => {
                if length < 4 {
                    assert!(error == BaseTimeCalldataError::MissingSelector);
                } else {
                    assert!(error == BaseTimeCalldataError::InvalidLength);
                }
            }
        }
        length += 1;
    }
    let mut longer = [0u8; 37];
    let mut index = 0;
    while index < 36 {
        longer[index] = good[index];
        index += 1;
    }
    assert!(crate::decode_base_time_calldata(&longer).is_err());
    let mut wrong_selector = good;
    wrong_selector[3] ^= 1;
    match crate::decode_base_time_calldata(&wrong_selector) {
        Ok(_) => panic!(),
        Err(error) => assert!(error == BaseTimeCalldataError::InvalidSelector),
    }
    index = 4;
    while index < 34 {
        let mut padded = good;
        padded[index] = 1;
        match crate::decode_base_time_calldata(&padded) {
            Ok(_) => panic!(),
            Err(error) => assert!(error == BaseTimeCalldataError::NonZeroPadding),
        }
        index += 1;
    }
    let mut millis = 0u16;
    while millis < 1200 {
        let valid = millis < 1000 && millis % 200 == 0;
        assert!(crate::is_valid_timestamp_millis_part(millis) == valid);
        assert!(crate::encode_base_time_calldata(millis).is_some() == valid);
        let mut raw = good;
        raw[34] = (millis >> 8) as u8;
        raw[35] = millis as u8;
        match crate::decode_base_time_calldata(&raw) {
            Ok(decoded) => {
                assert!(valid);
                assert!(decoded == millis);
            }
            Err(error) => {
                assert!(!valid);
                assert!(error == BaseTimeCalldataError::InvalidTimestampMillisPart(millis));
            }
        }
        millis += 1;
    }
}

#[test]
fn denim_activation_scaling_matches_mainnet_transition() {
    let config = config_of(0);
    let activation_time = match config.denim_timestamp {
        Some(time) => time,
        None => panic!(),
    };
    let mut found = false;
    let mut index = 1;
    while index < BASE_FEE_CASES.len() {
        let (number, timestamp, gas_limit, _, _, _, extra_len, extra, _, _) = BASE_FEE_CASES[index];
        let (previous_number, previous_timestamp, previous_gas_limit, _, _, _, previous_len, previous_extra, _, _) =
            BASE_FEE_CASES[index - 1];
        if previous_number + 1 == number && config.is_activation_block(Fork::Denim, timestamp, previous_timestamp) {
            assert!(timestamp >= activation_time);
            assert!(crate::denim_scaled_gas_limit(previous_gas_limit) == gas_limit);
            let before = match crate::decode_jovian_extra_data(&previous_extra[0..previous_len]) {
                Ok(decoded) => decoded,
                Err(_) => panic!(),
            };
            let after = match crate::decode_jovian_extra_data(&extra[0..extra_len]) {
                Ok(decoded) => decoded,
                Err(_) => panic!(),
            };
            assert!(crate::denim_scaled_denominator(before.denominator) == after.denominator);
            assert!(before.elasticity == after.elasticity);
            found = true;
        }
        index += 1;
    }
    assert!(found);
    assert!(crate::denim_scaled_denominator(0xffff_ffff) == 0xffff_ffff);
}

#[test]
fn execution_forks_after_genesis_match_the_mainnet_fork_id_schedule() {
    let expected: [u64; 11] = [
        1_704_992_401,
        1_710_374_401,
        1_720_627_201,
        1_726_070_401,
        1_736_445_601,
        1_746_806_401,
        1_764_691_201,
        1_779_991_200,
        1_782_410_400,
        1_790_791_200,
        1_793_901_600,
    ];
    let config = &crate::BASE_MAINNET;
    let found = config.time_forks_after(config.genesis_l2_time);
    assert!(found.as_slice() == expected.as_slice());
    assert!(config.time_forks_after(1_782_410_400).len() == 2);
}

#[test]
fn milestones_start_at_the_genesis_block_and_belong_to_their_chain() {
    let mut other = crate::BASE_MAINNET.clone();
    other.genesis_l2_hash = [7u8; 32];
    assert!(crate::milestone_from(&other, 0).is_none());
    for chain in [&crate::BASE_MAINNET, &crate::BASE_SEPOLIA] {
        assert!(crate::milestone_from(chain, 0) == Some((0, chain.genesis_l2_hash)));
        let (first, hash) = crate::milestone_from(chain, 1).unwrap();
        assert!(crate::milestone_from(chain, first) == Some((first, hash)));
        let mut last = first;
        let mut seen = hash;
        loop {
            match crate::milestone_from(chain, last + 1) {
                Some((number, hash)) => {
                    assert!(number == last + first && hash != seen);
                    last = number;
                    seen = hash;
                }
                None => break,
            }
        }
        assert!(last > 70_000_000);
    }
}

#[test]
fn every_milestone_hash_is_written_as_64_hex_digits() {
    assert!(crate::milestones::faults() == 0);
}

#[test]
fn ethereum_networks_change_forks_and_blobs_at_their_times() {
    use crate::EthereumConfig;
    use crate::EthereumFork;
    let networks = [EthereumConfig::mainnet(), EthereumConfig::sepolia(), EthereumConfig::hoodi()];
    for config in networks.iter() {
        assert_eq!(EthereumConfig::by_chain_id(config.chain_id).as_ref(), Some(config));
        let amsterdam = config.amsterdam.unwrap();
        let osaka = config.osaka.unwrap();
        assert_eq!(config.fork_at(amsterdam), EthereumFork::Amsterdam);
        assert_eq!(config.fork_at(amsterdam - 1), EthereumFork::Osaka);
        assert_eq!(config.fork_at(osaka - 1), EthereumFork::Prague);
        assert_eq!(config.fork_at(config.prague.unwrap() - 1), EthereumFork::Cancun);
        assert_eq!(config.blobs_at(osaka), Some(crate::PRAGUE_BLOBS));
        assert_eq!(config.blobs_at(amsterdam), Some(crate::BPO2_BLOBS));
        let times = config.time_forks();
        assert!(times.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(times.len(), 7 - (config.genesis_time > 1_700_000_000) as usize);
        assert_eq!(config.blobs_at(times[times.len() - 3]), Some(crate::BPO1_BLOBS));
    }
    let mainnet = &networks[0];
    assert_eq!(mainnet.fork_at(1_681_338_454), EthereumFork::Paris);
    assert_eq!(mainnet.fork_at(1_681_338_455), EthereumFork::Shanghai);
    assert_eq!(mainnet.blobs_at(1_681_338_455), None);
    assert!(EthereumConfig::by_chain_id(8453).is_none());
}
