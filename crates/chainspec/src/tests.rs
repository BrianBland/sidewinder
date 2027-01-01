use crate::vectors::BASE_FEE_CASES;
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
use crate::vectors::NODE_GENESIS_HASH;
use crate::BaseFeeParams;
use crate::BaseTimeCalldataError;
use crate::Chain;
use crate::ChainConfig;
use crate::DenimTimestampError;
use crate::ExtraDataError;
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
    assert!(FORK_TIMES.len() == 26);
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
        assert!(config.genesis_l1_number == numbers[4]);
        assert!(config.genesis_l2_number == numbers[5]);
        assert!(config.genesis_l2_time == numbers[6]);
        assert!(config.eip1559_elasticity == numbers[7]);
        assert!(config.eip1559_denominator == numbers[8]);
        assert!(config.eip1559_denominator_canyon == numbers[9]);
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
        match config.unsafe_block_signer {
            Some(signer) => assert!(same_bytes(&signer, &addresses[4])),
            None => panic!(),
        }
        match config.activation_registry_admin {
            Some(admin) => assert!(same_bytes(&admin, &addresses[5])),
            None => panic!(),
        }
        index += 1;
    }
    index = 0;
    while index < CHAIN_HASHES.len() {
        let (chain, hash) = CHAIN_HASHES[index];
        let config = config_of(chain);
        assert!(same_bytes(&config.genesis_l2_hash, &hash));
        index += 1;
    }
    assert!(same_bytes(&crate::BASE_MAINNET.genesis_l2_hash, &NODE_GENESIS_HASH));
}

#[test]
fn named_accounts_and_times_match_reference() {
    let named = [
        crate::SEQUENCER_FEE_VAULT, crate::BASE_FEE_VAULT, crate::L1_FEE_VAULT, crate::OPERATOR_FEE_VAULT,
        crate::L1_BLOCK_INFO, crate::L2_TO_L1_MESSAGE_PASSER, crate::BASE_TIME, crate::DEPOSITOR_ACCOUNT,
    ];
    assert!(named == NAMED_ADDRESSES);
    assert!([crate::DENIM_MAX_SEQUENCER_DRIFT, crate::DENIM_BLOCK_INTERVAL_MILLIS] == DENIM_CONSTANTS);
    let mainnet = config_of(0);
    assert!([mainnet.sequencer_fee_vault, mainnet.base_time, mainnet.depositor_account] == [named[0], named[6], named[7]]);
}

#[test]
fn features_map_to_reference_forks() {
    for (feature, rank) in FEATURE_FORKS {
        assert!(feature.fork().rank() == *rank);
        for &probe in EXECUTION_LADDER {
            assert!(fork_of(probe).has(*feature) == (probe >= *rank));
        }
    }
}

#[test]
fn evm_specs_match_reference_table() {
    assert!(EVM_SPECS.len() == EXECUTION_LADDER.len());
    for &(rank, spec) in EVM_SPECS {
        assert!(fork_of(rank).evm_spec().rank() == spec);
    }
}

#[test]
fn fork_at_walks_the_execution_ladder() {
    for rank in 0..=u8::MAX {
        assert!(Fork::from_rank(rank).map(|fork| fork.rank()) == EXECUTION_LADDER.contains(&rank).then_some(rank));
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
                    if time > previous_time {
                        assert!(config.fork_at(time - 1).rank() == previous.rank());
                        assert!(!config.is_active(fork, time - 1));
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
    match crate::decode_holocene_extra_data(&good_holocene) {
        Ok(decoded) => {
            assert!(decoded.denominator == 250);
            assert!(decoded.elasticity == 6);
            assert!(decoded.min_base_fee.is_none());
        }
        Err(_) => panic!(),
    }
    assert!(crate::decode_jovian_extra_data(&good_holocene).is_err());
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
fn the_extra_data_encoder_reproduces_mainnet_headers() {
    let config = config_of(0);
    let mut seen = 0;
    for (_, timestamp, _, _, _, _, extra_len, extra, _, _) in BASE_FEE_CASES.iter().filter(|case| case.6 == 17) {
        let decoded = crate::decode_jovian_extra_data(&extra[..*extra_len]).ok().unwrap();
        let encoded = crate::encode_jovian_extra_data(decoded.denominator, decoded.elasticity, config.base_fee_params(*timestamp), decoded.min_base_fee.unwrap());
        assert!(encoded == Some(*extra));
        seen += 1;
    }
    assert!(seen > 0);
    let defaults = BaseFeeParams { max_change_denominator: 250, elasticity_multiplier: 6 };
    assert!(crate::encode_jovian_extra_data(0, 0, defaults, 1) == crate::encode_jovian_extra_data(250, 6, defaults, 1));
    let oversized = BaseFeeParams { max_change_denominator: 0x1_0000_0000, elasticity_multiplier: 6 };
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
    assert!(schedule.genesis_block_number + schedule.activation_block_offset() == first_with_deposit);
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
}
