use chainspec::Fork;

use crate::vectors::CASES;
use crate::{decode, decode_ethereum, state_root, Error};

fn case(name: &str) -> &'static str {
    let mut index: usize = 0;
    while index < CASES.len() {
        if CASES[index].0 == name {
            return CASES[index].1;
        }
        index += 1;
    }
    panic!("missing case");
}

#[test]
fn genesis_roots_and_hashes_match_base_reth_node() {
    assert!(crate::vectors::SOURCE.len() > 0);
    let mut index: usize = 0;
    while index < CASES.len() {
        let (_, text, root, hash) = CASES[index];
        let genesis = decode(text.as_bytes()).unwrap();
        assert!(state_root(genesis.accounts.as_slice()) == root);
        assert!(genesis.hash() == hash);
        index += 1;
    }
}

#[test]
fn chain_config_follows_the_genesis_fork_times() {
    let bench = decode(case("base_bench").as_bytes()).unwrap();
    assert!(bench.config.chain_id == 13371337);
    assert!(bench.config.eip1559_elasticity == 1);
    assert!(bench.config.eip1559_denominator_canyon == 50);
    assert!(bench.config.fork_at(bench.timestamp) == Fork::Jovian);
    assert!(bench.config.genesis_l2_time == bench.timestamp);
    let ecotone = decode(case("ecotone_only").as_bytes()).unwrap();
    assert!(ecotone.config.fork_at(ecotone.timestamp) == Fork::Ecotone);
    assert!(!ecotone.config.is_active(Fork::Isthmus, u64::MAX - 1));
    assert!(ecotone.header(state_root(ecotone.accounts.as_slice())).requests_hash.is_none());
    let bedrock = decode(case("bedrock_only").as_bytes()).unwrap();
    assert!(bedrock.config.fork_at(bedrock.timestamp) == Fork::Regolith);
    let header = bedrock.header(state_root(bedrock.accounts.as_slice()));
    assert!(header.withdrawals_root.is_none());
    assert!(header.base_fee.unwrap().low_u64() == crate::INITIAL_BASE_FEE);
}

#[test]
fn isthmus_withdrawals_root_is_the_message_passer_storage_root() {
    let rich = decode(case("rich_jovian").as_bytes()).unwrap();
    let header = rich.header(state_root(rich.accounts.as_slice()));
    let passer = rich.account(&chainspec::L2_TO_L1_MESSAGE_PASSER).unwrap();
    assert!(passer.storage.len() == 1);
    assert!(header.withdrawals_root.unwrap() == crate::storage_root(passer.storage.as_slice()));
    assert!(header.withdrawals_root.unwrap() != trie::EMPTY_ROOT);
    let ecotone = decode(case("ecotone_only").as_bytes()).unwrap();
    let header = ecotone.header(state_root(ecotone.accounts.as_slice()));
    assert!(header.withdrawals_root.unwrap() == trie::EMPTY_ROOT);
}

#[test]
fn malformed_genesis_is_rejected() {
    assert!(decode(b"{\"alloc\":{}}").err() == Some(Error::MissingConfig));
    assert!(decode(b"{\"config\":{}}").err() == Some(Error::MissingField("chainId")));
    assert!(decode(b"{\"config\":{\"chainId\":1,\"bedrockBlock\":5}}").err() == Some(Error::BedrockNotAtGenesis));
    assert!(decode(b"{\"config\":{\"chainId\":1},\"alloc\":{\"0x12\":{}}}").err() == Some(Error::BadAddress));
    assert!(decode(b"{\"config\":{\"chainId\":1},\"timestamp\":\"0x1g\"}").err() == Some(Error::BadField("timestamp")));
    assert!(decode(b"{\"config\":{\"chainId\":1},\"gasLimit\":\"0x10000000000000000\"}").err() == Some(Error::BadField("gasLimit")));
    assert!(decode(b"[1,2]").err() == Some(Error::Json));
    let huge = b"{\"config\":{\"chainId\":1},\"alloc\":{\"0x1111111111111111111111111111111111111111\":{\"balance\":\"115792089237316195423570985008687907853269984665640564039457584007913129639936\"}}}";
    assert!(decode(huge).err() == Some(Error::BadField("balance")));
    let largest = b"{\"config\":{\"chainId\":1},\"alloc\":{\"0x1111111111111111111111111111111111111111\":{\"balance\":\"115792089237316195423570985008687907853269984665640564039457584007913129639935\"}}}";
    let genesis = decode(largest).unwrap();
    assert!(genesis.accounts[0].balance.to_be_bytes() == [0xffu8; 32]);
}

#[test]
fn the_genesis_file_of_sepolia_gives_its_built_in_configuration() {
    let genesis = decode_ethereum(crate::sepolia::SEPOLIA.as_bytes()).unwrap();
    assert!(genesis.accounts.len() == 15);
    assert_eq!(genesis.config, chainspec::EthereumConfig::sepolia());
    let without = crate::sepolia::SEPOLIA.replace("\"chainId\"", "\"chain\"");
    assert!(decode_ethereum(without.as_bytes()).err() == Some(Error::MissingField("chainId")));
    let blobless = crate::sepolia::SEPOLIA.replace("\"max\":9", "\"max\":0");
    assert!(decode_ethereum(blobless.as_bytes()).err() == Some(Error::BadField("blobSchedule")));
}
