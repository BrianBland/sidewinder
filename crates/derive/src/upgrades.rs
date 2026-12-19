use chainspec::ChainConfig;
use chainspec::Fork;

use crate::deposits::encode_deposit_tx;
use crate::deposits::upgrade_deposit_source_hash;
use crate::deposits::DepositTx;
use crate::upgrade_code;

pub const UPGRADE_TO_SELECTOR: [u8; 4] = [0x36, 0x59, 0xcf, 0xe6];
pub const ZERO_ADDRESS: [u8; 20] = [0u8; 20];
pub const EIP4788_FROM: [u8; 20] = [0x0b, 0x79, 0x9c, 0x86, 0xa4, 0x9d, 0xee, 0xb9, 0x04, 0x02, 0x69, 0x1f, 0x10, 0x41, 0xaa, 0x3a, 0xf2, 0xd3, 0xc8, 0x75];
pub const EIP2935_FROM: [u8; 20] = [0x34, 0x62, 0x41, 0x3a, 0xf4, 0x60, 0x90, 0x98, 0xe1, 0xe2, 0x7a, 0x49, 0x0f, 0x55, 0x4f, 0x26, 0x02, 0x13, 0xd6, 0x85];

pub const ECOTONE_UPGRADE_TX_COUNT: usize = 6;
pub const FJORD_UPGRADE_TX_COUNT: usize = 3;
pub const ISTHMUS_UPGRADE_TX_COUNT: usize = 8;
pub const JOVIAN_UPGRADE_TX_COUNT: usize = 5;

pub fn deployer_address(index: u8) -> [u8; 20] {
    let mut address = [0u8; 20];
    address[0] = 0x42;
    address[1] = 0x10;
    address[19] = index;
    address
}

pub fn create_address(deployer: &[u8; 20], nonce: u64) -> [u8; 20] {
    let mut encoded: Vec<u8> = Vec::with_capacity(32);
    let list = rlp::begin_list(&mut encoded);
    rlp::encode_bytes(&mut encoded, deployer.as_slice());
    rlp::encode_u64(&mut encoded, nonce);
    rlp::end_list(&mut encoded, list);
    let hash = keccak::keccak256(encoded.as_slice());
    let mut address = [0u8; 20];
    let mut index = 0;
    while index < 20 {
        address[index] = hash[12 + index];
        index += 1;
    }
    address
}

fn selector(signature: &[u8]) -> [u8; 4] {
    let hash = keccak::keccak256(signature);
    [hash[0], hash[1], hash[2], hash[3]]
}

fn upgrade_to_calldata(implementation: &[u8; 20]) -> [u8; 36] {
    let mut calldata = [0u8; 36];
    let mut index = 0;
    while index < 4 {
        calldata[index] = UPGRADE_TO_SELECTOR[index];
        index += 1;
    }
    index = 0;
    while index < 20 {
        calldata[16 + index] = implementation[index];
        index += 1;
    }
    calldata
}

fn deposit(intent: &[u8], from: [u8; 20], to: Option<[u8; 20]>, gas_limit: u64, input: &[u8]) -> Vec<u8> {
    encode_deposit_tx(&DepositTx {
        source_hash: upgrade_deposit_source_hash(intent),
        from: from,
        to: to,
        mint: 0,
        value: [0u8; 32],
        gas_limit: gas_limit,
        is_system_transaction: false,
        input: input,
    })
}

pub fn ecotone_upgrade_txs(cfg: &ChainConfig) -> Vec<Vec<u8>> {
    let l1_block = create_address(&deployer_address(0), 0);
    let gas_price_oracle = create_address(&deployer_address(1), 0);
    let mut txs: Vec<Vec<u8>> = Vec::with_capacity(ECOTONE_UPGRADE_TX_COUNT);
    txs.push(deposit(b"Ecotone: L1 Block Deployment", deployer_address(0), None, 375_000, upgrade_code::L1_BLOCK_ECOTONE.as_slice()));
    txs.push(deposit(b"Ecotone: Gas Price Oracle Deployment", deployer_address(1), None, 1_000_000, upgrade_code::GPO_ECOTONE.as_slice()));
    txs.push(deposit(b"Ecotone: L1 Block Proxy Update", ZERO_ADDRESS, Some(chainspec::L1_BLOCK_INFO), 50_000, upgrade_to_calldata(&l1_block).as_slice()));
    txs.push(deposit(b"Ecotone: Gas Price Oracle Proxy Update", ZERO_ADDRESS, Some(chainspec::GAS_PRICE_ORACLE), 50_000, upgrade_to_calldata(&gas_price_oracle).as_slice()));
    txs.push(deposit(b"Ecotone: Gas Price Oracle Set Ecotone", cfg.depositor_account, Some(chainspec::GAS_PRICE_ORACLE), 80_000, selector(b"setEcotone()").as_slice()));
    txs.push(deposit(b"Ecotone: beacon block roots contract deployment", EIP4788_FROM, None, 250_000, upgrade_code::EIP4788_ECOTONE.as_slice()));
    txs
}

pub fn fjord_upgrade_txs(cfg: &ChainConfig) -> Vec<Vec<u8>> {
    let gas_price_oracle = create_address(&deployer_address(2), 0);
    let mut txs: Vec<Vec<u8>> = Vec::with_capacity(FJORD_UPGRADE_TX_COUNT);
    txs.push(deposit(b"Fjord: Gas Price Oracle Deployment", deployer_address(2), None, 1_450_000, upgrade_code::GPO_FJORD.as_slice()));
    txs.push(deposit(b"Fjord: Gas Price Oracle Proxy Update", ZERO_ADDRESS, Some(chainspec::GAS_PRICE_ORACLE), 50_000, upgrade_to_calldata(&gas_price_oracle).as_slice()));
    txs.push(deposit(b"Fjord: Gas Price Oracle Set Fjord", cfg.depositor_account, Some(chainspec::GAS_PRICE_ORACLE), 90_000, selector(b"setFjord()").as_slice()));
    txs
}

pub fn isthmus_upgrade_txs(cfg: &ChainConfig) -> Vec<Vec<u8>> {
    let l1_block = create_address(&deployer_address(3), 0);
    let gas_price_oracle = create_address(&deployer_address(4), 0);
    let operator_fee_vault = create_address(&deployer_address(5), 0);
    let mut txs: Vec<Vec<u8>> = Vec::with_capacity(ISTHMUS_UPGRADE_TX_COUNT);
    txs.push(deposit(b"Isthmus: L1 Block Deployment", deployer_address(3), None, 425_000, upgrade_code::L1_BLOCK_ISTHMUS.as_slice()));
    txs.push(deposit(b"Isthmus: Gas Price Oracle Deployment", deployer_address(4), None, 1_625_000, upgrade_code::GPO_ISTHMUS.as_slice()));
    txs.push(deposit(b"Isthmus: Operator Fee Vault Deployment", deployer_address(5), None, 500_000, upgrade_code::OFV_ISTHMUS.as_slice()));
    txs.push(deposit(b"Isthmus: L1 Block Proxy Update", ZERO_ADDRESS, Some(chainspec::L1_BLOCK_INFO), 50_000, upgrade_to_calldata(&l1_block).as_slice()));
    txs.push(deposit(b"Isthmus: Gas Price Oracle Proxy Update", ZERO_ADDRESS, Some(chainspec::GAS_PRICE_ORACLE), 50_000, upgrade_to_calldata(&gas_price_oracle).as_slice()));
    txs.push(deposit(b"Isthmus: Operator Fee Vault Proxy Update", ZERO_ADDRESS, Some(chainspec::OPERATOR_FEE_VAULT), 50_000, upgrade_to_calldata(&operator_fee_vault).as_slice()));
    txs.push(deposit(b"Isthmus: Gas Price Oracle Set Isthmus", cfg.depositor_account, Some(chainspec::GAS_PRICE_ORACLE), 90_000, selector(b"setIsthmus()").as_slice()));
    txs.push(deposit(b"Isthmus: EIP-2935 Contract Deployment", EIP2935_FROM, None, 250_000, upgrade_code::EIP2935_ISTHMUS.as_slice()));
    txs
}

pub fn jovian_upgrade_txs(cfg: &ChainConfig) -> Vec<Vec<u8>> {
    let l1_block = create_address(&deployer_address(6), 0);
    let gas_price_oracle = create_address(&deployer_address(7), 0);
    let mut txs: Vec<Vec<u8>> = Vec::with_capacity(JOVIAN_UPGRADE_TX_COUNT);
    txs.push(deposit(b"Jovian: L1 Block Deployment", deployer_address(6), None, 447_315, upgrade_code::L1_BLOCK_JOVIAN.as_slice()));
    txs.push(deposit(b"Jovian: L1 Block Proxy Update", ZERO_ADDRESS, Some(chainspec::L1_BLOCK_INFO), 50_000, upgrade_to_calldata(&l1_block).as_slice()));
    txs.push(deposit(b"Jovian: Gas Price Oracle Deployment", deployer_address(7), None, 1_750_714, upgrade_code::GPO_JOVIAN.as_slice()));
    txs.push(deposit(b"Jovian: Gas Price Oracle Proxy Update", ZERO_ADDRESS, Some(chainspec::GAS_PRICE_ORACLE), 50_000, upgrade_to_calldata(&gas_price_oracle).as_slice()));
    txs.push(deposit(b"Jovian: Gas Price Oracle Set Jovian", cfg.depositor_account, Some(chainspec::GAS_PRICE_ORACLE), 90_000, selector(b"setJovian()").as_slice()));
    txs
}

pub fn upgrade_txs(cfg: &ChainConfig, l2_timestamp: u64, l2_parent_timestamp: u64) -> Vec<Vec<u8>> {
    let mut txs: Vec<Vec<u8>> = Vec::new();
    if cfg.is_activation_block(Fork::Ecotone, l2_timestamp, l2_parent_timestamp) {
        append(&mut txs, ecotone_upgrade_txs(cfg));
    }
    if cfg.is_activation_block(Fork::Fjord, l2_timestamp, l2_parent_timestamp) {
        append(&mut txs, fjord_upgrade_txs(cfg));
    }
    if cfg.is_activation_block(Fork::Isthmus, l2_timestamp, l2_parent_timestamp) {
        append(&mut txs, isthmus_upgrade_txs(cfg));
    }
    if cfg.is_activation_block(Fork::Jovian, l2_timestamp, l2_parent_timestamp) {
        append(&mut txs, jovian_upgrade_txs(cfg));
    }
    txs
}

fn append(into: &mut Vec<Vec<u8>>, from: Vec<Vec<u8>>) {
    let mut index = 0;
    while index < from.len() {
        into.push(from[index].clone());
        index += 1;
    }
}
