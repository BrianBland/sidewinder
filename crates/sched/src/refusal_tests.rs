use std::collections::BTreeMap;

use evm::AccountInfo;
use evm::Address;
use evm::NoNatives;
use evm::KECCAK_EMPTY;
use executor::BlockError;
use executor::BlockInput;
use executor::BlockOutput;
use executor::Senders;
use executor::TxError;
use u256::U256;

use crate::tests::address;
use crate::tests::block_input;
use crate::tests::call_tx;
use crate::tests::raw_transactions;
use crate::tests::shared_state;
use crate::tests::word;
use crate::tests::VectorState;
use crate::vectors::BLOCKS;
use crate::ReaderDb;
use crate::SharedNatives;

const UNIT: u64 = 1_000_000_000_000;
const PEOPLE: u64 = 5;
const PAYING_CODE: Address = [0xd9; 20];

struct Dice(u64);

impl Dice {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) % limit
    }
}

struct Wild {
    state: VectorState,
    raws: Vec<Vec<u8>>,
    senders: Vec<Address>,
    gas_limit: u64,
}

fn person(index: u64) -> Address {
    [0x81 + index as u8; 20]
}

fn wild_block(seed: u64) -> Wild {
    let vector = &BLOCKS[1];
    let mut dice = Dice(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let mut state = shared_state(vector);
    let mut paying: Vec<u8> = vec![0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x35, 0x60, 32, 0x35, 0x5a, 0xf1, 0x00];
    let paying_hash = keccak::keccak256(paying.as_slice());
    state.codes.insert(paying_hash, std::mem::take(&mut paying));
    state.accounts.insert(PAYING_CODE, Some(AccountInfo { balance: U256::ZERO, nonce: 1, code_hash: paying_hash }));
    let mut delegation: Vec<u8> = vec![0xef, 0x01, 0x00];
    delegation.extend_from_slice(&PAYING_CODE);
    let delegation_hash = keccak::keccak256(delegation.as_slice());
    state.codes.insert(delegation_hash, delegation);
    for index in 0..PEOPLE {
        let balance = U256::from_u64(UNIT / 4 * dice.below(if index == 4 { 160 } else { 24 }));
        let code_hash = if index < 2 { delegation_hash } else { KECCAK_EMPTY };
        state.accounts.insert(person(index), Some(AccountInfo { balance, nonce: 5, code_hash }));
    }
    let max_fee = word(vector.base_fee).add(word(vector.base_fee));
    let mut raws = vec![raw_transactions(vector).remove(0)];
    let mut senders = vec![address(vector.senders[0])];
    let mut nonces = [5u64; PEOPLE as usize];
    for _ in 0..3 + dice.below(8) {
        let from = dice.below(PEOPLE);
        let nonce = if dice.below(24) == 0 { nonces[from as usize] + dice.below(3) - 1 } else { nonces[from as usize] };
        nonces[from as usize] += 1;
        let (to, value) = (person(dice.below(PEOPLE)), U256::from_u64(UNIT / 8 * dice.below(12)));
        let mut data: Vec<u8> = Vec::new();
        if dice.below(2) == 0 {
            data.extend_from_slice(&U256::from_u64(UNIT / 8 * dice.below(24)).to_be_bytes());
            data.extend_from_slice(&[0; 12]);
            data.extend_from_slice(&person(dice.below(PEOPLE)));
        }
        if dice.below(6) == 0 {
            for _ in 0..dice.below(8000) {
                data.push(dice.below(256) as u8);
            }
        }
        let gas = if dice.below(12) == 0 { 700_000 + 100_000 * dice.below(8) } else { 60_000 + 20_000 * dice.below(6) };
        let gas = gas + 40 * data.len() as u64;
        raws.push(call_tx(nonce, max_fee, &to, value, gas, data.as_slice()));
        senders.push(person(from));
    }
    Wild { state, raws, senders, gas_limit: 1_000_000 + 60_000 * dice.below(10) }
}

fn outcome(done: Result<BlockOutput, BlockError>) -> Result<(Vec<u8>, BTreeMap<Address, (u64, [u8; 32])>), (usize, TxError)> {
    match done {
        Ok(output) => {
            let mut summary = output.receipts_root.to_vec();
            summary.extend_from_slice(&output.gas_used.to_be_bytes());
            summary.extend_from_slice(&output.blob_gas_used.unwrap_or(0).to_be_bytes());
            let accounts = output.state.accounts.iter().map(|account| (account.address, (account.info.nonce, account.info.balance.to_be_bytes())));
            Ok((summary, accounts.collect()))
        }
        Err(refused) => Err((refused.transaction_index, refused.error)),
    }
}

fn commit_guesses_made_on_the_parent_state(block: &Wild, input: &BlockInput) -> (Result<BlockOutput, BlockError>, usize) {
    let natives = NoNatives;
    let lanes = SharedNatives { natives: &natives };
    let l1_info = types::decode(input.transactions[0]).ok().and_then(|first| l1fee::parse_l1_info(first.input()).ok());
    let mut executor = executor::BlockExecutor::new(&chainspec::BASE_MAINNET, ReaderDb::new(&block.state), &natives, input, l1_info).unwrap();
    let mut kept = 0;
    for (position, raw) in input.transactions.iter().enumerate() {
        let sender = &block.senders[position];
        let guess = if position == 0 {
            None
        } else {
            let alone = std::slice::from_ref(raw);
            crate::speculate_all(executor.context(), &block.state, &lanes, &[], &[], alone, Some(std::slice::from_ref(sender)), 1).0.remove(0)
        };
        if guess.is_some_and(|guess| executor.commit(guess)) {
            kept += 1;
        } else if let Err(error) = executor.execute(raw, Some(sender)) {
            return (Err(BlockError { transaction_index: position, error }), kept);
        }
    }
    (Ok(executor.finish().0), kept)
}

#[test]
fn blocks_with_invalid_transactions_are_refused_at_the_same_place_however_they_were_guessed() {
    let natives = NoNatives;
    let lanes = SharedNatives { natives: &natives };
    let mut refusals: Vec<TxError> = Vec::new();
    let (mut accepted, mut kept) = (0, 0);
    for seed in 0..1500 {
        let block = wild_block(seed);
        let transactions: Vec<&[u8]> = block.raws.iter().map(|raw| raw.as_slice()).collect();
        let mut input = block_input(&BLOCKS[1], transactions.as_slice());
        input.senders = Senders::Known(block.senders.as_slice());
        input.gas_limit = block.gas_limit;
        let config = &chainspec::BASE_MAINNET;
        let serial = outcome(executor::execute_block(config, ReaderDb::new(&block.state), &natives, &input).map(|(output, _)| output));
        match &serial {
            Ok(_) => accepted += 1,
            Err((_, error)) => refusals.push(*error),
        }
        let (stale, held) = commit_guesses_made_on_the_parent_state(&block, &input);
        kept += held;
        assert_eq!(outcome(stale), serial, "seed {seed}, guesses made on the parent state");
        let workers = 1 + (seed % 4) as usize;
        let parallel = crate::execute_block(config, &block.state, &natives, &lanes, &input, workers).map(|(output, _)| output);
        assert_eq!(outcome(parallel), serial, "seed {seed}, {workers} workers");
    }
    assert!(accepted > 100 && kept > 1000, "{accepted} accepted, {kept} guesses kept");
    for kind in [TxError::InsufficientFunds, TxError::NonceMismatch, TxError::GasLimitAboveBlockRemainder, TxError::DaFootprintAboveBlockRemainder] {
        let count = refusals.iter().filter(|error| **error == kind).count();
        assert!(count > 10, "{count} blocks refused for {kind:?}");
    }
}
