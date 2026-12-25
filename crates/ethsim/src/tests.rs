use evm::Address;
use ethereum::draft_header;
use ethereum::Assembly;
use ethereum::Intent;
use ethereum::StateDb;
use evm::AccountInfo;
use evm::NoNatives;
use evm::B256;
use sched::StateReader;
use u256::U256;

use crate::address_of;
use crate::word_of;
use crate::words;
use crate::Chain;
use crate::Contract;
use crate::Era;
use crate::Fields;
use crate::World;

struct Shown<'w>(&'w World);

impl StateReader for Shown<'_> {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        self.0.account(address)
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        self.0.storage(address, slot)
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        self.0.code(code_hash)
    }

    fn block_hash(&self, number: u64) -> Option<B256> {
        self.0.block_hash(number)
    }
}

fn calls() -> Vec<(Contract, u64, Vec<U256>)> {
    vec![
        (Contract::Token, 120_000, vec![word_of(&address_of(2)), U256::from_u64(40)]),
        (Contract::Pool, 400_000, vec![word_of(&address_of(1))]),
        (Contract::Burner, 200_000, vec![U256::from_u64(100)]),
        (Contract::Writer, 900_000, vec![U256::from_u64(7), U256::from_u64(3), U256::ONE]),
        (Contract::Writer, 900_000, vec![U256::from_u64(7), U256::from_u64(3), U256::ZERO]),
        (Contract::Scene, 1_500_000, vec![]),
        (Contract::Factory, 900_000, vec![]),
        (Contract::Fickle, 900_000, vec![]),
        (Contract::Fickle, 900_000, vec![]),
    ]
}

#[test]
fn the_contracts_do_what_they_say_and_the_judge_agrees() {
    for era in Era::ALL {
        let chain = Chain::begin(era, 60_000_000, Chain::people(4, 1));
        let intent = Intent {
            timestamp: era.time() + 12,
            prev_randao: [3; 32],
            fee_recipient: [0xfe; 20],
            withdrawals: vec![payload::Withdrawal { index: 1, validator_index: 2, address: [0xfe; 20], amount: 9 }],
            parent_beacon_block_root: [4; 32],
            slot_number: (era == Era::Amsterdam).then_some(1_001),
            gas_target: 60_000_000,
            extra_data: Vec::new(),
        };
        let parent = types::decode_header(&chain.header).unwrap();
        let (rules, header) = draft_header(chain.config, &parent, &chain.hash, &intent).unwrap();
        let mut assembly = Assembly::open(rules, header, &intent, StateDb::new(Shown(&chain.world)), &NoNatives);
        let sender = address_of(1);
        let mut raws: Vec<Vec<u8>> = Vec::new();
        for (nonce, (contract, gas, input)) in calls().into_iter().enumerate() {
            let mut fields = Fields::plain(nonce as u64);
            (fields.to, fields.gas, fields.value, fields.input) = (Some(contract.address(0)), gas, 0, words(&input));
            let raw = fields.sign(1);
            let done = assembly.speculate(&raw, None);
            assert!(done.sender == Some(sender));
            assert!(done.result.as_ref().unwrap().success, "{contract:?} in {era:?}");
            assembly.commit(&raw, None, &done).unwrap();
            raws.push(raw);
        }
        let views: Vec<&[u8]> = raws.iter().map(Vec::as_slice).collect();
        let (built, _) = assembly.close(|at| views[at]).unwrap();
        let mut after = (*chain.world).clone();
        after.apply(&built.state);
        let token = Contract::Token.address(0);
        assert!(after.storage(&token, &Contract::balance_slot(&address_of(2))) == Some(U256::from_u64(1_000_042)));
        assert!(after.storage(&token, &Contract::balance_slot(&sender)) == Some(U256::from_u64(1_000_001 - 40)));
        assert!(after.storage(&Contract::Writer.address(0), &U256::from_u64(8)) == Some(U256::ZERO));
        assert!(after.storage(&Contract::Scene.address(0), &U256::from_u64(2)) == Some(word_of(&[0xfe; 20])));
        let mut header = built.header;
        header.state_root = after.root();
        let mut encoded: Vec<u8> = Vec::new();
        header.encode(&mut encoded);
        let senders = vec![sender; views.len()];
        let verdict = chain.judge(&encoded, &views, &senders, &intent.withdrawals, built.list.as_deref(), &[0xfe; 20]).unwrap();
        assert!(verdict.chain.number == 101 && !verdict.paid.is_zero());
        header.gas_used += 1;
        encoded.clear();
        header.encode(&mut encoded);
        assert!(chain.judge(&encoded, &views, &senders, &intent.withdrawals, built.list.as_deref(), &[0xfe; 20]).is_err());
    }
}

#[test]
fn a_path_leads_to_the_root() {
    let world = Chain::people(300, 2);
    let root = world.root();
    let token = Contract::Token.address(1);
    let slot = keccak::keccak256_32(&Contract::balance_slot(&address_of(77)).to_be_bytes());
    let path = world.climb(&keccak::keccak256_20(&token), &[slot]);
    let nodes: Vec<&[u8]> = path.nodes.iter().map(Vec::as_slice).collect();
    let account = trie::verify_account_proof(&root, &token, &nodes).unwrap().unwrap();
    assert!(account.storage_root == path.storage_root);
    let nodes: Vec<&[u8]> = path.slots[0].iter().map(Vec::as_slice).collect();
    let found = trie::verify_storage_proof(&path.storage_root, &Contract::balance_slot(&address_of(77)).to_be_bytes(), &nodes).unwrap();
    assert!(found == U256::from_u64(1_000_077).to_be_bytes());
}
