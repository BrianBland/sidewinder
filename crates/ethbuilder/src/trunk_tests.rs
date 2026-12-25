use std::sync::Arc;

use evm::AccountDiff;
use evm::AccountInfo;
use evm::StateDiff;
use evm::KECCAK_EMPTY;
use ethsim::address_of;
use ethsim::Chain;
use ethsim::Contract;
use ethsim::Dice;
use ethsim::World;
use u256::U256;

use crate::sim::Plot;
use crate::trunk::Trunk;

fn random_diff(dice: &mut Dice, world: &World) -> StateDiff {
    let mut diff = StateDiff { accounts: Vec::new(), destroyed: Vec::new(), code: Vec::new() };
    for who in 0..40u32 {
        if !dice.one_in(3) {
            continue;
        }
        let address = if who < 34 { address_of(who) } else { Contract::Token.address((who - 34) as u8 % 3) };
        if diff.accounts.iter().any(|known| known.address == address) {
            continue;
        }
        if dice.one_in(6) && who < 34 {
            if world.info(&address).is_some() {
                diff.destroyed.push(address);
            }
            continue;
        }
        let mut info = world.info(&address).unwrap_or(AccountInfo { balance: U256::ONE, nonce: 0, code_hash: KECCAK_EMPTY });
        if !dice.one_in(3) {
            info.balance = U256::from_u64(dice.next());
            info.nonce = dice.below(1_000);
        }
        let mut storage: Vec<(U256, U256)> = Vec::new();
        for _ in 0..if who >= 34 { dice.below(30) } else { dice.below(2) } {
            let slot = Contract::balance_slot(&address_of(dice.below(40) as u32));
            if storage.iter().any(|(known, _)| *known == slot) {
                continue;
            }
            storage.push((slot, if dice.one_in(2) { U256::ZERO } else { U256::from_u64(dice.next()) }));
        }
        diff.accounts.push(AccountDiff { address, info, storage, storage_wiped: dice.one_in(12) });
    }
    diff
}

#[test]
fn the_root_follows_one_candidate_after_another() {
    let mut dice = Dice(5);
    for _ in 0..12 {
        let world = Arc::new(Chain::people(30, 3));
        let ground = Plot(Arc::clone(&world));
        let base = world.root();
        let mut trunk = Trunk::new(base);
        for round in 0..25 {
            let diff = random_diff(&mut dice, &world);
            for change in diff.accounts.iter().filter(|_| round % 3 == 1) {
                let some: Vec<(U256, U256)> = change.storage.iter().map(|(slot, value)| (*slot, value.add(U256::ONE))).collect();
                trunk.write(&ground, &change.address, &some).unwrap();
            }
            let mut after = (*world).clone();
            after.apply(&diff);
            assert!(trunk.finish(&ground, &diff).unwrap() == after.root(), "candidate {round}");
        }
        let nothing = StateDiff { accounts: Vec::new(), destroyed: Vec::new(), code: Vec::new() };
        assert!(trunk.finish(&ground, &nothing).unwrap() == base);
    }
}
