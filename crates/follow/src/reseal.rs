use builder::ChangeSink;
use builder::Cumulative;
use builder::Dropped;
use coil::AccountValue;
use coil::ChangeSet;
use coil::Store;
use coil::EMPTY_STORAGE_ROOT;
use evm::AccountDiff;
use evm::AccountInfo;
use evm::Address;
use evm::Bytecode;
use evm::StateDiff;
use evm::B256;
use u256::U256;

struct BucketSink {
    changes: ChangeSet,
}

impl ChangeSink for BucketSink {
    fn bucket(&self, account_key: &B256, depth: usize) -> usize {
        rootd::subtrie::prefix_of(account_key, depth)
    }

    fn account(&mut self, address: &Address, info: &AccountInfo) {
        self.changes.set_account(address, &AccountValue { nonce: info.nonce, balance: info.balance, code_hash: info.code_hash, storage_root: EMPTY_STORAGE_ROOT });
    }

    fn slot(&mut self, address: &Address, slot: &U256, value: &U256) {
        self.changes.set_slot(address, &slot.to_be_bytes(), *value);
    }

    fn code(&mut self, hash: &B256, code: &Bytecode) {
        self.changes.add_code(hash, code.bytes());
    }
}

pub fn reseal_changes(state: &mut Cumulative, account_depth: usize) -> ChangeSet {
    let mut sink = BucketSink { changes: ChangeSet::new() };
    state.write_recent(account_depth, &mut sink);
    sink.changes
}

pub fn retreat_changes(state: &mut Cumulative, account_depth: usize, store: &mut Store) -> Result<(ChangeSet, Vec<Dropped>), coil::Error> {
    let mut sink = BucketSink { changes: ChangeSet::new() };
    let dropped = state.undo_recent(account_depth, &mut sink);
    for lost in dropped.iter() {
        match lost {
            Dropped::Account(address) => match store.account(address)? {
                Some(value) => sink.changes.set_account(address, &AccountValue { nonce: value.nonce, balance: value.balance, code_hash: value.code_hash, storage_root: EMPTY_STORAGE_ROOT }),
                None => sink.changes.delete_account(address),
            },
            Dropped::Slot(address, slot) => {
                let key = slot.to_be_bytes();
                let value = store.storage(address, &key)?;
                sink.changes.set_slot(address, &key, value);
            }
        }
    }
    Ok((sink.changes, dropped))
}

pub fn diff_with(kept: &StateDiff, dropped: &[Dropped]) -> StateDiff {
    let mut accounts: Vec<AccountDiff> = Vec::with_capacity(kept.accounts.len() + dropped.len());
    for account in kept.accounts.iter() {
        accounts.push(AccountDiff { address: account.address, info: account.info, storage: account.storage.clone(), storage_wiped: false });
    }
    for lost in dropped.iter() {
        let (address, slot) = match lost {
            Dropped::Account(address) => (address, None),
            Dropped::Slot(address, slot) => (address, Some(*slot)),
        };
        if let Some(account) = accounts.iter_mut().find(|account| account.address == *address) {
            if let Some(slot) = slot {
                account.storage.push((slot, U256::ZERO));
            }
        } else {
            let mut storage = Vec::new();
            if let Some(slot) = slot {
                storage.push((slot, U256::ZERO));
            }
            accounts.push(AccountDiff { address: *address, info: AccountInfo::empty(), storage, storage_wiped: false });
        }
    }
    StateDiff { accounts, destroyed: Vec::new(), code: Vec::new() }
}
