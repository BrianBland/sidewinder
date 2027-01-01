use builder::ChangeSink;
use builder::Cumulative;
use coil::AccountValue;
use coil::ChangeSet;
use coil::Store;
use coil::EMPTY_STORAGE_ROOT;
use evm::AccountInfo;
use evm::Address;
use evm::Bytecode;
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

pub fn forget_account(changes: &mut ChangeSet, store: &mut Store, address: &Address) -> Result<(), coil::Error> {
    match store.account(address)? {
        Some(value) => changes.set_account(address, &AccountValue { storage_root: EMPTY_STORAGE_ROOT, ..value }),
        None => changes.delete_account(address),
    }
    Ok(())
}

pub fn retreat_changes(state: &mut Cumulative, account_depth: usize, store: &mut Store) -> Result<ChangeSet, coil::Error> {
    let mut sink = BucketSink { changes: ChangeSet::new() };
    for dropped in state.undo_recent(account_depth, &mut sink) {
        if dropped.whole {
            forget_account(&mut sink.changes, store, &dropped.address)?;
        }
        for slot in &dropped.slots {
            let key = slot.to_be_bytes();
            sink.changes.set_slot(&dropped.address, &key, store.storage(&dropped.address, &key)?);
        }
    }
    Ok(sink.changes)
}
