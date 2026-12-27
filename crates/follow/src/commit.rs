use coil::AccountValue;
use coil::BlockInfo;
use coil::ChangeSet;
use coil::Store;
use coil::EMPTY_STORAGE_ROOT;
use evm::StateDiff;
use rootd::RootState;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CommitError {
    Root(rootd::Error),
    RootMismatch([u8; 32]),
    Store(coil::Error),
}

pub fn changes_from_diff(diff: &StateDiff, changes: &mut ChangeSet) {
    changes.clear();
    let mut index = 0usize;
    while index < diff.code.len() {
        let (hash, code) = &diff.code[index];
        changes.add_code(hash, code.bytes());
        index += 1;
    }
    index = 0;
    while index < diff.destroyed.len() {
        changes.delete_account(&diff.destroyed[index]);
        index += 1;
    }
    index = 0;
    while index < diff.accounts.len() {
        let account = &diff.accounts[index];
        let value = AccountValue {
            nonce: account.info.nonce,
            balance: account.info.balance,
            code_hash: account.info.code_hash,
            storage_root: EMPTY_STORAGE_ROOT,
        };
        if account.storage_wiped {
            changes.renew_account(&account.address, &value);
        } else {
            changes.set_account(&account.address, &value);
        }
        let mut at = 0usize;
        while at < account.storage.len() {
            let (slot, word) = account.storage[at];
            changes.set_slot(&account.address, &slot.to_be_bytes(), word);
            at += 1;
        }
        index += 1;
    }
}

struct Written<'c> {
    changes: &'c mut ChangeSet,
}

impl bal::Sink for Written<'_> {
    fn account(&mut self, address: &[u8; 20], value: Option<&AccountValue>) {
        match value {
            Some(value) => self.changes.set_account(address, value),
            None => self.changes.delete_account(address),
        }
    }

    fn slot(&mut self, address: &[u8; 20], key: &u256::U256, value: u256::U256) {
        self.changes.set_slot(address, &key.to_be_bytes(), value);
    }

    fn code(&mut self, hash: &[u8; 32], code: &[u8]) {
        self.changes.add_code(hash, code);
    }
}

pub fn changes_from_list<F: FnMut(&[u8; 20]) -> Option<AccountValue>>(list: &bal::Bal, old: F, changes: &mut ChangeSet) {
    changes.clear();
    list.changes(old, &mut Written { changes });
}

pub fn adopt_storage_roots(changes: &mut ChangeSet, places: &keyed::HashMap<[u8; 32], [u8; 32]>) -> bool {
    if changes.seal().is_none() {
        return false;
    }
    changes.accounts.iter_mut().all(|change| match (&mut change.value, places.get(&change.key)) {
        (Some(value), Some(root)) => {
            value.storage_root = *root;
            true
        }
        (Some(_), None) => false,
        (None, _) => true,
    })
}

pub fn commit_block(
    store: &mut Store,
    roots: &mut RootState,
    changes: &mut ChangeSet,
    block: &BlockInfo,
    state_root: &[u8; 32],
) -> Result<[u8; 32], CommitError> {
    let root = match roots.apply(store, changes, block.number) {
        Ok(root) => root,
        Err(error) => return Err(CommitError::Root(error)),
    };
    if root != *state_root {
        return Err(CommitError::RootMismatch(root));
    }
    match store.commit(block, changes) {
        Ok(_) => Ok(root),
        Err(error) => Err(CommitError::Store(error)),
    }
}
