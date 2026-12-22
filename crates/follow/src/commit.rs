use coil::AccountValue;
use coil::BlockInfo;
use coil::ChangeSet;
use coil::Store;
use coil::EMPTY_STORAGE_ROOT;
use evm::Address;
use evm::StateDiff;
use rootd::RootState;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CommitError {
    WipedAndRecreated(Address),
    Root(rootd::Error),
    RootMismatch([u8; 32]),
    Store(coil::Error),
}

pub fn changes_from_diff(diff: &StateDiff, changes: &mut ChangeSet) -> Result<(), CommitError> {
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
        if account.storage_wiped {
            return Err(CommitError::WipedAndRecreated(account.address));
        }
        let value = AccountValue {
            nonce: account.info.nonce,
            balance: account.info.balance,
            code_hash: account.info.code_hash,
            storage_root: EMPTY_STORAGE_ROOT,
        };
        changes.set_account(&account.address, &value);
        let mut at = 0usize;
        while at < account.storage.len() {
            let (slot, word) = account.storage[at];
            changes.set_slot(&account.address, &slot.to_be_bytes(), word);
            at += 1;
        }
        index += 1;
    }
    Ok(())
}

pub fn adopt_storage_roots(changes: &mut ChangeSet, places: &keyed::HashMap<[u8; 32], [u8; 32]>) -> bool {
    changes.seal();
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
