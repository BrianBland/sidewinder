use std::sync::Arc;

use evm::{AccountInfo, Address, KECCAK_EMPTY};
use follow::tail::Fault;
use txpool::{Account, Accounts, Code};

use crate::rpc_service::{Published, Shared};

const FRESH_VIEWS: usize = 8;
const DELEGATION: [u8; 3] = [0xef, 0x01, 0x00];

pub struct Ledger {
    shared: Arc<Shared>,
}

impl Ledger {
    pub fn new(shared: Arc<Shared>) -> Ledger {
        Ledger { shared }
    }

    fn look(&self, view: &Published, address: &Address) -> Result<Account, Fault> {
        let info = self.shared.account(view, address)?.unwrap_or(AccountInfo::EMPTY);
        let code = if info.code_hash == KECCAK_EMPTY {
            Code::Empty
        } else if self.shared.reader.code(&view.state, &info.code_hash)?.starts_with(&DELEGATION) {
            Code::Delegated
        } else {
            Code::Contract
        };
        Ok(Account { nonce: info.nonce, balance: info.balance, code })
    }
}

impl Accounts for Ledger {
    fn account(&mut self, address: &Address) -> Option<Account> {
        for _ in 0..FRESH_VIEWS {
            match self.look(&self.shared.published(), address) {
                Ok(account) => return Some(account),
                Err(Fault::Stale) => {}
                Err(_) => return None,
            }
        }
        None
    }
}
