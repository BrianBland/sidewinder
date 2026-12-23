use keyed::HashMap;

use evm::AccountInfo;
use evm::Address;
use evm::B256;
use evm::FIELD_BALANCE;
use evm::FIELD_CODE;
use evm::FIELD_NONCE;
use executor::AccountWrite;
use executor::SlotDelta;
use u256::U256;

use crate::credits::Credits;
use crate::versions::Versions;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Location {
    Balance(Address),
    Credit(Address),
    Nonce(Address),
    Code(Address),
    Cleared(Address),
    Slot(Address, U256),
}

pub fn location_address(location: &Location) -> Address {
    match location {
        Location::Balance(address) => *address,
        Location::Credit(address) => *address,
        Location::Nonce(address) => *address,
        Location::Code(address) => *address,
        Location::Cleared(address) => *address,
        Location::Slot(address, _) => *address,
    }
}

pub struct AccountCell {
    balance: Versions,
    credit: Credits,
    nonce: Versions,
    code: Versions,
    cleared: Versions,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AccountView {
    pub balance: Option<U256>,
    pub credit: U256,
    pub nonce: Option<u64>,
    pub code: Option<B256>,
    pub written: bool,
    pub estimates: u8,
    pub blocker: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SlotView {
    pub value: Option<U256>,
    pub delta: U256,
    pub blocker: Option<u32>,
    pub absolute_blocker: Option<u32>,
}

pub struct Shard {
    accounts: HashMap<Address, AccountCell>,
    slots: HashMap<(Address, [u64; 4]), Versions>,
}

fn new_cell() -> AccountCell {
    AccountCell {
        balance: Versions::new(),
        credit: Credits::new(),
        nonce: Versions::new(),
        code: Versions::new(),
        cleared: Versions::new(),
    }
}

pub fn compose(base: Option<AccountInfo>, view: &AccountView) -> Option<AccountInfo> {
    if !view.written {
        return base;
    }
    let mut info = match base {
        Some(info) => info,
        None => AccountInfo::empty(),
    };
    match view.balance {
        Some(balance) => {
            info.balance = balance;
        }
        None => {}
    }
    info.balance = info.balance.add(view.credit);
    match view.nonce {
        Some(nonce) => {
            info.nonce = nonce;
        }
        None => {}
    }
    match view.code {
        Some(code) => {
            info.code_hash = code;
        }
        None => {}
    }
    if info.is_empty() {
        None
    } else {
        Some(info)
    }
}

impl Shard {
    pub fn new() -> Shard {
        Shard { accounts: HashMap::default(), slots: HashMap::default() }
    }

    pub fn account(&self, address: &Address, tx: u32) -> Option<AccountView> {
        let cell = match self.accounts.get(address) {
            Some(cell) => cell,
            None => return None,
        };
        let mut view = AccountView {
            balance: None,
            credit: U256::ZERO,
            nonce: None,
            code: None,
            written: false,
            estimates: 0,
            blocker: 0,
        };
        let mut credits_from: u32 = 0;
        match cell.balance.below(tx) {
            Some(entry) => {
                view.balance = Some(entry.value);
                view.written = true;
                credits_from = entry.tx;
                if entry.estimate {
                    view.estimates |= FIELD_BALANCE;
                    view.blocker = entry.tx;
                }
            }
            None => {}
        }
        let credited = cell.credit.range(credits_from, tx);
        if credited.any {
            view.credit = credited.sum;
            view.written = true;
        }
        if let Some(blocker) = credited.estimate {
            view.estimates |= FIELD_BALANCE;
            view.blocker = blocker;
        }
        match cell.nonce.below(tx) {
            Some(entry) => {
                view.nonce = Some(entry.value.low_u64());
                view.written = true;
                if entry.estimate {
                    view.estimates |= FIELD_NONCE;
                    view.blocker = entry.tx;
                }
            }
            None => {}
        }
        match cell.code.below(tx) {
            Some(entry) => {
                view.code = Some(entry.value.to_be_bytes());
                view.written = true;
                if entry.estimate {
                    view.estimates |= FIELD_CODE;
                    view.blocker = entry.tx;
                }
            }
            None => {}
        }
        Some(view)
    }

    #[inline(always)]
    pub fn slot(&self, address: &Address, key: &U256, tx: u32, check_cleared: bool) -> SlotView {
        let cleared = if check_cleared {
            match self.accounts.get(address) {
                Some(cell) => cell.cleared.below(tx),
                None => None,
            }
        } else {
            None
        };
        let floor = match cleared {
            Some(clear) => clear.tx,
            None => 0,
        };
        let mut sum = U256::ZERO;
        let mut blocker: Option<u32> = None;
        let mut absolute_blocker: Option<u32> = None;
        match self.slots.get(&(*address, key.0)) {
            Some(versions) => {
                let mut position = versions.lower_bound(tx);
                while position > 0 {
                    position -= 1;
                    let entry = versions.at(position);
                    if entry.tx < floor {
                        break;
                    }
                    if entry.estimate && blocker.is_none() {
                        blocker = Some(entry.tx);
                    }
                    if !entry.delta {
                        if entry.estimate {
                            absolute_blocker = Some(entry.tx);
                        }
                        return SlotView { value: Some(entry.value.add(sum)), delta: U256::ZERO, blocker, absolute_blocker };
                    }
                    sum = sum.add(entry.value);
                }
            }
            None => {}
        }
        match cleared {
            Some(clear) => {
                if clear.estimate {
                    absolute_blocker = Some(clear.tx);
                    if blocker.is_none() {
                        blocker = Some(clear.tx);
                    }
                }
                SlotView { value: Some(sum), delta: U256::ZERO, blocker, absolute_blocker }
            }
            None => SlotView { value: None, delta: sum, blocker, absolute_blocker },
        }
    }

    pub fn record(&mut self, tx: u32, round: u32, write: &AccountWrite, locations: &mut Vec<Location>) -> bool {
        let mut fresh = false;
        let address = write.address;
        if write.cleared || write.balance.is_some() || write.nonce.is_some() || write.code.is_some() {
            let cell = self.accounts.entry(address).or_insert_with(new_cell);
            if let Some(balance) = write.balance {
                fresh |= cell.balance.put(tx, round, balance);
                locations.push(Location::Balance(address));
            }
            if let Some(nonce) = write.nonce {
                fresh |= cell.nonce.put(tx, round, U256::from_u64(nonce));
                locations.push(Location::Nonce(address));
            }
            if let Some(code) = &write.code {
                fresh |= cell.code.put(tx, round, U256::from_be_bytes(code));
                locations.push(Location::Code(address));
            }
            if write.cleared {
                fresh |= cell.cleared.put(tx, round, U256::ZERO);
                locations.push(Location::Cleared(address));
            }
        }
        for (key, value) in write.storage.iter() {
            fresh |= self.slots.entry((address, key.0)).or_insert_with(Versions::new).put(tx, round, *value);
            locations.push(Location::Slot(address, *key));
        }
        fresh
    }

    pub fn delta(&mut self, tx: u32, round: u32, delta: &SlotDelta, locations: &mut Vec<Location>) -> bool {
        locations.push(Location::Slot(delta.address, delta.key));
        self.slots.entry((delta.address, delta.key.0)).or_insert_with(Versions::new).put_delta(tx, round, delta.delta)
    }

    pub fn credit(&mut self, tx: u32, round: u32, address: &Address, amount: U256, locations: &mut Vec<Location>) -> bool {
        locations.push(Location::Credit(*address));
        self.accounts.entry(*address).or_insert_with(new_cell).credit.put(tx, round, amount)
    }

    fn versions(&mut self, location: &Location) -> Option<&mut Versions> {
        match location {
            Location::Slot(address, key) => self.slots.get_mut(&(*address, key.0)),
            Location::Balance(address) => match self.accounts.get_mut(address) {
                Some(cell) => Some(&mut cell.balance),
                None => None,
            },
            Location::Credit(_) => None,
            Location::Nonce(address) => match self.accounts.get_mut(address) {
                Some(cell) => Some(&mut cell.nonce),
                None => None,
            },
            Location::Code(address) => match self.accounts.get_mut(address) {
                Some(cell) => Some(&mut cell.code),
                None => None,
            },
            Location::Cleared(address) => match self.accounts.get_mut(address) {
                Some(cell) => Some(&mut cell.cleared),
                None => None,
            },
        }
    }

    pub fn mark(&mut self, tx: u32, location: &Location) {
        if let Location::Credit(address) = location {
            if let Some(cell) = self.accounts.get_mut(address) {
                cell.credit.mark(tx);
            }
            return;
        }
        match self.versions(location) {
            Some(versions) => versions.mark(tx),
            None => {}
        }
    }

    pub fn sweep(&mut self, tx: u32, round: u32, location: &Location) {
        if let Location::Credit(address) = location {
            if let Some(cell) = self.accounts.get_mut(address) {
                cell.credit.sweep(tx, round);
            }
            return;
        }
        match self.versions(location) {
            Some(versions) => versions.sweep(tx, round),
            None => {}
        }
    }
}
