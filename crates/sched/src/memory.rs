use keyed::HashMap;

use evm::Address;
use evm::B256;
use executor::AccountWrite;
use executor::SlotDelta;
use executor::SlotWrite;
use u256::U256;

use crate::cast::Cast;
use crate::climbers::Climb;
use crate::climbers::Climber;
use crate::credits::Credits;
use crate::timeline::Resolved;
use crate::versions::Entry;
use crate::versions::Landed;
use crate::versions::Versions;
use crate::view::credits_from;
use crate::view::view_of;
use crate::view::AccountView;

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
pub struct SlotView {
    pub value: Option<U256>,
    pub delta: U256,
    pub blocker: Option<u32>,
    pub absolute_blocker: Option<u32>,
}

pub struct AccountShard {
    accounts: HashMap<Address, AccountCell>,
}

pub struct SlotShard {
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

impl AccountShard {
    pub fn new() -> AccountShard {
        AccountShard { accounts: HashMap::default() }
    }

    pub fn cleared(&self, address: &Address, tx: u32) -> Option<Entry> {
        self.accounts.get(address)?.cleared.below(tx)
    }

    pub fn account(&self, address: &Address, tx: u32) -> Option<AccountView> {
        let cell = match self.accounts.get(address) {
            Some(cell) => cell,
            None => return None,
        };
        let balance = cell.balance.below(tx);
        let credited = cell.credit.range(credits_from(&balance), tx);
        Some(view_of(&balance, &credited, &cell.nonce.below(tx), &cell.code.below(tx)))
    }

    pub fn record(&mut self, tx: u32, round: u32, write: &AccountWrite, locations: &mut Vec<Location>, changed: &mut dyn FnMut(Location)) {
        let address = write.address;
        let cell = self.accounts.entry(address).or_insert_with(new_cell);
        let mut place = |location: Location, fresh: bool| {
            locations.push(location);
            if fresh {
                changed(location);
            }
        };
        if let Some(balance) = write.balance {
            place(Location::Balance(address), cell.balance.put(tx, round, balance));
        }
        if let Some(nonce) = write.nonce {
            place(Location::Nonce(address), cell.nonce.put(tx, round, U256::from_u64(nonce)));
        }
        if let Some(code) = &write.code {
            place(Location::Code(address), cell.code.put(tx, round, U256::from_be_bytes(code)));
        }
        if write.cleared {
            place(Location::Cleared(address), cell.cleared.put(tx, round, U256::ZERO));
        }
    }

    pub fn credit(&mut self, tx: u32, round: u32, address: &Address, amount: U256, locations: &mut Vec<Location>) -> bool {
        locations.push(Location::Credit(*address));
        self.accounts.entry(*address).or_insert_with(new_cell).credit.put(tx, round, amount)
    }

    fn versions(&mut self, location: &Location) -> Option<&mut Versions> {
        let cell = self.accounts.get_mut(&location_address(location))?;
        match location {
            Location::Balance(_) => Some(&mut cell.balance),
            Location::Nonce(_) => Some(&mut cell.nonce),
            Location::Code(_) => Some(&mut cell.code),
            Location::Cleared(_) => Some(&mut cell.cleared),
            Location::Credit(_) | Location::Slot(..) => None,
        }
    }

    pub fn mark(&mut self, tx: u32, location: &Location) -> bool {
        if let Location::Credit(address) = location {
            return self.accounts.get_mut(address).is_some_and(|cell| cell.credit.mark(tx));
        }
        self.versions(location).is_some_and(|versions| versions.mark(tx))
    }

    pub fn sweep(&mut self, tx: u32, round: u32, location: &Location) -> bool {
        if let Location::Credit(address) = location {
            return self.accounts.get_mut(address).is_some_and(|cell| cell.credit.sweep(tx, round));
        }
        self.versions(location).is_some_and(|versions| versions.sweep(tx, round))
    }
}

impl SlotShard {
    pub fn new() -> SlotShard {
        SlotShard { slots: HashMap::default() }
    }

    #[inline(always)]
    pub fn slot(&self, address: &Address, key: &U256, tx: u32, settled: u32, cast: &Cast, cleared: Option<Entry>) -> SlotView {
        let floor = match cleared {
            Some(clear) => clear.tx,
            None => 0,
        };
        let mut seen = Resolved { value: None, sum: U256::ZERO, blocker: None, absolute_blocker: None };
        match self.slots.get(&(*address, key.0)) {
            Some(versions) => {
                if versions.climbs() {
                    let (value, delta) = versions.foretell(tx, floor, settled, cast);
                    if value.is_some() || cleared.is_none() {
                        return SlotView { value, delta, blocker: None, absolute_blocker: None };
                    }
                    return SlotView { value: Some(delta), delta: U256::ZERO, blocker: None, absolute_blocker: None };
                }
                seen = versions.resolve(tx, floor);
                if seen.value.is_some() {
                    return SlotView { value: seen.value, delta: U256::ZERO, blocker: seen.blocker, absolute_blocker: seen.absolute_blocker };
                }
            }
            None => {}
        }
        let Resolved { sum, mut blocker, mut absolute_blocker, .. } = seen;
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

    pub fn put(&mut self, tx: u32, round: u32, address: &Address, slot: &SlotWrite, cast: &Cast) -> Landed {
        self.slots.entry((*address, slot.key.0)).or_insert_with(Versions::new).put_from(tx, round, slot.start, slot.value, cast)
    }

    pub fn expect(&mut self, climber: &Climber) {
        let _ = self.slots.entry((climber.address, climber.key.0)).or_insert_with(|| Versions::climbing(climber.steps.clone()));
    }

    pub fn climb(&self, address: &Address, key: &U256, cast: &Cast) -> Climb {
        match self.slots.get(&(*address, key.0)) {
            Some(versions) if !versions.climbs() => Climb::Over,
            Some(versions) if versions.len() > 0 => Climb::Seen(versions.steps(cast)),
            _ => Climb::Idle,
        }
    }

    pub fn put_delta(&mut self, tx: u32, round: u32, delta: &SlotDelta) -> bool {
        self.slots.entry((delta.address, delta.key.0)).or_insert_with(Versions::new).put_delta(tx, round, delta.delta)
    }

    pub fn mark(&mut self, tx: u32, address: &Address, key: &U256) -> bool {
        self.slots.get_mut(&(*address, key.0)).is_some_and(|versions| versions.mark(tx))
    }

    pub fn sweep(&mut self, tx: u32, round: u32, address: &Address, key: &U256) -> bool {
        self.slots.get_mut(&(*address, key.0)).is_some_and(|versions| versions.sweep(tx, round))
    }
}

pub fn empty_slot(cleared: Option<Entry>) -> SlotView {
    match cleared {
        Some(clear) => {
            let blocker = clear.estimate.then_some(clear.tx);
            SlotView { value: Some(U256::ZERO), delta: U256::ZERO, blocker, absolute_blocker: blocker }
        }
        None => SlotView { value: None, delta: U256::ZERO, blocker: None, absolute_blocker: None },
    }
}
