use evm::Address;
use evm::Database;
use evm::Entered;
use evm::FrameKind;
use evm::Journal;
use evm::NativeSet;
use evm::Sight;
use evm::Stepped;
use keyed::lawful::HashMap;
use keyed::lawful::HashSet;
use u256::U256;

struct Asked {
    slot: Option<(Address, U256)>,
    account: Option<Address>,
    heir_of: Option<Address>,
    delegates: bool,
}

pub struct Lookups {
    pub accounts: Vec<(Address, Vec<U256>)>,
    pub deleted: HashSet<Address>,
    pub full: bool,
    places: HashMap<Address, usize>,
    slots: HashSet<(Address, [u64; 4])>,
    created: HashSet<Address>,
    spares: bool,
    storage: bool,
    asked: Option<Asked>,
    most: usize,
}

pub fn address_of(word: &U256) -> Address {
    evm::word_to_address(*word)
}

impl Lookups {
    pub fn new(spares: bool, storage: bool, most_bytes: usize) -> Lookups {
        Lookups {
            accounts: Vec::new(),
            deleted: HashSet::default(),
            full: false,
            places: HashMap::default(),
            slots: HashSet::default(),
            created: HashSet::default(),
            spares,
            storage,
            asked: None,
            most: most_bytes / 128,
        }
    }

    pub fn account(&mut self, address: &Address) {
        if !self.places.contains_key(address) {
            self.places.insert(*address, self.accounts.len());
            self.accounts.push((*address, Vec::new()));
        }
    }

    pub fn founded(&mut self, address: &Address) {
        self.account(address);
        self.created.insert(*address);
    }

    fn slot(&mut self, address: &Address, key: U256) {
        if self.slots.contains(&(*address, key.0)) {
            return;
        }
        self.account(address);
        if self.slots.len().saturating_add(self.accounts.len()) > self.most {
            self.full = true;
            return;
        }
        if let Some(entry) = self.places.get(address).and_then(|place| self.accounts.get_mut(*place)) {
            entry.1.push(key);
            self.slots.insert((*address, key.0));
        }
    }

    pub fn natives<D: Database, N: NativeSet>(&mut self, journal: &Journal<D>, natives: &N) {
        for read in journal.read_set().storage.iter() {
            if natives.contains(&read.address) {
                if self.storage {
                    self.slot(&read.address, read.slot);
                } else {
                    self.account(&read.address);
                }
            }
        }
    }

    pub fn enter(&mut self, entered: &Entered) {
        if matches!(entered.kind, FrameKind::Create | FrameKind::Create2) {
            self.founded(&entered.to);
        }
    }

    pub fn step(&mut self, sight: &Sight) -> bool {
        let height = sight.stack.len();
        let mut asked = Asked { slot: None, account: None, heir_of: None, delegates: false };
        match sight.op {
            0x54 | 0x55 if height >= 1 && self.storage => asked.slot = Some((*sight.address, sight.stack[height - 1])),
            0x31 | 0x3b | 0x3c | 0x3f if height >= 1 => asked.account = Some(address_of(&sight.stack[height - 1])),
            0xff if height >= 1 => {
                asked.account = Some(address_of(&sight.stack[height - 1]));
                asked.heir_of = Some(*sight.address);
            }
            0xf1 | 0xf2 | 0xf4 | 0xfa if height >= 5 => {
                asked.account = Some(address_of(&sight.stack[height - 2]));
                asked.delegates = true;
            }
            _ => return !self.full,
        }
        self.asked = Some(asked);
        !self.full
    }

    pub fn stepped<D: Database>(&mut self, journal: &mut Journal<D>, stepped: &Stepped) {
        let Some(asked) = self.asked.take() else {
            return;
        };
        if stepped.fault.is_some() {
            return;
        }
        if let Some((address, key)) = &asked.slot {
            self.slot(address, *key);
        }
        if let Some(address) = &asked.account {
            self.account(address);
            if asked.delegates {
                let place = match journal.held_account(address) {
                    Some(place) => Some(place),
                    None if journal.account_count() < u32::MAX as usize => Some(journal.fetch_account(address)),
                    None => {
                        self.full = true;
                        None
                    }
                };
                if let Some(place) = place {
                    if let Some(target) = journal.code(place).delegation_target() {
                        self.account(&target);
                    }
                }
            }
        }
        if let Some(address) = asked.heir_of {
            if !self.spares || self.created.contains(&address) {
                self.deleted.insert(address);
            }
        }
    }
}
