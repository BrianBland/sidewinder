use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;

use evm::{AccountInfo, Address, FrozenCode, Machine, NativeSet, B256};
use executor::BlockContext;
use u256::U256;

use crate::park::{Key, Value, AMPLE};
use crate::shared::{Memory, View};
use crate::state::{Lane, Lanes, OwnedNatives, StateReader, Wait};
use crate::Parked;

const SITES: usize = 1 << 14;
const WORTH_NANOS: u32 = 100_000;

pub(crate) struct Habits {
    sites: Box<[AtomicU32]>,
    asked: AtomicBool,
}

fn site_of(raw: &[u8]) -> Option<usize> {
    let tx = types::decode(raw).ok().filter(|tx| !tx.is_deposit())?;
    let input = tx.input();
    let mut mixed = input.iter().take(4).fold(input.len().min(4) as u64, |mixed, byte| mixed << 8 | *byte as u64);
    for part in tx.to?.chunks(8) {
        mixed = (mixed ^ part.iter().fold(0, |word, byte| word << 8 | *byte as u64)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        mixed ^= mixed >> 32;
    }
    Some(mixed as usize % SITES)
}

impl Habits {
    pub(crate) fn new() -> Habits {
        Habits { sites: (0..SITES).map(|_| AtomicU32::new(0)).collect(), asked: AtomicBool::new(false) }
    }

    pub(crate) fn learn(&self, raw: &[u8], waited: u64) {
        if let Some(site) = site_of(raw) {
            let before = self.sites[site].load(Ordering::Relaxed);
            self.sites[site].store(before - before / 4 + waited.min(1 << 28) as u32 / 4, Ordering::Relaxed);
        }
    }

    pub(crate) fn learn_unridden(&self, raw: &[u8], waited: u64) {
        if self.asked.load(Ordering::Relaxed) && !self.waits(raw) {
            self.learn(raw, waited);
        }
    }

    pub(crate) fn ask(&self) {
        self.asked.store(true, Ordering::Relaxed);
    }

    pub(crate) fn waits(&self, raw: &[u8]) -> bool {
        site_of(raw).is_some_and(|site| self.sites[site].load(Ordering::Relaxed) >= WORTH_NANOS)
    }
}

pub struct Ride<N> {
    pub(crate) block: Arc<(BlockContext, OwnedNatives<N>)>,
    pub(crate) bodies: Arc<Vec<Vec<u8>>>,
    pub(crate) at: usize,
    pub(crate) sender: Address,
}

struct Far<'a> {
    parked: &'a Parked,
    head: &'a AtomicU64,
    number: Cell<u64>,
    sender: Cell<Address>,
    nonce: Cell<u64>,
}

impl Far<'_> {
    fn late(&self) -> bool {
        self.head.load(Ordering::Acquire) >= self.number.get()
    }

    fn able(&self, address: &Address, held: Option<AccountInfo>) -> Option<AccountInfo> {
        if *address != self.sender.get() {
            return held;
        }
        let mut info = held.unwrap_or(AccountInfo::empty());
        info.nonce = self.nonce.get();
        info.balance = if info.balance.lt(AMPLE) { AMPLE } else { info.balance };
        Some(info)
    }

    fn get(&self, key: Key, wait: &mut Wait) -> Option<Value> {
        if self.late() {
            return None;
        }
        self.parked.resident(&key, wait).or_else(|| self.parked.get_within(key, Some((self.head, self.number.get())), wait))
    }
}

impl StateReader for Far<'_> {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        self.account_within(address, &mut Wait::patient())
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        self.storage_within(address, slot, &mut Wait::patient())
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        self.code_within(code_hash, &mut Wait::patient())
    }

    fn block_hash(&self, _number: u64) -> Option<B256> {
        Some([0u8; 32])
    }

    fn account_within(&self, address: &Address, wait: &mut Wait) -> Option<Option<AccountInfo>> {
        match self.get(Key::Account(*address), wait) {
            Some(Value::Account(Some(held))) => Some(self.able(address, held)),
            _ => None,
        }
    }

    fn storage_within(&self, address: &Address, slot: &U256, wait: &mut Wait) -> Option<U256> {
        match self.get(Key::Slot(*address, slot.0), wait) {
            Some(Value::Slot(value)) => value,
            _ => None,
        }
    }

    fn code_within(&self, code_hash: &B256, wait: &mut Wait) -> Option<Vec<u8>> {
        match self.get(Key::Code(*code_hash), wait) {
            Some(Value::Code(value)) => value,
            _ => None,
        }
    }

    fn image(&self, code_hash: &B256) -> Option<Arc<FrozenCode>> {
        self.parked.image(code_hash)
    }

    fn publish(&self, code_hash: &B256, image: FrozenCode) {
        self.parked.publish(code_hash, image);
    }

}

pub fn ride_out<N: NativeSet + Clone>(parked: &Parked, head: &AtomicU64, mut next: impl FnMut() -> Option<Ride<N>>) {
    let far = Far { parked, head, number: Cell::new(0), sender: Cell::new([0u8; 20]), nonce: Cell::new(0) };
    let memory = Memory::new();
    let mut waiting = next();
    while let Some(first) = waiting.take() {
        let party = Arc::clone(&first.bodies);
        let spec = first.block.0.spec;
        let mut machine = Machine::new(spec);
        let mut view = View::new(&memory, &far);
        let mut ride = first;
        loop {
            let raw = ride.bodies[ride.at].as_slice();
            let (context, natives) = &*ride.block;
            far.number.set(context.block.number);
            far.sender.set(ride.sender);
            far.nonce.set(types::nonce_of(raw).unwrap_or(0));
            if !far.late() {
                let lane = natives.open();
                lane.begin();
                view.begin(1);
                let (_, returned) = executor::speculate(&mut machine, context, &lane, view, raw, Some(&ride.sender));
                view = returned;
                if !far.late() {
                    parked.habits.learn(raw, view.wait.nanos);
                    parked.rode(view.wait.nanos);
                }
            }
            match next() {
                Some(other) if Arc::ptr_eq(&other.bodies, &party) && other.block.0.spec == spec => ride = other,
                other => {
                    waiting = other;
                    break;
                }
            }
        }
        view.publish();
    }
}
