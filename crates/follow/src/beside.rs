use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use coil::{ChangeSet, Error, LentLeaves, Loan, Store};
use rootd::RootState;

use crate::tail::BlockChanges;

const LEND_LIMIT_NANOS: u64 = 5_000_000_000;
const READS_BESIDE: u32 = 192;
const READS_ALONE: u32 = 448;

pub struct Beside {
    loan: Loan,
    stirred: AtomicU64,
    done: AtomicBool,
}

struct Leaving<'a>(&'a AtomicBool);

impl Drop for Leaving<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

impl Beside {
    pub fn new() -> Beside {
        Beside { loan: Loan::new(), stirred: AtomicU64::new(0), done: AtomicBool::new(false) }
    }

    pub fn work_out(&self, roots: &mut RootState, changes: &mut ChangeSet, number: u64, ring: &dyn Fn(), list: impl FnOnce(&mut ChangeSet)) -> Result<[u8; 32], rootd::Error> {
        let _leaving = Leaving(&self.done);
        list(changes);
        let mut leaves = LentLeaves::new(&self.loan, ring);
        leaves.summon(changes).map_err(rootd::Error::Store)?;
        roots.apply(&mut leaves, changes, number)
    }

    pub fn work_out_list(&self, roots: &mut RootState, list: &bal::Bal, number: u64, ring: &dyn Fn()) -> Result<([u8; 32], ChangeSet, BlockChanges), rootd::Error> {
        let _leaving = Leaving(&self.done);
        let mut leaves = LentLeaves::new(&self.loan, ring);
        let changed: Vec<&[u8]> = list.accounts().iter().filter(|entry| entry.changes_info() || !list.slots_of(entry).is_empty()).map(|entry| entry.address.as_slice()).collect();
        let mut keys = vec![[0u8; 32]; changed.len()];
        keccak::keccak256_many(changed.as_slice(), keys.as_mut_slice());
        let mut olds = leaves.accounts(keys.as_slice()).map_err(rootd::Error::Store)?.into_iter();
        let written = BlockChanges::of_list(list, |_| olds.next().flatten());
        let mut changes = ChangeSet::new();
        written.write_into(&mut changes);
        leaves.summon(&mut changes).map_err(rootd::Error::Store)?;
        let root = roots.apply(&mut leaves, &mut changes, number)?;
        Ok((root, changes, written))
    }

    pub fn done(&self) -> bool {
        self.done.load(Ordering::Acquire)
    }

    pub fn lend(&self, store: &mut Store) -> Option<std::sync::Arc<coil::Lens>> {
        if let Some(lens) = store.lent() {
            return Some(lens);
        }
        let lens = store.lend()?;
        self.loan.put(std::sync::Arc::clone(&lens));
        Some(lens)
    }

    pub fn recall(&self, store: &mut Store) -> Result<(), Error> {
        self.loan.withdraw();
        store.recall()
    }

    pub fn serve(&self, store: &mut Store) -> Result<(), Error> {
        self.start(store, READS_BESIDE)
    }

    fn start(&self, store: &mut Store, depth: u32) -> Result<(), Error> {
        let mut pages = Vec::new();
        if self.loan.requests(&mut pages, depth.saturating_sub(store.reads_inflight()) as usize) {
            for page in pages {
                if !store.start_page(page)? {
                    break;
                }
            }
        }
        let landings = store.landings();
        if self.stirred.load(Ordering::Relaxed) != landings {
            self.stirred.store(landings, Ordering::Relaxed);
            self.loan.stir();
        }
        Ok(())
    }

    fn see_through(&self, store: &mut Store) -> Result<(), Error> {
        let began = sys::time::monotonic_nanos();
        while !self.done() {
            self.start(store, READS_ALONE)?;
            store.prefetch_poll(false)?;
            if store.starving() {
                self.recall(store)?;
            }
            if self.lend(store).is_none() && sys::time::monotonic_nanos() - began > LEND_LIMIT_NANOS {
                return Err(Error::Lent);
            }
            std::hint::spin_loop();
        }
        Ok(())
    }

    pub fn attend(&self, store: &mut Store) -> Result<(), Error> {
        let seen = self.see_through(store);
        self.loan.close();
        while !self.done() {
            std::hint::spin_loop();
        }
        store.recall()?;
        seen
    }
}
