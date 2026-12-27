use std::sync::Arc;
use std::sync::Mutex;
use std::sync::MutexGuard;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;

use chainspec::EthereumConfig;
use ethbuilder::Climbed;
use ethbuilder::Ground;
use ethbuilder::Look;
use ethbuilder::Lost;
use ethbuilder::Trunk;
use ethereum::Assembly;
use ethereum::BlockError;
use ethereum::Intent;
use ethereum::Rules;
use ethereum::StateDb;
use ethereum::draft_header;
use evm::Address;
use evm::B256;
use evm::NativeSet;
use executor::Speculation;
use keccak::keccak256_20;
use keccak::keccak256_32;
use keyed::lawful::HashMap;
use keyed::lawful::HashSet;
use txpool::Line;
use types::Header;
use u256::U256;

use crate::lock::Lock;

const VERSIONS: usize = 4;
const NAP: std::time::Duration = std::time::Duration::from_micros(100);

pub(crate) fn held<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(crate) struct Found {
    pub address: Address,
    pub slots: Vec<U256>,
    pub climbed: Climbed,
}

pub(crate) struct Site<G> {
    pub ground: Arc<G>,
    pub config: &'static EthereumConfig,
    pub parent: Vec<u8>,
    pub parent_hash: B256,
    versions: Lock<HashMap<B256, Vec<Arc<Speculation>>>>,
    asked: Lock<HashSet<(Address, Option<[u64; 4]>)>>,
    found: Lock<Vec<Found>>,
    left: AtomicBool,
}

pub(crate) struct Scene<G> {
    pub site: Arc<Site<G>>,
    pub intent: Intent,
    dropped: AtomicBool,
    lost: AtomicBool,
}

impl<G: Ground> Site<G> {
    pub fn new(ground: Arc<G>, config: &'static EthereumConfig, parent: Vec<u8>, parent_hash: B256) -> Site<G> {
        Site { ground, config, parent, parent_hash, versions: Lock::new(HashMap::default()), asked: Lock::new(HashSet::default()), found: Lock::new(Vec::new()), left: AtomicBool::new(false) }
    }

    pub fn leave(&self) {
        self.left.store(true, Ordering::Release);
    }

    pub fn is_left(&self) -> bool {
        self.left.load(Ordering::Acquire)
    }

    pub fn parent(&self) -> Result<Header<'_>, BlockError> {
        types::decode_header(self.parent.as_slice()).map_err(|_| BlockError::Encoding)
    }

    pub fn versions(&self, hash: &B256) -> Vec<Arc<Speculation>> {
        self.versions.hold().get(hash).cloned().unwrap_or_default()
    }

    pub fn known(&self, lines: &[Line]) -> Vec<Vec<Arc<Speculation>>> {
        let all = self.versions.hold();
        lines.iter().map(|line| line.txs.iter().map_while(|tx| all.get(&tx.hash).and_then(|versions| versions.first().cloned())).collect()).collect()
    }

    pub fn keep(&self, hash: &B256, speculation: Arc<Speculation>) {
        let mut all = self.versions.hold();
        let versions = all.entry(*hash).or_default();
        versions.insert(0, speculation);
        versions.truncate(VERSIONS);
    }

    pub fn scout(&self, speculation: &Speculation) -> Result<(), Lost> {
        let mut wanted: Vec<(Address, Vec<U256>)> = Vec::new();
        {
            let mut asked = self.asked.hold();
            for write in speculation.writes.iter() {
                let slots: Vec<U256> = write.storage.iter().map(|slot| slot.key).filter(|slot| asked.insert((write.address, Some(slot.0)))).collect();
                if asked.insert((write.address, None)) || !slots.is_empty() {
                    wanted.push((write.address, slots));
                }
            }
            for delta in speculation.deltas.iter() {
                if asked.insert((delta.address, Some(delta.key.0))) {
                    wanted.push((delta.address, vec![delta.key]));
                }
            }
            for (address, _) in speculation.credits.iter() {
                if asked.insert((*address, None)) {
                    wanted.push((*address, Vec::new()));
                }
            }
        }
        for (address, slots) in wanted {
            let keys: Vec<B256> = slots.iter().map(|slot| keccak256_32(&slot.to_be_bytes())).collect();
            let climbed = self.ground.climb(&keccak256_20(&address), keys.as_slice())?;
            self.found.hold().push(Found { address, slots, climbed });
        }
        Ok(())
    }

    pub fn forget_climbs(&self) {
        self.asked.hold().clear();
        self.found.hold().clear();
    }

    pub fn gather(&self, trunk: &mut Trunk) -> Result<(), Lost> {
        let found = std::mem::take(&mut *self.found.hold());
        for found in found {
            trunk.accept(&*self.ground, &found.address, found.slots.as_slice(), &found.climbed)?;
        }
        Ok(())
    }
}

impl<G: Ground> Scene<G> {
    pub fn new(site: Arc<Site<G>>, intent: Intent) -> Scene<G> {
        Scene { site, intent, dropped: AtomicBool::new(false), lost: AtomicBool::new(false) }
    }

    pub fn drop_it(&self) {
        self.dropped.store(true, Ordering::Release);
    }

    pub fn lose(&self) {
        self.lost.store(true, Ordering::Release);
    }

    pub fn is_lost(&self) -> bool {
        self.lost.swap(false, Ordering::AcqRel)
    }

    pub fn is_over(&self) -> bool {
        self.dropped.load(Ordering::Acquire) || self.site.is_left()
    }

    pub fn draft(&self) -> Result<(Rules, Header<'_>), BlockError> {
        draft_header(self.site.config, &self.site.parent()?, &self.site.parent_hash, &self.intent)
    }

    fn wait(&self) {
        while self.site.ground.busy() && !self.is_over() {
            std::thread::sleep(NAP);
        }
    }

    pub fn foresee<N: NativeSet>(&self, natives: &N, line: &Line) -> Result<(), Lost> {
        let Ok((rules, header)) = self.draft() else { return Ok(()) };
        let mut assembly = Assembly::bare(rules, header, &self.intent, StateDb::new(Look(&*self.site.ground)), natives);
        for tx in line.txs.iter() {
            self.wait();
            if self.is_over() {
                return Ok(());
            }
            if self.site.versions(&tx.hash).iter().any(|known| assembly.commit(tx.raw.as_slice(), tx.leaf, known).is_ok()) {
                continue;
            }
            let speculation = Arc::new(assembly.speculate(tx.raw.as_slice(), Some(&line.sender)));
            if assembly.db().missing > 0 {
                return Err(Lost::Moved);
            }
            if assembly.commit(tx.raw.as_slice(), tx.leaf, &speculation).is_err() {
                return Ok(());
            }
            self.site.keep(&tx.hash, Arc::clone(&speculation));
            self.site.scout(&speculation)?;
        }
        assembly.db().publish();
        Ok(())
    }
}

