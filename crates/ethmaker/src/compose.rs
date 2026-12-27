use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::mpsc::Receiver;
use std::sync::mpsc::Sender;
use std::time::Duration;
use std::time::Instant;

use bal::BalError;
use ethbuilder::Ground;
use ethbuilder::Look;
use ethbuilder::Lost;
use ethbuilder::Pick;
use ethbuilder::Trunk;
use ethbuilder::tip_of;
use ethereum::Assembly;
use ethereum::BlockError;
use ethereum::Passed;
use ethereum::StateDb;
use evm::B256;
use evm::NativeSet;
use executor::Speculation;
use payload::Withdrawal;
use txpool::Line;
use txpool::Vetted;
use u256::U256;

use crate::scene::Scene;
use crate::scene::Site;

const LOOK_EVERY: usize = 16;
const BATCH: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Halt {
    Over,
    Lost(Lost),
    Block(BlockError),
}

impl From<Lost> for Halt {
    fn from(lost: Lost) -> Halt {
        Halt::Lost(lost)
    }
}

impl Halt {
    pub(crate) fn is_large_list(&self) -> bool {
        matches!(self, Halt::Block(BlockError::List(BalError::TooManyItems)))
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Times {
    pub read: Duration,
    pub run: Duration,
    pub plan: Duration,
    pub open: Duration,
    pub commit: Duration,
    pub close: Duration,
    pub root: Duration,
    pub seal: Duration,
    pub again: u32,
}

pub struct Built {
    pub header: Vec<u8>,
    pub hash: B256,
    pub number: u64,
    pub timestamp: u64,
    pub transactions: Vec<Arc<Vetted>>,
    pub withdrawals: Vec<Withdrawal>,
    pub requests: Vec<Vec<u8>>,
    pub list: Option<Vec<u8>>,
    pub value: U256,
    pub gas_used: u64,
    pub blobs: usize,
    pub times: Times,
    rendered: OnceLock<Arc<Vec<u8>>>,
}

impl Built {
    pub fn text(&self, render: fn(&Built) -> Vec<u8>) -> Arc<Vec<u8>> {
        Arc::clone(self.rendered.get_or_init(|| Arc::new(render(self))))
    }
}

struct Pipe {
    sender: Option<Sender<Vec<Arc<Speculation>>>>,
    batch: Vec<Arc<Speculation>>,
}

impl Pipe {
    fn push(&mut self, speculation: Arc<Speculation>) {
        if self.sender.is_some() {
            self.batch.push(speculation);
            if self.batch.len() >= BATCH {
                self.flush();
            }
        }
    }

    fn flush(&mut self) {
        if let Some(sender) = &self.sender {
            drop(sender.send(std::mem::replace(&mut self.batch, Vec::with_capacity(BATCH))));
        }
    }

    fn end(mut self) {
        self.flush();
    }
}

fn lay_down<G: Ground>(site: &Site<G>, trunk: &mut Trunk, batches: Receiver<Vec<Arc<Speculation>>>) -> Result<(), Lost> {
    site.gather(trunk)?;
    let mut slots: Vec<(U256, U256)> = Vec::new();
    for batch in batches.iter() {
        for write in batch.iter().flat_map(|speculation| speculation.writes.iter()).filter(|write| !write.storage.is_empty()) {
            slots.clear();
            slots.extend(write.storage.iter().map(|slot| (slot.key, slot.value)));
            trunk.write(&*site.ground, &write.address, slots.as_slice())?;
        }
    }
    site.gather(trunk)?;
    trunk.hash_storage();
    Ok(())
}

pub(crate) fn compose<G: Ground, N: NativeSet>(scene: &Scene<G>, natives: &N, lines: &[Line], order: &[Pick], trunk: &mut Trunk, stream: bool) -> Result<Built, Halt> {
    if !stream {
        let pipe = Pipe { sender: None, batch: Vec::new() };
        return commit_all(scene, natives, lines, order, pipe, || Ok(trunk));
    }
    let site = &*scene.site;
    std::thread::scope(|scope| {
        let (sender, batches) = std::sync::mpsc::channel();
        let root = scope.spawn(move || lay_down(site, trunk, batches).map(|()| trunk));
        let pipe = Pipe { sender: Some(sender), batch: Vec::with_capacity(BATCH) };
        commit_all(scene, natives, lines, order, pipe, || root.join().unwrap_or(Err(Lost::Damaged)))
    })
}

fn commit_all<'t, G: Ground, N: NativeSet>(
    scene: &Scene<G>,
    natives: &N,
    lines: &[Line],
    order: &[Pick],
    mut pipe: Pipe,
    trunk: impl FnOnce() -> Result<&'t mut Trunk, Lost>,
) -> Result<Built, Halt> {
    let mut times = Times::default();
    let began = Instant::now();
    let site = &scene.site;
    let (rules, header) = scene.draft().map_err(Halt::Block)?;
    let mut assembly = Assembly::open(rules, header, &scene.intent, StateDb::new(Look(&*site.ground)), natives);
    let opened = Instant::now();
    let mut next: Vec<u32> = vec![0; lines.len()];
    let mut taken: Vec<&Arc<Vetted>> = Vec::with_capacity(order.len());
    let mut value = U256::ZERO;
    let mut blobs: usize = 0;
    for (count, pick) in order.iter().enumerate() {
        if count % LOOK_EVERY == 0 && scene.is_over() {
            return Err(Halt::Over);
        }
        let Some(line) = lines.get(pick.chain as usize) else { continue };
        let Some(turn) = next.get_mut(pick.chain as usize) else { continue };
        if *turn != pick.at {
            continue;
        }
        let Some(tx) = line.txs.get(pick.at as usize) else { continue };
        let (mut paid, mut stale) = (None, true);
        for speculation in site.versions(&tx.hash) {
            let done = assembly.commit(tx.raw.as_slice(), tx.leaf, &speculation);
            stale = done == Err(Passed::Stale);
            if !stale {
                paid = done.ok().map(|_| tip_of(&speculation));
                if paid.is_some() {
                    pipe.push(speculation);
                }
                break;
            }
        }
        if stale {
            times.again = times.again.wrapping_add(1);
            let speculation = Arc::new(assembly.speculate(tx.raw.as_slice(), Some(&line.sender)));
            if assembly.commit(tx.raw.as_slice(), tx.leaf, &speculation).is_ok() {
                paid = Some(tip_of(&speculation));
                site.keep(&tx.hash, Arc::clone(&speculation));
                site.scout(&speculation)?;
                pipe.push(speculation);
            }
        }
        if let Some(paid) = paid {
            *turn = turn.wrapping_add(1);
            value = value.add(paid);
            blobs = blobs.wrapping_add(tx.blobs);
            taken.push(tx);
        }
    }
    pipe.end();
    let committed = Instant::now();
    let (assembled, db) = assembly.close(|index| taken.get(index).map_or(&[][..], |tx| tx.raw.as_slice())).map_err(Halt::Block)?;
    if db.missing > 0 {
        return Err(Halt::Lost(Lost::Moved));
    }
    db.publish();
    let closed = Instant::now();
    let mut header = assembled.header;
    header.state_root = trunk()?.finish(&*site.ground, &assembled.state)?;
    let rooted = Instant::now();
    let mut encoded: Vec<u8> = Vec::with_capacity(768);
    header.encode(&mut encoded);
    let hash = keccak::keccak256(encoded.as_slice());
    times.open = opened - began;
    times.commit = committed - opened;
    times.close = closed - committed;
    times.root = rooted - closed;
    times.seal = rooted.elapsed();
    Ok(Built {
        header: encoded,
        hash,
        number: header.number,
        timestamp: header.timestamp,
        transactions: taken.into_iter().cloned().collect(),
        withdrawals: scene.intent.withdrawals.clone(),
        requests: assembled.requests,
        list: assembled.list,
        value,
        gas_used: header.gas_used,
        blobs,
        times,
        rendered: OnceLock::new(),
    })
}
