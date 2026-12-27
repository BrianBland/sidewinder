use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::Condvar;
use std::sync::Mutex;
use std::time::Duration;
use std::time::Instant;

use chainspec::EthereumConfig;
use ethereum::Intent;
use evm::Address;
use evm::NativeSet;
use evm::B256;
use gas::TX_MAX_GAS;
use keyed::HashSet;
use txpool::Door;
use txpool::Line;
use u256::U256;

use crate::compose::compose;
use crate::compose::tip_of;
use crate::compose::Built;
use crate::compose::Halt;
use crate::ground::Ground;
use crate::ground::Lost;
use crate::plan::plan;
use crate::plan::Item;
use crate::plan::Pick;
use crate::plan::Plan;
use crate::plan::Space;
use crate::scene::held;
use crate::scene::Scene;
use crate::scene::Site;
use crate::trunk::Trunk;

const JOBS_KEPT: usize = 8;
const POLL: Duration = Duration::from_millis(5);
const DRAFT_EVERY: Duration = Duration::from_millis(400);
const IMPROVE_EVERY: Duration = Duration::from_millis(20);
const POOL_PATIENCE: Duration = Duration::from_millis(50);
const CREW_PATIENCE: Duration = Duration::from_millis(250);
const FETCH_PATIENCE: Duration = Duration::from_millis(1_500);
const FULL_PATIENCE: Duration = Duration::from_millis(400);
const JOB_LIFE: Duration = Duration::from_secs(12);
const ATTIC_REST: Duration = Duration::from_millis(300);
const ATTIC_MOST: usize = 16;
const SKETCH_LEAST: usize = 16;
const SLACK_MOST: u128 = 3_000;
const GAS_AHEAD: u64 = 3;
const GAS_AT_ONCE: u64 = 2;
const EFFORT: usize = 400;

pub struct Settings {
    pub config: &'static EthereumConfig,
    pub workers: usize,
    pub slot_seconds: u64,
    pub extra_data: Vec<u8>,
    pub gas_target: Option<u64>,
    pub least_tip: u128,
    pub worker_starts: fn(),
    pub render: fn(&Built) -> Vec<u8>,
}

#[derive(Default)]
pub struct Counts {
    pub jobs: AtomicU64,
    pub drafts: AtomicU64,
    pub blocks: AtomicU64,
    pub fetched: AtomicU64,
    pub first_nanos: AtomicU64,
    pub full_nanos: AtomicU64,
    pub improve_nanos: AtomicU64,
}

struct State {
    best: Option<Arc<Built>>,
    planned: u128,
    tried: bool,
    over: bool,
}

struct Job {
    id: [u8; 8],
    parent: B256,
    intent: Intent,
    asked: Instant,
    state: Mutex<State>,
    bell: Condvar,
    fetched: AtomicBool,
}

struct Bench<G> {
    site: Option<Arc<Site<G>>>,
    jobs: VecDeque<Arc<Job>>,
    current: Option<Arc<Job>>,
    habit: Option<Intent>,
    scene: Option<Arc<Scene<G>>>,
}

struct Task<G> {
    scene: Arc<Scene<G>>,
    lines: Arc<Vec<Line>>,
    at: usize,
}

enum Old<G> {
    Site(Arc<Site<G>>),
    Scene(Arc<Scene<G>>),
    Trunk(Trunk),
    Job(Arc<Job>),
}

impl<G> Old<G> {
    fn free(self) {
        match self {
            Old::Site(site) => drop(site),
            Old::Scene(scene) => drop(scene),
            Old::Trunk(trunk) => drop(trunk),
            Old::Job(job) => drop(job),
        }
    }
}

struct Tasks<G> {
    queue: VecDeque<Task<G>>,
    running: usize,
    attic: VecDeque<(Instant, Old<G>)>,
}

struct Inner<G, N> {
    settings: Settings,
    door: Door,
    natives: N,
    bench: Mutex<Bench<G>>,
    bell: Condvar,
    tasks: Mutex<Tasks<G>>,
    work: Condvar,
    rest: Condvar,
    closed: AtomicBool,
    counts: Counts,
}

pub struct Maker<G, N> {
    inner: Arc<Inner<G, N>>,
}

impl<G, N> Clone for Maker<G, N> {
    fn clone(&self) -> Maker<G, N> {
        Maker { inner: Arc::clone(&self.inner) }
    }
}

impl Job {
    fn publish(&self, built: Arc<Built>) -> bool {
        let mut state = held(&self.state);
        if state.best.as_ref().is_some_and(|best| !best.value.lt(built.value)) {
            return false;
        }
        state.best = Some(built);
        drop(state);
        self.bell.notify_all();
        true
    }

    fn tried(&self) {
        held(&self.state).tried = true;
        self.bell.notify_all();
    }

    fn end(&self) {
        held(&self.state).over = true;
        self.bell.notify_all();
    }

    fn wait(&self) -> Option<Arc<Built>> {
        let began = Instant::now();
        let mut state = held(&self.state);
        loop {
            let most = if state.best.is_some() { FULL_PATIENCE.saturating_sub(self.asked.elapsed()) } else { FETCH_PATIENCE.saturating_sub(began.elapsed()) };
            if state.over || (state.tried && state.best.is_some()) || most.is_zero() {
                break;
            }
            state = self.bell.wait_timeout(state, most).unwrap_or_else(|poisoned| poisoned.into_inner()).0;
        }
        state.best.clone()
    }

    fn is_open(&self) -> bool {
        !self.fetched.load(Ordering::Acquire) && self.asked.elapsed() < JOB_LIFE && !held(&self.state).over
    }
}

impl<G: Ground + 'static, N: NativeSet + Send + Sync + 'static> Maker<G, N> {
    pub fn start(settings: Settings, door: Door, natives: N) -> Result<Maker<G, N>, std::io::Error> {
        let workers = settings.workers.max(1);
        let maker = Maker {
            inner: Arc::new(Inner {
                settings,
                door,
                natives,
                bench: Mutex::new(Bench { site: None, jobs: VecDeque::new(), current: None, habit: None, scene: None }),
                bell: Condvar::new(),
                tasks: Mutex::new(Tasks { queue: VecDeque::new(), running: 0, attic: VecDeque::new() }),
                work: Condvar::new(),
                rest: Condvar::new(),
                closed: AtomicBool::new(false),
                counts: Counts::default(),
            }),
        };
        for index in 0..workers {
            let inner = Arc::clone(&maker.inner);
            std::thread::Builder::new().name(format!("build-ahead-{}", index)).spawn(move || inner.crew())?;
        }
        let inner = Arc::clone(&maker.inner);
        std::thread::Builder::new().name(String::from("build")).spawn(move || Bencher::new(&inner).run())?;
        Ok(maker)
    }

    pub fn stand(&self, ground: Arc<G>, parent: Vec<u8>, parent_hash: B256) {
        let site = Arc::new(Site::new(ground, self.inner.settings.config, parent, parent_hash));
        let old = held(&self.inner.bench).site.replace(site);
        if let Some(old) = old {
            old.leave();
            self.inner.put_away(Old::Site(old));
        }
        self.inner.bell.notify_all();
    }

    pub fn order(&self, id: [u8; 8], parent: B256, mut intent: Intent) {
        let mut bench = held(&self.inner.bench);
        if bench.jobs.iter().any(|job| job.id == id) {
            return;
        }
        intent.extra_data = self.inner.settings.extra_data.clone();
        if let Some(target) = self.inner.settings.gas_target.filter(|_| intent.slot_number.is_none()) {
            intent.gas_target = target;
        }
        bench.habit = Some(intent.clone());
        let job = Arc::new(Job { id, parent, intent, asked: Instant::now(), state: Mutex::new(State { best: None, planned: 0, tried: false, over: false }), bell: Condvar::new(), fetched: AtomicBool::new(false) });
        bench.jobs.push_back(Arc::clone(&job));
        let mut past: Vec<Arc<Job>> = Vec::new();
        while bench.jobs.len() > JOBS_KEPT {
            past.extend(bench.jobs.pop_front());
        }
        bench.current = Some(job);
        let scene = bench.scene.take();
        if let Some(scene) = &scene {
            scene.drop_it();
        }
        self.inner.counts.jobs.fetch_add(1, Ordering::Relaxed);
        drop(bench);
        self.inner.bell.notify_all();
        if let Some(scene) = scene {
            self.inner.put_away(Old::Scene(scene));
        }
        for old in past {
            old.end();
            self.inner.put_away(Old::Job(old));
        }
    }

    pub fn payload(&self, id: &[u8; 8]) -> Option<Arc<Built>> {
        let job = held(&self.inner.bench).jobs.iter().find(|job| job.id == *id).cloned()?;
        let built = job.wait();
        job.fetched.store(true, Ordering::Release);
        self.inner.counts.fetched.fetch_add(1, Ordering::Relaxed);
        built
    }

    pub fn timestamp_of(&self, id: &[u8; 8]) -> Option<u64> {
        held(&self.inner.bench).jobs.iter().find(|job| job.id == *id).map(|job| job.intent.timestamp)
    }

    pub fn best(&self, id: &[u8; 8]) -> Option<Arc<Built>> {
        let job = held(&self.inner.bench).jobs.iter().find(|job| job.id == *id).cloned()?;
        let state = held(&job.state);
        state.best.clone()
    }

    pub fn counts(&self) -> &Counts {
        &self.inner.counts
    }

    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::Release);
        let mut bench = held(&self.inner.bench);
        if let Some(site) = bench.site.take() {
            site.leave();
        }
        for job in bench.jobs.iter() {
            job.end();
        }
        drop(bench);
        self.inner.bell.notify_all();
        self.inner.work.notify_all();
    }
}

impl<G: Ground, N: NativeSet> Inner<G, N> {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn crew(&self) {
        (self.settings.worker_starts)();
        loop {
            let task = {
                let mut tasks = held(&self.tasks);
                loop {
                    if self.is_closed() {
                        return;
                    }
                    if let Some(task) = tasks.queue.pop_front() {
                        tasks.running += 1;
                        break task;
                    }
                    let is_calm = tasks.running == 0 || tasks.attic.len() > ATTIC_MOST;
                    if is_calm && tasks.attic.front().is_some_and(|(since, _)| since.elapsed() > ATTIC_REST) {
                        let old = tasks.attic.pop_front();
                        drop(tasks);
                        if let Some((_, old)) = old {
                            old.free();
                        }
                        tasks = held(&self.tasks);
                        continue;
                    }
                    tasks = self.work.wait_timeout(tasks, Duration::from_millis(500)).unwrap_or_else(|poisoned| poisoned.into_inner()).0;
                }
            };
            self.perform(task);
        }
    }

    fn perform(&self, task: Task<G>) {
        if !task.scene.is_over() && task.scene.foresee(&self.natives, &task.lines[task.at]).is_err() {
            task.scene.lose();
        }
        let mut tasks = held(&self.tasks);
        tasks.running -= 1;
        if tasks.running == 0 && tasks.queue.is_empty() {
            drop(tasks);
            self.rest.notify_all();
        }
    }

    fn put_away(&self, old: Old<G>) {
        held(&self.tasks).attic.push_back((Instant::now(), old));
    }

    fn hand_out(&self, scene: &Arc<Scene<G>>, lines: &Arc<Vec<Line>>, wanted: Vec<usize>) {
        if wanted.is_empty() {
            return;
        }
        let mut tasks = held(&self.tasks);
        tasks.queue.retain(|task| !task.scene.is_over());
        for at in wanted {
            tasks.queue.push_back(Task { scene: Arc::clone(scene), lines: Arc::clone(lines), at });
        }
        drop(tasks);
        self.work.notify_all();
    }

    fn help(&self, scene: &Scene<G>) {
        let began = Instant::now();
        while began.elapsed() < CREW_PATIENCE && !scene.is_over() {
            let task = {
                let mut tasks = held(&self.tasks);
                let task = tasks.queue.pop_front();
                if task.is_none() && tasks.running == 0 {
                    return;
                }
                tasks.running += task.is_some() as usize;
                task
            };
            match task {
                Some(task) => self.perform(task),
                None => {
                    let tasks = held(&self.tasks);
                    if tasks.running > 0 {
                        drop(self.rest.wait_timeout(tasks, Duration::from_millis(1)));
                    }
                }
            }
        }
    }
}

fn slack_of(chains: &[Vec<Item>]) -> u64 {
    let (limits, used) = chains.iter().flatten().fold((0u128, 0u128), |(limits, used), item| {
        (limits + item.execution_limit.max(item.state_limit) as u128, used + item.execution.max(item.state) as u128)
    });
    if used == 0 { 100 } else { (limits * 100 / used).clamp(100, SLACK_MOST) as u64 }
}

fn kept_of(lines: &[Line], picks: &[Pick]) -> Vec<(Address, usize)> {
    let mut counts = vec![0usize; lines.len()];
    for pick in picks {
        if let Some(count) = counts.get_mut(pick.chain as usize) {
            *count = (*count).max(pick.at as usize + 1);
        }
    }
    lines.iter().zip(counts).filter(|(_, count)| *count > 0).map(|(line, count)| (line.sender, count)).collect()
}

struct Sketch {
    lines: Arc<Vec<Line>>,
    picks: Vec<Pick>,
    planned: u128,
    fee_recipient: Address,
    gas_limit: u64,
    slot_number: Option<u64>,
}

struct Bencher<'i, G, N> {
    sketch: Option<Sketch>,
    kept: Vec<(Address, usize)>,
    inner: &'i Inner<G, N>,
    scene: Option<Arc<Scene<G>>>,
    job: Option<Arc<Job>>,
    trunk: Trunk,
    tried: HashSet<B256>,
    changes: Option<u64>,
    effort: usize,
    worked: Instant,
    misses: u32,
    slack: u64,
}

impl<'i, G: Ground, N: NativeSet> Bencher<'i, G, N> {
    fn new(inner: &'i Inner<G, N>) -> Bencher<'i, G, N> {
        Bencher { sketch: None, kept: Vec::new(), inner, scene: None, job: None, trunk: Trunk::new([0; 32]), tried: HashSet::default(), changes: None, effort: 0, worked: Instant::now(), misses: 0, slack: 100 }
    }

    fn run(mut self) {
        while !self.inner.is_closed() {
            if !self.look() || !self.turn() {
                let bench = held(&self.inner.bench);
                if self.is_current(&bench) {
                    drop(self.inner.bell.wait_timeout(bench, POLL));
                }
            }
        }
    }

    fn is_current(&self, bench: &Bench<G>) -> bool {
        let same_site = match (&bench.site, &self.scene) {
            (Some(site), Some(scene)) => Arc::ptr_eq(site, &scene.site),
            (None, None) => true,
            _ => false,
        };
        same_site && bench.current.as_ref().map(Arc::as_ptr) == self.job.as_ref().map(Arc::as_ptr)
    }

    fn expected(&self, site: &Site<G>, habit: Option<Intent>) -> Option<Intent> {
        let parent = site.parent().ok()?;
        let settings = &self.inner.settings;
        let mut intent = habit.unwrap_or(Intent {
            timestamp: 0,
            prev_randao: [0; 32],
            fee_recipient: [0; 20],
            withdrawals: Vec::new(),
            parent_beacon_block_root: [0; 32],
            slot_number: None,
            gas_target: settings.gas_target.unwrap_or(parent.gas_limit),
            extra_data: settings.extra_data.clone(),
        });
        intent.timestamp = parent.timestamp + settings.slot_seconds;
        intent.withdrawals.clear();
        intent.slot_number = match settings.config.fork_at(intent.timestamp) {
            chainspec::EthereumFork::Amsterdam => Some(parent.slot_number.map_or(0, |slot| slot + 1)),
            _ => None,
        };
        Some(intent)
    }

    fn look(&mut self) -> bool {
        let (site, job, habit) = {
            let bench = held(&self.inner.bench);
            if self.is_current(&bench) {
                return self.scene.is_some();
            }
            (bench.site.clone(), bench.current.clone(), bench.habit.clone())
        };
        let Some(site) = site else {
            (self.scene, self.job) = (None, job);
            return false;
        };
        let is_new = self.scene.as_ref().is_none_or(|scene| !Arc::ptr_eq(&scene.site, &site));
        let ours = job.clone().filter(|job| job.parent == site.parent_hash && job.is_open());
        let was_ours = self.job.as_ref().map(Arc::as_ptr) == ours.as_ref().map(Arc::as_ptr);
        let was_dropped = self.scene.as_ref().is_some_and(|scene| scene.is_over());
        if is_new {
            let root = site.parent().map_or([0; 32], |parent| parent.state_root);
            self.inner.put_away(Old::Trunk(std::mem::replace(&mut self.trunk, Trunk::new(root))));
            self.sketch = None;
            self.kept.clear();
        }
        if is_new || was_dropped || !was_ours {
            let intent = ours.as_ref().map(|job| job.intent.clone()).or_else(|| self.expected(&site, habit));
            let Some(intent) = intent else { return false };
            if let Some(old) = self.scene.replace(Arc::new(Scene::new(Arc::clone(&site), intent))) {
                old.drop_it();
                self.inner.put_away(Old::Scene(old));
            }
            self.tried.clear();
            (self.changes, self.effort, self.misses) = (None, 0, 0);
            let mut bench = held(&self.inner.bench);
            bench.scene = self.scene.clone();
            if bench.current.as_ref().map(Arc::as_ptr) != job.as_ref().map(Arc::as_ptr) {
                return false;
            }
            drop(bench);
        }
        self.job = job;
        if let Some(ours) = ours {
            self.publish_empty(&ours);
        }
        true
    }

    fn open_job(&self) -> Option<Arc<Job>> {
        let scene = self.scene.as_ref()?;
        self.job.clone().filter(|job| job.parent == scene.site.parent_hash && job.is_open())
    }

    fn publish_empty(&mut self, job: &Arc<Job>) {
        let Some(scene) = self.scene.clone() else { return };
        for _ in 0..3 {
            match compose(&scene, &self.inner.natives, &[], &[], &mut Trunk::new(*self.trunk.base()), false) {
                Ok(built) => {
                    self.inner.counts.first_nanos.store(job.asked.elapsed().as_nanos() as u64, Ordering::Relaxed);
                    job.publish(Arc::new(built));
                    return;
                }
                Err(Halt::Block(_)) => return job.end(),
                Err(Halt::Over) => return,
                Err(Halt::Lost(_)) => std::thread::sleep(Duration::from_millis(1)),
            }
        }
    }

    fn lines(&mut self, scene: &Scene<G>, blocks: u64) -> Vec<Line> {
        let most = scene.site.parent().map_or(0, |parent| parent.gas_limit).saturating_mul(blocks) / 100 * self.slack;
        let began = Instant::now();
        loop {
            let (changes, head, lines) = self.inner.door.lines(most, &self.kept);
            if head == scene.site.parent_hash || began.elapsed() > POOL_PATIENCE || scene.is_over() {
                self.changes = Some(changes);
                return lines;
            }
            std::thread::sleep(Duration::from_micros(200));
        }
    }

    fn turn(&mut self) -> bool {
        let Some(scene) = self.scene.clone() else { return false };
        let job = self.open_job();
        if job.is_none() && self.inner.settings.workers == 0 {
            return false;
        }
        if self.misses > 8 || scene.is_over() || !self.inner.door.follows() {
            return false;
        }
        if self.job.as_ref().is_some_and(|job| job.parent == scene.site.parent_hash && !job.is_open()) {
            return false;
        }
        let changes = self.inner.door.changes();
        let is_same = self.changes == Some(changes);
        let pause = if job.is_some() { IMPROVE_EVERY } else { DRAFT_EVERY };
        if self.changes.is_some() && ((is_same && (job.is_none() || self.effort > 0)) || self.worked.elapsed() < pause) {
            return false;
        }
        self.effort = if is_same { EFFORT } else { 0 };
        let began = Instant::now();
        let result = self.build(&scene, job.as_deref());
        self.worked = Instant::now();
        let ended = !matches!(result, Err(Halt::Over | Halt::Lost(_)));
        match result {
            Ok(Some(built)) => {
                let counts = &self.inner.counts;
                match &job {
                    Some(job) => {
                        let is_first = held(&job.state).best.as_ref().is_none_or(|best| best.transactions.is_empty());
                        let built = Arc::new(built);
                        if job.publish(Arc::clone(&built)) {
                            counts.blocks.fetch_add(1, Ordering::Relaxed);
                            if is_first {
                                counts.full_nanos.store(job.asked.elapsed().as_nanos() as u64, Ordering::Relaxed);
                            } else {
                                counts.improve_nanos.store(began.elapsed().as_nanos() as u64, Ordering::Relaxed);
                            }
                            drop(built.text(self.inner.settings.render));
                        }
                    }
                    None => {
                        counts.drafts.fetch_add(1, Ordering::Relaxed);
                    }
                }
                self.misses = 0;
            }
            Ok(None) | Err(Halt::Over) => {}
            Err(Halt::Lost(lost)) => {
                self.misses += 1;
                self.changes = None;
                self.trunk = Trunk::new(*self.trunk.base());
                scene.site.forget_climbs();
                let pause = if lost == Lost::Moved { 1 } else { 5 };
                std::thread::sleep(Duration::from_millis(pause));
            }
            Err(Halt::Block(_)) => self.misses += 1,
        }
        if let Some(job) = job.filter(|_| ended) {
            job.tried();
        }
        true
    }

    fn items(&self, scene: &Scene<G>, lines: &[Line], is_amsterdam: bool, base_fee: u128) -> Vec<Vec<Item>> {
        let mut chains: Vec<Vec<Item>> = Vec::with_capacity(lines.len());
        for (line, known) in lines.iter().zip(scene.site.known(lines)) {
            let mut items: Vec<Item> = Vec::with_capacity(line.txs.len());
            for (tx, known) in line.txs.iter().zip(known.iter()) {
                let tip = txpool::earns(tx.fee, tx.tip, base_fee).max(0) as u128;
                let sendable = tx.sidecar.as_ref().is_none_or(|sidecar| sidecar.whole());
                if !sendable || tip < self.inner.settings.least_tip {
                    break;
                }
                let value = tip_of(known);
                items.push(Item {
                    value: if value.bit_len() > 120 { u128::MAX >> 8 } else { value.low_u128() },
                    tip,
                    execution: known.gas.execution,
                    state: known.gas.state,
                    blobs: tx.blobs as u64,
                    execution_limit: if is_amsterdam { tx.gas_limit.min(TX_MAX_GAS) } else { tx.gas_limit },
                    state_limit: if is_amsterdam { tx.gas_limit } else { 0 },
                });
            }
            chains.push(items);
        }
        chains
    }

    fn build(&mut self, scene: &Arc<Scene<G>>, job: Option<&Job>) -> Result<Option<Built>, Halt> {
        let began = Instant::now();
        let (rules, header) = scene.draft().map_err(Halt::Block)?;
        let context = rules.context(&header);
        let is_first = job.is_some_and(|job| !held(&job.state).tried);
        let fits = |sketch: &Sketch| sketch.picks.len() >= SKETCH_LEAST && sketch.fee_recipient == header.beneficiary && sketch.gas_limit == header.gas_limit && sketch.slot_number == header.slot_number;
        let sketch = if is_first { self.sketch.take() } else { None };
        if let Some(sketch) = sketch.filter(fits) {
            self.changes = None;
            let built = compose(scene, &self.inner.natives, sketch.lines.as_slice(), sketch.picks.as_slice(), &mut self.trunk, true);
            match built {
                Err(halt) if halt.is_large_list() => {}
                built => {
                    if let Some(job) = job.filter(|_| built.is_ok()) {
                        held(&job.state).planned = sketch.planned;
                    }
                    return built.map(Some);
                }
            }
        }
        let lines = Arc::new(self.lines(scene, if is_first { GAS_AT_ONCE } else { GAS_AHEAD }));
        let mut wanted: Vec<usize> = Vec::new();
        for (at, (line, known)) in lines.iter().zip(scene.site.known(lines.as_slice())).enumerate() {
            let last = line.txs.last().map_or([0; 32], |tx| tx.hash);
            let is_ready = known.len() == line.txs.len() && known.iter().all(|known| known.stamp.admits(&context));
            if !is_ready && self.tried.insert(last) {
                wanted.push(at);
            }
        }
        let read = began.elapsed();
        self.inner.hand_out(scene, &lines, wanted);
        self.inner.help(scene);
        let ran = began.elapsed();
        if scene.is_lost() {
            return Err(Halt::Lost(Lost::Moved));
        }
        let base_fee = header.base_fee.unwrap_or(U256::ZERO).low_u128();
        let chains = self.items(scene, lines.as_slice(), rules.has_list(), base_fee);
        self.slack = slack_of(chains.as_slice());
        let mut space = Space { execution: header.gas_limit, state: header.gas_limit, blobs: rules.blobs.max };
        for _ in 0..12 {
            let Plan { mut picks, spare, value, .. } = plan(chains.as_slice(), &space, self.effort);
            let is_known = |state: &State| state.best.is_some() && value <= state.planned;
            if job.is_some_and(|job| is_known(&held(&job.state))) {
                return Ok(None);
            }
            let kept = kept_of(lines.as_slice(), picks.as_slice());
            picks.extend(spare);
            let planned = began.elapsed();
            match compose(scene, &self.inner.natives, lines.as_slice(), picks.as_slice(), &mut self.trunk, true) {
                Err(halt) if halt.is_large_list() => space.execution = space.execution / 8 * 7,
                Err(halt) => return Err(halt),
                Ok(mut built) => {
                    (built.times.read, built.times.run, built.times.plan) = (read, ran - read, planned - ran);
                    self.kept = kept;
                    if let Some(job) = job {
                        held(&job.state).planned = value;
                    } else {
                        self.sketch = Some(Sketch { lines, picks, planned: value, fee_recipient: header.beneficiary, gas_limit: header.gas_limit, slot_number: header.slot_number });
                    }
                    return Ok(Some(built));
                }
            }
        }
        Ok(None)
    }
}
