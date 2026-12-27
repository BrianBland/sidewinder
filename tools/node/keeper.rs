use crate::l1::{self, Told, Verdict, Watch};
use crate::{hex, now_ns, CoilRun, Item, FAR_GOSSIP};
use evm::B256;
use node::ExecHeader;
use safehead::{Build, Step, Trail};

pub const LOOK_BACK: u64 = 10_800;
const PROVEN_BACK: u64 = 9_000;
const TRAIL: usize = 1 << 14;
const CHUNK: u64 = 1_800;
const HASHES: u64 = 1_099;
const BUILDING_NS: u64 = 1_000_000_000;
const FIRST_SPAN: u64 = 64;
const FETCH_LIMIT_NS: u64 = 20_000_000_000;
const GOSSIP_GRACE_NS: u64 = 10_000_000_000;
const RESTART_NS: u64 = 60_000_000_000;
const PEERS_GRACE_NS: u64 = 60_000_000_000;
const NOTED_AGAIN_NS: u64 = 60_000_000_000;
const REFUSED_NS: u64 = 5_000_000_000;
const REFUSED_AT_MOST_NS: u64 = 600_000_000_000;
const DEEP_REFUSALS: u32 = 3;

enum Purpose {
    Older,
    Rival,
}

struct Fetch {
    first: u64,
    last: u64,
    anchor: B256,
    purpose: Purpose,
    signed: bool,
    items: Vec<Item>,
    began: u64,
}

pub struct Switch {
    pub target: u64,
    pub hash: B256,
    pub header: ExecHeader,
    pub items: Vec<Item>,
}

pub struct Source {
    pub access: l1::Access,
    pub only: bool,
    pub doubt_every: u64,
}

pub struct Keeper {
    chain: &'static chainspec::ChainConfig,
    trail: Trail,
    fetch: Option<Fetch>,
    refused: B256,
    refused_until: u64,
    refused_for: u64,
    too_deep: u32,
    floor: u64,
    source: Option<Source>,
    watch: Option<Watch>,
    watch_from: u64,
    wanted: Option<Build>,
    moved_at: u64,
    born: u64,
    turns: u64,
    pub safe: u64,
    confirmed: bool,
    pub finalized: u64,
    pub l1_seen: u64,
    pub switches: u64,
    pub rebuilt: u64,
    built_at: u64,
    pub strays: u64,
    noted: (String, u64),
}

impl Keeper {
    pub fn new(chain: &'static chainspec::ChainConfig, source: Option<Source>) -> Keeper {
        Keeper { chain, trail: Trail::new(TRAIL), fetch: None, refused: [0; 32], refused_until: 0, refused_for: 0, too_deep: 0, floor: 0, source, watch: None, watch_from: 0, wanted: None, moved_at: now_ns(), born: now_ns(), turns: 0, safe: 0, confirmed: false, finalized: 0, l1_seen: 0, switches: 0, rebuilt: 0, built_at: 0, strays: 0, noted: (String::new(), 0) }
    }

    pub fn head(&self) -> Option<&Step> {
        self.trail.last()
    }

    pub fn only_l1(&self) -> bool {
        self.source.as_ref().is_some_and(|source| source.only)
    }

    pub fn proven(&self) -> (Option<u64>, Option<u64>) {
        (Some(self.safe).filter(|_| self.confirmed), Some(self.finalized).filter(|number| *number > 0))
    }

    pub fn weighing(&self) -> bool {
        self.fetch.as_ref().is_some_and(|fetch| matches!(fetch.purpose, Purpose::Rival))
    }

    pub fn drop_older(&mut self) {
        if !self.weighing() {
            self.fetch = None;
        }
    }

    pub fn takes(&self, number: u64) -> bool {
        self.fetch.as_ref().is_some_and(|fetch| number >= fetch.first && number <= fetch.last)
    }

    pub fn take(&mut self, item: Item) {
        if let Some(fetch) = self.fetch.as_mut() {
            fetch.items.push(item);
        }
    }

    pub fn executed(&mut self, block: &Item) {
        let first_transaction = node::transactions_of(&block.body).and_then(|list| list.first().map(|raw| raw.to_vec())).unwrap_or_default();
        let step = Step { number: block.number, hash: block.hash, parent_hash: block.parent_hash, header: block.header.clone(), first_transaction };
        if self.wanted.as_ref().is_some_and(|build| build.replaces.is_none() || build.parent.number < block.number) {
            self.wanted = None;
        }
        self.moved_at = now_ns();
        if block.vouched {
            self.too_deep = 0;
        }
        if let Some(watch) = &self.watch {
            watch.tell(Told::Block(step.clone()));
        }
        self.trail.push(step);
    }

    pub fn ours(&self, run: &CoilRun, number: u64) -> Option<B256> {
        self.trail.at(number).map(|step| step.hash).or_else(|| run.hashes.get(&number).copied())
    }

    fn lowest(&self, run: &CoilRun) -> u64 {
        self.floor.max(run.store.head().number.saturating_sub(run.store.unwindable_blocks() as u64))
    }

    fn refuse_rival(&mut self, rival: B256) {
        self.refused_for = if rival == self.refused { (self.refused_for * 2).min(REFUSED_AT_MOST_NS) } else { REFUSED_NS };
        self.refused_until = now_ns() + self.refused_for;
        self.refused = rival;
    }

    fn count_depth(&mut self, run: &CoilRun, signed: bool) {
        if signed && self.lowest(run) > self.floor {
            self.too_deep += 1;
        }
    }

    pub fn out_of_reach(&self) -> bool {
        self.too_deep >= DEEP_REFUSALS
    }

    fn request(&mut self, net: &mut elnet::Node, purpose: Purpose, signed: bool, first: u64, last: u64, anchor: B256) {
        net.set_anchor_certain(false);
        net.start_backfill(first, last, Some(anchor));
        self.fetch = Some(Fetch { first, last, anchor, purpose, signed, items: Vec::new(), began: now_ns() });
    }

    pub fn weigh(&mut self, net: &mut elnet::Node, run: &CoilRun, head: u64, rival: B256, signed: bool) -> bool {
        if (rival == self.refused && now_ns() < self.refused_until) || self.weighing() {
            return self.weighing();
        }
        let lowest = self.lowest(run);
        if lowest >= head {
            println!("I\trival_refused\t0x{}\tbelow\t{}", hex(&rival), lowest);
            self.count_depth(run, signed);
            self.refuse_rival(rival);
            return false;
        }
        println!("I\trival\t{}\t0x{}", head, hex(&rival));
        self.request(net, Purpose::Rival, signed, lowest.max((head + 1).saturating_sub(FIRST_SPAN)), head, rival);
        true
    }

    pub fn arrived(&mut self, net: &mut elnet::Node, run: &CoilRun) -> Option<Switch> {
        let fetch = self.fetch.as_ref()?;
        let whole = fetch.items.len() as u64 == fetch.last - fetch.first + 1;
        if !whole && now_ns() - fetch.began < FETCH_LIMIT_NS {
            return None;
        }
        let mut fetch = self.fetch.take()?;
        if !whole {
            println!("I\tancestors_late\t{}..{}\tgot\t{}", fetch.first, fetch.last, fetch.items.len());
            if matches!(fetch.purpose, Purpose::Rival) {
                self.refuse_rival(fetch.anchor);
            }
            return None;
        }
        fetch.items.sort_by_key(|item| item.number);
        match fetch.purpose {
            Purpose::Older => {
                let steps = fetch.items.iter().map(|item| Step {
                    number: item.number,
                    hash: item.hash,
                    parent_hash: item.parent_hash,
                    header: item.header.clone(),
                    first_transaction: node::transactions_of(&item.body).and_then(|list| list.first().map(|raw| raw.to_vec())).unwrap_or_default(),
                });
                let steps: Vec<Step> = steps.collect();
                if !self.trail.prepend(steps) {
                    println!("I\tancestors_apart\t{}..{}", fetch.first, fetch.last);
                }
                None
            }
            Purpose::Rival => {
                let head = fetch.last;
                match fetch.items.iter().rposition(|item| self.ours(run, item.number) == Some(item.hash)) {
                    Some(at) => {
                        let (older, items): (Vec<_>, Vec<_>) = std::mem::take(&mut fetch.items).into_iter().enumerate().partition(|(index, _)| *index <= at);
                        let items: Vec<_> = items.into_iter().map(|(_, item)| item).collect();
                        let (_, shared) = older.last()?;
                        let header = node::parse_header(&shared.header)?;
                        self.switches += 1;
                        self.too_deep = 0;
                        println!("R\trival\tfrom\t{}\tto\t{}\t0x{}\treplaced\t{}", head, shared.number, hex(&shared.hash), items.len());
                        Some(Switch { target: shared.number, hash: shared.hash, header, items })
                    }
                    None if fetch.first <= self.lowest(run) => {
                        println!("I\trival_refused\t0x{}\tbelow\t{}", hex(&fetch.anchor), fetch.first);
                        self.count_depth(run, fetch.signed);
                        self.refuse_rival(fetch.anchor);
                        None
                    }
                    None => {
                        let span = (head + 1 - fetch.first) * 4;
                        let first = self.lowest(run).max((head + 1).saturating_sub(span));
                        self.request(net, Purpose::Rival, fetch.signed, first, head, fetch.anchor);
                        None
                    }
                }
            }
        }
    }

    pub fn recall(&self, run: &mut CoilRun, target: u64) {
        for number in target.saturating_sub(HASHES)..run.store.head().number + 1 {
            if let Some(step) = self.trail.at(number) {
                run.hashes.entry(number).or_insert(step.hash);
                if !run.stamps.contains_key(&number) {
                    if let Some(header) = node::parse_header(step.header.as_slice()) {
                        run.stamps.insert(number, header.timestamp);
                    }
                }
            }
        }
    }

    pub fn rewound(&mut self, target: u64) {
        self.trail.rewind(target);
        self.wanted = None;
        self.moved_at = now_ns();
        if self.safe > target {
            self.safe = target;
        }
        if let Some(watch) = &self.watch {
            self.turns += 1;
            watch.tell(Told::Rewound(target));
        }
    }

    pub fn is_near(&self, next: u64, tip: u64) -> bool {
        if tip == 0 { self.only_l1() || now_ns() - self.born > PEERS_GRACE_NS } else { next + FAR_GOSSIP > tip }
    }

    pub fn look_back(&mut self, net: &mut elnet::Node, run: &CoilRun, head: u64, hash: B256) {
        if self.source.is_none() || self.watch.is_some() || self.fetch.is_some() || now_ns() < self.watch_from {
            return;
        }
        let from = head.saturating_sub(LOOK_BACK).max(1);
        let (last, anchor) = match self.trail.first() {
            Some(first) => (first.number - 1, first.parent_hash),
            None => (head, hash),
        };
        if last >= from {
            self.request(net, Purpose::Older, false, from.max((last + 1).saturating_sub(CHUNK)), last, anchor);
            return;
        }
        let Some(source) = self.source.as_ref() else { return };
        let doubt = l1::Doubt { every: source.doubt_every, above: self.lowest(run) };
        let safe = head.saturating_sub(PROVEN_BACK).max(from);
        self.safe = safe;
        self.confirmed = false;
        self.floor = safe;
        self.turns = 0;
        println!("I\tl1_start\tassumed_safe\t{}\thead\t{}", safe, head);
        self.watch = Some(l1::start(self.chain, source.access.clone(), self.trail.since(from), safe, doubt));
    }

    pub fn listen(&mut self) {
        let mut ended = false;
        while let Some((turns, verdict)) = self.watch.as_ref().and_then(|watch| watch.hear(self.turns)) {
            if turns != self.turns && !matches!(verdict, Verdict::Note(_) | Verdict::Halted(_)) {
                continue;
            }
            match verdict {
                Verdict::Safe(block, l1) => {
                    self.safe = block.number;
                    self.confirmed = true;
                    self.floor = self.floor.max(block.number);
                    self.l1_seen = l1;
                }
                Verdict::Reset(block) => {
                    println!("R\tl1\tsafe\t{}\tback_to\t{}", self.safe, block.number);
                    self.safe = block.number;
                    self.confirmed = true;
                    self.floor = block.number;
                    self.wanted = None;
                }
                Verdict::Finalized(block) => self.finalized = block.number,
                Verdict::Build(build) => self.wanted = Some(build),
                Verdict::CaughtUp(l1) => {
                    self.l1_seen = l1;
                    if let Some(step) = self.trail.at(self.safe) {
                        println!("S\t{}\t0x{}\tl1\t{}\tfinalized\t{}\tbehind\t{}", self.safe, hex(&step.hash), l1, self.finalized, self.trail.last().map_or(0, |last| last.number - self.safe));
                    }
                }
                Verdict::Note(text) => {
                    let what = text.split('\t').next().unwrap_or_default();
                    if self.noted.0 != what || now_ns() - self.noted.1 > NOTED_AGAIN_NS {
                        self.noted = (what.to_string(), now_ns());
                        println!("I\tl1\t{}", text);
                    }
                }
                Verdict::Halted(text) => {
                    println!("E\tl1\t{}", text);
                    ended = true;
                    break;
                }
            }
        }
        if ended {
            self.watch = None;
            self.wanted = None;
            self.watch_from = now_ns() + RESTART_NS;
        }
    }

    pub fn due(&mut self, head: &B256) -> Option<(Build, Step)> {
        let build = self.wanted.as_ref()?;
        let ready = match build.replaces {
            Some(_) => true,
            None => build.parent.hash == *head && (self.only_l1() || now_ns() - self.moved_at > GOSSIP_GRACE_NS),
        };
        if !ready || self.weighing() {
            return None;
        }
        let parent = self.trail.at(build.parent.number).filter(|step| step.hash == build.parent.hash).cloned();
        let build = self.wanted.take()?;
        if let Some(field) = build.replaces {
            println!("R\tl1\treplaces\t{}\tdiffers_in\t{:?}", build.parent.number + 1, field);
        }
        Some((build, parent?))
    }

    pub fn building(&self) -> bool {
        self.built_at != 0 && now_ns() - self.built_at < BUILDING_NS
    }

    pub fn built(&mut self, number: u64) {
        self.rebuilt += 1;
        self.built_at = now_ns();
        self.floor = self.floor.max(number);
    }

    pub fn refused(&mut self) {
        if let Some(watch) = &self.watch {
            watch.tell(Told::Refused);
        }
    }
}
