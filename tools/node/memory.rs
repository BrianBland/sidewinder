use crate::halt::OrStop;
use sysraw::memory::PAGE_2M;
use sysraw::numbers::{MADV_COLLAPSE, MADV_HUGEPAGE};

const MB: u64 = 1 << 20;
const TOP_BYTES_A_PAGE: u64 = 100;
const LEAST_ARENA: u64 = 64 * MB;
const REST: u64 = 512 * MB;
const LEAST_IDLE: u64 = 64 * MB;
const MOST_IDLE: u64 = 512 * MB;
const LEAST_QUEUE: u64 = 128 * MB;
const MOST_QUEUE: u64 = 512 * MB;
const MOST_MARGIN: u64 = 4096 * MB;

const MOST_ARENA: usize = 48 << 10;
const MOST_POOL: usize = 32 << 10;
const MOST_HALVINGS: u32 = 5;
const HALVINGS_FOR_FILTERS: u32 = 2;
const JIT_AT_VISITS: u16 = 16;

#[derive(Clone, Copy)]
pub enum Kind {
    Base,
    Ethereum,
}

#[derive(Clone, Default)]
pub struct Sizes {
    pub memory: u64,
    pub jobs: usize,
    pub root_lanes: usize,
    pub arena_mb: usize,
    pub filters_mb: usize,
    pub pool_mb: usize,
    pub value_mb: usize,
    pub memo_mb: usize,
    pub jit: u16,
    pub jit_mb: usize,
    pub rpc_workers: usize,
    pub rpc_history_mb: usize,
    pub rpc_history_gb: u64,
    pub state_history_gb: u64,
    pub txpool_mb: usize,
    pub txpool_blob_mb: usize,
}

#[cfg(engine_fixtures)]
pub type Exact = fn(&mut Sizes, usize);

#[cfg(engine_fixtures)]
pub fn exact(name: &str) -> Option<Exact> {
    Some(match name {
        "--root-lanes" => |sizes, count| sizes.root_lanes = count,
        "--arena-mb" => |sizes, count| sizes.arena_mb = count,
        "--pool-mb" => |sizes, count| sizes.pool_mb = count,
        "--value-mb" => |sizes, count| sizes.value_mb = count,
        "--root-memo-mb" => |sizes, count| sizes.memo_mb = count,
        "--jit" => |sizes, count| sizes.jit = count as u16,
        "--jit-mb" => |sizes, count| sizes.jit_mb = count,
        "--rpc-workers" => |sizes, count| sizes.rpc_workers = count,
        "--rpc-history-mb" => |sizes, count| sizes.rpc_history_mb = count,
        "--txpool-mb" => |sizes, count| sizes.txpool_mb = count,
        "--txpool-blob-mb" => |sizes, count| sizes.txpool_blob_mb = count,
        _ => return None,
    })
}

#[derive(Clone, Copy, Default)]
struct Room {
    filters_mb: usize,
    pool_mb: usize,
}

#[derive(Default)]
pub struct Asked {
    pub memory: Option<u64>,
    pub jobs: Option<usize>,
    pub rpc_history_gb: Option<u64>,
    pub state_history_gb: Option<u64>,
    #[cfg(engine_fixtures)]
    pub exact: Vec<(Exact, usize)>,
}

impl Asked {
    fn sizes(&self, kind: Kind, halvings: u32, room: Room) -> Sizes {
        let memory = self.memory.unwrap_or_else(available);
        let (megabytes, gigabytes, cores) = ((memory >> 20) as usize, memory >> 30, cores());
        let part = |of: usize, least: usize, most: usize| ((megabytes / of).min(most) >> halvings).max(least);
        let (jobs, txpool_mb, txpool_blob_mb) = match kind {
            Kind::Base => ((cores / 4).clamp(2, 8), 0, 0),
            Kind::Ethereum => ((cores / 2).clamp(2, 16), part(32, 32, 256), part(16, 64, 1024)),
        };
        let sizes = Sizes {
            memory,
            jobs: self.jobs.unwrap_or(jobs),
            root_lanes: (cores / 2).clamp(1, 8),
            arena_mb: MOST_ARENA,
            filters_mb: room.filters_mb,
            pool_mb: (part(16, 1024, 16 << 10) + room.pool_mb).min(MOST_POOL),
            value_mb: part(16, 64, 4096),
            memo_mb: part(64, 64, 768),
            jit: JIT_AT_VISITS,
            jit_mb: part(64, 64, 512),
            rpc_workers: (cores / 4).clamp(2, 4),
            rpc_history_mb: part(32, 64, 1024),
            rpc_history_gb: self.rpc_history_gb.unwrap_or(gigabytes.clamp(4, 64)),
            state_history_gb: self.state_history_gb.unwrap_or((gigabytes / 2).clamp(4, 32)),
            txpool_mb,
            txpool_blob_mb,
        };
        #[cfg(engine_fixtures)]
        let sizes = self.exact.iter().fold(sizes, |mut sizes, (set, count)| {
            set(&mut sizes, *count);
            sizes
        });
        sizes
    }

    fn tried(&self, kind: Kind, halvings: u32, room: Room, wants: &impl Fn(&Sizes) -> Wants) -> Result<(Sizes, Plan), String> {
        let mut sizes = self.sizes(kind, halvings, room);
        let plan = check(sizes.memory, &wants(&sizes))?;
        sizes.arena_mb = (plan.arena / MB) as usize;
        Ok((sizes, plan))
    }

    pub fn fit(&self, kind: Kind, wants: impl Fn(&Sizes) -> Wants) -> Result<(Sizes, Plan), String> {
        let mut refusal = String::new();
        let all = coil::filters_bytes(wants(&self.sizes(kind, 0, Room::default())).state_pages).div_ceil(MB) as usize;
        let whole = (0..=HALVINGS_FOR_FILTERS).map(|halvings| (halvings, all));
        for (halvings, filters_mb) in whole.chain((0..=MOST_HALVINGS).map(|halvings| (halvings, 0))) {
            match self.tried(kind, halvings, Room { filters_mb, pool_mb: 0 }, &wants) {
                Ok(first) => {
                    let spare = (first.1.spare / MB) as usize;
                    let more = spare.min(all - filters_mb);
                    return self.tried(kind, halvings, Room { filters_mb: filters_mb + more, pool_mb: spare - more }, &wants).or(Ok(first));
                }
                Err(reason) => refusal = reason,
            }
        }
        Err(refusal)
    }
}

pub fn cores() -> usize {
    std::thread::available_parallelism().map_or(1, |count| count.get())
}

pub struct Wants {
    pub tops: u64,
    pub state_pages: u64,
    pub fetches: bool,
    pub rpc: u64,
    pub l1: u64,
    pub peers: u64,
    pub blocks_kept: u64,
    pub parts: Vec<(&'static str, u64)>,
    pub arena: u64,
}

impl Wants {
    pub fn of(sizes: &Sizes, checkpoint_pages: usize) -> Wants {
        let bytes = |megabytes: usize| (megabytes as u64) << 20;
        let parts = vec![
            ("filters", bytes(sizes.filters_mb)),
            ("pool", bytes(sizes.pool_mb)),
            ("checkpoint", coil::checkpoint_bytes(sizes.pool_mb << 20, checkpoint_pages) as u64),
            ("values", bytes(sizes.value_mb)),
            ("jit", if sizes.jit > 0 { bytes(sizes.jit_mb) } else { 0 }),
            ("trie_memo", bytes(sizes.memo_mb)),
            ("code", crate::run::CODE_CACHE as u64),
            ("txpool", bytes(sizes.txpool_mb + sizes.txpool_blob_mb)),
        ];
        Wants { tops: 0, state_pages: 0, fetches: true, rpc: 0, l1: 0, peers: 0, blocks_kept: 0, parts, arena: bytes(sizes.arena_mb) }
    }
}

pub fn pages_on_disk(stores: [String; 2]) -> u64 {
    stores.map(|prefix| std::fs::metadata(format!("{}.pages", prefix)).map_or(0, |file| file.len() / coil::PAGE_SIZE as u64)).iter().sum()
}

pub fn tops(persist: &str, roots: &str, state_pages: u64) -> u64 {
    let used = |prefix: &str| rootd::Images::open(prefix.as_bytes()).or_stop("the saved tops of the state tries").1.map_or(0, |image| image.arena_used());
    used(persist).max(used(roots)).max(state_pages * TOP_BYTES_A_PAGE)
}

pub fn settle(plan: &Plan) {
    println!("I\tmemory_mb\t{}\ttotal={}\tmachine={}\tcode_pages={}", plan.parts.join("\t"), plan.total_mb, plan.have_mb, widen_code());
    granary::allow_idle(plan.idle as usize);
}

pub fn number_after(text: &str, name: &str) -> Option<u64> {
    text.lines().find(|line| line.starts_with(name)).and_then(|line| line.split_whitespace().nth(1)).and_then(|word| word.parse().ok())
}

pub fn available() -> u64 {
    let mut limit = std::fs::read_to_string("/proc/meminfo").ok().and_then(|text| number_after(&text, "MemTotal:")).map_or(u64::MAX, |kilobytes| kilobytes << 10);
    let group = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let mut path = group.lines().find_map(|line| line.strip_prefix("0::")).unwrap_or("").to_string();
    loop {
        if let Some(bytes) = std::fs::read_to_string(format!("/sys/fs/cgroup{}/memory.max", path)).ok().and_then(|text| text.trim().parse::<u64>().ok()) {
            limit = limit.min(bytes);
        }
        match path.rfind('/') {
            Some(at) => path.truncate(at),
            None => return limit,
        }
    }
}

fn span_of_code(maps: &str) -> Option<(usize, usize)> {
    let mut words = maps.lines().find(|line| line.contains(" r-xp ") && line.contains('/'))?.split_whitespace();
    let (start, end) = words.next()?.split_once('-')?;
    let [start, end, offset] = [start, end, words.nth(1)?].map(|word| usize::from_str_radix(word, 16).ok());
    if start?.wrapping_sub(offset?) % PAGE_2M != 0 {
        return None;
    }
    Some((start?.next_multiple_of(PAGE_2M), end? / PAGE_2M * PAGE_2M))
}

pub fn widen_code() -> usize {
    let Some((start, end)) = std::fs::read_to_string("/proc/self/maps").ok().and_then(|maps| span_of_code(&maps)) else { return 0 };
    let _ = unsafe { sysraw::memory::madvise(start, end.saturating_sub(start), MADV_HUGEPAGE) };
    (start..end).step_by(PAGE_2M).filter(|at| unsafe { sysraw::memory::madvise(*at, PAGE_2M, MADV_COLLAPSE) }.is_ok()).count()
}

pub fn queue(memory: u64) -> u64 {
    (memory / 64).clamp(LEAST_QUEUE, MOST_QUEUE)
}

impl Plan {
    pub fn words(&self) -> String {
        format!("{} MB of {} MB planned", self.total_mb, self.have_mb)
    }
}

pub struct Plan {
    parts: Vec<String>,
    total_mb: u64,
    have_mb: u64,
    arena: u64,
    idle: u64,
    spare: u64,
}

fn check(have: u64, wants: &Wants) -> Result<Plan, String> {
    let idle = (have / 32).clamp(LEAST_IDLE, MOST_IDLE);
    let mut others = wants.parts.clone();
    others.extend([
        ("page_lists", coil::lists_bytes(wants.state_pages)),
        ("waiting_blocks", if wants.fetches { 3 * queue(have) } else { 0 }),
        ("rpc", wants.rpc),
        ("l1", wants.l1),
        ("peers", wants.peers),
        ("idle_heap", idle),
        ("margin", (have / 16).min(MOST_MARGIN)),
        ("rest", REST.saturating_add(wants.blocks_kept)),
    ]);
    let spent = others.iter().fold(0u64, |sum, part| sum.saturating_add(part.1));
    let least = wants.tops.max(LEAST_ARENA);
    if wants.arena < least {
        return Err(format!("the tops of the state tries take about {} MB and the trie arena is capped at {} MB", least.div_ceil(MB), wants.arena / MB));
    }
    let arena = wants.arena.min(have.saturating_sub(spent));
    let list: Vec<String> = [("trie", arena.max(least))].iter().chain(others.iter()).map(|(name, bytes)| format!("{}={}", name, bytes / MB)).collect();
    if arena < least {
        return Err(format!("the node needs {} MB of memory and this machine gives it {} MB ({})", spent.saturating_add(least) / MB, have / MB, list.join(" ")));
    }
    let spare = arena.saturating_sub(least.saturating_add(least / 4).max(have / 3));
    Ok(Plan { parts: list, total_mb: (spent + arena) / MB, have_mb: have / MB, arena, idle, spare })
}

#[cfg(test)]
mod tests {
    use super::{Asked, Kind, Wants};

    fn fits(kind: Kind, gigabytes: u64, tops_mb: u64) -> bool {
        let asked = Asked { memory: Some(gigabytes << 30), ..Asked::default() };
        asked.fit(kind, |sizes| Wants { tops: tops_mb << 20, rpc: 2 << 30, ..Wants::of(sizes, 0) }).is_ok()
    }

    #[test]
    fn caches_shrink_until_the_tops_of_the_trie_fit() {
        assert!(fits(Kind::Base, 8, 0));
        assert!(!fits(Kind::Base, 2, 0));
        assert!(fits(Kind::Base, 64, 20_000));
        assert!(!fits(Kind::Ethereum, 8, 6_000));
        assert!(fits(Kind::Ethereum, 32, 6_000));
    }

    #[test]
    fn memory_that_the_tops_do_not_need_goes_to_the_pages() {
        let sizes_with = |gigabytes: u64, tops_mb: u64| {
            let asked = Asked { memory: Some(gigabytes << 30), ..Asked::default() };
            let Ok((sizes, plan)) = asked.fit(Kind::Base, |sizes| Wants { tops: tops_mb << 20, rpc: 4 << 30, ..Wants::of(sizes, 0) }) else { panic!("{gigabytes} GB are enough") };
            assert!(plan.total_mb <= plan.have_mb);
            assert!(sizes.arena_mb as u64 >= tops_mb);
            sizes.pool_mb
        };
        assert!(sizes_with(36, 10_000) > 7_000);
        assert_eq!(sizes_with(36, 18_000), 36 * 64);
        assert!(sizes_with(64, 10_000) > 20_000);
    }

    #[test]
    fn filters_come_before_the_caches_and_after_the_tops() {
        let sizes_with = |gigabytes: u64| {
            let asked = Asked { memory: Some(gigabytes << 30), ..Asked::default() };
            let Ok((sizes, plan)) = asked.fit(Kind::Base, |sizes| Wants { tops: 11_000 << 20, state_pages: 104_000_000, rpc: 2 << 30, ..Wants::of(sizes, 0) }) else { panic!("{gigabytes} GB are enough") };
            assert!(plan.total_mb <= plan.have_mb && sizes.arena_mb >= 11_000);
            (sizes.filters_mb, sizes.pool_mb, sizes.value_mb)
        };
        assert_eq!(sizes_with(36), (11_285, 36 * 32, 36 * 32));
        let (filters, pool, values) = sizes_with(64);
        assert!(filters == 11_285 && pool > 10_000 && values == 4096);
        let (filters, pool, values) = sizes_with(32);
        assert!(filters > 1_000 && filters < 11_285 && pool == 32 * 64 && values == 32 * 64);
        assert_eq!(sizes_with(24).0, 0);
    }

    #[test]
    fn what_is_asked_for_is_not_shrunk() {
        let asked = Asked { memory: Some(8 << 30), jobs: Some(3), rpc_history_gb: Some(500), ..Asked::default() };
        let Ok((sizes, _)) = asked.fit(Kind::Base, |sizes| Wants::of(sizes, 0)) else { panic!("8 GB are enough") };
        assert_eq!((sizes.jobs, sizes.rpc_history_gb), (3, 500));
    }
}
