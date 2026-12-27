use sysraw::memory::PAGE_2M;
use sysraw::numbers::{MADV_COLLAPSE, MADV_HUGEPAGE};

const MB: u64 = 1 << 20;
const LEAST_ARENA: u64 = 64 * MB;
const REST: u64 = 512 * MB;
const EACH_BLOCK_AHEAD: u64 = 48 * MB;
const LEAST_IDLE: u64 = 64 * MB;
const MOST_IDLE: u64 = 512 * MB;
const LEAST_QUEUE: u64 = 128 * MB;
const MOST_QUEUE: u64 = 512 * MB;
const MOST_MARGIN: u64 = 4096 * MB;

pub struct Wants {
    pub pool: u64,
    pub checkpoint: u64,
    pub arena: u64,
    pub roots_on_disk: u64,
    pub values: u64,
    pub sieve: u64,
    pub code: u64,
    pub jit: u64,
    pub memo: u64,
    pub fetches: bool,
    pub rpc: u64,
    pub l1: u64,
    pub txpool: u64,
    pub peers: u64,
    pub blocks_ahead: u64,
    pub blocks_kept: u64,
    pub may_use: u64,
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

fn have(may_use: u64) -> u64 {
    if may_use == 0 { available() } else { may_use }
}

pub fn queue(may_use: u64) -> u64 {
    (have(may_use) / 64).clamp(LEAST_QUEUE, MOST_QUEUE)
}

pub struct Plan {
    pub line: String,
    pub arena: u64,
    pub idle: u64,
}

pub fn check(wants: &Wants) -> Result<Plan, String> {
    let have = have(wants.may_use);
    let idle = (have / 32).clamp(LEAST_IDLE, MOST_IDLE);
    let others = [
        ("pool", wants.pool, "--pool-gb"),
        ("checkpoint", wants.checkpoint, "--checkpoint-pages"),
        ("values", wants.values, "--value-mb"),
        ("filters", wants.sieve, "--sieve-mb"),
        ("jit", wants.jit, "--jit-mb"),
        ("trie_memo", wants.memo, "--root-memo-mb"),
        ("code", wants.code, "code cache"),
        ("waiting_blocks", if wants.fetches { 3 * queue(have) } else { 0 }, "waiting blocks"),
        ("rpc", wants.rpc, "--rpc-history-mb"),
        ("l1", wants.l1, "--l1 network"),
        ("txpool", wants.txpool, "--txpool-blob-mb"),
        ("peers", wants.peers, "answers to peers"),
        ("idle_heap", idle, "idle heap"),
        ("margin", (have / 16).min(MOST_MARGIN), "margin"),
        ("rest", REST + wants.blocks_ahead.saturating_mul(EACH_BLOCK_AHEAD).saturating_add(wants.blocks_kept), "rest"),
    ];
    let spent = others.iter().fold(0u64, |sum, part| sum.saturating_add(part.1));
    let least = wants.roots_on_disk.max(LEAST_ARENA);
    if wants.arena < least {
        return Err(format!("the saved tops of the state trie take {} MB and --arena-gb allows {} MB: raise --arena-gb", least.div_ceil(MB), wants.arena / MB));
    }
    let arena = wants.arena.min(have.saturating_sub(spent));
    let list: Vec<String> = [("trie", arena.max(least), "")].iter().chain(others.iter()).map(|(name, bytes, _)| format!("{}={}", name, bytes / MB)).collect();
    if arena < least {
        let mut order: Vec<&(&str, u64, &str)> = others.iter().filter(|part| part.2.starts_with("--")).collect();
        order.sort_by_key(|part| std::cmp::Reverse(part.1));
        let flags: Vec<&str> = order.iter().take(2).map(|part| part.2).collect();
        return Err(format!("the node may need {} MB of memory and this machine gives it {} MB ({}): lower {}", spent.saturating_add(least) / MB, have / MB, list.join(" "), flags.join(" or ")));
    }
    Ok(Plan { line: format!("I\tmemory_mb\t{}\ttotal={}\tmachine={}", list.join("\t"), (spent + arena) / MB, have / MB), arena, idle })
}
