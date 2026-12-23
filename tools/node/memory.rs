const MB: u64 = 1 << 20;
const LEAF_BYTES: u64 = 112;
const LEAST_ARENA: u64 = 64 * MB;
const REST: u64 = 512 * MB;
const EACH_BLOCK_AHEAD: u64 = 48 * MB;

pub struct Wants {
    pub pool: u64,
    pub arena: u64,
    pub roots_on_disk: u64,
    pub values: u64,
    pub sieve: u64,
    pub code: u64,
    pub jit: u64,
    pub memo_leaves: u64,
    pub waiting: u64,
    pub rpc: u64,
    pub blocks_ahead: u64,
    pub may_use: u64,
}

fn number_after(text: &str, name: &str) -> Option<u64> {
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

pub fn check(wants: &Wants) -> Result<String, String> {
    let arena = wants.arena.min((wants.roots_on_disk + wants.roots_on_disk / 4).max(LEAST_ARENA));
    let parts = [
        ("pool", wants.pool, "--pool-gb"),
        ("trie", arena, "--arena-gb"),
        ("values", wants.values, "--value-mb"),
        ("filters", wants.sieve, "--sieve-mb"),
        ("jit", wants.jit, "--jit-mb"),
        ("trie_memo", wants.memo_leaves.saturating_mul(3 * LEAF_BYTES), "--root-memo-leaves"),
        ("code", wants.code, "code cache"),
        ("waiting_blocks", wants.waiting, "waiting blocks"),
        ("rpc", wants.rpc, "--rpc-history-mb"),
        ("rest", REST + wants.blocks_ahead.saturating_mul(EACH_BLOCK_AHEAD), "rest"),
    ];
    let total = parts.iter().fold(0u64, |sum, part| sum.saturating_add(part.1));
    let have = if wants.may_use == 0 { available() } else { wants.may_use };
    let list: Vec<String> = parts.iter().map(|(name, bytes, _)| format!("{}={}", name, bytes / MB)).collect();
    if total > have {
        let mut order: Vec<&(&str, u64, &str)> = parts.iter().filter(|part| part.2.starts_with("--")).collect();
        order.sort_by_key(|part| std::cmp::Reverse(part.1));
        return Err(format!("the node may need {} MB of memory and this machine gives it {} MB ({}): lower {} or {}", total / MB, have / MB, list.join(" "), order[0].2, order[1].2));
    }
    Ok(format!("I\tmemory_mb\t{}\ttotal={}\tmachine={}", list.join("\t"), total / MB, have / MB))
}
