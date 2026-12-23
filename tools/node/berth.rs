use std::sync::atomic::{AtomicUsize, Ordering};

const MASK_WORDS: usize = 16;
const NOWHERE: usize = usize::MAX;
const PROCESSOR_AFTER_NAME: usize = 36;

type Mask = [u64; MASK_WORDS];

pub struct Berths {
    caches: Vec<Mask>,
    allowed: Mask,
    block_thread: i32,
    taken: AtomicUsize,
}

fn listed(text: &str) -> Mask {
    let mut mask = [0u64; MASK_WORDS];
    for part in text.trim().split(',') {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        let (Ok(first), Ok(last)) = (first.parse::<usize>(), last.parse::<usize>()) else { continue };
        for cpu in first..=last.min(MASK_WORDS * 64 - 1) {
            mask[cpu / 64] |= 1 << (cpu % 64);
        }
    }
    mask
}

fn holds(mask: &Mask, cpu: usize) -> bool {
    cpu < MASK_WORDS * 64 && mask[cpu / 64] >> (cpu % 64) & 1 == 1
}

fn without(all: &Mask, some: &Mask) -> Mask {
    std::array::from_fn(|word| all[word] & !some[word])
}

impl Berths {
    pub fn beside_this_thread() -> Berths {
        let mut allowed = [0u64; MASK_WORDS];
        let mut caches: Vec<Mask> = Vec::new();
        if sysraw::thread::sched_getaffinity(0, &mut allowed).is_ok() {
            for cpu in (0..MASK_WORDS * 64).filter(|cpu| holds(&allowed, *cpu)) {
                if !caches.iter().any(|cache| holds(cache, cpu)) {
                    let path = format!("/sys/devices/system/cpu/cpu{cpu}/cache/index3/shared_cpu_list");
                    caches.extend(std::fs::read_to_string(path).ok().map(|text| listed(&text)));
                }
            }
        }
        caches.retain(|cache| without(&allowed, cache).iter().any(|word| *word != 0));
        Berths { caches, allowed, block_thread: sysraw::thread::gettid(), taken: AtomicUsize::new(NOWHERE) }
    }

    pub fn look(&self) {
        if self.caches.is_empty() {
            return;
        }
        let Ok(stat) = std::fs::read_to_string(format!("/proc/self/task/{}/stat", self.block_thread)) else { return };
        let after = stat.rsplit_once(')').map_or("", |(_, after)| after);
        let Some(cpu) = after.split_whitespace().nth(PROCESSOR_AFTER_NAME).and_then(|cpu| cpu.parse::<usize>().ok()) else { return };
        if let Some(cache) = self.caches.iter().position(|cache| holds(cache, cpu)) {
            self.taken.store(cache, Ordering::Relaxed);
        }
    }
}

pub struct Berth {
    away_from: usize,
}

impl Berth {
    pub fn new() -> Berth {
        Berth { away_from: NOWHERE }
    }

    pub fn shift(&mut self, berths: &Berths) {
        let taken = berths.taken.load(Ordering::Relaxed);
        if taken != self.away_from {
            self.away_from = taken;
            let _ = sysraw::thread::sched_setaffinity(0, &without(&berths.allowed, &berths.caches[taken]));
        }
    }
}
