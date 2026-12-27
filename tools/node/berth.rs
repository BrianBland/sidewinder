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
            if let Some(word) = mask.get_mut(cpu / 64) {
                *word |= 1 << (cpu % 64);
            }
        }
    }
    mask
}

fn holds(mask: &Mask, cpu: usize) -> bool {
    mask.get(cpu / 64).is_some_and(|word| word >> (cpu % 64) & 1 == 1)
}

fn without(all: &Mask, some: &Mask) -> Mask {
    let mut left = *all;
    left.iter_mut().zip(some).for_each(|(left, taken)| *left &= !*taken);
    left
}

fn count(mask: &Mask) -> usize {
    mask.iter().map(|word| word.count_ones() as usize).sum()
}

fn caches_of_this_thread() -> (Mask, Vec<Mask>) {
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
    (allowed, caches)
}

fn halves(allowed: &Mask, caches: &[Mask], threads: usize) -> Option<(Mask, Mask)> {
    let near = caches.iter().map(|cache| without(allowed, &without(allowed, cache))).filter(|near| count(near) >= threads).max_by_key(count)?;
    let far = without(allowed, &near);
    (2 * count(&far) >= threads).then_some((near, far))
}

fn each_thread(mut visit: impl FnMut(i32, &str)) {
    for entry in std::fs::read_dir("/proc/self/task").into_iter().flatten().flatten() {
        let Some(tid) = entry.file_name().to_str().and_then(|tid| tid.parse::<i32>().ok()) else { continue };
        let name = std::fs::read_to_string(entry.path().join("comm")).unwrap_or_default();
        if !name.starts_with("rpc") {
            visit(tid, &name);
        }
    }
}

pub struct Far(Mask);

impl Far {
    pub fn go(&self) {
        let _ = sysraw::thread::sched_setaffinity(0, &self.0);
    }
}

pub struct Quarters {
    allowed: Mask,
    far: Mask,
}

impl Quarters {
    pub fn taken(crew: usize) -> Option<Quarters> {
        let (allowed, caches) = caches_of_this_thread();
        let (near, far) = halves(&allowed, &caches, crew + 1)?;
        let this = sysraw::thread::gettid();
        each_thread(|tid, name| {
            let _ = sysraw::thread::sched_setaffinity(tid, if tid == this || name.starts_with("crew") { &near } else { &far });
        });
        Some(Quarters { allowed, far })
    }

    pub fn far(&self) -> Far {
        Far(self.far)
    }
}

impl Drop for Quarters {
    fn drop(&mut self) {
        each_thread(|tid, _| {
            let _ = sysraw::thread::sched_setaffinity(tid, &self.allowed);
        });
    }
}

impl Berths {
    pub fn beside_this_thread() -> Berths {
        let (allowed, caches) = caches_of_this_thread();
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
            let _ = sysraw::thread::sched_setaffinity(0, &berths.caches.get(taken).map_or(berths.allowed, |cache| without(&berths.allowed, cache)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_crew_gets_the_cache_with_room_for_it_and_the_others_the_rest() {
        let caches = ["0-7,16-23", "8-15,24-31"].map(listed);
        let (near, far) = halves(&listed("0-31"), &caches, 9).unwrap();
        assert!(caches.contains(&near) && caches.contains(&far) && near != far);
        let (near, far) = halves(&listed("0-2,8-31"), &caches, 9).unwrap();
        assert_eq!((near, far), (caches[1], listed("0-2,16-23")));
        assert!(halves(&listed("0-3,8-15"), &caches, 9).is_none());
        assert!(halves(&listed("0-2,8-15,24-31"), &caches, 9).is_none());
        assert!(halves(&listed("0-15"), &[], 9).is_none());
    }

    #[test]
    fn quarters_move_the_threads_and_give_the_processors_back() {
        let place = || {
            let mut mask = [0u64; MASK_WORDS];
            sysraw::thread::sched_getaffinity(0, &mut mask).unwrap();
            mask
        };
        let before = place();
        let (moved, seen) = std::sync::mpsc::channel();
        let (ask, asked) = std::sync::mpsc::channel::<()>();
        let other = std::thread::Builder::new().name("other".to_string()).spawn(move || {
            for _ in asked {
                moved.send(place()).unwrap();
            }
        });
        let there = || {
            ask.send(()).unwrap();
            seen.recv().unwrap()
        };
        if let Some(quarters) = Quarters::taken(1) {
            assert_eq!(there(), quarters.far);
            assert_eq!(without(&before, &quarters.far), place());
            drop(quarters);
        }
        assert_eq!((place(), there()), (before, before));
        drop(ask);
        other.unwrap().join().unwrap();
    }
}
