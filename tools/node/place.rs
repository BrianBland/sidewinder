use std::sync::OnceLock;

use sysraw::thread::{sched_getaffinity, sched_setaffinity};

type Cpus = [u64; 16];

const TEAM: [&str; 4] = ["crew", "rootd", "iou-sqp", "gossip"];
const TEAM_CORES: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq)]
struct Places {
    all: Cpus,
    team: Cpus,
}

static PLACES: OnceLock<Places> = OnceLock::new();

fn listed(text: &str) -> Option<Cpus> {
    let mut cpus = [0; 16];
    for part in text.trim().split(',') {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        for cpu in first.parse::<usize>().ok()?..=last.parse::<usize>().ok()? {
            *cpus.get_mut(cpu / 64)? |= 1 << (cpu % 64);
        }
    }
    Some(cpus)
}

fn is_within(part: &Cpus, whole: &Cpus) -> bool {
    part.iter().zip(whole).all(|(part, whole)| part & !whole == 0)
}

fn places(all: Cpus, caches: &[Cpus], cores: &[Cpus]) -> Option<Places> {
    let holds = |cache: &Cpus| cores.iter().filter(|core| is_within(core, cache)).count();
    let team = *caches.iter().find(|cache| **cache != all && is_within(cache, &all) && holds(cache) >= TEAM_CORES)?;
    Some(Places { all, team })
}

fn found() -> Option<Places> {
    let mut all = [0; 16];
    sched_getaffinity(0, &mut all).ok()?;
    let lists = |file: &str| {
        let mut lists: Vec<Cpus> = Vec::new();
        for cpu in 0..all.len() * 64 {
            let Ok(text) = std::fs::read_to_string(format!("/sys/devices/system/cpu/cpu{}/{}", cpu, file)) else { continue };
            lists.extend(listed(&text).filter(|list| !lists.contains(list)));
        }
        lists
    };
    places(all, &lists("cache/index3/shared_cpu_list"), &lists("topology/thread_siblings_list"))
}

fn each_thread(mut visit: impl FnMut(i32, &str)) {
    for task in std::fs::read_dir("/proc/self/task").into_iter().flatten().flatten() {
        let tid = task.file_name().to_str().and_then(|name| name.parse().ok());
        if let (Some(tid), Ok(name)) = (tid, std::fs::read_to_string(task.path().join("comm"))) {
            visit(tid, name.trim());
        }
    }
}

pub fn take() {
    if let Some(places) = found() {
        let _ = PLACES.set(places);
    }
}

pub fn gather(at_the_tip: bool) {
    let Some(places) = PLACES.get() else { return };
    let main = sys::thread::getpid();
    let cpus = if at_the_tip { &places.team } else { &places.all };
    each_thread(|tid, name| {
        if tid == main || TEAM.iter().any(|known| name.starts_with(known)) {
            let _ = sched_setaffinity(tid, cpus);
        }
    });
}

pub fn aside() {
    if let Some(places) = PLACES.get() {
        let _ = sched_setaffinity(0, &places.all);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lists(texts: &[impl AsRef<str>]) -> Vec<Cpus> {
        texts.iter().map(|text| listed(text.as_ref()).expect("a list of processors")).collect()
    }

    #[test]
    fn the_team_gets_the_first_cache_that_has_enough_cores_to_itself() {
        let all = lists(&["0-3,8-23"])[0];
        let cores = lists(&(0..24).map(|core| core.to_string()).collect::<Vec<_>>());
        let found = places(all, &lists(&["0-3", "4-7", "8-15", "16-23"]), &cores).expect("two caches are large enough");
        assert_eq!(found, Places { all, team: lists(&["8-15"])[0] });
    }

    #[test]
    fn nothing_is_moved_with_one_cache_or_when_the_processors_were_restricted() {
        let caches = lists(&["0-7,16-23", "8-15,24-31"]);
        let cores = lists(&(0..16).map(|core| format!("{},{}", core, core + 16)).collect::<Vec<_>>());
        let all = lists(&["0-31"])[0];
        assert!(places(all, &caches, &cores).is_some());
        assert!(places(caches[0], &caches, &cores).is_none());
        assert!(places(lists(&["4-27"])[0], &caches, &cores).is_none());
        assert!(listed("0-").is_none() && listed("").is_none() && listed("2000").is_none());
    }
}
