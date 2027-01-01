use crate::rest::{Bell, Helper};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub const WINDOW: u64 = 256 << 20;
const SPELLS: u64 = 200;

pub trait Maps: Send + 'static {
    fn load(&self, file: i32) -> bool;
    fn size(&self, file: i32) -> u64;
    fn count(&self, file: i32, at: u64, length: u64) -> u64;
}

pub struct Kernel;

impl Maps for Kernel {
    fn load(&self, file: i32) -> bool {
        sysraw::file::load_extents(file).is_ok()
    }

    fn size(&self, file: i32) -> u64 {
        sysraw::file::size(file).unwrap_or(0)
    }

    fn count(&self, file: i32, at: u64, length: u64) -> u64 {
        sysraw::file::count_extents(file, at, length).unwrap_or(0)
    }
}

pub struct Extents {
    held: Arc<AtomicU64>,
    _helper: Helper,
}

fn hold<M: Maps>(maps: &M, mut files: Vec<i32>, round: Duration, total: &AtomicU64, bell: &Bell) {
    files.retain(|file| maps.load(*file));
    while !files.is_empty() {
        let windows: Vec<(i32, u64)> = files.iter().flat_map(|file| (0..maps.size(*file).div_ceil(WINDOW)).map(|index| (*file, index * WINDOW))).collect();
        let share = (windows.len() as u64).div_ceil(SPELLS).max(1);
        let pause = round / (windows.len() as u64 / share + 1) as u32;
        let mut held = 0u64;
        for spell in windows.chunks(share as usize) {
            if bell.rest(pause) {
                return;
            }
            held += spell.iter().map(|(file, at)| maps.count(*file, *at, WINDOW)).sum::<u64>();
        }
        total.store(held, Ordering::Relaxed);
        if windows.is_empty() && bell.rest(round) {
            return;
        }
    }
}

impl Extents {
    pub fn start<M: Maps>(maps: M, files: Vec<i32>, round: Duration) -> Option<Extents> {
        let held = Arc::new(AtomicU64::new(0));
        let theirs = Arc::clone(&held);
        let helper = Helper::start("extents", move |bell| hold(&maps, files, round, &theirs, bell))?;
        Some(Extents { held, _helper: helper })
    }

    pub fn held(&self) -> u64 {
        self.held.load(Ordering::Relaxed)
    }
}
