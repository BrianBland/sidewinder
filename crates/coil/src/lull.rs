use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

const LOOK_AGAIN: Duration = Duration::from_micros(250);

pub struct Lull {
    readers: AtomicU32,
}

pub struct Reading {
    lull: Arc<Lull>,
}

impl Lull {
    pub fn new() -> Arc<Lull> {
        Arc::new(Lull { readers: AtomicU32::new(0) })
    }

    pub fn read(self: &Arc<Lull>) -> Reading {
        self.readers.fetch_add(1, Ordering::AcqRel);
        Reading { lull: Arc::clone(self) }
    }

    pub fn open(&self, hurry: &AtomicBool) -> bool {
        self.readers.load(Ordering::Acquire) == 0 || hurry.load(Ordering::Acquire)
    }

    pub fn wait_unless(&self, hurry: &AtomicBool, pressed: &[&AtomicBool]) {
        while !self.open(hurry) && !pressed.iter().any(|flag| flag.load(Ordering::Acquire)) {
            std::thread::sleep(LOOK_AGAIN);
        }
    }

    pub fn wait(&self, hurry: &AtomicBool) {
        self.wait_unless(hurry, &[]);
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        self.lull.readers.fetch_sub(1, Ordering::AcqRel);
    }
}
