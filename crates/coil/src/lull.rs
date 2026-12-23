use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

const LOOK_AGAIN: Duration = Duration::from_millis(2);

pub struct Lull {
    readers: AtomicU32,
    lock: Mutex<()>,
    bell: Condvar,
}

pub struct Reading {
    lull: Arc<Lull>,
}

impl Lull {
    pub fn new() -> Arc<Lull> {
        Arc::new(Lull { readers: AtomicU32::new(0), lock: Mutex::new(()), bell: Condvar::new() })
    }

    pub fn read(self: &Arc<Lull>) -> Reading {
        self.readers.fetch_add(1, Ordering::AcqRel);
        Reading { lull: Arc::clone(self) }
    }

    pub fn open(&self, hurry: &AtomicBool) -> bool {
        self.readers.load(Ordering::Acquire) == 0 || hurry.load(Ordering::Acquire)
    }

    pub fn wait_either(&self, hurry: &AtomicBool, pressed: &AtomicBool) {
        while !pressed.load(Ordering::Acquire) && !self.open(hurry) {
            let guard = match self.lock.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            if !pressed.load(Ordering::Acquire) && !self.open(hurry) {
                drop(match self.bell.wait_timeout(guard, LOOK_AGAIN) {
                    Ok((guard, _)) => guard,
                    Err(poisoned) => poisoned.into_inner().0,
                });
            }
        }
    }

    pub fn wait(&self, hurry: &AtomicBool) {
        if self.open(hurry) {
            return;
        }
        let mut guard = match self.lock.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        while !self.open(hurry) {
            guard = match self.bell.wait_timeout(guard, LOOK_AGAIN) {
                Ok((guard, _)) => guard,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        let guard = self.lull.lock.lock();
        self.lull.readers.fetch_sub(1, Ordering::AcqRel);
        drop(guard);
        self.lull.bell.notify_all();
    }
}
