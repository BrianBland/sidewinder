use crate::io::locked;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

pub struct Bell {
    rung: Mutex<bool>,
    changed: Condvar,
}

impl Bell {
    pub fn rest(&self, most: Duration) -> bool {
        *locked(self.changed.wait_timeout_while(locked(self.rung.lock()), most, |rung| !*rung)).0
    }
}

pub struct Helper {
    bell: Arc<Bell>,
    thread: Option<JoinHandle<()>>,
}

impl Helper {
    pub fn start(name: &str, work: impl FnOnce(&Bell) + Send + 'static) -> Option<Helper> {
        let bell = Arc::new(Bell { rung: Mutex::new(false), changed: Condvar::new() });
        let theirs = Arc::clone(&bell);
        let thread = std::thread::Builder::new().name(name.to_string()).spawn(move || work(&theirs)).ok()?;
        Some(Helper { bell, thread: Some(thread) })
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        *locked(self.bell.rung.lock()) = true;
        self.bell.changed.notify_all();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
