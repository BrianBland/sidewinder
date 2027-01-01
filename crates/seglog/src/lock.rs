#[cfg(feature = "rattle")]
use std::lang::rust::native::sync::{Mutex, MutexGuard};

#[cfg(not(feature = "rattle"))]
use std::sync::{Mutex, MutexGuard};

pub struct Lock<T> {
    inner: Mutex<T>,
}

pub type Held<'a, T> = MutexGuard<'a, T>;

impl<T> Lock<T> {
    pub fn new(value: T) -> Lock<T> {
        Lock { inner: Mutex::new(value) }
    }

    #[cfg(feature = "rattle")]
    pub fn hold(&self) -> MutexGuard<'_, T> {
        self.inner.lock()
    }

    #[cfg(not(feature = "rattle"))]
    pub fn hold(&self) -> MutexGuard<'_, T> {
        match self.inner.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}
