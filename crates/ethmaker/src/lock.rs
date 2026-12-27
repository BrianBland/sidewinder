#[cfg(feature = "rattle")]
use std::lang::rust::native::sync::{Mutex, MutexGuard};

#[cfg(not(feature = "rattle"))]
use std::sync::{Mutex, MutexGuard};

pub(crate) struct Lock<T> {
    inner: Mutex<T>,
}

impl<T> Lock<T> {
    pub(crate) fn new(value: T) -> Lock<T> {
        Lock { inner: Mutex::new(value) }
    }

    #[cfg(feature = "rattle")]
    pub(crate) fn hold(&self) -> MutexGuard<'_, T> {
        self.inner.lock()
    }

    #[cfg(not(feature = "rattle"))]
    pub(crate) fn hold(&self) -> MutexGuard<'_, T> {
        match self.inner.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}
