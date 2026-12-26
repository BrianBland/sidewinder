use crate::Keyed;

#[cfg(feature = "rattle")]
pub use std::lang::rust::native::{BTreeMap, BTreeSet, Eq, Hash, Ord, PartialEq, PartialOrd};

#[cfg(not(feature = "rattle"))]
pub use std::cmp::{Eq, Ord, PartialEq, PartialOrd};
#[cfg(not(feature = "rattle"))]
pub use std::collections::{BTreeMap, BTreeSet};
#[cfg(not(feature = "rattle"))]
pub use std::hash::Hash;

#[cfg(feature = "rattle")]
pub type HashMap<K, V> = std::lang::rust::native::HashMap<K, V, Keyed>;
#[cfg(feature = "rattle")]
pub type HashSet<K> = std::lang::rust::native::HashSet<K, Keyed>;

#[cfg(not(feature = "rattle"))]
pub type HashMap<K, V> = std::collections::HashMap<K, V, Keyed>;
#[cfg(not(feature = "rattle"))]
pub type HashSet<K> = std::collections::HashSet<K, Keyed>;

#[cfg(feature = "rattle")]
impl<K: Hash + Eq, V> crate::Shelf<K, V> for HashMap<K, V> {
    #[inline]
    fn bare() -> HashMap<K, V> {
        HashMap::default()
    }

    #[inline]
    fn has(&self, key: &K) -> bool {
        self.contains_key(key)
    }

    #[inline]
    fn find(&self, key: &K) -> Option<&V> {
        self.get(key)
    }

    #[inline]
    fn find_mut(&mut self, key: &K) -> Option<&mut V> {
        self.get_mut(key)
    }

    #[inline]
    fn put(&mut self, key: K, value: V) {
        self.insert(key, value);
    }

    #[inline]
    fn take_out(&mut self, key: &K) -> Option<V> {
        self.remove(key)
    }

    #[inline]
    fn count(&self) -> usize {
        self.len()
    }
}
