//! Thread-safe concurrent `Set<T>` aligned with TarsGo (`tars/util/set/set.go`).

use std::collections::HashSet;
use std::fmt;
use std::hash::Hash;
use parking_lot::RwLock;

/// A thread-safe concurrent set backed by `RwLock<HashSet<T>>`.
pub struct Set<T> {
    inner: RwLock<HashSet<T>>,
}

impl<T: Eq + Hash> Default for Set<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Eq + Hash + Clone> Clone for Set<T> {
    fn clone(&self) -> Self {
        let copy = self.inner.read().clone();
        Self {
            inner: RwLock::new(copy),
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for Set<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.inner.read().iter()).finish()
    }
}

impl<T: Eq + Hash> Set<T> {
    /// Create a new empty `Set`.
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(HashSet::new()),
        }
    }

    /// Create a new `Set` initialized with items from an iterator.
    pub fn with_items<I: IntoIterator<Item = T>>(iter: I) -> Self {
        Self {
            inner: RwLock::new(iter.into_iter().collect()),
        }
    }

    /// Add an element to the set.
    ///
    /// Returns `true` if the element was newly inserted, or `false` if it was already present.
    pub fn add(&self, elem: T) -> bool {
        self.inner.write().insert(elem)
    }

    /// Remove an element from the set.
    ///
    /// Returns `true` if the element was present and removed.
    pub fn remove(&self, elem: &T) -> bool {
        self.inner.write().remove(elem)
    }

    /// Remove all elements from the set.
    pub fn clear(&self) {
        self.inner.write().clear();
    }

    /// Return `true` if the set contains the given element.
    pub fn has(&self, elem: &T) -> bool {
        self.inner.read().contains(elem)
    }

    /// Alias for `has`.
    pub fn contains(&self, elem: &T) -> bool {
        self.has(elem)
    }

    /// Return the number of elements currently in the set.
    pub fn len(&self) -> usize {
        self.inner.read().len()
    }

    /// Return `true` if the set contains no elements.
    pub fn is_empty(&self) -> bool {
        self.inner.read().is_empty()
    }

    /// Snapshot all elements into a `Vec<T>`.
    pub fn slice(&self) -> Vec<T>
    where
        T: Clone,
    {
        self.inner.read().iter().cloned().collect()
    }
}

impl<T: Eq + Hash> FromIterator<T> for Set<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        Self::with_items(iter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn test_set_basic_operations() {
        let s = Set::with_items(["key".to_string()]);
        assert_eq!(s.len(), 1);
        assert_eq!(s.slice().len(), 1);
        assert!(s.has(&"key".to_string()));

        // Duplicate add should not increase len
        assert!(!s.add("key".to_string()));
        assert_eq!(s.len(), 1);

        // New add increases len
        assert!(s.add("key2".to_string()));
        assert_eq!(s.len(), 2);

        // Remove existing & non-existing
        assert!(s.remove(&"key2".to_string()));
        assert!(!s.remove(&"nonexistent".to_string()));
        assert_eq!(s.len(), 1);

        assert!(s.has(&"key".to_string()));
        assert!(!s.has(&"key2333".to_string()));

        s.clear();
        assert_eq!(s.len(), 0);
        assert!(s.is_empty());
        assert!(s.slice().is_empty());
    }

    #[test]
    fn test_set_concurrent_access() {
        let set = Arc::new(Set::new());
        let mut handles = Vec::new();
        for t in 0..4 {
            let s = Arc::clone(&set);
            handles.push(thread::spawn(move || {
                for i in 0..100 {
                    s.add(t * 100 + i);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(set.len(), 400);
        for i in 0..400 {
            assert!(set.has(&i));
        }
    }
}
