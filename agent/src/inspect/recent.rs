//! A small cache that drops what was used longest ago when it is full.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;

pub struct Recent<K, V> {
    entries: HashMap<K, (V, u64)>,
    capacity: usize,
    uses: u64,
}

impl<K: Hash + Eq + Clone, V> Recent<K, V> {
    pub fn new(capacity: usize) -> Self {
        Self { entries: HashMap::new(), capacity, uses: 0 }
    }

    pub fn get<Q: Hash + Eq + ?Sized>(&mut self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
    {
        self.uses += 1;
        let (value, used) = self.entries.get_mut(key)?;
        *used = self.uses;
        Some(value)
    }

    /// Returns whether the key is new.
    pub fn insert(&mut self, key: K, value: V) -> bool {
        self.uses += 1;
        // Looks at every entry, which is quick for the thousand or so kept here.
        if self.entries.len() >= self.capacity && !self.entries.contains_key(&key) {
            if let Some(oldest) = self.entries.iter().min_by_key(|(_, (_, used))| *used).map(|(k, _)| k.clone()) {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(key, (value, self.uses)).is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_one_used_longest_ago_is_dropped() {
        let mut cache = Recent::new(3);
        for site in ["a", "b", "c"] {
            assert!(cache.insert(site.to_string(), site.len()));
        }
        assert!(cache.get("a").is_some());
        assert!(!cache.insert("c".to_string(), 7), "already there, so nothing is dropped");
        assert!(cache.insert("d".to_string(), 1));
        assert!(cache.get("b").is_none());
        let kept = ["a", "c", "d"].map(|site| cache.get(site).copied());
        assert_eq!(kept, [Some(1), Some(7), Some(1)]);
        assert_eq!(cache.entries.len(), 3);
    }
}
