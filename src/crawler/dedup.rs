use std::collections::HashSet;

/// A bounded insertion-only set used for deduplication keys.
#[derive(Debug, Clone)]
pub struct DedupSet {
    seen: HashSet<String>,
    capacity: usize,
}

impl DedupSet {
    pub fn new(capacity: usize) -> Self {
        Self {
            seen: HashSet::new(),
            capacity,
        }
    }

    /// Returns true when the key was new and has been inserted.
    pub fn insert(&mut self, key: impl Into<String>) -> bool {
        if self.seen.len() >= self.capacity {
            return false;
        }
        self.seen.insert(key.into())
    }

    pub fn contains(&self, key: &str) -> bool {
        self.seen.contains(key)
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    pub fn is_full(&self) -> bool {
        self.seen.len() >= self.capacity
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_memory() {
        let mut set = DedupSet::new(2);
        assert!(set.insert("a"));
        assert!(set.insert("b"));
        assert!(!set.insert("c"));
        assert!(set.is_full());
    }
}
