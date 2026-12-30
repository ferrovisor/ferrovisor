//! Slot table with generation counters: stale handles to a destroyed object (whose slot may
//! have been reused) never resolve.

use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Handle {
    pub index: u32,
    pub gen: u32,
}

pub struct GenTable<T> {
    slots: Vec<(u32, Option<T>)>,
}

impl<T> Default for GenTable<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> GenTable<T> {
    pub const fn new() -> Self {
        GenTable { slots: Vec::new() }
    }

    pub fn insert(&mut self, v: T) -> Handle {
        if let Some(i) = self.slots.iter().position(|s| s.1.is_none()) {
            self.slots[i].0 = self.slots[i].0.wrapping_add(1);
            self.slots[i].1 = Some(v);
            return Handle {
                index: i as u32,
                gen: self.slots[i].0,
            };
        }
        self.slots.push((1, Some(v)));
        Handle {
            index: self.slots.len() as u32 - 1,
            gen: 1,
        }
    }

    pub fn get(&self, h: Handle) -> Option<&T> {
        match self.slots.get(h.index as usize) {
            Some((g, Some(v))) if *g == h.gen => Some(v),
            _ => None,
        }
    }

    pub fn remove(&mut self, h: Handle) -> Option<T> {
        match self.slots.get_mut(h.index as usize) {
            Some((g, v)) if *g == h.gen => v.take(),
            _ => None,
        }
    }

    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.1.is_some()).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn iter(&self) -> impl Iterator<Item = (Handle, &T)> {
        self.slots.iter().enumerate().filter_map(|(i, (g, v))| {
            v.as_ref().map(|v| {
                (
                    Handle {
                        index: i as u32,
                        gen: *g,
                    },
                    v,
                )
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_handles_do_not_resolve() {
        let mut t = GenTable::new();
        let a = t.insert("a");
        assert_eq!(t.get(a), Some(&"a"));
        assert_eq!(t.remove(a), Some("a"));
        assert_eq!(t.get(a), None);
        let b = t.insert("b"); // reuses the slot with a new generation
        assert_eq!(b.index, a.index);
        assert_ne!(b.gen, a.gen);
        assert_eq!(t.get(a), None);
        assert_eq!(t.remove(a), None);
        assert_eq!(t.get(b), Some(&"b"));
        assert_eq!(t.len(), 1);
        assert_eq!(t.iter().count(), 1);
    }
}
