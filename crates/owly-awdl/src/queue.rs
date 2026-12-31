//! A queue of packets for several peers that knows how many wait for each.

use alloc::collections::{BTreeMap, VecDeque};

use crate::MacAddr;

/// Something that goes to a peer.
pub(crate) trait Addressed {
    fn to(&self) -> MacAddr;
}

pub(crate) struct Queue<T> {
    items: VecDeque<T>,
    /// Without the peers that nothing waits for.
    counts: BTreeMap<MacAddr, usize>,
}

impl<T> Default for Queue<T> {
    fn default() -> Queue<T> {
        Queue {
            items: VecDeque::new(),
            counts: BTreeMap::new(),
        }
    }
}

impl<T: Addressed> Queue<T> {
    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn push_back(&mut self, item: T) {
        *self.counts.entry(item.to()).or_default() += 1;
        self.items.push_back(item);
    }

    /// Empties the queue, the oldest first.
    pub fn take(&mut self) -> VecDeque<T> {
        self.counts.clear();
        core::mem::take(&mut self.items)
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&T) -> bool) {
        let counts = &mut self.counts;
        self.items.retain(|item| {
            let kept = keep(item);
            if !kept {
                forget(counts, item.to());
            }
            kept
        });
    }

    /// Drops the newest for `to`. False when there's none.
    pub fn drop_newest(&mut self, to: MacAddr) -> bool {
        if !self.counts.contains_key(&to) {
            return false;
        }
        let newest = self.items.iter().rposition(|item| item.to() == to);
        if let Some(at) = newest {
            self.items.remove(at);
            forget(&mut self.counts, to);
        }
        newest.is_some()
    }

    /// How many wait for `to`.
    pub fn count(&self, to: MacAddr) -> usize {
        self.counts.get(&to).copied().unwrap_or(0)
    }

    /// The peers that something waits for.
    pub fn peers(&self) -> impl Iterator<Item = MacAddr> {
        self.counts.keys().copied()
    }

    /// The peer that the most wait for here and in `other`, and how many.
    pub fn longest<U: Addressed>(&self, other: &Queue<U>) -> Option<(MacAddr, usize)> {
        self.peers()
            .chain(other.peers())
            .map(|to| (to, self.count(to) + other.count(to)))
            .max_by_key(|(_, n)| *n)
    }
}

fn forget(counts: &mut BTreeMap<MacAddr, usize>, to: MacAddr) {
    if let Some(n) = counts.get_mut(&to) {
        *n -= 1;
        if *n == 0 {
            counts.remove(&to);
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    const A: MacAddr = MacAddr([2, 0, 0, 0, 0, 1]);
    const B: MacAddr = MacAddr([2, 0, 0, 0, 0, 2]);

    impl Addressed for (MacAddr, u8) {
        fn to(&self) -> MacAddr {
            self.0
        }
    }

    fn check(q: &Queue<(MacAddr, u8)>, left: &[(MacAddr, u8)]) {
        assert_eq!(q.items.iter().copied().collect::<Vec<_>>(), left);
        assert_eq!(q.len(), left.len());
        for to in [A, B] {
            let n = left.iter().filter(|i| i.0 == to).count();
            assert_eq!(q.count(to), n);
            assert_eq!(q.peers().any(|p| p == to), n > 0);
        }
    }

    #[test]
    fn the_counts_follow_the_queue() {
        let mut q = Queue::default();
        for item in [(A, 0), (B, 1), (A, 2), (A, 3), (B, 4)] {
            q.push_back(item);
        }
        assert!(q.drop_newest(A));
        check(&q, &[(A, 0), (B, 1), (A, 2), (B, 4)]);
        q.retain(|i| i.1 != 1 && i.1 != 4);
        check(&q, &[(A, 0), (A, 2)]);
        assert!(!q.drop_newest(B));
        assert_eq!(q.take(), [(A, 0), (A, 2)]);
        check(&q, &[]);
    }

    #[test]
    fn the_longest_is_over_both_queues() {
        let (mut q, mut other) = (Queue::default(), Queue::default());
        assert_eq!(q.longest(&other), None);
        for item in [(A, 0), (A, 1), (B, 2)] {
            q.push_back(item);
        }
        assert_eq!(q.longest(&other), Some((A, 2)));
        other.push_back((B, 3));
        other.push_back((B, 4));
        assert_eq!(q.longest(&other), Some((B, 3)));
        assert_eq!(
            other.longest(&Queue::<(MacAddr, u8)>::default()),
            Some((B, 2))
        );
    }
}
