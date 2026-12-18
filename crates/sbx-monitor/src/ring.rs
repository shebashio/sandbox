//! A numbered ring of the most recent events.

use std::collections::VecDeque;

#[derive(Debug)]
pub struct Ring<T> {
    items: VecDeque<(u64, T)>,
    capacity: usize,
    next_seq: u64,
}

impl<T: Clone> Ring<T> {
    pub fn new(capacity: usize) -> Self {
        Self {
            items: VecDeque::with_capacity(capacity.min(1024)),
            capacity: capacity.max(1),
            next_seq: 1,
        }
    }

    /// Adds `item`, dropping the oldest when full. Returns its number:
    /// 1, 2, 3, ...
    pub fn push(&mut self, item: T) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        if self.items.len() == self.capacity {
            self.items.pop_front();
        }
        self.items.push_back((seq, item));
        seq
    }

    /// The items after `after`, and how many after it are no longer held.
    pub fn since(&self, after: u64) -> (u64, Vec<(u64, T)>) {
        let first = self.items.front().map_or(self.next_seq, |(s, _)| *s);
        let lost = first.saturating_sub(after.saturating_add(1));
        let items = self
            .items
            .iter()
            .filter(|(s, _)| *s > after)
            .cloned()
            .collect();
        (lost, items)
    }

    /// The number the next item will get.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_from_one_and_replays_after_a_seq() {
        let mut r = Ring::new(4);
        for c in ['a', 'b', 'c'] {
            r.push(c);
        }
        assert_eq!(r.since(0), (0, vec![(1, 'a'), (2, 'b'), (3, 'c')]));
        assert_eq!(r.since(2), (0, vec![(3, 'c')]));
        assert_eq!(r.since(3), (0, vec![]));
        // Ahead of what exists (another boot's seq): nothing, nothing lost.
        assert_eq!(r.since(10), (0, vec![]));
    }

    #[test]
    fn overflow_reports_what_fell_off() {
        let mut r = Ring::new(2);
        for c in ['a', 'b', 'c', 'd', 'e'] {
            r.push(c);
        }
        assert_eq!(r.since(0), (3, vec![(4, 'd'), (5, 'e')]));
        assert_eq!(r.since(2), (1, vec![(4, 'd'), (5, 'e')]));
        assert_eq!(r.since(3), (0, vec![(4, 'd'), (5, 'e')]));
        assert_eq!(r.next_seq(), 6);
    }
}
