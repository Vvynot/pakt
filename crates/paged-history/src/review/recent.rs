//! Bounded state for associations, independent of the number of flows already
//! displayed. Old endpoints do not monopolize a slot for the whole recording.
use std::collections::BTreeMap;

pub(super) struct Recent<K, V, const N: usize> {
    clock: u64,
    slots: BTreeMap<K, (u64, V)>,
    order: BTreeMap<u64, K>,
}
impl<K, V, const N: usize> Default for Recent<K, V, N> {
    fn default() -> Self {
        Self {
            clock: 0,
            slots: BTreeMap::new(),
            order: BTreeMap::new(),
        }
    }
}
impl<K: Ord + Clone, V, const N: usize> Recent<K, V, N> {
    pub fn take(&mut self, k: &K) -> Option<V> {
        self.slots.remove(k).map(|(t, v)| {
            self.order.remove(&t);
            v
        })
    }
    pub fn put(&mut self, k: K, v: V) -> Option<V> {
        self.take(&k);
        let lost = if self.slots.len() >= N {
            self.order
                .pop_first()
                .and_then(|(_, k)| self.slots.remove(&k))
                .map(|(_, v)| v)
        } else {
            None
        };
        self.clock += 1;
        self.order.insert(self.clock, k.clone());
        self.slots.insert(k, (self.clock, v));
        lost
    }
}

#[derive(Clone, Copy)]
pub(super) struct Stamp {
    pub frame: u64,
    pub ns: i128,
}
const WINDOW: i128 = 30_000_000_000;
struct Observation {
    last: i128,
    request: Option<Stamp>,
}
/// Keep a consumed identity long enough to reject both retransmissions and
/// duplicate replies. A filtered-out frame has ID zero. It can contradict a
/// match, never supply a clickable ID or disclose its contents.
pub(super) struct Exchanges<K, const N: usize> {
    seen: Recent<K, Observation, N>,
    overflow_until: Option<i128>,
}
impl<K, const N: usize> Default for Exchanges<K, N> {
    fn default() -> Self {
        Self {
            seen: Recent::default(),
            overflow_until: None,
        }
    }
}
impl<K: Ord + Clone, const N: usize> Exchanges<K, N> {
    pub fn observe(
        &mut self,
        key: K,
        now: Stamp,
        reply: bool,
        limited: &mut u64,
    ) -> (Vec<u64>, Option<u64>) {
        let previous = self
            .seen
            .take(&key)
            .filter(|p| now.ns.saturating_sub(p.last) <= WINDOW);
        let request = if !reply && previous.is_none() {
            Some(now)
        } else {
            None
        };
        let last = previous.as_ref().map_or(now.ns, |p| now.ns.max(p.last));
        if let Some(lost) = self.seen.put(key, Observation { last, request }) {
            if now.ns.saturating_sub(lost.last) <= WINDOW {
                *limited += 1;
                self.overflow_until = self
                    .overflow_until
                    .max(Some(lost.last.saturating_add(WINDOW)));
            }
        }
        if reply && now.frame != 0 && self.overflow_until.is_none_or(|t| t < now.ns) {
            if let Some(start) = previous
                .and_then(|p| p.request)
                .filter(|p| p.frame > 0 && p.frame < now.frame)
            {
                if let Some(dt) = now
                    .ns
                    .checked_sub(start.ns)
                    .filter(|dt| (0..=WINDOW).contains(dt))
                {
                    return (vec![start.frame, now.frame], Some(dt as u64));
                }
            }
        }
        (vec![now.frame], None)
    }
}

#[test]
fn duplicates_hidden_candidates_and_overflow_are_conservative() {
    let mut e = Exchanges::<u8, 2>::default();
    let mut n = 0;
    for (frame, key, reply, paired) in [
        (1, 1, false, false),
        (2, 1, true, true),
        (3, 1, false, false),
        (4, 1, true, false),
        (0, 2, false, false),
        (6, 2, true, false),
        (7, 3, false, false),
        (8, 3, true, false),
    ] {
        let (_, dt) = e.observe(
            key,
            Stamp {
                frame,
                ns: frame.into(),
            },
            reply,
            &mut n,
        );
        assert_eq!(dt.is_some(), paired)
    }
    assert!(n > 0);
    e.observe(
        4,
        Stamp {
            frame: 9,
            ns: 2 * WINDOW,
        },
        false,
        &mut n,
    );
    assert_eq!(
        e.observe(
            4,
            Stamp {
                frame: 10,
                ns: 2 * WINDOW + 1
            },
            true,
            &mut n
        )
        .0,
        [9, 10]
    );
}
