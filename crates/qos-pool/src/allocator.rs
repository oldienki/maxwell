use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::time::{Duration, Instant};

use crate::error::PoolError;
use crate::types::{ClassId, Qos, WanId};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum WanScope {
    Default,
    Explicit(Box<[WanId]>),
}

impl WanScope {
    pub(crate) fn from_opt(wans: Option<&[WanId]>) -> Self {
        match wans {
            None => Self::Default,
            Some(slice) => {
                let mut normalized: Vec<WanId> = slice.to_vec();
                normalized.sort();
                normalized.dedup();
                Self::Explicit(normalized.into_boxed_slice())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct BucketKey<K> {
    pub(crate) qos: Qos,
    pub(crate) wans: WanScope,
    pub(crate) client: Option<K>,
}

#[derive(Debug, Clone)]
pub(crate) struct SlotEntry<K> {
    pub(crate) key: BucketKey<K>,
    pub(crate) refcount: u32,
    pub(crate) idle_since: Option<Instant>,
    pub(crate) provisioned: bool,
}

#[derive(Debug, Clone)]
pub(crate) enum AllocOutcome<K> {
    ReusedExisting {
        class_id: ClassId,
        was_idle: bool,
        needs_provision: bool,
    },
    NewlyAllocated {
        class_id: ClassId,
        key: BucketKey<K>,
    },
    EvictedAndAllocated {
        class_id: ClassId,
        evicted_key: BucketKey<K>,
        key: BucketKey<K>,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct ExpiredBucket<K> {
    pub(crate) class_id: ClassId,
    pub(crate) key: BucketKey<K>,
}

#[derive(Debug)]
pub(crate) struct ClassAllocator<K> {
    min_class: u16,
    free_list: VecDeque<ClassId>,
    slots: Vec<Option<SlotEntry<K>>>,
    buckets: HashMap<BucketKey<K>, ClassId>,
}

impl<K> ClassAllocator<K>
where
    K: Eq + Hash + Clone,
{
    pub(crate) fn new(min_class: u16, max_class: u16) -> Self {
        debug_assert!(min_class >= 1 && min_class <= max_class && max_class <= ClassId::MAX);
        let cap = (max_class - min_class) as usize + 1;
        let mut free_list = VecDeque::with_capacity(cap);
        for raw in min_class..=max_class {
            if let Some(cid) = ClassId::new(raw) {
                free_list.push_back(cid);
            }
        }
        let mut slots = Vec::with_capacity(cap);
        slots.resize_with(cap, || None);
        Self {
            min_class,
            free_list,
            slots,
            buckets: HashMap::new(),
        }
    }

    fn slot_index(&self, id: ClassId) -> Option<usize> {
        id.get().checked_sub(self.min_class).map(usize::from)
    }

    fn id_from_index(&self, idx: usize) -> Option<ClassId> {
        let raw = self.min_class.checked_add(idx as u16)?;
        ClassId::new(raw)
    }

    pub(crate) fn allocate_or_reuse(
        &mut self,
        key: BucketKey<K>,
    ) -> Result<AllocOutcome<K>, PoolError> {
        if let Some(&class_id) = self.buckets.get(&key) {
            let idx = self
                .slot_index(class_id)
                .expect("bucket map class_id must be within configured range");
            let slot = self.slots[idx]
                .as_mut()
                .expect("bucket map entry must correspond to occupied slot");
            let was_idle = slot.refcount == 0;
            let needs_provision = !slot.provisioned;
            slot.refcount = slot.refcount.saturating_add(1);
            slot.idle_since = None;
            return Ok(AllocOutcome::ReusedExisting {
                class_id,
                was_idle,
                needs_provision,
            });
        }

        if let Some(class_id) = self.free_list.pop_front() {
            let idx = self
                .slot_index(class_id)
                .expect("free_list class_id must be within configured range");
            debug_assert!(self.slots[idx].is_none());
            self.slots[idx] = Some(SlotEntry {
                key: key.clone(),
                refcount: 1,
                idle_since: None,
                provisioned: false,
            });
            self.buckets.insert(key.clone(), class_id);
            return Ok(AllocOutcome::NewlyAllocated { class_id, key });
        }

        // Emergency eviction: find the oldest idle (`refcount == 0`) slot.
        let evict_idx = self
            .slots
            .iter()
            .enumerate()
            .filter_map(|(idx, slot)| {
                let entry = slot.as_ref()?;
                if entry.refcount == 0 {
                    Some((idx, entry.idle_since))
                } else {
                    None
                }
            })
            .min_by_key(|&(_, idle_since)| idle_since)
            .map(|(idx, _)| idx);

        let Some(idx) = evict_idx else {
            return Err(PoolError::Exhausted);
        };

        let class_id = self
            .id_from_index(idx)
            .expect("slot index must produce valid ClassId");
        let evicted = self.slots[idx]
            .replace(SlotEntry {
                key: key.clone(),
                refcount: 1,
                idle_since: None,
                provisioned: false,
            })
            .expect("evict_idx must point to occupied slot");
        self.buckets.remove(&evicted.key);
        self.buckets.insert(key.clone(), class_id);

        Ok(AllocOutcome::EvictedAndAllocated {
            class_id,
            evicted_key: evicted.key,
            key,
        })
    }

    pub(crate) fn mark_provisioned(&mut self, id: ClassId, expected_key: &BucketKey<K>) {
        if let Some(idx) = self.slot_index(id)
            && let Some(Some(entry)) = self.slots.get_mut(idx)
            && &entry.key == expected_key
        {
            entry.provisioned = true;
        }
    }

    pub(crate) fn release_ref(&mut self, id: ClassId) -> Option<bool> {
        let idx = self.slot_index(id)?;
        let slot = self.slots.get_mut(idx)?.as_mut()?;
        if slot.refcount == 0 {
            return Some(false);
        }
        slot.refcount -= 1;
        if slot.refcount == 0 {
            slot.idle_since = Some(Instant::now());
            Some(true)
        } else {
            Some(false)
        }
    }

    pub(crate) fn rollback_if_unshared(
        &mut self,
        id: ClassId,
        expected_key: &BucketKey<K>,
    ) -> bool {
        let Some(idx) = self.slot_index(id) else {
            return false;
        };
        let should_remove = matches!(
            self.slots.get(idx).and_then(|s| s.as_ref()),
            Some(entry) if &entry.key == expected_key && entry.refcount == 1
        );
        if !should_remove {
            return false;
        }
        let entry = self.slots[idx].take().expect("slot verified present");
        self.buckets.remove(&entry.key);
        self.free_list.push_back(id);
        true
    }

    pub(crate) fn collect_expired(
        &mut self,
        now: Instant,
        idle_grace: Duration,
    ) -> Vec<ExpiredBucket<K>> {
        let mut expired = Vec::new();
        for idx in 0..self.slots.len() {
            let is_expired = match self.slots[idx].as_ref() {
                Some(entry) if entry.refcount == 0 => entry
                    .idle_since
                    .is_some_and(|since| now.saturating_duration_since(since) >= idle_grace),
                _ => false,
            };
            if is_expired {
                let entry = self.slots[idx].take().expect("slot verified expired");
                let class_id = self
                    .id_from_index(idx)
                    .expect("slot index must produce valid ClassId");
                self.buckets.remove(&entry.key);
                self.free_list.push_back(class_id);
                expired.push(ExpiredBucket {
                    class_id,
                    key: entry.key,
                });
            }
        }
        expired
    }

    pub(crate) fn active_buckets_snapshot(&self) -> Vec<(ClassId, BucketKey<K>)> {
        let mut out = Vec::with_capacity(self.buckets.len());
        for (idx, slot) in self.slots.iter().enumerate() {
            if let Some(entry) = slot.as_ref()
                && let Some(class_id) = self.id_from_index(idx)
            {
                out.push((class_id, entry.key.clone()));
            }
        }
        out
    }

    pub(crate) fn counts(&self) -> (usize, usize) {
        let mut active = 0usize;
        let mut idle = 0usize;
        for entry in self.slots.iter().flatten() {
            if entry.refcount > 0 {
                active += 1;
            } else {
                idle += 1;
            }
        }
        (active, idle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn qos(dl: Option<u32>, ul: Option<u32>) -> Qos {
        Qos {
            download_kbps: dl,
            upload_kbps: ul,
        }
    }

    #[test]
    fn wan_scope_canonicalizes_explicit_slices() {
        let a = WanScope::from_opt(Some(&[
            WanId::from("eth1"),
            WanId::from("eth0"),
            WanId::from("eth1"),
        ]));
        let b = WanScope::from_opt(Some(&[WanId::from("eth0"), WanId::from("eth1")]));
        assert_eq!(a, b);
        assert_eq!(WanScope::from_opt(None), WanScope::Default);
    }

    #[test]
    fn fifo_allocation_deduplication_and_gc_cooldown() {
        let mut alloc: ClassAllocator<IpAddr> = ClassAllocator::new(100, 102);

        let shared_key = BucketKey {
            qos: qos(Some(10_000), Some(2_000)),
            wans: WanScope::Default,
            client: None,
        };
        let client_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
        let client_key = BucketKey {
            qos: qos(Some(10_000), Some(2_000)),
            wans: WanScope::Default,
            client: Some(client_ip),
        };

        let first = alloc.allocate_or_reuse(shared_key.clone()).unwrap();
        let id1 = match first {
            AllocOutcome::NewlyAllocated { class_id, .. } => class_id,
            other => panic!("unexpected outcome: {other:?}"),
        };
        assert_eq!(id1.get(), 100);

        let reused = alloc.allocate_or_reuse(shared_key.clone()).unwrap();
        assert!(matches!(
            reused,
            AllocOutcome::ReusedExisting {
                class_id,
                was_idle: false,
                ..
            } if class_id == id1
        ));

        let second = alloc.allocate_or_reuse(client_key).unwrap();
        let id2 = match second {
            AllocOutcome::NewlyAllocated { class_id, .. } => class_id,
            other => panic!("unexpected outcome: {other:?}"),
        };
        assert_eq!(id2.get(), 101);
        assert_eq!(alloc.counts(), (2, 0));

        // Release both refs on id1 -> enters idle_grace
        assert_eq!(alloc.release_ref(id1), Some(false));
        assert_eq!(alloc.release_ref(id1), Some(true));
        assert_eq!(alloc.counts(), (1, 1));

        // Cache hit before idle_grace expires
        let cache_hit = alloc.allocate_or_reuse(shared_key).unwrap();
        assert!(matches!(
            cache_hit,
            AllocOutcome::ReusedExisting {
                class_id,
                was_idle: true,
                ..
            } if class_id == id1
        ));
        assert_eq!(alloc.counts(), (2, 0));

        // Release id1 again and reclaim via GC
        assert_eq!(alloc.release_ref(id1), Some(true));
        let expired = alloc.collect_expired(
            Instant::now() + Duration::from_secs(30),
            Duration::from_secs(20),
        );
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].class_id, id1);
        assert_eq!(alloc.counts(), (1, 0));

        // Next fresh allocation pops 102 before recycled 100 (FIFO cooldown)
        let third_key = BucketKey {
            qos: qos(Some(50_000), None),
            wans: WanScope::Default,
            client: None,
        };
        let third = alloc.allocate_or_reuse(third_key).unwrap();
        let id3 = match third {
            AllocOutcome::NewlyAllocated { class_id, .. } => class_id,
            other => panic!("unexpected outcome: {other:?}"),
        };
        assert_eq!(id3.get(), 102);

        let fourth_key = BucketKey {
            qos: qos(Some(75_000), None),
            wans: WanScope::Default,
            client: None,
        };
        let fourth = alloc.allocate_or_reuse(fourth_key).unwrap();
        assert!(matches!(
            fourth,
            AllocOutcome::NewlyAllocated { class_id, .. } if class_id == id1
        ));
    }

    #[test]
    fn single_slot_emergency_eviction_and_exhaustion() {
        let mut alloc: ClassAllocator<IpAddr> = ClassAllocator::new(200, 200);
        let k1 = BucketKey {
            qos: qos(Some(1_000), None),
            wans: WanScope::Default,
            client: None,
        };
        let k2 = BucketKey {
            qos: qos(Some(2_000), None),
            wans: WanScope::Default,
            client: None,
        };

        let id1 = match alloc.allocate_or_reuse(k1.clone()).unwrap() {
            AllocOutcome::NewlyAllocated { class_id, .. } => class_id,
            other => panic!("unexpected outcome: {other:?}"),
        };
        assert_eq!(id1.get(), 200);

        // Exhausted while k1 is active
        assert!(matches!(
            alloc.allocate_or_reuse(k2.clone()),
            Err(PoolError::Exhausted)
        ));

        // Drop k1 to idle -> emergency eviction reuses 200 for k2
        assert_eq!(alloc.release_ref(id1), Some(true));
        let evicted = alloc.allocate_or_reuse(k2.clone()).unwrap();
        assert!(matches!(
            evicted,
            AllocOutcome::EvictedAndAllocated {
                class_id,
                evicted_key,
                key,
            } if class_id == id1 && evicted_key == k1 && key == k2
        ));
    }

    #[test]
    fn emergency_eviction_picks_oldest_idle_slot_and_rollback_respects_sharing() {
        let mut alloc: ClassAllocator<IpAddr> = ClassAllocator::new(300, 301);
        let k1 = BucketKey {
            qos: qos(Some(1_000), None),
            wans: WanScope::Default,
            client: None,
        };
        let k2 = BucketKey {
            qos: qos(Some(2_000), None),
            wans: WanScope::Default,
            client: None,
        };
        let k3 = BucketKey {
            qos: qos(Some(3_000), None),
            wans: WanScope::Default,
            client: None,
        };

        let id1 = match alloc.allocate_or_reuse(k1.clone()).unwrap() {
            AllocOutcome::NewlyAllocated { class_id, .. } => class_id,
            _ => unreachable!(),
        };
        let id2 = match alloc.allocate_or_reuse(k2.clone()).unwrap() {
            AllocOutcome::NewlyAllocated { class_id, .. } => class_id,
            _ => unreachable!(),
        };

        // Make id2 idle first (older), then id1 idle second (newer)
        assert_eq!(alloc.release_ref(id2), Some(true));
        std::thread::sleep(Duration::from_millis(2));
        assert_eq!(alloc.release_ref(id1), Some(true));

        let out = alloc.allocate_or_reuse(k3.clone()).unwrap();
        assert!(matches!(
            out,
            AllocOutcome::EvictedAndAllocated {
                class_id,
                evicted_key,
                ..
            } if class_id == id2 && evicted_key == k2
        ));

        // Concurrent reuse increments refcount to 2; rollback must NOT remove slot
        assert!(alloc.allocate_or_reuse(k3.clone()).is_ok());
        assert!(!alloc.rollback_if_unshared(id2, &k3));

        // Release down to 1 -> unshared rollback succeeds and returns id2 to free_list
        assert_eq!(alloc.release_ref(id2), Some(false));
        assert!(alloc.rollback_if_unshared(id2, &k3));
        assert_eq!(alloc.active_buckets_snapshot().len(), 1);
    }
}
