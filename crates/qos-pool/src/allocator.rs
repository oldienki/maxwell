use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::time::{Duration, Instant};

use crate::error::PoolError;
use crate::types::{ClassId, DirChain, HierarchicalQos, PoolConfig, RateTier, WanId};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Direction {
    Download,
    Upload,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct InnerKey<K> {
    pub(crate) dir: Direction,
    pub(crate) parent: Option<ClassId>,
    /// Always `WanScope::Default` for `Direction::Download`; target WAN scope for `Direction::Upload`.
    pub(crate) wans: WanScope,
    pub(crate) tier: RateTier<K>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct LeafDirBinding<K> {
    pub(crate) parent: Option<ClassId>,
    /// `None` represents `DirChain::Hierarchical { leaf: None }` (shared default leaf under `parent`).
    pub(crate) tier: Option<RateTier<K>>,
    pub(crate) eff_rate_kbps: u32,
    pub(crate) eff_ceil_kbps: u32,
    pub(crate) burst_kb: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct LeafKey<K> {
    pub(crate) download: Option<LeafDirBinding<K>>,
    pub(crate) upload: Option<LeafDirBinding<K>>,
    pub(crate) wans: WanScope,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum NodeKey<K> {
    Inner(InnerKey<K>),
    Leaf(LeafKey<K>),
}

impl<K> NodeKey<K> {
    pub(crate) fn is_inner(&self) -> bool {
        matches!(self, Self::Inner(_))
    }

    pub(crate) fn parent_ids(&self) -> [Option<ClassId>; 2] {
        match self {
            Self::Inner(inner) => [inner.parent, None],
            Self::Leaf(leaf) => [
                leaf.download.as_ref().and_then(|d| d.parent),
                leaf.upload.as_ref().and_then(|u| u.parent),
            ],
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct SlotEntry<K> {
    pub(crate) key: NodeKey<K>,
    /// Direct live references (non-zero only for `Leaf` slots).
    pub(crate) refcount: u32,
    /// Number of occupied child slots (both active and idle-in-grace; non-zero only for `Inner` slots).
    pub(crate) child_slots: u32,
    /// Depth in the HTB tree (`0` = attached directly under `root 1:`).
    pub(crate) depth: u8,
    pub(crate) idle_since: Option<Instant>,
    pub(crate) provisioned: bool,
    /// Cached effective rate/ceil for `Inner` slots (used by children in O(1)).
    pub(crate) eff_rate_kbps: u32,
    pub(crate) eff_ceil_kbps: u32,
}

impl<K> SlotEntry<K> {
    pub(crate) fn is_busy(&self) -> bool {
        self.refcount > 0 || self.child_slots > 0
    }

    pub(crate) fn parent_ids(&self) -> [Option<ClassId>; 2] {
        self.key.parent_ids()
    }
}

#[derive(Debug, Clone)]
pub(crate) struct EvictedNode<K> {
    pub(crate) class_id: ClassId,
    pub(crate) key: NodeKey<K>,
    pub(crate) eff_rate_kbps: u32,
    pub(crate) eff_ceil_kbps: u32,
}

#[derive(Debug, Clone)]
pub(crate) struct ProvisionNode<K> {
    pub(crate) class_id: ClassId,
    pub(crate) key: NodeKey<K>,
    pub(crate) depth: u8,
    pub(crate) eff_rate_kbps: u32,
    pub(crate) eff_ceil_kbps: u32,
    pub(crate) newly_created: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct HierAllocOutcome<K> {
    pub(crate) leaf_id: ClassId,
    pub(crate) all_provisioned: bool,
    pub(crate) evicted: Vec<EvictedNode<K>>,
    /// `Inner` nodes needing kernel provisioning, ordered top-down (`depth` ascending).
    pub(crate) inners_to_provision: Vec<ProvisionNode<K>>,
    /// `Leaf` node needing kernel provisioning (when `!all_provisioned`).
    pub(crate) leaf_to_provision: Option<ProvisionNode<K>>,
    /// Number of newly allocated slots (fresh + evicted) for `allocated_total` metric.
    pub(crate) newly_allocated_count: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct ExpiredNode<K> {
    pub(crate) class_id: ClassId,
    pub(crate) key: NodeKey<K>,
    pub(crate) depth: u8,
    pub(crate) eff_rate_kbps: u32,
    pub(crate) eff_ceil_kbps: u32,
}

#[derive(Debug, Clone)]
pub(crate) struct ActiveNodeSnapshot<K> {
    pub(crate) class_id: ClassId,
    pub(crate) key: NodeKey<K>,
    pub(crate) depth: u8,
    pub(crate) eff_rate_kbps: u32,
    pub(crate) eff_ceil_kbps: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AllocatorCounts {
    pub(crate) active_total: usize,
    pub(crate) idle_total: usize,
    pub(crate) active_inner: usize,
    pub(crate) idle_inner: usize,
}

#[derive(Debug)]
pub(crate) struct ClassAllocator<K> {
    min_class: u16,
    free_list: VecDeque<ClassId>,
    slots: Vec<Option<SlotEntry<K>>>,
    buckets: HashMap<NodeKey<K>, ClassId>,
}

struct DirPreview<K> {
    existing_inners: Vec<ClassId>,
    needed_inners: usize,
    binding_if_all_parents_exist: Option<LeafDirBinding<K>>,
}

struct AllocCtx<'a, K> {
    cfg: &'a PoolConfig,
    now: Instant,
    pinned: &'a mut HashSet<ClassId>,
    evicted_out: &'a mut Vec<EvictedNode<K>>,
    inners_out: &'a mut Vec<ProvisionNode<K>>,
    newly_allocated_count: &'a mut u64,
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

    fn slot(&self, id: ClassId) -> Option<&SlotEntry<K>> {
        let idx = self.slot_index(id)?;
        self.slots.get(idx)?.as_ref()
    }

    fn slot_mut(&mut self, id: ClassId) -> Option<&mut SlotEntry<K>> {
        let idx = self.slot_index(id)?;
        self.slots.get_mut(idx)?.as_mut()
    }

    fn preview_dir(
        &self,
        dir: Direction,
        chain: &DirChain<K>,
        wans: &WanScope,
        cfg: &PoolConfig,
    ) -> DirPreview<K> {
        let inner_wans = match dir {
            Direction::Download => WanScope::Default,
            Direction::Upload => wans.clone(),
        };
        match chain {
            DirChain::Unlimited => DirPreview {
                existing_inners: Vec::new(),
                needed_inners: 0,
                binding_if_all_parents_exist: None,
            },
            DirChain::Flat(tier) => DirPreview {
                existing_inners: Vec::new(),
                needed_inners: 0,
                binding_if_all_parents_exist: Some(LeafDirBinding {
                    parent: None,
                    tier: Some(tier.clone()),
                    eff_rate_kbps: tier.ceil_kbps,
                    eff_ceil_kbps: tier.ceil_kbps,
                    burst_kb: tier.burst_kb,
                }),
            },
            DirChain::Hierarchical { parents, leaf } => {
                let mut existing_inners = Vec::with_capacity(parents.len());
                let mut cur_parent: Option<ClassId> = None;
                let mut cur_rate: u32 = 0;
                let mut cur_ceil: u32 = 0;
                let mut missing_from: Option<usize> = None;

                for (i, p_tier) in parents.iter().enumerate() {
                    let key = NodeKey::Inner(InnerKey {
                        dir,
                        parent: cur_parent,
                        wans: inner_wans.clone(),
                        tier: p_tier.clone(),
                    });
                    if let Some(&pid) = self.buckets.get(&key) {
                        let entry = self
                            .slot(pid)
                            .expect("bucket map entry must correspond to occupied slot");
                        existing_inners.push(pid);
                        cur_parent = Some(pid);
                        cur_rate = entry.eff_rate_kbps;
                        cur_ceil = entry.eff_ceil_kbps;
                    } else {
                        missing_from = Some(i);
                        break;
                    }
                }

                if let Some(idx) = missing_from {
                    DirPreview {
                        existing_inners,
                        needed_inners: parents.len() - idx,
                        binding_if_all_parents_exist: None,
                    }
                } else {
                    let (eff_ceil, burst_kb) = match leaf {
                        Some(lt) => (lt.ceil_kbps.min(cur_ceil), lt.burst_kb),
                        None => (cur_ceil, None),
                    };
                    let eff_rate = cfg.child_rate_kbps(cur_rate, eff_ceil, false);
                    DirPreview {
                        existing_inners,
                        needed_inners: 0,
                        binding_if_all_parents_exist: Some(LeafDirBinding {
                            parent: cur_parent,
                            tier: leaf.clone(),
                            eff_rate_kbps: eff_rate,
                            eff_ceil_kbps: eff_ceil,
                            burst_kb,
                        }),
                    }
                }
            }
        }
    }

    /// Zero-syscall fast path: returns `Some(leaf_id)` iff the entire chain (all `Inner` parents
    /// and the terminal `Leaf`) already exists and is marked `provisioned == true`.
    pub(crate) fn try_reuse_ready(
        &mut self,
        plan: &HierarchicalQos<K>,
        wans: &WanScope,
        cfg: &PoolConfig,
    ) -> Option<ClassId> {
        let dl = self.preview_dir(Direction::Download, &plan.download, wans, cfg);
        if dl.needed_inners > 0 {
            return None;
        }
        let ul = self.preview_dir(Direction::Upload, &plan.upload, wans, cfg);
        if ul.needed_inners > 0 {
            return None;
        }

        for &pid in dl.existing_inners.iter().chain(ul.existing_inners.iter()) {
            if !self.slot(pid).is_some_and(|s| s.provisioned) {
                return None;
            }
        }

        let leaf_key = NodeKey::Leaf(LeafKey {
            download: dl.binding_if_all_parents_exist,
            upload: ul.binding_if_all_parents_exist,
            wans: wans.clone(),
        });
        let &leaf_id = self.buckets.get(&leaf_key)?;
        let leaf_slot = self.slot_mut(leaf_id)?;
        if !leaf_slot.provisioned {
            return None;
        }
        leaf_slot.refcount = leaf_slot.refcount.saturating_add(1);
        leaf_slot.idle_since = None;
        Some(leaf_id)
    }

    /// Non-destructive dry-run check: verifies whether `needed` fresh slots can be obtained from
    /// `free_list` plus cascading eviction of idle subtrees, without evicting any slot in `pinned`.
    fn can_satisfy_new_slots(&self, needed: usize, pinned: &HashSet<ClassId>) -> bool {
        if self.free_list.len() >= needed {
            return true;
        }
        let mut available = self.free_list.len();
        let mut sim_evicted: HashSet<usize> = HashSet::new();
        let mut sim_children: HashMap<usize, u32> = HashMap::new();

        for (idx, slot) in self.slots.iter().enumerate() {
            if let Some(entry) = slot.as_ref()
                && entry.child_slots > 0
            {
                sim_children.insert(idx, entry.child_slots);
            }
        }

        loop {
            let mut progressed = false;
            for (idx, slot) in self.slots.iter().enumerate() {
                if sim_evicted.contains(&idx) {
                    continue;
                }
                let Some(entry) = slot.as_ref() else {
                    continue;
                };
                if entry.refcount > 0 {
                    continue;
                }
                let Some(cid) = self.id_from_index(idx) else {
                    continue;
                };
                if pinned.contains(&cid) {
                    continue;
                }
                let rem_children = sim_children.get(&idx).copied().unwrap_or(0);
                if rem_children > 0 {
                    continue;
                }

                sim_evicted.insert(idx);
                available += 1;
                progressed = true;

                for parent_id in entry.parent_ids().into_iter().flatten() {
                    if let Some(pidx) = self.slot_index(parent_id)
                        && let Some(cnt) = sim_children.get_mut(&pidx)
                    {
                        *cnt = cnt.saturating_sub(1);
                    }
                }

                if available >= needed {
                    return true;
                }
            }
            if !progressed {
                return false;
            }
        }
    }

    fn inc_parent_child_slots(&mut self, parent_ids: [Option<ClassId>; 2]) {
        for pid in parent_ids.into_iter().flatten() {
            if let Some(parent) = self.slot_mut(pid) {
                parent.child_slots = parent.child_slots.saturating_add(1);
                parent.idle_since = None;
            }
        }
    }

    fn dec_parent_child_slots(&mut self, parent_ids: [Option<ClassId>; 2], now: Instant) {
        for pid in parent_ids.into_iter().flatten() {
            if let Some(parent) = self.slot_mut(pid) {
                parent.child_slots = parent.child_slots.saturating_sub(1);
                if !parent.is_busy() {
                    parent.idle_since = Some(now);
                }
            }
        }
    }

    fn reserve_slot(
        &mut self,
        entry: SlotEntry<K>,
        pinned: &HashSet<ClassId>,
        now: Instant,
    ) -> Result<(ClassId, Option<EvictedNode<K>>), PoolError> {
        let key = entry.key.clone();
        if let Some(class_id) = self.free_list.pop_front() {
            let idx = self
                .slot_index(class_id)
                .expect("free_list class_id must be within configured range");
            debug_assert!(self.slots[idx].is_none());
            self.slots[idx] = Some(entry);
            self.buckets.insert(key, class_id);
            return Ok((class_id, None));
        }

        // Evict the oldest idle (`!is_busy()`) non-pinned slot.
        let evict_idx = self
            .slots
            .iter()
            .enumerate()
            .filter_map(|(idx, slot)| {
                let candidate = slot.as_ref()?;
                if candidate.is_busy() {
                    return None;
                }
                let cid = self.id_from_index(idx)?;
                if pinned.contains(&cid) {
                    return None;
                }
                Some((idx, candidate.idle_since))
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
            .replace(entry)
            .expect("evict_idx must point to occupied slot");
        self.buckets.remove(&evicted.key);
        self.dec_parent_child_slots(evicted.parent_ids(), now);
        self.buckets.insert(key, class_id);

        Ok((
            class_id,
            Some(EvictedNode {
                class_id,
                key: evicted.key,
                eff_rate_kbps: evicted.eff_rate_kbps,
                eff_ceil_kbps: evicted.eff_ceil_kbps,
            }),
        ))
    }

    fn ensure_dir_chain(
        &mut self,
        dir: Direction,
        chain: &DirChain<K>,
        wans: &WanScope,
        ctx: &mut AllocCtx<'_, K>,
    ) -> Result<Option<LeafDirBinding<K>>, PoolError> {
        let inner_wans = match dir {
            Direction::Download => WanScope::Default,
            Direction::Upload => wans.clone(),
        };

        match chain {
            DirChain::Unlimited => Ok(None),
            DirChain::Flat(tier) => Ok(Some(LeafDirBinding {
                parent: None,
                tier: Some(tier.clone()),
                eff_rate_kbps: tier.ceil_kbps,
                eff_ceil_kbps: tier.ceil_kbps,
                burst_kb: tier.burst_kb,
            })),
            DirChain::Hierarchical { parents, leaf } => {
                let mut cur_parent: Option<ClassId> = None;
                let mut cur_rate: u32 = 0;
                let mut cur_ceil: u32 = 0;

                for (depth_idx, p_tier) in parents.iter().enumerate() {
                    let depth = depth_idx as u8;
                    let key = NodeKey::Inner(InnerKey {
                        dir,
                        parent: cur_parent,
                        wans: inner_wans.clone(),
                        tier: p_tier.clone(),
                    });

                    if let Some(&pid) = self.buckets.get(&key) {
                        ctx.pinned.insert(pid);
                        let entry = self
                            .slot_mut(pid)
                            .expect("bucket map entry must correspond to occupied slot");
                        entry.idle_since = None;
                        cur_rate = entry.eff_rate_kbps;
                        cur_ceil = entry.eff_ceil_kbps;
                        if !entry.provisioned {
                            ctx.inners_out.push(ProvisionNode {
                                class_id: pid,
                                key,
                                depth: entry.depth,
                                eff_rate_kbps: entry.eff_rate_kbps,
                                eff_ceil_kbps: entry.eff_ceil_kbps,
                                newly_created: false,
                            });
                        }
                        cur_parent = Some(pid);
                    } else {
                        let (eff_rate, eff_ceil) = match cur_parent {
                            None => (p_tier.ceil_kbps, p_tier.ceil_kbps),
                            Some(_) => {
                                let eff_c = p_tier.ceil_kbps.min(cur_ceil);
                                let eff_r = ctx.cfg.child_rate_kbps(cur_rate, eff_c, true);
                                (eff_r, eff_c)
                            }
                        };
                        let parent_ids = [cur_parent, None];
                        let entry = SlotEntry {
                            key: key.clone(),
                            refcount: 0,
                            child_slots: 0,
                            depth,
                            idle_since: None,
                            provisioned: false,
                            eff_rate_kbps: eff_rate,
                            eff_ceil_kbps: eff_ceil,
                        };
                        let (pid, maybe_evicted) = self.reserve_slot(entry, ctx.pinned, ctx.now)?;
                        if let Some(ev) = maybe_evicted {
                            ctx.evicted_out.push(ev);
                        }
                        self.inc_parent_child_slots(parent_ids);
                        ctx.pinned.insert(pid);
                        *ctx.newly_allocated_count += 1;
                        ctx.inners_out.push(ProvisionNode {
                            class_id: pid,
                            key,
                            depth,
                            eff_rate_kbps: eff_rate,
                            eff_ceil_kbps: eff_ceil,
                            newly_created: true,
                        });
                        cur_parent = Some(pid);
                        cur_rate = eff_rate;
                        cur_ceil = eff_ceil;
                    }
                }

                let (eff_ceil, burst_kb) = match leaf {
                    Some(lt) => (lt.ceil_kbps.min(cur_ceil), lt.burst_kb),
                    None => (cur_ceil, None),
                };
                let eff_rate = ctx.cfg.child_rate_kbps(cur_rate, eff_ceil, false);
                Ok(Some(LeafDirBinding {
                    parent: cur_parent,
                    tier: leaf.clone(),
                    eff_rate_kbps: eff_rate,
                    eff_ceil_kbps: eff_ceil,
                    burst_kb,
                }))
            }
        }
    }

    /// Atomically allocates or reuses all `Inner` ancestors and the terminal `Leaf` for `plan`.
    /// Performs a non-destructive capacity check before mutating or evicting any slot.
    pub(crate) fn allocate_hierarchical(
        &mut self,
        plan: &HierarchicalQos<K>,
        wans: &WanScope,
        cfg: &PoolConfig,
    ) -> Result<HierAllocOutcome<K>, PoolError> {
        let dl_preview = self.preview_dir(Direction::Download, &plan.download, wans, cfg);
        let ul_preview = self.preview_dir(Direction::Upload, &plan.upload, wans, cfg);

        let mut pinned: HashSet<ClassId> = HashSet::new();
        for &pid in dl_preview
            .existing_inners
            .iter()
            .chain(ul_preview.existing_inners.iter())
        {
            pinned.insert(pid);
        }

        let mut needed = dl_preview.needed_inners + ul_preview.needed_inners;
        let existing_leaf = if needed == 0 {
            let candidate = NodeKey::Leaf(LeafKey {
                download: dl_preview.binding_if_all_parents_exist,
                upload: ul_preview.binding_if_all_parents_exist,
                wans: wans.clone(),
            });
            self.buckets.get(&candidate).copied()
        } else {
            None
        };
        if existing_leaf.is_none() {
            needed += 1;
        }

        if needed > 0 && !self.can_satisfy_new_slots(needed, &pinned) {
            return Err(PoolError::Exhausted);
        }

        let now = Instant::now();
        let mut evicted = Vec::new();
        let mut inners_to_provision = Vec::new();
        let mut newly_allocated_count = 0u64;

        let (dl_binding, ul_binding) = {
            let mut ctx = AllocCtx {
                cfg,
                now,
                pinned: &mut pinned,
                evicted_out: &mut evicted,
                inners_out: &mut inners_to_provision,
                newly_allocated_count: &mut newly_allocated_count,
            };
            let dl = self.ensure_dir_chain(Direction::Download, &plan.download, wans, &mut ctx)?;
            let ul = self.ensure_dir_chain(Direction::Upload, &plan.upload, wans, &mut ctx)?;
            (dl, ul)
        };

        let leaf_depth = [
            dl_binding.as_ref().and_then(|d| d.parent),
            ul_binding.as_ref().and_then(|u| u.parent),
        ]
        .into_iter()
        .flatten()
        .filter_map(|pid| self.slot(pid).map(|s| s.depth.saturating_add(1)))
        .max()
        .unwrap_or(0);

        let leaf_key = NodeKey::Leaf(LeafKey {
            download: dl_binding,
            upload: ul_binding,
            wans: wans.clone(),
        });

        let (leaf_id, leaf_to_provision) = if let Some(&existing_id) = self.buckets.get(&leaf_key) {
            let entry = self
                .slot_mut(existing_id)
                .expect("bucket map entry must correspond to occupied slot");
            entry.refcount = entry.refcount.saturating_add(1);
            entry.idle_since = None;
            let leaf_prov = if entry.provisioned {
                None
            } else {
                Some(ProvisionNode {
                    class_id: existing_id,
                    key: leaf_key,
                    depth: entry.depth,
                    eff_rate_kbps: 0,
                    eff_ceil_kbps: 0,
                    newly_created: false,
                })
            };
            (existing_id, leaf_prov)
        } else {
            let parent_ids = leaf_key.parent_ids();
            let entry = SlotEntry {
                key: leaf_key.clone(),
                refcount: 1,
                child_slots: 0,
                depth: leaf_depth,
                idle_since: None,
                provisioned: false,
                eff_rate_kbps: 0,
                eff_ceil_kbps: 0,
            };
            let (cid, maybe_evicted) = self.reserve_slot(entry, &pinned, now)?;
            if let Some(ev) = maybe_evicted {
                evicted.push(ev);
            }
            self.inc_parent_child_slots(parent_ids);
            newly_allocated_count += 1;
            (
                cid,
                Some(ProvisionNode {
                    class_id: cid,
                    key: leaf_key,
                    depth: leaf_depth,
                    eff_rate_kbps: 0,
                    eff_ceil_kbps: 0,
                    newly_created: true,
                }),
            )
        };

        inners_to_provision.sort_by_key(|n| (n.depth, n.class_id));
        let all_provisioned =
            evicted.is_empty() && inners_to_provision.is_empty() && leaf_to_provision.is_none();

        Ok(HierAllocOutcome {
            leaf_id,
            all_provisioned,
            evicted,
            inners_to_provision,
            leaf_to_provision,
            newly_allocated_count,
        })
    }

    pub(crate) fn mark_provisioned(&mut self, id: ClassId, expected_key: &NodeKey<K>) {
        if let Some(entry) = self.slot_mut(id)
            && &entry.key == expected_key
        {
            entry.provisioned = true;
        }
    }

    pub(crate) fn release_ref(&mut self, id: ClassId) -> Option<bool> {
        let slot = self.slot_mut(id)?;
        if slot.refcount == 0 {
            return Some(false);
        }
        slot.refcount -= 1;
        if !slot.is_busy() {
            slot.idle_since = Some(Instant::now());
            Some(true)
        } else {
            Some(false)
        }
    }

    /// Rolls back newly created unshared nodes bottom-up on a hard Netlink failure.
    /// If the terminal leaf is shared (`refcount > 1`) or was reused, decrements its `refcount`
    /// so no leaked reference remains when `allocate_hierarchical_ref` returns `Err`.
    pub(crate) fn rollback_chain(
        &mut self,
        leaf_id: ClassId,
        leaf_created: Option<&NodeKey<K>>,
        created_inners: &[(ClassId, NodeKey<K>)],
    ) {
        let now = Instant::now();
        let mut leaf_removed = false;

        if let Some(expected_leaf_key) = leaf_created
            && let Some(idx) = self.slot_index(leaf_id)
            && matches!(
                self.slots.get(idx).and_then(|s| s.as_ref()),
                Some(entry) if &entry.key == expected_leaf_key && entry.refcount == 1
            )
        {
            let entry = self.slots[idx].take().expect("slot verified present");
            self.buckets.remove(&entry.key);
            self.dec_parent_child_slots(entry.parent_ids(), now);
            self.free_list.push_back(leaf_id);
            leaf_removed = true;
        }

        if !leaf_removed {
            let _ = self.release_ref(leaf_id);
        }

        for (inner_id, expected_key) in created_inners.iter().rev() {
            if let Some(idx) = self.slot_index(*inner_id)
                && matches!(
                    self.slots.get(idx).and_then(|s| s.as_ref()),
                    Some(entry) if &entry.key == expected_key && !entry.is_busy()
                )
            {
                let entry = self.slots[idx].take().expect("slot verified present");
                self.buckets.remove(&entry.key);
                self.dec_parent_child_slots(entry.parent_ids(), now);
                self.free_list.push_back(*inner_id);
            }
        }
    }

    /// Collects idle (`!is_busy()`) slots whose `idle_grace` has elapsed, decrementing parent
    /// `child_slots` and returning expired nodes sorted deepest-first.
    pub(crate) fn collect_expired(
        &mut self,
        now: Instant,
        idle_grace: Duration,
    ) -> Vec<ExpiredNode<K>> {
        let mut expired = Vec::new();
        for idx in 0..self.slots.len() {
            let is_expired = match self.slots[idx].as_ref() {
                Some(entry) if !entry.is_busy() => entry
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
                self.dec_parent_child_slots(entry.parent_ids(), now);
                self.free_list.push_back(class_id);
                expired.push(ExpiredNode {
                    class_id,
                    key: entry.key,
                    depth: entry.depth,
                    eff_rate_kbps: entry.eff_rate_kbps,
                    eff_ceil_kbps: entry.eff_ceil_kbps,
                });
            }
        }
        expired.sort_by(|a, b| {
            b.depth
                .cmp(&a.depth)
                .then_with(|| a.class_id.cmp(&b.class_id))
        });
        expired
    }

    pub(crate) fn active_nodes_snapshot(&self) -> Vec<ActiveNodeSnapshot<K>> {
        let mut out = Vec::with_capacity(self.buckets.len());
        for (idx, slot) in self.slots.iter().enumerate() {
            if let Some(entry) = slot.as_ref()
                && let Some(class_id) = self.id_from_index(idx)
            {
                out.push(ActiveNodeSnapshot {
                    class_id,
                    key: entry.key.clone(),
                    depth: entry.depth,
                    eff_rate_kbps: entry.eff_rate_kbps,
                    eff_ceil_kbps: entry.eff_ceil_kbps,
                });
            }
        }
        out
    }

    pub(crate) fn counts(&self) -> AllocatorCounts {
        let mut counts = AllocatorCounts {
            active_total: 0,
            idle_total: 0,
            active_inner: 0,
            idle_inner: 0,
        };
        for entry in self.slots.iter().flatten() {
            let inner = entry.key.is_inner();
            if entry.is_busy() {
                counts.active_total += 1;
                if inner {
                    counts.active_inner += 1;
                }
            } else {
                counts.idle_total += 1;
                if inner {
                    counts.idle_inner += 1;
                }
            }
        }
        counts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ScopeId;
    use std::net::{IpAddr, Ipv4Addr};

    fn tier(scope: u64, client: Option<IpAddr>, ceil_kbps: u32) -> RateTier<IpAddr> {
        RateTier {
            scope: ScopeId(scope),
            client,
            ceil_kbps,
            burst_kb: None,
        }
    }

    fn flat_plan(
        dl: Option<u32>,
        ul: Option<u32>,
        client: Option<IpAddr>,
    ) -> HierarchicalQos<IpAddr> {
        HierarchicalQos {
            download: dl.map_or(DirChain::Unlimited, |c| {
                DirChain::Flat(tier(ScopeId::ANONYMOUS.0, client, c))
            }),
            upload: ul.map_or(DirChain::Unlimited, |c| {
                DirChain::Flat(tier(ScopeId::ANONYMOUS.0, client, c))
            }),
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
        let cfg = PoolConfig::default();
        let mut alloc: ClassAllocator<IpAddr> = ClassAllocator::new(100, 102);

        let shared = flat_plan(Some(10_000), Some(2_000), None);
        let client_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
        let per_client = flat_plan(Some(10_000), Some(2_000), Some(client_ip));

        let first = alloc
            .allocate_hierarchical(&shared, &WanScope::Default, &cfg)
            .unwrap();
        let id1 = first.leaf_id;
        assert_eq!(id1.get(), 100);
        let leaf_node = first.leaf_to_provision.unwrap();
        alloc.mark_provisioned(id1, &leaf_node.key);

        // Fast-path ready reuse
        assert_eq!(
            alloc.try_reuse_ready(&shared, &WanScope::Default, &cfg),
            Some(id1)
        );

        let second = alloc
            .allocate_hierarchical(&per_client, &WanScope::Default, &cfg)
            .unwrap();
        let id2 = second.leaf_id;
        assert_eq!(id2.get(), 101);
        assert_eq!(alloc.counts().active_total, 2);

        // Release both refs on id1 -> enters idle_grace
        assert_eq!(alloc.release_ref(id1), Some(false));
        assert_eq!(alloc.release_ref(id1), Some(true));
        assert_eq!(alloc.counts().idle_total, 1);

        // Cache hit before idle_grace expires
        assert_eq!(
            alloc.try_reuse_ready(&shared, &WanScope::Default, &cfg),
            Some(id1)
        );
        assert_eq!(alloc.counts().active_total, 2);

        // Release id1 again and reclaim via GC
        assert_eq!(alloc.release_ref(id1), Some(true));
        let expired = alloc.collect_expired(
            Instant::now() + Duration::from_secs(30),
            Duration::from_secs(20),
        );
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].class_id, id1);
        assert_eq!(alloc.counts().active_total, 1);

        // Next fresh allocation pops 102 before recycled 100 (FIFO cooldown)
        let third = alloc
            .allocate_hierarchical(
                &flat_plan(Some(50_000), None, None),
                &WanScope::Default,
                &cfg,
            )
            .unwrap();
        assert_eq!(third.leaf_id.get(), 102);

        let fourth = alloc
            .allocate_hierarchical(
                &flat_plan(Some(75_000), None, None),
                &WanScope::Default,
                &cfg,
            )
            .unwrap();
        assert_eq!(fourth.leaf_id, id1);
    }

    #[test]
    fn arrival_order_independence_and_scope_id_isolation() {
        let cfg = PoolConfig::default();
        let kid1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 11));
        let r_stream = tier(1, None, 30_000);
        let r_games = tier(2, None, 30_000);
        let r_kid = tier(3, Some(kid1), 10_000);

        let dad_plan = HierarchicalQos {
            download: DirChain::Hierarchical {
                parents: vec![r_stream.clone()],
                leaf: None,
            },
            upload: DirChain::Unlimited,
        };
        let kid_plan = HierarchicalQos {
            download: DirChain::Hierarchical {
                parents: vec![r_stream.clone()],
                leaf: Some(r_kid.clone()),
            },
            upload: DirChain::Unlimited,
        };

        // Order A: Dad arrives first, then Kid
        let mut alloc_a: ClassAllocator<IpAddr> = ClassAllocator::new(100, 120);
        let dad_a = alloc_a
            .allocate_hierarchical(&dad_plan, &WanScope::Default, &cfg)
            .unwrap();
        assert_eq!(dad_a.inners_to_provision.len(), 1);
        let inner_a = dad_a.inners_to_provision[0].class_id;
        alloc_a.mark_provisioned(inner_a, &dad_a.inners_to_provision[0].key);
        alloc_a.mark_provisioned(dad_a.leaf_id, &dad_a.leaf_to_provision.unwrap().key);

        let kid_a = alloc_a
            .allocate_hierarchical(&kid_plan, &WanScope::Default, &cfg)
            .unwrap();
        assert!(
            kid_a.inners_to_provision.is_empty(),
            "Kid must reuse Dad's provisioned inner"
        );
        assert_ne!(kid_a.leaf_id, dad_a.leaf_id);
        assert_eq!(alloc_a.slot(inner_a).unwrap().child_slots, 2);

        // Order B: Kid arrives first, then Dad
        let mut alloc_b: ClassAllocator<IpAddr> = ClassAllocator::new(100, 120);
        let kid_b = alloc_b
            .allocate_hierarchical(&kid_plan, &WanScope::Default, &cfg)
            .unwrap();
        let inner_b = kid_b.inners_to_provision[0].class_id;
        alloc_b.mark_provisioned(inner_b, &kid_b.inners_to_provision[0].key);
        alloc_b.mark_provisioned(kid_b.leaf_id, &kid_b.leaf_to_provision.unwrap().key);

        let dad_b = alloc_b
            .allocate_hierarchical(&dad_plan, &WanScope::Default, &cfg)
            .unwrap();
        assert!(
            dad_b.inners_to_provision.is_empty(),
            "Dad must reuse Kid's provisioned inner"
        );
        assert_eq!(alloc_b.slot(inner_b).unwrap().child_slots, 2);

        // ScopeId isolation: distinct ScopeId with identical ceil_kbps gets a separate Inner + Leaf
        let games_plan = HierarchicalQos {
            download: DirChain::Hierarchical {
                parents: vec![r_games],
                leaf: None,
            },
            upload: DirChain::Unlimited,
        };
        let games = alloc_a
            .allocate_hierarchical(&games_plan, &WanScope::Default, &cfg)
            .unwrap();
        assert_eq!(games.inners_to_provision.len(), 1);
        assert_ne!(games.inners_to_provision[0].class_id, inner_a);
    }

    #[test]
    fn dual_parent_leaf_updates_both_parents_and_gc_is_ebusy_safe() {
        let cfg = PoolConfig::default();
        let mut alloc: ClassAllocator<IpAddr> = ClassAllocator::new(100, 120);
        let kid = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 21));

        let plan = HierarchicalQos {
            download: DirChain::Hierarchical {
                parents: vec![tier(1, None, 30_000)],
                leaf: Some(tier(3, Some(kid), 10_000)),
            },
            upload: DirChain::Hierarchical {
                parents: vec![tier(2, Some(kid), 5_000)],
                leaf: Some(tier(3, Some(kid), 2_000)),
            },
        };

        let out = alloc
            .allocate_hierarchical(&plan, &WanScope::Default, &cfg)
            .unwrap();
        assert_eq!(out.inners_to_provision.len(), 2);
        let dl_parent = out.inners_to_provision[0].class_id;
        let ul_parent = out.inners_to_provision[1].class_id;
        assert_eq!(alloc.slot(dl_parent).unwrap().child_slots, 1);
        assert_eq!(alloc.slot(ul_parent).unwrap().child_slots, 1);
        assert_eq!(
            alloc.counts(),
            AllocatorCounts {
                active_total: 3,
                idle_total: 0,
                active_inner: 2,
                idle_inner: 0,
            }
        );

        // Drop leaf ref -> leaf is idle, both parents remain busy (child_slots == 1)
        assert_eq!(alloc.release_ref(out.leaf_id), Some(true));
        assert_eq!(
            alloc.counts(),
            AllocatorCounts {
                active_total: 2,
                idle_total: 1,
                active_inner: 2,
                idle_inner: 0,
            }
        );

        // First GC pass removes ONLY the leaf; both parents transition to idle_grace
        let t1 = Instant::now() + Duration::from_secs(30);
        let exp1 = alloc.collect_expired(t1, Duration::from_secs(20));
        assert_eq!(exp1.len(), 1);
        assert_eq!(exp1[0].class_id, out.leaf_id);
        assert_eq!(alloc.slot(dl_parent).unwrap().child_slots, 0);
        assert_eq!(alloc.slot(ul_parent).unwrap().child_slots, 0);
        assert_eq!(
            alloc.counts(),
            AllocatorCounts {
                active_total: 0,
                idle_total: 2,
                active_inner: 0,
                idle_inner: 2,
            }
        );

        // Second GC pass after idle_grace removes both now-empty inner parents
        let t2 = t1 + Duration::from_secs(25);
        let exp2 = alloc.collect_expired(t2, Duration::from_secs(20));
        assert_eq!(exp2.len(), 2);
        assert_eq!(alloc.counts().active_total, 0);
        assert_eq!(alloc.counts().idle_total, 0);
    }

    #[test]
    fn exhausted_is_non_destructive_and_cascading_eviction_reclaims_idle_subtree() {
        let cfg = PoolConfig::default();
        // Exactly 3 slots: 100, 101, 102
        let mut alloc: ClassAllocator<IpAddr> = ClassAllocator::new(100, 102);
        let h1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let h2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        // Occupy 2 slots (100 = inner, 101 = leaf) and 1 active flat slot (102)
        let sub1 = HierarchicalQos {
            download: DirChain::Hierarchical {
                parents: vec![tier(1, None, 30_000)],
                leaf: Some(tier(2, Some(h1), 10_000)),
            },
            upload: DirChain::Unlimited,
        };
        let o1 = alloc
            .allocate_hierarchical(&sub1, &WanScope::Default, &cfg)
            .unwrap();
        let active_flat = alloc
            .allocate_hierarchical(
                &flat_plan(Some(5_000), None, Some(h2)),
                &WanScope::Default,
                &cfg,
            )
            .unwrap();

        // Release sub1 leaf so subtree (101 -> 100) is idle, while active_flat (102) stays active.
        assert_eq!(alloc.release_ref(o1.leaf_id), Some(true));

        // Requesting 3 new slots must fail with Exhausted WITHOUT destroying idle slots 100 & 101
        let needs_3 = HierarchicalQos {
            download: DirChain::Hierarchical {
                parents: vec![tier(10, None, 50_000)],
                leaf: Some(tier(11, Some(h2), 10_000)),
            },
            upload: DirChain::Hierarchical {
                parents: vec![tier(12, Some(h2), 5_000)],
                leaf: None,
            },
        };
        assert!(matches!(
            alloc.allocate_hierarchical(&needs_3, &WanScope::Default, &cfg),
            Err(PoolError::Exhausted)
        ));
        // Both idle slots 100 and 101 must still be intact!
        assert_eq!(alloc.active_nodes_snapshot().len(), 3);

        // Requesting 2 new slots succeeds via cascading eviction: evicts leaf 101 first, then parent 100
        let needs_2 = HierarchicalQos {
            download: DirChain::Hierarchical {
                parents: vec![tier(20, None, 40_000)],
                leaf: None,
            },
            upload: DirChain::Unlimited,
        };
        let o2 = alloc
            .allocate_hierarchical(&needs_2, &WanScope::Default, &cfg)
            .unwrap();
        assert_eq!(o2.evicted.len(), 2);
        // Leaf must be evicted strictly before its parent
        assert_eq!(o2.evicted[0].class_id, o1.leaf_id);
        assert_eq!(o2.evicted[1].class_id, o1.inners_to_provision[0].class_id);

        assert_eq!(alloc.release_ref(active_flat.leaf_id), Some(true));
    }

    #[test]
    fn rollback_chain_respects_shared_nodes_and_frees_unshared_ancestors() {
        let cfg = PoolConfig::default();
        let mut alloc: ClassAllocator<IpAddr> = ClassAllocator::new(200, 210);
        let h1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let h2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        let shared_parent = tier(1, None, 30_000);
        let p1 = HierarchicalQos {
            download: DirChain::Hierarchical {
                parents: vec![shared_parent.clone()],
                leaf: Some(tier(2, Some(h1), 10_000)),
            },
            upload: DirChain::Unlimited,
        };
        let o1 = alloc
            .allocate_hierarchical(&p1, &WanScope::Default, &cfg)
            .unwrap();
        let parent_id = o1.inners_to_provision[0].class_id;
        let parent_key = o1.inners_to_provision[0].key.clone();
        let leaf1_key = o1.leaf_to_provision.unwrap().key;

        // Roll back completely unshared chain -> both leaf and parent removed
        alloc.rollback_chain(o1.leaf_id, Some(&leaf1_key), &[(parent_id, parent_key)]);
        assert_eq!(alloc.active_nodes_snapshot().len(), 0);

        // Allocate p1 + p2 sharing parent, then roll back p2 -> parent must remain with child_slots == 1
        let o1 = alloc
            .allocate_hierarchical(&p1, &WanScope::Default, &cfg)
            .unwrap();
        let parent_id = o1.inners_to_provision[0].class_id;
        let p2 = HierarchicalQos {
            download: DirChain::Hierarchical {
                parents: vec![shared_parent],
                leaf: Some(tier(2, Some(h2), 10_000)),
            },
            upload: DirChain::Unlimited,
        };
        let o2 = alloc
            .allocate_hierarchical(&p2, &WanScope::Default, &cfg)
            .unwrap();
        let leaf2_key = o2.leaf_to_provision.unwrap().key;
        alloc.rollback_chain(o2.leaf_id, Some(&leaf2_key), &[]);
        assert_eq!(alloc.slot(parent_id).unwrap().child_slots, 1);
        assert_eq!(alloc.active_nodes_snapshot().len(), 2);
    }
}
