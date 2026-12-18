use std::collections::{HashMap, HashSet};

use nlink_tc::{HtbClassSpec, LinkInfo};

use crate::allocator::{Direction, NodeKey, WanScope};
use crate::types::{ClassId, WanId};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrackedIface {
    pub(crate) name: String,
    pub(crate) ifindex: Option<u32>,
    pub(crate) is_up: bool,
    pub(crate) root_installed: bool,
    pub(crate) mtu: u32,
}

impl TrackedIface {
    fn new(name: String) -> Self {
        Self {
            name,
            ifindex: None,
            is_up: false,
            root_installed: false,
            mtu: 1500,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NodeIfaceTarget {
    pub(crate) ifindex: u32,
    pub(crate) mtu: u32,
    pub(crate) parent_class_id: Option<u16>,
    pub(crate) rate_kbps: u32,
    pub(crate) ceil_kbps: u32,
    pub(crate) burst_kb: Option<u32>,
    pub(crate) is_inner: bool,
    pub(crate) needs_root: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinkTransition {
    Untracked,
    UpdatedNoReconcile,
    NeedsReconcile(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DefaultWansUpdate {
    pub(crate) added_to_probe: Vec<String>,
    pub(crate) affected_up_ifindexes: Vec<u32>,
}

#[derive(Debug)]
pub(crate) struct InterfaceTable {
    lan_iface: String,
    default_wans: Vec<WanId>,
    ifaces: HashMap<String, TrackedIface>,
}

impl InterfaceTable {
    pub(crate) fn new(lan_iface: String, default_wans: Vec<WanId>) -> Self {
        let mut ifaces = HashMap::new();
        ifaces.insert(lan_iface.clone(), TrackedIface::new(lan_iface.clone()));

        let dedup_wans = dedup_wans(default_wans);
        for wan in &dedup_wans {
            ifaces
                .entry(wan.as_ref().to_owned())
                .or_insert_with(|| TrackedIface::new(wan.as_ref().to_owned()));
        }

        Self {
            lan_iface,
            default_wans: dedup_wans,
            ifaces,
        }
    }

    pub(crate) fn register_explicit_wans(&mut self, wans: &[WanId]) -> Vec<String> {
        let mut unseen = Vec::new();
        for wan in wans {
            let name = wan.as_ref();
            if !self.ifaces.contains_key(name) {
                self.ifaces
                    .insert(name.to_owned(), TrackedIface::new(name.to_owned()));
                unseen.push(name.to_owned());
            }
        }
        unseen
    }

    pub(crate) fn apply_link_info(&mut self, info: &LinkInfo) -> LinkTransition {
        let Some(entry) = self.ifaces.get_mut(&info.name) else {
            return LinkTransition::Untracked;
        };

        let ifindex_changed = entry.ifindex != Some(info.ifindex);
        let came_up = (!entry.is_up && info.is_up) || (info.is_up && ifindex_changed);
        let mtu_changed = entry.mtu != info.mtu;

        entry.ifindex = Some(info.ifindex);
        entry.is_up = info.is_up;
        entry.mtu = info.mtu;
        if !info.is_up || ifindex_changed {
            entry.root_installed = false;
        }

        if info.is_up && (came_up || mtu_changed || !entry.root_installed) {
            LinkTransition::NeedsReconcile(info.ifindex)
        } else {
            LinkTransition::UpdatedNoReconcile
        }
    }

    pub(crate) fn apply_link_deleted(&mut self, ifindex: u32, name: Option<&str>) -> bool {
        if let Some(name) = name
            && let Some(entry) = self.ifaces.get_mut(name)
        {
            entry.is_up = false;
            entry.ifindex = None;
            entry.root_installed = false;
            return true;
        }

        for entry in self.ifaces.values_mut() {
            if entry.ifindex == Some(ifindex) {
                entry.is_up = false;
                entry.ifindex = None;
                entry.root_installed = false;
                return true;
            }
        }
        false
    }

    pub(crate) fn mark_down_by_ifindex(&mut self, ifindex: u32) {
        for entry in self.ifaces.values_mut() {
            if entry.ifindex == Some(ifindex) {
                entry.is_up = false;
                entry.ifindex = None;
                entry.root_installed = false;
            }
        }
    }

    pub(crate) fn mark_root_missing(&mut self, ifindex: u32) -> bool {
        let mut should_reconcile = false;
        for entry in self.ifaces.values_mut() {
            if entry.ifindex == Some(ifindex) {
                entry.root_installed = false;
                if entry.is_up {
                    should_reconcile = true;
                }
            }
        }
        should_reconcile
    }

    pub(crate) fn mark_root_installed(&mut self, ifindex: u32) {
        for entry in self.ifaces.values_mut() {
            if entry.ifindex == Some(ifindex) {
                entry.root_installed = true;
            }
        }
    }

    pub(crate) fn set_default_wans(&mut self, wans: Vec<WanId>) -> DefaultWansUpdate {
        let new_wans = dedup_wans(wans);
        let old_set: HashSet<WanId> = self.default_wans.iter().cloned().collect();
        let new_set: HashSet<WanId> = new_wans.iter().cloned().collect();

        let mut added_to_probe = Vec::new();
        let mut affected_up_ifindexes = Vec::new();

        for wan in old_set.difference(&new_set) {
            if let Some(entry) = self.ifaces.get(wan.as_ref())
                && entry.is_up
                && let Some(idx) = entry.ifindex
            {
                affected_up_ifindexes.push(idx);
            }
        }

        for wan in &new_wans {
            let name = wan.as_ref();
            if let Some(entry) = self.ifaces.get(name) {
                if !old_set.contains(wan) && entry.is_up {
                    if let Some(idx) = entry.ifindex {
                        affected_up_ifindexes.push(idx);
                    }
                } else if !old_set.contains(wan) {
                    added_to_probe.push(name.to_owned());
                }
            } else {
                self.ifaces
                    .insert(name.to_owned(), TrackedIface::new(name.to_owned()));
                added_to_probe.push(name.to_owned());
            }
        }

        self.default_wans = new_wans;
        DefaultWansUpdate {
            added_to_probe,
            affected_up_ifindexes,
        }
    }

    fn resolve_wans<'a>(&'a self, scope: &'a WanScope) -> &'a [WanId] {
        match scope {
            WanScope::Default => self.default_wans.as_slice(),
            WanScope::Explicit(list) => list.as_ref(),
        }
    }

    pub(crate) fn target_ifaces_for_node<K>(
        &self,
        key: &NodeKey<K>,
        eff_rate_kbps: u32,
        eff_ceil_kbps: u32,
    ) -> Vec<NodeIfaceTarget> {
        let mut targets = Vec::new();
        match key {
            NodeKey::Inner(inner) => match inner.dir {
                Direction::Download => {
                    if let Some(lan) = self.ifaces.get(&self.lan_iface)
                        && lan.is_up
                        && let Some(ifindex) = lan.ifindex
                    {
                        targets.push(NodeIfaceTarget {
                            ifindex,
                            mtu: lan.mtu,
                            parent_class_id: inner.parent.map(ClassId::get),
                            rate_kbps: eff_rate_kbps,
                            ceil_kbps: eff_ceil_kbps,
                            burst_kb: inner.tier.burst_kb,
                            is_inner: true,
                            needs_root: !lan.root_installed,
                        });
                    }
                }
                Direction::Upload => {
                    for wan in self.resolve_wans(&inner.wans) {
                        if let Some(entry) = self.ifaces.get(wan.as_ref())
                            && entry.is_up
                            && let Some(ifindex) = entry.ifindex
                        {
                            targets.push(NodeIfaceTarget {
                                ifindex,
                                mtu: entry.mtu,
                                parent_class_id: inner.parent.map(ClassId::get),
                                rate_kbps: eff_rate_kbps,
                                ceil_kbps: eff_ceil_kbps,
                                burst_kb: inner.tier.burst_kb,
                                is_inner: true,
                                needs_root: !entry.root_installed,
                            });
                        }
                    }
                }
            },
            NodeKey::Leaf(leaf) => {
                if let Some(dl) = &leaf.download
                    && let Some(lan) = self.ifaces.get(&self.lan_iface)
                    && lan.is_up
                    && let Some(ifindex) = lan.ifindex
                {
                    targets.push(NodeIfaceTarget {
                        ifindex,
                        mtu: lan.mtu,
                        parent_class_id: dl.parent.map(ClassId::get),
                        rate_kbps: dl.eff_rate_kbps,
                        ceil_kbps: dl.eff_ceil_kbps,
                        burst_kb: dl.burst_kb,
                        is_inner: false,
                        needs_root: !lan.root_installed,
                    });
                }
                if let Some(ul) = &leaf.upload {
                    for wan in self.resolve_wans(&leaf.wans) {
                        if let Some(entry) = self.ifaces.get(wan.as_ref())
                            && entry.is_up
                            && let Some(ifindex) = entry.ifindex
                        {
                            targets.push(NodeIfaceTarget {
                                ifindex,
                                mtu: entry.mtu,
                                parent_class_id: ul.parent.map(ClassId::get),
                                rate_kbps: ul.eff_rate_kbps,
                                ceil_kbps: ul.eff_ceil_kbps,
                                burst_kb: ul.burst_kb,
                                is_inner: false,
                                needs_root: !entry.root_installed,
                            });
                        }
                    }
                }
            }
        }
        targets
    }

    pub(crate) fn desired_spec_for_node_on_ifindex<K>(
        &self,
        class_id: ClassId,
        key: &NodeKey<K>,
        eff_rate_kbps: u32,
        eff_ceil_kbps: u32,
        ifindex: u32,
    ) -> Option<(bool, HtbClassSpec)> {
        match key {
            NodeKey::Inner(inner) => match inner.dir {
                Direction::Download => {
                    let lan = self.ifaces.get(&self.lan_iface)?;
                    if lan.is_up && lan.ifindex == Some(ifindex) {
                        return Some((
                            true,
                            HtbClassSpec {
                                class_id: class_id.get(),
                                parent_class_id: inner.parent.map(ClassId::get),
                                rate_kbps: eff_rate_kbps,
                                ceil_kbps: eff_ceil_kbps,
                                burst_kb: inner.tier.burst_kb,
                                mtu: lan.mtu,
                            },
                        ));
                    }
                }
                Direction::Upload => {
                    for wan in self.resolve_wans(&inner.wans) {
                        if let Some(entry) = self.ifaces.get(wan.as_ref())
                            && entry.is_up
                            && entry.ifindex == Some(ifindex)
                        {
                            return Some((
                                true,
                                HtbClassSpec {
                                    class_id: class_id.get(),
                                    parent_class_id: inner.parent.map(ClassId::get),
                                    rate_kbps: eff_rate_kbps,
                                    ceil_kbps: eff_ceil_kbps,
                                    burst_kb: inner.tier.burst_kb,
                                    mtu: entry.mtu,
                                },
                            ));
                        }
                    }
                }
            },
            NodeKey::Leaf(leaf) => {
                if let Some(dl) = &leaf.download
                    && let Some(lan) = self.ifaces.get(&self.lan_iface)
                    && lan.is_up
                    && lan.ifindex == Some(ifindex)
                {
                    return Some((
                        false,
                        HtbClassSpec {
                            class_id: class_id.get(),
                            parent_class_id: dl.parent.map(ClassId::get),
                            rate_kbps: dl.eff_rate_kbps,
                            ceil_kbps: dl.eff_ceil_kbps,
                            burst_kb: dl.burst_kb,
                            mtu: lan.mtu,
                        },
                    ));
                }
                if let Some(ul) = &leaf.upload {
                    for wan in self.resolve_wans(&leaf.wans) {
                        if let Some(entry) = self.ifaces.get(wan.as_ref())
                            && entry.is_up
                            && entry.ifindex == Some(ifindex)
                        {
                            return Some((
                                false,
                                HtbClassSpec {
                                    class_id: class_id.get(),
                                    parent_class_id: ul.parent.map(ClassId::get),
                                    rate_kbps: ul.eff_rate_kbps,
                                    ceil_kbps: ul.eff_ceil_kbps,
                                    burst_kb: ul.burst_kb,
                                    mtu: entry.mtu,
                                },
                            ));
                        }
                    }
                }
            }
        }
        None
    }

    pub(crate) fn tracked_names(&self) -> Vec<String> {
        self.ifaces.keys().cloned().collect()
    }

    pub(crate) fn up_ifindexes(&self) -> Vec<u32> {
        self.ifaces
            .values()
            .filter_map(|entry| entry.is_up.then_some(entry.ifindex).flatten())
            .collect()
    }

    pub(crate) fn is_up_ifindex(&self, ifindex: u32) -> bool {
        self.ifaces
            .values()
            .any(|entry| entry.is_up && entry.ifindex == Some(ifindex))
    }
}

fn dedup_wans(wans: Vec<WanId>) -> Vec<WanId> {
    let mut seen = HashSet::with_capacity(wans.len());
    let mut out = Vec::with_capacity(wans.len());
    for wan in wans {
        if seen.insert(wan.clone()) {
            out.push(wan);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::allocator::{InnerKey, LeafDirBinding, LeafKey};
    use crate::types::{RateTier, ScopeId};
    use std::net::IpAddr;

    fn link(ifindex: u32, name: &str, is_up: bool, mtu: u32) -> LinkInfo {
        LinkInfo {
            ifindex,
            name: name.to_owned(),
            is_up,
            mtu,
        }
    }

    #[test]
    fn tracks_lan_default_and_explicit_wans_and_node_targets() {
        let mut table = InterfaceTable::new(
            "br-lan".to_owned(),
            vec![WanId::from("eth0"), WanId::from("eth0")],
        );

        assert_eq!(
            table.apply_link_info(&link(10, "br-lan", true, 1500)),
            LinkTransition::NeedsReconcile(10)
        );
        assert_eq!(
            table.apply_link_info(&link(20, "eth0", true, 1492)),
            LinkTransition::NeedsReconcile(20)
        );
        table.mark_root_installed(10);
        table.mark_root_installed(20);

        assert_eq!(
            table.apply_link_info(&link(20, "eth0", true, 1492)),
            LinkTransition::UpdatedNoReconcile
        );

        let unseen = table.register_explicit_wans(&[WanId::from("wg0"), WanId::from("eth0")]);
        assert_eq!(unseen, vec!["wg0"]);
        assert_eq!(
            table.apply_link_info(&link(30, "wg0", true, 1420)),
            LinkTransition::NeedsReconcile(30)
        );

        let p_dl = ClassId::new(100).unwrap();
        let p_ul = ClassId::new(101).unwrap();
        let leaf_id = ClassId::new(105).unwrap();

        // Inner(Download) targets LAN only
        let dl_inner = NodeKey::<IpAddr>::Inner(InnerKey {
            dir: Direction::Download,
            parent: None,
            wans: WanScope::Default,
            tier: RateTier {
                scope: ScopeId(1),
                client: None,
                ceil_kbps: 30_000,
                burst_kb: Some(64),
            },
        });
        let dl_targets = table.target_ifaces_for_node(&dl_inner, 30_000, 30_000);
        assert_eq!(dl_targets.len(), 1);
        assert_eq!(dl_targets[0].ifindex, 10);
        assert!(dl_targets[0].is_inner);
        assert_eq!(dl_targets[0].burst_kb, Some(64));

        // Inner(Upload) targets WAN only
        let ul_inner = NodeKey::<IpAddr>::Inner(InnerKey {
            dir: Direction::Upload,
            parent: None,
            wans: WanScope::Default,
            tier: RateTier {
                scope: ScopeId(2),
                client: None,
                ceil_kbps: 5_000,
                burst_kb: None,
            },
        });
        let ul_targets = table.target_ifaces_for_node(&ul_inner, 5_000, 5_000);
        assert_eq!(ul_targets.len(), 1);
        assert_eq!(ul_targets[0].ifindex, 20);
        assert!(ul_targets[0].is_inner);

        // Asymmetric leaf carries independent parent and rates on LAN vs WAN
        let leaf = NodeKey::<IpAddr>::Leaf(LeafKey {
            download: Some(LeafDirBinding {
                parent: Some(p_dl),
                tier: None,
                eff_rate_kbps: 100,
                eff_ceil_kbps: 10_000,
                burst_kb: None,
            }),
            upload: Some(LeafDirBinding {
                parent: Some(p_ul),
                tier: None,
                eff_rate_kbps: 100,
                eff_ceil_kbps: 2_000,
                burst_kb: None,
            }),
            wans: WanScope::Default,
        });
        let (is_inner_lan, lan_spec) = table
            .desired_spec_for_node_on_ifindex(leaf_id, &leaf, 0, 0, 10)
            .expect("LAN spec present");
        assert!(!is_inner_lan);
        assert_eq!(lan_spec.parent_class_id, Some(100));
        assert_eq!(lan_spec.rate_kbps, 100);
        assert_eq!(lan_spec.ceil_kbps, 10_000);

        let (is_inner_wan, wan_spec) = table
            .desired_spec_for_node_on_ifindex(leaf_id, &leaf, 0, 0, 20)
            .expect("WAN spec present");
        assert!(!is_inner_wan);
        assert_eq!(wan_spec.parent_class_id, Some(101));
        assert_eq!(wan_spec.rate_kbps, 100);
        assert_eq!(wan_spec.ceil_kbps, 2_000);
        assert_eq!(wan_spec.mtu, 1492);
    }

    #[test]
    fn detects_ifindex_swap_deletion_and_default_wan_failover() {
        let mut table = InterfaceTable::new("br-lan".to_owned(), vec![WanId::from("eth0")]);
        table.apply_link_info(&link(20, "eth0", true, 1492));
        table.mark_root_installed(20);

        assert_eq!(
            table.apply_link_info(&link(25, "eth0", true, 1492)),
            LinkTransition::NeedsReconcile(25)
        );

        assert!(table.apply_link_deleted(25, None));
        assert!(!table.is_up_ifindex(25));

        table.apply_link_info(&link(25, "eth0", true, 1492));
        let upd = table.set_default_wans(vec![WanId::from("eth1")]);
        assert_eq!(upd.added_to_probe, vec!["eth1"]);
        assert_eq!(upd.affected_up_ifindexes, vec![25]);
    }

    #[test]
    fn ignores_unknown_links_and_empty_wan_scopes() {
        let mut table = InterfaceTable::new("br-lan".to_owned(), Vec::new());
        table.apply_link_info(&link(10, "br-lan", true, 1500));

        assert_eq!(
            table.apply_link_info(&link(99, "docker0", true, 1500)),
            LinkTransition::Untracked
        );
        assert!(!table.apply_link_deleted(99, Some("docker0")));
        assert!(!table.mark_root_missing(99));

        let ul_only = NodeKey::<IpAddr>::Leaf(LeafKey {
            download: None,
            upload: Some(LeafDirBinding {
                parent: None,
                tier: None,
                eff_rate_kbps: 5_000,
                eff_ceil_kbps: 5_000,
                burst_kb: None,
            }),
            wans: WanScope::Default,
        });
        assert!(table.target_ifaces_for_node(&ul_only, 0, 0).is_empty());

        let ul_explicit_empty = NodeKey::<IpAddr>::Leaf(LeafKey {
            download: None,
            upload: Some(LeafDirBinding {
                parent: None,
                tier: None,
                eff_rate_kbps: 5_000,
                eff_ceil_kbps: 5_000,
                burst_kb: None,
            }),
            wans: WanScope::Explicit(Box::new([])),
        });
        assert!(
            table
                .target_ifaces_for_node(&ul_explicit_empty, 0, 0)
                .is_empty()
        );
    }
}
