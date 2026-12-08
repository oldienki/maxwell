use std::collections::{HashMap, HashSet};

use nlink_tc::{HtbClassSpec, LinkInfo};

use crate::allocator::WanScope;
use crate::types::{ClassId, Qos, WanId};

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
pub(crate) struct IfaceTarget {
    pub(crate) ifindex: u32,
    pub(crate) mtu: u32,
    pub(crate) rate_kbps: u32,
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

    pub(crate) fn target_ifaces_for_bucket(&self, qos: Qos, scope: &WanScope) -> Vec<IfaceTarget> {
        let mut targets = Vec::new();
        if let Some(dl_kbps) = qos.download_kbps
            && let Some(lan) = self.ifaces.get(&self.lan_iface)
            && lan.is_up
            && let Some(ifindex) = lan.ifindex
        {
            targets.push(IfaceTarget {
                ifindex,
                mtu: lan.mtu,
                rate_kbps: dl_kbps,
                needs_root: !lan.root_installed,
            });
        }

        if let Some(ul_kbps) = qos.upload_kbps {
            let wans = match scope {
                WanScope::Default => self.default_wans.as_slice(),
                WanScope::Explicit(list) => list.as_ref(),
            };
            for wan in wans {
                if let Some(entry) = self.ifaces.get(wan.as_ref())
                    && entry.is_up
                    && let Some(ifindex) = entry.ifindex
                {
                    targets.push(IfaceTarget {
                        ifindex,
                        mtu: entry.mtu,
                        rate_kbps: ul_kbps,
                        needs_root: !entry.root_installed,
                    });
                }
            }
        }
        targets
    }

    pub(crate) fn desired_spec_for_ifindex(
        &self,
        qos: Qos,
        scope: &WanScope,
        ifindex: u32,
        class_id: ClassId,
    ) -> Option<HtbClassSpec> {
        if let Some(dl_kbps) = qos.download_kbps
            && let Some(lan) = self.ifaces.get(&self.lan_iface)
            && lan.is_up
            && lan.ifindex == Some(ifindex)
        {
            return Some(HtbClassSpec {
                class_id: class_id.get(),
                parent_class_id: None,
                rate_kbps: dl_kbps,
                ceil_kbps: dl_kbps,
                burst_kb: None,
                mtu: lan.mtu,
            });
        }

        if let Some(ul_kbps) = qos.upload_kbps {
            let wans = match scope {
                WanScope::Default => self.default_wans.as_slice(),
                WanScope::Explicit(list) => list.as_ref(),
            };
            for wan in wans {
                if let Some(entry) = self.ifaces.get(wan.as_ref())
                    && entry.is_up
                    && entry.ifindex == Some(ifindex)
                {
                    return Some(HtbClassSpec {
                        class_id: class_id.get(),
                        parent_class_id: None,
                        rate_kbps: ul_kbps,
                        ceil_kbps: ul_kbps,
                        burst_kb: None,
                        mtu: entry.mtu,
                    });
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

    fn link(ifindex: u32, name: &str, is_up: bool, mtu: u32) -> LinkInfo {
        LinkInfo {
            ifindex,
            name: name.to_owned(),
            is_up,
            mtu,
        }
    }

    #[test]
    fn tracks_lan_default_and_explicit_wans_and_targets() {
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

        // Steady-state link update does not force reconcile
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

        let qos = Qos {
            download_kbps: Some(50_000),
            upload_kbps: Some(10_000),
        };
        let def_targets = table.target_ifaces_for_bucket(qos, &WanScope::Default);
        assert_eq!(
            def_targets,
            vec![
                IfaceTarget {
                    ifindex: 10,
                    mtu: 1500,
                    rate_kbps: 50_000,
                    needs_root: false,
                },
                IfaceTarget {
                    ifindex: 20,
                    mtu: 1492,
                    rate_kbps: 10_000,
                    needs_root: false,
                }
            ]
        );

        let spec = table
            .desired_spec_for_ifindex(qos, &WanScope::Default, 20, ClassId::new(100).unwrap())
            .expect("eth0 is target");
        assert_eq!(spec.mtu, 1492);
        assert_eq!(spec.rate_kbps, 10_000);
    }

    #[test]
    fn detects_ifindex_swap_deletion_and_default_wan_failover() {
        let mut table = InterfaceTable::new("br-lan".to_owned(), vec![WanId::from("eth0")]);
        table.apply_link_info(&link(20, "eth0", true, 1492));
        table.mark_root_installed(20);

        // Link recreated with new ifindex -> requires reconcile and clears root_installed
        assert_eq!(
            table.apply_link_info(&link(25, "eth0", true, 1492)),
            LinkTransition::NeedsReconcile(25)
        );

        // Delete by ifindex without name
        assert!(table.apply_link_deleted(25, None));
        assert!(!table.is_up_ifindex(25));

        // Failover from eth0 (now brought back up) to eth1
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

        let ul_only = Qos {
            download_kbps: None,
            upload_kbps: Some(5_000),
        };
        assert!(
            table
                .target_ifaces_for_bucket(ul_only, &WanScope::Default)
                .is_empty()
        );
        assert!(
            table
                .target_ifaces_for_bucket(ul_only, &WanScope::Explicit(Box::new([])))
                .is_empty()
        );
    }
}
