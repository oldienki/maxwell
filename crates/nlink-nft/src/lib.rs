//! Minimal async Netlink client for configuring Linux `nf_tables`
//! tables, dynamic timeout sets, chains, and filtering/queue rules.

mod nlmsg;
mod proto;
mod socket;

use nlmsg::{MsgBuilder, validate_ifname_pattern};
use proto::*;
pub use socket::{NftError, NftSocket};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// Netfilter table family (`NFPROTO_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Inet,
    Ip,
    Ip6,
    Bridge,
}

impl Family {
    fn as_u8(self) -> u8 {
        match self {
            Family::Inet => NFPROTO_INET,
            Family::Ip => NFPROTO_IPV4,
            Family::Ip6 => NFPROTO_IPV6,
            Family::Bridge => NFPROTO_BRIDGE,
        }
    }
}

/// Netfilter hook point for base chains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hook {
    Ingress,
    Prerouting,
    Input,
    Forward,
    Output,
    Postrouting,
}

impl Hook {
    fn as_u32(self) -> u32 {
        match self {
            Hook::Ingress => NF_INET_INGRESS,
            Hook::Prerouting => NF_INET_PRE_ROUTING,
            Hook::Input => NF_INET_LOCAL_IN,
            Hook::Forward => NF_INET_FORWARD,
            Hook::Output => NF_INET_LOCAL_OUT,
            Hook::Postrouting => NF_INET_POST_ROUTING,
        }
    }
}

/// Data type definition for `nf_tables` set keys, including concatenated tuples.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyType {
    Ipv4Addr,
    Ipv6Addr,
    InetService,
    InetProto,
    Concat(Vec<KeyType>),
}

impl KeyType {
    fn code_and_len(&self) -> (u32, u32) {
        match self {
            KeyType::Ipv4Addr => (TYPE_IPADDR, 4),
            KeyType::Ipv6Addr => (TYPE_IP6ADDR, 16),
            KeyType::InetService => (TYPE_INET_SERVICE, 2),
            KeyType::InetProto => (TYPE_INET_PROTOCOL, 1),
            KeyType::Concat(parts) => {
                let mut combined_type = 0u32;
                let mut total_len = 0u32;
                for part in parts {
                    let (t, l) = part.code_and_len();
                    combined_type = (combined_type << TYPE_BITMASK) | t;
                    // Each component in a kernel concat register is padded to 4 bytes
                    total_len += (l + 3) & !3;
                }
                (combined_type, total_len)
            }
        }
    }
}

/// Typed key value serialized into Big-Endian `nf_tables` set element format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyValue {
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Port(u16),
    Proto(u8),
    Concat(Vec<KeyValue>),
}

impl KeyValue {
    fn serialize(&self, out: &mut Vec<u8>) {
        match self {
            KeyValue::Ipv4(ip) => out.extend_from_slice(&ip.octets()),
            KeyValue::Ipv6(ip) => out.extend_from_slice(&ip.octets()),
            KeyValue::Port(p) => out.extend_from_slice(&p.to_be_bytes()),
            KeyValue::Proto(p) => out.push(*p),
            KeyValue::Concat(parts) => {
                for p in parts {
                    let start = out.len();
                    p.serialize(out);
                    let len = out.len() - start;
                    // Pad each concat element to a 4-byte register boundary
                    let pad = ((len + 3) & !3) - len;
                    out.extend(std::iter::repeat_n(0u8, pad));
                }
            }
        }
    }
}

/// Specification for creating an `nf_tables` set.
#[derive(Debug, Clone)]
pub struct SetSpec {
    pub name: String,
    pub key: KeyType,
    pub size: u32,
    pub dynamic: bool,
    pub interval: bool,
    pub timeout: Option<Duration>,
}

/// Specification for creating a base chain attached to a Netfilter hook.
#[derive(Debug, Clone)]
pub struct ChainSpec {
    pub name: String,
    pub hook: Hook,
    pub priority: i32,
    pub policy_accept: bool,
}

/// Specification for creating a non-base (unhooked) `nf_tables` chain.
#[derive(Debug, Clone)]
pub struct PlainChainSpec {
    pub name: String,
}

/// Packet header or metadata field extracted into an `nf_tables` VM register.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketField {
    Ipv4Src,
    Ipv4Dst,
    Ipv6Src,
    Ipv6Dst,
    L4SrcPort,
    L4DstPort,
    L4Proto,
}

impl PacketField {
    fn reg_words(self) -> u32 {
        match self {
            PacketField::Ipv6Src | PacketField::Ipv6Dst => 4,
            PacketField::Ipv4Src
            | PacketField::Ipv4Dst
            | PacketField::L4SrcPort
            | PacketField::L4DstPort
            | PacketField::L4Proto => 1,
        }
    }

    fn byte_len(self) -> u32 {
        match self {
            PacketField::Ipv6Src | PacketField::Ipv6Dst => 16,
            PacketField::Ipv4Src | PacketField::Ipv4Dst => 4,
            PacketField::L4SrcPort | PacketField::L4DstPort => 2,
            PacketField::L4Proto => 1,
        }
    }
}

/// High-level statement compiled into `nf_tables` VM expressions.
#[derive(Debug, Clone)]
pub enum Stmt {
    /// Matches the input interface by its primary name, or by a prefix with a trailing `*`.
    ///
    /// The name or prefix holds 1 to 15 bytes. The kernel never matches an altname.
    MatchIifName {
        name: String,
        invert: bool,
    },
    /// Matches the output interface. See [`Stmt::MatchIifName`] for the name rules.
    MatchOifName {
        name: String,
        invert: bool,
    },
    MatchNfProto(u8),
    MatchL4Proto(u8),
    MatchL4ProtoSet(Vec<u8>),
    LookupSet {
        fields: Vec<PacketField>,
        set_name: String,
    },
    MatchCtMark {
        mask: u32,
        value: u32,
    },
    MatchCtPacketsGt(u64),
    MatchCtPacketsLte(u64),
    SetCtMark {
        mask: u32,
        value: u32,
    },
    Counter,
    Accept,
    Drop,
    Return,
    Jump {
        chain: String,
    },
    Goto {
        chain: String,
    },
    RejectTcpReset,
    RejectIcmpUnreach,
    CopyMetaMarkToCtMark {
        mask: u32,
    },
    CtMarkClassToPriority {
        class_mask: u32,
        class_shift: u8,
        major: u16,
    },
    Queue {
        num: u16,
        total: u16,
        bypass: bool,
        fanout: bool,
    },
    /// Queues packets to a dynamic queue number computed as
    /// `jhash(field, seed) % total + num` (Linux kernel >= 5.10, `NFTA_QUEUE_SREG_QNUM`).
    QueueByHash {
        field: PacketField,
        num: u16,
        total: u16,
        seed: u32,
        bypass: bool,
    },
}

/// Ordered sequence of statements forming a single `nf_tables` rule.
#[derive(Debug, Clone)]
pub struct RuleSpec {
    pub stmts: Vec<Stmt>,
}

/// Detached atomic batch transaction builder for `nf_tables` (`Send + 'static`).
///
/// Build a batch offline with [`NftBatch::new`] and submit it with [`NftSocket::commit`].
pub struct NftBatch {
    msg: MsgBuilder,
    msg_offsets: Vec<usize>,
    set_id_counter: u32,
    last_inner_msg: Option<(usize, u32)>,
}

impl Default for NftBatch {
    fn default() -> Self {
        Self::new()
    }
}

impl NftBatch {
    /// Starts an empty atomic `NFNL_MSG_BATCH_BEGIN` ... `NFNL_MSG_BATCH_END` transaction.
    pub fn new() -> Self {
        let mut batch = Self {
            msg: MsgBuilder::new(),
            msg_offsets: Vec::new(),
            set_id_counter: 1,
            last_inner_msg: None,
        };
        let (start, _) =
            batch.begin_msg(NFNL_MSG_BATCH_BEGIN, NLM_F_REQUEST, 0, NFNL_SUBSYS_NFTABLES);
        batch.msg.end_msg(start);
        batch
    }

    /// Returns `true` if no inner `nf_tables` operations have been added to this batch.
    pub fn is_empty(&self) -> bool {
        self.last_inner_msg.is_none()
    }

    /// Number of Netlink sequence numbers consumed by this batch (including `BATCH_END`).
    pub(crate) fn seq_count(&self) -> u32 {
        (self.msg_offsets.len() + 1) as u32
    }

    fn begin_msg(&mut self, msg_type: u16, flags: u16, family: u8, res_id: u16) -> (usize, u32) {
        let rel_idx = self.msg_offsets.len() as u32;
        let start = self.msg.begin_nfmsg(msg_type, flags, 0, family, res_id);
        self.msg_offsets.push(start);
        (start, rel_idx)
    }

    fn alloc_set_id(&mut self) -> u32 {
        let id = self.set_id_counter;
        self.set_id_counter += 1;
        id
    }

    fn record_inner_msg(&mut self, start: usize, rel_idx: u32) {
        self.last_inner_msg = Some((start, rel_idx));
    }

    pub fn add_table(&mut self, family: Family, name: &str) -> &mut Self {
        let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWTABLE;
        let (s, idx) = self.begin_msg(t, NLM_F_REQUEST | NLM_F_CREATE, family.as_u8(), 0);
        self.msg.put_str(NFTA_TABLE_NAME, name);
        self.msg.end_msg(s);
        self.record_inner_msg(s, idx);
        self
    }

    pub fn del_table(&mut self, family: Family, name: &str) -> &mut Self {
        let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DELTABLE;
        let (s, idx) = self.begin_msg(t, NLM_F_REQUEST, family.as_u8(), 0);
        self.msg.put_str(NFTA_TABLE_NAME, name);
        self.msg.end_msg(s);
        self.record_inner_msg(s, idx);
        self
    }

    /// Enqueues an idempotent `NFT_MSG_DESTROYTABLE` (`ENOENT`-safe on Linux >= 6.3).
    pub fn destroy_table(&mut self, family: Family, name: &str) -> &mut Self {
        let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DESTROYTABLE;
        let (s, idx) = self.begin_msg(t, NLM_F_REQUEST, family.as_u8(), 0);
        self.msg.put_str(NFTA_TABLE_NAME, name);
        self.msg.end_msg(s);
        self.record_inner_msg(s, idx);
        self
    }

    pub fn add_set(&mut self, family: Family, table: &str, spec: &SetSpec) -> &mut Self {
        let set_id = self.alloc_set_id();

        let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSET;
        let (s, idx) = self.begin_msg(t, NLM_F_REQUEST | NLM_F_CREATE, family.as_u8(), 0);
        self.msg.put_str(NFTA_SET_TABLE, table);
        self.msg.put_str(NFTA_SET_NAME, &spec.name);
        self.msg.put_u32_be(NFTA_SET_ID, set_id);

        let mut flags = 0u32;
        if spec.dynamic {
            flags |= NFT_SET_EVAL;
        }
        if spec.interval {
            flags |= NFT_SET_INTERVAL;
        }
        if spec.timeout.is_some() {
            flags |= NFT_SET_TIMEOUT;
        }
        if matches!(spec.key, KeyType::Concat(_)) {
            flags |= NFT_SET_CONCAT;
        }
        if flags != 0 {
            self.msg.put_u32_be(NFTA_SET_FLAGS, flags);
        }

        let (key_type, key_len) = spec.key.code_and_len();
        self.msg.put_u32_be(NFTA_SET_KEY_TYPE, key_type);
        self.msg.put_u32_be(NFTA_SET_KEY_LEN, key_len);

        if let Some(ttl) = spec.timeout {
            self.msg
                .put_u64_be(NFTA_SET_TIMEOUT, ttl.as_millis() as u64);
            self.msg.put_u32_be(NFTA_SET_GC_INTERVAL, 10_000);
        }

        if spec.size > 0 || matches!(spec.key, KeyType::Concat(_)) {
            let desc = self.msg.begin_nested(NFTA_SET_DESC);
            if spec.size > 0 {
                self.msg.put_u32_be(NFTA_SET_DESC_SIZE, spec.size);
            }
            if let KeyType::Concat(parts) = &spec.key {
                let concat = self.msg.begin_nested(NFTA_SET_DESC_CONCAT);
                for part in parts {
                    let (_, l) = part.code_and_len();
                    let elem = self.msg.begin_nested(NFTA_LIST_ELEM);
                    self.msg.put_u32_be(NFTA_SET_FIELD_LEN, (l + 3) & !3);
                    self.msg.end_nested(elem);
                }
                self.msg.end_nested(concat);
            }
            self.msg.end_nested(desc);
        }

        self.msg.end_msg(s);
        self.record_inner_msg(s, idx);
        self
    }

    pub fn add_chain(&mut self, family: Family, table: &str, spec: &ChainSpec) -> &mut Self {
        let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWCHAIN;
        let (s, idx) = self.begin_msg(t, NLM_F_REQUEST | NLM_F_CREATE, family.as_u8(), 0);
        self.msg.put_str(NFTA_CHAIN_TABLE, table);
        self.msg.put_str(NFTA_CHAIN_NAME, &spec.name);
        self.msg.put_str(NFTA_CHAIN_TYPE, "filter");
        self.msg.put_u32_be(
            NFTA_CHAIN_POLICY,
            if spec.policy_accept {
                NF_ACCEPT
            } else {
                NF_DROP
            },
        );

        let hook = self.msg.begin_nested(NFTA_CHAIN_HOOK);
        self.msg.put_u32_be(NFTA_HOOK_HOOKNUM, spec.hook.as_u32());
        self.msg
            .put_u32_be(NFTA_HOOK_PRIORITY, spec.priority as u32);
        self.msg.end_nested(hook);

        self.msg.end_msg(s);
        self.record_inner_msg(s, idx);
        self
    }

    /// Creates an unhooked regular chain suitable as a `Jump` or `Goto` target.
    pub fn add_plain_chain(
        &mut self,
        family: Family,
        table: &str,
        spec: &PlainChainSpec,
    ) -> &mut Self {
        let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWCHAIN;
        let (s, idx) = self.begin_msg(t, NLM_F_REQUEST | NLM_F_CREATE, family.as_u8(), 0);
        self.msg.put_str(NFTA_CHAIN_TABLE, table);
        self.msg.put_str(NFTA_CHAIN_NAME, &spec.name);
        self.msg.end_msg(s);
        self.record_inner_msg(s, idx);
        self
    }

    pub fn del_chain(&mut self, family: Family, table: &str, chain: &str) -> &mut Self {
        let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DELCHAIN;
        let (s, idx) = self.begin_msg(t, NLM_F_REQUEST, family.as_u8(), 0);
        self.msg.put_str(NFTA_CHAIN_TABLE, table);
        self.msg.put_str(NFTA_CHAIN_NAME, chain);
        self.msg.end_msg(s);
        self.record_inner_msg(s, idx);
        self
    }

    /// Enqueues an idempotent `NFT_MSG_DESTROYCHAIN` (`ENOENT`-safe on Linux >= 6.3).
    pub fn destroy_chain(&mut self, family: Family, table: &str, chain: &str) -> &mut Self {
        let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DESTROYCHAIN;
        let (s, idx) = self.begin_msg(t, NLM_F_REQUEST, family.as_u8(), 0);
        self.msg.put_str(NFTA_CHAIN_TABLE, table);
        self.msg.put_str(NFTA_CHAIN_NAME, chain);
        self.msg.end_msg(s);
        self.record_inner_msg(s, idx);
        self
    }

    /// Flushes all rules inside `chain` via `NFT_MSG_DELRULE`.
    pub fn flush_chain_rules(&mut self, family: Family, table: &str, chain: &str) -> &mut Self {
        let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DELRULE;
        let (s, idx) = self.begin_msg(t, NLM_F_REQUEST, family.as_u8(), 0);
        self.msg.put_str(NFTA_RULE_TABLE, table);
        self.msg.put_str(NFTA_RULE_CHAIN, chain);
        self.msg.end_msg(s);
        self.record_inner_msg(s, idx);
        self
    }

    pub fn del_set(&mut self, family: Family, table: &str, set: &str) -> &mut Self {
        let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DELSET;
        let (s, idx) = self.begin_msg(t, NLM_F_REQUEST, family.as_u8(), 0);
        self.msg.put_str(NFTA_SET_TABLE, table);
        self.msg.put_str(NFTA_SET_NAME, set);
        self.msg.end_msg(s);
        self.record_inner_msg(s, idx);
        self
    }

    /// Enqueues an idempotent `NFT_MSG_DESTROYSET` (`ENOENT`-safe on Linux >= 6.3).
    pub fn destroy_set(&mut self, family: Family, table: &str, set: &str) -> &mut Self {
        let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DESTROYSET;
        let (s, idx) = self.begin_msg(t, NLM_F_REQUEST, family.as_u8(), 0);
        self.msg.put_str(NFTA_SET_TABLE, table);
        self.msg.put_str(NFTA_SET_NAME, set);
        self.msg.end_msg(s);
        self.record_inner_msg(s, idx);
        self
    }

    /// Removes every element of a set: `NFT_MSG_DELSETELEM` without an element list.
    ///
    /// With elements added in the same batch, the set changes atomically: no packet sees it
    /// empty.
    pub fn flush_set(&mut self, family: Family, table: &str, set: &str) -> &mut Self {
        let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DELSETELEM;
        let (s, idx) = self.begin_msg(t, NLM_F_REQUEST, family.as_u8(), 0);
        self.msg.put_str(NFTA_SET_ELEM_LIST_TABLE, table);
        self.msg.put_str(NFTA_SET_ELEM_LIST_SET, set);
        self.msg.end_msg(s);
        self.record_inner_msg(s, idx);
        self
    }

    /// Inserts sorted, non-overlapping inclusive `(start, end)` intervals into an interval set.
    pub fn add_interval_elems(
        &mut self,
        family: Family,
        table: &str,
        set: &str,
        intervals: &[(KeyValue, KeyValue)],
    ) -> Result<&mut Self, NftError> {
        let encoded = encode_interval_elems(intervals)?;
        for chunk in encoded.chunks(256) {
            let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSETELEM;
            let (s, idx) = self.begin_msg(
                t,
                NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE,
                family.as_u8(),
                0,
            );
            self.msg.put_str(NFTA_SET_ELEM_LIST_TABLE, table);
            self.msg.put_str(NFTA_SET_ELEM_LIST_SET, set);

            let list = self.msg.begin_nested(NFTA_SET_ELEM_LIST_ELEMENTS);
            for (key_bytes, is_end) in chunk {
                let elem = self.msg.begin_nested(NFTA_LIST_ELEM);
                let k = self.msg.begin_nested(NFTA_SET_ELEM_KEY);
                self.msg.put_attr(NFTA_DATA_VALUE, key_bytes);
                self.msg.end_nested(k);
                if *is_end {
                    self.msg
                        .put_u32_be(NFTA_SET_ELEM_FLAGS, NFT_SET_ELEM_INTERVAL_END);
                }
                self.msg.end_nested(elem);
            }
            self.msg.end_nested(list);
            self.msg.end_msg(s);
            self.record_inner_msg(s, idx);
        }
        Ok(self)
    }

    pub fn add_set_elem(
        &mut self,
        family: Family,
        table: &str,
        set: &str,
        key: &KeyValue,
        timeout: Option<Duration>,
    ) -> &mut Self {
        let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSETELEM;
        let (s, idx) = self.begin_msg(
            t,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE,
            family.as_u8(),
            0,
        );
        self.msg.put_str(NFTA_SET_ELEM_LIST_TABLE, table);
        self.msg.put_str(NFTA_SET_ELEM_LIST_SET, set);

        let list = self.msg.begin_nested(NFTA_SET_ELEM_LIST_ELEMENTS);
        let elem = self.msg.begin_nested(NFTA_LIST_ELEM);

        let mut raw_key = Vec::with_capacity(32);
        key.serialize(&mut raw_key);
        let k = self.msg.begin_nested(NFTA_SET_ELEM_KEY);
        self.msg.put_attr(NFTA_DATA_VALUE, &raw_key);
        self.msg.end_nested(k);

        if let Some(ttl) = timeout {
            self.msg
                .put_u64_be(NFTA_SET_ELEM_TIMEOUT, ttl.as_millis() as u64);
        }

        self.msg.end_nested(elem);
        self.msg.end_nested(list);
        self.msg.end_msg(s);
        self.record_inner_msg(s, idx);
        self
    }

    pub fn del_set_elem(
        &mut self,
        family: Family,
        table: &str,
        set: &str,
        key: &KeyValue,
    ) -> &mut Self {
        let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DELSETELEM;
        let (s, idx) = self.begin_msg(t, NLM_F_REQUEST, family.as_u8(), 0);
        self.msg.put_str(NFTA_SET_ELEM_LIST_TABLE, table);
        self.msg.put_str(NFTA_SET_ELEM_LIST_SET, set);

        let list = self.msg.begin_nested(NFTA_SET_ELEM_LIST_ELEMENTS);
        let elem = self.msg.begin_nested(NFTA_LIST_ELEM);
        let mut raw_key = Vec::with_capacity(32);
        key.serialize(&mut raw_key);
        let k = self.msg.begin_nested(NFTA_SET_ELEM_KEY);
        self.msg.put_attr(NFTA_DATA_VALUE, &raw_key);
        self.msg.end_nested(k);
        self.msg.end_nested(elem);
        self.msg.end_nested(list);
        self.msg.end_msg(s);
        self.record_inner_msg(s, idx);
        self
    }

    /// Creates an anonymous constant set inside the batch and returns its batch-local ID.
    ///
    /// The kernel expands [`ANON_SET_NAME`] to a free name, so later messages of the batch
    /// find the set by this ID.
    fn add_anon_proto_set(&mut self, family: Family, table: &str, protos: &[u8]) -> u32 {
        let set_id = self.alloc_set_id();

        let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSET;
        let (s, _) = self.begin_msg(t, NLM_F_REQUEST | NLM_F_CREATE, family.as_u8(), 0);
        self.msg.put_str(NFTA_SET_TABLE, table);
        self.msg.put_str(NFTA_SET_NAME, ANON_SET_NAME);
        self.msg.put_u32_be(NFTA_SET_ID, set_id);
        self.msg
            .put_u32_be(NFTA_SET_FLAGS, NFT_SET_ANONYMOUS | NFT_SET_CONSTANT);
        self.msg.put_u32_be(NFTA_SET_KEY_TYPE, TYPE_INET_PROTOCOL);
        self.msg.put_u32_be(NFTA_SET_KEY_LEN, 1);
        self.msg.end_msg(s);

        let te = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSETELEM;
        let (se, _) = self.begin_msg(te, NLM_F_REQUEST | NLM_F_CREATE, family.as_u8(), 0);
        self.msg.put_str(NFTA_SET_ELEM_LIST_TABLE, table);
        self.msg.put_str(NFTA_SET_ELEM_LIST_SET, ANON_SET_NAME);
        self.msg.put_u32_be(NFTA_SET_ELEM_LIST_SET_ID, set_id);
        let list = self.msg.begin_nested(NFTA_SET_ELEM_LIST_ELEMENTS);
        for &p in protos {
            let elem = self.msg.begin_nested(NFTA_LIST_ELEM);
            let k = self.msg.begin_nested(NFTA_SET_ELEM_KEY);
            self.msg.put_attr(NFTA_DATA_VALUE, &[p]);
            self.msg.end_nested(k);
            self.msg.end_nested(elem);
        }
        self.msg.end_nested(list);
        self.msg.end_msg(se);

        set_id
    }

    /// Appends a rule to `chain`.
    ///
    /// # Errors
    ///
    /// [`NftError::InvalidSpec`] when an interface name in `rule` is not valid. The batch does
    /// not contain the rejected rule. Discard the batch, unless the ruleset is correct without it.
    pub fn add_rule(
        &mut self,
        family: Family,
        table: &str,
        chain: &str,
        rule: &RuleSpec,
    ) -> Result<&mut Self, NftError> {
        // Validate first, so that an error leaves the batch unchanged.
        for stmt in &rule.stmts {
            if let Stmt::MatchIifName { name, .. } | Stmt::MatchOifName { name, .. } = stmt {
                validate_ifname_pattern(name)?;
            }
        }

        // Pre-create any anonymous sets required by statements in this rule
        let mut anon_sets = Vec::new();
        for stmt in &rule.stmts {
            if let Stmt::MatchL4ProtoSet(protos) = stmt {
                anon_sets.push(self.add_anon_proto_set(family, table, protos));
            }
        }

        let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE;
        let (s, idx) = self.begin_msg(
            t,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_APPEND,
            family.as_u8(),
            0,
        );
        self.msg.put_str(NFTA_RULE_TABLE, table);
        self.msg.put_str(NFTA_RULE_CHAIN, chain);

        let mut anon_iter = anon_sets.into_iter();
        let exprs = self.msg.begin_nested(NFTA_RULE_EXPRESSIONS);
        for stmt in &rule.stmts {
            emit_stmt(&mut self.msg, stmt, &mut anon_iter);
        }
        self.msg.end_nested(exprs);
        self.msg.end_msg(s);
        self.record_inner_msg(s, idx);
        Ok(self)
    }

    pub(crate) fn finish_bytes(mut self, base_seq: u32) -> (Vec<u8>, u32, Option<u32>) {
        for (i, &start) in self.msg_offsets.iter().enumerate() {
            self.msg.set_seq(start, base_seq.wrapping_add(i as u32));
        }
        let ack_seq = if let Some((start, rel_idx)) = self.last_inner_msg {
            self.msg.set_flags(start, NLM_F_ACK);
            Some(base_seq.wrapping_add(rel_idx))
        } else {
            None
        };
        let end_seq = base_seq.wrapping_add(self.msg_offsets.len() as u32);
        let end = self.msg.begin_nfmsg(
            NFNL_MSG_BATCH_END,
            NLM_F_REQUEST,
            end_seq,
            0,
            NFNL_SUBSYS_NFTABLES,
        );
        self.msg.end_msg(end);
        (self.msg.into_bytes(), base_seq, ack_seq)
    }
}

fn emit_expr<F: FnOnce(&mut MsgBuilder)>(msg: &mut MsgBuilder, name: &str, f: F) {
    let elem = msg.begin_nested(NFTA_LIST_ELEM);
    msg.put_str(NFTA_EXPR_NAME, name);
    let data = msg.begin_nested(NFTA_EXPR_DATA);
    f(msg);
    msg.end_nested(data);
    msg.end_nested(elem);
}

fn emit_stmt<I: Iterator<Item = u32>>(msg: &mut MsgBuilder, stmt: &Stmt, anon_sets: &mut I) {
    match stmt {
        Stmt::MatchIifName { name, invert } => {
            emit_expr(msg, "meta", |m| {
                m.put_u32_be(NFTA_META_KEY, NFT_META_IIFNAME);
                m.put_u32_be(NFTA_META_DREG, NFT_REG32_00);
            });
            emit_expr(msg, "cmp", |m| {
                m.put_u32_be(NFTA_CMP_SREG, NFT_REG32_00);
                m.put_u32_be(NFTA_CMP_OP, if *invert { NFT_CMP_NEQ } else { NFT_CMP_EQ });
                let d = m.begin_nested(NFTA_CMP_DATA);
                m.put_ifname_pattern(NFTA_DATA_VALUE, name);
                m.end_nested(d);
            });
        }
        Stmt::MatchOifName { name, invert } => {
            emit_expr(msg, "meta", |m| {
                m.put_u32_be(NFTA_META_KEY, NFT_META_OIFNAME);
                m.put_u32_be(NFTA_META_DREG, NFT_REG32_00);
            });
            emit_expr(msg, "cmp", |m| {
                m.put_u32_be(NFTA_CMP_SREG, NFT_REG32_00);
                m.put_u32_be(NFTA_CMP_OP, if *invert { NFT_CMP_NEQ } else { NFT_CMP_EQ });
                let d = m.begin_nested(NFTA_CMP_DATA);
                m.put_ifname_pattern(NFTA_DATA_VALUE, name);
                m.end_nested(d);
            });
        }
        Stmt::MatchNfProto(proto) => {
            emit_expr(msg, "meta", |m| {
                m.put_u32_be(NFTA_META_KEY, NFT_META_NFPROTO);
                m.put_u32_be(NFTA_META_DREG, NFT_REG32_00);
            });
            emit_expr(msg, "cmp", |m| {
                m.put_u32_be(NFTA_CMP_SREG, NFT_REG32_00);
                m.put_u32_be(NFTA_CMP_OP, NFT_CMP_EQ);
                let d = m.begin_nested(NFTA_CMP_DATA);
                m.put_attr(NFTA_DATA_VALUE, &[*proto]);
                m.end_nested(d);
            });
        }
        Stmt::MatchL4Proto(proto) => {
            emit_expr(msg, "meta", |m| {
                m.put_u32_be(NFTA_META_KEY, NFT_META_L4PROTO);
                m.put_u32_be(NFTA_META_DREG, NFT_REG32_00);
            });
            emit_expr(msg, "cmp", |m| {
                m.put_u32_be(NFTA_CMP_SREG, NFT_REG32_00);
                m.put_u32_be(NFTA_CMP_OP, NFT_CMP_EQ);
                let d = m.begin_nested(NFTA_CMP_DATA);
                m.put_attr(NFTA_DATA_VALUE, &[*proto]);
                m.end_nested(d);
            });
        }
        Stmt::MatchL4ProtoSet(_) => {
            let set_id = anon_sets
                .next()
                .expect("missing pre-allocated anonymous set for MatchL4ProtoSet");
            emit_expr(msg, "meta", |m| {
                m.put_u32_be(NFTA_META_KEY, NFT_META_L4PROTO);
                m.put_u32_be(NFTA_META_DREG, NFT_REG32_00);
            });
            emit_expr(msg, "lookup", |m| {
                m.put_str(NFTA_LOOKUP_SET, ANON_SET_NAME);
                m.put_u32_be(NFTA_LOOKUP_SREG, NFT_REG32_00);
                m.put_u32_be(NFTA_LOOKUP_SET_ID, set_id);
            });
        }
        Stmt::LookupSet { fields, set_name } => {
            let mut reg = NFT_REG32_00;
            for f in fields {
                emit_load_field(msg, *f, reg);
                reg += f.reg_words();
            }
            emit_expr(msg, "lookup", |m| {
                m.put_str(NFTA_LOOKUP_SET, set_name);
                m.put_u32_be(NFTA_LOOKUP_SREG, NFT_REG32_00);
            });
        }
        Stmt::MatchCtMark { mask, value } => {
            emit_expr(msg, "ct", |m| {
                m.put_u32_be(NFTA_CT_KEY, NFT_CT_MARK);
                m.put_u32_be(NFTA_CT_DREG, NFT_REG32_00);
            });
            if *mask != u32::MAX {
                emit_expr(msg, "bitwise", |m| {
                    m.put_u32_be(NFTA_BITWISE_SREG, NFT_REG32_00);
                    m.put_u32_be(NFTA_BITWISE_DREG, NFT_REG32_00);
                    m.put_u32_be(NFTA_BITWISE_LEN, 4);
                    m.put_u32_be(NFTA_BITWISE_OP, NFT_BITWISE_BOOL);
                    let mk = m.begin_nested(NFTA_BITWISE_MASK);
                    m.put_attr(NFTA_DATA_VALUE, &mask.to_ne_bytes());
                    m.end_nested(mk);
                    let xr = m.begin_nested(NFTA_BITWISE_XOR);
                    m.put_attr(NFTA_DATA_VALUE, &0u32.to_ne_bytes());
                    m.end_nested(xr);
                });
            }
            emit_expr(msg, "cmp", |m| {
                m.put_u32_be(NFTA_CMP_SREG, NFT_REG32_00);
                m.put_u32_be(NFTA_CMP_OP, NFT_CMP_EQ);
                let d = m.begin_nested(NFTA_CMP_DATA);
                m.put_attr(NFTA_DATA_VALUE, &value.to_ne_bytes());
                m.end_nested(d);
            });
        }
        Stmt::MatchCtPacketsGt(threshold) => {
            emit_ct_packets_cmp(msg, NFT_CMP_GT, *threshold);
        }
        Stmt::MatchCtPacketsLte(threshold) => {
            emit_ct_packets_cmp(msg, NFT_CMP_LTE, *threshold);
        }
        Stmt::SetCtMark { mask, value } => {
            emit_expr(msg, "ct", |m| {
                m.put_u32_be(NFTA_CT_KEY, NFT_CT_MARK);
                m.put_u32_be(NFTA_CT_DREG, NFT_REG32_00);
            });
            emit_expr(msg, "bitwise", |m| {
                m.put_u32_be(NFTA_BITWISE_SREG, NFT_REG32_00);
                m.put_u32_be(NFTA_BITWISE_DREG, NFT_REG32_00);
                m.put_u32_be(NFTA_BITWISE_LEN, 4);
                m.put_u32_be(NFTA_BITWISE_OP, NFT_BITWISE_BOOL);
                let inv_mask = !mask;
                let mk = m.begin_nested(NFTA_BITWISE_MASK);
                m.put_attr(NFTA_DATA_VALUE, &inv_mask.to_ne_bytes());
                m.end_nested(mk);
                let xr = m.begin_nested(NFTA_BITWISE_XOR);
                m.put_attr(NFTA_DATA_VALUE, &(value & mask).to_ne_bytes());
                m.end_nested(xr);
            });
            emit_expr(msg, "ct", |m| {
                m.put_u32_be(NFTA_CT_KEY, NFT_CT_MARK);
                m.put_u32_be(NFTA_CT_SREG, NFT_REG32_00);
            });
        }
        Stmt::Counter => {
            emit_expr(msg, "counter", |m| {
                m.put_u64_be(NFTA_COUNTER_PACKETS, 0);
                m.put_u64_be(NFTA_COUNTER_BYTES, 0);
            });
        }
        Stmt::Accept => emit_verdict(msg, NF_ACCEPT),
        Stmt::Drop => emit_verdict(msg, NF_DROP),
        Stmt::Return => emit_verdict(msg, NFT_RETURN as u32),
        Stmt::Jump { chain } => emit_verdict_chain(msg, NFT_JUMP as u32, chain),
        Stmt::Goto { chain } => emit_verdict_chain(msg, NFT_GOTO as u32, chain),
        Stmt::RejectTcpReset => {
            emit_expr(msg, "reject", |m| {
                m.put_u32_be(NFTA_REJECT_TYPE, NFT_REJECT_TCP_RST);
                m.put_attr(NFTA_REJECT_ICMP_CODE, &[0u8]);
            });
        }
        Stmt::RejectIcmpUnreach => {
            emit_expr(msg, "reject", |m| {
                m.put_u32_be(NFTA_REJECT_TYPE, NFT_REJECT_ICMPX_UNREACH);
                m.put_attr(NFTA_REJECT_ICMP_CODE, &[NFT_REJECT_ICMPX_PORT_UNREACH]);
            });
        }
        Stmt::CopyMetaMarkToCtMark { mask } => {
            if *mask == 0 {
                return;
            }
            emit_expr(msg, "meta", |m| {
                m.put_u32_be(NFTA_META_KEY, NFT_META_MARK);
                m.put_u32_be(NFTA_META_DREG, NFT_REG32_00);
            });
            if *mask != u32::MAX {
                emit_expr(msg, "bitwise", |m| {
                    m.put_u32_be(NFTA_BITWISE_SREG, NFT_REG32_00);
                    m.put_u32_be(NFTA_BITWISE_DREG, NFT_REG32_00);
                    m.put_u32_be(NFTA_BITWISE_LEN, 4);
                    m.put_u32_be(NFTA_BITWISE_OP, NFT_BITWISE_BOOL);
                    let mk = m.begin_nested(NFTA_BITWISE_MASK);
                    m.put_attr(NFTA_DATA_VALUE, &mask.to_ne_bytes());
                    m.end_nested(mk);
                    let xr = m.begin_nested(NFTA_BITWISE_XOR);
                    m.put_attr(NFTA_DATA_VALUE, &0u32.to_ne_bytes());
                    m.end_nested(xr);
                });
            }
            emit_expr(msg, "cmp", |m| {
                m.put_u32_be(NFTA_CMP_SREG, NFT_REG32_00);
                m.put_u32_be(NFTA_CMP_OP, NFT_CMP_NEQ);
                let d = m.begin_nested(NFTA_CMP_DATA);
                m.put_attr(NFTA_DATA_VALUE, &0u32.to_ne_bytes());
                m.end_nested(d);
            });
            if *mask != u32::MAX {
                emit_expr(msg, "ct", |m| {
                    m.put_u32_be(NFTA_CT_KEY, NFT_CT_MARK);
                    m.put_u32_be(NFTA_CT_DREG, NFT_REG32_01);
                });
                emit_expr(msg, "bitwise", |m| {
                    m.put_u32_be(NFTA_BITWISE_SREG, NFT_REG32_01);
                    m.put_u32_be(NFTA_BITWISE_DREG, NFT_REG32_01);
                    m.put_u32_be(NFTA_BITWISE_LEN, 4);
                    m.put_u32_be(NFTA_BITWISE_OP, NFT_BITWISE_BOOL);
                    let inv_mask = !mask;
                    let mk = m.begin_nested(NFTA_BITWISE_MASK);
                    m.put_attr(NFTA_DATA_VALUE, &inv_mask.to_ne_bytes());
                    m.end_nested(mk);
                    let xr = m.begin_nested(NFTA_BITWISE_XOR);
                    m.put_attr(NFTA_DATA_VALUE, &0u32.to_ne_bytes());
                    m.end_nested(xr);
                });
                emit_expr(msg, "bitwise", |m| {
                    m.put_u32_be(NFTA_BITWISE_SREG, NFT_REG32_00);
                    m.put_u32_be(NFTA_BITWISE_SREG2, NFT_REG32_01);
                    m.put_u32_be(NFTA_BITWISE_DREG, NFT_REG32_00);
                    m.put_u32_be(NFTA_BITWISE_LEN, 4);
                    m.put_u32_be(NFTA_BITWISE_OP, NFT_BITWISE_OR);
                });
            }
            emit_expr(msg, "ct", |m| {
                m.put_u32_be(NFTA_CT_KEY, NFT_CT_MARK);
                m.put_u32_be(NFTA_CT_SREG, NFT_REG32_00);
            });
        }
        Stmt::CtMarkClassToPriority {
            class_mask,
            class_shift,
            major,
        } => {
            if *class_shift >= 32 {
                return;
            }
            let shifted_mask = *class_mask >> *class_shift;
            if shifted_mask == 0 {
                return;
            }
            emit_expr(msg, "ct", |m| {
                m.put_u32_be(NFTA_CT_KEY, NFT_CT_MARK);
                m.put_u32_be(NFTA_CT_DREG, NFT_REG32_00);
            });
            if *class_shift > 0 {
                let shift_amt = u32::from(*class_shift);
                emit_expr(msg, "bitwise", |m| {
                    m.put_u32_be(NFTA_BITWISE_SREG, NFT_REG32_00);
                    m.put_u32_be(NFTA_BITWISE_DREG, NFT_REG32_00);
                    m.put_u32_be(NFTA_BITWISE_LEN, 4);
                    m.put_u32_be(NFTA_BITWISE_OP, NFT_BITWISE_RSHIFT);
                    let d = m.begin_nested(NFTA_BITWISE_DATA);
                    m.put_attr(NFTA_DATA_VALUE, &shift_amt.to_ne_bytes());
                    m.end_nested(d);
                });
            }
            emit_expr(msg, "bitwise", |m| {
                m.put_u32_be(NFTA_BITWISE_SREG, NFT_REG32_00);
                m.put_u32_be(NFTA_BITWISE_DREG, NFT_REG32_00);
                m.put_u32_be(NFTA_BITWISE_LEN, 4);
                m.put_u32_be(NFTA_BITWISE_OP, NFT_BITWISE_BOOL);
                let mk = m.begin_nested(NFTA_BITWISE_MASK);
                m.put_attr(NFTA_DATA_VALUE, &shifted_mask.to_ne_bytes());
                m.end_nested(mk);
                let xr = m.begin_nested(NFTA_BITWISE_XOR);
                m.put_attr(NFTA_DATA_VALUE, &0u32.to_ne_bytes());
                m.end_nested(xr);
            });
            emit_expr(msg, "cmp", |m| {
                m.put_u32_be(NFTA_CMP_SREG, NFT_REG32_00);
                m.put_u32_be(NFTA_CMP_OP, NFT_CMP_NEQ);
                let d = m.begin_nested(NFTA_CMP_DATA);
                m.put_attr(NFTA_DATA_VALUE, &0u32.to_ne_bytes());
                m.end_nested(d);
            });
            let priority_major = u32::from(*major) << 16;
            emit_expr(msg, "bitwise", |m| {
                m.put_u32_be(NFTA_BITWISE_SREG, NFT_REG32_00);
                m.put_u32_be(NFTA_BITWISE_DREG, NFT_REG32_00);
                m.put_u32_be(NFTA_BITWISE_LEN, 4);
                m.put_u32_be(NFTA_BITWISE_OP, NFT_BITWISE_BOOL);
                let mk = m.begin_nested(NFTA_BITWISE_MASK);
                m.put_attr(NFTA_DATA_VALUE, &shifted_mask.to_ne_bytes());
                m.end_nested(mk);
                let xr = m.begin_nested(NFTA_BITWISE_XOR);
                m.put_attr(NFTA_DATA_VALUE, &priority_major.to_ne_bytes());
                m.end_nested(xr);
            });
            emit_expr(msg, "meta", |m| {
                m.put_u32_be(NFTA_META_KEY, NFT_META_PRIORITY);
                m.put_u32_be(NFTA_META_SREG, NFT_REG32_00);
            });
        }
        Stmt::Queue {
            num,
            total,
            bypass,
            fanout,
        } => {
            emit_expr(msg, "queue", |m| {
                m.put_u16_be(NFTA_QUEUE_NUM, *num);
                m.put_u16_be(NFTA_QUEUE_TOTAL, (*total).max(1));
                let mut flags = 0u16;
                if *bypass {
                    flags |= NFT_QUEUE_FLAG_BYPASS;
                }
                if *fanout {
                    flags |= NFT_QUEUE_FLAG_CPU_FANOUT;
                }
                if flags != 0 {
                    m.put_u16_be(NFTA_QUEUE_FLAGS, flags);
                }
            });
        }
        Stmt::QueueByHash {
            field,
            num,
            total,
            seed,
            bypass,
        } => {
            emit_load_field(msg, *field, NFT_REG32_00);
            emit_expr(msg, "hash", |m| {
                m.put_u32_be(NFTA_HASH_SREG, NFT_REG32_00);
                m.put_u32_be(NFTA_HASH_DREG, NFT_REG32_00);
                m.put_u32_be(NFTA_HASH_LEN, field.byte_len());
                m.put_u32_be(NFTA_HASH_MODULUS, u32::from((*total).max(1)));
                m.put_u32_be(NFTA_HASH_SEED, *seed);
                if *num != 0 {
                    m.put_u32_be(NFTA_HASH_OFFSET, u32::from(*num));
                }
                m.put_u32_be(NFTA_HASH_TYPE, NFT_HASH_JENKINS);
            });
            emit_expr(msg, "queue", |m| {
                m.put_u32_be(NFTA_QUEUE_SREG_QNUM, NFT_REG32_00);
                if *bypass {
                    m.put_u16_be(NFTA_QUEUE_FLAGS, NFT_QUEUE_FLAG_BYPASS);
                }
            });
        }
    }
}

fn emit_verdict(msg: &mut MsgBuilder, code: u32) {
    emit_expr(msg, "immediate", |m| {
        m.put_u32_be(NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT);
        let d = m.begin_nested(NFTA_IMMEDIATE_DATA);
        let v = m.begin_nested(NFTA_DATA_VERDICT);
        m.put_u32_be(NFTA_VERDICT_CODE, code);
        m.end_nested(v);
        m.end_nested(d);
    });
}

fn emit_verdict_chain(msg: &mut MsgBuilder, code: u32, chain: &str) {
    emit_expr(msg, "immediate", |m| {
        m.put_u32_be(NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT);
        let d = m.begin_nested(NFTA_IMMEDIATE_DATA);
        let v = m.begin_nested(NFTA_DATA_VERDICT);
        m.put_u32_be(NFTA_VERDICT_CODE, code);
        m.put_str(NFTA_VERDICT_CHAIN, chain);
        m.end_nested(v);
        m.end_nested(d);
    });
}

fn emit_ct_packets_cmp(msg: &mut MsgBuilder, op: u32, threshold: u64) {
    emit_expr(msg, "ct", |m| {
        m.put_u32_be(NFTA_CT_KEY, NFT_CT_PKTS);
        m.put_u32_be(NFTA_CT_DREG, NFT_REG32_00);
    });
    #[cfg(target_endian = "little")]
    emit_expr(msg, "byteorder", |m| {
        m.put_u32_be(NFTA_BYTEORDER_SREG, NFT_REG32_00);
        m.put_u32_be(NFTA_BYTEORDER_DREG, NFT_REG32_00);
        m.put_u32_be(NFTA_BYTEORDER_OP, NFT_BYTEORDER_HTON);
        m.put_u32_be(NFTA_BYTEORDER_LEN, 8);
        m.put_u32_be(NFTA_BYTEORDER_SIZE, 8);
    });
    emit_expr(msg, "cmp", |m| {
        m.put_u32_be(NFTA_CMP_SREG, NFT_REG32_00);
        m.put_u32_be(NFTA_CMP_OP, op);
        let d = m.begin_nested(NFTA_CMP_DATA);
        m.put_attr(NFTA_DATA_VALUE, &threshold.to_be_bytes());
        m.end_nested(d);
    });
}

fn encode_interval_elems(
    intervals: &[(KeyValue, KeyValue)],
) -> Result<Vec<(Vec<u8>, bool)>, NftError> {
    let Some((first_s, first_e)) = intervals.first() else {
        return Ok(Vec::new());
    };
    match (first_s, first_e) {
        (KeyValue::Ipv4(_), KeyValue::Ipv4(_)) => {
            let mut merged: Vec<(u32, u32)> = Vec::with_capacity(intervals.len());
            for (ks, ke) in intervals {
                let (KeyValue::Ipv4(s_ip), KeyValue::Ipv4(e_ip)) = (ks, ke) else {
                    return Err(NftError::InvalidSpec("mixed interval key types"));
                };
                let s = u32::from(*s_ip);
                let e = u32::from(*e_ip);
                if s > e {
                    return Err(NftError::InvalidSpec("interval start exceeds end"));
                }
                if let Some(prev) = merged.last_mut() {
                    if s <= prev.1 {
                        return Err(NftError::InvalidSpec(
                            "intervals must be sorted and non-overlapping",
                        ));
                    }
                    if prev.1 + 1 == s {
                        prev.1 = e;
                        continue;
                    }
                }
                merged.push((s, e));
            }
            let mut elems = Vec::with_capacity(merged.len() * 2);
            for (s, e) in merged {
                elems.push((Ipv4Addr::from(s).octets().to_vec(), false));
                if e < u32::MAX {
                    elems.push((Ipv4Addr::from(e + 1).octets().to_vec(), true));
                }
            }
            Ok(elems)
        }
        (KeyValue::Port(_), KeyValue::Port(_)) => {
            let mut merged: Vec<(u16, u16)> = Vec::with_capacity(intervals.len());
            for (ks, ke) in intervals {
                let (KeyValue::Port(s), KeyValue::Port(e)) = (ks, ke) else {
                    return Err(NftError::InvalidSpec("mixed interval key types"));
                };
                if s > e {
                    return Err(NftError::InvalidSpec("interval start exceeds end"));
                }
                if let Some(prev) = merged.last_mut() {
                    if *s <= prev.1 {
                        return Err(NftError::InvalidSpec(
                            "intervals must be sorted and non-overlapping",
                        ));
                    }
                    if prev.1 + 1 == *s {
                        prev.1 = *e;
                        continue;
                    }
                }
                merged.push((*s, *e));
            }
            let mut elems = Vec::with_capacity(merged.len() * 2);
            for (s, e) in merged {
                elems.push((s.to_be_bytes().to_vec(), false));
                if e < u16::MAX {
                    elems.push(((e + 1).to_be_bytes().to_vec(), true));
                }
            }
            Ok(elems)
        }
        _ => Err(NftError::InvalidSpec(
            "interval sets support only Ipv4 and Port keys",
        )),
    }
}

fn emit_load_field(msg: &mut MsgBuilder, field: PacketField, dreg: u32) {
    match field {
        PacketField::Ipv4Src => emit_payload(msg, NFT_PAYLOAD_NETWORK_HEADER, 12, 4, dreg),
        PacketField::Ipv4Dst => emit_payload(msg, NFT_PAYLOAD_NETWORK_HEADER, 16, 4, dreg),
        PacketField::Ipv6Src => emit_payload(msg, NFT_PAYLOAD_NETWORK_HEADER, 8, 16, dreg),
        PacketField::Ipv6Dst => emit_payload(msg, NFT_PAYLOAD_NETWORK_HEADER, 24, 16, dreg),
        PacketField::L4SrcPort => emit_payload(msg, NFT_PAYLOAD_TRANSPORT_HEADER, 0, 2, dreg),
        PacketField::L4DstPort => emit_payload(msg, NFT_PAYLOAD_TRANSPORT_HEADER, 2, 2, dreg),
        PacketField::L4Proto => emit_expr(msg, "meta", |m| {
            m.put_u32_be(NFTA_META_KEY, NFT_META_L4PROTO);
            m.put_u32_be(NFTA_META_DREG, dreg);
        }),
    }
}

fn emit_payload(msg: &mut MsgBuilder, base: u32, offset: u32, len: u32, dreg: u32) {
    emit_expr(msg, "payload", |m| {
        m.put_u32_be(NFTA_PAYLOAD_DREG, dreg);
        m.put_u32_be(NFTA_PAYLOAD_BASE, base);
        m.put_u32_be(NFTA_PAYLOAD_OFFSET, offset);
        m.put_u32_be(NFTA_PAYLOAD_LEN, len);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_concat_key_type_and_value_encoding() {
        let kt = KeyType::Concat(vec![
            KeyType::Ipv4Addr,
            KeyType::InetService,
            KeyType::Ipv4Addr,
            KeyType::InetService,
            KeyType::InetProto,
        ]);
        let (code, total_len) = kt.code_and_len();
        // 4 + 4 (padded u16) + 4 + 4 (padded u16) + 4 (padded u8) = 20 bytes
        assert_eq!(total_len, 20);
        assert_ne!(code, 0);

        let kv = KeyValue::Concat(vec![
            KeyValue::Ipv4(Ipv4Addr::new(10, 1, 2, 3)),
            KeyValue::Port(0x1234),
            KeyValue::Ipv4(Ipv4Addr::new(8, 8, 4, 4)),
            KeyValue::Port(443),
            KeyValue::Proto(6),
        ]);
        let mut encoded = Vec::new();
        kv.serialize(&mut encoded);
        assert_eq!(encoded.len(), 20);
        assert_eq!(&encoded[0..4], &[10, 1, 2, 3]);
        assert_eq!(&encoded[4..8], &[0x12, 0x34, 0x00, 0x00]);
        assert_eq!(&encoded[8..12], &[8, 8, 4, 4]);
        assert_eq!(&encoded[12..16], &[0x01, 0xBB, 0x00, 0x00]);
        assert_eq!(&encoded[16..20], &[6, 0, 0, 0]);
    }

    fn parse_nlmsgs(mut bytes: &[u8]) -> Vec<(u16, u16, u32, &[u8])> {
        let mut msgs = Vec::new();
        while bytes.len() >= 16 {
            let len = u32::from_ne_bytes(bytes[0..4].try_into().unwrap()) as usize;
            let msg_type = u16::from_ne_bytes(bytes[4..6].try_into().unwrap());
            let flags = u16::from_ne_bytes(bytes[6..8].try_into().unwrap());
            let seq = u32::from_ne_bytes(bytes[8..12].try_into().unwrap());
            assert!(len >= 16 && len <= bytes.len(), "bad nlmsg_len={len}");
            msgs.push((msg_type, flags, seq, &bytes[16..len]));
            let aligned = (len + 3) & !3;
            bytes = &bytes[aligned.min(bytes.len())..];
        }
        msgs
    }

    fn parse_nlattrs(mut bytes: &[u8]) -> Vec<(u16, &[u8])> {
        let mut attrs = Vec::new();
        while bytes.len() >= 4 {
            let len = u16::from_ne_bytes(bytes[0..2].try_into().unwrap()) as usize;
            let attr_type = u16::from_ne_bytes(bytes[2..4].try_into().unwrap()) & 0x3FFF;
            assert!(len >= 4 && len <= bytes.len(), "bad nla_len={len}");
            attrs.push((attr_type, &bytes[4..len]));
            let aligned = (len + 3) & !3;
            bytes = &bytes[aligned.min(bytes.len())..];
        }
        attrs
    }

    type ParsedExpr = (String, Vec<(u16, Vec<u8>)>);

    fn parse_rule_exprs(rule_nfmsg_body: &[u8]) -> Vec<ParsedExpr> {
        let mut out = Vec::new();
        for (atype, aval) in parse_nlattrs(&rule_nfmsg_body[4..]) {
            if atype == NFTA_RULE_EXPRESSIONS {
                for (_, elem_val) in parse_nlattrs(aval) {
                    let mut name = String::new();
                    let mut data = Vec::new();
                    for (et, ev) in parse_nlattrs(elem_val) {
                        if et == NFTA_EXPR_NAME {
                            name = std::str::from_utf8(ev)
                                .unwrap()
                                .trim_end_matches('\0')
                                .to_string();
                        } else if et == NFTA_EXPR_DATA {
                            data = parse_nlattrs(ev)
                                .into_iter()
                                .map(|(t, v)| (t, v.to_vec()))
                                .collect();
                        }
                    }
                    out.push((name, data));
                }
            }
        }
        out
    }

    fn parse_raw_expr_list(bytes: &[u8]) -> Vec<ParsedExpr> {
        let mut out = Vec::new();
        for (_, elem_val) in parse_nlattrs(bytes) {
            let mut name = String::new();
            let mut data = Vec::new();
            for (et, ev) in parse_nlattrs(elem_val) {
                if et == NFTA_EXPR_NAME {
                    name = std::str::from_utf8(ev)
                        .unwrap()
                        .trim_end_matches('\0')
                        .to_string();
                } else if et == NFTA_EXPR_DATA {
                    data = parse_nlattrs(ev)
                        .into_iter()
                        .map(|(t, v)| (t, v.to_vec()))
                        .collect();
                }
            }
            out.push((name, data));
        }
        out
    }

    #[test]
    fn happy_path_destroy_table_and_new_stmt_wire_bytes() {
        let mut batch = NftBatch::new();
        batch.destroy_table(Family::Inet, "k4dpi");
        batch.add_table(Family::Inet, "k4dpi");
        batch.add_chain(
            Family::Inet,
            "k4dpi",
            &ChainSpec {
                name: "forward".into(),
                hook: Hook::Forward,
                priority: -10,
                policy_accept: true,
            },
        );
        batch
            .add_rule(
                Family::Inet,
                "k4dpi",
                "forward",
                &RuleSpec {
                    stmts: vec![
                        Stmt::RejectTcpReset,
                        Stmt::CopyMetaMarkToCtMark { mask: 0xFFFF_0000 },
                        Stmt::CtMarkClassToPriority {
                            class_mask: 0x3FFF_0000,
                            class_shift: 16,
                            major: 1,
                        },
                    ],
                },
            )
            .expect("valid rule");
        let (bytes, _min_seq, ack_seq) = batch.finish_bytes(1);
        let ack_seq = ack_seq.expect("expected inner ack seq");
        let msgs = parse_nlmsgs(&bytes);
        assert_eq!(msgs.len(), 6);
        assert_eq!(msgs[0].0, NFNL_MSG_BATCH_BEGIN);
        assert_eq!(
            msgs[1].0,
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DESTROYTABLE
        );
        let tbl_attrs = parse_nlattrs(&msgs[1].3[4..]);
        assert_eq!(tbl_attrs, vec![(NFTA_TABLE_NAME, b"k4dpi\0".as_slice())]);
        assert_eq!(msgs[4].0, (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE);
        assert_eq!(msgs[4].2, ack_seq);
        assert_ne!(msgs[4].1 & NLM_F_APPEND, 0, "add_rule carries NLM_F_APPEND");
        assert_ne!(msgs[4].1 & NLM_F_ACK, 0, "last inner msg carries NLM_F_ACK");
        assert_eq!(msgs[5].0, NFNL_MSG_BATCH_END);
        assert_eq!(msgs[5].1 & NLM_F_ACK, 0, "BATCH_END omits NLM_F_ACK");

        let exprs = parse_rule_exprs(msgs[4].3);
        let names: Vec<&str> = exprs.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "reject", "meta", "bitwise", "cmp", "ct", "bitwise", "bitwise", "ct", "ct",
                "bitwise", "bitwise", "cmp", "bitwise", "meta",
            ]
        );
        // Verify reject TCP RST attributes
        assert!(
            exprs[0]
                .1
                .iter()
                .any(|(t, v)| *t == NFTA_REJECT_TYPE && v == &NFT_REJECT_TCP_RST.to_be_bytes())
        );
        assert!(
            exprs[0]
                .1
                .iter()
                .any(|(t, v)| *t == NFTA_REJECT_ICMP_CODE && v == &[0u8])
        );
        // Verify CopyMetaMarkToCtMark OR expression uses SREG2 = REG32_01
        assert!(
            exprs[6]
                .1
                .iter()
                .any(|(t, v)| *t == NFTA_BITWISE_OP && v == &NFT_BITWISE_OR.to_be_bytes())
        );
        assert!(
            exprs[6]
                .1
                .iter()
                .any(|(t, v)| *t == NFTA_BITWISE_SREG2 && v == &NFT_REG32_01.to_be_bytes())
        );
        // Verify CtMarkClassToPriority RSHIFT expression
        assert!(
            exprs[9]
                .1
                .iter()
                .any(|(t, v)| *t == NFTA_BITWISE_OP && v == &NFT_BITWISE_RSHIFT.to_be_bytes())
        );
        assert!(exprs[9].1.iter().any(|(t, v)| *t == NFTA_BITWISE_DATA
            && parse_nlattrs(v) == vec![(NFTA_DATA_VALUE, &16u32.to_ne_bytes()[..])]));
        // Verify priority major=1 XOR and meta set priority
        assert!(exprs[12].1.iter().any(|(t, v)| *t == NFTA_BITWISE_XOR
            && parse_nlattrs(v) == vec![(NFTA_DATA_VALUE, &0x0001_0000u32.to_ne_bytes()[..])]));
        assert!(
            exprs[13]
                .1
                .iter()
                .any(|(t, v)| *t == NFTA_META_KEY && v == &NFT_META_PRIORITY.to_be_bytes())
        );
        assert!(
            exprs[13]
                .1
                .iter()
                .any(|(t, v)| *t == NFTA_META_SREG && v == &NFT_REG32_00.to_be_bytes())
        );
    }

    #[test]
    fn edge_stmt_boundaries_shift_zero_full_mask_and_zero_mask() {
        let mut msg_shift_zero = MsgBuilder::new();
        let mut empty_anon = std::iter::empty();
        emit_stmt(
            &mut msg_shift_zero,
            &Stmt::CtMarkClassToPriority {
                class_mask: 0x0000_00FF,
                class_shift: 0,
                major: 2,
            },
            &mut empty_anon,
        );
        let exprs_sz = parse_raw_expr_list(&msg_shift_zero.into_bytes());
        let names_sz: Vec<&str> = exprs_sz.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names_sz, vec!["ct", "bitwise", "cmp", "bitwise", "meta"]);
        assert!(
            !exprs_sz
                .iter()
                .any(|(_, d)| d.iter().any(|(t, _)| *t == NFTA_BITWISE_DATA))
        );

        let mut msg_full_mask = MsgBuilder::new();
        emit_stmt(
            &mut msg_full_mask,
            &Stmt::CopyMetaMarkToCtMark { mask: u32::MAX },
            &mut empty_anon,
        );
        let exprs_fm = parse_raw_expr_list(&msg_full_mask.into_bytes());
        let names_fm: Vec<&str> = exprs_fm.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names_fm, vec!["meta", "cmp", "ct"]);

        let mut msg_zero_mask = MsgBuilder::new();
        emit_stmt(
            &mut msg_zero_mask,
            &Stmt::CopyMetaMarkToCtMark { mask: 0 },
            &mut empty_anon,
        );
        assert!(msg_zero_mask.into_bytes().is_empty());
        assert!(NftBatch::new().is_empty());
    }

    #[test]
    fn negative_invalid_priority_shift_or_mask_emits_zero_corrupt_exprs() {
        let mut empty_anon = std::iter::empty();

        let mut msg_bad_shift = MsgBuilder::new();
        emit_stmt(
            &mut msg_bad_shift,
            &Stmt::CtMarkClassToPriority {
                class_mask: 0x3FFF_0000,
                class_shift: 32,
                major: 1,
            },
            &mut empty_anon,
        );
        assert!(msg_bad_shift.into_bytes().is_empty());

        let mut msg_zero_shifted = MsgBuilder::new();
        emit_stmt(
            &mut msg_zero_shifted,
            &Stmt::CtMarkClassToPriority {
                class_mask: 0x0000_00FF,
                class_shift: 16,
                major: 1,
            },
            &mut empty_anon,
        );
        assert!(msg_zero_shifted.into_bytes().is_empty());
    }

    #[test]
    fn happy_path_flush_set_wire_bytes_name_no_element() {
        let mut batch = NftBatch::new();
        batch.flush_set(Family::Inet, "k4dpi", "st_prof_0");

        let (bytes, _, _) = batch.finish_bytes(1);
        let msgs = parse_nlmsgs(&bytes);
        // Batch begin, the message, batch end.
        assert_eq!(msgs.len(), 3);
        assert_eq!(msgs[1].0, (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DELSETELEM);
        let attrs = parse_nlattrs(&msgs[1].3[4..]);
        let names: Vec<u16> = attrs.iter().map(|(t, _)| *t).collect();
        assert_eq!(names, [NFTA_SET_ELEM_LIST_TABLE, NFTA_SET_ELEM_LIST_SET]);
        assert_eq!(attrs[0].1, b"k4dpi\0");
        assert_eq!(attrs[1].1, b"st_prof_0\0");
    }

    #[test]
    fn happy_path_interval_sets_plain_chain_and_static_stmts_wire_bytes() {
        let mut batch = NftBatch::new();
        batch.add_table(Family::Inet, "k4dpi");
        batch.add_plain_chain(
            Family::Inet,
            "k4dpi",
            &PlainChainSpec {
                name: "static_rules".into(),
            },
        );
        batch.add_set(
            Family::Inet,
            "k4dpi",
            &SetSpec {
                name: "st_ips".into(),
                key: KeyType::Ipv4Addr,
                size: 0,
                dynamic: false,
                interval: true,
                timeout: None,
            },
        );
        batch
            .add_interval_elems(
                Family::Inet,
                "k4dpi",
                "st_ips",
                &[(
                    KeyValue::Ipv4(Ipv4Addr::new(10, 0, 0, 0)),
                    KeyValue::Ipv4(Ipv4Addr::new(10, 0, 0, 255)),
                )],
            )
            .unwrap();
        batch
            .add_rule(
                Family::Inet,
                "k4dpi",
                "static_rules",
                &RuleSpec {
                    stmts: vec![
                        Stmt::MatchNfProto(10),
                        Stmt::MatchCtPacketsLte(5),
                        Stmt::Counter,
                        Stmt::RejectIcmpUnreach,
                        Stmt::Jump { chain: "c1".into() },
                        Stmt::Goto { chain: "c2".into() },
                    ],
                },
            )
            .expect("valid rule");
        batch.flush_chain_rules(Family::Inet, "k4dpi", "static_rules");
        batch.destroy_chain(Family::Inet, "k4dpi", "static_rules");
        batch.del_chain(Family::Inet, "k4dpi", "static_rules");
        batch.destroy_set(Family::Inet, "k4dpi", "st_ips");
        batch.del_set(Family::Inet, "k4dpi", "st_ips");

        let (bytes, _, _) = batch.finish_bytes(1);
        let msgs = parse_nlmsgs(&bytes);
        assert_eq!(msgs[2].0, (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWCHAIN);
        let chain_attrs = parse_nlattrs(&msgs[2].3[4..]);
        assert!(
            !chain_attrs.iter().any(|(t, _)| *t == NFTA_CHAIN_HOOK),
            "plain chain must not emit hook"
        );
        assert_eq!(msgs[3].0, (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSET);
        let set_attrs = parse_nlattrs(&msgs[3].3[4..]);
        assert!(
            set_attrs
                .iter()
                .any(|(t, v)| *t == NFTA_SET_FLAGS && v == &NFT_SET_INTERVAL.to_be_bytes())
        );

        let exprs = parse_rule_exprs(msgs[5].3);
        let names: Vec<&str> = exprs.iter().map(|(n, _)| n.as_str()).collect();
        if cfg!(target_endian = "little") {
            assert_eq!(
                names,
                vec![
                    "meta",
                    "cmp",
                    "ct",
                    "byteorder",
                    "cmp",
                    "counter",
                    "reject",
                    "immediate",
                    "immediate",
                ]
            );
            assert!(
                exprs[4]
                    .1
                    .iter()
                    .any(|(t, v)| *t == NFTA_CMP_OP && v == &NFT_CMP_LTE.to_be_bytes())
            );
            assert!(exprs[6].1.iter().any(
                |(t, v)| *t == NFTA_REJECT_TYPE && v == &NFT_REJECT_ICMPX_UNREACH.to_be_bytes()
            ));
            assert!(
                exprs[6]
                    .1
                    .iter()
                    .any(|(t, v)| *t == NFTA_REJECT_ICMP_CODE
                        && v == &[NFT_REJECT_ICMPX_PORT_UNREACH])
            );
        }

        assert_eq!(msgs[6].0, (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DELRULE);
        assert_eq!(
            msgs[7].0,
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DESTROYCHAIN
        );
        assert_eq!(msgs[8].0, (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DELCHAIN);
        assert_eq!(msgs[9].0, (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DESTROYSET);
        assert_eq!(msgs[10].0, (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DELSET);
    }

    #[test]
    fn edge_interval_elems_coalescing_empty_and_max_bounds() {
        assert!(encode_interval_elems(&[]).unwrap().is_empty());

        // Full IPv4 0.0.0.0/0 produces 1 start element and no end sentinel.
        let full_v4 = encode_interval_elems(&[(
            KeyValue::Ipv4(Ipv4Addr::new(0, 0, 0, 0)),
            KeyValue::Ipv4(Ipv4Addr::new(255, 255, 255, 255)),
        )])
        .unwrap();
        assert_eq!(full_v4, vec![(vec![0, 0, 0, 0], false)]);

        // Adjacent port intervals coalesce [80..80, 81..443] -> [80..444).
        let adj_ports = encode_interval_elems(&[
            (KeyValue::Port(80), KeyValue::Port(80)),
            (KeyValue::Port(81), KeyValue::Port(443)),
            (KeyValue::Port(65535), KeyValue::Port(65535)),
        ])
        .unwrap();
        assert_eq!(
            adj_ports,
            vec![
                (80u16.to_be_bytes().to_vec(), false),
                (444u16.to_be_bytes().to_vec(), true),
                (65535u16.to_be_bytes().to_vec(), false),
            ]
        );
    }

    #[test]
    fn negative_interval_elems_rejects_unsorted_overlapping_and_bad_types() {
        assert!(matches!(
            encode_interval_elems(&[(KeyValue::Port(100), KeyValue::Port(50))]),
            Err(NftError::InvalidSpec(_))
        ));
        assert!(matches!(
            encode_interval_elems(&[
                (KeyValue::Port(80), KeyValue::Port(100)),
                (KeyValue::Port(90), KeyValue::Port(120)),
            ]),
            Err(NftError::InvalidSpec(_))
        ));
        assert!(matches!(
            encode_interval_elems(&[
                (KeyValue::Port(80), KeyValue::Port(80)),
                (
                    KeyValue::Ipv4(Ipv4Addr::LOCALHOST),
                    KeyValue::Ipv4(Ipv4Addr::LOCALHOST)
                ),
            ]),
            Err(NftError::InvalidSpec(_))
        ));
        assert!(matches!(
            encode_interval_elems(&[(KeyValue::Proto(6), KeyValue::Proto(6))]),
            Err(NftError::InvalidSpec(_))
        ));
    }

    #[test]
    fn negative_add_rule_with_invalid_ifname_leaves_batch_unchanged() {
        let name = || "enterprise-wan-uplink".to_string();
        for stmt in [
            Stmt::MatchIifName {
                name: name(),
                invert: false,
            },
            Stmt::MatchOifName {
                name: name(),
                invert: true,
            },
        ] {
            let rule = RuleSpec {
                stmts: vec![Stmt::MatchL4ProtoSet(vec![6, 17]), stmt, Stmt::Drop],
            };
            let mut batch = NftBatch::new();
            batch.add_table(Family::Inet, "t");
            assert!(matches!(
                batch.add_rule(Family::Inet, "t", "c", &rule),
                Err(NftError::InvalidSpec(_))
            ));

            let mut untouched = NftBatch::new();
            untouched.add_table(Family::Inet, "t");
            assert_eq!(batch.set_id_counter, untouched.set_id_counter);
            assert_eq!(batch.finish_bytes(1), untouched.finish_bytes(1));
        }
    }

    #[test]
    fn happy_path_wildcard_ifname_stmt_wire_bytes() {
        let mut batch = NftBatch::new();
        batch
            .add_rule(
                Family::Inet,
                "k4dpi",
                "forward",
                &RuleSpec {
                    stmts: vec![
                        Stmt::MatchIifName {
                            name: "br-lan.*".into(),
                            invert: false,
                        },
                        Stmt::MatchOifName {
                            name: "eth1".into(),
                            invert: false,
                        },
                        Stmt::Accept,
                    ],
                },
            )
            .expect("valid rule");
        let (bytes, _, _) = batch.finish_bytes(1);
        let msgs = parse_nlmsgs(&bytes);
        let exprs = parse_rule_exprs(msgs[1].3);
        let cmp0_data = exprs[1]
            .1
            .iter()
            .find(|(t, _)| *t == NFTA_CMP_DATA)
            .expect("iif cmp data");
        let val0 = parse_nlattrs(&cmp0_data.1);
        assert_eq!(val0[0], (NFTA_DATA_VALUE, b"br-lan.".as_slice()));

        let cmp1_data = exprs[3]
            .1
            .iter()
            .find(|(t, _)| *t == NFTA_CMP_DATA)
            .expect("oif cmp data");
        let val1 = parse_nlattrs(&cmp1_data.1);
        assert_eq!(val1[0].0, NFTA_DATA_VALUE);
        assert_eq!(val1[0].1.len(), 16);
        assert_eq!(&val1[0].1[..4], b"eth1");
    }

    #[test]
    fn happy_path_queue_by_hash_stmt_wire_bytes() {
        let mut batch = NftBatch::new();
        batch
            .add_rule(
                Family::Inet,
                "k4dpi",
                "forward",
                &RuleSpec {
                    stmts: vec![Stmt::QueueByHash {
                        field: PacketField::Ipv4Src,
                        num: 10,
                        total: 4,
                        seed: 0x1234_5678,
                        bypass: true,
                    }],
                },
            )
            .expect("valid rule");
        let (bytes, _, _) = batch.finish_bytes(1);
        let msgs = parse_nlmsgs(&bytes);
        let exprs = parse_rule_exprs(msgs[1].3);
        assert_eq!(exprs.len(), 3);
        assert_eq!(exprs[0].0, "payload");
        assert_eq!(exprs[1].0, "hash");
        assert_eq!(exprs[2].0, "queue");

        let hash_attr = |t: u16| -> Option<u32> {
            exprs[1]
                .1
                .iter()
                .find(|(k, _)| *k == t)
                .map(|(_, v)| u32::from_be_bytes(v.as_slice().try_into().unwrap()))
        };
        assert_eq!(hash_attr(NFTA_HASH_SREG), Some(NFT_REG32_00));
        assert_eq!(hash_attr(NFTA_HASH_DREG), Some(NFT_REG32_00));
        assert_eq!(hash_attr(NFTA_HASH_LEN), Some(4));
        assert_eq!(hash_attr(NFTA_HASH_MODULUS), Some(4));
        assert_eq!(hash_attr(NFTA_HASH_SEED), Some(0x1234_5678));
        assert_eq!(hash_attr(NFTA_HASH_OFFSET), Some(10));
        assert_eq!(hash_attr(NFTA_HASH_TYPE), Some(NFT_HASH_JENKINS));

        let q_sreg = exprs[2]
            .1
            .iter()
            .find(|(k, _)| *k == NFTA_QUEUE_SREG_QNUM)
            .map(|(_, v)| u32::from_be_bytes(v.as_slice().try_into().unwrap()));
        assert_eq!(q_sreg, Some(NFT_REG32_00));
        let q_flags = exprs[2]
            .1
            .iter()
            .find(|(k, _)| *k == NFTA_QUEUE_FLAGS)
            .map(|(_, v)| u16::from_be_bytes(v.as_slice().try_into().unwrap()));
        assert_eq!(q_flags, Some(NFT_QUEUE_FLAG_BYPASS));
    }

    #[test]
    fn detached_batch_seq_patching_and_wraparound_triad() {
        // Happy path: multi-message batch including MatchL4ProtoSet (2 anon set msgs + rule msg).
        let mut batch = NftBatch::new();
        assert!(batch.is_empty());
        batch.add_table(Family::Inet, "t");
        batch
            .add_rule(
                Family::Inet,
                "t",
                "c",
                &RuleSpec {
                    stmts: vec![Stmt::MatchL4ProtoSet(vec![6, 17]), Stmt::Accept],
                },
            )
            .expect("valid rule");
        assert!(!batch.is_empty());
        // BATCH_BEGIN + add_table + anon NEWSET + anon NEWSETELEM + NEWRULE + BATCH_END = 6.
        assert_eq!(batch.seq_count(), 6);

        let (bytes, min_seq, ack_seq) = batch.finish_bytes(10);
        assert_eq!(min_seq, 10);
        assert_eq!(ack_seq, Some(14));
        let msgs = parse_nlmsgs(&bytes);
        assert_eq!(msgs.len(), 6);
        let seqs: Vec<u32> = msgs.iter().map(|m| m.2).collect();
        assert_eq!(seqs, vec![10, 11, 12, 13, 14, 15]);
        assert_ne!(msgs[4].1 & NLM_F_ACK, 0);
        assert_eq!(msgs[5].0, NFNL_MSG_BATCH_END);

        // Edge case: u32::MAX wrap-around and multi-chunk add_interval_elems (> 128 intervals).
        let intervals: Vec<(KeyValue, KeyValue)> = (0u32..140)
            .map(|i| {
                let ip = Ipv4Addr::from(0x0A00_0000u32 + i * 2);
                (KeyValue::Ipv4(ip), KeyValue::Ipv4(ip))
            })
            .collect();
        let mut wrap_batch = NftBatch::new();
        wrap_batch
            .add_interval_elems(Family::Inet, "t", "s", &intervals)
            .expect("valid disjoint intervals");
        // 140 intervals => 280 encoded elems => 2 chunks => BATCH_BEGIN + 2 + BATCH_END = 4 msgs.
        assert_eq!(wrap_batch.seq_count(), 4);
        let (wrap_bytes, wrap_min, wrap_ack) = wrap_batch.finish_bytes(u32::MAX - 1);
        assert_eq!(wrap_min, u32::MAX - 1);
        assert_eq!(wrap_ack, Some(0));
        let wrap_msgs = parse_nlmsgs(&wrap_bytes);
        let wrap_seqs: Vec<u32> = wrap_msgs.iter().map(|m| m.2).collect();
        assert_eq!(wrap_seqs, vec![u32::MAX - 1, u32::MAX, 0, 1]);
        assert_ne!(wrap_msgs[2].1 & NLM_F_ACK, 0);
    }
}
