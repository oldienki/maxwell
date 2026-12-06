//! Minimal, zero-dependency Netlink client for configuring Linux `nf_tables`
//! tables, dynamic timeout sets, chains, and filtering/queue rules.

mod nlmsg;
mod proto;
mod socket;

use nlmsg::MsgBuilder;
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
}

/// High-level statement compiled into `nf_tables` VM expressions.
#[derive(Debug, Clone)]
pub enum Stmt {
    MatchIifName {
        name: String,
        invert: bool,
    },
    MatchOifName {
        name: String,
        invert: bool,
    },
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
    SetCtMark {
        mask: u32,
        value: u32,
    },
    Accept,
    Drop,
    Return,
    Queue {
        num: u16,
        total: u16,
        bypass: bool,
        fanout: bool,
    },
}

/// Ordered sequence of statements forming a single `nf_tables` rule.
#[derive(Debug, Clone)]
pub struct RuleSpec {
    pub stmts: Vec<Stmt>,
}

impl NftSocket {
    /// Starts an atomic `NFNL_MSG_BATCH_BEGIN` ... `NFNL_MSG_BATCH_END` transaction.
    pub fn batch(&mut self) -> NftBatch<'_> {
        let mut msg = MsgBuilder::new();
        let min_seq = self.next_seq();
        let start = msg.begin_nfmsg(
            NFNL_MSG_BATCH_BEGIN,
            NLM_F_REQUEST,
            min_seq,
            0,
            NFNL_SUBSYS_NFTABLES,
        );
        msg.end_msg(start);

        NftBatch {
            sock: self,
            msg,
            min_seq,
            set_id_counter: 1,
        }
    }
}

/// Atomic batch transaction builder for `nf_tables`.
pub struct NftBatch<'a> {
    sock: &'a mut NftSocket,
    msg: MsgBuilder,
    min_seq: u32,
    set_id_counter: u32,
}

impl<'a> NftBatch<'a> {
    fn alloc_set_id(&mut self) -> u32 {
        let id = self.set_id_counter;
        self.set_id_counter += 1;
        id
    }

    pub fn add_table(&mut self, family: Family, name: &str) -> &mut Self {
        let seq = self.sock.next_seq();
        let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWTABLE;
        let s = self
            .msg
            .begin_nfmsg(t, NLM_F_REQUEST | NLM_F_CREATE, seq, family.as_u8(), 0);
        self.msg.put_str(NFTA_TABLE_NAME, name);
        self.msg.end_msg(s);
        self
    }

    pub fn del_table(&mut self, family: Family, name: &str) -> &mut Self {
        let seq = self.sock.next_seq();
        let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DELTABLE;
        let s = self
            .msg
            .begin_nfmsg(t, NLM_F_REQUEST, seq, family.as_u8(), 0);
        self.msg.put_str(NFTA_TABLE_NAME, name);
        self.msg.end_msg(s);
        self
    }

    pub fn add_set(&mut self, family: Family, table: &str, spec: &SetSpec) -> &mut Self {
        let seq = self.sock.next_seq();
        let set_id = self.alloc_set_id();

        let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSET;
        let s = self
            .msg
            .begin_nfmsg(t, NLM_F_REQUEST | NLM_F_CREATE, seq, family.as_u8(), 0);
        self.msg.put_str(NFTA_SET_TABLE, table);
        self.msg.put_str(NFTA_SET_NAME, &spec.name);
        self.msg.put_u32_be(NFTA_SET_ID, set_id);

        let mut flags = 0u32;
        if spec.dynamic {
            flags |= NFT_SET_EVAL;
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
            self.msg.put_u64_be(NFTA_SET_TIMEOUT, ttl.as_millis() as u64);
            self.msg.put_u32_be(NFTA_SET_GC_INTERVAL, 10_000);
        }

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

        self.msg.end_msg(s);
        self
    }

    pub fn add_chain(&mut self, family: Family, table: &str, spec: &ChainSpec) -> &mut Self {
        let seq = self.sock.next_seq();
        let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWCHAIN;
        let s = self
            .msg
            .begin_nfmsg(t, NLM_F_REQUEST | NLM_F_CREATE, seq, family.as_u8(), 0);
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
        self
    }

    pub fn add_set_elem(
        &mut self,
        family: Family,
        table: &str,
        set: &str,
        key: &KeyValue,
        timeout: Option<Duration>,
    ) -> &mut Self {
        let seq = self.sock.next_seq();
        let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSETELEM;
        let s = self.msg.begin_nfmsg(
            t,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE,
            seq,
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
        self
    }

    pub fn del_set_elem(
        &mut self,
        family: Family,
        table: &str,
        set: &str,
        key: &KeyValue,
    ) -> &mut Self {
        let seq = self.sock.next_seq();
        let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DELSETELEM;
        let s = self
            .msg
            .begin_nfmsg(t, NLM_F_REQUEST, seq, family.as_u8(), 0);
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
        self
    }

    /// Creates an anonymous constant set (`__set%d`) inside the batch and returns its name.
    fn add_anon_proto_set(&mut self, family: Family, table: &str, protos: &[u8]) -> String {
        let set_id = self.alloc_set_id();
        let name = format!("__set{set_id}");

        let seq = self.sock.next_seq();
        let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSET;
        let s = self
            .msg
            .begin_nfmsg(t, NLM_F_REQUEST | NLM_F_CREATE, seq, family.as_u8(), 0);
        self.msg.put_str(NFTA_SET_TABLE, table);
        self.msg.put_str(NFTA_SET_NAME, &name);
        self.msg.put_u32_be(NFTA_SET_ID, set_id);
        self.msg
            .put_u32_be(NFTA_SET_FLAGS, NFT_SET_ANONYMOUS | NFT_SET_CONSTANT);
        self.msg.put_u32_be(NFTA_SET_KEY_TYPE, TYPE_INET_PROTOCOL);
        self.msg.put_u32_be(NFTA_SET_KEY_LEN, 1);
        self.msg.end_msg(s);

        let seq_elem = self.sock.next_seq();
        let te = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSETELEM;
        let se = self.msg.begin_nfmsg(
            te,
            NLM_F_REQUEST | NLM_F_CREATE,
            seq_elem,
            family.as_u8(),
            0,
        );
        self.msg.put_str(NFTA_SET_ELEM_LIST_TABLE, table);
        self.msg.put_str(NFTA_SET_ELEM_LIST_SET, &name);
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

        name
    }

    pub fn add_rule(
        &mut self,
        family: Family,
        table: &str,
        chain: &str,
        rule: &RuleSpec,
    ) -> &mut Self {
        // Pre-create any anonymous sets required by statements in this rule
        let mut anon_sets = Vec::new();
        for stmt in &rule.stmts {
            if let Stmt::MatchL4ProtoSet(protos) = stmt {
                anon_sets.push(self.add_anon_proto_set(family, table, protos));
            }
        }

        let seq = self.sock.next_seq();
        let t = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE;
        let s = self
            .msg
            .begin_nfmsg(t, NLM_F_REQUEST | NLM_F_CREATE, seq, family.as_u8(), 0);
        self.msg.put_str(NFTA_RULE_TABLE, table);
        self.msg.put_str(NFTA_RULE_CHAIN, chain);

        let mut anon_iter = anon_sets.into_iter();
        let exprs = self.msg.begin_nested(NFTA_RULE_EXPRESSIONS);
        for stmt in &rule.stmts {
            emit_stmt(&mut self.msg, stmt, &mut anon_iter);
        }
        self.msg.end_nested(exprs);
        self.msg.end_msg(s);
        self
    }

    /// Commits the atomic batch to the kernel and waits for `NLMSG_ERROR` ACK / `NETLINK_EXT_ACK`.
    pub fn commit(mut self) -> Result<(), NftError> {
        let max_seq = self.sock.next_seq();
        let end = self.msg.begin_nfmsg(
            NFNL_MSG_BATCH_END,
            NLM_F_REQUEST | NLM_F_ACK,
            max_seq,
            0,
            NFNL_SUBSYS_NFTABLES,
        );
        self.msg.end_msg(end);

        let bytes = self.msg.into_bytes();
        self.sock.send_and_recv_acks(&bytes, self.min_seq, max_seq)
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

fn emit_stmt<I: Iterator<Item = String>>(msg: &mut MsgBuilder, stmt: &Stmt, anon_sets: &mut I) {
    match stmt {
        Stmt::MatchIifName { name, invert } => {
            emit_expr(msg, "meta", |m| {
                m.put_u32_be(NFTA_META_KEY, NFT_META_IIFNAME);
                m.put_u32_be(NFTA_META_DREG, NFT_REG32_00);
            });
            emit_expr(msg, "cmp", |m| {
                m.put_u32_be(NFTA_CMP_SREG, NFT_REG32_00);
                m.put_u32_be(
                    NFTA_CMP_OP,
                    if *invert { NFT_CMP_NEQ } else { NFT_CMP_EQ },
                );
                let d = m.begin_nested(NFTA_CMP_DATA);
                m.put_ifname(NFTA_DATA_VALUE, name);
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
                m.put_u32_be(
                    NFTA_CMP_OP,
                    if *invert { NFT_CMP_NEQ } else { NFT_CMP_EQ },
                );
                let d = m.begin_nested(NFTA_CMP_DATA);
                m.put_ifname(NFTA_DATA_VALUE, name);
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
            let set_name = anon_sets
                .next()
                .expect("missing pre-allocated anonymous set for MatchL4ProtoSet");
            emit_expr(msg, "meta", |m| {
                m.put_u32_be(NFTA_META_KEY, NFT_META_L4PROTO);
                m.put_u32_be(NFTA_META_DREG, NFT_REG32_00);
            });
            emit_expr(msg, "lookup", |m| {
                m.put_str(NFTA_LOOKUP_SET, &set_name);
                m.put_u32_be(NFTA_LOOKUP_SREG, NFT_REG32_00);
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
            emit_expr(msg, "ct", |m| {
                m.put_u32_be(NFTA_CT_KEY, NFT_CT_PKTS);
                m.put_u32_be(NFTA_CT_DREG, NFT_REG32_00);
            });
            emit_expr(msg, "cmp", |m| {
                m.put_u32_be(NFTA_CMP_SREG, NFT_REG32_00);
                m.put_u32_be(NFTA_CMP_OP, NFT_CMP_GT);
                let d = m.begin_nested(NFTA_CMP_DATA);
                m.put_attr(NFTA_DATA_VALUE, &threshold.to_ne_bytes());
                m.end_nested(d);
            });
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
        Stmt::Accept => emit_verdict(msg, NF_ACCEPT),
        Stmt::Drop => emit_verdict(msg, NF_DROP),
        Stmt::Return => emit_verdict(msg, NFT_RETURN as u32),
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
}
