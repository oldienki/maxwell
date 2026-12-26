use crate::error::TcError;
use nlink_core::NetlinkPod;
pub const TC_H_ROOT: u32 = 0xFFFF_FFFF;
pub const TC_H_MAJOR_1: u32 = 0x0001_0000;
pub const TC_LINKLAYER_ETHERNET: u8 = 1;
pub const HTB_VER: u32 = 3;
pub const TCA_HTB_PARMS: u16 = 1;
pub const TCA_HTB_INIT: u16 = 2;
pub const TCA_HTB_CTAB: u16 = 3;
pub const TCA_HTB_RTAB: u16 = 4;
pub const TCA_HTB_RATE64: u16 = 6;
pub const TCA_HTB_CEIL64: u16 = 7;

/// Linux kernel constant: 1 psched tick = 64 ns -> 15_625_000 ticks/sec (15.625 ticks/us).
const TICKS_PER_SEC: u128 = 15_625_000;

/// Assumed timer HZ for minimum burst calculation (1 ms at HZ=1000).
const DEFAULT_HZ: u64 = 1000;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcHtbGlob {
    pub version: u32,
    pub rate2quantum: u32,
    pub defcls: u32,
    pub debug: u32,
    pub direct_pkts: u32,
}

// SAFETY: 5 `u32` fields fill all 20 bytes.
unsafe impl NetlinkPod for TcHtbGlob {}
const _: () = assert!(size_of::<TcHtbGlob>() == 20);

impl TcHtbGlob {
    pub const fn new(default_minor: u16) -> Self {
        Self {
            version: HTB_VER,
            rate2quantum: 10,
            defcls: default_minor as u32,
            debug: 0,
            direct_pkts: 0,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcRatespec {
    pub cell_log: u8,
    pub linklayer: u8,
    pub overhead: u16,
    pub cell_align: i16,
    pub mpu: u16,
    pub rate: u32,
}

// SAFETY: the fields `u8, u8, u16, i16, u16, u32` fill all 12 bytes.
unsafe impl NetlinkPod for TcRatespec {}
const _: () = assert!(size_of::<TcRatespec>() == 12);

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcHtbOpt {
    pub rate: TcRatespec,
    pub ceil: TcRatespec,
    pub buffer: u32,
    pub cbuffer: u32,
    pub quantum: u32,
    pub level: u32,
    pub prio: u32,
}

// SAFETY: 2 `TcRatespec` and 5 `u32` fields fill all 44 bytes.
unsafe impl NetlinkPod for TcHtbOpt {}
const _: () = assert!(size_of::<TcHtbOpt>() == 44);

/// Parameters for creating or updating HTB class `1:<class_id>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtbClassSpec {
    /// Minor class ID (`1..=65535`).
    pub class_id: u16,
    /// Optional parent class minor ID under `1:`; `None` attaches directly under root `1:`.
    pub parent_class_id: Option<u16>,
    /// Guaranteed rate in kbps (1000 bit/s).
    pub rate_kbps: u32,
    /// Maximum rate (ceil) in kbps (typically `>= rate_kbps`).
    pub ceil_kbps: u32,
    /// Optional explicit burst/cburst size in kilobytes (`1024`-byte units).
    pub burst_kb: Option<u32>,
    /// Interface MTU (typically 1500).
    pub mtu: u32,
}

pub(crate) struct ComputedHtbClass {
    pub opt: TcHtbOpt,
    pub rtab: [u32; 256],
    pub ctab: [u32; 256],
    pub rate64: Option<u64>,
    pub ceil64: Option<u64>,
}

/// Computes the minimum `cell_log` such that `256 << cell_log >= max_pkt`.
pub fn calc_cell_log(max_pkt: u32) -> u8 {
    let mut cell_log = 0u8;
    while (256u32 << cell_log) < max_pkt && cell_log < 31 {
        cell_log += 1;
    }
    cell_log
}

/// Converts a byte size into transmission time in `psched` ticks (rounded up).
pub fn calc_xmittime(rate_bytes_per_sec: u64, size_bytes: u64) -> u32 {
    if rate_bytes_per_sec == 0 || size_bytes == 0 {
        return 0;
    }
    let ticks = (size_bytes as u128 * TICKS_PER_SEC).div_ceil(rate_bytes_per_sec as u128);
    ticks.min(u32::MAX as u128) as u32
}

/// Generates a 256-entry packet transmission table (`rtab` / `ctab`) using the `iproute2` formula.
pub fn build_rtab(rate_bytes_per_sec: u64, spec: &TcRatespec) -> [u32; 256] {
    let mut rtab = [0u32; 256];
    let cell_log = spec.cell_log as u32;
    let overhead = spec.overhead as u32;
    let cell_align = spec.cell_align as i32;
    let mpu = spec.mpu as u32;

    for i in 0..256i32 {
        let sz = (((i + 1) << cell_log) + cell_align).max(0) as u32;
        let wire_sz = sz.saturating_add(overhead).max(mpu);
        rtab[i as usize] = calc_xmittime(rate_bytes_per_sec, wire_sz as u64);
    }
    rtab
}

pub(crate) fn compute_htb_class(spec: &HtbClassSpec) -> Result<ComputedHtbClass, TcError> {
    if spec.class_id == 0 {
        return Err(TcError::InvalidClassId(spec.class_id));
    }
    if let Some(pid) = spec.parent_class_id
        && (pid == 0 || pid == 0xFFFF || pid == spec.class_id)
    {
        return Err(TcError::InvalidParentClassId(pid));
    }
    if spec.rate_kbps == 0 || spec.ceil_kbps == 0 {
        return Err(TcError::InvalidRate);
    }

    let rate_bps = (spec.rate_kbps as u64) * 1000 / 8;
    let ceil_bps = (spec.ceil_kbps.max(spec.rate_kbps) as u64) * 1000 / 8;

    let mtu = spec.mtu.max(68);
    let overhead: u16 = 14; // Ethernet header
    let max_pkt = mtu + overhead as u32;
    let cell_log = calc_cell_log(max_pkt);

    let rate_spec = TcRatespec {
        cell_log,
        linklayer: TC_LINKLAYER_ETHERNET,
        overhead,
        cell_align: -1,
        mpu: 64,
        rate: rate_bps.min(u32::MAX as u64) as u32,
    };

    let ceil_spec = TcRatespec {
        rate: ceil_bps.min(u32::MAX as u64) as u32,
        ..rate_spec
    };

    let min_burst = max_pkt as u64;
    let (burst_bytes, cburst_bytes) = match spec.burst_kb {
        Some(kb) if kb > 0 => {
            let explicit = (u64::from(kb) * 1024).max(min_burst);
            (explicit, explicit)
        }
        _ => (
            (rate_bps / DEFAULT_HZ).max(min_burst),
            (ceil_bps / DEFAULT_HZ).max(min_burst),
        ),
    };

    let buffer = calc_xmittime(rate_bps, burst_bytes);
    let cbuffer = calc_xmittime(ceil_bps, cburst_bytes);

    let rtab = build_rtab(rate_bps, &rate_spec);
    let ctab = build_rtab(ceil_bps, &ceil_spec);

    let opt = TcHtbOpt {
        rate: rate_spec,
        ceil: ceil_spec,
        buffer,
        cbuffer,
        quantum: 0, // Kernel computes automatically as clamp(rate / rate2quantum, 1000, 200_000)
        level: 0,
        prio: 0,
    };

    Ok(ComputedHtbClass {
        opt,
        rtab,
        ctab,
        rate64: (rate_bps > u32::MAX as u64).then_some(rate_bps),
        ceil64: (ceil_bps > u32::MAX as u64).then_some(ceil_bps),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cell_log_matches_mtu() {
        assert_eq!(calc_cell_log(1514), 3); // 256 << 3 = 2048
        assert_eq!(calc_cell_log(2048), 3);
        assert_eq!(calc_cell_log(2049), 4);
        assert_eq!(calc_cell_log(9014), 6); // 256 << 6 = 16384
    }

    #[test]
    fn xmittime_and_rtab_monotonic() {
        // 10 Mbps = 1_250_000 B/s. 1500 B packet -> 1.2 ms -> 18750 ticks
        let ticks = calc_xmittime(1_250_000, 1500);
        assert_eq!(ticks, 18_750);

        let spec = HtbClassSpec {
            class_id: 1,
            parent_class_id: None,
            rate_kbps: 10_000,
            ceil_kbps: 20_000,
            burst_kb: None,
            mtu: 1500,
        };
        let computed = compute_htb_class(&spec).unwrap();
        assert!(computed.opt.buffer > 0);
        assert!(computed.opt.cbuffer > 0);
        assert!(computed.rtab.windows(2).all(|w| w[0] <= w[1]));
        assert!(computed.rtab[255] > computed.rtab[0]);
    }

    #[test]
    fn class_id_16bit_bounds_and_default_leaf() {
        for valid_id in [1u16, 20_000, 0xFFFE, 0xFFFF] {
            let spec = HtbClassSpec {
                class_id: valid_id,
                parent_class_id: (valid_id == 0xFFFF).then_some(0xFF00),
                rate_kbps: 10_000,
                ceil_kbps: 10_000,
                burst_kb: None,
                mtu: 1500,
            };
            assert!(compute_htb_class(&spec).is_ok());
        }

        let spec_zero = HtbClassSpec {
            class_id: 0,
            parent_class_id: None,
            rate_kbps: 10_000,
            ceil_kbps: 10_000,
            burst_kb: None,
            mtu: 1500,
        };
        assert!(matches!(
            compute_htb_class(&spec_zero),
            Err(TcError::InvalidClassId(0))
        ));
    }

    #[test]
    fn happy_and_edge_burst_kb_and_parent_validation() {
        let rate_bps = 10_000u64 * 1000 / 8;
        let explicit = compute_htb_class(&HtbClassSpec {
            class_id: 5,
            parent_class_id: Some(0xFF00),
            rate_kbps: 10_000,
            ceil_kbps: 20_000,
            burst_kb: Some(64),
            mtu: 1500,
        })
        .unwrap();
        assert_eq!(explicit.opt.buffer, calc_xmittime(rate_bps, 64 * 1024));
        assert_eq!(
            explicit.opt.cbuffer,
            calc_xmittime(20_000u64 * 1000 / 8, 64 * 1024)
        );

        // Edge case: 1 KB clamps to min_burst = mtu + 14 (1514 bytes)
        let clamped = compute_htb_class(&HtbClassSpec {
            class_id: 5,
            parent_class_id: Some(0xFF00),
            rate_kbps: 10_000,
            ceil_kbps: 10_000,
            burst_kb: Some(1),
            mtu: 1500,
        })
        .unwrap();
        assert_eq!(clamped.opt.buffer, calc_xmittime(rate_bps, 1514));
    }

    #[test]
    fn negative_invalid_parent_class_ids_rejected() {
        for invalid_parent in [0u16, 0xFFFFu16, 42u16] {
            let spec = HtbClassSpec {
                class_id: 42,
                parent_class_id: Some(invalid_parent),
                rate_kbps: 10_000,
                ceil_kbps: 10_000,
                burst_kb: None,
                mtu: 1500,
            };
            assert!(matches!(
                compute_htb_class(&spec),
                Err(TcError::InvalidParentClassId(p)) if p == invalid_parent
            ));
        }
    }
}
