// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD

//! Self-contained IEEE 802.11a/n/ax/be/bn PHY coding plans, A-MPDU delimiter codec,
//! and SWiFi hardware ABI revision 2/3 register layouts shared with the FPGA modem.

/// 160 MHz unified EHT/UHR FFT size (78.125 kHz subcarrier spacing, 12.8 us @ 160 MS/s).
pub const FFT_2048: usize = 2048;
/// 80 MHz unified EHT/UHR FFT size (78.125 kHz subcarrier spacing, 12.8 us @ 80 MS/s).
pub const FFT_1024: usize = 1024;
/// 20 MHz EHT/UHR FFT size (12.8 us @ 20 MS/s).
pub const FFT_256: usize = 256;
/// Supported EHT/UHR guard intervals in samples at 20 MS/s: 0.8, 1.6, 3.2 us.
pub const GI_0P8_SAMPLES: usize = 16;
pub const GI_1P6_SAMPLES: usize = 32;
pub const GI_3P2_SAMPLES: usize = 64;
/// Supported EHT/UHR guard intervals in samples at 80 MS/s: 0.8, 1.6, 3.2 us.
pub const GI80_0P8_SAMPLES: usize = 64;
pub const GI80_1P6_SAMPLES: usize = 128;
pub const GI80_3P2_SAMPLES: usize = 256;
/// Supported EHT/UHR guard intervals in samples at 160 MS/s: 0.8, 1.6, 3.2 us.
pub const GI160_0P8_SAMPLES: usize = 128;
pub const GI160_1P6_SAMPLES: usize = 256;
pub const GI160_3P2_SAMPLES: usize = 512;

/// IEEE 802.11be / P802.11bn channel bandwidth selector (`U-SIG B3..B5` encoding).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChannelBw {
    Bw20 = 0,
    Bw40 = 1,
    Bw80 = 2,
    Bw160 = 3,
}

impl ChannelBw {
    #[inline(always)]
    pub const fn from_u8(v: u8) -> Self {
        match v & 3 {
            0 => Self::Bw20,
            1 => Self::Bw40,
            2 => Self::Bw80,
            _ => Self::Bw160,
        }
    }

    #[inline(always)]
    pub const fn n_sd(self, fmt: PpduFormat) -> usize {
        match fmt {
            PpduFormat::NonHt | PpduFormat::Dsss => 48,
            PpduFormat::HtMf => 52,
            PpduFormat::UhrTbDru => 102,
            PpduFormat::UhrElr => 48,
            PpduFormat::EhtMu | PpduFormat::UhrMu | PpduFormat::HeSu => match self {
                Self::Bw20 => 234,
                Self::Bw40 => 468,
                Self::Bw80 => 980,
                Self::Bw160 => 1960,
            },
        }
    }

    #[inline(always)]
    pub const fn n_sd_short(self, fmt: PpduFormat) -> usize {
        match fmt {
            PpduFormat::NonHt | PpduFormat::Dsss => 12,
            PpduFormat::HtMf => 52,
            PpduFormat::UhrTbDru => 24,
            PpduFormat::UhrElr => 48,
            PpduFormat::EhtMu | PpduFormat::UhrMu | PpduFormat::HeSu => match self {
                Self::Bw20 => 60,
                Self::Bw40 => 120,
                Self::Bw80 => 240,
                Self::Bw160 => 492,
            },
        }
    }
}

/// Unified PPDU format selector.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PpduFormat {
    NonHt = 0,
    EhtMu = 1,
    UhrMu = 2,
    UhrTbDru = 3,
    UhrElr = 4,
    HeSu = 5,
    HtMf = 6,
    Dsss = 7,
}

impl PpduFormat {
    #[inline(always)]
    pub const fn from_u8(v: u8) -> Self {
        match v & 7 {
            0 => Self::NonHt,
            1 => Self::EhtMu,
            2 => Self::UhrMu,
            3 => Self::UhrTbDru,
            4 => Self::UhrElr,
            5 => Self::HeSu,
            6 => Self::HtMf,
            _ => Self::Dsss,
        }
    }
}

/// Rational LDPC/BCC code rate (`0=1/2, 1=2/3, 2=3/4, 3=5/6`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CodeRate {
    R1_2 = 0,
    R2_3 = 1,
    R3_4 = 2,
    R5_6 = 3,
}

impl CodeRate {
    #[inline(always)]
    pub const fn num(self) -> usize {
        match self {
            Self::R1_2 => 1,
            Self::R2_3 => 2,
            Self::R3_4 => 3,
            Self::R5_6 => 5,
        }
    }

    #[inline(always)]
    pub const fn den(self) -> usize {
        match self {
            Self::R1_2 => 2,
            Self::R2_3 => 3,
            Self::R3_4 => 4,
            Self::R5_6 => 6,
        }
    }

    #[inline(always)]
    pub const fn twelfths(self) -> usize {
        (0xa986 >> (4 * self as u32)) & 15
    }

    #[inline(always)]
    pub const fn mul_floor(self, bits: usize) -> usize {
        ((((bits * self.twelfths()) >> 2) as u32 * 43_691) >> 17) as usize
    }
}

/// MCS modulation and code-rate entry (IEEE 802.11be Table 36-71 + IEEE P802.11bn UHR MCS 17/19/20/23).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct McsParams {
    pub mcs: u8,
    pub nbpscs: usize,
    pub rate: CodeRate,
}

impl McsParams {
    #[inline(always)]
    pub const fn from_mcs(mcs: u8) -> Self {
        let (nbpscs, rate) = match mcs {
            0 => (1, CodeRate::R1_2),
            1 => (2, CodeRate::R1_2),
            2 => (2, CodeRate::R3_4),
            3 => (4, CodeRate::R1_2),
            4 => (4, CodeRate::R3_4),
            5 => (6, CodeRate::R2_3),
            6 => (6, CodeRate::R3_4),
            7 => (6, CodeRate::R5_6),
            8 => (8, CodeRate::R3_4),
            9 => (8, CodeRate::R5_6),
            10 => (10, CodeRate::R3_4),
            11 => (10, CodeRate::R5_6),
            12 => (12, CodeRate::R3_4),
            13 => (12, CodeRate::R5_6),
            17 => (2, CodeRate::R2_3),
            19 => (4, CodeRate::R2_3),
            20 => (4, CodeRate::R5_6),
            23 => (8, CodeRate::R2_3),
            _ => (1, CodeRate::R1_2),
        };
        Self { mcs, nbpscs, rate }
    }
}

/// Complete LDPC & symbol coding plan for one EHT/UHR 20/40/80/160 MHz 1-SS PPDU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CodingPlan {
    pub format: PpduFormat,
    pub bw: ChannelBw,
    pub mcs: McsParams,
    pub psdu_bytes: usize,
    pub n_sd: usize,
    pub n_cbps: usize,
    pub n_dbps: usize,
    pub n_cbps_short: usize,
    pub n_sym_init: usize,
    pub n_sym: usize,
    pub a_init: usize,
    pub a: usize,
    pub ldpc_extra_symbol: bool,
    pub n_pld: usize,
    pub n_avbits: usize,
    pub ldpc_code_id: u8,
    pub l_ldpc: usize,
    pub n_cw: usize,
    pub n_shrt: usize,
    pub n_punc: usize,
    pub n_rep: usize,
    pub n_pad_pre_fec_phy: usize,
    pub n_pad_post_fec: usize,
}

impl CodingPlan {
    #[inline(always)]
    pub const fn is_eht_dcm(format: PpduFormat, mcs: u8) -> bool {
        matches!(format, PpduFormat::EhtMu) && mcs == 15
    }

    #[inline(always)]
    pub const fn nonht_n_sym(rate_idx: u8, psdu_bytes: usize) -> usize {
        let bits = 16 + 8 * psdu_bytes + 6;
        let q12 = ((((bits + 11) >> 2) as u32 * 43_691u32) >> 17) as usize;
        let r = rate_idx & 7;
        let sh: u32 = if r == 1 {
            0
        } else if r == 0 || r == 3 || r == 7 {
            1
        } else if r == 2 || r == 5 {
            2
        } else if r == 4 {
            3
        } else {
            4
        };
        let qp = (q12 + (1usize << sh) - 1) >> sh;
        if r == 1 || r == 3 || r == 5 {
            (((qp + 2) as u32 * 43_691u32) >> 17) as usize
        } else if r == 7 {
            (((qp + 8) as u32 * 29_128u32) >> 18) as usize
        } else {
            qp
        }
    }

    #[inline(always)]
    const fn n_cw_from_pld(n_pld: usize, rate: CodeRate, ldpc2x: bool) -> usize {
        let q0 = (((((n_pld + 1) >> 1) + 80) as u64 * 12_945) >> 20) as usize;
        let q162 = q0 + if q0 * 162 < n_pld { 1 } else { 0 };
        let qb = if ldpc2x { (q162 + 1) >> 1 } else { q162 };
        let k_cw = (if ldpc2x { 324 } else { 162 }) * rate.twelfths();
        let approx = qb.div_ceil(rate.twelfths());
        if approx * k_cw >= n_pld {
            approx
        } else {
            approx + 1
        }
    }

    pub const fn compute_bw(
        format: PpduFormat,
        bw: ChannelBw,
        mcs: u8,
        apep_bytes: usize,
        ldpc2x: bool,
    ) -> Self {
        if matches!(format, PpduFormat::HtMf) {
            let mcs_p = McsParams::from_mcs(mcs & 7);
            let n_cbps = 52 * mcs_p.nbpscs;
            let n_dbps = mcs_p.rate.mul_floor(n_cbps);
            let bits = 16 + 8 * apep_bytes + 6;
            let n_sym = bits.div_ceil(n_dbps);
            return Self {
                format,
                bw: ChannelBw::Bw20,
                mcs: mcs_p,
                psdu_bytes: apep_bytes,
                n_sd: 52,
                n_cbps,
                n_dbps,
                n_cbps_short: n_cbps,
                n_sym_init: n_sym,
                n_sym,
                a_init: 4,
                a: 4,
                ldpc_extra_symbol: false,
                n_pld: n_sym * n_dbps,
                n_avbits: n_sym * n_cbps,
                ldpc_code_id: 0,
                l_ldpc: 0,
                n_cw: 0,
                n_shrt: 0,
                n_punc: 0,
                n_rep: 0,
                n_pad_pre_fec_phy: 0,
                n_pad_post_fec: 0,
            };
        }
        Self::compute_unified(format, bw, mcs, apep_bytes, false, 0, 4, false, ldpc2x)
    }

    #[inline(always)]
    pub const fn nonht(mcs: u8, apep_bytes: usize) -> Self {
        let (nbpscs, n_cbps, n_dbps, rate) = match mcs & 7 {
            0 => (1, 48, 24, CodeRate::R1_2),
            1 => (1, 48, 36, CodeRate::R3_4),
            2 => (2, 96, 48, CodeRate::R1_2),
            3 => (2, 96, 72, CodeRate::R3_4),
            4 => (4, 192, 96, CodeRate::R1_2),
            5 => (4, 192, 144, CodeRate::R3_4),
            6 => (6, 288, 192, CodeRate::R2_3),
            _ => (6, 288, 216, CodeRate::R3_4),
        };
        let psdu_len = if apep_bytes < 14 {
            14
        } else if apep_bytes > stream::MAX_NONHT_PSDU_BYTES {
            stream::MAX_NONHT_PSDU_BYTES
        } else {
            apep_bytes
        };
        let n_sym = Self::nonht_n_sym(mcs, psdu_len);
        Self {
            format: PpduFormat::NonHt,
            bw: ChannelBw::Bw20,
            mcs: McsParams { mcs, nbpscs, rate },
            psdu_bytes: psdu_len,
            n_sd: 48,
            n_cbps,
            n_dbps,
            n_cbps_short: n_cbps,
            n_sym_init: n_sym,
            n_sym,
            a_init: 4,
            a: 4,
            ldpc_extra_symbol: false,
            n_pld: n_sym * n_dbps,
            n_avbits: n_sym * n_cbps,
            ldpc_code_id: 0,
            l_ldpc: 0,
            n_cw: 0,
            n_shrt: 0,
            n_punc: 0,
            n_rep: 0,
            n_pad_pre_fec_phy: 0,
            n_pad_post_fec: 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub const fn compute_unified(
        format: PpduFormat,
        bw: ChannelBw,
        mcs: u8,
        apep_bytes: usize,
        is_tb: bool,
        tb_n_sym: usize,
        tb_a: usize,
        tb_ldpc_extra: bool,
        ldpc2x: bool,
    ) -> Self {
        if matches!(format, PpduFormat::NonHt) {
            return Self::nonht(mcs, apep_bytes);
        }
        Self::ldpc(format, bw, mcs, apep_bytes, is_tb, tb_n_sym, tb_a, tb_ldpc_extra, ldpc2x)
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    pub const fn ldpc(
        format: PpduFormat,
        bw: ChannelBw,
        mcs: u8,
        apep_bytes: usize,
        is_tb: bool,
        tb_n_sym: usize,
        tb_a: usize,
        tb_ldpc_extra: bool,
        ldpc2x: bool,
    ) -> Self {
        let mcs_p = McsParams::from_mcs(mcs);
        let eff_bw = if matches!(format, PpduFormat::EhtMu | PpduFormat::UhrMu | PpduFormat::HeSu) {
            bw
        } else {
            ChannelBw::Bw20
        };
        let dcm = Self::is_eht_dcm(format, mcs);
        let n_sd = if dcm { eff_bw.n_sd(format) >> 1 } else { eff_bw.n_sd(format) };
        let n_sd_short = if dcm { eff_bw.n_sd_short(format) >> 1 } else { eff_bw.n_sd_short(format) };
        let n_cbps = n_sd * mcs_p.nbpscs;
        let n_dbps = mcs_p.rate.mul_floor(n_cbps);
        let n_cbps_short = n_sd_short * mcs_p.nbpscs;
        let n_dbps_short = mcs_p.rate.mul_floor(n_cbps_short);
        let is_elr = matches!(format, PpduFormat::UhrElr);

        let (n_sym_init, a_init, bad_tb) = if is_tb {
            let (nsi, ai) = if tb_ldpc_extra {
                if tb_a == 1 { (tb_n_sym.saturating_sub(1), 4) } else { (tb_n_sym, tb_a.saturating_sub(1)) }
            } else {
                (tb_n_sym, tb_a)
            };
            (nsi, ai, nsi == 0 || ai == 0 || ai > 4)
        } else {
            let ti = 16 + 8 * apep_bytes;
            let q = ti / n_dbps;
            let ex = ti - q * n_dbps;
            let nsi = q + if ex != 0 { 1 } else { 0 };
            let ai = if is_elr || ex == 0 {
                4
            } else if ex <= n_dbps_short {
                1
            } else if ex <= 2 * n_dbps_short {
                2
            } else if ex <= 3 * n_dbps_short {
                3
            } else {
                4
            };
            (nsi, ai, false)
        };

        let n_sym_c = if bad_tb { 1 } else { n_sym_init };
        let a_init_c = if bad_tb { 1 } else { a_init };
        let (last_dbps, last_cbps) =
            if a_init_c < 4 { (a_init_c * n_dbps_short, a_init_c * n_cbps_short) } else { (n_dbps, n_cbps) };
        let n_pld = ((n_sym_c - 1) * n_dbps + last_dbps) & ((1 << 27) - 1);
        let n_avbits_init = ((n_sym_c - 1) * n_cbps + last_cbps) & ((1 << 27) - 1);

        let parity = 12 - mcs_p.rate.twelfths();
        let (few, short, long, room) = if n_avbits_init <= 648 {
            (1, 1, 2, 912 / 12)
        } else if n_avbits_init <= 1296 {
            (1, 2, 3, 1464 / 12)
        } else if n_avbits_init <= 1944 {
            (1, 3, 3, 0)
        } else if n_avbits_init <= 2592 {
            (2, 2, 3, 2916 / 12)
        } else if n_avbits_init <= 3888 {
            (2, 3, 3, 0)
        } else if ldpc2x {
            (0, 6, 6, 0)
        } else {
            (0, 3, 3, 0)
        };
        let units = if n_avbits_init >= n_pld + room * parity { long } else { short };
        let l_ldpc = 648 * units;
        let n_cw = if bad_tb {
            0
        } else if few != 0 {
            few
        } else {
            Self::n_cw_from_pld(n_pld, mcs_p.rate, ldpc2x)
        };

        let twelfth = n_cw * (54 * units);
        let cw_total = 12 * twelfth;
        let total_parity = twelfth * parity;
        let n_shrt = (cw_total - total_parity).saturating_sub(n_pld);

        let (ldpc_extra_symbol, n_sym, a) = if is_tb {
            (tb_ldpc_extra, tb_n_sym, tb_a)
        } else {
            let n_punc_init = cw_total.saturating_sub(n_avbits_init + n_shrt);
            let extra = 10 * n_punc_init > total_parity && 5 * n_shrt < 6 * n_punc_init * mcs_p.rate.num()
                || 10 * n_punc_init > 3 * total_parity;
            let (ns, af) = if extra {
                if is_elr {
                    (n_sym_init + 1, 4)
                } else if a_init == 4 {
                    (n_sym_init + 1, 1)
                } else {
                    (n_sym_init, a_init + 1)
                }
            } else {
                (n_sym_init, a_init)
            };
            (extra, ns, af)
        };

        let n_avbits = if ldpc_extra_symbol {
            if a_init_c == 3 {
                n_avbits_init.wrapping_add(n_cbps.wrapping_sub(3 * n_cbps_short))
            } else {
                n_avbits_init + n_cbps_short
            }
        } else {
            n_avbits_init
        };

        let n_punc = cw_total.saturating_sub(n_avbits + n_shrt);
        let n_rep = (n_avbits + n_shrt).saturating_sub(cw_total);

        let n_cbps_last = if a < 4 { a * n_cbps_short } else { n_cbps };
        let n_pad_post_fec = n_cbps.wrapping_sub(n_cbps_last);
        let psdu_bytes = if bad_tb { 0 } else { n_pld.saturating_sub(16) / 8 };
        let n_pad_pre_fec_phy = if bad_tb { 0 } else { n_pld.saturating_sub(16) % 8 };

        let len_idx = if units == 6 { 3 } else { units as u8 - 1 };
        let ldpc_code_id = len_idx * 4 + (mcs_p.rate as u8);

        Self {
            format,
            bw: eff_bw,
            mcs: mcs_p,
            psdu_bytes,
            n_sd,
            n_cbps,
            n_dbps,
            n_cbps_short,
            n_sym_init,
            n_sym,
            a_init,
            a,
            ldpc_extra_symbol,
            n_pld,
            n_avbits,
            ldpc_code_id,
            l_ldpc,
            n_cw,
            n_shrt,
            n_punc,
            n_rep,
            n_pad_pre_fec_phy,
            n_pad_post_fec,
        }
    }

    #[inline(always)]
    pub const fn tx_time_10(&self, gi: u8) -> usize {
        let mode = stream::tx_ltf_mode_of(self.format, gi);
        let pe = abi::tx_pe_us(self.format, self.mcs.mcs, self.a as u8) as usize;
        200 + if matches!(self.format, PpduFormat::HeSu) {
            sig::he_after_lsig_10(self.n_sym, gi, mode, pe)
        } else {
            sig::eht_after_lsig_10(self.n_sym, gi, mode, pe)
        }
    }
}

/// One packed 32-bit TX descriptor for the unified Wi-Fi 7/8 + Legacy PHY.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Wifi8TxDescriptor(pub i32);

impl Wifi8TxDescriptor {
    #[inline(always)]
    pub const fn new(
        format: PpduFormat,
        mcs: u8,
        psdu_bytes: usize,
        ldpc2x: bool,
        gi_idx: u8,
        bss_color: u8,
    ) -> Self {
        let w = (psdu_bytes as u32 & 0xfff)
            | ((mcs as u32 & 0x1f) << 12)
            | ((format as u32 & 0x7) << 17)
            | ((ldpc2x as u32 & 1) << 20)
            | ((gi_idx as u32 & 0x3) << 21)
            | ((bss_color as u32 & 0x3f) << 23);
        Self(w as i32)
    }

    #[inline(always)]
    pub const fn psdu_bytes(self) -> usize { (self.0 as u32 & 0xfff) as usize }
    #[inline(always)]
    pub const fn mcs(self) -> u8 { ((self.0 as u32 >> 12) & 0x1f) as u8 }
    #[inline(always)]
    pub const fn format(self) -> PpduFormat { PpduFormat::from_u8(((self.0 as u32 >> 17) & 0x7) as u8) }
    #[inline(always)]
    pub const fn ldpc2x(self) -> bool { ((self.0 as u32 >> 20) & 1) != 0 }
    #[inline(always)]
    pub const fn gi_idx(self) -> u8 { ((self.0 as u32 >> 21) & 0x3) as u8 }
    #[inline(always)]
    pub const fn include_preamble(self) -> bool { ((self.0 as u32 >> 29) & 1) != 0 }
    #[inline(always)]
    pub const fn append_fcs(self) -> bool { ((self.0 as u32 >> 30) & 1) != 0 }
    #[inline(always)]
    pub const fn with_preamble(self, enable: bool) -> Self {
        let m = (self.0 as u32 & !(1u32 << 29)) | ((enable as u32) << 29);
        Self(m as i32)
    }
    #[inline(always)]
    pub const fn with_append_fcs(self, enable: bool) -> Self {
        let m = (self.0 as u32 & !(1u32 << 30)) | ((enable as u32) << 30);
        Self(m as i32)
    }
}

pub mod mlo {
    pub const PHY_ABI_REV_SHIFT: u32 = 12;
    pub const PHY_CAP_RX_VERIFIED: u32 = 1 << 16;
    pub const RX_REC_PL_VERIFIED: u32 = 1 << 16;

    pub const SUBCH_OFDM_GAIN: f64 = 0.534_56;
    pub const CCA_INST_GAIN: f64 = 4.0 / core::f64::consts::PI;
    pub const SUBCH_THR_Q12: i32 = (4096.0 * SUBCH_OFDM_GAIN / CCA_INST_GAIN / 2.0 + 0.5) as i32;
    pub const ED_LEVEL_DBM: i32 = -62;

    #[inline(always)]
    pub const fn subch_threshold(cca: i32) -> i32 {
        let t = ((cca & 0xffff) * SUBCH_THR_Q12) >> 12;
        if t > 1 { t } else { 1 }
    }

    const fn db_ratio(db: i32) -> f64 {
        let mut r = 1.0f64;
        let mut d = if db < 0 { -db } else { db };
        while d > 0 {
            r *= 1.258_925_411_794_167_2;
            d -= 1;
        }
        if db < 0 { 1.0 / r } else { r }
    }

    pub const fn cca_word_at_dbm(dbm: i32) -> i32 {
        (2_147_483_648.0 * db_ratio(dbm - super::stream::ADC_FULL_SCALE_DBM) * CCA_INST_GAIN + 0.5) as i32
    }
}

pub mod sig {
    pub const AMPDU_DELIM_PL_VERIFIED: u32 = 1 << 1;

    pub fn crc8_bits(bits: &[u8]) -> u8 {
        let mut reg = 0xffu8;
        for &b in bits {
            let fb = ((reg >> 7) ^ (b & 1)) & 1;
            reg = (reg << 1) ^ (if fb != 0 { 0x07 } else { 0x00 });
        }
        !reg
    }

    #[inline(always)]
    pub fn crc8_u16(w16: u16) -> u8 {
        #[inline(always)]
        fn par16(v: u16) -> u8 {
            let x = v ^ (v >> 8);
            let x = x ^ (x >> 4);
            let x = x ^ (x >> 2);
            ((x ^ (x >> 1)) & 1) as u8
        }
        0x28u8
            ^ par16(w16 & 0x838a)
            ^ (par16(w16 & 0xc24f) << 1)
            ^ (par16(w16 & 0xe2ad) << 2)
            ^ (par16(w16 & 0x7156) << 3)
            ^ (par16(w16 & 0x38ab) << 4)
            ^ (par16(w16 & 0x1c55) << 5)
            ^ (par16(w16 & 0x0e2a) << 6)
            ^ (par16(w16 & 0x0715) << 7)
    }

    #[inline(always)]
    pub const fn ampdu_pad(mpdu_len: usize) -> usize {
        (4 - (mpdu_len & 3)) & 3
    }

    pub fn ampdu_delimiter(mpdu_len: usize, eof: bool) -> [u8; 4] {
        let len = mpdu_len as u32;
        let b0 = ((eof as u8) & 1) | (((len >> 12) as u8 & 0x3) << 2) | (((len & 0xf) as u8) << 4);
        let b1 = ((len >> 4) & 0xff) as u8;
        let mut header_bits = [0u8; 16];
        for i in 0..8 {
            header_bits[i] = (b0 >> i) & 1;
            header_bits[8 + i] = (b1 >> i) & 1;
        }
        let b2 = crc8_bits(&header_bits).reverse_bits();
        [b0, b1, b2, 0x4e]
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct AmpduDelim {
        pub mpdu_len: usize,
        pub eof: bool,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct AmpduStep {
        pub advance: usize,
        pub mpdu_len: usize,
        pub end: bool,
    }

    impl AmpduDelim {
        #[inline(always)]
        pub fn decode(d: u32, end: usize, psdu_bytes: usize) -> Self {
            let d0 = (d & 0xff) as usize;
            let valid = (d >> 24) == 0x4e && ((d >> 16) & 0xff) as u8 == crc8_u16(d as u16).reverse_bits();
            let len = ((d0 >> 4) & 0xf) | (((d >> 8) & 0xff) as usize) << 4 | ((d0 >> 2) & 0x3) << 12;
            let eof_bit = (d0 & 1) != 0;
            let mpdu = valid && len >= 4 && end + len <= psdu_bytes;
            Self { mpdu_len: if mpdu { len } else { 0 }, eof: valid && eof_bit && (mpdu || len == 0) }
        }

        #[inline(always)]
        pub fn step(d: u32, at: usize, psdu_bytes: usize) -> AmpduStep {
            let dl = Self::decode(d, at + 4, psdu_bytes);
            let mpdu = dl.mpdu_len != 0;
            let advance = if mpdu { (4 + dl.mpdu_len + ampdu_pad(dl.mpdu_len)).min(psdu_bytes - at) } else if dl.eof { 0 } else { 4 };
            AmpduStep { advance, mpdu_len: dl.mpdu_len, end: dl.eof }
        }

        #[inline(always)]
        pub fn with_verified(d: u32, verified: bool) -> u32 {
            let lo = (d & 0xffff & !AMPDU_DELIM_PL_VERIFIED) | if verified { AMPDU_DELIM_PL_VERIFIED } else { 0 };
            lo | (u32::from(crc8_u16(lo as u16).reverse_bits()) << 16) | (d & 0xff00_0000)
        }
    }

    #[inline(always)]
    pub const fn ltf_sym_dur_10(gi_idx: u8, ltf_mode: u8) -> usize {
        let gi_10 = match gi_idx { 0 | 3 => 8usize, 1 => 16, _ => 32 };
        match ltf_mode {
            2 => 32 + gi_10,
            1 => 64 + gi_10,
            _ => 128 + gi_10,
        }
    }

    #[inline(always)]
    pub const fn eht_after_lsig_10(n_sym: usize, gi_idx: u8, ltf_mode: u8, pe_us: usize) -> usize {
        let t_sym_10 = match gi_idx { 0 | 3 => 136usize, 1 => 144, _ => 160 };
        240 + ltf_sym_dur_10(gi_idx, ltf_mode) + n_sym * t_sym_10 + pe_us * 10
    }

    #[inline(always)]
    pub const fn he_after_lsig_10(n_sym: usize, gi_idx: u8, ltf_mode: u8, pe_us: usize) -> usize {
        let t_sym_10 = match gi_idx { 0 | 3 => 136usize, 1 => 144, _ => 160 };
        160 + ltf_sym_dur_10(gi_idx, ltf_mode) + n_sym * t_sym_10 + pe_us * 10
    }
}

pub mod stream {
    use super::{ChannelBw, CodingPlan, PpduFormat, Wifi8TxDescriptor};

    pub const MAX_NONHT_PSDU_BYTES: usize = 2_048;
    pub const MAX_PL_PSDU_BYTES: usize = 65_532;
    pub const MAX_TX_PSDU_BYTES: usize = 524_284;
    pub const TB_N_SYM_MAX: usize = 0x7f;
    pub const PPDU_MAX_TIME_US: usize = 5_484;
    pub const TX_MAX_MCS_160: u8 = 13;
    pub const ADC_FULL_SCALE_DBM: i32 = 0;

    #[inline(always)]
    pub const fn tx_ltf_mode_of(format: PpduFormat, gi_idx: u8) -> u8 {
        let half = (matches!(format, PpduFormat::HeSu) && gi_idx == 1)
            || (matches!(format, PpduFormat::EhtMu | PpduFormat::UhrMu) && (gi_idx == 1 || gi_idx == 3));
        if matches!(format, PpduFormat::UhrElr) || half { 1 } else { 0 }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Wifi8Ctrl {
        pub word0: i32,
        pub word1: i32,
    }

    impl Wifi8Ctrl {
        #[inline(always)]
        pub const fn new(
            desc: Wifi8TxDescriptor,
            scram_seed: u16,
            max_iter: u8,
            check_smpdu: bool,
            packet_id: u8,
        ) -> Self {
            let iter4 = (max_iter & 0xf) as u32;
            let w1 = (scram_seed as u32 & 0x7ff)
                | (iter4 << 11)
                | ((check_smpdu as u32 & 1) << 27)
                | ((packet_id as u32 & 0xf) << 28);
            Self { word0: desc.0, word1: w1 as i32 }
        }

        #[inline(always)]
        pub const fn with_bw(self, bw: ChannelBw) -> Self {
            let w1 = ((self.word1 as u32) & !(3u32 << 15)) | (((bw as u32) & 3) << 15);
            Self { word0: self.word0, word1: w1 as i32 }
        }

        #[inline(always)]
        pub const fn desc(self) -> Wifi8TxDescriptor { Wifi8TxDescriptor(self.word0 & 0x7fff_ffff) }
        #[inline(always)]
        pub const fn has_tx_sta_id(self) -> bool { ((self.word0 as u32) >> 31) != 0 }
        #[inline(always)]
        pub const fn with_tx_sta_id(self, sta_id: u16) -> Self {
            let w0 = (self.word0 as u32) | (1u32 << 31);
            let w1 = ((self.word1 as u32) & 0x1_ffff) | (((sta_id as u32) & 0x7ff) << 17);
            Self { word0: w0 as i32, word1: w1 as i32 }
        }
        #[inline(always)]
        pub const fn bw(self) -> ChannelBw { ChannelBw::from_u8(((self.word1 as u32 >> 15) & 0x3) as u8) }
        #[inline(always)]
        pub const fn tb_n_sym(self) -> usize { ((self.word1 as u32 >> 17) as usize) & TB_N_SYM_MAX }
        #[inline(always)]
        pub const fn tb_a(self) -> usize { (((self.word1 as u32 >> 24) & 0x3) as usize) + 1 }
        #[inline(always)]
        pub const fn tb_ldpc_extra(self) -> bool { ((self.word1 as u32 >> 26) & 1) != 0 }

        #[inline(always)]
        pub const fn max_tx_psdu_bytes(self) -> usize {
            if self.has_tx_sta_id() { MAX_TX_PSDU_BYTES } else { MAX_PL_PSDU_BYTES }
        }

        #[inline(always)]
        pub const fn tx_psdu_bytes(self) -> usize {
            let d = self.desc();
            let lo = d.psdu_bytes();
            if matches!(d.format(), PpduFormat::NonHt) {
                lo
            } else {
                let hi = (((self.word1 as u32) >> 11) & 0xf) as usize;
                let top = if self.has_tx_sta_id() { ((self.word1 as u32 >> 28) & 7) as usize } else { 0 };
                lo | (hi << 12) | (top << 16)
            }
        }

        #[inline(always)]
        pub const fn with_tx_psdu_bytes(self, bytes: usize) -> Self {
            let max = self.max_tx_psdu_bytes();
            let clamped = if bytes > max { max } else { bytes };
            let lo = (clamped & 0xfff) as u32;
            let hi = ((clamped >> 12) & 0xf) as u32;
            let w0 = ((self.word0 as u32) & !0xfff) | lo;
            let w1 = if matches!(self.desc().format(), PpduFormat::NonHt) {
                self.word1 as u32
            } else {
                ((self.word1 as u32) & !(0xfu32 << 11)) | (hi << 11)
            };
            let w1 = if self.has_tx_sta_id() {
                (w1 & !(7u32 << 28)) | (((clamped >> 16) as u32) << 28)
            } else {
                w1
            };
            Self { word0: w0 as i32, word1: w1 as i32 }
        }

        #[inline(always)]
        pub const fn tx_coding_plan(self) -> CodingPlan {
            let d = self.desc();
            let tb_sym = if self.has_tx_sta_id() { 0 } else { self.tb_n_sym() };
            let is_tb = tb_sym != 0 && !matches!(d.format(), PpduFormat::NonHt);
            CodingPlan::compute_unified(
                d.format(),
                self.bw(),
                d.mcs(),
                self.tx_psdu_bytes(),
                is_tb,
                tb_sym,
                self.tb_a(),
                self.tb_ldpc_extra(),
                d.ldpc2x(),
            )
        }
    }

    #[repr(transparent)]
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Wifi8RxStatus(pub i32);

    impl Wifi8RxStatus {
        const HT_BARE: u8 = 1 << 7;

        #[inline(always)]
        pub const fn new(
            psdu_bytes: usize,
            ldpc_pass: bool,
            fcs_ok: bool,
            delim_ok: bool,
            max_iters: u8,
            packet_id: u8,
        ) -> Self {
            Self::with_ack(psdu_bytes, ldpc_pass, fcs_ok, delim_ok, false, max_iters, packet_id)
        }

        #[inline(always)]
        pub const fn with_ack(
            psdu_bytes: usize,
            ldpc_pass: bool,
            fcs_ok: bool,
            delim_ok: bool,
            ack_sent: bool,
            max_iters: u8,
            packet_id: u8,
        ) -> Self {
            let p12 = if psdu_bytes > 4095 { 4095u32 } else { psdu_bytes as u32 };
            let w = p12
                | ((ldpc_pass as u32 & 1) << 12)
                | ((fcs_ok as u32 & 1) << 13)
                | ((delim_ok as u32 & 1) << 14)
                | ((ack_sent as u32 & 1) << 15)
                | ((max_iters as u32 & 0xff) << 16)
                | ((packet_id as u32 & 0xff) << 24);
            Self(w as i32)
        }

        #[inline(always)]
        pub const fn refused(format_bw_tag: u8, reason: u8) -> Self {
            Self::new(0, false, false, false, reason & super::abi::RX_REFUSED_REASON_MASK as u8, format_bw_tag & 0x3f)
        }

        #[inline(always)]
        pub const fn refused_reason(self) -> u8 {
            ((self.0 as u32 >> super::abi::RX_REFUSED_REASON_SHIFT) & super::abi::RX_REFUSED_REASON_MASK) as u8
        }

        #[inline(always)]
        pub const fn psdu_bytes(self) -> usize { (self.0 as u32 & 0xfff) as usize }
        #[inline(always)]
        pub const fn ldpc_pass(self) -> bool { ((self.0 as u32 >> 12) & 1) != 0 }
        #[inline(always)]
        pub const fn fcs_ok(self) -> bool { ((self.0 as u32 >> 13) & 1) != 0 }
        #[inline(always)]
        pub const fn delim_ok(self) -> bool { ((self.0 as u32 >> 14) & 1) != 0 }
        #[inline(always)]
        pub const fn ack_sent(self) -> bool { ((self.0 as u32 >> 15) & 1) != 0 }
        #[inline(always)]
        const fn rate_byte(self) -> u8 { (self.0 as u32 >> 16) as u8 }
        #[inline(always)]
        pub const fn max_iters(self) -> u8 {
            let raw = self.rate_byte();
            if self.format_bw_tag() & 0xf == PpduFormat::HtMf as u8 { raw & !Self::HT_BARE } else { raw }
        }
        #[inline(always)]
        pub const fn is_ampdu(self) -> bool {
            let fmt = self.format_bw_tag() & 0xf;
            fmt != PpduFormat::NonHt as u8 && fmt != PpduFormat::Dsss as u8
                && !(fmt == PpduFormat::HtMf as u8 && self.rate_byte() & Self::HT_BARE != 0)
        }
        #[inline(always)]
        pub const fn packet_id(self) -> u8 { ((self.0 as u32 >> 24) & 0xff) as u8 }
        #[inline(always)]
        pub const fn with_mlo_flags(self, link_id: u8, mld_dup: bool) -> Self {
            let w = (self.0 as u32 & 0x3fff_ffff)
                | (((link_id & 1) as u32) << 30)
                | ((mld_dup as u32) << 31);
            Self(w as i32)
        }
        #[inline(always)]
        pub const fn link_id(self) -> u8 { ((self.0 as u32 >> 30) & 1) as u8 }
        #[inline(always)]
        pub const fn mld_dup(self) -> bool { ((self.0 as u32 >> 31) & 1) != 0 }
        #[inline(always)]
        pub const fn format_bw_tag(self) -> u8 { ((self.0 as u32 >> 24) & 0x3f) as u8 }
    }
}

pub mod abi {
    pub const PHY_ABI_REV: u32 = 3 << super::mlo::PHY_ABI_REV_SHIFT;
    pub const FP_OP_SET_LINK1: u8 = 6;
    pub const BASE_PHY_STATUS2_GPIO: u64 = 0xA014_0000;
    pub const BASE_RX_CFG_GPIO: u64 = 0xA015_0000;
    pub const GPIO_CH1_DATA: u64 = 0x0;
    pub const GPIO_CH2_DATA: u64 = 0x8;
    pub const CTRL_ENERGY_MIN_RESTART_BIT: u32 = 1 << 21;
    pub const CCA_WORD_DEFAULT: [i32; 2] = [super::mlo::cca_word_at_dbm(super::mlo::ED_LEVEL_DBM); 2];

    pub const RX_REFUSED_REASON_SHIFT: u32 = 16;
    pub const RX_REFUSED_REASON_MASK: u32 = 0xf;
    pub const RX_REFUSED_NONE: u8 = 0;
    pub const RX_REFUSED_SIG_CHECK: u8 = 1;
    pub const RX_REFUSED_NOT_SU: u8 = 2;
    pub const RX_REFUSED_CODING: u8 = 3;
    pub const RX_REFUSED_STREAMS: u8 = 4;
    pub const RX_REFUSED_MCS: u8 = 5;
    pub const RX_REFUSED_LTF: u8 = 6;
    pub const RX_REFUSED_STBC_DCM: u8 = 7;
    pub const RX_REFUSED_DOPPLER: u8 = 8;
    pub const RX_REFUSED_WIDTH: u8 = 9;
    pub const RX_REFUSED_LENGTH: u8 = 10;
    pub const RX_REFUSED_PLAN: u8 = 11;
    pub const RX_REFUSED_SIG_FORM: u8 = 12;
    pub const RX_REFUSED_SIG_DECODE: u8 = 13;

    pub const REPLY_PAD_US: u32 = 16;
    pub const REPLY_PAD_EHT_US: u32 = 20;
    pub const BSS_BASIC_RATES: u8 = 0b011;
    pub const BSS_PE_NOMINAL_US: u8 = 20;

    pub const fn pe_us(nominal_us: u8, a: u8) -> u8 {
        nominal_us.saturating_sub(4 * (4 - a))
    }

    pub const fn tx_pe_us(format: super::PpduFormat, mcs: u8, a: u8) -> u8 {
        pe_us(nominal_pe_us(format, mcs, BSS_PE_NOMINAL_US), a)
    }

    pub const fn nominal_pe_us(format: super::PpduFormat, mcs: u8, asked_us: u8) -> u8 {
        let allowed = match format {
            super::PpduFormat::EhtMu | super::PpduFormat::UhrMu | super::PpduFormat::UhrElr => {
                if super::McsParams::from_mcs(mcs).nbpscs == 12 { 20 } else { 16 }
            }
            super::PpduFormat::HeSu => 16,
            _ => 0,
        };
        if allowed < asked_us { allowed } else { asked_us }
    }

    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub struct PhyStatus2 {
        pub subch_busy: u8,
        pub track_bound: [u8; 2],
        pub drop_blocks: [u8; 2],
    }

    impl PhyStatus2 {
        pub const DROP_MAX: u8 = 15;

        pub const fn pack(&self) -> u32 {
            self.subch_busy as u32
                | (self.track_bound[0] as u32) << 8
                | (self.track_bound[1] as u32) << 16
                | ((self.drop_blocks[0] & 0xf) as u32) << 24
                | ((self.drop_blocks[1] & 0xf) as u32) << 28
        }

        pub const fn unpack(w: u32) -> Self {
            Self {
                subch_busy: w as u8,
                track_bound: [(w >> 8) as u8, (w >> 16) as u8],
                drop_blocks: [((w >> 24) & 0xf) as u8, (w >> 28) as u8],
            }
        }
    }

    pub const TX_NARROW_TO_20: u8 = 1;
    pub const TX_NARROW_TO_40: u8 = 2;
    pub const TX_NARROW_TO_80: u8 = 3;
    pub const TX_NARROW_PUNCTURED: u8 = 4;

    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub struct PhyStatus3 {
        pub narrowed: [u8; 4],
    }

    impl PhyStatus3 {
        pub const fn pack(&self) -> u32 { u32::from_le_bytes(self.narrowed) }
        pub const fn unpack(w: u32) -> Self { Self { narrowed: w.to_le_bytes() } }
    }

    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub struct RxCarrierCfg {
        pub tone_per_carrier_q30: [u16; 2],
    }

    impl RxCarrierCfg {
        pub const fn pack(&self) -> u32 {
            self.tone_per_carrier_q30[0] as u32 | (self.tone_per_carrier_q30[1] as u32) << 16
        }

        pub const fn unpack(w: u32) -> Self {
            Self { tone_per_carrier_q30: [w as u16, (w >> 16) as u16] }
        }

        pub const fn tone_per_carrier_q30(carrier_hz: u64) -> u16 {
            assert!(carrier_hz >= 2_400_000_000);
            (((78_125u64 << 30) + carrier_hz / 2) / carrier_hz) as u16
        }
    }

    pub const fn idle_item(w: u32) -> u8 { (w & 0xf) as u8 }
    pub const IDLE_ITEM_DC_L0: u8 = 8;
    pub const IDLE_ITEM_DC_L1: u8 = 9;
    pub const IDLE_ITEM_ARB_L0: u8 = 10;
    pub const IDLE_ITEM_ARB_L1: u8 = 11;

    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub struct SubchEnergy {
        pub subch: u8,
        pub energy: u16,
        pub energy_min: u16,
    }

    impl SubchEnergy {
        pub const MAX: u16 = 0x3fff;

        pub const fn pack(&self) -> u32 {
            (self.subch & 7) as u32
                | ((self.energy & Self::MAX) as u32) << 4
                | ((self.energy_min & Self::MAX) as u32) << 18
        }

        pub const fn unpack(w: u32) -> Self {
            Self { subch: (w & 7) as u8, energy: ((w >> 4) as u16) & Self::MAX, energy_min: (w >> 18) as u16 }
        }
    }

    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub struct IdleDc {
        pub link: u8,
        pub mean_i_q2: i16,
        pub mean_q_q2: i16,
    }

    impl IdleDc {
        pub const MAX: i16 = 8191;

        pub const fn pack(&self) -> u32 {
            (IDLE_ITEM_DC_L0 + (self.link & 1)) as u32
                | ((self.mean_i_q2 as u32) & 0x3fff) << 4
                | ((self.mean_q_q2 as u32) & 0x3fff) << 18
        }

        pub const fn unpack(w: u32) -> Self {
            Self {
                link: idle_item(w).wrapping_sub(IDLE_ITEM_DC_L0) & 1,
                mean_i_q2: ((w << 14) as i32 >> 18) as i16,
                mean_q_q2: (w as i32 >> 18) as i16,
            }
        }
    }

    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub struct TxAdmitCounts {
        pub link: u8,
        pub refused: u8,
        pub no_preamble: u8,
        pub inflight_drops: u8,
        pub too_long_narrowed: u8,
    }

    impl TxAdmitCounts {
        pub const fn pack(&self) -> u32 {
            (IDLE_ITEM_ARB_L0 + (self.link & 1)) as u32
                | (self.refused as u32) << 4
                | (self.no_preamble as u32) << 12
                | (self.inflight_drops as u32) << 20
                | ((self.too_long_narrowed & 0xf) as u32) << 28
        }

        pub const fn unpack(w: u32) -> Self {
            Self {
                link: idle_item(w).wrapping_sub(IDLE_ITEM_ARB_L0) & 1,
                refused: (w >> 4) as u8,
                no_preamble: (w >> 12) as u8,
                inflight_drops: (w >> 20) as u8,
                too_long_narrowed: (w >> 28) as u8,
            }
        }
    }

    pub const FP_STA_Q1024: u32 = 1 << 1;
    pub const FP_STA_BA256: u32 = 1 << 3;
    pub const FP_CMD_AGG_TOP_SHIFT: u32 = 12;
    pub const FP_CMD_MPDUS_TOP_SHIFT: u32 = 15;
    pub const FP_CMD_NARROW_SHIFT: u32 = 16;
    pub const FP_STAT_CAP_LONG_AMPDU: u32 = 1 << 20;
    pub const FP_STAT_CAP_AMPDU_256: u32 = 1 << 21;
    pub const FP_STAT_CAP_MLO_DUP: u32 = 1 << 22;
    pub const FP_STAT_CAP_Q1024_ECN: u32 = 1 << 23;
    pub const FP_LINK1_DUP: u32 = 1 << 1;
    pub const FP_MAX_AGG_MPDUS: usize = 256;
    pub const FP_MIN_AGG_BYTES: usize = 1_600;
    pub const FP_MAX_AMPDU_BYTES: usize = FP_MAX_AGG_MPDUS * (1_536 + 8);
}
