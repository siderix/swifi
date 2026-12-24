// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! Pure-Rust IEEE 802.11bf / Wi-Fi 8 Integrated Sensing & Communications (ISAC) Engine.
//!
//! Zero external FFT dependencies:
//! - Iterative Cooley-Tukey radix-2 FFT / IFFT (`fft_radix2`)
//! - Power-weighted linear-slope phase sanitization (`sanitize_csi_phase`)
//! - Hann-windowed zero-padded CIR range-delay profile with parabolic sub-bin interpolation
//! - Static clutter-subtracted signed micro-Doppler velocity spectrum & stationary breathing (`0.1–0.6 Hz` BPM)
//! - All 3 standards-aligned modes: `passive`, `active_ndpa`, and closed-loop `mlo_proactive_steer`.

use crate::abi::{encode_csi_sxc_record, wall_time_secs, CsiFrame, RadioBand, CSI_BINARY_MAGIC};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::f64::consts::PI;
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

pub const C_LIGHT_MPS: f64 = 299_792_458.0;
pub const ISAC_MODES: [&str; 3] = ["passive", "active_ndpa", "mlo_proactive_steer"];

#[derive(Clone, Copy, Debug, Default)]
pub struct C64 {
    pub re: f64,
    pub im: f64,
}

impl C64 {
    #[inline(always)]
    pub const fn new(re: f64, im: f64) -> Self {
        Self { re, im }
    }
    #[inline(always)]
    pub fn norm_sq(self) -> f64 {
        self.re * self.re + self.im * self.im
    }
    #[inline(always)]
    pub fn abs(self) -> f64 {
        self.norm_sq().sqrt()
    }
    #[inline(always)]
    pub fn add(self, o: Self) -> Self {
        Self::new(self.re + o.re, self.im + o.im)
    }
    #[inline(always)]
    pub fn sub(self, o: Self) -> Self {
        Self::new(self.re - o.re, self.im - o.im)
    }
    #[inline(always)]
    pub fn mul(self, o: Self) -> Self {
        Self::new(self.re * o.re - self.im * o.im, self.re * o.im + self.im * o.re)
    }
    #[inline(always)]
    pub fn scale(self, s: f64) -> Self {
        Self::new(self.re * s, self.im * s)
    }
}

pub fn link_carrier_hz(band: RadioBand, channel: u8) -> f64 {
    f64::from(band.freq_mhz(channel)) * 1e6
}

pub fn subcarrier_spacing_hz(fmt: u8, bw: u8, n_tones: usize) -> f64 {
    if fmt == 0 {
        return 312_500.0;
    }
    let min_full = match bw & 3 {
        0 => 200,
        1 => 400,
        2 => 800,
        _ => 1600,
    };
    if n_tones >= min_full {
        return 78_125.0;
    }
    let bw_hz = match bw & 3 {
        0 => 20_000_000.0,
        1 => 40_000_000.0,
        2 => 80_000_000.0,
        _ => 160_000_000.0,
    };
    bw_hz / (n_tones.max(1) as f64)
}

#[inline]
fn round_n(v: f64, scale: f64) -> f64 {
    (v * scale).round() / scale
}

/// Iterative Cooley-Tukey radix-2 FFT / IFFT (allocates output of length `n_fft.next_power_of_two()`).
pub fn fft_radix2(vec: &[C64], inverse: bool, min_n_fft: usize) -> Vec<C64> {
    let n0 = vec.len();
    if n0 == 0 {
        return Vec::new();
    }
    let n = n0.max(min_n_fft).next_power_of_two();
    let mut a = vec![C64::default(); n];
    a[..n0].copy_from_slice(vec);

    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while (j & bit) != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            a.swap(i, j);
        }
    }

    let sign = if inverse { 1.0 } else { -1.0 };
    let mut len = 2usize;
    while len <= n {
        let ang = sign * 2.0 * PI / (len as f64);
        let wlen = C64::new(ang.cos(), ang.sin());
        let half = len >> 1;
        let mut i = 0usize;
        while i < n {
            let mut w = C64::new(1.0, 0.0);
            for k in 0..half {
                let u = a[i + k];
                let v = a[i + k + half].mul(w);
                a[i + k] = u.add(v);
                a[i + k + half] = u.sub(v);
                w = w.mul(wlen);
            }
            i += len;
        }
        len <<= 1;
    }

    if inverse {
        let inv_n = 1.0 / (n as f64);
        for x in &mut a {
            *x = x.scale(inv_n);
        }
    }
    a
}

/// Remove linear SFO/timing-offset phase slope across active subcarriers while preserving
/// common-phase frame-to-frame Doppler rotation. Returns `(h_sanitized, slope, mean_phase)`.
pub fn sanitize_csi_phase(h_vec: &[C64]) -> (Vec<C64>, f64, f64) {
    let n = h_vec.len();
    if n < 2 {
        let p0 = if n == 1 { h_vec[0].im.atan2(h_vec[0].re) } else { 0.0 };
        return (h_vec.to_vec(), 0.0, p0);
    }
    let mut max_m = 0.0f64;
    let mut mags = Vec::with_capacity(n);
    for &v in h_vec {
        let m = v.abs();
        if m > max_m { max_m = m; }
        mags.push(m);
    }
    if max_m <= 1e-12 {
        return (h_vec.to_vec(), 0.0, 0.0);
    }
    let thresh = max_m * 0.05;
    let mut idxs = Vec::with_capacity(n);
    let mut phis = Vec::with_capacity(n);
    let mut weights = Vec::with_capacity(n);
    let mut prev_p: Option<f64> = None;
    let mut unwrapped = 0.0f64;

    for (k, (&val, &m)) in h_vec.iter().zip(mags.iter()).enumerate() {
        if m < thresh { continue; }
        let p = val.im.atan2(val.re);
        if let Some(pp) = prev_p {
            let mut dp = p - pp;
            while dp > PI { dp -= 2.0 * PI; }
            while dp < -PI { dp += 2.0 * PI; }
            unwrapped += dp;
        } else {
            unwrapped = p;
        }
        prev_p = Some(p);
        idxs.push(k as f64);
        phis.push(unwrapped);
        weights.push(m * m);
    }
    if idxs.len() < 2 {
        return (h_vec.to_vec(), 0.0, phis.first().copied().unwrap_or(0.0));
    }
    let w_sum: f64 = weights.iter().sum();
    let k_bar: f64 = weights.iter().zip(&idxs).map(|(w, k)| w * k).sum::<f64>() / w_sum;
    let p_bar: f64 = weights.iter().zip(&phis).map(|(w, p)| w * p).sum::<f64>() / w_sum;
    let mut num = 0.0;
    let mut den = 0.0;
    for ((&w, &k), &p) in weights.iter().zip(&idxs).zip(&phis) {
        let dk = k - k_bar;
        num += w * dk * (p - p_bar);
        den += w * dk * dk;
    }
    let slope = if den > 1e-12 { num / den } else { 0.0 };
    let mut out = Vec::with_capacity(n);
    for (k, &val) in h_vec.iter().enumerate() {
        let corr = -slope * (k as f64 - k_bar);
        out.push(val.mul(C64::new(corr.cos(), corr.sin())));
    }
    (out, slope, p_bar)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CirProfile {
    pub delays_ns: Vec<f64>,
    pub ranges_m: Vec<f64>,
    pub power_db: Vec<f64>,
    pub peak_delay_ns: f64,
    pub peak_range_m: f64,
    pub delay_spread_ns: f64,
}

pub fn compute_cir_profile(h_vec: &[C64], df_hz: f64, max_bins: usize) -> CirProfile {
    let n = h_vec.len();
    if n == 0 || df_hz <= 0.0 {
        return CirProfile::default();
    }
    let mut hw = Vec::with_capacity(n);
    if n > 1 {
        let denom = (n - 1) as f64;
        for (i, &h) in h_vec.iter().enumerate() {
            let w = 0.5 * (1.0 - (2.0 * PI * (i as f64) / denom).cos());
            hw.push(h.scale(w));
        }
    } else {
        hw.push(h_vec[0]);
    }
    let n_fft = (2 * n).max(256).next_power_of_two();
    let cir = fft_radix2(&hw, true, n_fft);
    let dt_s = 1.0 / ((n_fft as f64) * df_hz);
    let dt_ns = dt_s * 1e9;
    let disp_n = max_bins.min(n_fft / 2);
    let pows: Vec<f64> = (0..disp_n).map(|m| cir[m].norm_sq()).collect();
    let mut max_p = 0.0f64;
    let mut peak_i = 0usize;
    for (i, &p) in pows.iter().enumerate() {
        if p > max_p {
            max_p = p;
            peak_i = i;
        }
    }
    let delays_ns: Vec<f64> = (0..disp_n).map(|m| round_n(m as f64 * dt_ns, 100.0)).collect();
    let ranges_m: Vec<f64> = (0..disp_n)
        .map(|m| round_n(m as f64 * dt_s * C_LIGHT_MPS, 100.0))
        .collect();
    if max_p <= 1e-24 {
        return CirProfile {
            delays_ns,
            ranges_m,
            power_db: vec![-60.0; disp_n],
            peak_delay_ns: 0.0,
            peak_range_m: 0.0,
            delay_spread_ns: 0.0,
        };
    }
    let mut delta = 0.0f64;
    if peak_i > 0 && peak_i + 1 < disp_n {
        let y0 = pows[peak_i - 1].max(1e-24).ln();
        let y1 = pows[peak_i].max(1e-24).ln();
        let y2 = pows[peak_i + 1].max(1e-24).ln();
        let denom = y0 - 2.0 * y1 + y2;
        if denom.abs() > 1e-12 {
            delta = (0.5 * (y0 - y2) / denom).clamp(-0.5, 0.5);
        }
    }
    let peak_delay_ns = ((peak_i as f64 + delta) * dt_ns).max(0.0);
    let peak_range_m = peak_delay_ns * 1e-9 * C_LIGHT_MPS;

    let thresh_p = max_p * 0.01;
    let mut p_sum = 0.0;
    let mut t_mean = 0.0;
    for (m, &p) in pows.iter().enumerate() {
        if p >= thresh_p {
            p_sum += p;
            t_mean += p * (m as f64 * dt_ns);
        }
    }
    let delay_spread_ns = if p_sum > 0.0 {
        t_mean /= p_sum;
        let t_var: f64 = pows
            .iter()
            .enumerate()
            .filter(|&(_, &p)| p >= thresh_p)
            .map(|(m, &p)| {
                let d = m as f64 * dt_ns - t_mean;
                p * d * d
            })
            .sum::<f64>()
            / p_sum;
        t_var.max(0.0).sqrt()
    } else {
        0.0
    };
    let power_db: Vec<f64> = pows
        .iter()
        .map(|&p| round_n((10.0 * (p / max_p).max(1e-6).log10()).max(-60.0), 100.0))
        .collect();
    CirProfile {
        delays_ns,
        ranges_m,
        power_db,
        peak_delay_ns: round_n(peak_delay_ns, 100.0),
        peak_range_m: round_n(peak_range_m, 100.0),
        delay_spread_ns: round_n(delay_spread_ns, 100.0),
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DopplerSpectrum {
    pub freqs_hz: Vec<f64>,
    pub velocities_mps: Vec<f64>,
    pub power_db: Vec<f64>,
    pub dominant_hz: f64,
    pub dominant_mps: f64,
    pub fs_hz: f64,
    pub breathing_bpm: Option<f64>,
}

pub fn compute_doppler_spectrum(frames: &[(u64, Vec<C64>)], fc_hz: f64) -> DopplerSpectrum {
    let n_frames = frames.len();
    if n_frames < 4 || fc_hz <= 0.0 {
        return DopplerSpectrum::default();
    }
    let mut dts: Vec<f64> = Vec::with_capacity(n_frames - 1);
    for i in 1..n_frames {
        if frames[i].0 > frames[i - 1].0 {
            dts.push((frames[i].0 - frames[i - 1].0) as f64 * 1e-9);
        }
    }
    if dts.is_empty() {
        return DopplerSpectrum::default();
    }
    dts.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let dt_med = dts[dts.len() / 2].clamp(1e-4, 10.0);
    let fs_hz = 1.0 / dt_med;
    let n_fft = n_frames.max(32).next_power_of_two();
    let n_tones = frames.iter().map(|f| f.1.len()).min().unwrap_or(0);
    if n_tones == 0 {
        return DopplerSpectrum {
            fs_hz: round_n(fs_hz, 100.0),
            ..Default::default()
        };
    }

    let denom_w = (n_frames - 1).max(1) as f64;
    let win: Vec<f64> = (0..n_frames)
        .map(|i| 0.5 * (1.0 - (2.0 * PI * i as f64 / denom_w).cos()))
        .collect();
    let mut spec_acc = vec![0.0f64; n_fft];
    let mut env_acc = vec![0.0f64; n_fft];
    let mut sig = vec![C64::default(); n_frames];
    let mut msig = vec![C64::default(); n_frames];

    for k in 0..n_tones {
        let mut sum_re = 0.0;
        let mut sum_im = 0.0;
        let mut sum_mag = 0.0;
        for f in frames {
            let c = f.1[k];
            sum_re += c.re;
            sum_im += c.im;
            sum_mag += c.abs();
        }
        let inv_f = 1.0 / (n_frames as f64);
        let mean_c = C64::new(sum_re * inv_f, sum_im * inv_f);
        let mean_m = sum_mag * inv_f;
        for t in 0..n_frames {
            let c = frames[t].1[k];
            sig[t] = c.sub(mean_c).scale(win[t]);
            msig[t] = C64::new((c.abs() - mean_m) * win[t], 0.0);
        }
        let xf = fft_radix2(&sig, false, n_fft);
        let mf = fft_radix2(&msig, false, n_fft);
        for m in 0..n_fft {
            spec_acc[m] += xf[m].norm_sq();
            env_acc[m] += mf[m].norm_sq();
        }
    }

    let half = n_fft / 2;
    let mut shifted = Vec::with_capacity(n_fft);
    shifted.extend_from_slice(&spec_acc[half..]);
    shifted.extend_from_slice(&spec_acc[..half]);
    let mut env_shifted = Vec::with_capacity(n_fft);
    env_shifted.extend_from_slice(&env_acc[half..]);
    env_shifted.extend_from_slice(&env_acc[..half]);

    let df_dop = fs_hz / (n_fft as f64);
    let freqs: Vec<f64> = (0..n_fft).map(|i| (i as isize - half as isize) as f64 * df_dop).collect();
    let vels: Vec<f64> = freqs.iter().map(|&f| f * C_LIGHT_MPS / (2.0 * fc_hz)).collect();
    let max_p = shifted.iter().copied().fold(0.0f64, f64::max);
    if max_p <= 1e-24 {
        return DopplerSpectrum {
            freqs_hz: freqs.iter().map(|&f| round_n(f, 1000.0)).collect(),
            velocities_mps: vels.iter().map(|&v| round_n(v, 1000.0)).collect(),
            power_db: vec![-60.0; n_fft],
            dominant_hz: 0.0,
            dominant_mps: 0.0,
            fs_hz: round_n(fs_hz, 100.0),
            breathing_bpm: None,
        };
    }

    let mut pk_i = 0usize;
    let mut pk_v = -1.0f64;
    for (i, &p) in shifted.iter().enumerate() {
        if i != half && p > pk_v {
            pk_v = p;
            pk_i = i;
        }
    }
    let mut sorted_p = shifted.clone();
    sorted_p.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let med_p = sorted_p[sorted_p.len() / 2];
    let snr_lin = shifted[pk_i] / med_p.max(1e-24);
    let dom_hz = if snr_lin < 2.2 {
        0.0
    } else {
        let mut delta = 0.0;
        if pk_i > 0 && pk_i + 1 < n_fft {
            let y0 = shifted[pk_i - 1].max(1e-24).ln();
            let y1 = shifted[pk_i].max(1e-24).ln();
            let y2 = shifted[pk_i + 1].max(1e-24).ln();
            let denom = y0 - 2.0 * y1 + y2;
            if denom.abs() > 1e-12 {
                delta = (0.5 * (y0 - y2) / denom).clamp(-0.5, 0.5);
            }
        }
        (pk_i as f64 - half as f64 + delta) * df_dop
    };
    let dom_mps = dom_hz * C_LIGHT_MPS / (2.0 * fc_hz);

    // Low-frequency respiration band (0.10..0.60 Hz = 6..36 BPM) when span >= 3.5 s
    let mut breathing_bpm: Option<f64> = None;
    let span_s = (frames.last().unwrap().0.saturating_sub(frames[0].0)) as f64 * 1e-9;
    if span_s >= 3.5 {
        let br_bins: Vec<usize> = freqs
            .iter()
            .enumerate()
            .filter(|&(_, &f)| (0.10..=0.60).contains(&f))
            .map(|(i, _)| i)
            .collect();
        if !br_bins.is_empty() {
            let comb: Vec<f64> = br_bins.iter().map(|&i| shifted[i] + env_shifted[i]).collect();
            let (best_pos, &best_val) = comb
                .iter()
                .enumerate()
                .max_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))
                .unwrap();
            let mut sorted_c = comb.clone();
            sorted_c.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let floor_b = sorted_c[sorted_c.len() / 2];
            if best_val > (floor_b * 2.5).max(1e-18) {
                breathing_bpm = Some(round_n(freqs[br_bins[best_pos]] * 60.0, 10.0));
            }
        }
    }

    let power_db: Vec<f64> = shifted
        .iter()
        .map(|&p| round_n((10.0 * (p / max_p).max(1e-6).log10()).max(-60.0), 100.0))
        .collect();
    DopplerSpectrum {
        freqs_hz: freqs.iter().map(|&f| round_n(f, 1000.0)).collect(),
        velocities_mps: vels.iter().map(|&v| round_n(v, 1000.0)).collect(),
        power_db,
        dominant_hz: round_n(dom_hz, 1000.0),
        dominant_mps: round_n(dom_mps, 1000.0),
        fs_hz: round_n(fs_hz, 100.0),
        breathing_bpm,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IsacEvent {
    pub seq: u64,
    pub ts: f64,
    #[serde(rename = "type")]
    pub kind: String,
    pub link_id: u8,
    pub detail: String,
    pub data: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IsacLinkPublic {
    pub link_id: u8,
    pub frames_processed: u64,
    pub presence: bool,
    pub motion_score: f64,
    pub doppler_hz: f64,
    pub velocity_mps: f64,
    pub dominant_delay_ns: f64,
    pub range_m: f64,
    pub delay_spread_ns: f64,
    pub breathing_bpm: Option<f64>,
    pub blockage_risk: f64,
    pub mean_mag_db: f64,
    pub last_ts_ns: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IsacConfig {
    pub enabled: bool,
    pub mode: String,
    pub sounding_hz: f64,
    pub motion_threshold: f64,
    pub blockage_threshold: f64,
    pub target_sta: Option<String>,
}

struct LinkIsacState {
    link_id: u8,
    frames_processed: u64,
    buf: VecDeque<(u64, Vec<C64>, f64)>,
    baseline_mag_db: Option<f64>,
    presence: bool,
    quiet_streak: u32,
    motion_score: f64,
    doppler_hz: f64,
    velocity_mps: f64,
    dominant_delay_ns: f64,
    range_m: f64,
    delay_spread_ns: f64,
    breathing_bpm: Option<f64>,
    blockage_risk: f64,
    mean_mag_db: f64,
    last_ts_ns: u64,
    cir: CirProfile,
    doppler: DopplerSpectrum,
}

impl LinkIsacState {
    fn new(link_id: u8) -> Self {
        Self {
            link_id,
            frames_processed: 0,
            buf: VecDeque::with_capacity(65),
            baseline_mag_db: None,
            presence: false,
            quiet_streak: 0,
            motion_score: 0.0,
            doppler_hz: 0.0,
            velocity_mps: 0.0,
            dominant_delay_ns: 0.0,
            range_m: 0.0,
            delay_spread_ns: 0.0,
            breathing_bpm: None,
            blockage_risk: 0.0,
            mean_mag_db: 0.0,
            last_ts_ns: 0,
            cir: CirProfile::default(),
            doppler: DopplerSpectrum::default(),
        }
    }

    fn public_view(&self) -> IsacLinkPublic {
        IsacLinkPublic {
            link_id: self.link_id,
            frames_processed: self.frames_processed,
            presence: self.presence,
            motion_score: self.motion_score,
            doppler_hz: self.doppler_hz,
            velocity_mps: self.velocity_mps,
            dominant_delay_ns: self.dominant_delay_ns,
            range_m: self.range_m,
            delay_spread_ns: self.delay_spread_ns,
            breathing_bpm: self.breathing_bpm,
            blockage_risk: self.blockage_risk,
            mean_mag_db: self.mean_mag_db,
            last_ts_ns: self.last_ts_ns,
        }
    }
}

pub struct IsacProcessOutcome {
    pub link_state: Option<IsacLinkPublic>,
    /// Set when `mode == "mlo_proactive_steer"` detects Link 0 blockage >= threshold.
    pub proactive_steer: Option<(Option<String>, f64)>,
}

pub struct IsacEngine {
    pub enabled: bool,
    pub mode: String,
    pub sounding_hz: f64,
    pub motion_threshold: f64,
    pub blockage_threshold: f64,
    pub target_sta: Option<String>,
    pub link_channels: [u8; 2],
    pub link1_band: RadioBand,
    pub proactive_steer_count: u64,
    pub sounding_bursts: u64,
    event_seq: u64,
    events: VecDeque<IsacEvent>,
    next_sounding_ns: u64,
    last_blockage_ev_ts: f64,
    last_motion_ev_ts: f64,
    links: [LinkIsacState; 2],
}

impl IsacEngine {
    pub fn new(link0_ch: u8, link1_ch: u8) -> Self {
        Self {
            enabled: true,
            mode: "passive".into(),
            sounding_hz: 10.0,
            motion_threshold: 0.18,
            blockage_threshold: 0.65,
            target_sta: None,
            link_channels: [link0_ch, link1_ch],
            link1_band: RadioBand::Ghz2,
            proactive_steer_count: 0,
            sounding_bursts: 0,
            event_seq: 0,
            events: VecDeque::with_capacity(200),
            next_sounding_ns: 0,
            last_blockage_ev_ts: 0.0,
            last_motion_ev_ts: 0.0,
            links: [LinkIsacState::new(0), LinkIsacState::new(1)],
        }
    }

    pub fn update_channels(&mut self, l0_ch: u8, l1_ch: u8) {
        self.link_channels = [l0_ch, l1_ch];
    }

    pub fn get_config(&self) -> IsacConfig {
        IsacConfig {
            enabled: self.enabled,
            mode: self.mode.clone(),
            sounding_hz: self.sounding_hz,
            motion_threshold: self.motion_threshold,
            blockage_threshold: self.blockage_threshold,
            target_sta: self.target_sta.clone(),
        }
    }

    pub fn patch_config(&mut self, patch: &serde_json::Value) -> Result<serde_json::Value, String> {
        let obj = patch.as_object().ok_or("ISAC config patch must be a JSON object")?;
        let mut applied = Vec::new();
        if let Some(v) = obj.get("enabled").and_then(|x| x.as_bool()) {
            self.enabled = v;
            applied.push("enabled");
        }
        if let Some(v) = obj.get("mode").and_then(|x| x.as_str()) {
            let m = v.trim().to_ascii_lowercase();
            if !ISAC_MODES.contains(&m.as_str()) {
                return Err(format!("unsupported ISAC mode {m:?}"));
            }
            self.mode = m;
            applied.push("mode");
        }
        if let Some(v) = obj.get("sounding_hz").and_then(|x| x.as_f64()) {
            if !(1.0..=100.0).contains(&v) {
                return Err(format!("sounding_hz {v} out of range 1..100"));
            }
            self.sounding_hz = v;
            self.next_sounding_ns = 0;
            applied.push("sounding_hz");
        }
        if let Some(v) = obj.get("motion_threshold").and_then(|x| x.as_f64()) {
            if !(0.01..=1.0).contains(&v) {
                return Err(format!("motion_threshold {v} out of range 0.01..1.0"));
            }
            self.motion_threshold = v;
            applied.push("motion_threshold");
        }
        if let Some(v) = obj.get("blockage_threshold").and_then(|x| x.as_f64()) {
            if !(0.1..=1.0).contains(&v) {
                return Err(format!("blockage_threshold {v} out of range 0.1..1.0"));
            }
            self.blockage_threshold = v;
            applied.push("blockage_threshold");
        }
        if let Some(v) = obj.get("target_sta") {
            self.target_sta = v
                .as_str()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            applied.push("target_sta");
        }
        Ok(serde_json::json!({
            "ok": true,
            "applied": applied,
            "config": self.get_config(),
        }))
    }

    fn emit_event(&mut self, kind: &str, link_id: u8, detail: String, data: serde_json::Value) {
        self.event_seq += 1;
        if self.events.len() >= 200 {
            self.events.pop_front();
        }
        self.events.push_back(IsacEvent {
            seq: self.event_seq,
            ts: round_n(wall_time_secs(), 1000.0),
            kind: kind.to_string(),
            link_id,
            detail,
            data,
        });
    }

    pub fn record_proactive_steer(&mut self, steered: usize, blockage_risk: f64) {
        if steered > 0 {
            self.proactive_steer_count += steered as u64;
            self.emit_event(
                "mlo_proactive_steer",
                0,
                format!("Proactively steered {steered} MLO STA(s) from 5 GHz L0 -> 2.4 GHz L1 (risk={blockage_risk:.2})"),
                serde_json::json!({"steered_stas": steered, "blockage_risk": blockage_risk, "target_link": 1}),
            );
        }
    }

    pub fn poll_sounding(&mut self, now_ns: u64) -> Option<(Option<String>, u8)> {
        if !self.enabled || self.mode != "active_ndpa" {
            return None;
        }
        if now_ns < self.next_sounding_ns {
            return None;
        }
        let period_ns = (1e9 / self.sounding_hz.max(1.0)) as u64;
        self.next_sounding_ns = now_ns + period_ns;
        Some((self.target_sta.clone(), 0))
    }

    pub fn record_sounding_sent(&mut self) {
        self.sounding_bursts += 1;
        if self.sounding_bursts <= 3 || self.sounding_bursts % 25 == 0 {
            self.emit_event(
                "sounding_burst",
                0,
                format!("Sent IEEE 802.11bf active sounding poll #{} ({:.1} Hz)", self.sounding_bursts, self.sounding_hz),
                serde_json::json!({"sounding_bursts": self.sounding_bursts, "sounding_hz": self.sounding_hz}),
            );
        }
    }

    /// Run full ISAC DSP pipeline on one decoded `ETH_DIR_CSI = 3` frame.
    pub fn process_csi(&mut self, csi: &CsiFrame, explicit_df_hz: Option<f64>) -> IsacProcessOutcome {
        if !self.enabled {
            return IsacProcessOutcome { link_state: None, proactive_steer: None };
        }
        let lid = if csi.link_id == 1 { 1usize } else { 0usize };
        let n_tones = csi.re.len().min(csi.im.len());
        if n_tones < 4 {
            return IsacProcessOutcome { link_state: None, proactive_steer: None };
        }
        let mut h_raw = Vec::with_capacity(n_tones);
        for i in 0..n_tones {
            h_raw.push(C64::new(csi.re[i] as f64, csi.im[i] as f64));
        }
        let df_hz = explicit_df_hz
            .filter(|&d| d > 0.0)
            .unwrap_or_else(|| subcarrier_spacing_hz(csi.fmt, csi.bw, n_tones));
        let band = if lid == 1 { self.link1_band } else { RadioBand::Ghz5 };
        let fc_hz = link_carrier_hz(band, self.link_channels[lid]);
        let mut ts_ns = csi.timestamp_ns;
        if ts_ns == 0 {
            ts_ns = (wall_time_secs() * 1e9) as u64;
        }

        // 1) CIR / Range-Delay Profile on raw H[k]
        let cir = compute_cir_profile(&h_raw, df_hz, 96);

        // 2) Phase sanitization (removes linear SFO slope; keeps frame-to-frame Doppler)
        let (h_san, _slope, _mean_phi) = sanitize_csi_phase(&h_raw);
        let mean_mag_db = if !csi.mag_db.is_empty() {
            csi.mag_db.iter().sum::<f64>() / (csi.mag_db.len() as f64)
        } else {
            h_raw
                .iter()
                .map(|x| 10.0 * x.norm_sq().max(1.0).log10())
                .sum::<f64>()
                / (n_tones as f64)
        };

        // Subsample up to 32 evenly spaced tones for fast Doppler FFT
        let k_dop = n_tones.min(32);
        let stride = (n_tones / k_dop).max(1);
        let mut sub_h = Vec::with_capacity(k_dop);
        let mut i = 0;
        while i < n_tones && sub_h.len() < k_dop {
            sub_h.push(h_san[i]);
            i += stride;
        }

        let (prev_presence, motion_score, dop, mag_drop_db, blockage_risk, entered_presence, motion_ev, public_view);
        {
            let st = &mut self.links[lid];
            st.frames_processed += 1;
            if let Some(last) = st.buf.back() {
                if ts_ns <= last.0 {
                    ts_ns = last.0 + 1_000_000;
                }
            }
            st.last_ts_ns = ts_ns;
            st.mean_mag_db = round_n(mean_mag_db, 100.0);
            st.dominant_delay_ns = cir.peak_delay_ns;
            st.range_m = cir.peak_range_m;
            st.delay_spread_ns = cir.delay_spread_ns;
            st.cir = cir;
            if st.buf.len() >= 64 {
                st.buf.pop_front();
            }
            st.buf.push_back((ts_ns, sub_h, mean_mag_db));

            // 3) Temporal motion score over recent <= 16 frames
            let n_r = st.buf.len().min(16);
            motion_score = if n_r >= 3 {
                let start = st.buf.len() - n_r;
                let kt = st.buf.iter().skip(start).map(|r| r.1.len()).min().unwrap_or(0);
                let mut var_sum = 0.0;
                let mut pwr_sum = 0.0;
                let inv_r = 1.0 / (n_r as f64);
                for k in 0..kt {
                    let mut mr = 0.0;
                    let mut mi = 0.0;
                    for t in start..st.buf.len() {
                        mr += st.buf[t].1[k].re;
                        mi += st.buf[t].1[k].im;
                    }
                    let mu = C64::new(mr * inv_f_of(n_r), mi * inv_f_of(n_r));
                    for t in start..st.buf.len() {
                        let v = st.buf[t].1[k];
                        var_sum += v.sub(mu).norm_sq() * inv_r;
                        pwr_sum += v.norm_sq() * inv_r;
                    }
                }
                let norm_std = (var_sum / pwr_sum.max(1e-12)).sqrt();
                round_n((norm_std * 2.5).min(1.0), 10000.0)
            } else {
                0.0
            };
            st.motion_score = motion_score;

            // 4) Micro-Doppler spectrum & stationary breathing rate
            let dop_frames: Vec<(u64, Vec<C64>)> = st.buf.iter().map(|(t, h, _)| (*t, h.clone())).collect();
            dop = compute_doppler_spectrum(&dop_frames, fc_hz);
            st.doppler_hz = dop.dominant_hz;
            st.velocity_mps = dop.dominant_mps;
            st.breathing_bpm = if motion_score < self.motion_threshold * 1.5 {
                dop.breathing_bpm
            } else {
                None
            };
            st.doppler = dop.clone();

            prev_presence = st.presence;
            if motion_score >= self.motion_threshold || st.breathing_bpm.is_some() {
                st.presence = true;
                st.quiet_streak = 0;
                entered_presence = !prev_presence;
                motion_ev = motion_score >= self.motion_threshold;
            } else {
                st.quiet_streak += 1;
                if st.quiet_streak >= 8 {
                    st.presence = false;
                }
                entered_presence = false;
                motion_ev = false;
            }

            // 5) Blockage Risk Score (5 GHz magnitude drop vs EMA baseline + Doppler variance)
            mag_drop_db = match st.baseline_mag_db {
                None => {
                    st.baseline_mag_db = Some(mean_mag_db);
                    0.0
                }
                Some(base_db) => {
                    let drop = (base_db - mean_mag_db).max(0.0);
                    if drop < 3.0 {
                        st.baseline_mag_db = Some(0.92 * base_db + 0.08 * mean_mag_db);
                    }
                    drop
                }
            };
            let drop_term = (mag_drop_db / 10.0).min(1.0);
            let vel_term = (dop.dominant_mps.abs() / 2.5).min(1.0);
            blockage_risk = round_n((0.72 * drop_term + 0.18 * motion_score + 0.10 * vel_term).min(1.0), 1000.0);
            st.blockage_risk = blockage_risk;
            public_view = st.public_view();
        }

        if entered_presence {
            let rm = public_view.range_m;
            self.emit_event(
                "presence_entered",
                lid as u8,
                format!("Presence detected (motion={motion_score:.2}, range={rm:.1}m)"),
                serde_json::json!({"motion_score": motion_score, "range_m": rm}),
            );
        }
        let now_w = wall_time_secs();
        if motion_ev && (now_w - self.last_motion_ev_ts) >= 3.0 {
            self.last_motion_ev_ts = now_w;
            self.emit_event(
                "motion_detected",
                lid as u8,
                format!("Motion={motion_score:.2} doppler={:+.2}Hz ({:+.2}m/s)", dop.dominant_hz, dop.dominant_mps),
                serde_json::json!({"motion_score": motion_score, "doppler_hz": dop.dominant_hz, "velocity_mps": dop.dominant_mps}),
            );
        }

        let mut proactive_steer = None;
        if lid == 0 && blockage_risk >= self.blockage_threshold
            && ((now_w - self.last_blockage_ev_ts) >= 1.5 || self.proactive_steer_count == 0)
        {
            self.last_blockage_ev_ts = now_w;
            self.emit_event(
                "blockage_warning",
                0,
                format!("5 GHz blockage risk={blockage_risk:.2} (drop={mag_drop_db:.1}dB, motion={motion_score:.2})"),
                serde_json::json!({"blockage_risk": blockage_risk, "mag_drop_db": round_n(mag_drop_db, 100.0)}),
            );
            if self.mode == "mlo_proactive_steer" {
                proactive_steer = Some((self.target_sta.clone(), blockage_risk));
            }
        }
        IsacProcessOutcome {
            link_state: Some(public_view),
            proactive_steer,
        }
    }

    pub fn get_state(&self) -> serde_json::Value {
        let l0 = self.links[0].public_view();
        let l1 = self.links[1].public_view();
        serde_json::json!({
            "enabled": self.enabled,
            "mode": self.mode,
            "sounding_hz": self.sounding_hz,
            "motion_threshold": self.motion_threshold,
            "blockage_threshold": self.blockage_threshold,
            "target_sta": self.target_sta,
            "proactive_steer_count": self.proactive_steer_count,
            "sounding_bursts": self.sounding_bursts,
            "presence": l0.presence || l1.presence,
            "motion_score": l0.motion_score,
            "doppler_hz": l0.doppler_hz,
            "velocity_mps": l0.velocity_mps,
            "dominant_delay_ns": l0.dominant_delay_ns,
            "range_m": l0.range_m,
            "breathing_bpm": l0.breathing_bpm.or(l1.breathing_bpm),
            "blockage_risk": l0.blockage_risk,
            "frames_processed": l0.frames_processed + l1.frames_processed,
            "links": {"link0": l0, "link1": l1},
        })
    }

    pub fn get_cir(&self, link_id: u8) -> serde_json::Value {
        let lid = if link_id == 1 { 1 } else { 0 };
        let c = &self.links[lid].cir;
        serde_json::json!({
            "link_id": lid,
            "delays_ns": c.delays_ns,
            "ranges_m": c.ranges_m,
            "power_db": c.power_db,
            "peak_delay_ns": c.peak_delay_ns,
            "peak_range_m": c.peak_range_m,
            "delay_spread_ns": c.delay_spread_ns,
        })
    }

    pub fn get_doppler(&self, link_id: u8) -> serde_json::Value {
        let lid = if link_id == 1 { 1 } else { 0 };
        let d = &self.links[lid].doppler;
        serde_json::json!({
            "link_id": lid,
            "freqs_hz": d.freqs_hz,
            "velocities_mps": d.velocities_mps,
            "power_db": d.power_db,
            "dominant_hz": d.dominant_hz,
            "dominant_mps": d.dominant_mps,
            "fs_hz": d.fs_hz,
            "breathing_bpm": d.breathing_bpm,
        })
    }

    pub fn get_events(&self, limit: usize) -> serde_json::Value {
        let lim = limit.clamp(1, 200);
        let skip = self.events.len().saturating_sub(lim);
        let evs: Vec<&IsacEvent> = self.events.iter().skip(skip).collect();
        serde_json::json!({ "count": evs.len(), "events": evs })
    }
}

/// On-disk CSI capture file state (`.jsonl` or binary `SXC1` `.sxc`).
pub struct CsiCaptureState {
    pub active: bool,
    pub path: Option<PathBuf>,
    pub format: String,
    pub link_id: Option<u8>,
    pub max_frames: usize,
    pub frames: usize,
    pub started_at: Option<f64>,
    pub stopped_at: Option<f64>,
    fh: Option<File>,
}

impl Default for CsiCaptureState {
    fn default() -> Self {
        Self {
            active: false,
            path: None,
            format: "jsonl".into(),
            link_id: None,
            max_frames: 0,
            frames: 0,
            started_at: None,
            stopped_at: None,
            fh: None,
        }
    }
}

/// Self-contained ISAC/CSI state owned behind its own `Arc<Mutex<CsiIsacHub>>`,
/// decoupled from `RouterState` so CIR/Doppler DSP, disk capture, SSE fan-out, and
/// REST ISAC/CSI polling never block the real-time MAC/DMA loop.
pub struct CsiIsacHub {
    pub isac: IsacEngine,
    pub csi_rings: [VecDeque<CsiFrame>; 2],
    pub csi_capture: CsiCaptureState,
    csi_subscribers: Vec<(Option<u8>, SyncSender<CsiFrame>)>,
    pending_steer: Option<(Option<String>, f64)>,
    pub dropped_frames: Arc<AtomicU64>,
}

impl CsiIsacHub {
    pub fn new(link0_ch: u8, link1_ch: u8) -> Self {
        Self {
            isac: IsacEngine::new(link0_ch, link1_ch),
            csi_rings: [VecDeque::with_capacity(256), VecDeque::with_capacity(256)],
            csi_capture: CsiCaptureState::default(),
            csi_subscribers: Vec::new(),
            pending_steer: None,
            dropped_frames: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn is_sounding_active(&self) -> bool {
        self.isac.enabled && self.isac.mode == "active_ndpa"
    }

    pub fn ring_lens(&self) -> (usize, usize) {
        (self.csi_rings[0].len(), self.csi_rings[1].len())
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped_frames.load(Ordering::Relaxed)
    }

    pub fn get_isac_state(&self) -> serde_json::Value {
        let mut v = self.isac.get_state();
        if let Some(obj) = v.as_object_mut() {
            obj.insert(
                "csi_dropped".into(),
                serde_json::json!(self.dropped_frames.load(Ordering::Relaxed)),
            );
        }
        v
    }

    pub fn process_csi_frame(&mut self, csi: CsiFrame) -> Option<(Option<String>, f64)> {
        let lid = if csi.link_id == 1 { 1usize } else { 0usize };
        if self.csi_rings[lid].len() >= 256 {
            self.csi_rings[lid].pop_front();
        }
        self.csi_rings[lid].push_back(csi.clone());

        // Disk recorder (off MAC thread when AsyncIsacWorker is running)
        if self.csi_capture.active {
            let match_link = self.csi_capture.link_id.map(|f| f == lid as u8).unwrap_or(true);
            if match_link {
                if let Some(ref mut fh) = self.csi_capture.fh {
                    if self.csi_capture.format == "sxc" {
                        let _ = fh.write_all(&encode_csi_sxc_record(&csi));
                    } else if let Ok(line) = serde_json::to_string(&csi) {
                        let _ = fh.write_all(line.as_bytes());
                        let _ = fh.write_all(b"\n");
                    }
                    self.csi_capture.frames += 1;
                    if self.csi_capture.max_frames > 0
                        && self.csi_capture.frames >= self.csi_capture.max_frames
                    {
                        self.close_csi_capture();
                    }
                }
            }
        }

        // SSE fan-out (drop disconnected receivers automatically)
        self.csi_subscribers.retain(|(flt, tx)| {
            if let Some(f) = flt {
                if *f != lid as u8 {
                    return true;
                }
            }
            match tx.try_send(csi.clone()) {
                Ok(()) | Err(TrySendError::Full(_)) => true,
                Err(TrySendError::Disconnected(_)) => false,
            }
        });

        // IEEE 802.11bf ISAC DSP (512-pt CIR + 64-frame Micro-Doppler + blockage risk)
        let out = self.isac.process_csi(&csi, None);
        if let Some(steer) = out.proactive_steer {
            self.pending_steer = Some(steer.clone());
            return Some(steer);
        }
        None
    }

    pub fn take_pending_steer(&mut self) -> Option<(Option<String>, f64)> {
        self.pending_steer.take()
    }

    pub fn subscribe_csi(&mut self, link_id: Option<u8>, tx: SyncSender<CsiFrame>) {
        self.csi_subscribers.push((link_id, tx));
    }

    pub fn close_csi_capture(&mut self) {
        if let Some(mut fh) = self.csi_capture.fh.take() {
            let _ = fh.flush();
        }
        if self.csi_capture.active {
            self.csi_capture.active = false;
            self.csi_capture.stopped_at = Some(wall_time_secs());
        }
    }

    pub fn start_csi_capture(
        &mut self,
        fmt: &str,
        link_id: Option<u8>,
        max_frames: usize,
        path: Option<&str>,
    ) -> Result<(serde_json::Value, PathBuf), String> {
        let fmt_l = fmt.trim().to_ascii_lowercase();
        if fmt_l != "jsonl" && fmt_l != "sxc" {
            return Err(format!(
                "unsupported CSI capture format: {fmt}; expected jsonl or sxc"
            ));
        }
        self.close_csi_capture();
        let out_path = if let Some(p) = path.filter(|s| !s.is_empty()) {
            let pb = PathBuf::from(p);
            if let Some(par) = pb.parent() {
                if !par.as_os_str().is_empty() {
                    let _ = fs::create_dir_all(par);
                }
            }
            pb
        } else {
            let ts = wall_time_secs() as u64;
            std::env::temp_dir().join(format!("swifi_csi_{ts}_{}.{fmt_l}", std::process::id()))
        };
        let mut fh =
            File::create(&out_path).map_err(|e| format!("create {}: {e}", out_path.display()))?;
        if fmt_l == "sxc" {
            fh.write_all(CSI_BINARY_MAGIC).map_err(|e| e.to_string())?;
        }
        self.csi_capture = CsiCaptureState {
            active: true,
            path: Some(out_path.clone()),
            format: fmt_l,
            link_id,
            max_frames,
            frames: 0,
            started_at: Some(wall_time_secs()),
            stopped_at: None,
            fh: Some(fh),
        };
        Ok((self.get_csi_capture_status(), out_path))
    }

    pub fn stop_csi_capture(&mut self) -> (serde_json::Value, usize) {
        self.close_csi_capture();
        let frames = self.csi_capture.frames;
        (self.get_csi_capture_status(), frames)
    }

    pub fn get_csi_capture_status(&mut self) -> serde_json::Value {
        if let Some(ref mut fh) = self.csi_capture.fh {
            let _ = fh.flush();
        }
        let sz = self
            .csi_capture
            .path
            .as_ref()
            .and_then(|p| fs::metadata(p).ok())
            .map(|m| m.len())
            .unwrap_or(0);
        serde_json::json!({
            "active": self.csi_capture.active,
            "path": self.csi_capture.path.as_ref().map(|p| p.display().to_string()),
            "format": self.csi_capture.format,
            "link_id": self.csi_capture.link_id,
            "max_frames": self.csi_capture.max_frames,
            "frames": self.csi_capture.frames,
            "bytes": sz,
            "started_at": self.csi_capture.started_at,
            "stopped_at": self.csi_capture.stopped_at,
        })
    }

    pub fn read_csi_capture_file(&mut self) -> Result<(Vec<u8>, String, &'static str), String> {
        if let Some(ref mut fh) = self.csi_capture.fh {
            let _ = fh.flush();
        }
        let Some(ref p) = self.csi_capture.path else {
            return Err("no CSI capture file recorded yet".into());
        };
        let bytes = fs::read(p).map_err(|e| format!("read {}: {e}", p.display()))?;
        let fname = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("csi_capture.sxc")
            .to_string();
        let ctype = if p.extension().and_then(|e| e.to_str()) == Some("sxc") {
            "application/octet-stream"
        } else {
            "application/x-ndjson; charset=utf-8"
        };
        Ok((bytes, fname, ctype))
    }

    pub fn get_csi_latest(&self, link_id: Option<u8>) -> Option<CsiFrame> {
        if let Some(lid) = link_id {
            return self.csi_rings[if lid == 1 { 1 } else { 0 }].back().cloned();
        }
        let mut cands = Vec::new();
        if let Some(c) = self.csi_rings[0].back() {
            cands.push(c);
        }
        if let Some(c) = self.csi_rings[1].back() {
            cands.push(c);
        }
        cands.sort_by(|a, b| a.timestamp_ns.cmp(&b.timestamp_ns));
        cands.last().cloned().cloned()
    }

    pub fn get_csi_history(
        &self,
        link_id: Option<u8>,
        limit: usize,
        include_iq: bool,
    ) -> Vec<serde_json::Value> {
        let lim = limit.clamp(1, 512);
        let mut items: Vec<&CsiFrame> = match link_id {
            Some(0) => self.csi_rings[0].iter().collect(),
            Some(1) => self.csi_rings[1].iter().collect(),
            _ => {
                let mut all: Vec<&CsiFrame> =
                    self.csi_rings[0].iter().chain(self.csi_rings[1].iter()).collect();
                all.sort_by_key(|c| c.timestamp_ns);
                all
            }
        };
        if items.len() > lim {
            items = items.split_off(items.len() - lim);
        }
        items
            .into_iter()
            .map(|c| {
                if include_iq {
                    serde_json::to_value(c).unwrap_or(serde_json::Value::Null)
                } else {
                    let mean_mag = if c.mag_db.is_empty() {
                        0.0
                    } else {
                        ((c.mag_db.iter().sum::<f64>() / c.mag_db.len() as f64) * 100.0).round()
                            / 100.0
                    };
                    serde_json::json!({
                        "seq": c.seq, "wall_ts": c.wall_ts, "link_id": c.link_id,
                        "timestamp_ns": c.timestamp_ns, "cfo_raw": c.cfo_raw, "cfo_hz": c.cfo_hz,
                        "sco_raw": c.sco_raw,
                        "sco_cycles_per_tone": c.sco_cycles_per_tone,
                        "sco_deg_per_tone": c.sco_deg_per_tone,
                        "rssi_energy": c.rssi_energy,
                        "n_tones": c.n_tones, "fmt": c.fmt, "fmt_name": c.fmt_name,
                        "bw": c.bw, "bw_mhz": c.bw_mhz, "mcs": c.mcs,
                        "subch_busy": c.subch_busy, "bss_color": c.bss_color, "mean_mag_db": mean_mag,
                    })
                }
            })
            .collect()
    }
}

/// Bounded asynchronous ISAC/CSI worker (`swifi-isac`).
///
/// Moves the ~325 us 512-pt CIR FFT, ~9.8 ms 64-frame Micro-Doppler FFT, disk recording,
/// and SSE fan-out completely off the real-time MAC/DMA core onto a sibling CPU core.
/// Uses `try_send` with drop-on-full semantics so the MAC loop can NEVER block.
pub struct AsyncIsacWorker {
    tx: Option<SyncSender<CsiFrame>>,
    dropped: Arc<AtomicU64>,
    handle: Option<JoinHandle<()>>,
}

impl AsyncIsacWorker {
    /// Bounded CSI queue capacity before dropping oldest-not-enqueued frames.
    // !HEURISTIC!: 128 frames holds ~1.2 s of 100 Hz CSI bursts while capping memory at ~2 MB.
    pub const QUEUE_CAPACITY: usize = 128;

    pub fn spawn(
        hub: Arc<Mutex<CsiIsacHub>>,
        steer_pending: Arc<AtomicBool>,
    ) -> Result<Self, String> {
        Self::spawn_with_capacity(hub, steer_pending, Self::QUEUE_CAPACITY)
    }

    pub fn spawn_with_capacity(
        hub: Arc<Mutex<CsiIsacHub>>,
        steer_pending: Arc<AtomicBool>,
        capacity: usize,
    ) -> Result<Self, String> {
        let cap = capacity.max(1);
        let (tx, rx) = mpsc::sync_channel::<CsiFrame>(cap);
        let dropped = {
            let g = hub.lock().unwrap();
            Arc::clone(&g.dropped_frames)
        };
        let handle = thread::Builder::new()
            .name("swifi-isac".into())
            .spawn(move || {
                while let Ok(csi) = rx.recv() {
                    if let Ok(mut g) = hub.lock() {
                        if g.process_csi_frame(csi).is_some() {
                            steer_pending.store(true, Ordering::Release);
                        }
                    }
                }
            })
            .map_err(|e| format!("spawn swifi-isac worker: {e}"))?;
        Ok(Self {
            tx: Some(tx),
            dropped,
            handle: Some(handle),
        })
    }

    /// Non-blocking enqueue from the MAC loop. Drops immediately if the worker queue is full.
    #[inline]
    pub fn try_submit(&self, csi: CsiFrame) -> bool {
        if let Some(ref tx) = self.tx {
            match tx.try_send(csi) {
                Ok(()) => true,
                Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                    false
                }
            }
        } else {
            false
        }
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl Drop for AsyncIsacWorker {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[inline(always)]
fn inv_f_of(n: usize) -> f64 {
    1.0 / (n as f64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::{BW_80MHZ, FMT_EHT_MU};

    #[test]
    fn cir_exact_delay_and_range_recovery() {
        // Pure single-path tone response at tau = 48.0 ns over 256 tones @ 312.5 kHz
        let df_hz = 312_500.0;
        let tau = 48e-9;
        let h: Vec<C64> = (0..256)
            .map(|k| {
                let ang = -2.0 * PI * (k as f64) * df_hz * tau;
                C64::new(ang.cos() * 10000.0, ang.sin() * 10000.0)
            })
            .collect();
        let cir = compute_cir_profile(&h, df_hz, 96);
        assert!((cir.peak_delay_ns - 48.0).abs() < 1.0, "got {} ns", cir.peak_delay_ns);
        let exp_range = 48e-9 * C_LIGHT_MPS;
        assert!((cir.peak_range_m - exp_range).abs() < 0.35, "got {} m", cir.peak_range_m);
    }

    #[test]
    fn doppler_exact_velocity_recovery_and_proactive_steer() {
        // Synthetic moving reflector at v = +0.50 m/s @ 5.18 GHz -> f_d = 2*v*fc/c ~= +17.278 Hz
        let fc_hz = link_carrier_hz(RadioBand::Ghz5, 36);
        let v_true = 0.50;
        let fd_true = 2.0 * v_true * fc_hz / C_LIGHT_MPS;
        let fs_hz = 100.0; // 10 ms frame interval
        let mut frames = Vec::new();
        for n in 0..64u64 {
            let t = n as f64 / fs_hz;
            let phi = 2.0 * PI * fd_true * t;
            let row: Vec<C64> = (0..16)
                .map(|_| C64::new(10000.0 + 4000.0 * phi.cos(), 4000.0 * phi.sin()))
                .collect();
            frames.push((n * 10_000_000, row));
        }
        let dop = compute_doppler_spectrum(&frames, fc_hz);
        assert!((dop.dominant_hz - fd_true).abs() < 1.0, "got {} Hz vs {fd_true}", dop.dominant_hz);
        assert!((dop.dominant_mps - v_true).abs() < 0.04, "got {} m/s", dop.dominant_mps);

        // Closed-loop mlo_proactive_steer on sharp 5 GHz blockage drop
        let mut eng = IsacEngine::new(36, 6);
        eng.patch_config(&serde_json::json!({"mode": "mlo_proactive_steer", "blockage_threshold": 0.55})).unwrap();
        let make_csi = |seq: u16, amp: i16| -> CsiFrame {
            let re = vec![amp; 64];
            let im = vec![0i16; 64];
            let pwr = (amp as f64) * (amp as f64);
            let db = 10.0 * pwr.max(1.0).log10();
            CsiFrame {
                seq,
                wall_ts: seq as f64 * 0.1,
                link_id: 0,
                rx_status: 0,
                timestamp_ticks: (seq as u64 + 1) * 25_000_000,
                timestamp_ns: (seq as u64 + 1) * 100_000_000,
                cfo_raw: 0,
                cfo_hz: 0.0,
                sco_raw: 0,
                sco_cycles_per_tone: 0.0,
                sco_deg_per_tone: 0.0,
                rssi_energy: 4000,
                n_tones: 64,
                fmt: FMT_EHT_MU,
                fmt_name: "EHT-MU".into(),
                bw: BW_80MHZ,
                bw_mhz: 80,
                mcs: 7,
                subch_busy: 0,
                bss_color: 13,
                re,
                im,
                mag_db: vec![db; 64],
                phase_rad: vec![0.0; 64],
            }
        };
        // Establish healthy baseline (80 dB)
        for s in 0..8u16 {
            let out = eng.process_csi(&make_csi(s, 10_000), Some(312_500.0));
            assert!(out.proactive_steer.is_none());
        }
        // Sudden 12 dB blockage fade (amp drops 4x) -> blockage_risk >= 0.72 -> triggers proactive steer!
        let out = eng.process_csi(&make_csi(10, 2_000), Some(312_500.0));
        assert!(out.proactive_steer.is_some(), "expected proactive steer on 5 GHz fade");
        let (_, risk) = out.proactive_steer.unwrap();
        assert!(risk >= 0.55, "risk={risk}");
    }

    #[test]
    fn p0_3_async_isac_worker_nonblocking_drop_and_proactive_steer() {
        let hub = Arc::new(Mutex::new(CsiIsacHub::new(36, 6)));
        hub.lock()
            .unwrap()
            .isac
            .patch_config(&serde_json::json!({"mode": "mlo_proactive_steer", "blockage_threshold": 0.55}))
            .unwrap();
        let steer_flag = Arc::new(AtomicBool::new(false));
        let worker = AsyncIsacWorker::spawn_with_capacity(
            Arc::clone(&hub),
            Arc::clone(&steer_flag),
            2,
        )
        .unwrap();

        let mk = |seq: u16, amp: i16| -> CsiFrame {
            let pwr = (amp as f64) * (amp as f64);
            let db = 10.0 * pwr.max(1.0).log10();
            CsiFrame {
                seq,
                wall_ts: seq as f64 * 0.1,
                link_id: 0,
                rx_status: 0,
                timestamp_ticks: (seq as u64 + 1) * 25_000_000,
                timestamp_ns: (seq as u64 + 1) * 100_000_000,
                cfo_raw: 0,
                cfo_hz: 0.0,
                sco_raw: 0,
                sco_cycles_per_tone: 0.0,
                sco_deg_per_tone: 0.0,
                rssi_energy: 4000,
                n_tones: 64,
                fmt: FMT_EHT_MU,
                fmt_name: "EHT-MU".into(),
                bw: BW_80MHZ,
                bw_mhz: 80,
                mcs: 7,
                subch_busy: 0,
                bss_color: 13,
                re: vec![amp; 64],
                im: vec![0i16; 64],
                mag_db: vec![db; 64],
                phase_rad: vec![0.0; 64],
            }
        };

        // 1. Hold hub lock to prove try_submit NEVER blocks and increments dropped_frames on overflow
        {
            let _hold = hub.lock().unwrap();
            let mut rejected = 0usize;
            for s in 0..8u16 {
                if !worker.try_submit(mk(s, 10_000)) {
                    rejected += 1;
                }
            }
            assert!(rejected >= 5, "bounded queue must drop without blocking MAC thread");
            assert_eq!(worker.dropped() as usize, rejected);
        }

        // 2. Feed baseline + sudden fade asynchronously; verify background worker raises steer_flag
        for s in 10..18u16 {
            while !worker.try_submit(mk(s, 10_000)) {
                thread::sleep(std::time::Duration::from_millis(1));
            }
            thread::sleep(std::time::Duration::from_millis(2));
        }
        while !worker.try_submit(mk(20, 2_000)) {
            thread::sleep(std::time::Duration::from_millis(1));
        }
        // Drop worker -> joins swifi-isac thread cleanly after draining queue!
        drop(worker);

        assert!(steer_flag.load(Ordering::Acquire), "async worker must flag proactive steer!");
        let mut g = hub.lock().unwrap();
        assert!(g.take_pending_steer().is_some());
        assert!(g.get_isac_state()["frames_processed"].as_u64().unwrap_or(0) >= 9);
    }
}
