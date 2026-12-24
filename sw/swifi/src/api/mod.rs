// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! Multithreaded Pure-Rust HTTP/1.1 + Gzip + SSE Commercial Wi-Fi 8 Router Web Server,
//! Async RFDC Control Plane, Built-In DHCP Lease API, and Pure-Rust `swifi ctl` HTTP Client.

pub mod gzip;

use crate::abi::{
    bw_mhz_to_code, eht_phy_mbps, fmt_mac, parse_mac, resolve_5g_channel_plan, wall_time_secs,
    ChannelPlan5g, Link1Plan, RadioBand, RATE_IDX_TO_MBPS,
};
use crate::hw::rfdc::{RfdcController, RfdcSweepSession};
use crate::hw::tap::{
    configure_router_network, netdev_ipv4, netdev_operstate, netdev_stats_bytes, read_dhcp_leases,
    DhcpLease,
};
use crate::hw::{topology_label, RadioHal, RfdcLinkPatch};
use crate::mac::acs::{
    build_scan_steps, finalize_band_report, pick_free_bss_color, AcsCandidateMetric,
    AcsScanReport, DwellAccumulator, HealthSample, ACS_CCA_POLL_MS, DEFAULT_ACS_DWELL_MS,
};
use crate::mac::security::ct_eq;
use crate::mac::{PendingCsaSwitch, Wifi8AccessPoint};
use crate::net::dhcp::{DhcpPoolConfig, DhcpState};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const UI_HTML: &str = include_str!("ui.html");

static UI_HTML_GZ_NOAUTH: OnceLock<Vec<u8>> = OnceLock::new();
static UI_HTML_GZ_AUTH: OnceLock<Vec<u8>> = OnceLock::new();

fn ui_html_bytes(auth_required: bool, accept_gzip: bool) -> (Vec<u8>, bool) {
    if accept_gzip {
        let cell = if auth_required {
            &UI_HTML_GZ_AUTH
        } else {
            &UI_HTML_GZ_NOAUTH
        };
        let gz = cell.get_or_init(|| {
            let rendered = UI_HTML.replace("__AUTH_REQUIRED__", if auth_required { "true" } else { "false" });
            gzip::gzip_compress(rendered.as_bytes())
        });
        (gz.clone(), true)
    } else {
        let rendered = UI_HTML.replace("__AUTH_REQUIRED__", if auth_required { "true" } else { "false" });
        (rendered.into_bytes(), false)
    }
}

// ---------------------------------------------------------------------------
// Compact Pure-Rust HTTP/1.1 JSON Client (used by `swifi ctl`)
// ---------------------------------------------------------------------------
#[derive(Clone, Debug)]
pub struct HttpJsonClient {
    pub base_url: String,
    pub token: String,
    pub timeout: Duration,
}

impl HttpJsonClient {
    pub fn new(base_url: String, token: String) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            token,
            timeout: Duration::from_secs(5),
        }
    }

    pub fn request_json(
        &self,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, String> {
        let stripped = self
            .base_url
            .strip_prefix("http://")
            .unwrap_or(&self.base_url);
        let (host_port, base_path) = match stripped.find('/') {
            Some(i) => (&stripped[..i], &stripped[i..]),
            None => (stripped, ""),
        };
        let mut stream = TcpStream::connect(host_port)
            .map_err(|e| format!("connect {host_port}: {e}"))?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        let payload = body.map(|v| serde_json::to_string(v).unwrap_or_default());
        let mut req = format!(
            "{method} {base_path}{path} HTTP/1.1\r\nHost: {host_port}\r\nAccept: application/json\r\nConnection: close\r\n"
        );
        if !self.token.is_empty() {
            req.push_str(&format!("Authorization: Bearer {}\r\n", self.token));
        }
        if let Some(ref p) = payload {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{p}",
                p.len()
            ));
        } else {
            req.push_str("\r\n");
        }
        stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).map_err(|e| e.to_string())?;
        let sep = resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or("malformed HTTP response")?;
        let hdr_str = String::from_utf8_lossy(&resp[..sep]);
        let status_code: u16 = hdr_str
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(500);
        let body_bytes = &resp[sep + 4..];
        let parsed: serde_json::Value = if body_bytes.is_empty() {
            serde_json::json!({"ok": true})
        } else {
            serde_json::from_slice(body_bytes).unwrap_or_else(|_| {
                serde_json::json!({"error": String::from_utf8_lossy(body_bytes).to_string()})
            })
        };
        if status_code >= 400 {
            let msg = parsed
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("HTTP error");
            return Err(format!("HTTP {status_code}: {msg}"));
        }
        Ok(parsed)
    }
}

// ---------------------------------------------------------------------------
// Live Metrics, Async RFDC Tuning Status, & Shared `RouterState`
// ---------------------------------------------------------------------------
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RfdcTuningStatus {
    pub state: String, // "idle" | "applying" | "ok" | "error"
    pub progress_pct: u8,
    pub message: String,
    pub updated_at: f64,
}

impl Default for RfdcTuningStatus {
    fn default() -> Self {
        Self {
            state: "idle".into(),
            progress_pct: 100,
            message: "Ready".into(),
            updated_at: wall_time_secs(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MetricsSample {
    pub ts: f64,
    pub tx_mbps: f64,
    pub rx_mbps: f64,
    pub tx_mbps_l0: f64,
    pub rx_mbps_l0: f64,
    pub tx_mbps_l1: f64,
    pub rx_mbps_l1: f64,
    pub tx_fps: f64,
    pub rx_fps: f64,
    pub tx_fps_l0: f64,
    pub rx_fps_l0: f64,
    pub tx_fps_l1: f64,
    pub rx_fps_l1: f64,
    pub ack_rate_pct: f64,
    pub retries_ps: f64,
    pub ldpc_fail_rate_pct: f64,
    pub drops_ps: f64,
    pub stations: usize,
}

#[derive(Clone, Debug)]
struct MetricsRaw {
    mono: Instant,
    tx_bytes_l0: u64,
    rx_bytes_l0: u64,
    tx_bytes_l1: u64,
    rx_bytes_l1: u64,
    tx_pkts_l0: u64,
    rx_pkts_l0: u64,
    tx_pkts_l1: u64,
    rx_pkts_l1: u64,
    unicast_acked: u64,
    unicast_dropped: u64,
    unicast_orig: u64,
    retries: u64,
    ldpc_pass: u64,
    ldpc_fail: u64,
    wifi_drops: u64,
    hw_drops: u64,
}

pub struct RouterState {
    pub ap: Wifi8AccessPoint,
    pub hal: Box<dyn RadioHal>,
    pub config_path: PathBuf,
    pub persist_on_patch: bool,
    pub tap_iface: String,
    pub dhcp_state: Option<Arc<Mutex<DhcpState>>>,
    pub demo_leases: Option<Vec<DhcpLease>>,
    pub rfdc_tuning: Arc<Mutex<RfdcTuningStatus>>,
    pub rfdc_exec_lock: Arc<Mutex<()>>,
    metrics_ring: VecDeque<MetricsSample>,
    prev_sample: Option<MetricsRaw>,
    prev_obss_frames: [u64; 2],
}

struct NetworkStatus {
    wan1g_if: String,
    wan100g_if: String,
    eth0_state: String,
    eth0_ip: Option<String>,
    eth0_rx_b: u64,
    eth0_tx_b: u64,
    wan100g_ip: Option<String>,
    hostname: String,
}

impl RouterState {
    pub fn new(
        ap: Wifi8AccessPoint,
        hal: Box<dyn RadioHal>,
        config_path: PathBuf,
        tap_iface: String,
        dhcp_state: Option<Arc<Mutex<DhcpState>>>,
        demo_leases: Option<Vec<DhcpLease>>,
    ) -> Self {
        let persist_on_patch = hal.topology_mode() == "router";
        let mut s = Self {
            ap,
            hal,
            config_path,
            persist_on_patch,
            tap_iface,
            dhcp_state,
            demo_leases,
            rfdc_tuning: Arc::new(Mutex::new(RfdcTuningStatus::default())),
            rfdc_exec_lock: Arc::new(Mutex::new(())),
            metrics_ring: VecDeque::with_capacity(300),
            prev_sample: None,
            prev_obss_frames: [0; 2],
        };
        s.sample_metrics_now();
        s
    }

    pub fn current_leases(&self) -> Vec<DhcpLease> {
        self.lease_reader()()
    }

    // Snapshot handles only. DHCP locks and filesystem reads belong outside RouterState.
    fn lease_reader(&self) -> impl FnOnce() -> Vec<DhcpLease> + 'static {
        let (demo, dhcp, tap) = (self.demo_leases.clone(), self.dhcp_state.clone(), self.tap_iface.clone());
        move || demo.unwrap_or_else(|| {
            let builtin = dhcp.and_then(|d| d.lock().ok().map(|g| g.snapshot_leases(&tap))).unwrap_or_default();
            read_dhcp_leases(&builtin)
        })
    }

    pub fn sample_metrics_now(&mut self) -> MetricsSample {
        let now_m = Instant::now();
        let now_w = (wall_time_secs() * 1000.0).round() / 1000.0;
        let hw_drops = u64::from(self.hal.read_mmio_snapshot().eth_csr.rx_drops);
        let st = &self.ap.stats;
        let cur = MetricsRaw {
            mono: now_m,
            tx_bytes_l0: st.tx_bytes_l0,
            rx_bytes_l0: st.rx_bytes_l0,
            tx_bytes_l1: st.tx_bytes_l1,
            rx_bytes_l1: st.rx_bytes_l1,
            tx_pkts_l0: st.tx_packets_l0,
            rx_pkts_l0: st.rx_packets_l0,
            tx_pkts_l1: st.tx_packets_l1,
            rx_pkts_l1: st.rx_packets_l1,
            unicast_acked: st.tx_unicast_acked,
            unicast_dropped: st.tx_unicast_dropped,
            unicast_orig: st.tx_unicast_orig,
            retries: st.tx_retry,
            ldpc_pass: st.ldpc_pass,
            ldpc_fail: st.ldpc_fail,
            wifi_drops: st.tx_retry_fail,
            hw_drops,
        };
        let (
            dt, d_tx0, d_rx0, d_tx1, d_rx1, d_tp0, d_rp0, d_tp1, d_rp1,
            d_uack, d_udrop, d_uorig, d_ret, d_lp, d_lf, d_wdrp, d_hdrp,
        ) = if let Some(ref p) = self.prev_sample {
            let dt = now_m.duration_since(p.mono).as_secs_f64().max(0.05);
            (
                dt,
                cur.tx_bytes_l0.saturating_sub(p.tx_bytes_l0),
                cur.rx_bytes_l0.saturating_sub(p.rx_bytes_l0),
                cur.tx_bytes_l1.saturating_sub(p.tx_bytes_l1),
                cur.rx_bytes_l1.saturating_sub(p.rx_bytes_l1),
                cur.tx_pkts_l0.saturating_sub(p.tx_pkts_l0),
                cur.rx_pkts_l0.saturating_sub(p.rx_pkts_l0),
                cur.tx_pkts_l1.saturating_sub(p.tx_pkts_l1),
                cur.rx_pkts_l1.saturating_sub(p.rx_pkts_l1),
                cur.unicast_acked.saturating_sub(p.unicast_acked),
                cur.unicast_dropped.saturating_sub(p.unicast_dropped),
                cur.unicast_orig.saturating_sub(p.unicast_orig),
                cur.retries.saturating_sub(p.retries),
                cur.ldpc_pass.saturating_sub(p.ldpc_pass),
                cur.ldpc_fail.saturating_sub(p.ldpc_fail),
                cur.wifi_drops.saturating_sub(p.wifi_drops),
                cur.hw_drops.saturating_sub(p.hw_drops),
            )
        } else {
            (1.0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        };
        self.prev_sample = Some(cur);
        let r3 = |v: f64| (v * 1000.0).round() / 1000.0;
        let r1 = |v: f64| (v * 10.0).round() / 10.0;
        let r2 = |v: f64| (v * 100.0).round() / 100.0;
        let tx_mbps_l0 = r3((d_tx0 as f64 * 8.0) / (dt * 1e6));
        let rx_mbps_l0 = r3((d_rx0 as f64 * 8.0) / (dt * 1e6));
        let tx_mbps_l1 = r3((d_tx1 as f64 * 8.0) / (dt * 1e6));
        let rx_mbps_l1 = r3((d_rx1 as f64 * 8.0) / (dt * 1e6));
        let tx_fps_l0 = r1(d_tp0 as f64 / dt);
        let rx_fps_l0 = r1(d_rp0 as f64 / dt);
        let tx_fps_l1 = r1(d_tp1 as f64 / dt);
        let rx_fps_l1 = r1(d_rp1 as f64 / dt);
        // Unicast delivery success rate strictly bounded in 0.0..=100.0% from unique original MPDUs.
        let resolved = d_uack + d_udrop;
        let ack_rate_pct = if resolved > 0 {
            r1(100.0 * d_uack as f64 / resolved as f64)
        } else if d_uorig > 0 {
            r1((100.0 * d_uack as f64 / d_uorig as f64).min(100.0))
        } else {
            100.0
        };
        let ldpc_tot = d_lp + d_lf;
        let ldpc_fail_rate_pct = if ldpc_tot > 0 { r2(100.0 * d_lf as f64 / ldpc_tot as f64) } else { 0.0 };

        let sample = MetricsSample {
            ts: now_w,
            tx_mbps: r3(tx_mbps_l0 + tx_mbps_l1),
            rx_mbps: r3(rx_mbps_l0 + rx_mbps_l1),
            tx_mbps_l0,
            rx_mbps_l0,
            tx_mbps_l1,
            rx_mbps_l1,
            tx_fps: r1(tx_fps_l0 + tx_fps_l1),
            rx_fps: r1(rx_fps_l0 + rx_fps_l1),
            tx_fps_l0,
            rx_fps_l0,
            tx_fps_l1,
            rx_fps_l1,
            ack_rate_pct,
            retries_ps: r1(d_ret as f64 / dt),
            ldpc_fail_rate_pct,
            drops_ps: r1((d_wdrp + d_hdrp) as f64 / dt),
            stations: self.ap.stations.len(),
        };
        if self.metrics_ring.len() >= 300 {
            self.metrics_ring.pop_front();
        }
        self.metrics_ring.push_back(sample.clone());

        // Feed passive 0-airtime-cost 1 Hz channel health monitor (skipped while actively scanning).
        // Keep Wi-Fi retry failures strictly separate from WAN Ethernet drops!
        if !self.ap.acs.scanning {
            let (b0, b1) = self.hal.read_live_subch_busy();
            let cca0 = if b0 != 0 {
                (f64::from((b0 & 0x0F).count_ones()) / 4.0) * 100.0
            } else {
                0.0
            };
            let cca1 = if b1 != 0 { 100.0 } else { 0.0 };
            let ob0 = self.ap.obss_rx_frames[0].saturating_sub(self.prev_obss_frames[0]);
            let ob1 = self.ap.obss_rx_frames[1].saturating_sub(self.prev_obss_frames[1]);
            self.prev_obss_frames = self.ap.obss_rx_frames;
            let retry_fail_pct = if resolved > 0 {
                (100.0 * d_wdrp as f64 / resolved as f64).min(100.0)
            } else if d_uorig > 0 {
                (100.0 * d_wdrp as f64 / d_uorig as f64).min(100.0)
            } else {
                0.0
            };
            self.ap.acs.health.record_sample(HealthSample {
                ts: now_w,
                cca_busy_l0_pct: cca0,
                cca_busy_l1_pct: cca1,
                obss_frames_l0: ob0,
                obss_frames_l1: ob1,
                tx_retry_fail_rate_pct: retry_fail_pct,
            });
        }
        sample
    }

    pub fn wifi_qr_json(&self) -> serde_json::Value {
        let ssid = String::from_utf8_lossy(&self.ap.ssid).to_string();
        let esc = |s: &str| {
            let mut out = String::with_capacity(s.len());
            for c in s.chars() {
                if matches!(c, '\\' | ';' | ',' | ':' | '"') {
                    out.push('\\');
                }
                out.push(c);
            }
            out
        };
        let sec_t = match self.ap.sec.mode.as_str() {
            "open" => "nopass",
            "wpa3" | "wpa3-gcmp256" => "SAE",
            _ => "WPA",
        };
        let pass = if self.ap.sec.mode == "open" {
            ""
        } else {
            self.ap.sec.passphrase.as_str()
        };
        let hidden = if self.ap.hidden_ssid { "true" } else { "false" };
        let qr_string = if sec_t == "nopass" {
            format!("WIFI:T:nopass;S:{};H:{};;", esc(&ssid), hidden)
        } else {
            format!("WIFI:T:{};S:{};P:{};H:{};;", sec_t, esc(&ssid), esc(pass), hidden)
        };
        serde_json::json!({
            "ssid": ssid,
            "security": self.ap.sec.mode,
            "hidden": self.ap.hidden_ssid,
            "passphrase": pass,
            "qr_string": qr_string,
        })
    }

    fn hardware_snapshot(&mut self) -> crate::hw::MmioSnapshot {
        self.ap.poll_crypto_status(&mut *self.hal);
        self.hal.read_mmio_snapshot()
    }

    fn network_reader(&self) -> impl FnOnce() -> NetworkStatus + 'static {
        let is_demo = self.hal.topology_mode() == "demo";
        let wan1g_if = self.ap.network_config.wan_1g_iface.clone();
        let wan100g_if = self.ap.network_config.wan_100g_iface.clone();
        let st = &self.ap.stats;
        let (demo_rx, demo_tx) = (st.tx_bytes_l0 + st.tx_bytes_l1, st.rx_bytes_l0 + st.rx_bytes_l1);
        move || {
            let eth0_state = if is_demo { "up".into() } else { netdev_operstate(&wan1g_if) };
            let eth0_ip = if is_demo { Some("192.0.2.10/24".into()) } else { netdev_ipv4(&wan1g_if) };
            let (eth0_rx_b, eth0_tx_b) = if is_demo {
                (demo_rx, demo_tx)
            } else {
                netdev_stats_bytes(&wan1g_if)
            };
            let wan100g_ip = if is_demo { Some("10.100.0.2/24".into()) } else { netdev_ipv4(&wan100g_if) };

            let hostname = std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "siderix-wifi8".into());
            NetworkStatus { wan1g_if, wan100g_if, eth0_state, eth0_ip, eth0_rx_b, eth0_tx_b, wan100g_ip, hostname }
        }
    }

    pub fn status_json(&mut self) -> serde_json::Value {
        let net = self.network_reader()();
        self.status_with(net)
    }

    fn status_with(&mut self, net: NetworkStatus) -> serde_json::Value {
        let NetworkStatus { wan1g_if, wan100g_if, eth0_state, eth0_ip, eth0_rx_b, eth0_tx_b, wan100g_ip, hostname } = net;
        let hw = self.hardware_snapshot();
        let mode = self.hal.topology_mode();
        let wan_port = self.ap.network_config.wan_port.clone();
        let active_wan_if = self.ap.network_config.active_wan_iface().to_string();

        let wan100g = self.hal.wan_stats().unwrap_or_else(|| crate::hw::WanStats {
            iface: wan100g_if.clone(),
            active: wan_port == "100g" && hw.eth_csr.link_up,
            link_up: hw.eth_csr.link_up,
            native_rust_dma: true,
            fastpath_c: true,
            ..Default::default()
        });
        let ap = &self.ap;
        let st = &ap.stats;
        let uptime_s = ((wall_time_secs() - ap.start_wall_time).max(0.0) * 10.0).round() / 10.0;
        let latest = self.metrics_ring.back().cloned();
        let resolved_tot = st.tx_unicast_acked + st.tx_unicast_dropped;
        let hw_ack_rate = if resolved_tot > 0 {
            ((1000.0 * st.tx_unicast_acked as f64) / resolved_tot as f64).round() / 10.0
        } else if st.tx_unicast_orig > 0 {
            (((100.0 * st.tx_unicast_acked as f64) / st.tx_unicast_orig as f64).min(100.0) * 10.0).round() / 10.0
        } else {
            100.0
        };
        let ldpc_tot = st.ldpc_pass + st.ldpc_fail;
        let ldpc_pass_pct = if ldpc_tot > 0 {
            ((10000.0 * st.ldpc_pass as f64) / ldpc_tot as f64).round() / 100.0
        } else {
            100.0
        };
        let rfdc_tuning = self.rfdc_tuning.lock().unwrap().clone();
        let acs_summary = serde_json::json!({
            "scanning": ap.acs.scanning,
            "auto_channel_l0": ap.auto_channel[0],
            "auto_channel_l1": ap.auto_channel[1],
            "allow_dfs": ap.allow_dfs,
            "last_scan_ts": ap.acs.last_report.as_ref().map(|r| r.timestamp),
            "last_trigger": ap.acs.last_report.as_ref().map(|r| r.trigger.as_str()),
            "csa": ap.csa_status_list(),
        });
        let wan_uplinks = serde_json::json!({
            "wan_port": wan_port,
            "active_wan_iface": active_wan_if,
            "wan_mode": ap.network_config.wan_mode,
            "wan_ip": ap.network_config.wan_ip,
            "wan_gateway": ap.network_config.wan_gateway,
            "lan_ip": ap.network_config.lan_ip,
            "dhcp_range": ap.network_config.dhcp_range,
            "dns_servers": ap.network_config.dns_servers,
            "wan100g": {
                "label": "100GbE QSFP28", "speed": "100GbE",
                "iface": wan100g.iface, "active": wan_port == "100g", "link_up": wan100g.link_up,
                "ipv4": wan100g_ip,
                "tx_frames": wan100g.tx_frames, "rx_frames": wan100g.rx_frames,
                "tx_bytes": wan100g.tx_bytes, "rx_bytes": wan100g.rx_bytes,
            },
            "eth0": {
                "iface": wan1g_if, "label": "1GbE RJ45", "speed": "1GbE",
                "active": wan_port == "1g",
                "link_up": eth0_state == "up", "operstate": eth0_state,
                "ipv4": eth0_ip,
                "rx_bytes": eth0_rx_b, "tx_bytes": eth0_tx_b,
            },
        });

        let mut out = serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "build": env!("SWIFI_BUILD"),
            "uptime_s": uptime_s,
            "mode": mode,
            "topology_label": topology_label(mode),
            "hostname": hostname,
            "ssid": String::from_utf8_lossy(&ap.ssid),
            "hidden_ssid": ap.hidden_ssid,
            "ap_mld_mac": fmt_mac(&ap.ap_mld_mac),
            "security_mode": ap.sec.mode,
            "pmf_mode": ap.sec.pmf_mode,
            "mlo_mode": ap.mlo_mode_name(),
            "hw_crypto_offload": ap.hw_crypto,
            "eht_sta_id_en": ap.eht_sta_id_en,
            "nonht_arf_enabled": ap.nonht_arf_enabled,
            "csma_en": ap.csma_en,
            "csma_cw_exp": ap.csma_cw_exp,
            "csi_en": ap.csi_en,
            "max_ampdu_bytes": ap.max_ampdu_bytes,
            "max_inflight_bursts": ap.max_inflight_bursts,
            "stations_count": ap.stations.len(),
            "rfdc_tuning": rfdc_tuning,
            "acs": acs_summary,
            "radios": {
                "link0": {
                    "link_id": 0, "band": ap.band, "freq_label": "5 GHz", "enabled": ap.link_enabled[0],
                    "bssid": fmt_mac(&ap.bssid), "channel": ap.primary_ch, "center_channel": ap.rfdc_center_ch,
                    "auto_channel": ap.auto_channel[0], "allow_dfs": ap.allow_dfs,
                    "bw_mhz": ap.bw_mhz, "max_eht_mcs": ap.tx_mcs,
                    "tx_packets": st.tx_packets_l0, "rx_packets": st.rx_packets_l0,
                    "tx_bytes": st.tx_bytes_l0, "rx_bytes": st.rx_bytes_l0,
                },
                "link1": {
                    "link_id": 1, "band": ap.link1_band, "freq_label": ap.link1_band.label(), "enabled": ap.link_enabled[1],
                    "bssid": fmt_mac(&ap.link1_bssid), "channel": ap.link1_channel, "center_channel": ap.link1_center_ch,
                    "auto_channel": ap.auto_channel[1], "allow_dfs": false,
                    "bw_mhz": ap.link1_bw_mhz, "max_eht_mcs": ap.tx_mcs_l1.unwrap_or(ap.tx_mcs),
                    "tx_packets": st.tx_packets_l1, "rx_packets": st.rx_packets_l1,
                    "tx_bytes": st.tx_bytes_l1, "rx_bytes": st.rx_bytes_l1,
                },
            },
            "wan_uplinks": wan_uplinks,
            "throughput": {
                "tx_mbps": latest.as_ref().map(|x| x.tx_mbps).unwrap_or(0.0),
                "rx_mbps": latest.as_ref().map(|x| x.rx_mbps).unwrap_or(0.0),
                "tx_mbps_l0": latest.as_ref().map(|x| x.tx_mbps_l0).unwrap_or(0.0),
                "rx_mbps_l0": latest.as_ref().map(|x| x.rx_mbps_l0).unwrap_or(0.0),
                "tx_mbps_l1": latest.as_ref().map(|x| x.tx_mbps_l1).unwrap_or(0.0),
                "rx_mbps_l1": latest.as_ref().map(|x| x.rx_mbps_l1).unwrap_or(0.0),
                "tx_fps": latest.as_ref().map(|x| x.tx_fps).unwrap_or(0.0),
                "rx_fps": latest.as_ref().map(|x| x.rx_fps).unwrap_or(0.0),
                "tx_fps_l0": latest.as_ref().map(|x| x.tx_fps_l0).unwrap_or(0.0),
                "rx_fps_l0": latest.as_ref().map(|x| x.rx_fps_l0).unwrap_or(0.0),
                "tx_fps_l1": latest.as_ref().map(|x| x.tx_fps_l1).unwrap_or(0.0),
                "rx_fps_l1": latest.as_ref().map(|x| x.rx_fps_l1).unwrap_or(0.0),
            },
            "health": {
                "hw_ack_rate_pct": hw_ack_rate,
                "ldpc_pass": st.ldpc_pass, "ldpc_fail": st.ldpc_fail, "ldpc_pass_rate_pct": ldpc_pass_pct,
                "rx_mic_fail": st.rx_mic_fail, "rx_replay": st.rx_replay, "rx_bad_fcs": st.rx_bad_fcs,
                "tx_retry": st.tx_retry, "tx_retry_fail": st.tx_retry_fail, "tx_dma_err": st.tx_dma_err,
                "tx_path": self.hal.tx_path_status(),
            },
            "stats": st,
            "hardware": hw_status_json(&hw, ap.crypto_totals),
        });
        if let Some(obj) = out.as_object_mut() {
            obj.insert("hw_crypto_v11".into(), serde_json::json!(ap.hw_crypto_v11));
            obj.insert("rx_max_ampdu_bytes".into(), ap.advertised_rx_max_ampdu_bytes().into());
            obj.insert("wmm_be_aifsn".into(), ap.wmm_be_aifsn.into());
            obj.insert("operating_set".into(), ap.operating_set_json());
            obj.insert("hw_crypto".into(), ap.hw_crypto_json());
            obj.insert("hw_fastpath_offload".into(), serde_json::json!(ap.fastpath.config_enabled));
            obj.insert("fastpath".into(), ap.fastpath.status_json());
        }
        out
    }

    pub fn stations_json(&self) -> serde_json::Value {
        self.stations_with(self.current_leases())
    }

    fn stations_with(&self, leases: Vec<DhcpLease>) -> serde_json::Value {
        let lease_map: HashMap<String, DhcpLease> = leases
            .into_iter()
            .map(|l| (l.mac.to_ascii_lowercase(), l))
            .collect();
        let now_ns = self.ap.now_ns();
        let mut sorted_stas: Vec<([u8; 6], u16)> = self.ap.stations.iter().map(|(&k, &v)| (k, v)).collect();
        sorted_stas.sort_by_key(|&(_, aid)| aid);
        let mut out = Vec::with_capacity(sorted_stas.len());
        for (sta_key, aid) in sorted_stas {
            let mac_s = fmt_mac(&sta_key);
            let st_sec = self.ap.sec.stas.get(&sta_key);
            let mld_mac = st_sec.filter(|s| s.is_mlo).map(|s| fmt_mac(&s.sta_mld_mac));
            let mut l_macs = serde_json::Map::new();
            if let Some(lm) = self.ap.sta_link_macs.get(&sta_key) {
                for (&lid, mac) in lm {
                    l_macs.insert(lid.to_string(), serde_json::json!(fmt_mac(mac)));
                }
            }
            let lease = mld_mac
                .as_ref()
                .and_then(|m| lease_map.get(m))
                .or_else(|| lease_map.get(&mac_s));
            let ov = self.ap.sta_overrides.get(&sta_key).cloned().unwrap_or_default();
            let mut active_links: Vec<u8> = self
                .ap
                .station_links
                .get(&sta_key)
                .map(|s| s.iter().copied().collect())
                .unwrap_or_else(|| vec![*self.ap.station_last_link.get(&sta_key).unwrap_or(&0)]);
            active_links.sort_unstable();
            let ba_win = self.ap.ba_tx_window.get(&(sta_key, 0));
            let ba_rx = self.ap.ba_rx_sessions.get(&(sta_key, 0));
            let fallback_links: Vec<u8> = [0u8, 1]
                .into_iter()
                .filter(|&l| self.ap.sta_nonht_links.contains(&(sta_key, l)))
                .collect();
            let mut rates = serde_json::Map::new();
            let fp = &self.ap.fastpath;
            let slot = fp.sta_slot(&sta_key).and_then(|i| fp.sta_slots[i as usize].as_ref());
            for lid in [0u8, 1] {
                let nonht_idx = self.ap.get_nonht_rate_idx(sta_key, lid);
                let eht = self.ap.sta_eht_gi.get(&sta_key)
                    .filter(|_| !ov.force_nonht && !fallback_links.contains(&lid))
                    .map(|&gi| {
                        if let Some(s) = slot.filter(|s| s.link_id == lid) {
                            let tx = s.last_rate.ctrl();
                            return (tx.mcs(), tx.bw(), tx.gi_idx());
                        }
                        let max_m = self.ap.max_mcs(lid, true);
                        let mcs = self.ap.resolved_force_mcs(&sta_key, lid)
                            .unwrap_or_else(|| ba_win.map_or(max_m, |w| w.peek_mcs(lid, max_m)));
                        (mcs, self.ap.link_bw_code(lid), gi)
                    });
                rates.insert(
                    lid.to_string(),
                    serde_json::json!({
                        "mode": if eht.is_some() { "EHT-MU" } else { "Non-HT" },
                        "eht_mcs": eht.map(|(m, _, _)| m),
                        "gi_idx": eht.map(|(_, _, gi)| gi),
                        "phy_mbps": eht.and_then(|(m, bw, gi)| eht_phy_mbps(bw, m, gi)),
                        "nonht_mbps": RATE_IDX_TO_MBPS[(nonht_idx as usize).min(7)],
                    }),
                );
            }
            let eff_sec = st_sec
                .map(|s| self.ap.sec.sta_eff_mode(s))
                .unwrap_or_else(|| self.ap.sec.mode.clone());
            let pmf_on = self.ap.sec.sta_pmf_active(st_sec);
            let meta = self.ap.sta_meta.get(&sta_key);
            let connected_s =
                ((now_ns.saturating_sub(meta.map(|m| m.connected_ns).unwrap_or(now_ns)) as f64 / 1e9) * 10.0)
                    .round()
                    / 10.0;
            let last_seen_s =
                ((now_ns.saturating_sub(meta.map(|m| m.last_rx_ns).unwrap_or(now_ns)) as f64 / 1e9) * 10.0)
                    .round()
                    / 10.0;
            out.push(serde_json::json!({
                "mac": mac_s, "mld_mac": mld_mac, "link_macs": l_macs,
                "ip": lease.map(|l| l.ip.as_str()), "hostname": lease.map(|l| l.hostname.as_str()).unwrap_or(""),
                "aid": aid, "security": eff_sec, "authorized": self.ap.sec.is_authorized(&sta_key), "pmf": pmf_on,
                "phy_mode": meta.map(|m| m.phy_mode.as_str()).unwrap_or("11be"),
                "eht_capable": self.ap.sta_eht_gi.contains_key(&sta_key),
                "active_links": active_links,
                "last_link": *self.ap.station_last_link.get(&sta_key).unwrap_or(&0),
                "sleeping": self.ap.is_sta_any_link_sleeping(sta_key),
                "rssi_dbm": meta.map(|m| &m.rssi_dbm),
                "current_rate": rates,
                "ba_tx": {
                    "active": ba_win.is_some(),
                    "win_size": ba_win.map(|w| w.win_size).unwrap_or(0),
                    "in_flight": ba_win.map(|w| w.in_flight.len()).unwrap_or(0),
                    "pending": ba_win.map(|w| w.pending.len()).unwrap_or(0),
                },
                "ba_rx": { "active": ba_rx.is_some(), "win_size": ba_rx.map(|r| r.win_size).unwrap_or(0) },
                "tx_packets": meta.map(|m| m.tx_packets).unwrap_or(0),
                "rx_packets": meta.map(|m| m.rx_packets).unwrap_or(0),
                "tx_bytes": meta.map(|m| m.tx_bytes).unwrap_or(0),
                "rx_bytes": meta.map(|m| m.rx_bytes).unwrap_or(0),
                "tx_retries": meta.map(|m| m.tx_retries).unwrap_or(0),
                "tx_drops": meta.map(|m| m.tx_drops).unwrap_or(0),
                "eht_fallback_links": fallback_links,
                "overrides": ov,
                "connected_s": connected_s,
                "last_seen_s": last_seen_s,
            }));
        }
        serde_json::json!({ "count": out.len(), "stations": out })
    }

    pub fn metrics_history_json(&self, window_s: usize) -> serde_json::Value {
        let win = window_s.clamp(1, 300);
        let skip = self.metrics_ring.len().saturating_sub(win);
        let samples: Vec<&MetricsSample> = self.metrics_ring.iter().skip(skip).collect();
        serde_json::json!({
            "interval_s": 1.0,
            "capacity": 300,
            "count": samples.len(),
            "samples": samples,
        })
    }

    pub fn logs_json(&self, level: &str, limit: usize, since_seq: u64) -> serde_json::Value {
        let lvl = level.trim().to_ascii_uppercase();
        let lim = limit.clamp(1, 500);
        let mut items: Vec<&crate::mac::LogEntry> = self
            .ap
            .log_ring
            .iter()
            .filter(|e| e.seq > since_seq && (lvl.is_empty() || lvl == "ALL" || e.level == lvl))
            .collect();
        if items.len() > lim {
            items = items.split_off(items.len() - lim);
        }
        let latest_seq = items.last().map(|e| e.seq).unwrap_or(since_seq);
        serde_json::json!({ "count": items.len(), "latest_seq": latest_seq, "logs": items })
    }

    pub fn diagnostics_bundle_json(&mut self) -> serde_json::Value {
        self.diagnostics_with(self.network_reader()(), self.current_leases())
    }

    fn diagnostics_with(&mut self, net: NetworkStatus, leases: Vec<DhcpLease>) -> serde_json::Value {
        let hw = self.hal.read_mmio_snapshot();
        let cfg = self.ap.to_router_config(&hw, true);
        serde_json::json!({
            "generated_epoch": wall_time_secs() as u64,
            "version": env!("CARGO_PKG_VERSION"),
            "status": self.status_with(net),
            "config": cfg,
            "stations": self.stations_with(leases.clone()),
            "metrics_history": self.metrics_history_json(300),
            "mmio": hw,
            "network": { "leases": leases },
            "research_phy_stats": self.ap.get_research_phy_stats(None),
            "isac": self.ap.csi_hub.lock().unwrap().get_isac_state(),
            "logs": self.logs_json("ALL", 200, 0),
        })
    }
}

pub fn hw_status_json(hw: &crate::hw::MmioSnapshot, crypto: crate::abi::CryptoStatusDecoded<u64>) -> serde_json::Value {
    serde_json::json!({
        "reachable": hw.reachable,
        "source": hw.source,
        "eth_link": hw.eth_csr.link_up,
        "eth_rx": hw.eth_csr.rx_frames,
        "eth_tx": hw.eth_csr.tx_frames,
        "drops": hw.eth_csr.rx_drops,
        "dedup_en": hw.dedup_en,
        "csma_en": hw.csma_en,
        "csma_cw_exp": hw.csma_cw_exp,
        "csi_en": hw.csi_en,
        "obss_pd_en": hw.obss_pd_en,
        "tx_pwr_backoff_db": hw.tx_pwr_backoff_db,
        "ll_preempt": hw.ll_preempt,
        "sifs_us": hw.sifs_us,
        "sifs_l1_trim_half_us": hw.sifs_l1_trim_half_us,
        "effective_sifs_l0_us": hw.effective_sifs_l0_us,
        "effective_sifs_l1_us": hw.effective_sifs_l1_us,
        "link0_enabled": hw.link0_enabled,
        "link1_enabled": hw.link1_enabled,
        "mlo_mode_hw": hw.mlo_mode_hw,
        "bss_color": hw.bss_color,
        "npca_en": hw.npca_en,
        "cca_l0": hw.cca_l0,
        "cca_l1": hw.cca_l1,
        "vop_ua": { "link0": hw.rfdc.vop_l0, "link1": hw.rfdc.vop_l1 },
        "qmc_gain": { "link0": hw.rfdc.qmc_l0, "link1": hw.rfdc.qmc_l1 },
        "rx_dsa_db": { "link0": hw.rfdc.dsa_l0, "link1": hw.rfdc.dsa_l1 },
        "clock_source": hw.clock_source,
        "tdd_switch": hw.tdd_switch,
        "dsss_1m_rx_enabled": hw.dsss_1m_rx_enabled,
        "pps": hw.pps_status,
        "mlo_status": hw.mlo_status_decoded,
        "phy_status": hw.phy_status_decoded,
        "crypto_v11": hw.phy_status_decoded.map(|p| p.crypto_v11).unwrap_or(false),
        "fastpath_v11": hw.phy_status_decoded.map(|p| p.fastpath_v11).unwrap_or(false),
        "psdu_64k": hw.phy_status_decoded.map(|p| p.psdu_64k).unwrap_or(false),
        "phy_abi_rev": hw.phy_status_decoded.map(|p| p.phy_abi_rev).unwrap_or(0),
        "crypto_status": crypto,
    })
}

pub fn openapi_schema() -> serde_json::Value {
    serde_json::json!({
        "openapi": "3.0.3",
        "info": {
            "title": "SWiFi — Standalone Wi-Fi 8 Router & ISAC REST API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Single-binary pure-Rust Wi-Fi 8 Router control plane, built-in DHCPv4, async RFDC tuning, and IEEE 802.11bf ISAC/CSI API."
        },
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer"},
                "basicAuth": {"type": "http", "scheme": "basic"}
            }
        },
        "paths": {
            "/api/v1/openapi.json": {"get": {"summary": "OpenAPI 3.0.3 schema"}},
            "/api/v1/status": {"get": {"summary": "Live AP MLD, Dual-Link radios, WAN (1G/100G), throughput, async RFDC state, and health"}},
            "/api/v1/wifi/qr": {"get": {"summary": "Wi-Fi Join QR payload (WIFI:T:...;S:...;P:...;;)"}},
            "/api/v1/metrics/history": {"get": {"summary": "1 Hz time-series ring buffer (last 300 s)"}},
            "/api/v1/config": {"get": {"summary": "Current router config (redacted)"}, "patch": {"summary": "Hot-apply config (returns 202 Accepted for async RFDC retune)"}},
            "/api/v1/config/save": {"post": {"summary": "Atomic 0600 save to JSON profile"}},
            "/api/v1/config/import": {"post": {"summary": "Validate and hot-apply JSON profile"}},
            "/api/v1/stations": {"get": {"summary": "Connected stations"}},
            "/api/v1/stations/{mac}": {"patch": {"summary": "Per-STA overrides (pin_link, force_mcs, force_nonht)"}},
            "/api/v1/stations/{mac}/kick": {"post": {"summary": "Send Deauth and remove station"}},
            "/api/v1/network/leases": {"get": {"summary": "Live built-in DHCPv4 leases & ARP table"}},
            "/api/v1/dhcp/leases": {"get": {"summary": "Alias of /api/v1/network/leases"}},
            "/api/v1/hardware/mmio": {"get": {"summary": "RFSoC 4x2 MMIO & RFDC snapshot"}},
            "/api/v1/hardware/reset": {"post": {"summary": "PL soft-reset (rx0/rx1/eth_tx/dedup_flush/all)"}},
            "/api/v1/logs": {"get": {"summary": "Structured ring-buffered log stream"}},
            "/api/v1/diagnostics/bundle": {"get": {"summary": "One-click redacted diagnostic snapshot"}},
            "/api/v1/research/csi/latest": {"get": {"summary": "Latest decoded ETH_DIR_CSI complex H[k]"}},
            "/api/v1/research/csi/history": {"get": {"summary": "Rolling CSI history"}},
            "/api/v1/research/csi/stream": {"get": {"summary": "Live SSE text/event-stream CSI feed"}},
            "/api/v1/research/csi/capture/start": {"post": {"summary": "Start CSI capture (jsonl or sxc)"}},
            "/api/v1/research/csi/capture/stop": {"post": {"summary": "Stop CSI capture"}},
            "/api/v1/research/csi/capture/status": {"get": {"summary": "CSI capture status"}},
            "/api/v1/research/csi/capture/download": {"get": {"summary": "Download recorded .jsonl or .sxc capture"}},
            "/api/v1/research/phy_stats": {"get": {"summary": "LDPC histogram, RX matrix, CCA occupancy, OBSS colors"}},
            "/api/v1/research/inject": {"post": {"summary": "Inject programmatic PHY test frames"}},
            "/api/v1/isac/state": {"get": {"summary": "Live IEEE 802.11bf ISAC per-link sensing state"}},
            "/api/v1/isac/config": {"patch": {"summary": "Update ISAC config"}},
            "/api/v1/rf/sync": {"get": {"summary": "Read reference clock source, LMK04828 PLL lock, 1PPS, and ClockMatrix I2C status"}, "patch": {"summary": "Switch LMK04828 reference clock (internal/external/auto) and/or tune ClockMatrix DCO (ppb)"}},
            "/api/v1/isac/cir": {"get": {"summary": "CIR range-delay profile"}},
            "/api/v1/isac/doppler": {"get": {"summary": "Micro-Doppler velocity spectrum"}},
            "/api/v1/isac/events": {"get": {"summary": "ISAC sensing & proactive MLO steering events"}},
            "/api/v1/acs": {"get": {"summary": "Dual-band Auto Channel Selection (ACS) state, candidate scores, and active CSA countdown"}},
            "/api/v1/acs/scan": {"post": {"summary": "Trigger async dual-band passive ACS spectrum scan (202 Accepted / 409 Conflict if busy)"}}
        }
    })
}

// ---------------------------------------------------------------------------
// Pure-Rust Multithreaded HTTP/1.1 + Gzip + SSE Server (`std::net::TcpListener`)
// ---------------------------------------------------------------------------
pub struct HttpServerHandle {
    pub local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
    sampler_thread: Option<JoinHandle<()>>,
}

impl HttpServerHandle {
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.local_addr);
        if let Some(h) = self.accept_thread.take() { let _ = h.join(); }
        if let Some(h) = self.sampler_thread.take() { let _ = h.join(); }
    }
}

pub fn start_http_server(
    state: Arc<Mutex<RouterState>>,
    bind_addr: &str,
    token: String,
    start_metrics_sampler: bool,
) -> Result<HttpServerHandle, String> {
    let listener = TcpListener::bind(bind_addr).map_err(|e| format!("bind {bind_addr}: {e}"))?;
    let local_addr = listener.local_addr().map_err(|e| e.to_string())?;
    listener.set_nonblocking(false).map_err(|e| e.to_string())?;
    let stop = Arc::new(AtomicBool::new(false));

    let sampler_thread = if start_metrics_sampler {
        let st_s = Arc::clone(&state);
        let stop_s = Arc::clone(&stop);
        Some(
            thread::Builder::new()
                .name("swifi-metrics".into())
                .spawn(move || {
                    while !stop_s.load(Ordering::Relaxed) {
                        thread::sleep(Duration::from_secs(1));
                        if stop_s.load(Ordering::Relaxed) { break; }
                        let dyn_trigger = if let Ok(mut g) = st_s.lock() {
                            g.sample_metrics_now();
                            if g.hal.topology_mode() == "router"
                                && !g.ap.acs.scanning
                                && g.ap.pending_csa[0].is_none()
                                && g.ap.pending_csa[1].is_none()
                            {
                                let n_sta = g.ap.stations.len();
                                let a0 = g.ap.auto_channel[0] && g.ap.link_enabled[0];
                                let a1 = g.ap.auto_channel[1] && g.ap.dual_band && g.ap.link_enabled[1] && g.ap.link1_band == RadioBand::Ghz2;
                                g.ap.acs.health.evaluate_dynamic_trigger(wall_time_secs(), n_sta, a0, a1)
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        if let Some((reason, band)) = dyn_trigger {
                            let _ = spawn_async_acs_scan(
                                Arc::clone(&st_s),
                                band.to_string(),
                                true,
                                reason.to_string(),
                                true,
                            );
                        }
                    }
                })
                .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };

    let stop_a = Arc::clone(&stop);
    let accept_thread = thread::Builder::new()
        .name("swifi-http".into())
        .spawn(move || {
            for incoming in listener.incoming() {
                if stop_a.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(stream) = incoming else { continue; };
                let st_c = Arc::clone(&state);
                let tok_c = token.clone();
                let stop_c = Arc::clone(&stop_a);
                let _ = thread::spawn(move || {
                    let _ = handle_connection(stream, st_c, &tok_c, stop_c);
                });
            }
        })
        .map_err(|e| e.to_string())?;

    Ok(HttpServerHandle {
        local_addr,
        stop,
        accept_thread: Some(accept_thread),
        sampler_thread,
    })
}

fn check_auth(headers: &HashMap<String, String>, query: &HashMap<String, String>, expected: &str) -> bool {
    if expected.is_empty() {
        return true;
    }
    if let Some(auth) = headers.get("authorization") {
        if let Some(bearer) = auth.strip_prefix("Bearer ") {
            if ct_eq(bearer.trim().as_bytes(), expected.as_bytes()) {
                return true;
            }
        }
        if let Some(basic) = auth.strip_prefix("Basic ") {
            if let Ok(dec) = base64::engine::general_purpose::STANDARD.decode(basic.trim()) {
                if let Ok(s) = std::str::from_utf8(&dec) {
                    if let Some((_, pwd)) = s.split_once(':') {
                        if ct_eq(pwd.as_bytes(), expected.as_bytes()) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    if let Some(qt) = query.get("token") {
        if ct_eq(qt.as_bytes(), expected.as_bytes()) {
            return true;
        }
    }
    false
}

fn accepts_gzip(headers: &HashMap<String, String>) -> bool {
    headers
        .get("accept-encoding")
        .map(|v| v.to_ascii_lowercase().contains("gzip"))
        .unwrap_or(false)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query(qs: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for part in qs.split('&') {
        if part.is_empty() { continue; }
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

fn send_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    extra_headers: &[(&str, String)],
) -> std::io::Result<()> {
    let mut hdr = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        hdr.push_str(&format!("{k}: {v}\r\n"));
    }
    hdr.push_str("\r\n");
    stream.write_all(hdr.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn send_json(
    stream: &mut TcpStream,
    code: u16,
    val: &serde_json::Value,
    extra: &[(&str, String)],
    want_gzip: bool,
) -> std::io::Result<()> {
    let reason = match code {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        502 => "Bad Gateway",
        _ => "Internal Server Error",
    };
    let raw = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    if want_gzip && raw.len() >= 1024 {
        let gz = gzip::gzip_compress(&raw);
        let mut hdrs = extra.to_vec();
        hdrs.push(("Content-Encoding", "gzip".into()));
        hdrs.push(("Vary", "Accept-Encoding".into()));
        send_response(stream, code, reason, "application/json; charset=utf-8", &gz, &hdrs)
    } else {
        send_response(stream, code, reason, "application/json; charset=utf-8", &raw, extra)
    }
}

fn handle_connection(
    mut stream: TcpStream,
    state: Arc<Mutex<RouterState>>,
    token: &str,
    stop: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method = parts[0];
    let raw_target = parts[1];
    let (path, qs) = raw_target.split_once('?').unwrap_or((raw_target, ""));
    let query = parse_query(qs);

    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let want_gzip = accepts_gzip(&headers);

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
        .min(2 << 20);
    let mut body_bytes = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body_bytes)?;
    }

    if method == "GET" && (path == "/" || path == "/index.html") {
        let (bytes, is_gz) = ui_html_bytes(!token.is_empty(), want_gzip);
        let mut hdrs = vec![("Vary", "Accept-Encoding".to_string())];
        if is_gz {
            hdrs.push(("Content-Encoding", "gzip".into()));
        }
        return send_response(&mut stream, 200, "OK", "text/html; charset=utf-8", &bytes, &hdrs);
    }
    if method == "GET" && path == "/favicon.ico" {
        return send_response(&mut stream, 204, "No Content", "image/x-icon", &[], &[]);
    }

    if !check_auth(&headers, &query, token) {
        return send_json(
            &mut stream,
            401,
            &serde_json::json!({"error": "unauthorized", "auth_required": true}),
            &[("WWW-Authenticate", "Bearer realm=\"swifi\"".into())],
            false,
        );
    }

    // Live SSE CSI stream (`GET /api/v1/research/csi/stream`)
    if method == "GET" && path == "/api/v1/research/csi/stream" {
        let link_id = query.get("link").and_then(|s| s.parse::<u8>().ok()).filter(|&l| l <= 1);
        let max_ev: usize = query.get("max_events").and_then(|s| s.parse().ok()).unwrap_or(0);
        return handle_csi_sse(stream, state, link_id, max_ev, stop);
    }

    let body_json: serde_json::Value = if body_bytes.is_empty() {
        serde_json::json!({})
    } else {
        match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(e) => {
                return send_json(
                    &mut stream,
                    400,
                    &serde_json::json!({"error": format!("invalid JSON: {e}")}),
                    &[],
                    false,
                )
            }
        }
    };

    // Lock-decoupled CSI/ISAC read & download routes: clone `csi_hub` Arc under a
    // brief ~100 ns `state.lock()` and release `RouterState` BEFORE reading CIR/Doppler/CSI
    // snapshots or capture files so dashboard polling NEVER stalls the MAC thread.
    if method == "GET"
        && matches!(
            path,
            "/api/v1/research/csi/capture/download"
                | "/api/v1/research/csi/latest"
                | "/api/v1/research/csi/history"
                | "/api/v1/research/csi/capture/status"
                | "/api/v1/isac/state"
                | "/api/v1/isac/cir"
                | "/api/v1/isac/doppler"
                | "/api/v1/isac/events"
        )
    {
        let csi_hub = Arc::clone(&state.lock().unwrap().ap.csi_hub);
        if path == "/api/v1/research/csi/capture/download" {
            let res = csi_hub.lock().unwrap().read_csi_capture_file();
            return match res {
                Ok((bytes, fname, ctype)) => send_response(
                    &mut stream,
                    200,
                    "OK",
                    ctype,
                    &bytes,
                    &[("Content-Disposition", format!("attachment; filename=\"{fname}\""))],
                ),
                Err(e) => send_json(&mut stream, 404, &serde_json::json!({"error": e}), &[], false),
            };
        }
        let body = {
            let mut hub = csi_hub.lock().unwrap();
            match path {
                "/api/v1/research/csi/latest" => {
                    let lid = query.get("link").and_then(|s| s.parse::<u8>().ok()).filter(|&l| l <= 1);
                    serde_json::json!({"csi": hub.get_csi_latest(lid)})
                }
                "/api/v1/research/csi/history" => {
                    let lid = query.get("link").and_then(|s| s.parse::<u8>().ok()).filter(|&l| l <= 1);
                    let lim = query.get("limit").and_then(|s| s.parse().ok()).unwrap_or(50);
                    let inc_iq = query
                        .get("include_iq")
                        .map(|s| matches!(s.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
                        .unwrap_or(false);
                    let frames = hub.get_csi_history(lid, lim, inc_iq);
                    serde_json::json!({"count": frames.len(), "frames": frames})
                }
                "/api/v1/research/csi/capture/status" => hub.get_csi_capture_status(),
                "/api/v1/isac/state" => hub.get_isac_state(),
                "/api/v1/isac/cir" => {
                    let lid = query.get("link").and_then(|s| s.parse::<u8>().ok()).unwrap_or(0);
                    hub.isac.get_cir(lid)
                }
                "/api/v1/isac/doppler" => {
                    let lid = query.get("link").and_then(|s| s.parse::<u8>().ok()).unwrap_or(0);
                    hub.isac.get_doppler(lid)
                }
                _ => {
                    let lim = query.get("limit").and_then(|s| s.parse().ok()).unwrap_or(100);
                    hub.isac.get_events(lim)
                }
            }
        };
        return send_json(&mut stream, 200, &body, &[], want_gzip);
    }

    let mut g = state.lock().unwrap();
    let result: Result<(u16, serde_json::Value, Vec<(&str, String)>), (u16, String)> = match (method, path) {
        ("GET", "/api/v1/openapi.json") => Ok((200, openapi_schema(), vec![])),
        ("GET", "/api/v1/status") => {
            let read = g.network_reader();
            drop(g);
            let net = read();
            g = state.lock().unwrap();
            Ok((200, g.status_with(net), vec![]))
        }
        ("GET", "/api/v1/wifi/qr") => Ok((200, g.wifi_qr_json(), vec![])),
        ("GET", "/api/v1/metrics/history") => {
            let win = query.get("window").and_then(|s| s.parse().ok()).unwrap_or(300);
            Ok((200, g.metrics_history_json(win), vec![]))
        }
        ("GET", "/api/v1/config") => {
            let hw = g.hal.read_mmio_snapshot();
            let cfg = g.ap.to_router_config(&hw, true);
            Ok((200, serde_json::to_value(cfg).unwrap(), vec![]))
        }
        ("PATCH", "/api/v1/config") | ("POST", "/api/v1/config/import") => {
            let is_live_router = g.hal.topology_mode() == "router";
            let tap_if = g.tap_iface.clone();
            let dhcp_arc = g.dhcp_state.clone();
            let rfdc_status_arc = Arc::clone(&g.rfdc_tuning);
            let rfdc_exec_lock = Arc::clone(&g.rfdc_exec_lock);
            let rfdc_ctrl_opt = g.hal.rfdc_controller();
            let patch_res = {
                let RouterState { ap, hal, .. } = &mut *g;
                ap.apply_config_patch_deferred(&mut **hal, &body_json, true)
            };
            match patch_res {
                Ok(mut out) => {
                    if out.network_changed {
                        let net = g.ap.network_config.clone();
                        if let Some(ref d_arc) = dhcp_arc {
                            if let Ok(pool) = DhcpPoolConfig::from_router_network(
                                &net.lan_ip,
                                &net.dhcp_range,
                                &net.dns_servers,
                            ) {
                                if let Ok(mut dg) = d_arc.lock() {
                                    dg.update_config(pool);
                                }
                            }
                        }
                        if is_live_router {
                            let wan_if = net.active_wan_iface().to_string();
                            let w100 = if net.wan_port == "100g" {
                                Some(net.wan_100g_iface.clone())
                            } else {
                                None
                            };
                            match configure_router_network(
                                &tap_if,
                                &net.lan_ip,
                                &wan_if,
                                w100.as_deref(),
                                &net.wan_mode,
                                &net.wan_ip,
                                &net.wan_gateway,
                            ) {
                                Ok(notes) => {
                                    for n in notes {
                                        g.ap.log("INFO", "network", n);
                                    }
                                }
                                Err(e) => {
                                    g.ap.log("ERROR", "network", format!("Live WAN/network apply failed: {e}"));
                                    return send_json(&mut stream, 500, &serde_json::json!({"error": e}), &[], false);
                                }
                            }
                        }
                    }

                    let has_rfdc = out.pending_rfdc_l0.is_some() || out.pending_rfdc_l1.is_some();
                    if has_rfdc || out.csa_armed {
                        if has_rfdc {
                            let l0_patch = out.pending_rfdc_l0.take();
                            let l1_patch = out.pending_rfdc_l1.take();
                            let commit_l0 = out.pending_commit_l0.take();
                            let commit_l1 = out.pending_commit_l1.take();
                            spawn_async_rfdc_commit(
                                Arc::clone(&state),
                                Arc::clone(&rfdc_status_arc),
                                Arc::clone(&rfdc_exec_lock),
                                rfdc_ctrl_opt,
                                l0_patch,
                                l1_patch,
                                commit_l0,
                                commit_l1,
                                None,
                            );
                        } else {
                            let mut ts = rfdc_status_arc.lock().unwrap();
                            ts.state = "applying".into();
                            ts.progress_pct = 20;
                            ts.message = "Announcing channel switch via IEEE 802.11 CSA beacons...".into();
                            ts.updated_at = wall_time_secs();
                        }
                        if let Some(obj) = out.response.as_object_mut() {
                            obj.insert(
                                "rfdc_tuning".into(),
                                serde_json::to_value(g.rfdc_tuning.lock().unwrap().clone()).unwrap(),
                            );
                        }
                        Ok((202, out.response, vec![]))
                    } else {
                        // Non-RFDC live patch: persist immediately to `router_config.json`.
                        if g.persist_on_patch && !g.config_path.as_os_str().is_empty() {
                            let hw_snap = g.hal.read_mmio_snapshot();
                            let full_cfg = g.ap.to_router_config(&hw_snap, false);
                            match full_cfg.save_json_atomic(&g.config_path) {
                                Ok(()) => {
                                    if let Some(obj) = out.response.as_object_mut() {
                                        obj.insert("persisted".into(), serde_json::json!(true));
                                        obj.insert("config_path".into(), serde_json::json!(g.config_path.display().to_string()));
                                    }
                                }
                                Err(e) => {
                                    let p_disp = g.config_path.display().to_string();
                                    g.ap.log("WARN", "config", format!("Auto-persist to {p_disp} failed: {e}"));
                                    if let Some(obj) = out.response.as_object_mut() {
                                        obj.insert("persisted".into(), serde_json::json!(false));
                                    }
                                }
                            }
                        }
                        Ok((200, out.response, vec![]))
                    }
                }
                Err(e) => Err((400, e)),
            }
        }
        ("POST", "/api/v1/config/save") => {
            let p = body_json
                .get("path")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| g.config_path.clone());
            let hw = g.hal.read_mmio_snapshot();
            let cfg = g.ap.to_router_config(&hw, false);
            match cfg.save_json_atomic(&p) {
                Ok(()) => {
                    g.ap.log("INFO", "config", format!("Saved router config profile to {}", p.display()));
                    Ok((200, serde_json::json!({"ok": true, "path": p.display().to_string()}), vec![]))
                }
                Err(e) => Err((500, e)),
            }
        }
        ("GET", "/api/v1/stations" | "/api/v1/network/leases" | "/api/v1/dhcp/leases") => {
            let read = g.lease_reader();
            drop(g);
            let leases = read();
            g = state.lock().unwrap();
            if path == "/api/v1/stations" {
                Ok((200, g.stations_with(leases), vec![]))
            } else { Ok((
                200,
                serde_json::json!({
                    "count": leases.len(),
                    "leases": leases,
                    "dhcp_engine": if g.dhcp_state.is_some() || g.demo_leases.is_some() { "swifi-builtin-dhcpv4" } else { "arp" }
                }),
                vec![],
            )) }
        }
        ("GET", "/api/v1/hardware/mmio") => {
            let snap = g.hardware_snapshot();
            Ok((200, serde_json::to_value(snap).unwrap(), vec![]))
        }
        ("POST", "/api/v1/hardware/reset") => {
            let target = body_json.get("target").and_then(|v| v.as_str()).unwrap_or("eth_tx");
            match g.hal.soft_reset(target) {
                Ok(v) => {
                    g.ap.log("WARN", "hw", format!("Executed PL soft-reset target={target}"));
                    Ok((200, v, vec![]))
                }
                Err(e) => Err((400, e)),
            }
        }
        ("GET", "/api/v1/logs") => {
            let lvl = query.get("level").map(|s| s.as_str()).unwrap_or("");
            let lim = query.get("limit").and_then(|s| s.parse().ok()).unwrap_or(200);
            let since = query.get("since_seq").and_then(|s| s.parse().ok()).unwrap_or(0);
            Ok((200, g.logs_json(lvl, lim, since), vec![]))
        }
        ("GET", "/api/v1/diagnostics/bundle") => {
            let (network, leases) = (g.network_reader(), g.lease_reader());
            drop(g);
            let (net, leases) = (network(), leases());
            g = state.lock().unwrap();
            Ok((200, g.diagnostics_with(net, leases),
                vec![("Content-Disposition", "attachment; filename=\"swifi_diagnostics.json\"".into())]))
        }
        ("POST", "/api/v1/research/csi/capture/start") => {
            let fmt = body_json.get("format").and_then(|v| v.as_str()).unwrap_or("jsonl");
            let lid = body_json.get("link_id").and_then(|v| v.as_u64()).filter(|&l| l <= 1).map(|l| l as u8);
            let max_f = body_json.get("max_frames").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let p = body_json.get("path").and_then(|v| v.as_str());
            match g.ap.start_csi_capture(fmt, lid, max_f, p) {
                Ok(v) => Ok((200, v, vec![])),
                Err(e) => Err((400, e)),
            }
        }
        ("POST", "/api/v1/research/csi/capture/stop") => Ok((200, g.ap.stop_csi_capture(), vec![])),
        ("GET", "/api/v1/research/phy_stats") => {
            let cca_l0 = g.hal.read_mmio_snapshot().cca_l0;
            let idle = g.hal.read_idle().map(|r| r.map(|w| (w, cca_l0)));
            Ok((200, g.ap.get_research_phy_stats(idle), vec![]))
        }
        ("POST", "/api/v1/research/inject") => {
            let RouterState { ap, hal, .. } = &mut *g;
            match ap.inject_test_frame(&mut **hal, &body_json) {
                Ok(v) => Ok((200, v, vec![])),
                Err(e) => Err((400, e)),
            }
        }
        ("PATCH", "/api/v1/isac/config") => match g.ap.patch_isac_config(&body_json) {
            Ok(v) => Ok((200, v, vec![])),
            Err(e) => Err((400, e)),
        },
        ("GET", "/api/v1/rf/sync") => {
            let st = g.hal.read_clock_sync();
            Ok((200, serde_json::to_value(st).unwrap(), vec![]))
        }
        ("PATCH", "/api/v1/rf/sync") => {
            let src = body_json
                .get("clock_source")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase());
            let dpll = body_json
                .get("dpll")
                .and_then(|v| v.as_u64())
                .unwrap_or(1)
                .min(7) as u8;
            let dco_ppb = body_json.get("clockmatrix_dco_ppb").and_then(|v| v.as_f64());
            match g.hal.apply_clock_sync(src.as_deref(), dpll, dco_ppb) {
                Ok(st) => {
                    g.ap.log(
                        "INFO",
                        "sync",
                        format!(
                            "Reference clock sync updated: source={} lmk_pll1={:?} cm_detected={} dco_ppb={:?}",
                            st.clock_source, st.lmk_pll1_locked, st.clockmatrix.detected, st.clockmatrix.dco_ppb
                        ),
                    );
                    Ok((200, serde_json::to_value(st).unwrap(), vec![]))
                }
                Err(e) => Err((400, e)),
            }
        }
        ("GET", "/api/v1/acs") => Ok((200, g.ap.get_acs_json(), vec![])),
        ("POST", "/api/v1/acs/scan") => {
            let band = body_json
                .get("band")
                .and_then(|v| v.as_str())
                .unwrap_or("both")
                .trim()
                .to_ascii_lowercase();
            if !matches!(band.as_str(), "both" | "5g" | "2g") {
                Err((400, format!("invalid ACS band '{band}' (expected 'both', '5g', or '2g')")))
            } else if g.ap.acs.scanning {
                Err((409, "ACS scan already in progress".into()))
            } else {
                let apply = body_json.get("apply").and_then(|v| v.as_bool()).unwrap_or(true);
                g.ap.acs.scanning = true;
                drop(g);
                if let Err(e) = spawn_async_acs_scan_locked(
                    Arc::clone(&state),
                    band.clone(),
                    apply,
                    "manual".into(),
                    false,
                ) {
                    if let Ok(mut sg) = state.lock() {
                        sg.ap.acs.scanning = false;
                    }
                    return send_json(&mut stream, 500, &serde_json::json!({"error": e}), &[], false);
                }
                return send_json(
                    &mut stream,
                    202,
                    &serde_json::json!({
                        "ok": true,
                        "accepted": true,
                        "scanning": true,
                        "band": band,
                        "apply": apply,
                    }),
                    &[],
                    want_gzip,
                );
            }
        }
        ("POST", p) if p.starts_with("/api/v1/stations/") && p.ends_with("/kick") => {
            let mac_part = percent_decode(&p["/api/v1/stations/".len()..p.len() - "/kick".len()]);
            let reason = body_json.get("reason").and_then(|v| v.as_u64()).unwrap_or(3) as u16;
            match parse_mac(mac_part.trim_matches('/')) {
                Ok(mac) => {
                    let RouterState { ap, hal, .. } = &mut *g;
                    if ap.kick_station(&mut **hal, mac, reason) {
                        Ok((200, serde_json::json!({"ok": true, "mac": fmt_mac(&mac), "reason": reason}), vec![]))
                    } else {
                        Err((404, format!("station {} not connected", fmt_mac(&mac))))
                    }
                }
                Err(e) => Err((400, e)),
            }
        }
        ("PATCH", p) if p.starts_with("/api/v1/stations/") => {
            let mac_part = percent_decode(p["/api/v1/stations/".len()..].trim_matches('/'));
            match parse_mac(&mac_part) {
                Ok(mac) => {
                    let RouterState { ap, hal, .. } = &mut *g;
                    match ap.set_station_override(&mut **hal, mac, &body_json) {
                        Ok(ov) => Ok((200, serde_json::json!({"ok": true, "mac": fmt_mac(&mac), "overrides": ov}), vec![])),
                        Err(e) if e.contains("not connected") => Err((404, e)),
                        Err(e) => Err((400, e)),
                    }
                }
                Err(e) => Err((400, e)),
            }
        }
        _ => Err((404, format!("not found: {method} {path}"))),
    };
    drop(g);

    match result {
        Ok((code, val, extra)) => send_json(&mut stream, code, &val, &extra, want_gzip),
        Err((code, msg)) => send_json(&mut stream, code, &serde_json::json!({"error": msg}), &[], false),
    }
}

fn handle_csi_sse(
    mut stream: TcpStream,
    state: Arc<Mutex<RouterState>>,
    link_id: Option<u8>,
    max_events: usize,
    stop: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: close\r\nX-Accel-Buffering: no\r\n\r\n";
    stream.write_all(hdr.as_bytes())?;
    stream.flush()?;

    let (tx, rx) = mpsc::sync_channel(32);
    let csi_hub = Arc::clone(&state.lock().unwrap().ap.csi_hub);
    let latest = {
        let mut hub = csi_hub.lock().unwrap();
        hub.subscribe_csi(link_id, tx);
        hub.get_csi_latest(link_id)
    };
    let mut sent = 0usize;
    if let Some(csi) = latest {
        let line = format!("event: csi\ndata: {}\n\n", serde_json::to_string(&csi).unwrap_or_default());
        stream.write_all(line.as_bytes())?;
        stream.flush()?;
        sent += 1;
        if max_events > 0 && sent >= max_events {
            return Ok(());
        }
    }
    while !stop.load(Ordering::Relaxed) {
        match rx.recv_timeout(Duration::from_secs(2)) {
            Ok(csi) => {
                let line = format!("event: csi\ndata: {}\n\n", serde_json::to_string(&csi).unwrap_or_default());
                if stream.write_all(line.as_bytes()).is_err() || stream.flush().is_err() {
                    break;
                }
                sent += 1;
                if max_events > 0 && sent >= max_events {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if stream.write_all(b": keepalive\n\n").is_err() || stream.flush().is_err() {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    Ok(())
}

/// Single serialized async RFDC tuning & commit worker shared by `PATCH /api/v1/config`
/// and completed IEEE 802.11 §11.8.8 CSA channel hops.
#[allow(clippy::too_many_arguments)]
pub fn spawn_async_rfdc_commit(
    state: Arc<Mutex<RouterState>>,
    rfdc_status_arc: Arc<Mutex<RfdcTuningStatus>>,
    rfdc_exec_lock: Arc<Mutex<()>>,
    rfdc_ctrl_opt: Option<RfdcController>,
    l0_patch: Option<RfdcLinkPatch>,
    l1_patch: Option<RfdcLinkPatch>,
    commit_l0: Option<(ChannelPlan5g, u16, u8)>,
    commit_l1: Option<Link1Plan>,
    bss_color_after: Option<u8>,
) {
    let has_nco = l0_patch.as_ref().and_then(|p| p.nco_mhz).is_some()
        || l1_patch.as_ref().and_then(|p| p.nco_mhz).is_some();
    {
        let mut ts = rfdc_status_arc.lock().unwrap();
        ts.state = "applying".into();
        ts.progress_pct = 35;
        ts.message = if has_nco {
            "Retuning RFDC DAC/ADC NCO frequency & verifying mixer readback...".into()
        } else {
            "Applying RFDC DAC/ADC tuning in background...".into()
        };
        ts.updated_at = wall_time_secs();
    }
    let _ = thread::Builder::new()
        .name("swifi-rfdc-tune".into())
        .spawn(move || {
            let _exec_guard = rfdc_exec_lock.lock().unwrap();
            let res = if let Some(ctrl) = rfdc_ctrl_opt {
                ctrl.tune_links_batch(l0_patch.clone(), l1_patch.clone())
            } else {
                Ok(())
            };
            match res {
                Ok(()) => {
                    if let Ok(mut sg) = state.lock() {
                        sg.ap.commit_rfdc_channels(commit_l0, commit_l1);
                        if let Some(bc) = bss_color_after {
                            let c = bc.clamp(1, 63);
                            sg.ap.bss_color = c;
                            let _ = sg.hal.update_ctrl(&crate::hw::HwCtrlPatch {
                                bss_color: Some(c),
                                ..Default::default()
                            });
                        }
                        if let Some(ref p0) = l0_patch {
                            sg.hal.record_rfdc_diag(0, p0);
                        }
                        if let Some(ref p1) = l1_patch {
                            sg.hal.record_rfdc_diag(1, p1);
                        }
                        if sg.persist_on_patch && !sg.config_path.as_os_str().is_empty() {
                            let hw_snap = sg.hal.read_mmio_snapshot();
                            let full_cfg = sg.ap.to_router_config(&hw_snap, false);
                            let p_clone = sg.config_path.clone();
                            if let Err(e) = full_cfg.save_json_atomic(&p_clone) {
                                sg.ap.log("WARN", "config", format!("Post-RFDC persist failed: {e}"));
                            }
                        }
                        sg.ap.log(
                            "INFO",
                            "hw",
                            if has_nco {
                                "RFDC NCO mixer readback verified & channel state committed"
                            } else {
                                "RFDC tuning applied cleanly"
                            },
                        );
                    }
                    let mut ts = rfdc_status_arc.lock().unwrap();
                    ts.updated_at = wall_time_secs();
                    ts.state = "ok".into();
                    ts.progress_pct = 100;
                    ts.message = if has_nco {
                        "RFDC NCO & radio tuning verified and committed".into()
                    } else {
                        "RFDC tuning applied cleanly".into()
                    };
                }
                Err(e) => {
                    if let Ok(mut sg) = state.lock() {
                        sg.ap.log("WARN", "hw", format!("RFDC retune rejected (state unchanged): {e}"));
                    }
                    let mut ts = rfdc_status_arc.lock().unwrap();
                    ts.updated_at = wall_time_secs();
                    ts.state = "error".into();
                    ts.progress_pct = 100;
                    ts.message = format!("RFDC tuning failed (previous channel retained): {e}");
                }
            }
        });
}

/// Dispatch any completed 5-beacon CSA channel switches onto the serialized async RFDC worker.
pub fn dispatch_ready_csa_hops(
    state: &Arc<Mutex<RouterState>>,
    h0: Option<PendingCsaSwitch>,
    h1: Option<PendingCsaSwitch>,
) {
    if h0.is_none() && h1.is_none() {
        return;
    }
    let (rfdc_status_arc, rfdc_exec_lock, rfdc_ctrl_opt) = {
        let g = state.lock().unwrap();
        (
            Arc::clone(&g.rfdc_tuning),
            Arc::clone(&g.rfdc_exec_lock),
            g.hal.rfdc_controller(),
        )
    };
    let bss_after = h0.as_ref().and_then(|c| c.bss_color_after);
    let l0_patch = h0.as_ref().map(|c| c.rfdc_patch.clone());
    let commit_l0 = h0.and_then(|c| c.plan_5g);
    let l1_patch = h1.as_ref().map(|c| c.rfdc_patch.clone());
    let commit_l1 = h1.and_then(|c| c.plan_l1);
    spawn_async_rfdc_commit(
        Arc::clone(state),
        rfdc_status_arc,
        rfdc_exec_lock,
        rfdc_ctrl_opt,
        l0_patch,
        l1_patch,
        commit_l0,
        commit_l1,
        bss_after,
    );
}

/// Single-source passive dual-band ACS sweep executor used at boot, by `POST /api/v1/acs/scan`,
/// by passive dynamic interference triggers, and in unit/E2E tests.
///
/// Strictly serialized on `RouterState.rfdc_exec_lock`; never holds `state.lock()` across
/// RFDC tunes or dwell sleeps so HTTP status & metrics stay responsive throughout the scan.
pub fn run_acs_scan_on_state(
    state: Arc<Mutex<RouterState>>,
    band: &str,
    apply: bool,
    trigger: &str,
    dynamic_rescan: bool,
    dwell_override_ms: Option<u64>,
) -> Result<AcsScanReport, String> {
    let t_start = Instant::now();
    let (rfdc_status_arc, rfdc_exec_lock) = {
        let g = state.lock().unwrap();
        (Arc::clone(&g.rfdc_tuning), Arc::clone(&g.rfdc_exec_lock))
    };
    let _exec_guard = rfdc_exec_lock.lock().unwrap();

    let (
        scan_start_ns,
        bw_mhz,
        allow_dfs,
        auto_l0,
        auto_l1,
        cur_l0,
        cur_l0_center,
        cur_l1,
        cur_bss_color,
        scan_5g,
        scan_2g,
        rfdc_ctrl_opt,
    ) = {
        let mut g = state.lock().unwrap();
        g.ap.acs.scanning = true;
        let s5 = (band == "both" || band == "5g") && g.ap.link_enabled[0];
        let s2 = (band == "both" || band == "2g") && g.ap.dual_band && g.ap.link_enabled[1] && g.ap.link1_band == RadioBand::Ghz2;
        (
            g.ap.now_ns(),
            g.ap.bw_mhz,
            g.ap.allow_dfs,
            g.ap.auto_channel[0],
            g.ap.auto_channel[1],
            g.ap.primary_ch,
            g.ap.rfdc_center_ch,
            g.ap.link1_channel,
            g.ap.bss_color,
            s5,
            s2,
            g.hal.rfdc_controller(),
        )
    };

    let has_live_rfdc = rfdc_ctrl_opt
        .as_ref()
        .map(|c| !c.bitfile.is_empty())
        .unwrap_or(false);
    let dwell_ms = dwell_override_ms.unwrap_or(if has_live_rfdc { DEFAULT_ACS_DWELL_MS } else { 30 });
    let steps = build_scan_steps(scan_5g, bw_mhz, allow_dfs, scan_2g);

    {
        let mut ts = rfdc_status_arc.lock().unwrap();
        ts.state = "applying".into();
        ts.progress_pct = 10;
        ts.message = format!(
            "Running passive dual-band ACS scan ({} steps, {} ms/dwell)...",
            steps.len(),
            dwell_ms
        );
        ts.updated_at = wall_time_secs();
    }

    let mut sweep_sess: Option<RfdcSweepSession> = if let Some(ref ctrl) = rfdc_ctrl_opt {
        if !ctrl.bitfile.is_empty() {
            match ctrl.open_sweep_session() {
                Ok(s) => Some(s),
                Err(e) => {
                    if let Ok(mut g) = state.lock() {
                        g.ap.acs.scanning = false;
                        g.ap.acs.active_step = None;
                        g.ap.log("WARN", "acs", format!("RFDC sweep session open failed: {e}"));
                    }
                    let mut ts = rfdc_status_arc.lock().unwrap();
                    ts.state = "error".into();
                    ts.progress_pct = 100;
                    ts.message = format!("ACS scan failed: {e}");
                    ts.updated_at = wall_time_secs();
                    return Err(e);
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    let mut cands_5g: Vec<AcsCandidateMetric> = Vec::new();
    let mut cands_2g: Vec<AcsCandidateMetric> = Vec::new();
    let n_steps = steps.len().max(1);
    let mut sweep_err: Option<String> = None;

    for (idx, (l0_blk, l1_ch)) in steps.iter().enumerate() {
        let nco0 = l0_blk.as_ref().map(|b| RadioBand::Ghz5.nco_mhz(b.rfdc_center_ch));
        let nco1 = l1_ch.map(|c| RadioBand::Ghz2.nco_mhz(c));
        if let Some(ref mut sess) = sweep_sess {
            if let Err(e) = sess.tune(nco0, nco1) {
                sweep_err = Some(e);
                break;
            }
        }
        {
            let mut g = state.lock().unwrap();
            for _ in 0..64 {
                if g.hal.poll_rx().is_none() {
                    break;
                }
            }
            g.hal.on_acs_tune(l0_blk.as_ref().map(|b| b.rfdc_center_ch), *l1_ch);
            g.ap.acs.active_step = Some(DwellAccumulator::new(l0_blk.clone(), *l1_ch, dwell_ms));
        }

        let poll_ms = ACS_CCA_POLL_MS.min(dwell_ms).max(1);
        let n_polls = (dwell_ms / poll_ms).max(1);
        for _ in 0..n_polls {
            thread::sleep(Duration::from_millis(poll_ms));
            let mut g = state.lock().unwrap();
            let RouterState { ap, hal, .. } = &mut *g;
            let (b0, b1) = hal.read_live_subch_busy();
            if let Some(ref mut acc) = ap.acs.active_step {
                acc.record_cca_sample(b0, b1);
            }
            for _ in 0..32 {
                match hal.poll_rx() {
                    Some(crate::hw::RxEvent::Frame { psdu, status, mlo_meta, word1 }) => {
                        ap.handle_rx_mpdu(&mut **hal, &psdu, status, mlo_meta, word1, |_| {});
                    }
                    Some(crate::hw::RxEvent::Csi(_)) => {}
                    Some(crate::hw::RxEvent::FastpathStat(st)) => {
                        ap.on_fastpath_stat(&mut **hal, st);
                    }
                    None => break,
                }
            }
        }

        if let Some(acc) = state.lock().unwrap().ap.acs.active_step.take() {
            if l0_blk.is_some() {
                cands_5g.extend(acc.finalize_5g(cur_l0));
            }
            if let Some(m2) = acc.finalize_2g(cur_l1) {
                cands_2g.push(m2);
            }
        }

        let mut ts = rfdc_status_arc.lock().unwrap();
        ts.progress_pct = (10 + ((idx + 1) * 80) / n_steps).min(90) as u8;
        ts.updated_at = wall_time_secs();
    }

    if let Some(e) = sweep_err {
        if let Some(ref mut sess) = sweep_sess {
            let _ = sess.tune(scan_5g.then(|| RadioBand::Ghz5.nco_mhz(cur_l0_center)), scan_2g.then(|| RadioBand::Ghz2.nco_mhz(cur_l1)));
        }
        drop(sweep_sess);
        if let Ok(mut g) = state.lock() {
            g.ap.acs.scanning = false;
            g.ap.acs.active_step = None;
            g.ap.log("WARN", "acs", format!("ACS sweep aborted (restored Ch {cur_l0}/Ch {cur_l1}): {e}"));
        }
        let mut ts = rfdc_status_arc.lock().unwrap();
        ts.state = "error".into();
        ts.progress_pct = 100;
        ts.message = format!("ACS scan failed (original channels restored): {e}");
        ts.updated_at = wall_time_secs();
        return Err(e);
    }

    let (stations_count, beacon_loop_active) = {
        let g = state.lock().unwrap();
        (g.ap.stations.len(), g.ap.beacon_loop_active)
    };
    let use_csa = stations_count > 0 && beacon_loop_active;
    let apply_l0 = apply && (!dynamic_rescan || auto_l0);
    let apply_l1 = apply && (!dynamic_rescan || auto_l1);

    let rep_l0 = if scan_5g {
        Some(finalize_band_report(
            "5g", bw_mhz, auto_l0, allow_dfs, cur_l0, cands_5g, apply_l0, dynamic_rescan, use_csa,
        ))
    } else {
        None
    };
    let rep_l1 = if scan_2g {
        Some(finalize_band_report(
            "2g4", 20, auto_l1, false, cur_l1, cands_2g, apply_l1, dynamic_rescan, use_csa,
        ))
    } else {
        None
    };

    // Auto BSS Color collision avoidance on winning 5 GHz channel
    let winner_5g_colors: Vec<u8> = rep_l0
        .as_ref()
        .and_then(|r| r.candidates.iter().find(|c| c.selected))
        .map(|c| c.bss_colors.clone())
        .unwrap_or_default();
    let bss_color_after = if apply_l0 && !winner_5g_colors.is_empty() {
        pick_free_bss_color(cur_bss_color, &winner_5g_colors)
    } else {
        cur_bss_color
    };
    let bss_color_changed = bss_color_after != cur_bss_color;

    let sw0 = rep_l0.as_ref().map(|r| r.switched).unwrap_or(false);
    let sw1 = rep_l1.as_ref().map(|r| r.switched).unwrap_or(false);
    let tgt_l0 = rep_l0.as_ref().map(|r| r.selected_channel).unwrap_or(cur_l0);
    let tgt_l1 = rep_l1.as_ref().map(|r| r.selected_channel).unwrap_or(cur_l1);
    let tgt_plan0 = resolve_5g_channel_plan(tgt_l0, bw_mhz).ok();

    // Tune RFDC either directly to winners (idle/boot) or back to current channels (CSA/scan-only)
    let (final_nco0, final_nco1) = if !use_csa {
        let c0_center = if sw0 {
            tgt_plan0.map(|p| p.rfdc_center_ch).unwrap_or(cur_l0_center)
        } else {
            cur_l0_center
        };
        let c1 = if sw1 { tgt_l1 } else { cur_l1 };
        (
            if scan_5g { Some(RadioBand::Ghz5.nco_mhz(c0_center)) } else { None },
            if scan_2g { Some(RadioBand::Ghz2.nco_mhz(c1)) } else { None },
        )
    } else {
        (
            if scan_5g { Some(RadioBand::Ghz5.nco_mhz(cur_l0_center)) } else { None },
            if scan_2g { Some(RadioBand::Ghz2.nco_mhz(cur_l1)) } else { None },
        )
    };
    if let Some(ref mut sess) = sweep_sess {
        if let Err(e) = sess.tune(final_nco0, final_nco1) {
            let _ = sess.tune(
                if scan_5g { Some(RadioBand::Ghz5.nco_mhz(cur_l0_center)) } else { None },
                if scan_2g { Some(RadioBand::Ghz2.nco_mhz(cur_l1)) } else { None },
            );
            drop(sweep_sess);
            if let Ok(mut g) = state.lock() {
                let delta_ns = g.ap.now_ns().saturating_sub(scan_start_ns);
                for w in g.ap.ba_tx_window.values_mut() {
                    w.shift_deadlines(delta_ns);
                }
                g.ap.acs.scanning = false;
                g.ap.acs.active_step = None;
                g.ap.log("WARN", "acs", format!("ACS final RFDC tune failed (previous channels retained): {e}"));
            }
            let mut ts = rfdc_status_arc.lock().unwrap();
            ts.state = "error".into();
            ts.progress_pct = 100;
            ts.message = format!("ACS final RFDC tune failed (previous channels retained): {e}");
            ts.updated_at = wall_time_secs();
            return Err(e);
        }
    }
    drop(sweep_sess);

    let now_s = wall_time_secs();
    let dur_ms = t_start.elapsed().as_millis() as u64;
    let report = {
        let mut g = state.lock().unwrap();
        let delta_ns = g.ap.now_ns().saturating_sub(scan_start_ns);
        for w in g.ap.ba_tx_window.values_mut() {
            w.shift_deadlines(delta_ns);
        }
        g.ap.acs.scanning = false;
        g.ap.acs.active_step = None;
        g.ap.acs.scan_seq += 1;
        let scan_id = g.ap.acs.scan_seq;
        g.ap.acs.health.last_scan_ts = now_s;
        if sw0 || sw1 {
            g.ap.acs.health.last_switch_ts = now_s;
        }

        if sw0 {
            if let Some(plan) = tgt_plan0 {
                let bwc = bw_mhz_to_code(bw_mhz).unwrap_or(2);
                let p0 = RfdcLinkPatch {
                    nco_mhz: Some(RadioBand::Ghz5.nco_mhz(plan.rfdc_center_ch)),
                    primary_ch: Some(plan.primary_ch),
                    center_ch: Some(plan.rfdc_center_ch),
                    bw_mhz: Some(bw_mhz),
                    ..Default::default()
                };
                if use_csa {
                    g.ap.arm_csa_switch_5g(
                        plan,
                        bw_mhz,
                        bwc,
                        p0,
                        format!("acs:{trigger}"),
                        if bss_color_changed { Some(bss_color_after) } else { None },
                    );
                } else {
                    g.ap.commit_rfdc_channels(Some((plan, bw_mhz, bwc)), None);
                    g.hal.record_rfdc_diag(0, &p0);
                }
            }
        }
        if bss_color_changed && (!sw0 || !use_csa) {
            g.ap.bss_color = bss_color_after;
            let _ = g.hal.update_ctrl(&crate::hw::HwCtrlPatch {
                bss_color: Some(bss_color_after),
                ..Default::default()
            });
        }
        if sw1 {
            let p1 = RfdcLinkPatch {
                nco_mhz: Some(RadioBand::Ghz2.nco_mhz(tgt_l1)),
                ..Default::default()
            };
            if use_csa {
                g.ap.arm_csa_switch_2g(tgt_l1, p1, format!("acs:{trigger}"));
            } else {
                g.ap.commit_rfdc_channels(None, Some(Link1Plan::resolve(RadioBand::Ghz2, tgt_l1, 20)?));
                g.hal.record_rfdc_diag(1, &p1);
            }
        }
        if (sw0 || sw1 || bss_color_changed) && !use_csa && g.persist_on_patch && !g.config_path.as_os_str().is_empty() {
            let hw_snap = g.hal.read_mmio_snapshot();
            let full_cfg = g.ap.to_router_config(&hw_snap, false);
            let p_clone = g.config_path.clone();
            let _ = full_cfg.save_json_atomic(&p_clone);
        }

        let rep = AcsScanReport {
            scan_id,
            timestamp: now_s,
            duration_ms: dur_ms,
            trigger: trigger.to_string(),
            applied: apply && (sw0 || sw1 || bss_color_changed),
            bss_color_before: cur_bss_color,
            bss_color_after,
            bss_color_changed,
            link0: rep_l0,
            link1: rep_l1,
        };
        g.ap.acs.last_report = Some(rep.clone());
        g.ap.log(
            "INFO",
            "acs",
            format!(
                "ACS scan #{scan_id} ({trigger}, {dur_ms} ms): Link 0 Ch {} -> Ch {}, Link 1 Ch {} -> Ch {}{}{}",
                cur_l0,
                tgt_l0,
                cur_l1,
                tgt_l1,
                if bss_color_changed {
                    format!(", BSS Color {cur_bss_color}->{bss_color_after}")
                } else {
                    String::new()
                },
                if use_csa && (sw0 || sw1) { " (CSA 5 beacons)" } else { "" }
            ),
        );
        rep
    };

    let mut ts = rfdc_status_arc.lock().unwrap();
    ts.state = "ok".into();
    ts.progress_pct = 100;
    ts.message = if use_csa && (sw0 || sw1) {
        format!("ACS complete — announcing channel switch via 5 CSA beacons (5G Ch {tgt_l0} · 2.4G Ch {tgt_l1})")
    } else if sw0 || sw1 {
        format!("ACS optimized channels: Link 0 Ch {tgt_l0} · Link 1 Ch {tgt_l1}")
    } else {
        format!("ACS scan complete ({dur_ms} ms) — optimal channels confirmed")
    };
    ts.updated_at = wall_time_secs();
    Ok(report)
}

fn spawn_async_acs_scan_locked(
    state: Arc<Mutex<RouterState>>,
    band: String,
    apply: bool,
    trigger: String,
    dynamic_rescan: bool,
) -> Result<(), String> {
    thread::Builder::new()
        .name("swifi-acs-scan".into())
        .spawn(move || {
            let _ = run_acs_scan_on_state(state, &band, apply, &trigger, dynamic_rescan, None);
        })
        .map(|_| ())
        .map_err(|e| format!("spawn swifi-acs-scan: {e}"))
}

pub fn spawn_async_acs_scan(
    state: Arc<Mutex<RouterState>>,
    band: String,
    apply: bool,
    trigger: String,
    dynamic_rescan: bool,
) -> Result<(), String> {
    {
        let mut g = state.lock().unwrap();
        if g.ap.acs.scanning {
            return Err("ACS scan already in progress".into());
        }
        g.ap.acs.scanning = true;
    }
    if let Err(e) = spawn_async_acs_scan_locked(Arc::clone(&state), band, apply, trigger, dynamic_rescan) {
        if let Ok(mut g) = state.lock() {
            g.ap.acs.scanning = false;
        }
        return Err(e);
    }
    Ok(())
}

/// Build a fully seeded demo `RouterState` (2 Wi-Fi 7/8 clients, multipath CSI, built-in DHCP leases).
pub fn build_demo_state(config_path: PathBuf) -> RouterState {
    let mut cfg = crate::config::RouterConfig::default();
    cfg.radios.link0.ssid = "Siderix-WiFi8-MLO".into();
    cfg.mlo.csi_en = true;
    let bssid = parse_mac("02:53:44:58:01:08").unwrap();
    let hal = Box::new(crate::hw::MockHal::default());
    let mut ap = Wifi8AccessPoint::from_config(&cfg, bssid, true).unwrap();
    ap.seed_demo_state();
    let now_s = wall_time_secs() as u64;
    let demo_leases = vec![
        DhcpLease {
            mac: "94:8b:c1:42:10:00".into(),
            ip: "192.168.88.51".into(),
            hostname: "OnePlus-13".into(),
            expires_epoch: now_s + 43200,
            source: "swifi-dhcp".into(),
            interface: Some("tap0".into()),
        },
        DhcpLease {
            mac: "aa:01:31:f3:64:fd".into(),
            ip: "192.168.88.50".into(),
            hostname: "iPhone-16-Pro".into(),
            expires_epoch: now_s + 43200,
            source: "swifi-dhcp".into(),
            interface: Some("tap0".into()),
        },
    ];
    RouterState::new(ap, hal, config_path, "tap0".into(), None, Some(demo_leases))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::{decode_csi_sxc_stream, CSI_BINARY_MAGIC};
    use crate::hw::synthesize_demo_csi_frame;

    fn http_call_hdrs(
        addr: SocketAddr,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<&str>,
        accept_gzip: bool,
    ) -> (u16, String, Vec<u8>) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
        if accept_gzip {
            req.push_str("Accept-Encoding: gzip\r\n");
        }
        if let Some(t) = token {
            req.push_str(&format!("Authorization: Bearer {t}\r\n"));
        }
        if let Some(b) = body {
            req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}", b.len()));
        } else {
            req.push_str("\r\n");
        }
        s.write_all(req.as_bytes()).unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).unwrap();
        let sep = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let hdr = String::from_utf8_lossy(&buf[..sep]).to_string();
        let code: u16 = hdr.lines().next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
        (code, hdr, buf[sep + 4..].to_vec())
    }

    fn http_call(addr: SocketAddr, method: &str, path: &str, token: Option<&str>, body: Option<&str>) -> (u16, Vec<u8>) {
        let (c, _, b) = http_call_hdrs(addr, method, path, token, body, false);
        (c, b)
    }

    #[test]
    fn live_http_server_e2e_gzip_async_rfdc_leases_qr_sse_and_sxc() {
        let cfg_path = std::env::temp_dir().join(format!("swifi_e2e_cfg_{}.json", std::process::id()));
        let mut demo_st = build_demo_state(cfg_path.clone());
        demo_st.persist_on_patch = true;
        let state = Arc::new(Mutex::new(demo_st));
        let tok = "test-secret-token";
        let srv = start_http_server(Arc::clone(&state), "127.0.0.1:0", tok.into(), false).unwrap();
        let addr = srv.local_addr;

        // 1) UI HTML uncompressed + gzipped verification
        let (code, _, html) = http_call_hdrs(addr, "GET", "/", None, None, false);
        assert_eq!(code, 200);
        let html_s = String::from_utf8_lossy(&html);
        assert!(html_s.contains("SWiFi") && html_s.contains("Wi-Fi"));
        assert!(html_s.contains("Expand sidebar") && html_s.contains("rotate(180deg)"));
        assert!(html_s.contains("btn-tp-5g") && html_s.contains("btn-tp-2g"));
        assert!(html_s.contains("btn-acs-scan") && html_s.contains("w-allow-dfs"));
        let (code_gz, hdr_gz, gz_body) = http_call_hdrs(addr, "GET", "/", None, None, true);
        assert_eq!(code_gz, 200);
        assert!(hdr_gz.to_ascii_lowercase().contains("content-encoding: gzip"));
        assert_eq!(&gz_body[0..3], &[0x1F, 0x8B, 0x08]);
        assert!(gz_body.len() * 2 < html.len());

        // 2) Auth enforced on /api/v1/status & /api/v1/wifi/qr
        let (c401, _) = http_call(addr, "GET", "/api/v1/status", None, None);
        assert_eq!(c401, 401);
        let (c200, st_b) = http_call(addr, "GET", "/api/v1/status", Some(tok), None);
        assert_eq!(c200, 200);
        let st_j: serde_json::Value = serde_json::from_slice(&st_b).unwrap();
        assert_eq!(st_j["stations_count"], 2);
        assert_eq!(st_j["wan_uplinks"]["wan_port"], "1g");

        // 3) Wi-Fi QR & Built-in DHCP leases + core GET endpoints
        let (c_qr, qr_b) = http_call(addr, "GET", "/api/v1/wifi/qr", Some(tok), None);
        assert_eq!(c_qr, 200);
        let qr_j: serde_json::Value = serde_json::from_slice(&qr_b).unwrap();
        assert!(qr_j["qr_string"].as_str().unwrap().starts_with("WIFI:T:SAE;S:Siderix-WiFi8-MLO;"));

        for ep in [
            "/api/v1/openapi.json",
            "/api/v1/metrics/history?window=60",
            "/api/v1/config",
            "/api/v1/stations",
            "/api/v1/network/leases",
            "/api/v1/dhcp/leases",
            "/api/v1/hardware/mmio",
            "/api/v1/logs?limit=20",
            "/api/v1/diagnostics/bundle",
            "/api/v1/research/csi/latest?link=0",
            "/api/v1/research/csi/history?link=0&limit=5",
            "/api/v1/research/phy_stats",
            "/api/v1/isac/state",
            "/api/v1/isac/cir?link=0",
            "/api/v1/isac/doppler?link=0",
            "/api/v1/isac/events?limit=10",
        ] {
            let (c, _) = http_call(addr, "GET", ep, Some(tok), None);
            assert_eq!(c, 200, "endpoint failed: {ep}");
        }

        // 4) Non-RFDC PATCH returns 200, switches wan_port to 100g static IP, & persists sifs_us to disk
        let (c, p_body) = http_call(
            addr,
            "PATCH",
            "/api/v1/config",
            Some(tok),
            Some(r#"{"radios":{"link0":{"sifs_us":8.5},"link1":{"sifs_us":0.0}},"mlo":{"bss_color":27,"max_ampdu_bytes":8192},"network":{"wan_port":"100g","wan_mode":"static","wan_ip":"10.100.0.2/24","wan_gateway":"10.100.0.1"}}"#),
        );
        assert_eq!(c, 200);
        let pj: serde_json::Value = serde_json::from_slice(&p_body).unwrap();
        assert_eq!(pj["persisted"], true);
        let reloaded = crate::config::RouterConfig::load_json_file(&cfg_path).unwrap();
        assert_eq!(reloaded.radios.link0.sifs_us, Some(8.5));
        assert_eq!(reloaded.radios.link1.sifs_us, Some(8.5));
        assert_eq!(reloaded.network.wan_port, "100g");
        assert_eq!(reloaded.network.wan_mode, "static");
        assert_eq!(reloaded.network.wan_ip, "10.100.0.2/24");
        assert_eq!(reloaded.network.wan_gateway, "10.100.0.1");

        // 5) Live channel + bw_mhz PATCH MUST return 202 Accepted and trigger async RFDC NCO retune!
        let (_, st_before_b) = http_call(addr, "GET", "/api/v1/status", Some(tok), None);
        let st_before: serde_json::Value = serde_json::from_slice(&st_before_b).unwrap();
        let ts_before = st_before["rfdc_tuning"]["updated_at"].as_f64().unwrap();
        thread::sleep(Duration::from_millis(15));
        let (c202, r202) = http_call(
            addr,
            "PATCH",
            "/api/v1/config",
            Some(tok),
            Some(r#"{"radios":{"link0":{"channel":40,"bw_mhz":20}}}"#),
        );
        assert_eq!(c202, 202);
        let j202: serde_json::Value = serde_json::from_slice(&r202).unwrap();
        assert_eq!(j202["rfdc_async"], true);
        assert!(j202["restart_required"].as_array().unwrap().is_empty());
        thread::sleep(Duration::from_millis(40));
        let (_, st2) = http_call(addr, "GET", "/api/v1/status", Some(tok), None);
        let st2_j: serde_json::Value = serde_json::from_slice(&st2).unwrap();
        assert_eq!(st2_j["rfdc_tuning"]["state"], "ok");
        assert!(st2_j["rfdc_tuning"]["updated_at"].as_f64().unwrap() > ts_before);
        assert_eq!(st2_j["radios"]["link0"]["channel"], 40);
        assert_eq!(st2_j["radios"]["link0"]["center_channel"], 40);
        assert_eq!(st2_j["radios"]["link0"]["bw_mhz"], 20);
        let (_, mmio_b) = http_call(addr, "GET", "/api/v1/hardware/mmio", Some(tok), None);
        let mmio_j: serde_json::Value = serde_json::from_slice(&mmio_b).unwrap();
        assert_eq!(mmio_j["rfdc"]["primary_ch"], 40);
        assert_eq!(mmio_j["rfdc"]["center_ch"], 40);
        assert_eq!(mmio_j["rfdc"]["bw_mhz"], 20);
        assert_eq!(st2_j["wan_uplinks"]["wan_port"], "100g");
        assert_eq!(st2_j["wan_uplinks"]["wan_mode"], "static");
        assert_eq!(st2_j["wan_uplinks"]["wan_ip"], "10.100.0.2/24");

        // 6) Save, inject, ISAC config, station override, reset
        let (c, _) = http_call(addr, "POST", "/api/v1/config/save", Some(tok), Some("{}"));
        assert_eq!(c, 200);
        let (c, _) = http_call(addr, "POST", "/api/v1/research/inject", Some(tok), Some(r#"{"link_id":0,"format":1,"bw":2,"mcs":5,"sta_id":1,"count":2}"#));
        assert_eq!(c, 200);
        let (c, _) = http_call(addr, "PATCH", "/api/v1/isac/config", Some(tok), Some(r#"{"mode":"mlo_proactive_steer","sounding_hz":20}"#));
        assert_eq!(c, 200);
        let (c, _) = http_call(addr, "PATCH", "/api/v1/stations/94:8b:c1:42:10:01", Some(tok), Some(r#"{"pin_link":0}"#));
        assert_eq!(c, 200);
        let (c, _) = http_call(addr, "POST", "/api/v1/hardware/reset", Some(tok), Some(r#"{"target":"dedup_flush"}"#));
        assert_eq!(c, 200);

        // 7) SSE CSI stream (`max_events=1`)
        let (c, sse_b) = http_call(addr, "GET", "/api/v1/research/csi/stream?link=0&max_events=1", Some(tok), None);
        assert_eq!(c, 200);
        let sse_s = String::from_utf8_lossy(&sse_b);
        assert!(sse_s.contains("event: csi") && sse_s.contains("\"n_tones\":256"));

        // 8) Binary .sxc capture roundtrip
        let (c, _) = http_call(addr, "POST", "/api/v1/research/csi/capture/start", Some(tok), Some(r#"{"format":"sxc","link_id":0}"#));
        assert_eq!(c, 200);
        {
            let mut g = state.lock().unwrap();
            g.ap.on_csi_frame(synthesize_demo_csi_frame(0, 100, 1.0, None));
            g.ap.on_csi_frame(synthesize_demo_csi_frame(0, 101, 1.1, None));
        }
        let (c, _) = http_call(addr, "POST", "/api/v1/research/csi/capture/stop", Some(tok), Some("{}"));
        assert_eq!(c, 200);
        let (c, sxc_blob) = http_call(addr, "GET", "/api/v1/research/csi/capture/download", Some(tok), None);
        assert_eq!(c, 200);
        assert!(sxc_blob.starts_with(CSI_BINARY_MAGIC));
        assert_eq!(decode_csi_sxc_stream(&sxc_blob).unwrap().len(), 2);

        // 9) Kick station & verify stock swifi.service has zero --wan-port override or RT scheduler crash
        let (c, _) = http_call(addr, "POST", "/api/v1/stations/aa:01:31:f3:64:fd/kick", Some(tok), Some(r#"{"reason":3}"#));
        assert_eq!(c, 200);

        // Verify RFDC NCO commit persisted ch40/20MHz to disk ONLY after worker succeeded
        let persisted_after = crate::config::RouterConfig::load_json_file(&cfg_path).unwrap();
        assert_eq!(persisted_after.radios.link0.channel, 40);
        assert_eq!(persisted_after.radios.link0.bw_mhz, 20);
        assert!(!persisted_after.radios.link0.auto_channel, "fixed channel PATCH sets auto_channel=false");

        // 10) ACS REST API: PATCH "channel":"auto" + allow_dfs, GET /api/v1/acs, POST /api/v1/acs/scan (202 + 409)
        let (c_auto, _) = http_call(
            addr,
            "PATCH",
            "/api/v1/config",
            Some(tok),
            Some(r#"{"radios":{"link0":{"channel":"auto","bw_mhz":80,"allow_dfs":false},"link1":{"channel":"auto"}}}"#),
        );
        assert!(c_auto == 200 || c_auto == 202);
        thread::sleep(Duration::from_millis(40));
        let (c_acs_get, acs_b) = http_call(addr, "GET", "/api/v1/acs", Some(tok), None);
        assert_eq!(c_acs_get, 200);
        let acs_j: serde_json::Value = serde_json::from_slice(&acs_b).unwrap();
        assert_eq!(acs_j["auto_channel"]["link0"], true);
        assert_eq!(acs_j["auto_channel"]["link1"], true);
        assert_eq!(acs_j["allow_dfs"], false);

        // Trigger async dual-band ACS scan (202 Accepted) and verify MockHal picks clean UNII-3 5G + Ch 11 2.4G
        let (c_scan, scan_b) = http_call(
            addr,
            "POST",
            "/api/v1/acs/scan",
            Some(tok),
            Some(r#"{"band":"both","apply":true}"#),
        );
        assert_eq!(c_scan, 202);
        let scan_j: serde_json::Value = serde_json::from_slice(&scan_b).unwrap();
        assert_eq!(scan_j["scanning"], true);
        // Immediate concurrent scan request MUST be rejected with 409 Conflict
        let (c_dup, _) = http_call(addr, "POST", "/api/v1/acs/scan", Some(tok), Some("{}"));
        assert_eq!(c_dup, 409, "concurrent ACS scan must return 409 Conflict");

        // Wait for brisk MockHal ACS sweep (~90 ms) to finish and confirm winners!
        for _ in 0..40 {
            thread::sleep(Duration::from_millis(25));
            let (_, ab) = http_call(addr, "GET", "/api/v1/acs", Some(tok), None);
            let aj: serde_json::Value = serde_json::from_slice(&ab).unwrap();
            if aj["scanning"] == false {
                break;
            }
        }
        let (_, acs_done_b) = http_call(addr, "GET", "/api/v1/acs", Some(tok), None);
        let acs_done: serde_json::Value = serde_json::from_slice(&acs_done_b).unwrap();
        assert_eq!(acs_done["scanning"], false);
        let l0_sel = acs_done["last_report"]["link0"]["selected_channel"].as_u64().unwrap();
        let l1_sel = acs_done["last_report"]["link1"]["selected_channel"].as_u64().unwrap();
        assert!(
            matches!(l0_sel, 149 | 153 | 157 | 161),
            "ACS must pick clean UNII-3 5 GHz channel over congested UNII-1, got {l0_sel}"
        );
        assert_eq!(l1_sel, 11, "ACS must pick clean 2.4 GHz Ch 11 over congested Ch 6 / Ch 1");
        // BSS Color collision check: default color 13 collides with neighbor Far-UNII3-AP on UNII-3 block -> auto reassigned!
        assert_ne!(
            acs_done["last_report"]["bss_color_after"].as_u64().unwrap(),
            13,
            "ACS must avoid colliding neighbor BSS color 13 on winning 5 GHz block!"
        );

        // Reference clock & ClockMatrix sync REST API (GET + PATCH + range validation)
        let (c_sync_get, sync_b) = http_call(addr, "GET", "/api/v1/rf/sync", Some(tok), None);
        assert_eq!(c_sync_get, 200);
        let sync_j: serde_json::Value = serde_json::from_slice(&sync_b).unwrap();
        assert_eq!(sync_j["clock_source"], "internal");
        assert_eq!(sync_j["clockmatrix"]["detected"], true);
        let (c_sync_set, sync_set_b) = http_call(
            addr,
            "PATCH",
            "/api/v1/rf/sync",
            Some(tok),
            Some(r#"{"clock_source":"external","dpll":1,"clockmatrix_dco_ppb":125.5}"#),
        );
        assert_eq!(c_sync_set, 200);
        let sync_set_j: serde_json::Value = serde_json::from_slice(&sync_set_b).unwrap();
        assert_eq!(sync_set_j["clock_source"], "external");
        assert!((sync_set_j["clockmatrix"]["dco_ppb"].as_f64().unwrap() - 125.5).abs() < 1e-6);
        let (c_sync_bad, _) = http_call(
            addr,
            "PATCH",
            "/api/v1/rf/sync",
            Some(tok),
            Some(r#"{"clock_source":"bogus"}"#),
        );
        assert_eq!(c_sync_bad, 400);

        let svc_txt = include_str!("../../../../deploy/swifi.service");
        assert!(!svc_txt.contains("--wan-port"), "swifi.service must not override router_config.json wan_port!");
        assert!(!svc_txt.contains("CPUSchedulingPolicy"), "swifi.service must not fail with 214/SETSCHEDULER!");

        srv.stop();
        let _ = std::fs::remove_file(&cfg_path);
    }
}
