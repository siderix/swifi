// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! Single-source `RouterConfig` with JSON load, atomic `0600` save, secret redaction,
//! verified RFSoC 4x2 radio defaults, clean `1g`/`100g` WAN port selection, and validation.

use crate::abi::{
    bw_mhz_to_code, eht_mcs_params, mlo_name_to_mode, parse_mac, rate_mbps_to_idx,
    resolve_5g_channel_plan, Link1Plan, RadioBand, FP_MAX_AMPDU_BYTES, MAX_RFDC_VOP_UA,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

pub const REDACTED_SECRET: &str = "********";
pub const SECURITY_MODES: [&str; 5] = ["open", "wpa2", "wpa3", "wpa3-gcmp256", "transition"];
pub const PMF_MODES: [&str; 3] = ["disabled", "capable", "required"];

/// The PMF mode a name stands for: one of `PMF_MODES`, or "optional" (hostapd's wording) for "capable".
pub fn pmf_mode_named(name: &str) -> Result<&'static str, String> {
    let name = if name == "optional" { "capable" } else { name };
    PMF_MODES.iter().copied().find(|&m| m == name)
        .ok_or_else(|| format!("unsupported pmf mode: {name} (accepted: disabled, capable or optional, required)"))
}
pub const WAN_PORTS: [&str; 2] = ["1g", "100g"];
pub const WAN_MODES: [&str; 2] = ["dhcp", "static"];

fn default_wan_1g_iface() -> String {
    "eth0".into()
}
fn default_wan_100g_iface() -> String {
    "wan100g".into()
}
fn default_wan_mode() -> String {
    "dhcp".into()
}
fn default_auto_channel() -> bool {
    true
}

/// Default HE / EHT Nominal Packet Padding per link (us; HE caps 20 at 16): every packet-extension
/// cell passes through each link's own receive operators (Link 0: 488 cells, Link 1: 252 cells,
/// receive-quality agent) and forge
/// `packet_extension_every_padding_and_extension_ends_on_the_last_sample`.
pub const NOMINAL_PAD_DEFAULT_US: [u8; 2] = [20, 20];
/// Nominal Packet Padding values a link accepts (us).
pub const NOMINAL_PAD_ACCEPTED_US: [u8; 4] = [0, 8, 16, 20];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RadioLinkConfig {
    pub enabled: bool,
    pub ssid: String,
    pub hidden_ssid: bool,
    /// Omitted in older files. Link 0 defaults to 5 GHz, Link 1 to 2.4 GHz.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub band: Option<RadioBand>,
    pub channel: u8,
    #[serde(default = "default_auto_channel")]
    pub auto_channel: bool,
    #[serde(default)]
    pub allow_dfs: bool,
    pub bw_mhz: u16,
    pub beacon_interval_ms: f64,
    pub max_eht_mcs: u8,
    /// Advertised Nominal Packet Padding in us: 0, 8, 16 or 20; absent: `NOMINAL_PAD_DEFAULT_US`.
    #[serde(default)]
    pub nominal_packet_padding_us: Option<u8>,
    pub nonht_arf_enabled: bool,
    pub nonht_rate_mbps: u16,
    pub tx_vop_ua: Option<u32>,
    #[serde(default)]
    pub tx_qmc_gain: Option<f64>,
    pub rx_dsa_db: Option<f64>,
    pub cca_threshold: Option<u16>,
    pub sifs_us: Option<f64>,
    pub tdd_switch: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dsss_1m_rx_enabled: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RadiosConfig {
    pub link0: RadioLinkConfig,
    pub link1: RadioLinkConfig,
}

impl RadiosConfig {
    pub fn link1_plan(&self) -> Result<Link1Plan, String> {
        let l = &self.link1;
        Link1Plan::resolve(l.band.unwrap_or(RadioBand::Ghz2), l.channel, l.bw_mhz)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MloConfig {
    pub mlo_mode: String,
    pub active_link_window_ms: u32,
    pub bss_color: u8,
    pub ack_gate_ba: bool,
    pub decline_rx_addba: bool,
    pub hw_dedup: bool,
    pub eht_sta_id_en: bool,
    pub eht_nonht_auto_fallback: bool,
    pub max_ampdu_bytes: usize,
    /// Requested RX ceiling, rounded down to an HT step within the operating set.
    #[serde(default = "default_rx_max_ampdu_bytes")]
    pub rx_max_ampdu_bytes: usize,
    /// None omits WMM. Use 3 for standard OFDM best effort.
    #[serde(default)]
    pub wmm_be_aifsn: Option<u8>,
    pub max_inflight_bursts: usize,
    pub csma_en: bool,
    pub csma_cw_exp: u8,
    pub csi_en: bool,
    pub obss_pd_en: bool,
    pub tx_pwr_backoff_db: u8,
    pub ll_preempt: bool,
    /// Enable Option C `wifi8_fastpath` PL IPv4 NAT + URAM A-MPDU offload when PL advertises `PHY_CAP_FASTPATH_V11`.
    #[serde(default = "default_true")]
    pub hw_fastpath_offload: bool,
    /// Fast-path polls (`FP_RATE_POLL_NS` each) without Block Ack progress before the watchdog recovers a
    /// station, once `FP_BA_STALL_TIMEOUTS` expiries have piled up in that time. Zero disables recovery.
    #[serde(default = "default_ba_stall_polls")]
    pub ba_stall_polls: u32,
    /// Tester's diagnostic: the radio forwards every refused frame header (`CTRL_KEEP_ABORT`), counted in
    /// `rx_refused`. Side effect: it also forwards the payload of frames whose data failed, which the radio
    /// otherwise drops. Never saved back to the configuration file.
    #[serde(default)]
    pub diag_keep_abort: bool,
}

fn default_rx_max_ampdu_bytes() -> usize { 65_535 }

pub(crate) fn validate_rx_advertising(bytes: usize, aifsn: Option<u8>) -> Result<(), String> {
    if bytes < 8191 {
        return Err("rx_max_ampdu_bytes must be at least 8191".into());
    }
    if aifsn.is_some_and(|n| !(2..=15).contains(&n)) {
        return Err("wmm_be_aifsn must be null or 2..15".into());
    }
    Ok(())
}

fn default_ba_stall_polls() -> u32 {
    (1_000_000_000 / crate::mac::timing::FP_RATE_POLL_NS) as u32
}

fn default_true() -> bool {
    true
}

/// `security.hw_crypto_offload`: `"auto"` turns the FPGA AEAD engine on when the bitstream keeps a
/// resent MPDU's packet number (`PHY_CAP_CRYPTO_PN_SN`); `true` / `false` force it on / off.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HwCryptoOffload {
    #[default]
    Auto,
    On,
    Off,
}

impl HwCryptoOffload {
    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        match v {
            serde_json::Value::Bool(b) => Some(if *b { Self::On } else { Self::Off }),
            serde_json::Value::String(s) if s == "auto" => Some(Self::Auto),
            _ => None,
        }
    }

    /// Whether the engine runs, given the bitstream's engine and packet-number capabilities.
    pub fn resolve(self, cap: bool, pn_sn: bool) -> bool {
        cap && match self {
            Self::Auto => pn_sn,
            Self::On => true,
            Self::Off => false,
        }
    }
}

impl Serialize for HwCryptoOffload {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Auto => s.serialize_str("auto"),
            Self::On => s.serialize_bool(true),
            Self::Off => s.serialize_bool(false),
        }
    }
}

impl<'de> Deserialize<'de> for HwCryptoOffload {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = serde_json::Value::deserialize(d)?;
        Self::from_json(&v).ok_or_else(|| serde::de::Error::custom("hw_crypto_offload must be \"auto\", true or false"))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecurityConfig {
    pub mode: String,
    pub passphrase: String,
    pub passphrase_set: bool,
    pub pmf: String,
    pub hw_crypto_offload: HwCryptoOffload,
    pub mac_acl_mode: String,
    pub mac_acl_list: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkConfig {
    #[serde(default)]
    pub wan_port: String,
    #[serde(default = "default_wan_1g_iface")]
    pub wan_1g_iface: String,
    #[serde(default = "default_wan_100g_iface")]
    pub wan_100g_iface: String,
    #[serde(default = "default_wan_mode")]
    pub wan_mode: String,
    #[serde(default)]
    pub wan_ip: String,
    #[serde(default)]
    pub wan_gateway: String,
    pub lan_ip: String,
    pub dhcp_range: String,
    pub dns_servers: Vec<String>,
    /// Legacy compatibility field (derived from `wan_port` if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat_wan_iface: Option<String>,
}

impl NetworkConfig {
    pub fn normalize(&mut self) {
        if self.wan_1g_iface.trim().is_empty() {
            self.wan_1g_iface = default_wan_1g_iface();
        }
        if self.wan_100g_iface.trim().is_empty() {
            self.wan_100g_iface = default_wan_100g_iface();
        }
        let p = self.wan_port.trim().to_ascii_lowercase();
        if p == "1g" || p == "100g" {
            self.wan_port = p;
        } else if let Some(ref legacy) = self.nat_wan_iface {
            self.wan_port = if legacy.contains("100g") {
                "100g".into()
            } else {
                "1g".into()
            };
        } else {
            self.wan_port = "1g".into();
        }
        let wm = self.wan_mode.trim().to_ascii_lowercase();
        self.wan_mode = if wm == "static" { "static".into() } else { "dhcp".into() };
        self.wan_ip = self.wan_ip.trim().to_string();
        self.wan_gateway = self.wan_gateway.trim().to_string();
        self.nat_wan_iface = None;
    }

    pub fn active_wan_iface(&self) -> &str {
        if self.wan_port == "100g" {
            &self.wan_100g_iface
        } else {
            &self.wan_1g_iface
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RouterConfig {
    pub radios: RadiosConfig,
    pub mlo: MloConfig,
    pub security: SecurityConfig,
    pub network: NetworkConfig,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            radios: RadiosConfig {
                link0: RadioLinkConfig {
                    enabled: true,
                    ssid: "SWiFi".into(),
                    hidden_ssid: false,
                    band: Some(RadioBand::Ghz5),
                    channel: 36,
                    auto_channel: true,
                    allow_dfs: false,
                    bw_mhz: 80,
                    beacon_interval_ms: 102.4,
                    max_eht_mcs: 13,
                    nominal_packet_padding_us: None,
                    nonht_arf_enabled: true,
                    nonht_rate_mbps: 24,
                    tx_vop_ua: Some(40500),
                    // `None` = automatic per-BW RFDC gain policy (1.0 @ 80 MHz, 1.75 @ 160 MHz).
                    tx_qmc_gain: None,
                    rx_dsa_db: Some(0.0),
                    cca_threshold: Some(crate::abi::phy2::CCA_WORD_DEFAULT[0] as u16),
                    // 0.0 (sifs_code == 0) enables v9 exact per-link cycle-counted calibrated SIFS
                    // (L0 Non-HT 15.83 us, L1 Non-HT 16.03 us, L1 DSSS 10.0 us) without shared override.
                    sifs_us: Some(0.0),
                    tdd_switch: Some(true),
                    dsss_1m_rx_enabled: None,
                },
                link1: RadioLinkConfig {
                    enabled: true,
                    ssid: "SWiFi".into(),
                    hidden_ssid: false,
                    band: Some(RadioBand::Ghz2),
                    channel: 6,
                    auto_channel: true,
                    allow_dfs: false,
                    bw_mhz: 20,
                    beacon_interval_ms: 102.4,
                    max_eht_mcs: 13,
                    nominal_packet_padding_us: None,
                    nonht_arf_enabled: true,
                    nonht_rate_mbps: 24,
                    tx_vop_ua: Some(40500),
                    tx_qmc_gain: Some(2.0),
                    rx_dsa_db: Some(0.0),
                    cca_threshold: Some(crate::abi::phy2::CCA_WORD_DEFAULT[1] as u16),
                    sifs_us: Some(0.0),
                    tdd_switch: Some(true),
                    dsss_1m_rx_enabled: Some(true),
                },
            },
            mlo: MloConfig {
                mlo_mode: "steer".into(),
                active_link_window_ms: 250,
                bss_color: 13,
                ack_gate_ba: false,
                decline_rx_addba: true,
                hw_dedup: false,
                eht_sta_id_en: true,
                eht_nonht_auto_fallback: true,
                max_ampdu_bytes: 16384,
                rx_max_ampdu_bytes: default_rx_max_ampdu_bytes(),
                wmm_be_aifsn: None,
                max_inflight_bursts: 4,
                csma_en: true,
                csma_cw_exp: 2,
                csi_en: false,
                obss_pd_en: false,
                tx_pwr_backoff_db: 0,
                ll_preempt: false,
                hw_fastpath_offload: true,
                ba_stall_polls: default_ba_stall_polls(),
                diag_keep_abort: false,
            },
            security: SecurityConfig {
                mode: "wpa3".into(),
                passphrase: "SiderixWiFi8!".into(),
                passphrase_set: true,
                pmf: "required".into(),
                hw_crypto_offload: HwCryptoOffload::Auto,
                mac_acl_mode: "disabled".into(),
                mac_acl_list: Vec::new(),
            },
            network: NetworkConfig {
                wan_port: "1g".into(),
                wan_1g_iface: "eth0".into(),
                wan_100g_iface: "wan100g".into(),
                wan_mode: "dhcp".into(),
                wan_ip: String::new(),
                wan_gateway: String::new(),
                lan_ip: "192.168.88.1/24".into(),
                dhcp_range: "192.168.88.50,192.168.88.150,12h".into(),
                dns_servers: vec!["8.8.8.8".into(), "1.1.1.1".into()],
                nat_wan_iface: None,
            },
        }
    }
}

impl RouterConfig {
    pub fn redacted(&self) -> Self {
        let mut c = self.clone();
        c.security.passphrase_set = !self.security.passphrase.is_empty();
        c.security.passphrase = if c.security.passphrase_set {
            REDACTED_SECRET.to_string()
        } else {
            String::new()
        };
        c
    }

    pub fn validate(&self) -> Result<(), String> {
        let ssid_len = self.radios.link0.ssid.as_bytes().len();
        if ssid_len == 0 || ssid_len > 32 {
            return Err("SSID must be 1..32 UTF-8 bytes".into());
        }
        if bw_mhz_to_code(self.radios.link0.bw_mhz).is_none() {
            return Err(format!("unsupported bw_mhz: {}", self.radios.link0.bw_mhz));
        }
        resolve_5g_channel_plan(self.radios.link0.channel, self.radios.link0.bw_mhz)?;
        if self.radios.link0.band.is_some_and(|b| b != RadioBand::Ghz5) {
            return Err("Link 0 requires 5 GHz".into());
        }
        self.radios.link1_plan()?;
        if !(20.0..=1000.0).contains(&self.radios.link0.beacon_interval_ms) {
            return Err("beacon_interval_ms must be 20..1000".into());
        }
        for l in [&self.radios.link0, &self.radios.link1] {
            if l.nominal_packet_padding_us.is_some_and(|p| !NOMINAL_PAD_ACCEPTED_US.contains(&p)) {
                return Err(format!("nominal_packet_padding_us must be 0, 8, 16 or 20: {:?}", l.nominal_packet_padding_us));
            }
        }
        if eht_mcs_params(self.radios.link0.max_eht_mcs).is_none() {
            return Err(format!(
                "unsupported link0 max_eht_mcs: {}",
                self.radios.link0.max_eht_mcs
            ));
        }
        if eht_mcs_params(self.radios.link1.max_eht_mcs).is_none() {
            return Err(format!(
                "unsupported link1 max_eht_mcs: {}",
                self.radios.link1.max_eht_mcs
            ));
        }
        if rate_mbps_to_idx(self.radios.link0.nonht_rate_mbps).is_none() {
            return Err(format!(
                "unsupported nonht_rate_mbps: {}",
                self.radios.link0.nonht_rate_mbps
            ));
        }
        for (lbl, r) in [("link0", &self.radios.link0), ("link1", &self.radios.link1)] {
            if let Some(vop) = r.tx_vop_ua {
                if vop > MAX_RFDC_VOP_UA {
                    return Err(format!("{lbl} tx_vop_ua {vop} exceeds {MAX_RFDC_VOP_UA}"));
                }
            }
            if let Some(qmc) = r.tx_qmc_gain {
                if !(0.0..=2.0).contains(&qmc) {
                    return Err(format!("{lbl} tx_qmc_gain {qmc} out of 0.0..2.0"));
                }
            }
            if let Some(dsa) = r.rx_dsa_db {
                if !(0.0..=27.0).contains(&dsa) {
                    return Err(format!("{lbl} rx_dsa_db {dsa} out of 0..27"));
                }
            }
            if let Some(sifs) = r.sifs_us {
                if !(0.0..=31.5).contains(&sifs) {
                    return Err(format!("{lbl} sifs_us {sifs} out of 0..31.5"));
                }
            }
        }
        if mlo_name_to_mode(&self.mlo.mlo_mode).is_none() {
            return Err(format!("unsupported mlo_mode: {}", self.mlo.mlo_mode));
        }
        if !(20..=10000).contains(&self.mlo.active_link_window_ms) {
            return Err("active_link_window_ms must be 20..10000".into());
        }
        if !(1..=63).contains(&self.mlo.bss_color) {
            return Err("bss_color must be 1..63".into());
        }
        validate_rx_advertising(self.mlo.rx_max_ampdu_bytes, self.mlo.wmm_be_aifsn)?;
        if !(128..=FP_MAX_AMPDU_BYTES).contains(&self.mlo.max_ampdu_bytes) {
            return Err(format!("max_ampdu_bytes must be 128..{FP_MAX_AMPDU_BYTES}"));
        }
        if !(1..=8).contains(&self.mlo.max_inflight_bursts) {
            return Err("max_inflight_bursts must be 1..8".into());
        }
        if self.mlo.csma_cw_exp > 7 {
            return Err("csma_cw_exp must be 0..7".into());
        }
        if self.mlo.tx_pwr_backoff_db > 15 {
            return Err("tx_pwr_backoff_db must be 0..15".into());
        }
        if !SECURITY_MODES.contains(&self.security.mode.as_str()) {
            return Err(format!("unsupported security mode: {}", self.security.mode));
        }
        pmf_mode_named(&self.security.pmf)?;
        if self.security.mode != "open" && self.security.passphrase.len() < 8 {
            return Err("passphrase must be at least 8 characters when security != open".into());
        }
        if !["disabled", "allow", "deny"].contains(&self.security.mac_acl_mode.as_str()) {
            return Err(format!(
                "unsupported mac_acl_mode: {}",
                self.security.mac_acl_mode
            ));
        }
        for mac in &self.security.mac_acl_list {
            parse_mac(mac)?;
        }
        if !WAN_PORTS.contains(&self.network.wan_port.as_str()) {
            return Err(format!(
                "unsupported network.wan_port '{}' (expected '1g' or '100g')",
                self.network.wan_port
            ));
        }
        let sifs_l0 = self.radios.link0.sifs_us.unwrap_or(0.0);
        let sifs_l1 = self.radios.link1.sifs_us.unwrap_or(sifs_l0);
        crate::abi::try_encode_sifs_l1_trim(sifs_l0, sifs_l1)?;
        if !WAN_MODES.contains(&self.network.wan_mode.as_str()) {
            return Err(format!(
                "unsupported network.wan_mode '{}' (expected 'dhcp' or 'static')",
                self.network.wan_mode
            ));
        }
        if self.network.wan_mode == "static" && !self.network.wan_ip.is_empty() {
            let Some((ip_s, pfx_s)) = self.network.wan_ip.split_once('/') else {
                return Err(format!("network.wan_ip '{}' must be IPv4/CIDR (e.g. 10.100.0.2/24)", self.network.wan_ip));
            };
            ip_s.parse::<std::net::Ipv4Addr>()
                .map_err(|_| format!("invalid network.wan_ip address '{ip_s}'"))?;
            let pfx: u8 = pfx_s.parse().map_err(|_| format!("invalid network.wan_ip prefix '{pfx_s}'"))?;
            if pfx == 0 || pfx > 32 {
                return Err(format!("network.wan_ip prefix /{pfx} out of 1..32"));
            }
        }
        if !self.network.wan_gateway.is_empty() {
            self.network
                .wan_gateway
                .parse::<std::net::Ipv4Addr>()
                .map_err(|_| format!("invalid network.wan_gateway '{}'", self.network.wan_gateway))?;
        }
        Ok(())
    }

    pub fn load_json_file(path: &Path) -> Result<Self, String> {
        let txt =
            fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let mut cfg: Self =
            serde_json::from_str(&txt).map_err(|e| format!("parse {}: {e}", path.display()))?;
        cfg.radios.link1.allow_dfs = false;
        cfg.network.normalize();
        cfg.validate()?;
        Ok(cfg)
    }

    /// Atomic JSON save with `0600` file mode so passphrases are never world-readable.
    pub fn save_json_atomic(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
            }
        }
        let mut norm = self.clone();
        norm.radios.link1.allow_dfs = false;
        norm.network.normalize();
        let body = serde_json::to_string_pretty(&norm).map_err(|e| e.to_string())? + "\n";
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, body.as_bytes()).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ba_watchdog_defaults_for_existing_profiles() {
        let mut json = serde_json::to_value(RouterConfig::default()).unwrap();
        assert_eq!(json["mlo"].as_object_mut().unwrap().remove("ba_stall_polls").unwrap(), 10);
        let cfg: RouterConfig = serde_json::from_value(json).unwrap();
        assert_eq!(u64::from(cfg.mlo.ba_stall_polls) * crate::mac::timing::FP_RATE_POLL_NS, 1_000_000_000);
    }

    #[test]
    fn config_redaction_wan_port_and_atomic_save() {
        let mut cfg = RouterConfig::default();
        // Hardware-verified v0.9.5 stock defaults (`20261215` RFSoC 4x2 tuning)
        assert_eq!(cfg.radios.link0.sifs_us, Some(0.0));
        assert_eq!(cfg.radios.link1.sifs_us, Some(0.0));
        assert!(cfg.mlo.decline_rx_addba);
        assert!(!cfg.mlo.ack_gate_ba);
        assert_eq!(cfg.mlo.max_inflight_bursts, 4);
        assert_eq!(cfg.mlo.max_ampdu_bytes, 16384);
        assert!(cfg.mlo.csma_en);
        assert_eq!(cfg.mlo.csma_cw_exp, 2);
        assert_eq!(cfg.radios.link0.max_eht_mcs, 13);
        assert_eq!(cfg.radios.link1.max_eht_mcs, 13);
        assert_eq!(cfg.radios.link0.tx_qmc_gain, None); // auto (1.0)
        assert_eq!(cfg.radios.link1.tx_vop_ua, Some(40500));
        assert_eq!(cfg.mlo.mlo_mode, "steer");
        assert!(!cfg.mlo.obss_pd_en);
        assert_eq!(cfg.network.wan_port, "1g");
        assert_eq!(cfg.network.wan_mode, "dhcp");
        assert_eq!(cfg.network.active_wan_iface(), "eth0");

        cfg.network.wan_port = "100g".into();
        cfg.network.wan_mode = "static".into();
        cfg.network.wan_ip = "10.100.0.2/24".into();
        cfg.network.wan_gateway = "10.100.0.1".into();
        assert_eq!(cfg.network.active_wan_iface(), "wan100g");
        cfg.validate().unwrap();

        let red = cfg.redacted();
        assert_eq!(red.security.passphrase, REDACTED_SECRET);
        assert!(red.security.passphrase_set);

        let p = std::env::temp_dir().join(format!("swifi_cfg_test_{}.json", std::process::id()));
        cfg.save_json_atomic(&p).unwrap();
        let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let loaded = RouterConfig::load_json_file(&p).unwrap();
        assert_eq!(loaded.network.wan_port, "100g");
        assert_eq!(loaded.radios.link0.ssid, cfg.radios.link0.ssid);
        let _ = fs::remove_file(&p);

        // Legacy nat_wan_iface migration + v0.9.3 backward-compat (no auto_channel / allow_dfs keys)
        let mut legacy = serde_json::to_value(&cfg).unwrap();
        let net = legacy.get_mut("network").unwrap().as_object_mut().unwrap();
        net.remove("wan_port");
        net.insert("nat_wan_iface".into(), serde_json::json!("wan100g"));
        for lnk in ["link0", "link1"] {
            let obj = legacy["radios"][lnk].as_object_mut().unwrap();
            obj.remove("auto_channel");
            obj.remove("allow_dfs");
        }
        let mut migrated: RouterConfig = serde_json::from_value(legacy).unwrap();
        migrated.network.normalize();
        assert_eq!(migrated.network.wan_port, "100g");
        assert!(migrated.radios.link0.auto_channel, "v0.9.3 config must default auto_channel=true");
        assert!(migrated.radios.link1.auto_channel, "v0.9.3 config must default auto_channel=true");
        assert!(!migrated.radios.link0.allow_dfs, "v0.9.3 config must default allow_dfs=false");
        assert!(!migrated.radios.link1.allow_dfs);
    }
}
