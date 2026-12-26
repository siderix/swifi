// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! `swifi` — Unified Pure-Rust Wi-Fi 8 (IEEE 802.11be/bn + 802.11bf ISAC) Standalone Router & Research Platform.
//!
//! Single zero-dependency static binary (`x86_64` & `aarch64-musl`) unifying:
//! - `swifi router`    — Standalone RFSoC 4x2 Router (`ps_dma` + `--wan-port 1g|100g` + Built-In DHCPv4 + Web UI)
//! - `swifi demo`      — Offline mock router + live synthetic multipath ISAC/CSI + Commercial Web UI/API
//! - `swifi ctl`       — Scriptable REST CLI client against any running `swifi` instance
//! - `swifi preflight` — Bitstream sync/SHA-256, HWH MMIO slave check, & Linux readiness checker
//! - `swifi bench`     — High-precision pure-Rust data-plane, crypto, & ISAC-FFT microbenchmark

use clap::{Parser, Subcommand};
use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use swifi::abi::{
    beacon_interval_ms_to_tu, beacon_interval_tu_to_ms, parse_mac, try_encode_sifs_l1_trim,
    resolve_5g_channel_plan, resolve_qmc_gain_l0, wall_time_secs, RadioBand, MloPolicy, MAX_PL_PSDU_BYTES,
    MMIO_SLAVES,
};
use swifi::api::{
    build_demo_state, dispatch_ready_csa_hops, run_acs_scan_on_state, start_http_server,
    HttpJsonClient, RouterState,
};
use swifi::config::{RouterConfig, WAN_PORTS};
use swifi::hw::mmio::{PlControlBank, StandaloneDmaHal};
use swifi::hw::rfdc::{check_pl_ready, RfdcController};
use swifi::hw::tap::{configure_router_network, TapDevice, TapWorkers};
use swifi::hw::{synthesize_demo_csi_frame, RadioHal, RfdcDiag, RxEvent};
use swifi::isac::{compute_cir_profile, compute_doppler_spectrum, sanitize_csi_phase, C64};
use swifi::mac::frame::{build_ampdu_psdu, crc32_ieee, unwrap_ampdu_psdu};
use swifi::mac::security::{
    aes_accel_backend_name, ccmp128_decrypt_with_key, ccmp128_encrypt_with_key,
    gcmp256_decrypt_with_key, gcmp256_encrypt_with_key, sha256, AesKey, SaeSession,
};
use swifi::mac::Wifi8AccessPoint;
use swifi::net::dhcp::{DhcpPoolConfig, DhcpServerHandle};

static STOP_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_sig(_sig: libc::c_int) {
    STOP_FLAG.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGINT, handle_sig as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, handle_sig as *const () as libc::sighandler_t);
    }
}

#[derive(Parser)]
#[command(
    name = "swifi",
    version = concat!(env!("CARGO_PKG_VERSION"), " (", env!("SWIFI_BUILD"), ")"),
    about = "SWiFi Standalone RFSoC 4x2 Wi-Fi 8 Router & ISAC Platform"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run SWiFi Standalone RFSoC 4x2 Router + Built-In DHCPv4 + Web Dashboard
    Router {
        /// Path to JSON router profile
        #[arg(long, default_value = "/etc/swifi/router_config.json")]
        config: PathBuf,
        /// RFSoC 4x2 FPGA bitstream path for one-time RFDC/LMK/LMX boot
        #[arg(long, default_value = "")]
        bitstream: String,
        /// Data / WAN Ethernet port selection: 1g (eth0 RJ45) or 100g (wan100g QSFP28)
        #[arg(long)]
        wan_port: Option<String>,
        /// 5 GHz Link 0 channel: 'auto' (ACS) or fixed channel number (e.g. 36, 149)
        #[arg(long)]
        channel: Option<String>,
        /// Link 1 primary channel in its configured band. 'auto' scans 2.4 GHz.
        #[arg(long)]
        channel_l1: Option<String>,
        /// HTTP dashboard/API bind address
        #[arg(long, default_value = "0.0.0.0")]
        bind: String,
        /// HTTP dashboard/API TCP port
        #[arg(long, default_value_t = 8080)]
        port: u16,
        /// Optional API/Web auth token (falls back to $SWIFI_API_TOKEN)
        #[arg(long, default_value = "")]
        token: String,
        /// Reference clock source: internal, external, auto
        #[arg(long, default_value = "internal")]
        clock_source: String,
        /// Skip one-time PYNQ RFDC/LMK/LMX boot (use when bitstream & clocks are already loaded)
        #[arg(long)]
        skip_rfdc: bool,
        /// Linux TAP interface for AP LAN bridge
        #[arg(long, default_value = "tap0")]
        tap: String,
        /// Skip automatic ip / nft / iptables NAT setup
        #[arg(long)]
        no_net_setup: bool,
        /// Disable built-in pure-Rust DHCPv4 server on LAN TAP
        #[arg(long)]
        no_dhcp: bool,
        /// AP MLD BSSID MAC address
        #[arg(long, default_value = "02:53:44:58:01:08")]
        bssid: String,
    },

    /// Launch offline mock router with live synthetic multipath ISAC/CSI & commercial Web UI
    Demo {
        #[arg(long, default_value = "0.0.0.0")]
        bind: String,
        #[arg(long, default_value_t = 8080)]
        port: u16,
        #[arg(long, default_value = "")]
        token: String,
        #[arg(long, default_value = "/tmp/swifi_demo_config.json")]
        config_file: PathBuf,
        /// Synthetic multipath CSI frame rate in Hz (1..50)
        #[arg(long, default_value_t = 20)]
        csi_hz: u32,
    },

    /// Scriptable CLI client for any running `swifi` HTTP REST API
    Ctl {
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        url: String,
        #[arg(long, default_value = "")]
        token: String,
        #[command(subcommand)]
        action: CtlCmd,
    },

    /// Verify bitstream (.bit sync word + SHA-256), HWH (AXI-Lite MMIO bases), SHA256SUMS, and Linux readiness
    Preflight {
        /// Optional FPGA bitstream (.bit) to validate (sync word 0xAA995566 + SHA-256)
        #[arg(long)]
        bitstream: Option<PathBuf>,
        /// Optional Vivado hardware handoff (.hwh) XML to verify AXI-Lite MMIO slaves
        #[arg(long)]
        hwh: Option<PathBuf>,
        /// Optional SHA256SUMS.txt file to verify
        #[arg(long)]
        sha256sums: Option<PathBuf>,
        /// Optional release directory containing SHA256SUMS.txt / MANIFEST.json
        #[arg(long)]
        release_dir: Option<PathBuf>,
    },

    /// Built-in pure-Rust data-plane, crypto, and ISAC-FFT microbenchmark
    Bench {
        /// Iteration multiplier (default 1.0; use 0.25 for quick check)
        #[arg(long, default_value_t = 1.0)]
        scale: f64,
        /// Emit machine-readable JSON instead of table
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum CtlCmd {
    /// Print live router status JSON
    Status,
    /// List connected Wi-Fi 7/8 stations
    Stations,
    /// Show live built-in DHCPv4 leases
    Leases,
    /// Show current redacted router config
    Config,
    /// Hot-apply JSON config patch (inline JSON string)
    SetConfig { json: String },
    /// Persist current config atomically (0600)
    SaveConfig,
    /// Kick/deauthenticate a station by MAC
    Kick {
        mac: String,
        #[arg(long, default_value_t = 3)]
        reason: u16,
    },
    /// Show live Dual-Band Auto Channel Selection (ACS) state & spectrum scan report
    Acs,
    /// Trigger an async Dual-Band ACS passive spectrum scan
    AcsScan {
        /// Band to scan: both, 5g, or 2g
        #[arg(long, default_value = "both")]
        band: String,
        /// Scan only without switching channels
        #[arg(long)]
        no_apply: bool,
    },
    /// Show live IEEE 802.11bf ISAC state
    Isac,
    /// Show latest CSI frame metadata
    Csi {
        #[arg(long)]
        link: Option<u8>,
    },
    /// Show research PHY telemetry & LDPC stats
    PhyStats,
    /// Show RFSoC 4x2 MMIO snapshot
    Mmio,
    /// Trigger PL soft-reset (rx0, rx1, eth_tx, dedup_flush, all)
    Reset {
        #[arg(default_value = "all")]
        target: String,
    },
    /// Inject a test frame (JSON payload)
    Inject {
        #[arg(default_value = "{\"link_id\":0,\"count\":4,\"bytes\":128}")]
        json: String,
    },
    /// Tail structured router logs
    Logs {
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Issue an arbitrary REST request
    Raw {
        method: String,
        path: String,
        body: Option<String>,
    },
}

fn env_fallback(val: String, env_name: &str) -> String {
    if !val.is_empty() {
        val
    } else {
        std::env::var(env_name).unwrap_or_default()
    }
}

fn main() {
    let cli = Cli::parse();
    let res = match cli.cmd {
        Cmd::Router {
            config,
            bitstream,
            wan_port,
            channel,
            channel_l1,
            bind,
            port,
            token,
            clock_source,
            skip_rfdc,
            tap,
            no_net_setup,
            no_dhcp,
            bssid,
        } => run_router(
            config,
            bitstream,
            wan_port,
            channel,
            channel_l1,
            &bind,
            port,
            env_fallback(token, "SWIFI_API_TOKEN"),
            &clock_source,
            skip_rfdc,
            &tap,
            no_net_setup,
            no_dhcp,
            &bssid,
        ),
        Cmd::Demo {
            bind,
            port,
            token,
            config_file,
            csi_hz,
        } => run_demo(
            &bind,
            port,
            env_fallback(token, "SWIFI_API_TOKEN"),
            config_file,
            csi_hz,
        ),
        Cmd::Ctl { url, token, action } => {
            let eff_url = if url == "http://127.0.0.1:8080" {
                std::env::var("SWIFI_URL").unwrap_or(url)
            } else {
                url
            };
            run_ctl(&eff_url, &env_fallback(token, "SWIFI_API_TOKEN"), action)
        }
        Cmd::Preflight {
            bitstream,
            hwh,
            sha256sums,
            release_dir,
        } => run_preflight(
            bitstream.as_deref(),
            hwh.as_deref(),
            sha256sums.as_deref(),
            release_dir.as_deref(),
        ),
        Cmd::Bench { scale, json } => run_bench(scale, json),
    };
    if let Err(e) = res {
        eprintln!("swifi error: {e}");
        std::process::exit(1);
    }
}

// ---------------------------------------------------------------------------
// 1. `swifi router` — Standalone RFSoC 4x2 Router (`ps_dma` + `1g`|`100g` WAN)
// ---------------------------------------------------------------------------
#[allow(clippy::too_many_arguments)]
fn run_router(
    config_path: PathBuf,
    bitstream: String,
    wan_port_arg: Option<String>,
    channel_arg: Option<String>,
    channel_l1_arg: Option<String>,
    bind: &str,
    port: u16,
    token: String,
    clock_source: &str,
    skip_rfdc: bool,
    tap_name: &str,
    no_net_setup: bool,
    no_dhcp: bool,
    bssid_str: &str,
) -> Result<(), String> {
    install_signal_handlers();

    let mut cfg = if config_path.exists() {
        RouterConfig::load_json_file(&config_path)?
    } else {
        RouterConfig::default()
    };
    if let Some(wp) = wan_port_arg {
        let norm = wp.trim().to_ascii_lowercase();
        if !WAN_PORTS.contains(&norm.as_str()) {
            return Err(format!("invalid --wan-port '{wp}' (expected '1g' or '100g')"));
        }
        cfg.network.wan_port = norm;
    }
    if let Some(ch_s) = channel_arg {
        let trimmed = ch_s.trim();
        if trimmed.eq_ignore_ascii_case("auto") {
            cfg.radios.link0.auto_channel = true;
        } else {
            let n: u8 = trimmed
                .parse()
                .map_err(|_| format!("invalid --channel '{ch_s}' (expected 'auto' or 5 GHz channel number)"))?;
            resolve_5g_channel_plan(n, cfg.radios.link0.bw_mhz)?;
            cfg.radios.link0.channel = n;
            cfg.radios.link0.auto_channel = false;
        }
    }
    if let Some(ch1_s) = channel_l1_arg {
        let trimmed = ch1_s.trim();
        if trimmed.eq_ignore_ascii_case("auto") {
            cfg.radios.link1.auto_channel = true;
        } else {
            let n: u8 = trimmed
                .parse()
                .map_err(|_| format!("invalid --channel-l1 '{ch1_s}'"))?;
            cfg.radios.link1.channel = n;
            cfg.radios.link1.auto_channel = false;
        }
    }
    cfg.radios.link1.allow_dfs = false;
    cfg.network.normalize();
    cfg.validate()?;
    let bssid = parse_mac(bssid_str)?;

    if !Path::new("/dev/mem").exists() {
        return Err("/dev/mem unavailable — run on RFSoC 4x2 hardware or use `swifi demo`".into());
    }

    let vop_l0 = cfg.radios.link0.tx_vop_ua.unwrap_or(40500);
    let vop_l1 = cfg.radios.link1.tx_vop_ua.unwrap_or(40500);
    let qmc_l0 = resolve_qmc_gain_l0(cfg.radios.link0.tx_qmc_gain, cfg.radios.link0.bw_mhz);
    let qmc_l1 = cfg.radios.link1.tx_qmc_gain.unwrap_or(1.0);
    let dsa_l0 = cfg.radios.link0.rx_dsa_db.unwrap_or(0.0);
    let dsa_l1 = cfg.radios.link1.rx_dsa_db.unwrap_or(0.0);
    let cca_l0 = cfg.radios.link0.cca_threshold.unwrap_or(swifi::abi::phy2::CCA_WORD_DEFAULT[0] as u16);
    let cca_l1 = cfg.radios.link1.cca_threshold.unwrap_or(swifi::abi::phy2::CCA_WORD_DEFAULT[1] as u16);
    let sifs_l0 = cfg.radios.link0.sifs_us.unwrap_or(0.0);
    let sifs_l1 = cfg.radios.link1.sifs_us.unwrap_or(sifs_l0);
    let tdd_switch = cfg.radios.link0.tdd_switch.unwrap_or(true);
    let link1 = cfg.radios.link1_plan()?;
    let dsss_rx_en = link1.band == RadioBand::Ghz2 && cfg.radios.link1.dsss_1m_rx_enabled.unwrap_or(true);
    let mlo_policy = MloPolicy::parse(&cfg.mlo.mlo_mode).unwrap_or(MloPolicy::Steer);

    // Best-effort real-time priority (graceful fallback on PYNQ cgroup v2 `EPERM` — zero 214/SETSCHEDULER crash!)
    #[cfg(target_os = "linux")]
    {
        let mut param: libc::sched_param = unsafe { std::mem::zeroed() };
        param.sched_priority = 20;
        let rc = unsafe { libc::sched_setscheduler(0, libc::SCHED_RR, &param) };
        if rc != 0 {
            eprintln!("[swifi] note: SCHED_RR unavailable (cgroup/EPERM); continuing with normal scheduler");
        }
    }

    // The radio runs only with the facts of the bitstream it is started with (`hw::bitstream`).
    if bitstream.is_empty() {
        return Err("the radio needs --bitstream: its address map (.hwh) and operating set (.opset.toml) are read beside it".into());
    }
    let facts = swifi::hw::bitstream::BitstreamFacts::load(Path::new(&bitstream))?;
    if cfg.radios.link1.enabled {
        facts.operating_set.require_link1_width(link1.bw_mhz)?;
    }
    let rev2_blocks = facts.has_block(swifi::abi::phy2::BASE_PHY_STATUS2_GPIO as usize) && facts.has_block(swifi::abi::phy2::BASE_RX_CFG_GPIO as usize);
    eprintln!("[swifi] bitstream sha256 {}: {} operating-set rows (radio {}); revision-2 blocks in its address map: {rev2_blocks}", facts.sha256, facts.operating_set.rows.len(), facts.operating_set.radio_tip);
    let rfdc_diag = if !skip_rfdc {
        let rfdc = RfdcController::new(bitstream.clone());
        // Always calibrate both RFDC tiles at boot so runtime-enabling Link 1 later
        // already has its configured NCO, DAC VOP (40.5 mA), QMC gain, and ADC DSA;
        // PL TX/RX gating still honors `cfg.radios.link1.enabled` below.
        rfdc.boot_rfdc(
            cfg.radios.link0.channel,
            cfg.radios.link0.bw_mhz,
            link1,
            true,
            clock_source,
            vop_l0,
            vop_l1,
            qmc_l0,
            qmc_l1,
            dsa_l0,
            dsa_l1,
        )?
    } else {
        check_pl_ready()?;
        RfdcDiag {
            dac0_mix_mode: true,
            dac0_nz: 2,
            vop_l0: Some(vop_l0),
            vop_l1: Some(vop_l1),
            qmc_l0: Some(qmc_l0),
            qmc_l1: Some(qmc_l1),
            dsa_l0: Some(dsa_l0),
            dsa_l1: Some(dsa_l1),
            primary_ch: cfg.radios.link0.channel,
            center_ch: cfg.radios.link0.channel,
            bw_mhz: cfg.radios.link0.bw_mhz,
        }
    };

    let mut ctrl = PlControlBank::open(
        bssid,
        cfg.radios.link0.enabled,
        cfg.radios.link1.enabled,
        mlo_policy.to_hw_code(),
        false, // npca_en = false by default until verified OTA
        cca_l0,
        cca_l1,
        sifs_l0,
        tdd_switch,
        cfg.mlo.csma_en,
        cfg.mlo.csma_cw_exp,
        cfg.mlo.csi_en,
        cfg.mlo.hw_dedup,
        cfg.mlo.obss_pd_en,
        cfg.mlo.tx_pwr_backoff_db,
        cfg.mlo.ll_preempt,
        dsss_rx_en,
        cfg.mlo.bss_color,
        clock_source.to_string(),
        bitstream.clone(),
        rev2_blocks,
        rfdc_diag,
    )?;
    if ctrl.phy_abi_rev != facts.operating_set.abi_rev {
        return Err(format!("the operating set is for ABI revision {}, the radio reports {}", facts.operating_set.abi_rev, ctrl.phy_abi_rev));
    }
    if cfg.mlo.diag_keep_abort {
        eprintln!("[swifi] diagnostic mlo.diag_keep_abort: refused headers and failed payloads reach the processor");
        ctrl.update_ctrl(&swifi::hw::HwCtrlPatch { keep_abort: Some(true), ..Default::default() });
    }
    let init_sifs_trim = try_encode_sifs_l1_trim(sifs_l0, sifs_l1)?;
    if init_sifs_trim != 0 {
        ctrl.update_ctrl(&swifi::hw::HwCtrlPatch {
            sifs_l1_trim_half_us: Some(init_sifs_trim),
            ..Default::default()
        });
    }

    // Always instantiate the 100GbE QSFP28 `wan100g` bridge so the user can live-switch 1g <-> 100g;
    // fail loudly if `wan_port == "100g"` is active and the 100GbE DMA bridge fails to open!
    let wan_100g_opt = if cfg.network.wan_100g_iface.is_empty() {
        None
    } else {
        Some(cfg.network.wan_100g_iface.as_str())
    };
    let require_wan_bridge = cfg.network.wan_port == "100g";
    let mut hal: Box<dyn RadioHal> = Box::new(StandaloneDmaHal::open(
        ctrl,
        wan_100g_opt,
        require_wan_bridge,
    )?);

    // Pass true hardware crypto capability (`hal.has_hw_crypto()`) & auto-detect `v11` capabilities!
    let mut ap = Wifi8AccessPoint::from_config(&cfg, bssid, hal.has_hw_crypto())?;
    ap.op_set = Some(facts.operating_set);
    ap.sync_hw_capabilities(&*hal);
    ap.sync_rx_carrier_cfg(&mut *hal);
    ap.init_hw_crypto(&mut *hal);
    if ap.fastpath.active() {
        ap.fastpath.reset_all(&mut *hal);
    }
    let tap = if !no_net_setup {
        let t = TapDevice::open(tap_name)
            .map_err(|e| format!("failed to open LAN TAP '{tap_name}': {e}"))?;
        ap.log("INFO", "network", format!("LAN TAP interface {tap_name} opened"));
        let notes = configure_router_network(
            tap_name,
            &cfg.network.lan_ip,
            cfg.network.active_wan_iface(),
            wan_100g_opt,
            &cfg.network.wan_mode,
            &cfg.network.wan_ip,
            &cfg.network.wan_gateway,
        )?;
        for n in notes {
            ap.log("INFO", "network", n);
        }
        Some(t)
    } else {
        match TapDevice::open(tap_name) {
            Ok(t) => {
                ap.log("INFO", "network", format!("LAN TAP interface {tap_name} opened (--no-net-setup)"));
                Some(t)
            }
            Err(e) => {
                ap.log("WARN", "network", format!("TAP {tap_name} unavailable ({e}); running RF-only"));
                None
            }
        }
    };

    // Start built-in pure-Rust RFC 2131 DHCPv4 server on `tap0` (zero `dnsmasq` / `dhcpd` needed!)
    let dhcp_server = if !no_dhcp && tap.is_some() {
        match DhcpPoolConfig::from_router_network(
            &cfg.network.lan_ip,
            &cfg.network.dhcp_range,
            &cfg.network.dns_servers,
        )
        .and_then(|pool| DhcpServerHandle::start(tap_name, pool))
        {
            Ok(srv) => {
                ap.log(
                    "INFO",
                    "dhcp",
                    format!(
                        "Built-in DHCPv4 server active on {tap_name} (pool={}, gw={})",
                        cfg.network.dhcp_range, cfg.network.lan_ip
                    ),
                );
                Some(srv)
            }
            Err(e) => {
                ap.log("WARN", "dhcp", format!("Built-in DHCPv4 server not started: {e}"));
                None
            }
        }
    } else {
        None
    };

    ap.start_async_isac_worker()?;
    let dhcp_state_arc = dhcp_server.as_ref().map(|d| Arc::clone(&d.state));
    let state = Arc::new(Mutex::new(RouterState::new(
        ap,
        hal,
        config_path,
        tap_name.to_string(),
        dhcp_state_arc,
        None,
    )));

    // Boot-time passive Auto Channel Selection (ACS) sweep on bands with `auto_channel: true`
    // (skipped cleanly when `--skip-rfdc` is passed, preserving Ch 36 / Ch 6 fallback).
    let want_boot_5g = cfg.radios.link0.enabled && cfg.radios.link0.auto_channel;
    let want_boot_2g = link1.band == RadioBand::Ghz2 && cfg.radios.link1.enabled && cfg.radios.link1.auto_channel;
    if !skip_rfdc && !bitstream.is_empty() && (want_boot_5g || want_boot_2g) {
        let boot_band = match (want_boot_5g, want_boot_2g) {
            (true, true) => "both",
            (true, false) => "5g",
            _ => "2g",
        };
        eprintln!("[swifi] running boot-time passive ACS sweep (band={boot_band}, dfs={})...", cfg.radios.link0.allow_dfs);
        match run_acs_scan_on_state(Arc::clone(&state), boot_band, true, "boot", false, None) {
            Ok(rep) => {
                let l0_ch = rep.link0.as_ref().map(|b| b.selected_channel).unwrap_or(cfg.radios.link0.channel);
                let l1_ch = rep.link1.as_ref().map(|b| b.selected_channel).unwrap_or(cfg.radios.link1.channel);
                eprintln!(
                    "[swifi] boot ACS complete ({} ms): 5 GHz Ch {l0_ch} · Link 1 Ch {l1_ch} · BSS Color {}",
                    rep.duration_ms, rep.bss_color_after
                );
            }
            Err(e) => {
                eprintln!("[swifi] warn: boot ACS skipped ({e}); using fallback Ch {} / Ch {}", cfg.radios.link0.channel, cfg.radios.link1.channel);
            }
        }
    } else if skip_rfdc && (want_boot_5g || want_boot_2g) {
        if let Ok(mut g) = state.lock() {
            g.ap.log(
                "INFO",
                "acs",
                format!(
                    "Boot ACS skipped (--skip-rfdc); using Ch {} / Ch {}",
                    cfg.radios.link0.channel, cfg.radios.link1.channel
                ),
            );
        }
    }

    // Enable live IEEE 802.11 §11.8.8 CSA countdowns now that the beacon pump is starting
    state.lock().unwrap().ap.beacon_loop_active = true;

    let addr = format!("{bind}:{port}");
    let srv = start_http_server(Arc::clone(&state), &addr, token, true)?;
    eprintln!(
        "[swifi] router v{} active (WAN port: {} -> {}) — Dashboard at http://{}",
        env!("CARGO_PKG_VERSION"),
        cfg.network.wan_port.to_uppercase(),
        cfg.network.active_wan_iface(),
        srv.local_addr
    );

    let tap = tap.map(TapWorkers::start);
    let mut scratch = Vec::with_capacity(65536);
    let mut next_bcn_l0 = Instant::now();
    let mut next_bcn_l1 = Instant::now() + Duration::from_millis(51);
    let mut idle_spins: u32 = 0;

    while !STOP_FLAG.load(Ordering::Relaxed) {
        let mut activity = false;
        let (ready_csa, direct) = {
            let mut g = state.lock().unwrap();
            let RouterState { ap, hal, .. } = &mut *g;

            // Decide before processing ACKs so the final ACK can hand a drained
            // sequence space to PL this turn, before a new TAP batch refills it.
            let tap_ready = ap.tap_batch_ready(&**hal);
            // 1. Drain up to 64 RF RX events (802.11 MPDUs + ETH_DIR_CSI=3 frames)
            for _ in 0..64 {
                match hal.poll_rx_reuse(&mut scratch) {
                    Some(RxEvent::Frame {
                        psdu,
                        status,
                        mlo_meta,
                        word1,
                    }) => {
                        activity = true;
                        ap.handle_rx_mpdu(&mut **hal, &psdu, status, mlo_meta, word1, |eth| {
                            if let Some(ref t) = tap {
                                t.enqueue(eth);
                            }
                        });
                        scratch = psdu;
                    }
                    Some(RxEvent::Csi(csi)) => {
                        activity = true;
                        ap.on_csi_frame(csi);
                    }
                    Some(RxEvent::FastpathStat(stat)) => {
                        activity = true;
                        ap.on_fastpath_stat(&mut **hal, stat);
                    }
                    None => break,
                }
            }
            ap.poll_rx_reorder(|eth| {
                if let Some(ref t) = tap {
                    t.enqueue(eth);
                }
            });
            // 2. Pause TX beacons & DL data while a passive ACS scan is actively dwelling
            if !ap.acs.scanning {
                if let Some(t) = tap.as_ref().filter(|_| tap_ready) {
                    activity |= t.drain(|frame| ap.handle_tap_eth_enq(&mut **hal, frame, None));
                }

                // 3. Staggered Dual-Band STR Beacons (TU-aligned; injects CSA IEs when switching live)
                let now = Instant::now();
                let bcn_dur = Duration::from_secs_f64(
                    (beacon_interval_tu_to_ms(beacon_interval_ms_to_tu(ap.beacon_interval_ms)) / 1000.0).max(0.02),
                );
                if now >= next_bcn_l0 {
                    if ap.link_enabled[0] {
                        ap.send_beacon(&mut **hal, 0);
                    }
                    next_bcn_l0 = now + bcn_dur;
                    activity = true;
                }
                if now >= next_bcn_l1 {
                    if ap.link_enabled[1] {
                        ap.send_beacon(&mut **hal, 1);
                    }
                    next_bcn_l1 = now + bcn_dur;
                    activity = true;
                }

                // 4. Flush BlockAck TX windows, ARQ, EAPOL, ADDBA, and ISAC Active Sounding
                ap.drain_tx_q(&mut **hal, None);
            }

            (ap.take_ready_csa_hops(), ap.fastpath_learns())
        };
        if let Some(m) = swifi::net::sync_conntrack_tcp_liberal(direct) {
            state.lock().unwrap().ap.log("INFO", "network", m);
        }

        // 5. Execute completed 5-beacon CSA RFDC channel hops outside `state.lock()`
        if ready_csa.0.is_some() || ready_csa.1.is_some() {
            dispatch_ready_csa_hops(&state, ready_csa.0, ready_csa.1);
        }

        if activity {
            idle_spins = 0;
        } else if idle_spins < 100 {
            // !HEURISTIC!: Brief adaptive spin absorbs sub-100 us inter-burst BA/TAP gaps
            // without incurring kernel timer wake latency; sleeps cleanly once genuinely idle.
            idle_spins += 1;
            std::hint::spin_loop();
        } else {
            thread::sleep(Duration::from_micros(25));
        }
    }

    eprintln!("[swifi] shutting down cleanly (preserving PL clock/bridge state)...");
    if let Some(t) = tap { t.stop(); }
    if let Some(m) = swifi::net::sync_conntrack_tcp_liberal(false) {
        eprintln!("[swifi] {m}");
    }
    if let Some(d) = dhcp_server {
        d.stop();
    }
    srv.stop();
    Ok(())
}

// ---------------------------------------------------------------------------
// 2. `swifi demo` — Offline Commercial Router + Live Multipath ISAC/CSI Simulator
// ---------------------------------------------------------------------------
fn run_demo(
    bind: &str,
    port: u16,
    token: String,
    config_file: PathBuf,
    csi_hz: u32,
) -> Result<(), String> {
    install_signal_handlers();
    let state = Arc::new(Mutex::new(build_demo_state(config_file)));
    state.lock().unwrap().ap.start_async_isac_worker()?;
    let addr = format!("{bind}:{port}");
    let srv = start_http_server(Arc::clone(&state), &addr, token, true)?;
    eprintln!(
        "[swifi] demo router + synthetic multipath ISAC/CSI running at http://{}",
        srv.local_addr
    );

    let hz = csi_hz.clamp(1, 50);
    let interval = Duration::from_micros(1_000_000 / u64::from(hz));
    let mut seq = 0u64;
    while !STOP_FLAG.load(Ordering::Relaxed) {
        let t = wall_time_secs();
        {
            let mut g = state.lock().unwrap();
            let csi0 = synthesize_demo_csi_frame(0, (seq & 0xFFFF) as u16, t, None);
            g.ap.on_csi_frame(csi0);
            if seq % 2 == 0 {
                let csi1 = synthesize_demo_csi_frame(1, (seq & 0xFFFF) as u16, t, None);
                g.ap.on_csi_frame(csi1);
            }
            let burst_l0 = 42_000 + ((seq * 131) % 18_500);
            let burst_l1 = 9_400 + ((seq * 73) % 4_100);
            g.ap.stats.tx_bytes_l0 += burst_l0;
            g.ap.stats.rx_bytes_l0 += burst_l0 / 3;
            g.ap.stats.tx_packets_l0 += 18;
            g.ap.stats.rx_packets_l0 += 9;
            g.ap.stats.tx_bytes_l1 += burst_l1;
            g.ap.stats.rx_bytes_l1 += burst_l1 / 2;
            g.ap.stats.tx_packets_l1 += 6;
            g.ap.stats.rx_packets_l1 += 4;
            g.ap.stats.tx_data += 24;
            g.ap.stats.ba_acked_mpdus += 23;
            g.ap.stats.ldpc_pass += 14;
            seq = seq.wrapping_add(1);
        }
        thread::sleep(interval);
    }

    srv.stop();
    Ok(())
}

// ---------------------------------------------------------------------------
// 3. `swifi ctl` — Scriptable CLI Client for `/api/v1/*`
// ---------------------------------------------------------------------------
fn run_ctl(url: &str, token: &str, action: CtlCmd) -> Result<(), String> {
    let client = HttpJsonClient::new(url.to_string(), token.to_string());
    let resp = match action {
        CtlCmd::Status => client.request_json("GET", "/api/v1/status", None)?,
        CtlCmd::Stations => client.request_json("GET", "/api/v1/stations", None)?,
        CtlCmd::Leases => client.request_json("GET", "/api/v1/network/leases", None)?,
        CtlCmd::Config => client.request_json("GET", "/api/v1/config", None)?,
        CtlCmd::SetConfig { json } => {
            let v: serde_json::Value =
                serde_json::from_str(&json).map_err(|e| format!("invalid JSON: {e}"))?;
            client.request_json("PATCH", "/api/v1/config", Some(&v))?
        }
        CtlCmd::SaveConfig => {
            client.request_json("POST", "/api/v1/config/save", Some(&serde_json::json!({})))?
        }
        CtlCmd::Kick { mac, reason } => client.request_json(
            "POST",
            &format!("/api/v1/stations/{mac}/kick"),
            Some(&serde_json::json!({"reason": reason})),
        )?,
        CtlCmd::Acs => client.request_json("GET", "/api/v1/acs", None)?,
        CtlCmd::AcsScan { band, no_apply } => client.request_json(
            "POST",
            "/api/v1/acs/scan",
            Some(&serde_json::json!({"band": band, "apply": !no_apply})),
        )?,
        CtlCmd::Isac => client.request_json("GET", "/api/v1/isac/state", None)?,
        CtlCmd::Csi { link } => {
            let path = match link {
                Some(l) => format!("/api/v1/research/csi/latest?link={l}"),
                None => "/api/v1/research/csi/latest".to_string(),
            };
            client.request_json("GET", &path, None)?
        }
        CtlCmd::PhyStats => client.request_json("GET", "/api/v1/research/phy_stats", None)?,
        CtlCmd::Mmio => client.request_json("GET", "/api/v1/hardware/mmio", None)?,
        CtlCmd::Reset { target } => client.request_json(
            "POST",
            "/api/v1/hardware/reset",
            Some(&serde_json::json!({"target": target})),
        )?,
        CtlCmd::Inject { json } => {
            let v: serde_json::Value =
                serde_json::from_str(&json).map_err(|e| format!("invalid JSON: {e}"))?;
            client.request_json("POST", "/api/v1/research/inject", Some(&v))?
        }
        CtlCmd::Logs { limit } => {
            client.request_json("GET", &format!("/api/v1/logs?limit={limit}"), None)?
        }
        CtlCmd::Raw { method, path, body } => {
            let val = match body {
                Some(b) => Some(
                    serde_json::from_str::<serde_json::Value>(&b)
                        .map_err(|e| format!("invalid JSON body: {e}"))?,
                ),
                None => None,
            };
            client.request_json(&method.to_uppercase(), &path, val.as_ref())?
        }
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&resp).unwrap_or_else(|_| resp.to_string())
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// 4. `swifi preflight` — Bitstream SHA-256, HWH MMIO, & Linux Readiness Checker
// ---------------------------------------------------------------------------
fn hex_digest(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn verify_hwh_mmio_slaves(hwh_xml: &str) -> Result<usize, String> {
    let mut missing = Vec::new();
    for &(name, base) in &MMIO_SLAVES {
        let base_hex = format!("BASEVALUE=\"0x{base:08X}\"");
        let base_hex_lc = format!("BASEVALUE=\"0x{base:08x}\"");
        let inst_tag = format!("INSTANCE=\"{name}\"");
        let found = hwh_xml.lines().any(|line| {
            line.contains("MEMRANGE")
                && (line.contains(&base_hex) || line.contains(&base_hex_lc))
                && line.contains(&inst_tag)
        });
        if !found {
            missing.push(format!("{name}@0x{base:08X}"));
        }
    }
    if missing.is_empty() {
        Ok(MMIO_SLAVES.len())
    } else {
        Err(format!(
            "missing {}/{} required v7 MMIO slaves in HWH: {}",
            missing.len(),
            MMIO_SLAVES.len(),
            missing.join(", ")
        ))
    }
}

fn verify_sha256sums_file(sums_path: &Path) -> Result<usize, String> {
    let raw = fs::read_to_string(sums_path)
        .map_err(|e| format!("read {}: {e}", sums_path.display()))?;
    let base_dir = sums_path.parent().unwrap_or_else(|| Path::new("."));
    let mut checked = 0usize;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(expected) = parts.next() else { continue };
        let Some(fname) = parts.next() else { continue };
        let fpath = base_dir.join(fname.trim_start_matches('*'));
        let bytes = fs::read(&fpath).map_err(|e| format!("missing {fname}: {e}"))?;
        let got = hex_digest(&sha256(&bytes));
        if !got.eq_ignore_ascii_case(expected) {
            return Err(format!("sha256 mismatch for {fname}: got {got}, expected {expected}"));
        }
        println!("  [OK] sha256 {fname} ({} bytes)", bytes.len());
        checked += 1;
    }
    Ok(checked)
}

fn run_preflight(
    bitstream: Option<&Path>,
    hwh: Option<&Path>,
    sha256sums: Option<&Path>,
    release_dir: Option<&Path>,
) -> Result<(), String> {
    let mut ok = true;
    println!("=== swifi {} preflight check ===", env!("CARGO_PKG_VERSION"));

    for (label, path) in [
        ("/dev/mem", "/dev/mem"),
        ("/dev/net/tun", "/dev/net/tun"),
        ("ZOCL CMA", "/dev/dri/renderD128"),
        ("fpga_manager0", "/sys/class/fpga_manager/fpga0"),
    ] {
        let present = Path::new(path).exists();
        println!(
            "  [{}] device {label} ({path})",
            if present { "OK" } else { "INFO" }
        );
    }

    let ip_found = Command::new("which")
        .arg("ip")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    println!("  [{}] tool ip", if ip_found { "OK" } else { "WARN" });

    // Probe actual kernel netfilter compatibility (`nft` -> `iptables` -> `iptables-legacy` -> `/usr/sbin/iptables-legacy`)
    match swifi::net::probe_nat_backends() {
        Ok(backend) => {
            println!("  [OK] kernel NAT backend {backend} (verified against running kernel)");
        }
        Err(fail) => {
            let is_root = unsafe { libc::geteuid() == 0 };
            if !is_root && fail.permission_denied {
                println!(
                    "  [INFO] kernel NAT probe requires root ({}); re-run with sudo on RFSoC 4x2 to verify netfilter tables",
                    fail.summary()
                );
            } else {
                println!(
                    "  [WARN] no kernel-compatible NAT backend ({}); run `sudo apt-get install -y iptables` (swifi auto-selects iptables-legacy on PYNQ kernels without CONFIG_NF_TABLES)",
                    fail.summary()
                );
            }
        }
    }
    let dhcp_conflicts = swifi::net::dhcp::detect_dhcp_port67_conflicts();
    if dhcp_conflicts.is_empty() {
        println!("  [OK] built-in pure-Rust DHCPv4 server (UDP :67 free, zero dnsmasq dependency)");
    } else {
        println!(
            "  [WARN] UDP :67 already bound ({}); built-in DHCPv4 will fail with EADDRINUSE — disable conflicting service: `sudo systemctl disable --now isc-dhcp-server`",
            dhcp_conflicts.join(", ")
        );
    }

    if let Some(bit_path) = bitstream {
        match fs::read(bit_path) {
            Ok(bytes) => {
                let has_sync = bytes.windows(4).take(4096).any(|w| w == [0xAA, 0x99, 0x55, 0x66]);
                let digest = hex_digest(&sha256(&bytes));
                if bytes.len() > 1_000_000 && has_sync {
                    println!(
                        "  [OK] bitstream {} ({} bytes, sync=0xAA995566, sha256={digest})",
                        bit_path.display(),
                        bytes.len()
                    );
                } else {
                    println!(
                        "  [FAIL] bitstream {} invalid (size={}, sync={has_sync})",
                        bit_path.display(),
                        bytes.len()
                    );
                    ok = false;
                }
            }
            Err(e) => {
                println!("  [FAIL] bitstream {}: {e}", bit_path.display());
                ok = false;
            }
        }
    }

    if let Some(hwh_path) = hwh {
        match fs::read_to_string(hwh_path) {
            Ok(xml) => {
                let digest = hex_digest(&sha256(xml.as_bytes()));
                match verify_hwh_mmio_slaves(&xml) {
                    Ok(n) => println!(
                        "  [OK] hwh {} ({n} AXI-Lite MMIO slaves verified incl. ps_dma & wan_dma, sha256={digest})",
                        hwh_path.display()
                    ),
                    Err(e) => {
                        println!("  [FAIL] hwh {}: {e}", hwh_path.display());
                        ok = false;
                    }
                }
            }
            Err(e) => {
                println!("  [FAIL] hwh {}: {e}", hwh_path.display());
                ok = false;
            }
        }
    }

    if let Some(sums_path) = sha256sums {
        match verify_sha256sums_file(sums_path) {
            Ok(n) => println!("  [OK] verified {n} entries in {}", sums_path.display()),
            Err(e) => {
                println!("  [FAIL] {}: {e}", sums_path.display());
                ok = false;
            }
        }
    }

    if let Some(dir) = release_dir {
        let sums = dir.join("SHA256SUMS.txt");
        if sums.exists() {
            match verify_sha256sums_file(&sums) {
                Ok(n) => println!("  [OK] verified {n} entries in {}", sums.display()),
                Err(e) => {
                    println!("  [FAIL] {}: {e}", sums.display());
                    ok = false;
                }
            }
        } else {
            println!("  [FAIL] SHA256SUMS.txt not found in {}", dir.display());
            ok = false;
        }
    }

    if ok {
        println!("preflight: PASS");
        Ok(())
    } else {
        Err("preflight check failed".into())
    }
}

// ---------------------------------------------------------------------------
// 5. `swifi bench` — High-Precision Pure-Rust Data-Plane & ISAC Benchmark
// ---------------------------------------------------------------------------
fn run_bench(scale: f64, as_json: bool) -> Result<(), String> {
    let sc = scale.clamp(0.05, 10.0);

    // 1. IEEE 802.11 CRC-32 FCS (1500 B frame)
    let frame_1500: Vec<u8> = (0..1500).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
    let crc_iters = ((100_000.0 * sc) as usize).max(1_000);
    let t0 = Instant::now();
    let mut crc_acc = 0u32;
    for _ in 0..crc_iters {
        crc_acc ^= crc32_ieee(black_box(&frame_1500));
    }
    black_box(crc_acc);
    let crc_s = t0.elapsed().as_secs_f64();
    let crc_mbps = (crc_iters as f64 * 1500.0 * 8.0) / (crc_s * 1e6);
    let crc_us = (crc_s * 1e6) / (crc_iters as f64);

    // 2. 8 KB A-MPDU Pack + Unwrap (5 x 1500 B = 7500 B payload)
    let mpdus: Vec<Vec<u8>> = (0..5)
        .map(|k| {
            let mut v = frame_1500.clone();
            v[0] = 0x88;
            v[1] = 0x02;
            v[22] = (k << 4) as u8;
            v
        })
        .collect();
    let ampdu_iters = ((20_000.0 * sc) as usize).max(500);
    let t0 = Instant::now();
    let mut sub_acc = 0usize;
    for _ in 0..ampdu_iters {
        let packed = build_ampdu_psdu(black_box(&mpdus), true, MAX_PL_PSDU_BYTES).unwrap();
        let (unwrapped, bad) = unwrap_ampdu_psdu(black_box(&packed));
        sub_acc += unwrapped.len() + bad;
    }
    black_box(sub_acc);
    let ampdu_s = t0.elapsed().as_secs_f64();
    let ampdu_mbps = (ampdu_iters as f64 * 7500.0 * 8.0) / (ampdu_s * 1e6);
    let ampdu_us = (ampdu_s * 1e6) / (ampdu_iters as f64);

    // 3. Accelerated AES-128-CCMP Encrypt + Decrypt (1500 B QoS MPDU, cached key schedule)
    let aes128 = AesKey::new(&[0x42u8; 16]);
    let mut qos_mpdu = vec![0u8; 1500];
    qos_mpdu[0] = 0x88;
    qos_mpdu[1] = 0x02;
    qos_mpdu[4..10].copy_from_slice(&[0x94, 0x8b, 0xc1, 0x42, 0x10, 0x00]);
    qos_mpdu[10..16].copy_from_slice(&[0x02, 0x53, 0x44, 0x58, 0x01, 0x08]);
    qos_mpdu[16..22].copy_from_slice(&[0x02, 0x53, 0x44, 0x58, 0x01, 0x08]);
    let ccmp_iters = ((2_000.0 * sc) as usize).max(100);
    let t0 = Instant::now();
    let mut ccmp_acc = 0usize;
    for i in 0..ccmp_iters {
        let ct = ccmp128_encrypt_with_key(&aes128, black_box(&qos_mpdu), (i as u64) + 1, 0, None).unwrap();
        let (pt, _, _) = ccmp128_decrypt_with_key(&aes128, black_box(&ct), None).unwrap();
        ccmp_acc += pt.len();
    }
    black_box(ccmp_acc);
    let ccmp_s = t0.elapsed().as_secs_f64();
    let ccmp_mbps = (ccmp_iters as f64 * 1500.0 * 8.0 * 2.0) / (ccmp_s * 1e6);
    let ccmp_us = (ccmp_s * 1e6) / (ccmp_iters as f64 * 2.0);

    // 4. Accelerated AES-256-GCMP Encrypt + Decrypt (1500 B QoS MPDU, cached key schedule)
    let aes256 = AesKey::new(&[0x99u8; 32]);
    let gcmp_iters = ((1_500.0 * sc) as usize).max(100);
    let t0 = Instant::now();
    let mut gcmp_acc = 0usize;
    for i in 0..gcmp_iters {
        let ct = gcmp256_encrypt_with_key(&aes256, black_box(&qos_mpdu), (i as u64) + 1, 0, None).unwrap();
        let (pt, _, _) = gcmp256_decrypt_with_key(&aes256, black_box(&ct), None).unwrap();
        gcmp_acc += pt.len();
    }
    black_box(gcmp_acc);
    let gcmp_s = t0.elapsed().as_secs_f64();
    let gcmp_mbps = (gcmp_iters as f64 * 1500.0 * 8.0 * 2.0) / (gcmp_s * 1e6);
    let gcmp_us = (gcmp_s * 1e6) / (gcmp_iters as f64 * 2.0);

    // 5. ISAC CSI Phase Sanitization + 512-pt CIR IFFT (256 tones)
    let demo_csi = synthesize_demo_csi_frame(0, 1, 1.0, None);
    let h_vec: Vec<C64> = demo_csi
        .re
        .iter()
        .zip(demo_csi.im.iter())
        .map(|(&re, &im)| C64::new(re as f64, im as f64))
        .collect();
    let cir_iters = ((2_000.0 * sc) as usize).max(100);
    let t0 = Instant::now();
    let mut cir_acc = 0.0f64;
    for _ in 0..cir_iters {
        let (san, _, _) = sanitize_csi_phase(black_box(&h_vec));
        let cir = compute_cir_profile(black_box(&san), 312_500.0, 128);
        cir_acc += cir.peak_range_m;
    }
    black_box(cir_acc);
    let cir_s = t0.elapsed().as_secs_f64();
    let cir_fps = cir_iters as f64 / cir_s;
    let cir_us = (cir_s * 1e6) / (cir_iters as f64);

    // 6. ISAC 64-frame Micro-Doppler FFT (256 tones)
    let doppler_frames: Vec<(u64, Vec<C64>)> = (0..64)
        .map(|k| {
            let f = synthesize_demo_csi_frame(0, k as u16, k as f64 * 0.02, Some((k as u64) * 5_000_000));
            let hv: Vec<C64> = f
                .re
                .iter()
                .zip(f.im.iter())
                .map(|(&re, &im)| C64::new(re as f64, im as f64))
                .collect();
            ((k as u64) * 20_000_000, hv)
        })
        .collect();
    let dop_iters = ((200.0 * sc) as usize).max(10);
    let t0 = Instant::now();
    let mut dop_acc = 0.0f64;
    for _ in 0..dop_iters {
        let d = compute_doppler_spectrum(black_box(&doppler_frames), 5.18e9);
        dop_acc += d.dominant_mps;
    }
    black_box(dop_acc);
    let dop_s = t0.elapsed().as_secs_f64();
    let dop_fps = dop_iters as f64 / dop_s;
    let dop_us = (dop_s * 1e6) / (dop_iters as f64);

    // 7. WPA3-SAE NIST P-256 H2E Full AP <-> STA Handshake
    let mac_ap = [0x02, 0x53, 0x44, 0x58, 0x01, 0x08];
    let mac_sta = [0x94, 0x8b, 0xc1, 0x42, 0x10, 0x00];
    let sae_iters = ((10.0 * sc) as usize).max(2);
    let t0 = Instant::now();
    let mut sae_ok = 0usize;
    for _ in 0..sae_iters {
        let mut ap_s = SaeSession::new_h2e(19, b"Siderix-WiFi8-MLO", "SiderixWiFi8!", &mac_ap, &mac_sta)?;
        let mut sta_s = SaeSession::new_h2e(19, b"Siderix-WiFi8-MLO", "SiderixWiFi8!", &mac_sta, &mac_ap)?;
        let c_ap = ap_s.make_commit();
        let c_sta = sta_s.make_commit();
        ap_s.process_peer_commit(&c_sta)?;
        sta_s.process_peer_commit(&c_ap)?;
        let f_ap = ap_s.make_confirm();
        let f_sta = sta_s.make_confirm();
        if ap_s.verify_peer_confirm(&f_sta) && sta_s.verify_peer_confirm(&f_ap) {
            sae_ok += 1;
        }
    }
    black_box(sae_ok);
    let sae_ms = (t0.elapsed().as_secs_f64() * 1e3) / (sae_iters as f64);

    if as_json {
        let out = serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "build": env!("SWIFI_BUILD"),
            "arch": std::env::consts::ARCH,
            "aes_backend": aes_accel_backend_name(),
            "crc32_1500b": {"mbps": crc_mbps, "us_per_op": crc_us},
            "ampdu_7500b_pack_unwrap": {"mbps": ampdu_mbps, "us_per_op": ampdu_us},
            "aes128_ccmp_1500b": {"mbps": ccmp_mbps, "us_per_dir": ccmp_us},
            "aes256_gcmp_1500b": {"mbps": gcmp_mbps, "us_per_dir": gcmp_us},
            "isac_cir_512pt_256t": {"fps": cir_fps, "us_per_frame": cir_us},
            "isac_doppler_64f_256t": {"fps": dop_fps, "us_per_window": dop_us},
            "wpa3_sae_p256_h2e_handshake": {"ms_per_exchange": sae_ms, "verified": sae_ok == sae_iters},
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else {
        println!(
            "swifi {} benchmark (arch={}, aes={})",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::ARCH,
            aes_accel_backend_name()
        );
        println!("--------------------------------------------------------------------");
        println!("{:<34} {:>14} {:>16}", "Workload", "Throughput", "Latency");
        println!("--------------------------------------------------------------------");
        println!("{:<34} {:>10.1} Mbps {:>12.2} us/op", "IEEE 802.11 CRC-32 FCS (1500 B)", crc_mbps, crc_us);
        println!("{:<34} {:>10.1} Mbps {:>12.2} us/op", "8 KB A-MPDU Pack+Unwrap (5x1500 B)", ampdu_mbps, ampdu_us);
        println!("{:<34} {:>10.1} Mbps {:>12.2} us/dir", "Pure-Rust AES-128-CCMP (1500 B)", ccmp_mbps, ccmp_us);
        println!("{:<34} {:>10.1} Mbps {:>12.2} us/dir", "Pure-Rust AES-256-GCMP (1500 B)", gcmp_mbps, gcmp_us);
        println!("{:<34} {:>10.1} FPS  {:>12.2} us/frm", "ISAC Sanitize + 512-pt CIR (256t)", cir_fps, cir_us);
        println!("{:<34} {:>10.1} FPS  {:>12.2} us/win", "ISAC 64-frame Micro-Doppler (256t)", dop_fps, dop_us);
        println!("{:<34} {:>10.1} /s   {:>12.2} ms/hs", "WPA3-SAE P-256 H2E (AP<->STA)", 1000.0 / sae_ms.max(0.001), sae_ms);
        println!("--------------------------------------------------------------------");
    }
    Ok(())
}
