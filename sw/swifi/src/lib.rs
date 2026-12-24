// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! SWiFi (`swifi`) Unified Library.
//!
//! Single-source pure-Rust implementation of the Siderix Dual-Band STR MLO Wi-Fi 8
//! (`IEEE 802.11be` / `P802.11bn` / `802.11bf` ISAC) hardware ABI, coherent RFSoC 4x2
//! `ps_dma`/`wan_dma` HAL, Dual-Band AP MLD, pure-Rust WPA2/WPA3-SAE security engine,
//! built-in RFC 2131 DHCPv4 server, real-time ISAC/CSI DSP engine, and gzip-accelerated
//! commercial HTTP/SSE Router Console.

pub mod abi;
pub mod api;
pub mod config;
pub mod hw;
pub mod isac;
pub mod mac;
pub mod net;
pub mod phy_abi;
