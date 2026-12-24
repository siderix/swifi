// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
/// IEEE 802.11 HT Capability Information field advertised by the AP.
/// HT Capabilities (EID 45, 26 B) — strictly HT20-only matching live PL HT20 RX
/// (bit 1 Supported Channel Width = 0, bit 6 Short GI 40 MHz = 0).
pub const HT_CAP_INFO: u16 = 0x000C;

/// IEEE 802.11 HT Capability Information bit 5, Short GI for 20 MHz.
pub const HT_CAP_SHORT_GI_20: u16 = 1 << 5;
