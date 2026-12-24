// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! What the daemon reads beside the bitstream it is started with (`<stem>.bit`):
//! - `<stem>.hwh`: the address map; a register block is used only when the map has it;
//! - `<stem>.opset.toml`: the radio's operating set for exactly this bitstream (`OperatingSet`);
//!   missing, for another bitstream, or for another ABI revision = refused.

use std::path::Path;

use crate::abi::OperatingSet;

#[derive(Debug)]
pub struct BitstreamFacts {
    pub sha256: String,
    hwh: String,
    pub operating_set: OperatingSet,
}

impl BitstreamFacts {
    pub fn load(bit: &Path) -> Result<Self, String> {
        let read = |p: &Path| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()));
        let sha256: String = crate::mac::security::sha256(&read(bit)?).iter().map(|b| format!("{b:02x}")).collect();
        let hwh = String::from_utf8_lossy(&read(&bit.with_extension("hwh"))?).into_owned();
        let op_path = bit.with_extension("opset.toml");
        let op = OperatingSet::parse(&String::from_utf8_lossy(&read(&op_path)?)).map_err(|e| format!("{}: {e}", op_path.display()))?;
        if !op.bitstream_sha256.eq_ignore_ascii_case(&sha256) {
            return Err(format!("{} is for bitstream {}, not {} ({sha256})", op_path.display(), op.bitstream_sha256, bit.display()));
        }
        Ok(Self { sha256, hwh, operating_set: op })
    }

    /// Whether the bitstream's address map has a block at `base`.
    pub fn has_block(&self, base: usize) -> bool {
        hwh_has_block(&self.hwh, base)
    }
}

pub fn hwh_has_block(hwh: &str, base: usize) -> bool {
    let want = format!("basevalue=\"0x{base:08x}\"");
    hwh.lines().any(|l| l.contains("MEMRANGE") && l.to_ascii_lowercase().contains(&want))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facts_need_the_operating_set_of_this_very_bitstream() {
        let dir = std::env::temp_dir().join(format!("swifi_bitstream_facts_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bit = dir.join("b.bit");
        std::fs::write(&bit, b"bitstream bytes").unwrap();
        std::fs::write(dir.join("b.hwh"), "<MEMRANGE BASEVALUE=\"0xA0140000\" INSTANCE=\"phy_status2_gpio\"/>\n").unwrap();
        assert!(BitstreamFacts::load(&bit).unwrap_err().contains("opset.toml"), "no file: refused");
        let sha: String = crate::mac::security::sha256(b"bitstream bytes").iter().map(|b| format!("{b:02x}")).collect();
        let file = |hash: &str, rx_why: &str| format!("schema = 1\nbitstream_sha256 = \"{hash}\"\nradio_tip = \"t\"\nabi_rev = 2\n[[row]]\nlink = 0\nformat = \"eht\"\nwidth_mhz = 80\nmcs = 0\ntx = \"proven\"\nrx = \"open\"\nrx_why = \"{rx_why}\"\n[limits]\nrx_max_ampdu_bytes = 16383\nrx_max_psdu_bytes = 16383\ntx_max_ampdu_bytes = 32767\ntx_max_psdu_bytes = 32767\n");
        std::fs::write(dir.join("b.opset.toml"), file(&"0".repeat(64), "x")).unwrap();
        assert!(BitstreamFacts::load(&bit).unwrap_err().contains("is for bitstream"), "another bitstream's file: refused");
        std::fs::write(dir.join("b.opset.toml"), file(&sha, "")).unwrap();
        assert!(BitstreamFacts::load(&bit).unwrap_err().contains("reason is required"));
        std::fs::write(dir.join("b.opset.toml"), file(&sha, "not measured")).unwrap();
        let f = BitstreamFacts::load(&bit).unwrap();
        assert_eq!((f.sha256.as_str(), f.operating_set.rows.len(), f.operating_set.abi_rev), (sha.as_str(), 1, 2));
        assert!(f.has_block(0xA014_0000) && !f.has_block(0xA015_0000));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
