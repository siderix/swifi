// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! Pure-Rust IEEE 802.11i / 802.11w / 802.11-2020 / 802.11be Wi-Fi 7/8 Security Engine.
//!
//! Zero C / OpenSSL / ring dependencies (links statically for `aarch64-unknown-linux-musl`):
//! - FIPS 180-4 SHA-1, SHA-256, SHA-384 + RFC 2104 HMAC + PBKDF2-HMAC-SHA1 + HKDF + PRF-384 + KDF-Hash
//! - FIPS 197 AES-128 / AES-256 (encrypt & decrypt) + RFC 4493 AES-CMAC-128 + RFC 3394 AES Key Wrap/Unwrap
//! - IEEE 802.11 §12.5.3 AES-128-CCMP & §12.5.5 AES-256-GCMP (with MLO AAD/Nonce override)
//! - IEEE 802.11w PMF BIP-CMAC-128 & BIP-GMAC-256 MMIE (EID 76)
//! - Pure-Rust NIST P-256 (Group 19) & P-384 (Group 20) Montgomery Elliptic Curve + RFC 9380 SSWU
//!   for WPA3-SAE H2E & Hunting-and-Pecking Dragonfly Authentication
//! - 4-Way EAPOL-Key M1..M4 with IEEE 802.11be MLO KDEs & PL `wifi8_crypto` key install support.

use crate::abi::{CRYPTO_MODE_BYPASS, CRYPTO_MODE_CCMP128, CRYPTO_MODE_GCMP256};
use crate::config::SECURITY_MODES;
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::sync::OnceLock;

// IEEE 802.11 Element IDs & OUI
pub const EID_RSN: u8 = 48;
pub const EID_MMIE: u8 = 76;
pub const EID_RSNX: u8 = 244;
pub const EID_VENDOR: u8 = 0xDD;
pub const RSN_OUI: [u8; 3] = [0x00, 0x0F, 0xAC];
pub const EAPOL_ETHERTYPE: [u8; 2] = [0x88, 0x8E];
pub const LLC_SNAP_HDR: [u8; 6] = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00];
pub const EAPOL_PREFIX: [u8; 8] = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E];

// Cipher & AKM Suites
pub const SUITE_CCMP_128: [u8; 4] = [0x00, 0x0F, 0xAC, 0x04];
pub const SUITE_BIP_CMAC_128: [u8; 4] = [0x00, 0x0F, 0xAC, 0x06];
pub const SUITE_GCMP_256: [u8; 4] = [0x00, 0x0F, 0xAC, 0x09];
pub const SUITE_BIP_GMAC_256: [u8; 4] = [0x00, 0x0F, 0xAC, 0x0C];
pub const AKM_PSK: [u8; 4] = [0x00, 0x0F, 0xAC, 0x02];
pub const AKM_SAE: [u8; 4] = [0x00, 0x0F, 0xAC, 0x08];
pub const AKM_SAE_EXT_KEY: [u8; 4] = [0x00, 0x0F, 0xAC, 0x18];

// RSN KDE Data Types
pub const KDE_GTK: u8 = 1;
pub const KDE_MAC_ADDR: u8 = 3;
pub const KDE_PMKID: u8 = 4;
pub const KDE_IGTK: u8 = 9;
pub const KDE_BIGTK: u8 = 14;
pub const KDE_MLO_GTK: u8 = 16;
pub const KDE_MLO_IGTK: u8 = 17;
pub const KDE_MLO_BIGTK: u8 = 18;
pub const KDE_MLO_LINK: u8 = 19;

// RSN / RSNX Capability Bits
pub const RSN_CAP_MFPR: u16 = 1 << 6;
pub const RSN_CAP_MFPC: u16 = 1 << 7;
pub const RSNX_SAE_H2E: u8 = 1 << 5;
pub const CAP_PRIVACY: u16 = 0x0010;

// Auth Algorithms & Status Codes
pub const AUTH_ALG_OPEN: u16 = 0;
pub const AUTH_ALG_SAE: u16 = 3;
pub const SAE_SEQ_COMMIT: u16 = 1;
pub const SAE_SEQ_CONFIRM: u16 = 2;
pub const STATUS_SUCCESS: u16 = 0;
pub const STATUS_UNSPECIFIED: u16 = 1;
pub const STATUS_UNSUPPORTED_AUTH_ALG: u16 = 13;
pub const STATUS_CHALLENGE_FAIL: u16 = 15;
pub const STATUS_UNSUPPORTED_GROUP: u16 = 77;
pub const STATUS_SAE_HASH_TO_ELEMENT: u16 = 126;

// EAPOL-Key Info Bits
pub const KEY_INFO_PAIRWISE: u16 = 1 << 3;
pub const KEY_INFO_INSTALL: u16 = 1 << 6;
pub const KEY_INFO_ACK: u16 = 1 << 7;
pub const KEY_INFO_MIC: u16 = 1 << 8;
pub const KEY_INFO_SECURE: u16 = 1 << 9;
pub const KEY_INFO_ENC_KEY_DATA: u16 = 1 << 12;

pub fn fill_random(dst: &mut [u8]) {
    let mut f = File::open("/dev/urandom").expect("open /dev/urandom");
    f.read_exact(dst).expect("read /dev/urandom");
}

pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    fill_random(&mut v);
    v
}

#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ===========================================================================
// 1. Pure-Rust SHA-1, SHA-256, SHA-384, HMAC, PBKDF2, HKDF, PRF-384, KDF-Hash
// ===========================================================================
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for i in 0..80 {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w[i]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for i in 0..5 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        let add = [a, b, c, d, e, f, g, hh];
        for i in 0..8 {
            h[i] = h[i].wrapping_add(add[i]);
        }
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

pub fn sha384(data: &[u8]) -> [u8; 48] {
    let mut h: [u64; 8] = [
        0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
        0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
    ];
    let bit_len = (data.len() as u128) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 128) != 112 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(128) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes([
                chunk[8 * i], chunk[8 * i + 1], chunk[8 * i + 2], chunk[8 * i + 3],
                chunk[8 * i + 4], chunk[8 * i + 5], chunk[8 * i + 6], chunk[8 * i + 7],
            ]);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA512_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        let add = [a, b, c, d, e, f, g, hh];
        for i in 0..8 {
            h[i] = h[i].wrapping_add(add[i]);
        }
    }
    let mut out = [0u8; 48];
    for i in 0..6 {
        out[8 * i..8 * i + 8].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HashAlg {
    Sha1,
    Sha256,
    Sha384,
}

impl HashAlg {
    pub fn block_len(self) -> usize {
        match self {
            HashAlg::Sha1 | HashAlg::Sha256 => 64,
            HashAlg::Sha384 => 128,
        }
    }
    pub fn digest_len(self) -> usize {
        match self {
            HashAlg::Sha1 => 20,
            HashAlg::Sha256 => 32,
            HashAlg::Sha384 => 48,
        }
    }
    pub fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha1 => sha1(data).to_vec(),
            HashAlg::Sha256 => sha256(data).to_vec(),
            HashAlg::Sha384 => sha384(data).to_vec(),
        }
    }
}

pub fn hmac(alg: HashAlg, key: &[u8], data: &[u8]) -> Vec<u8> {
    let bl = alg.block_len();
    let mut k = vec![0u8; bl];
    if key.len() > bl {
        let kh = alg.hash(key);
        k[..kh.len()].copy_from_slice(&kh);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Vec::with_capacity(bl + data.len());
    for &b in &k {
        ipad.push(b ^ 0x36);
    }
    ipad.extend_from_slice(data);
    let inner = alg.hash(&ipad);
    let mut opad = Vec::with_capacity(bl + inner.len());
    for &b in &k {
        opad.push(b ^ 0x5C);
    }
    opad.extend_from_slice(&inner);
    alg.hash(&opad)
}

/// Pairwise packet numbers are `n * 32 + class`, one numbering per key for software and the PL:
/// class = TID for QoS data, 16 for other data, 17 for management (software only; GCMP has no
/// management bit in its nonce). Software uses its counter as `n`; the PL (`PHY_CAP_CRYPTO_PN_SN`)
/// uses the extended sequence number for QoS data, so a retransmission repeats its number.
pub const PN_CLASS_DATA: u8 = 16;
pub const PN_CLASS_MGMT: u8 = 17;

pub const fn pairwise_pn(n: u64, class: u8) -> u64 {
    ((n << 5) | class as u64) & 0xFFFF_FFFF_FFFF
}

/// PN class of a data MPDU: its TID when it is QoS data, else `PN_CLASS_DATA`.
pub fn data_pn_class(mpdu: &[u8]) -> u8 {
    let a4 = mpdu[1] & 0x03 == 0x03;
    let qos_off = if a4 { 30 } else { 24 };
    if mpdu[0] & 0x8C == 0x88 && mpdu.len() > qos_off { mpdu[qos_off] & 0x0F } else { PN_CLASS_DATA }
}

pub fn pbkdf2_pmk(passphrase: &str, ssid: &[u8]) -> [u8; 32] {
    let pw = passphrase.as_bytes();
    let mut out = [0u8; 32];
    for block_idx in 1u32..=2 {
        let mut msg = Vec::with_capacity(ssid.len() + 4);
        msg.extend_from_slice(ssid);
        msg.extend_from_slice(&block_idx.to_be_bytes());
        let mut u = hmac(HashAlg::Sha1, pw, &msg);
        let mut t = u.clone();
        for _ in 1..4096 {
            u = hmac(HashAlg::Sha1, pw, &u);
            for (dst, &src) in t.iter_mut().zip(u.iter()) {
                *dst ^= src;
            }
        }
        let off = ((block_idx - 1) * 20) as usize;
        let copy_len = (32 - off).min(20);
        out[off..off + copy_len].copy_from_slice(&t[..copy_len]);
    }
    out
}

pub fn prf_384(key: &[u8], label: &[u8], context: &[u8]) -> [u8; 48] {
    let mut buf = Vec::with_capacity(60);
    for i in 0u8..3 {
        let mut m = Vec::with_capacity(label.len() + 1 + context.len() + 1);
        m.extend_from_slice(label);
        m.push(0);
        m.extend_from_slice(context);
        m.push(i);
        buf.extend_from_slice(&hmac(HashAlg::Sha1, key, &m));
    }
    let mut out = [0u8; 48];
    out.copy_from_slice(&buf[..48]);
    out
}

pub fn kdf_hash(alg: HashAlg, key: &[u8], label: &[u8], context: &[u8], length_bits: u16) -> Vec<u8> {
    assert!(length_bits > 0 && length_bits % 8 == 0);
    let nbytes = (length_bits / 8) as usize;
    let mut out = Vec::with_capacity(nbytes + alg.digest_len());
    let mut i = 1u16;
    while out.len() < nbytes {
        let mut m = Vec::with_capacity(2 + label.len() + context.len() + 2);
        m.extend_from_slice(&i.to_le_bytes());
        m.extend_from_slice(label);
        m.extend_from_slice(context);
        m.extend_from_slice(&length_bits.to_le_bytes());
        out.extend_from_slice(&hmac(alg, key, &m));
        i += 1;
    }
    out.truncate(nbytes);
    out
}

pub fn hkdf_extract(alg: HashAlg, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    hmac(alg, salt, ikm)
}

pub fn hkdf_expand(alg: HashAlg, prk: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length + alg.digest_len());
    let mut t = Vec::new();
    let mut counter = 1u8;
    while out.len() < length {
        let mut m = Vec::with_capacity(t.len() + info.len() + 1);
        m.extend_from_slice(&t);
        m.extend_from_slice(info);
        m.push(counter);
        t = hmac(alg, prk, &m);
        out.extend_from_slice(&t);
        counter += 1;
    }
    out.truncate(length);
    out
}

pub fn ptk_context(aa: &[u8; 6], spa: &[u8; 6], anonce: &[u8; 32], snonce: &[u8; 32]) -> [u8; 76] {
    let mut ctx = [0u8; 76];
    let (a_lo, a_hi) = if aa <= spa { (aa, spa) } else { (spa, aa) };
    let (n_lo, n_hi) = if anonce <= snonce { (anonce, snonce) } else { (snonce, anonce) };
    ctx[0..6].copy_from_slice(a_lo);
    ctx[6..12].copy_from_slice(a_hi);
    ctx[12..44].copy_from_slice(n_lo);
    ctx[44..76].copy_from_slice(n_hi);
    ctx
}

pub fn derive_ptk(
    mode: &str,
    pmk: &[u8],
    aa: &[u8; 6],
    spa: &[u8; 6],
    anonce: &[u8; 32],
    snonce: &[u8; 32],
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), String> {
    let ctx = ptk_context(aa, spa, anonce, snonce);
    let label = b"Pairwise key expansion";
    match mode {
        "wpa2" => {
            let raw = prf_384(pmk, label, &ctx);
            Ok((raw[0..16].to_vec(), raw[16..32].to_vec(), raw[32..48].to_vec()))
        }
        "wpa3" => {
            let raw = kdf_hash(HashAlg::Sha256, pmk, label, &ctx, 384);
            Ok((raw[0..16].to_vec(), raw[16..32].to_vec(), raw[32..48].to_vec()))
        }
        "wpa3-gcmp256" => {
            let raw = kdf_hash(HashAlg::Sha384, pmk, label, &ctx, 704);
            Ok((raw[0..24].to_vec(), raw[24..56].to_vec(), raw[56..88].to_vec()))
        }
        _ => Err(format!("unsupported security mode for PTK: {mode}")),
    }
}

// ===========================================================================
// 2. FIPS 197 AES-128 / AES-256 + AES-CMAC-128 + RFC 3394 Key Wrap + CCMP/GCMP
// ===========================================================================
const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

#[inline(always)]
const fn xtime(a: u8) -> u8 {
    let sh = a << 1;
    if (a & 0x80) != 0 { sh ^ 0x1b } else { sh }
}

#[inline(always)]
const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    let mut i = 0;
    while i < 8 {
        if (b & 1) != 0 { p ^= a; }
        a = xtime(a);
        b >>= 1;
        i += 1;
    }
    p
}

const fn build_te_tables() -> ([u32; 256], [u32; 256], [u32; 256], [u32; 256]) {
    let mut t0 = [0u32; 256];
    let mut t1 = [0u32; 256];
    let mut t2 = [0u32; 256];
    let mut t3 = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let s = SBOX[i];
        let s2 = xtime(s);
        let s3 = s2 ^ s;
        let w = ((s2 as u32) << 24) | ((s as u32) << 16) | ((s as u32) << 8) | (s3 as u32);
        t0[i] = w;
        t1[i] = w.rotate_right(8);
        t2[i] = w.rotate_right(16);
        t3[i] = w.rotate_right(24);
        i += 1;
    }
    (t0, t1, t2, t3)
}

const TE_TABLES: ([u32; 256], [u32; 256], [u32; 256], [u32; 256]) = build_te_tables();

#[inline]
fn has_hw_aes() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        static HAS_AES: OnceLock<bool> = OnceLock::new();
        *HAS_AES.get_or_init(|| std::arch::is_aarch64_feature_detected!("aes"))
    }
    #[cfg(target_arch = "x86_64")]
    {
        static HAS_AES: OnceLock<bool> = OnceLock::new();
        *HAS_AES.get_or_init(|| std::arch::is_x86_feature_detected!("aes"))
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        false
    }
}

/// Active AES execution backend (`"armv8-aes"`, `"x86-aesni"`, or `"sw-ttable"`).
pub fn aes_accel_backend_name() -> &'static str {
    #[cfg(target_arch = "aarch64")]
    if has_hw_aes() {
        return "armv8-aes";
    }
    #[cfg(target_arch = "x86_64")]
    if has_hw_aes() {
        return "x86-aesni";
    }
    "sw-ttable"
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes")]
unsafe fn encrypt_block_armv8(rk: &[u8; 240], is_256: bool, b: &mut [u8; 16]) {
    use core::arch::aarch64::*;
    let nr = if is_256 { 14usize } else { 10usize };
    let mut s = unsafe { vld1q_u8(b.as_ptr()) };
    let mut i = 0usize;
    while i < nr - 1 {
        let k = unsafe { vld1q_u8(rk.as_ptr().add(i << 4)) };
        s = vaesmcq_u8(vaeseq_u8(s, k));
        i += 1;
    }
    let k_pen = unsafe { vld1q_u8(rk.as_ptr().add((nr - 1) << 4)) };
    let k_fin = unsafe { vld1q_u8(rk.as_ptr().add(nr << 4)) };
    s = veorq_u8(vaeseq_u8(s, k_pen), k_fin);
    unsafe { vst1q_u8(b.as_mut_ptr(), s) };
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes")]
unsafe fn encrypt_2blocks_armv8(rk: &[u8; 240], is_256: bool, b0: &mut [u8; 16], b1: &mut [u8; 16]) {
    use core::arch::aarch64::*;
    let nr = if is_256 { 14usize } else { 10usize };
    let mut s0 = unsafe { vld1q_u8(b0.as_ptr()) };
    let mut s1 = unsafe { vld1q_u8(b1.as_ptr()) };
    let mut i = 0usize;
    while i < nr - 1 {
        let k = unsafe { vld1q_u8(rk.as_ptr().add(i << 4)) };
        s0 = vaesmcq_u8(vaeseq_u8(s0, k));
        s1 = vaesmcq_u8(vaeseq_u8(s1, k));
        i += 1;
    }
    let k_pen = unsafe { vld1q_u8(rk.as_ptr().add((nr - 1) << 4)) };
    let k_fin = unsafe { vld1q_u8(rk.as_ptr().add(nr << 4)) };
    s0 = veorq_u8(vaeseq_u8(s0, k_pen), k_fin);
    s1 = veorq_u8(vaeseq_u8(s1, k_pen), k_fin);
    unsafe {
        vst1q_u8(b0.as_mut_ptr(), s0);
        vst1q_u8(b1.as_mut_ptr(), s1);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes")]
unsafe fn encrypt_4blocks_armv8(
    rk: &[u8; 240],
    is_256: bool,
    b0: &mut [u8; 16],
    b1: &mut [u8; 16],
    b2: &mut [u8; 16],
    b3: &mut [u8; 16],
) {
    use core::arch::aarch64::*;
    let nr = if is_256 { 14usize } else { 10usize };
    let mut s0 = unsafe { vld1q_u8(b0.as_ptr()) };
    let mut s1 = unsafe { vld1q_u8(b1.as_ptr()) };
    let mut s2 = unsafe { vld1q_u8(b2.as_ptr()) };
    let mut s3 = unsafe { vld1q_u8(b3.as_ptr()) };
    let mut i = 0usize;
    while i < nr - 1 {
        let k = unsafe { vld1q_u8(rk.as_ptr().add(i << 4)) };
        s0 = vaesmcq_u8(vaeseq_u8(s0, k));
        s1 = vaesmcq_u8(vaeseq_u8(s1, k));
        s2 = vaesmcq_u8(vaeseq_u8(s2, k));
        s3 = vaesmcq_u8(vaeseq_u8(s3, k));
        i += 1;
    }
    let k_pen = unsafe { vld1q_u8(rk.as_ptr().add((nr - 1) << 4)) };
    let k_fin = unsafe { vld1q_u8(rk.as_ptr().add(nr << 4)) };
    s0 = veorq_u8(vaeseq_u8(s0, k_pen), k_fin);
    s1 = veorq_u8(vaeseq_u8(s1, k_pen), k_fin);
    s2 = veorq_u8(vaeseq_u8(s2, k_pen), k_fin);
    s3 = veorq_u8(vaeseq_u8(s3, k_pen), k_fin);
    unsafe {
        vst1q_u8(b0.as_mut_ptr(), s0);
        vst1q_u8(b1.as_mut_ptr(), s1);
        vst1q_u8(b2.as_mut_ptr(), s2);
        vst1q_u8(b3.as_mut_ptr(), s3);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
unsafe fn encrypt_block_aesni(rk: &[u8; 240], is_256: bool, b: &mut [u8; 16]) {
    use core::arch::x86_64::*;
    let nr = if is_256 { 14usize } else { 10usize };
    let mut s = unsafe { _mm_loadu_si128(b.as_ptr() as *const __m128i) };
    s = _mm_xor_si128(s, unsafe { _mm_loadu_si128(rk.as_ptr() as *const __m128i) });
    let mut i = 1usize;
    while i < nr {
        let k = unsafe { _mm_loadu_si128(rk.as_ptr().add(i << 4) as *const __m128i) };
        s = _mm_aesenc_si128(s, k);
        i += 1;
    }
    let k_fin = unsafe { _mm_loadu_si128(rk.as_ptr().add(nr << 4) as *const __m128i) };
    s = _mm_aesenclast_si128(s, k_fin);
    unsafe { _mm_storeu_si128(b.as_mut_ptr() as *mut __m128i, s) };
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
unsafe fn encrypt_2blocks_aesni(rk: &[u8; 240], is_256: bool, b0: &mut [u8; 16], b1: &mut [u8; 16]) {
    use core::arch::x86_64::*;
    let nr = if is_256 { 14usize } else { 10usize };
    let k0 = unsafe { _mm_loadu_si128(rk.as_ptr() as *const __m128i) };
    let mut s0 = _mm_xor_si128(unsafe { _mm_loadu_si128(b0.as_ptr() as *const __m128i) }, k0);
    let mut s1 = _mm_xor_si128(unsafe { _mm_loadu_si128(b1.as_ptr() as *const __m128i) }, k0);
    let mut i = 1usize;
    while i < nr {
        let k = unsafe { _mm_loadu_si128(rk.as_ptr().add(i << 4) as *const __m128i) };
        s0 = _mm_aesenc_si128(s0, k);
        s1 = _mm_aesenc_si128(s1, k);
        i += 1;
    }
    let k_fin = unsafe { _mm_loadu_si128(rk.as_ptr().add(nr << 4) as *const __m128i) };
    s0 = _mm_aesenclast_si128(s0, k_fin);
    s1 = _mm_aesenclast_si128(s1, k_fin);
    unsafe {
        _mm_storeu_si128(b0.as_mut_ptr() as *mut __m128i, s0);
        _mm_storeu_si128(b1.as_mut_ptr() as *mut __m128i, s1);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
unsafe fn encrypt_4blocks_aesni(
    rk: &[u8; 240],
    is_256: bool,
    b0: &mut [u8; 16],
    b1: &mut [u8; 16],
    b2: &mut [u8; 16],
    b3: &mut [u8; 16],
) {
    use core::arch::x86_64::*;
    let nr = if is_256 { 14usize } else { 10usize };
    let k0 = unsafe { _mm_loadu_si128(rk.as_ptr() as *const __m128i) };
    let mut s0 = _mm_xor_si128(unsafe { _mm_loadu_si128(b0.as_ptr() as *const __m128i) }, k0);
    let mut s1 = _mm_xor_si128(unsafe { _mm_loadu_si128(b1.as_ptr() as *const __m128i) }, k0);
    let mut s2 = _mm_xor_si128(unsafe { _mm_loadu_si128(b2.as_ptr() as *const __m128i) }, k0);
    let mut s3 = _mm_xor_si128(unsafe { _mm_loadu_si128(b3.as_ptr() as *const __m128i) }, k0);
    let mut i = 1usize;
    while i < nr {
        let k = unsafe { _mm_loadu_si128(rk.as_ptr().add(i << 4) as *const __m128i) };
        s0 = _mm_aesenc_si128(s0, k);
        s1 = _mm_aesenc_si128(s1, k);
        s2 = _mm_aesenc_si128(s2, k);
        s3 = _mm_aesenc_si128(s3, k);
        i += 1;
    }
    let k_fin = unsafe { _mm_loadu_si128(rk.as_ptr().add(nr << 4) as *const __m128i) };
    s0 = _mm_aesenclast_si128(s0, k_fin);
    s1 = _mm_aesenclast_si128(s1, k_fin);
    s2 = _mm_aesenclast_si128(s2, k_fin);
    s3 = _mm_aesenclast_si128(s3, k_fin);
    unsafe {
        _mm_storeu_si128(b0.as_mut_ptr() as *mut __m128i, s0);
        _mm_storeu_si128(b1.as_mut_ptr() as *mut __m128i, s1);
        _mm_storeu_si128(b2.as_mut_ptr() as *mut __m128i, s2);
        _mm_storeu_si128(b3.as_mut_ptr() as *mut __m128i, s3);
    }
}

#[derive(Clone)]
pub struct AesKey {
    rk: [u8; 240],
    rk_u32: [u32; 60],
    is_256: bool,
}

impl AesKey {
    pub fn new(key: &[u8]) -> Self {
        let is_256 = match key.len() {
            16 => false,
            32 => true,
            n => panic!("AES key must be 16 or 32 bytes, got {n}"),
        };
        let mut rk = [0u8; 240];
        let nk = if is_256 { 8usize } else { 4usize };
        let total_words = if is_256 { 60usize } else { 44usize };
        rk[..key.len()].copy_from_slice(key);
        let mut sub = 0usize;
        let mut rcon_idx = 0usize;
        for w in nk..total_words {
            let prev = (w - 1) << 2;
            let (mut t0, mut t1, mut t2, mut t3) = (rk[prev], rk[prev + 1], rk[prev + 2], rk[prev + 3]);
            if sub == 0 {
                let n0 = SBOX[t1 as usize] ^ RCON[rcon_idx];
                let n1 = SBOX[t2 as usize];
                let n2 = SBOX[t3 as usize];
                let n3 = SBOX[t0 as usize];
                t0 = n0; t1 = n1; t2 = n2; t3 = n3;
                rcon_idx += 1;
            } else if is_256 && sub == 4 {
                t0 = SBOX[t0 as usize];
                t1 = SBOX[t1 as usize];
                t2 = SBOX[t2 as usize];
                t3 = SBOX[t3 as usize];
            }
            let back = (w - nk) << 2;
            let dst = w << 2;
            rk[dst] = rk[back] ^ t0;
            rk[dst + 1] = rk[back + 1] ^ t1;
            rk[dst + 2] = rk[back + 2] ^ t2;
            rk[dst + 3] = rk[back + 3] ^ t3;
            sub += 1;
            if sub == nk { sub = 0; }
        }
        let mut rk_u32 = [0u32; 60];
        for w in 0..total_words {
            let o = w << 2;
            rk_u32[w] = u32::from_be_bytes([rk[o], rk[o + 1], rk[o + 2], rk[o + 3]]);
        }
        Self { rk, rk_u32, is_256 }
    }

    /// Pure-Rust 4x1 KB T-table scalar AES encryption (used when HW AES is absent & tested independently).
    #[inline]
    pub fn encrypt_block_scalar(&self, b: &mut [u8; 16]) {
        let (t0, t1, t2, t3) = &TE_TABLES;
        let rk = &self.rk_u32;
        let nr = if self.is_256 { 14usize } else { 10usize };
        let mut s0 = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) ^ rk[0];
        let mut s1 = u32::from_be_bytes([b[4], b[5], b[6], b[7]]) ^ rk[1];
        let mut s2 = u32::from_be_bytes([b[8], b[9], b[10], b[11]]) ^ rk[2];
        let mut s3 = u32::from_be_bytes([b[12], b[13], b[14], b[15]]) ^ rk[3];
        for round in 1..nr {
            let r = round << 2;
            let n0 = t0[(s0 >> 24) as usize]
                ^ t1[((s1 >> 16) & 0xff) as usize]
                ^ t2[((s2 >> 8) & 0xff) as usize]
                ^ t3[(s3 & 0xff) as usize]
                ^ rk[r];
            let n1 = t0[(s1 >> 24) as usize]
                ^ t1[((s2 >> 16) & 0xff) as usize]
                ^ t2[((s3 >> 8) & 0xff) as usize]
                ^ t3[(s0 & 0xff) as usize]
                ^ rk[r + 1];
            let n2 = t0[(s2 >> 24) as usize]
                ^ t1[((s3 >> 16) & 0xff) as usize]
                ^ t2[((s0 >> 8) & 0xff) as usize]
                ^ t3[(s1 & 0xff) as usize]
                ^ rk[r + 2];
            let n3 = t0[(s3 >> 24) as usize]
                ^ t1[((s0 >> 16) & 0xff) as usize]
                ^ t2[((s1 >> 8) & 0xff) as usize]
                ^ t3[(s2 & 0xff) as usize]
                ^ rk[r + 3];
            s0 = n0;
            s1 = n1;
            s2 = n2;
            s3 = n3;
        }
        let r = nr << 2;
        let f0 = (((SBOX[(s0 >> 24) as usize] as u32) << 24)
            | ((SBOX[((s1 >> 16) & 0xff) as usize] as u32) << 16)
            | ((SBOX[((s2 >> 8) & 0xff) as usize] as u32) << 8)
            | (SBOX[(s3 & 0xff) as usize] as u32))
            ^ rk[r];
        let f1 = (((SBOX[(s1 >> 24) as usize] as u32) << 24)
            | ((SBOX[((s2 >> 16) & 0xff) as usize] as u32) << 16)
            | ((SBOX[((s3 >> 8) & 0xff) as usize] as u32) << 8)
            | (SBOX[(s0 & 0xff) as usize] as u32))
            ^ rk[r + 1];
        let f2 = (((SBOX[(s2 >> 24) as usize] as u32) << 24)
            | ((SBOX[((s3 >> 16) & 0xff) as usize] as u32) << 16)
            | ((SBOX[((s0 >> 8) & 0xff) as usize] as u32) << 8)
            | (SBOX[(s1 & 0xff) as usize] as u32))
            ^ rk[r + 2];
        let f3 = (((SBOX[(s3 >> 24) as usize] as u32) << 24)
            | ((SBOX[((s0 >> 16) & 0xff) as usize] as u32) << 16)
            | ((SBOX[((s1 >> 8) & 0xff) as usize] as u32) << 8)
            | (SBOX[(s2 & 0xff) as usize] as u32))
            ^ rk[r + 3];
        b[0..4].copy_from_slice(&f0.to_be_bytes());
        b[4..8].copy_from_slice(&f1.to_be_bytes());
        b[8..12].copy_from_slice(&f2.to_be_bytes());
        b[12..16].copy_from_slice(&f3.to_be_bytes());
    }

    #[inline]
    pub fn encrypt_block(&self, b: &mut [u8; 16]) {
        #[cfg(target_arch = "aarch64")]
        if has_hw_aes() {
            unsafe { encrypt_block_armv8(&self.rk, self.is_256, b) };
            return;
        }
        #[cfg(target_arch = "x86_64")]
        if has_hw_aes() {
            unsafe { encrypt_block_aesni(&self.rk, self.is_256, b) };
            return;
        }
        self.encrypt_block_scalar(b);
    }

    /// Pipelined 2-block encryption (interleaves CTR keystream + CBC-MAC on TX).
    #[inline]
    pub fn encrypt_2blocks(&self, b0: &mut [u8; 16], b1: &mut [u8; 16]) {
        #[cfg(target_arch = "aarch64")]
        if has_hw_aes() {
            unsafe { encrypt_2blocks_armv8(&self.rk, self.is_256, b0, b1) };
            return;
        }
        #[cfg(target_arch = "x86_64")]
        if has_hw_aes() {
            unsafe { encrypt_2blocks_aesni(&self.rk, self.is_256, b0, b1) };
            return;
        }
        self.encrypt_block_scalar(b0);
        self.encrypt_block_scalar(b1);
    }

    /// Pipelined 4-block CTR encryption (saturates ARMv8 AES / x86 AES-NI pipeline).
    #[inline]
    pub fn encrypt_4blocks(
        &self,
        b0: &mut [u8; 16],
        b1: &mut [u8; 16],
        b2: &mut [u8; 16],
        b3: &mut [u8; 16],
    ) {
        #[cfg(target_arch = "aarch64")]
        if has_hw_aes() {
            unsafe { encrypt_4blocks_armv8(&self.rk, self.is_256, b0, b1, b2, b3) };
            return;
        }
        #[cfg(target_arch = "x86_64")]
        if has_hw_aes() {
            unsafe { encrypt_4blocks_aesni(&self.rk, self.is_256, b0, b1, b2, b3) };
            return;
        }
        self.encrypt_block_scalar(b0);
        self.encrypt_block_scalar(b1);
        self.encrypt_block_scalar(b2);
        self.encrypt_block_scalar(b3);
    }

    #[inline]
    pub fn decrypt_block(&self, b: &mut [u8; 16]) {
        let nr = if self.is_256 { 14usize } else { 10usize };
        let base = nr << 4;
        for i in 0..16 { b[i] ^= self.rk[base + i]; }
        for round in (1..=nr).rev() {
            // InvShiftRows
            let r1 = b[13]; b[13] = b[9]; b[9] = b[5]; b[5] = b[1]; b[1] = r1;
            b.swap(2, 10); b.swap(6, 14);
            let r3 = b[3]; b[3] = b[7]; b[7] = b[11]; b[11] = b[15]; b[15] = r3;
            // InvSubBytes
            for i in 0..16 { b[i] = INV_SBOX[b[i] as usize]; }
            // AddRoundKey
            let rbase = (round - 1) << 4;
            for i in 0..16 { b[i] ^= self.rk[rbase + i]; }
            // InvMixColumns (skipped on final round == 1)
            if round > 1 {
                for c in 0..4 {
                    let o = c << 2;
                    let (s0, s1, s2, s3) = (b[o], b[o + 1], b[o + 2], b[o + 3]);
                    b[o] = gf_mul(s0, 14) ^ gf_mul(s1, 11) ^ gf_mul(s2, 13) ^ gf_mul(s3, 9);
                    b[o + 1] = gf_mul(s0, 9) ^ gf_mul(s1, 14) ^ gf_mul(s2, 11) ^ gf_mul(s3, 13);
                    b[o + 2] = gf_mul(s0, 13) ^ gf_mul(s1, 9) ^ gf_mul(s2, 14) ^ gf_mul(s3, 11);
                    b[o + 3] = gf_mul(s0, 11) ^ gf_mul(s1, 13) ^ gf_mul(s2, 9) ^ gf_mul(s3, 14);
                }
            }
        }
    }
}

/// RFC 4493 AES-CMAC-128.
pub fn aes_cmac_128(key: &[u8], data: &[u8]) -> [u8; 16] {
    let aes = AesKey::new(key);
    let mut l = [0u8; 16];
    aes.encrypt_block(&mut l);
    let dbl = |x: &[u8; 16]| -> [u8; 16] {
        let mut out = [0u8; 16];
        let mut carry = 0u8;
        for i in (0..16).rev() {
            out[i] = (x[i] << 1) | carry;
            carry = (x[i] >> 7) & 1;
        }
        if (x[0] & 0x80) != 0 {
            out[15] ^= 0x87;
        }
        out
    };
    let k1 = dbl(&l);
    let k2 = dbl(&k1);
    let n_blocks = if data.is_empty() { 1 } else { (data.len() + 15) / 16 };
    let complete = !data.is_empty() && (data.len() % 16) == 0;
    let mut x = [0u8; 16];
    for blk_i in 0..n_blocks - 1 {
        let off = blk_i * 16;
        for j in 0..16 {
            x[j] ^= data[off + j];
        }
        aes.encrypt_block(&mut x);
    }
    let last_off = (n_blocks - 1) * 16;
    let rem = data.len() - last_off;
    let mut last = [0u8; 16];
    last[..rem].copy_from_slice(&data[last_off..]);
    if complete {
        for j in 0..16 {
            last[j] ^= k1[j];
        }
    } else {
        last[rem] = 0x80;
        for j in 0..16 {
            last[j] ^= k2[j];
        }
    }
    for j in 0..16 {
        x[j] ^= last[j];
    }
    aes.encrypt_block(&mut x);
    x
}

/// RFC 3394 AES Key Wrap (supports 128-bit and 256-bit KEK, plaintext multiple of 8 B >= 16 B).
pub fn aes_key_wrap(kek: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    if plaintext.len() < 16 || (plaintext.len() % 8) != 0 {
        return Err("AES Key Wrap plaintext must be >= 16 bytes and multiple of 8".into());
    }
    let aes = AesKey::new(kek);
    let n = plaintext.len() / 8;
    let mut a = [0xA6u8; 8];
    let mut r: Vec<[u8; 8]> = plaintext
        .chunks_exact(8)
        .map(|c| {
            let mut b = [0u8; 8];
            b.copy_from_slice(c);
            b
        })
        .collect();
    for j in 0..6u64 {
        for i in 0..n {
            let mut blk = [0u8; 16];
            blk[..8].copy_from_slice(&a);
            blk[8..].copy_from_slice(&r[i]);
            aes.encrypt_block(&mut blk);
            let t = ((n as u64) * j + (i as u64) + 1).to_be_bytes();
            for k in 0..8 {
                a[k] = blk[k] ^ t[k];
            }
            r[i].copy_from_slice(&blk[8..]);
        }
    }
    let mut out = Vec::with_capacity(8 + plaintext.len());
    out.extend_from_slice(&a);
    for blk in r {
        out.extend_from_slice(&blk);
    }
    Ok(out)
}

/// RFC 3394 AES Key Unwrap.
pub fn aes_key_unwrap(kek: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    if ciphertext.len() < 24 || (ciphertext.len() % 8) != 0 {
        return Err("AES Key Unwrap ciphertext invalid length".into());
    }
    let aes = AesKey::new(kek);
    let n = ciphertext.len() / 8 - 1;
    let mut a = [0u8; 8];
    a.copy_from_slice(&ciphertext[..8]);
    let mut r: Vec<[u8; 8]> = ciphertext[8..]
        .chunks_exact(8)
        .map(|c| {
            let mut b = [0u8; 8];
            b.copy_from_slice(c);
            b
        })
        .collect();
    for j in (0..6u64).rev() {
        for i in (0..n).rev() {
            let t = ((n as u64) * j + (i as u64) + 1).to_be_bytes();
            let mut blk = [0u8; 16];
            for k in 0..8 {
                blk[k] = a[k] ^ t[k];
            }
            blk[8..].copy_from_slice(&r[i]);
            aes.decrypt_block(&mut blk);
            a.copy_from_slice(&blk[..8]);
            r[i].copy_from_slice(&blk[8..]);
        }
    }
    if a != [0xA6u8; 8] {
        return Err("AES Key Unwrap integrity check failed".into());
    }
    let mut out = Vec::with_capacity(n * 8);
    for blk in r {
        out.extend_from_slice(&blk);
    }
    Ok(out)
}

const fn build_ghash_red() -> [u16; 16] {
    let mut tab = [0u16; 16];
    let mut r = 0usize;
    while r < 16 {
        let mut v = 0u16;
        let mut b = r as u8;
        let mut step = 0;
        while step < 4 {
            let lsb = b & 1;
            b >>= 1;
            v >>= 1;
            if lsb != 0 {
                v ^= 0xE100u16;
            }
            step += 1;
        }
        tab[r] = v;
        r += 1;
    }
    tab
}

const GHASH_RED: [u16; 16] = build_ghash_red();

/// 4-bit Shoup table for NIST SP 800-38D GF(2^128) GHASH multiplication (~8x faster than bit-by-bit).
struct GhashTable {
    t: [u128; 16],
}

impl GhashTable {
    #[inline]
    fn new(h: u128) -> Self {
        let mut t = [0u128; 16];
        t[8] = h;
        let mul_x = |v: u128| -> u128 {
            let lsb = v & 1;
            let mut r = v >> 1;
            if lsb != 0 {
                r ^= 0xE100_0000_0000_0000_0000_0000_0000_0000u128;
            }
            r
        };
        t[4] = mul_x(t[8]);
        t[2] = mul_x(t[4]);
        t[1] = mul_x(t[2]);
        for i in [2usize, 4, 8] {
            for j in 1..i {
                t[i + j] = t[i] ^ t[j];
            }
        }
        Self { t }
    }

    #[inline]
    fn mul(&self, x: u128) -> u128 {
        let mut z = 0u128;
        let mut shift = 0u32;
        while shift < 128 {
            let rem = (z & 0xF) as usize;
            z = (z >> 4) ^ ((GHASH_RED[rem] as u128) << 112);
            let nib = ((x >> shift) & 0xF) as usize;
            z ^= self.t[nib];
            shift += 4;
        }
        z
    }

    #[inline]
    fn update(&self, y: &mut u128, blk: &[u8; 16]) {
        *y ^= u128::from_be_bytes(*blk);
        *y = self.mul(*y);
    }
}

#[cfg(test)]
fn gf128_mul(x: u128, h: u128) -> u128 {
    let mut z = 0u128;
    let mut v = h;
    for i in 0..128 {
        if ((x >> (127 - i)) & 1) != 0 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb != 0 {
            v ^= 0xE100_0000_0000_0000_0000_0000_0000_0000u128;
        }
    }
    z
}

/// Parse 802.11 MAC header -> `(hdr_len, ftype, is_4addr, is_qos, tid)`.
pub fn mpdu_header_info(mpdu: &[u8]) -> Result<(usize, u8, bool, bool, u8), String> {
    if mpdu.len() < 24 {
        return Err("MPDU shorter than 24-byte MAC header".into());
    }
    let (fc0, fc1) = (mpdu[0], mpdu[1]);
    let ftype = (fc0 >> 2) & 0x3;
    let is_4addr = (fc1 & 0x03) == 0x03;
    let is_qos = ftype == 2 && (fc0 & 0x80) != 0;
    let has_htc = (fc1 & 0x80) != 0 && (is_qos || ftype == 0);
    let hdr_len = 24
        + if is_4addr { 6 } else { 0 }
        + if is_qos { 2 } else { 0 }
        + if has_htc { 4 } else { 0 };
    if mpdu.len() < hdr_len {
        return Err("truncated 802.11 MAC header".into());
    }
    let tid = if is_qos { mpdu[if is_4addr { 30 } else { 24 }] & 0x0F } else { 0 };
    Ok((hdr_len, ftype, is_4addr, is_qos, tid))
}

pub fn build_aead_aad(
    mpdu: &[u8],
    spp_amsdu: bool,
    addr_override: Option<([u8; 6], [u8; 6], [u8; 6])>,
) -> Result<Vec<u8>, String> {
    let (_hdr_len, ftype, is_4addr, is_qos, _tid) = mpdu_header_info(mpdu)?;
    let fc0 = if ftype == 2 { mpdu[0] & 0x8F } else { mpdu[0] };
    let mut fc1 = (mpdu[1] & 0xC7) | 0x40;
    if is_qos {
        fc1 &= 0x7F;
    }
    let mut out = Vec::with_capacity(30);
    out.push(fc0);
    out.push(fc1);
    if let Some((a1, a2, a3)) = addr_override {
        out.extend_from_slice(&a1);
        out.extend_from_slice(&a2);
        out.extend_from_slice(&a3);
    } else {
        out.extend_from_slice(&mpdu[4..22]);
    }
    out.push(mpdu[22] & 0x0F);
    out.push(0x00);
    if is_4addr {
        out.extend_from_slice(&mpdu[24..30]);
    }
    if is_qos {
        let qc_off = if is_4addr { 30 } else { 24 };
        out.push(mpdu[qc_off] & if spp_amsdu { 0x8F } else { 0x0F });
        out.push(0x00);
    }
    Ok(out)
}

pub fn encode_sec_header(pn: u64, key_id: u8) -> [u8; 8] {
    let b = pn.to_le_bytes();
    [b[0], b[1], 0x00, 0x20 | ((key_id & 0x3) << 6), b[2], b[3], b[4], b[5]]
}

pub fn decode_sec_header(hdr8: &[u8]) -> Result<(u64, u8), String> {
    if hdr8.len() != 8 || (hdr8[3] & 0x20) == 0 {
        return Err("invalid CCMP/GCMP header (ExtIV missing)".into());
    }
    let key_id = (hdr8[3] >> 6) & 0x3;
    let pn = u64::from_le_bytes([hdr8[0], hdr8[1], hdr8[4], hdr8[5], hdr8[6], hdr8[7], 0, 0]);
    Ok((pn, key_id))
}

fn ccmp128_nonce(mpdu: &[u8], pn: u64, a2_override: Option<[u8; 6]>) -> Result<[u8; 13], String> {
    let (_, ftype, _, _, tid) = mpdu_header_info(mpdu)?;
    let mut n = [0u8; 13];
    n[0] = (tid & 0x0F) | if ftype == 0 { 0x10 } else { 0 };
    if let Some(a2) = a2_override {
        n[1..7].copy_from_slice(&a2);
    } else {
        n[1..7].copy_from_slice(&mpdu[10..16]);
    }
    let pn_be = pn.to_be_bytes();
    n[7..13].copy_from_slice(&pn_be[2..8]);
    Ok(n)
}

fn gcmp256_nonce(mpdu: &[u8], pn: u64, a2_override: Option<[u8; 6]>) -> [u8; 12] {
    let mut n = [0u8; 12];
    if let Some(a2) = a2_override {
        n[0..6].copy_from_slice(&a2);
    } else {
        n[0..6].copy_from_slice(&mpdu[10..16]);
    }
    let pn_be = pn.to_be_bytes();
    n[6..12].copy_from_slice(&pn_be[2..8]);
    n
}

/// Core AES-128-CCMP single-pass CBC-MAC + CTR over `payload` in-place; returns 8-byte MIC.
/// Uses pipelined 2-block (TX CTR + CBC-MAC simultaneously) and 4-block (RX CTR) AES passes.
fn ccmp128_core(aes: &AesKey, aad: &[u8], nonce: &[u8; 13], payload: &mut [u8], encrypt: bool) -> [u8; 8] {
    let pay_len = payload.len();
    let mut cbc = [0u8; 16];
    cbc[0] = 0x59;
    cbc[1..14].copy_from_slice(nonce);
    cbc[14] = ((pay_len >> 8) & 0xFF) as u8;
    cbc[15] = (pay_len & 0xFF) as u8;
    aes.encrypt_block(&mut cbc);

    // AAD block 1 (2-byte BE length + first 14 bytes of AAD)
    cbc[0] ^= ((aad.len() >> 8) & 0xFF) as u8;
    cbc[1] ^= (aad.len() & 0xFF) as u8;
    let first = aad.len().min(14);
    for i in 0..first {
        cbc[2 + i] ^= aad[i];
    }
    aes.encrypt_block(&mut cbc);
    // Remaining AAD blocks
    let mut off = first;
    while off < aad.len() {
        let chunk = (aad.len() - off).min(16);
        for j in 0..chunk {
            cbc[j] ^= aad[off + j];
        }
        aes.encrypt_block(&mut cbc);
        off += 16;
    }

    let mut ctr = 1u16;
    if encrypt {
        // TX hot path: plaintext is known up front, so CTR keystream and CBC-MAC run simultaneously!
        for chunk in payload.chunks_mut(16) {
            let mut s = [0u8; 16];
            s[0] = 0x01;
            s[1..14].copy_from_slice(nonce);
            s[14..16].copy_from_slice(&ctr.to_be_bytes());
            for (j, &pt_b) in chunk.iter().enumerate() {
                cbc[j] ^= pt_b;
            }
            aes.encrypt_2blocks(&mut s, &mut cbc);
            for (j, byte) in chunk.iter_mut().enumerate() {
                *byte ^= s[j];
            }
            ctr = ctr.wrapping_add(1);
        }
    } else {
        // RX path: prefetch 4 CTR blocks in parallel when >= 64 B remain, then chain CBC-MAC
        let mut pos = 0usize;
        while pos + 64 <= payload.len() {
            let mut s0 = [0u8; 16];
            let mut s1 = [0u8; 16];
            let mut s2 = [0u8; 16];
            let mut s3 = [0u8; 16];
            for (k, s) in [&mut s0, &mut s1, &mut s2, &mut s3].into_iter().enumerate() {
                s[0] = 0x01;
                s[1..14].copy_from_slice(nonce);
                s[14..16].copy_from_slice(&(ctr.wrapping_add(k as u16)).to_be_bytes());
            }
            aes.encrypt_4blocks(&mut s0, &mut s1, &mut s2, &mut s3);
            for (k, s) in [&s0, &s1, &s2, &s3].into_iter().enumerate() {
                let blk = &mut payload[pos + k * 16..pos + (k + 1) * 16];
                for j in 0..16 {
                    let pt_b = blk[j] ^ s[j];
                    blk[j] = pt_b;
                    cbc[j] ^= pt_b;
                }
                aes.encrypt_block(&mut cbc);
            }
            ctr = ctr.wrapping_add(4);
            pos += 64;
        }
        for chunk in payload[pos..].chunks_mut(16) {
            let mut s = [0u8; 16];
            s[0] = 0x01;
            s[1..14].copy_from_slice(nonce);
            s[14..16].copy_from_slice(&ctr.to_be_bytes());
            aes.encrypt_block(&mut s);
            for (j, byte) in chunk.iter_mut().enumerate() {
                let pt_b = *byte ^ s[j];
                *byte = pt_b;
                cbc[j] ^= pt_b;
            }
            aes.encrypt_block(&mut cbc);
            ctr = ctr.wrapping_add(1);
        }
    }

    let mut s0 = [0u8; 16];
    s0[0] = 0x01;
    s0[1..14].copy_from_slice(nonce);
    aes.encrypt_block(&mut s0);
    let mut mic = [0u8; 8];
    for j in 0..8 {
        mic[j] = cbc[j] ^ s0[j];
    }
    mic
}

/// Core AES-256-GCM / GCMP-256 GCTR + GHASH (4-wide pipelined CTR + Shoup 4-bit GHASH); returns 16-byte tag.
fn gcmp256_core(aes: &AesKey, aad: &[u8], nonce: &[u8; 12], payload: &mut [u8], encrypt: bool) -> [u8; 16] {
    let mut hblk = [0u8; 16];
    aes.encrypt_block(&mut hblk);
    let ghash = GhashTable::new(u128::from_be_bytes(hblk));
    let mut y = 0u128;

    for chunk in aad.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        ghash.update(&mut y, &blk);
    }

    let mut ctr = 2u32;
    let mut pos = 0usize;
    while pos + 64 <= payload.len() {
        let mut s0 = [0u8; 16];
        let mut s1 = [0u8; 16];
        let mut s2 = [0u8; 16];
        let mut s3 = [0u8; 16];
        for (k, s) in [&mut s0, &mut s1, &mut s2, &mut s3].into_iter().enumerate() {
            s[0..12].copy_from_slice(nonce);
            s[12..16].copy_from_slice(&(ctr.wrapping_add(k as u32)).to_be_bytes());
        }
        aes.encrypt_4blocks(&mut s0, &mut s1, &mut s2, &mut s3);
        for (k, s) in [&s0, &s1, &s2, &s3].into_iter().enumerate() {
            let blk = &mut payload[pos + k * 16..pos + (k + 1) * 16];
            let mut cblk = [0u8; 16];
            for j in 0..16 {
                let in_b = blk[j];
                let out_b = in_b ^ s[j];
                blk[j] = out_b;
                cblk[j] = if encrypt { out_b } else { in_b };
            }
            ghash.update(&mut y, &cblk);
        }
        ctr = ctr.wrapping_add(4);
        pos += 64;
    }
    for chunk in payload[pos..].chunks_mut(16) {
        let mut s = [0u8; 16];
        s[0..12].copy_from_slice(nonce);
        s[12..16].copy_from_slice(&ctr.to_be_bytes());
        aes.encrypt_block(&mut s);
        let mut cblk = [0u8; 16];
        for (j, byte) in chunk.iter_mut().enumerate() {
            let in_b = *byte;
            let out_b = in_b ^ s[j];
            *byte = out_b;
            cblk[j] = if encrypt { out_b } else { in_b };
        }
        ghash.update(&mut y, &cblk);
        ctr = ctr.wrapping_add(1);
    }

    let mut lblk = [0u8; 16];
    lblk[0..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    lblk[8..16].copy_from_slice(&((payload.len() as u64) * 8).to_be_bytes());
    ghash.update(&mut y, &lblk);

    let mut j0 = [0u8; 16];
    j0[0..12].copy_from_slice(nonce);
    j0[15] = 1;
    aes.encrypt_block(&mut j0);
    let yb = y.to_be_bytes();
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = yb[i] ^ j0[i];
    }
    tag
}

pub fn ccmp128_encrypt_with_key(
    aes: &AesKey,
    mpdu_no_fcs: &[u8],
    pn: u64,
    key_id: u8,
    addr_override: Option<([u8; 6], [u8; 6], [u8; 6])>,
) -> Result<Vec<u8>, String> {
    let (hdr_len, _, _, _, _) = mpdu_header_info(mpdu_no_fcs)?;
    let mut hdr = mpdu_no_fcs[..hdr_len].to_vec();
    hdr[1] |= 0x40;
    let aad = build_aead_aad(&hdr, false, addr_override)?;
    let nonce = ccmp128_nonce(&hdr, pn, addr_override.map(|a| a.1))?;
    let mut ct = mpdu_no_fcs[hdr_len..].to_vec();
    let mic = ccmp128_core(aes, &aad, &nonce, &mut ct, true);
    let mut out = Vec::with_capacity(hdr_len + 8 + ct.len() + 8);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&encode_sec_header(pn, key_id));
    out.extend_from_slice(&ct);
    out.extend_from_slice(&mic);
    Ok(out)
}

pub fn ccmp128_encrypt(
    tk: &[u8],
    mpdu_no_fcs: &[u8],
    pn: u64,
    key_id: u8,
    addr_override: Option<([u8; 6], [u8; 6], [u8; 6])>,
) -> Result<Vec<u8>, String> {
    let aes = AesKey::new(tk);
    ccmp128_encrypt_with_key(&aes, mpdu_no_fcs, pn, key_id, addr_override)
}

pub fn ccmp128_decrypt_with_key(
    aes: &AesKey,
    mpdu_no_fcs: &[u8],
    addr_override: Option<([u8; 6], [u8; 6], [u8; 6])>,
) -> Option<(Vec<u8>, u64, u8)> {
    let (hdr_len, _, _, _, _) = mpdu_header_info(mpdu_no_fcs).ok()?;
    if (mpdu_no_fcs[1] & 0x40) == 0 || mpdu_no_fcs.len() < hdr_len + 16 {
        return None;
    }
    let (pn, key_id) = decode_sec_header(&mpdu_no_fcs[hdr_len..hdr_len + 8]).ok()?;
    let aad = build_aead_aad(mpdu_no_fcs, false, addr_override).ok()?;
    let nonce = ccmp128_nonce(mpdu_no_fcs, pn, addr_override.map(|a| a.1)).ok()?;
    let ct_end = mpdu_no_fcs.len() - 8;
    let mut pt = mpdu_no_fcs[hdr_len + 8..ct_end].to_vec();
    let exp_mic = ccmp128_core(aes, &aad, &nonce, &mut pt, false);
    if !ct_eq(&exp_mic, &mpdu_no_fcs[ct_end..]) {
        return None;
    }
    let mut out = Vec::with_capacity(hdr_len + pt.len());
    out.extend_from_slice(&mpdu_no_fcs[..hdr_len]);
    out[1] &= !0x40;
    out.extend_from_slice(&pt);
    Some((out, pn, key_id))
}

pub fn ccmp128_decrypt(
    tk: &[u8],
    mpdu_no_fcs: &[u8],
    addr_override: Option<([u8; 6], [u8; 6], [u8; 6])>,
) -> Option<(Vec<u8>, u64, u8)> {
    let aes = AesKey::new(tk);
    ccmp128_decrypt_with_key(&aes, mpdu_no_fcs, addr_override)
}

pub fn gcmp256_encrypt_with_key(
    aes: &AesKey,
    mpdu_no_fcs: &[u8],
    pn: u64,
    key_id: u8,
    addr_override: Option<([u8; 6], [u8; 6], [u8; 6])>,
) -> Result<Vec<u8>, String> {
    let (hdr_len, _, _, _, _) = mpdu_header_info(mpdu_no_fcs)?;
    let mut hdr = mpdu_no_fcs[..hdr_len].to_vec();
    hdr[1] |= 0x40;
    let aad = build_aead_aad(&hdr, false, addr_override)?;
    let nonce = gcmp256_nonce(&hdr, pn, addr_override.map(|a| a.1));
    let mut ct = mpdu_no_fcs[hdr_len..].to_vec();
    let mic = gcmp256_core(aes, &aad, &nonce, &mut ct, true);
    let mut out = Vec::with_capacity(hdr_len + 8 + ct.len() + 16);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&encode_sec_header(pn, key_id));
    out.extend_from_slice(&ct);
    out.extend_from_slice(&mic);
    Ok(out)
}

pub fn gcmp256_encrypt(
    tk: &[u8],
    mpdu_no_fcs: &[u8],
    pn: u64,
    key_id: u8,
    addr_override: Option<([u8; 6], [u8; 6], [u8; 6])>,
) -> Result<Vec<u8>, String> {
    let aes = AesKey::new(tk);
    gcmp256_encrypt_with_key(&aes, mpdu_no_fcs, pn, key_id, addr_override)
}

pub fn gcmp256_decrypt_with_key(
    aes: &AesKey,
    mpdu_no_fcs: &[u8],
    addr_override: Option<([u8; 6], [u8; 6], [u8; 6])>,
) -> Option<(Vec<u8>, u64, u8)> {
    let (hdr_len, _, _, _, _) = mpdu_header_info(mpdu_no_fcs).ok()?;
    if (mpdu_no_fcs[1] & 0x40) == 0 || mpdu_no_fcs.len() < hdr_len + 24 {
        return None;
    }
    let (pn, key_id) = decode_sec_header(&mpdu_no_fcs[hdr_len..hdr_len + 8]).ok()?;
    let aad = build_aead_aad(mpdu_no_fcs, false, addr_override).ok()?;
    let nonce = gcmp256_nonce(mpdu_no_fcs, pn, addr_override.map(|a| a.1));
    let ct_end = mpdu_no_fcs.len() - 16;
    let mut pt = mpdu_no_fcs[hdr_len + 8..ct_end].to_vec();
    let exp_mic = gcmp256_core(aes, &aad, &nonce, &mut pt, false);
    if !ct_eq(&exp_mic, &mpdu_no_fcs[ct_end..]) {
        return None;
    }
    let mut out = Vec::with_capacity(hdr_len + pt.len());
    out.extend_from_slice(&mpdu_no_fcs[..hdr_len]);
    out[1] &= !0x40;
    out.extend_from_slice(&pt);
    Some((out, pn, key_id))
}

pub fn gcmp256_decrypt(
    tk: &[u8],
    mpdu_no_fcs: &[u8],
    addr_override: Option<([u8; 6], [u8; 6], [u8; 6])>,
) -> Option<(Vec<u8>, u64, u8)> {
    let aes = AesKey::new(tk);
    gcmp256_decrypt_with_key(&aes, mpdu_no_fcs, addr_override)
}

// PMF 802.11w BIP-CMAC-128 & BIP-GMAC-256 MMIE (EID 76)
fn bip_aad(mgmt_mpdu: &[u8]) -> Vec<u8> {
    assert!(mgmt_mpdu.len() >= 24 && ((mgmt_mpdu[0] >> 2) & 0x3) == 0);
    let mut out = Vec::with_capacity(20);
    out.push(mgmt_mpdu[0]);
    out.push(mgmt_mpdu[1] & 0xC7);
    out.extend_from_slice(&mgmt_mpdu[4..22]);
    out
}

pub fn bip_sign_mgmt(igtk: &[u8], mgmt_mpdu: &[u8], key_id: u16, ipn: u64, gmac256: bool) -> Vec<u8> {
    let mic_len = if gmac256 { 16usize } else { 8usize };
    let ipn_le = ipn.to_le_bytes();
    let mut mmie_prefix = Vec::with_capacity(10);
    mmie_prefix.push(EID_MMIE);
    mmie_prefix.push((8 + mic_len) as u8);
    mmie_prefix.extend_from_slice(&key_id.to_le_bytes());
    mmie_prefix.extend_from_slice(&ipn_le[..6]);

    let mut auth_in = bip_aad(mgmt_mpdu);
    auth_in.extend_from_slice(&mgmt_mpdu[24..]);
    auth_in.extend_from_slice(&mmie_prefix);
    auth_in.extend(std::iter::repeat(0u8).take(mic_len));

    let mic: Vec<u8> = if gmac256 {
        let mut nonce = [0u8; 12];
        nonce[0..6].copy_from_slice(&mgmt_mpdu[10..16]);
        let ipn_be = ipn.to_be_bytes();
        nonce[6..12].copy_from_slice(&ipn_be[2..8]);
        let aes = AesKey::new(igtk);
        gcmp256_core(&aes, &auth_in, &nonce, &mut [], true).to_vec()
    } else {
        aes_cmac_128(igtk, &auth_in)[..8].to_vec()
    };
    let mut out = Vec::with_capacity(mgmt_mpdu.len() + 10 + mic_len);
    out.extend_from_slice(mgmt_mpdu);
    out.extend_from_slice(&mmie_prefix);
    out.extend_from_slice(&mic);
    out
}

pub fn bip_verify_mgmt(igtk: &[u8], mgmt_mpdu: &[u8], gmac256: bool) -> Option<(u16, u64)> {
    let mic_len = if gmac256 { 16usize } else { 8usize };
    let ie_len = 10 + mic_len;
    if mgmt_mpdu.len() < 24 + ie_len {
        return None;
    }
    let mmie = &mgmt_mpdu[mgmt_mpdu.len() - ie_len..];
    if mmie[0] != EID_MMIE || mmie[1] != (8 + mic_len) as u8 {
        return None;
    }
    let key_id = u16::from_le_bytes([mmie[2], mmie[3]]);
    let ipn = u64::from_le_bytes([mmie[4], mmie[5], mmie[6], mmie[7], mmie[8], mmie[9], 0, 0]);
    let got_mic = &mmie[10..];
    let mut auth_in = bip_aad(mgmt_mpdu);
    auth_in.extend_from_slice(&mgmt_mpdu[24..mgmt_mpdu.len() - ie_len]);
    auth_in.extend_from_slice(&mmie[..10]);
    auth_in.extend(std::iter::repeat(0u8).take(mic_len));
    let exp_mic: Vec<u8> = if gmac256 {
        let mut nonce = [0u8; 12];
        nonce[0..6].copy_from_slice(&mgmt_mpdu[10..16]);
        let ipn_be = ipn.to_be_bytes();
        nonce[6..12].copy_from_slice(&ipn_be[2..8]);
        let aes = AesKey::new(igtk);
        gcmp256_core(&aes, &auth_in, &nonce, &mut [], true).to_vec()
    } else {
        aes_cmac_128(igtk, &auth_in)[..8].to_vec()
    };
    if ct_eq(got_mic, &exp_mic) { Some((key_id, ipn)) } else { None }
}

// ===========================================================================
// 3. Pure-Rust NIST P-256 (Group 19) & P-384 (Group 20) Montgomery EC + SAE
// ===========================================================================
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct BigU<const N: usize>([u64; N]);

impl<const N: usize> BigU<N> {
    const ZERO: Self = Self([0u64; N]);

    fn one() -> Self {
        let mut a = [0u64; N];
        a[0] = 1;
        Self(a)
    }

    fn from_u64(v: u64) -> Self {
        let mut a = [0u64; N];
        a[0] = v;
        Self(a)
    }

    fn from_be_bytes(b: &[u8]) -> Self {
        assert_eq!(b.len(), N * 8);
        let mut a = [0u64; N];
        for i in 0..N {
            let off = (N - 1 - i) * 8;
            a[i] = u64::from_be_bytes([
                b[off], b[off + 1], b[off + 2], b[off + 3],
                b[off + 4], b[off + 5], b[off + 6], b[off + 7],
            ]);
        }
        Self(a)
    }

    fn to_be_bytes(&self) -> Vec<u8> {
        let mut out = vec![0u8; N * 8];
        for i in 0..N {
            let off = (N - 1 - i) * 8;
            out[off..off + 8].copy_from_slice(&self.0[i].to_be_bytes());
        }
        out
    }

    #[inline]
    fn is_zero(&self) -> bool {
        self.0.iter().all(|&x| x == 0)
    }

    #[inline]
    fn bit(&self, idx: usize) -> bool {
        let w = idx / 64;
        if w >= N { return false; }
        ((self.0[w] >> (idx % 64)) & 1) != 0
    }

    #[inline]
    fn cmp_limbs(&self, rhs: &Self) -> std::cmp::Ordering {
        for i in (0..N).rev() {
            if self.0[i] != rhs.0[i] {
                return self.0[i].cmp(&rhs.0[i]);
            }
        }
        std::cmp::Ordering::Equal
    }

    fn add_with_carry(&self, rhs: &Self) -> (Self, bool) {
        let mut out = [0u64; N];
        let mut c = 0u128;
        for i in 0..N {
            let s = (self.0[i] as u128) + (rhs.0[i] as u128) + c;
            out[i] = s as u64;
            c = s >> 64;
        }
        (Self(out), c != 0)
    }

    fn sub_with_borrow(&self, rhs: &Self) -> (Self, bool) {
        let mut out = [0u64; N];
        let mut b = 0i128;
        for i in 0..N {
            let d = (self.0[i] as i128) - (rhs.0[i] as i128) - b;
            if d < 0 {
                out[i] = (d + (1i128 << 64)) as u64;
                b = 1;
            } else {
                out[i] = d as u64;
                b = 0;
            }
        }
        (Self(out), b != 0)
    }

    fn shr1(&self) -> Self {
        let mut out = [0u64; N];
        for i in 0..N {
            let hi = if i + 1 < N { self.0[i + 1] << 63 } else { 0 };
            out[i] = (self.0[i] >> 1) | hi;
        }
        Self(out)
    }

    fn add_mod(&self, rhs: &Self, m: &Self) -> Self {
        let (sum, carry) = self.add_with_carry(rhs);
        if carry || sum.cmp_limbs(m) != std::cmp::Ordering::Less {
            sum.sub_with_borrow(m).0
        } else {
            sum
        }
    }

    fn sub_mod(&self, rhs: &Self, m: &Self) -> Self {
        let (diff, borrow) = self.sub_with_borrow(rhs);
        if borrow {
            diff.add_with_carry(m).0
        } else {
            diff
        }
    }

    fn from_be_bytes_mod(bytes: &[u8], m: &Self) -> Self {
        let mut acc = Self::ZERO;
        for &byte in bytes {
            for bit_i in (0..8).rev() {
                acc = acc.add_mod(&acc, m);
                if ((byte >> bit_i) & 1) != 0 {
                    acc = acc.add_mod(&Self::one(), m);
                }
            }
        }
        acc
    }
}

#[derive(Clone, Copy)]
struct MontCtx<const N: usize> {
    m: BigU<N>,
    m0_neg_inv: u64,
    r2: BigU<N>,
    one_m: BigU<N>,
}

impl<const N: usize> MontCtx<N> {
    fn new(m: BigU<N>) -> Self {
        let mut inv = 1u64;
        for _ in 0..6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(m.0[0].wrapping_mul(inv)));
        }
        let m0_neg_inv = inv.wrapping_neg();
        let mut r = BigU::one();
        for _ in 0..(64 * N) {
            r = r.add_mod(&r, &m);
        }
        let one_m = r;
        let mut r2 = r;
        for _ in 0..(64 * N) {
            r2 = r2.add_mod(&r2, &m);
        }
        Self { m, m0_neg_inv, r2, one_m }
    }

    #[inline]
    fn mont_mul(&self, a: &BigU<N>, b: &BigU<N>) -> BigU<N> {
        let mut t = [0u64; 8]; // supports N <= 6 cleanly
        for i in 0..N {
            let mut carry = 0u128;
            for j in 0..N {
                let prod = (a.0[i] as u128) * (b.0[j] as u128) + (t[j] as u128) + carry;
                t[j] = prod as u64;
                carry = prod >> 64;
            }
            let s = (t[N] as u128) + carry;
            t[N] = s as u64;
            t[N + 1] = (s >> 64) as u64;

            let q = t[0].wrapping_mul(self.m0_neg_inv);
            let mut carry2 = ((q as u128) * (self.m.0[0] as u128) + (t[0] as u128)) >> 64;
            for j in 1..N {
                let prod = (q as u128) * (self.m.0[j] as u128) + (t[j] as u128) + carry2;
                t[j - 1] = prod as u64;
                carry2 = prod >> 64;
            }
            let s2 = (t[N] as u128) + carry2;
            t[N - 1] = s2 as u64;
            t[N] = t[N + 1].wrapping_add((s2 >> 64) as u64);
            t[N + 1] = 0;
        }
        let mut res = [0u64; N];
        res.copy_from_slice(&t[..N]);
        let r = BigU(res);
        if t[N] != 0 || r.cmp_limbs(&self.m) != std::cmp::Ordering::Less {
            r.sub_with_borrow(&self.m).0
        } else {
            r
        }
    }

    #[inline]
    fn to_mont(&self, a: &BigU<N>) -> BigU<N> {
        self.mont_mul(a, &self.r2)
    }

    #[inline]
    fn from_mont(&self, a: &BigU<N>) -> BigU<N> {
        self.mont_mul(a, &BigU::one())
    }

    #[inline]
    fn add(&self, a: &BigU<N>, b: &BigU<N>) -> BigU<N> {
        a.add_mod(b, &self.m)
    }

    #[inline]
    fn sub(&self, a: &BigU<N>, b: &BigU<N>) -> BigU<N> {
        a.sub_mod(b, &self.m)
    }

    fn pow_mont(&self, base_m: &BigU<N>, exp: &BigU<N>) -> BigU<N> {
        let mut acc = self.one_m;
        let mut cur = *base_m;
        for bit_i in 0..(64 * N) {
            if exp.bit(bit_i) {
                acc = self.mont_mul(&acc, &cur);
            }
            cur = self.mont_mul(&cur, &cur);
        }
        acc
    }

    /// Modular inverse in Montgomery form via Fermat's Little Theorem (`a^(m-2) mod m`).
    fn inv_mont(&self, a_m: &BigU<N>) -> BigU<N> {
        let exp = self.m.sub_with_borrow(&BigU::from_u64(2)).0;
        self.pow_mont(a_m, &exp)
    }
}

#[derive(Clone, Copy)]
struct JacPoint<const N: usize> {
    x: BigU<N>,
    y: BigU<N>,
    z: BigU<N>, // z == 0 represents point at infinity
}

#[derive(Clone, Copy)]
struct Curve<const N: usize> {
    group_id: u16,
    fp: MontCtx<N>,
    a_m: BigU<N>,
    b_m: BigU<N>,
    z_m: BigU<N>, // RFC 9380 SSWU non-square constant in Mont form
    r: BigU<N>,
    sqrt_exp: BigU<N>, // (p + 1) / 4 (both P-256 and P-384 satisfy p == 3 mod 4)
    hash_alg: HashAlg,
}

impl<const N: usize> Curve<N> {
    fn new(group_id: u16, p: BigU<N>, a: BigU<N>, b: BigU<N>, r: BigU<N>, z: BigU<N>, hash_alg: HashAlg) -> Self {
        let fp = MontCtx::new(p);
        let a_m = fp.to_mont(&a);
        let b_m = fp.to_mont(&b);
        let z_m = fp.to_mont(&z);
        let (p_plus_1, carry) = p.add_with_carry(&BigU::one());
        let mut half = p_plus_1.shr1();
        if carry { half.0[N - 1] |= 1u64 << 63; }
        let sqrt_exp = half.shr1();
        Self { group_id, fp, a_m, b_m, z_m, r, sqrt_exp, hash_alg }
    }

    fn is_on_curve_affine(&self, x: &BigU<N>, y: &BigU<N>) -> bool {
        if x.cmp_limbs(&self.fp.m) != std::cmp::Ordering::Less
            || y.cmp_limbs(&self.fp.m) != std::cmp::Ordering::Less
        {
            return false;
        }
        let xm = self.fp.to_mont(x);
        let ym = self.fp.to_mont(y);
        let y2 = self.fp.mont_mul(&ym, &ym);
        let x2 = self.fp.mont_mul(&xm, &xm);
        let x3 = self.fp.mont_mul(&x2, &xm);
        let ax = self.fp.mont_mul(&self.a_m, &xm);
        let rhs = self.fp.add(&self.fp.add(&x3, &ax), &self.b_m);
        y2 == rhs
    }

    fn to_jac(&self, pt: (BigU<N>, BigU<N>)) -> JacPoint<N> {
        JacPoint { x: self.fp.to_mont(&pt.0), y: self.fp.to_mont(&pt.1), z: self.fp.one_m }
    }

    fn to_affine(&self, p: JacPoint<N>) -> Option<(BigU<N>, BigU<N>)> {
        if p.z.is_zero() {
            return None;
        }
        let z_inv = self.fp.inv_mont(&p.z);
        let z_inv2 = self.fp.mont_mul(&z_inv, &z_inv);
        let z_inv3 = self.fp.mont_mul(&z_inv2, &z_inv);
        let x = self.fp.from_mont(&self.fp.mont_mul(&p.x, &z_inv2));
        let y = self.fp.from_mont(&self.fp.mont_mul(&p.y, &z_inv3));
        Some((x, y))
    }

    fn jac_double(&self, p: JacPoint<N>) -> JacPoint<N> {
        if p.z.is_zero() || p.y.is_zero() {
            return JacPoint { x: BigU::ZERO, y: BigU::ZERO, z: BigU::ZERO };
        }
        let fp = &self.fp;
        let xx = fp.mont_mul(&p.x, &p.x);
        let yy = fp.mont_mul(&p.y, &p.y);
        let yyyy = fp.mont_mul(&yy, &yy);
        let zz = fp.mont_mul(&p.z, &p.z);
        let zzzz = fp.mont_mul(&zz, &zz);
        // S = 4 * X * Y^2
        let xyy = fp.mont_mul(&p.x, &yy);
        let s2 = fp.add(&xyy, &xyy);
        let s = fp.add(&s2, &s2);
        // M = 3 * X^2 + a * Z^4
        let xx3 = fp.add(&fp.add(&xx, &xx), &xx);
        let az4 = fp.mont_mul(&self.a_m, &zzzz);
        let m = fp.add(&xx3, &az4);
        // X' = M^2 - 2*S
        let m2 = fp.mont_mul(&m, &m);
        let x3 = fp.sub(&fp.sub(&m2, &s), &s);
        // Y' = M * (S - X') - 8 * Y^4
        let y4_2 = fp.add(&yyyy, &yyyy);
        let y4_4 = fp.add(&y4_2, &y4_2);
        let y4_8 = fp.add(&y4_4, &y4_4);
        let y3 = fp.sub(&fp.mont_mul(&m, &fp.sub(&s, &x3)), &y4_8);
        // Z' = 2 * Y * Z
        let yz = fp.mont_mul(&p.y, &p.z);
        let z3 = fp.add(&yz, &yz);
        JacPoint { x: x3, y: y3, z: z3 }
    }

    fn jac_add(&self, p: JacPoint<N>, q: JacPoint<N>) -> JacPoint<N> {
        if p.z.is_zero() { return q; }
        if q.z.is_zero() { return p; }
        let fp = &self.fp;
        let z1z1 = fp.mont_mul(&p.z, &p.z);
        let z2z2 = fp.mont_mul(&q.z, &q.z);
        let u1 = fp.mont_mul(&p.x, &z2z2);
        let u2 = fp.mont_mul(&q.x, &z1z1);
        let s1 = fp.mont_mul(&p.y, &fp.mont_mul(&q.z, &z2z2));
        let s2 = fp.mont_mul(&q.y, &fp.mont_mul(&p.z, &z1z1));
        if u1 == u2 {
            if s1 == s2 {
                return self.jac_double(p);
            }
            return JacPoint { x: BigU::ZERO, y: BigU::ZERO, z: BigU::ZERO };
        }
        let h = fp.sub(&u2, &u1);
        let r = fp.sub(&s2, &s1);
        let hh = fp.mont_mul(&h, &h);
        let hhh = fp.mont_mul(&h, &hh);
        let v = fp.mont_mul(&u1, &hh);
        let x3 = fp.sub(&fp.sub(&fp.mont_mul(&r, &r), &hhh), &fp.add(&v, &v));
        let y3 = fp.sub(&fp.mont_mul(&r, &fp.sub(&v, &x3)), &fp.mont_mul(&s1, &hhh));
        let z3 = fp.mont_mul(&fp.mont_mul(&p.z, &q.z), &h);
        JacPoint { x: x3, y: y3, z: z3 }
    }

    fn point_add(&self, a: (BigU<N>, BigU<N>), b: (BigU<N>, BigU<N>)) -> Option<(BigU<N>, BigU<N>)> {
        self.to_affine(self.jac_add(self.to_jac(a), self.to_jac(b)))
    }

    fn point_neg(&self, a: (BigU<N>, BigU<N>)) -> (BigU<N>, BigU<N>) {
        if a.1.is_zero() { a } else { (a.0, self.fp.m.sub_with_borrow(&a.1).0) }
    }

    fn scalar_mul(&self, k: &BigU<N>, pt: (BigU<N>, BigU<N>)) -> Option<(BigU<N>, BigU<N>)> {
        if k.is_zero() { return None; }
        let mut acc = JacPoint { x: BigU::ZERO, y: BigU::ZERO, z: BigU::ZERO };
        let mut cur = self.to_jac(pt);
        for bit_i in 0..(64 * N) {
            if k.bit(bit_i) {
                acc = self.jac_add(acc, cur);
            }
            cur = self.jac_double(cur);
        }
        self.to_affine(acc)
    }

    /// RFC 9380 §6.6.2 / IEEE 802.11-2020 §12.4.4.2.3 Simplified SWU map to curve.
    fn sswu(&self, u: BigU<N>) -> (BigU<N>, BigU<N>) {
        let fp = &self.fp;
        let u_lsb = u.0[0] & 1;
        let um = fp.to_mont(&u);
        let u2 = fp.mont_mul(&um, &um);
        let zu2 = fp.mont_mul(&self.z_m, &u2);
        let m = fp.add(&fp.mont_mul(&zu2, &zu2), &zu2);
        let x1 = if m.is_zero() {
            let za_inv = fp.inv_mont(&fp.mont_mul(&self.z_m, &self.a_m));
            fp.mont_mul(&self.b_m, &za_inv)
        } else {
            let t = fp.inv_mont(&m);
            let neg_b = fp.sub(&BigU::ZERO, &self.b_m);
            let a_inv = fp.inv_mont(&self.a_m);
            let coeff = fp.mont_mul(&neg_b, &a_inv);
            fp.mont_mul(&coeff, &fp.add(&fp.one_m, &t))
        };
        let eval_g = |xm: &BigU<N>| -> BigU<N> {
            let x2 = fp.mont_mul(xm, xm);
            let x3 = fp.mont_mul(&x2, xm);
            fp.add(&fp.add(&x3, &fp.mont_mul(&self.a_m, xm)), &self.b_m)
        };
        let gx1 = eval_g(&x1);
        let v1 = fp.pow_mont(&gx1, &self.sqrt_exp);
        let (xm, ym) = if fp.mont_mul(&v1, &v1) == gx1 {
            (x1, v1)
        } else {
            let x2 = fp.mont_mul(&zu2, &x1);
            let gx2 = eval_g(&x2);
            let v2 = fp.pow_mont(&gx2, &self.sqrt_exp);
            (x2, v2)
        };
        let x = fp.from_mont(&xm);
        let mut y = fp.from_mont(&ym);
        if (y.0[0] & 1) != u_lsb {
            y = self.fp.m.sub_with_borrow(&y).0;
        }
        debug_assert!(self.is_on_curve_affine(&x, &y));
        (x, y)
    }

    fn derive_pt_h2e(&self, ssid: &[u8], passphrase: &str) -> (BigU<N>, BigU<N>) {
        let pwd_seed = hkdf_extract(self.hash_alg, ssid, passphrase.as_bytes());
        let prime_len = N * 8;
        let ext_len = prime_len + prime_len / 2;
        let b1 = hkdf_expand(self.hash_alg, &pwd_seed, b"SAE Hash to Element u1 P1", ext_len);
        let b2 = hkdf_expand(self.hash_alg, &pwd_seed, b"SAE Hash to Element u2 P2", ext_len);
        let u1 = BigU::from_be_bytes_mod(&b1, &self.fp.m);
        let u2 = BigU::from_be_bytes_mod(&b2, &self.fp.m);
        self.point_add(self.sswu(u1), self.sswu(u2)).expect("H2E PT valid")
    }

    fn derive_pwe_h2e(&self, pt: (BigU<N>, BigU<N>), mac1: &[u8; 6], mac2: &[u8; 6]) -> (BigU<N>, BigU<N>) {
        let mut addrs = [0u8; 12];
        if mac1 >= mac2 {
            addrs[..6].copy_from_slice(mac1);
            addrs[6..].copy_from_slice(mac2);
        } else {
            addrs[..6].copy_from_slice(mac2);
            addrs[6..].copy_from_slice(mac1);
        }
        let salt = vec![0u8; self.hash_alg.digest_len()];
        let val_bytes = hkdf_extract(self.hash_alg, &salt, &addrs);
        let r_m1 = self.r.sub_with_borrow(&BigU::one()).0;
        let val = BigU::from_be_bytes_mod(&val_bytes, &r_m1).add_with_carry(&BigU::one()).0;
        self.scalar_mul(&val, pt).expect("H2E PWE valid")
    }

    fn derive_pwe_hp(&self, passphrase: &str, mac1: &[u8; 6], mac2: &[u8; 6]) -> Result<(BigU<N>, BigU<N>), String> {
        let mut addrs = [0u8; 12];
        if mac1 >= mac2 {
            addrs[..6].copy_from_slice(mac1);
            addrs[6..].copy_from_slice(mac2);
        } else {
            addrs[..6].copy_from_slice(mac2);
            addrs[6..].copy_from_slice(mac1);
        }
        let p_bytes = self.fp.m.to_be_bytes();
        let p_bits = (N * 64) as u16;
        let mut found: Option<(BigU<N>, BigU<N>)> = None;
        for counter in 1u8..=40 {
            let mut ikm = passphrase.as_bytes().to_vec();
            ikm.push(counter);
            let seed = hkdf_extract(self.hash_alg, &addrs, &ikm);
            let kb = kdf_hash(self.hash_alg, &seed, b"SAE Hunting and Pecking", &p_bytes, p_bits);
            let x = BigU::from_be_bytes(&kb);
            if x.cmp_limbs(&self.fp.m) == std::cmp::Ordering::Less {
                let xm = self.fp.to_mont(&x);
                let x2 = self.fp.mont_mul(&xm, &xm);
                let rhs = self.fp.add(
                    &self.fp.add(&self.fp.mont_mul(&x2, &xm), &self.fp.mont_mul(&self.a_m, &xm)),
                    &self.b_m,
                );
                let ym = self.fp.pow_mont(&rhs, &self.sqrt_exp);
                if self.fp.mont_mul(&ym, &ym) == rhs && found.is_none() {
                    let mut y = self.fp.from_mont(&ym);
                    if ((y.0[0] & 1) as u8) != (seed[seed.len() - 1] & 1) {
                        y = self.fp.m.sub_with_borrow(&y).0;
                    }
                    found = Some((x, y));
                }
            }
        }
        found.ok_or_else(|| "SAE hunting-and-pecking failed".into())
    }

    fn encode_point(&self, pt: (BigU<N>, BigU<N>)) -> Vec<u8> {
        let mut out = pt.0.to_be_bytes();
        out.extend_from_slice(&pt.1.to_be_bytes());
        out
    }

    fn decode_point(&self, raw: &[u8]) -> Result<(BigU<N>, BigU<N>), String> {
        let pl = N * 8;
        if raw.len() != 2 * pl {
            return Err("invalid EC point length".into());
        }
        let x = BigU::from_be_bytes(&raw[..pl]);
        let y = BigU::from_be_bytes(&raw[pl..]);
        if !self.is_on_curve_affine(&x, &y) {
            return Err("EC point not on curve".into());
        }
        Ok((x, y))
    }

    fn random_scalar(&self) -> BigU<N> {
        let two = BigU::from_u64(2);
        loop {
            let mut b = vec![0u8; N * 8];
            fill_random(&mut b);
            let v = BigU::from_be_bytes_mod(&b, &self.r);
            if v.cmp_limbs(&two) != std::cmp::Ordering::Less
                && v.cmp_limbs(&self.r) == std::cmp::Ordering::Less
            {
                return v;
            }
        }
    }
}

fn p256_curve() -> Curve<4> {
    Curve::new(
        19,
        BigU([0xFFFF_FFFF_FFFF_FFFF, 0x0000_0000_FFFF_FFFF, 0x0000_0000_0000_0000, 0xFFFF_FFFF_0000_0001]),
        BigU([0xFFFF_FFFF_FFFF_FFFC, 0x0000_0000_FFFF_FFFF, 0x0000_0000_0000_0000, 0xFFFF_FFFF_0000_0001]),
        BigU([0x3BCE_3C3E_27D2_604B, 0x651D_06B0_CC53_B0F6, 0xB3EB_BD55_7698_86BC, 0x5AC6_35D8_AA3A_93E7]),
        BigU([0xF3B9_CAC2_FC63_2551, 0xBCE6_FAAD_A717_9E84, 0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF_0000_0000]),
        BigU([0xFFFF_FFFF_FFFF_FFF5, 0x0000_0000_FFFF_FFFF, 0x0000_0000_0000_0000, 0xFFFF_FFFF_0000_0001]),
        HashAlg::Sha256,
    )
}

fn p384_curve() -> Curve<6> {
    Curve::new(
        20,
        BigU([
            0x0000_0000_FFFF_FFFF, 0xFFFF_FFFF_0000_0000, 0xFFFF_FFFF_FFFF_FFFE,
            0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFF,
        ]),
        BigU([
            0x0000_0000_FFFF_FFFC, 0xFFFF_FFFF_0000_0000, 0xFFFF_FFFF_FFFF_FFFE,
            0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFF,
        ]),
        BigU([
            0x2A85_C8ED_D3EC_2AEF, 0xC656_398D_8A2E_D19D, 0x0314_088F_5013_875A,
            0x181D_9C6E_FE81_4112, 0x988E_056B_E3F8_2D19, 0xB331_2FA7_E23E_E7E4,
        ]),
        BigU([
            0xECEC_196A_CCC5_2973, 0x581A_0DB2_48B0_A77A, 0xC763_4D81_F437_2DDF,
            0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFF,
        ]),
        BigU([
            0x0000_0000_FFFF_FFF3, 0xFFFF_FFFF_0000_0000, 0xFFFF_FFFF_FFFF_FFFE,
            0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFF,
        ]),
        HashAlg::Sha384,
    )
}

#[derive(Clone)]
struct SaeCore<const N: usize> {
    curve: Curve<N>,
    pwe: (BigU<N>, BigU<N>),
    rand: BigU<N>,
    scalar: BigU<N>,
    element: (BigU<N>, BigU<N>),
    peer_scalar: BigU<N>,
    peer_element: (BigU<N>, BigU<N>),
    send_confirm: u16,
    kck: Vec<u8>,
    pmk: Vec<u8>,
    pmkid: Vec<u8>,
    confirmed: bool,
}

impl<const N: usize> SaeCore<N> {
    fn new(curve: Curve<N>, pwe: (BigU<N>, BigU<N>)) -> Self {
        Self {
            curve,
            pwe,
            rand: BigU::ZERO,
            scalar: BigU::ZERO,
            element: (BigU::ZERO, BigU::ZERO),
            peer_scalar: BigU::ZERO,
            peer_element: (BigU::ZERO, BigU::ZERO),
            send_confirm: 0,
            kck: Vec::new(),
            pmk: Vec::new(),
            pmkid: Vec::new(),
            confirmed: false,
        }
    }

    fn make_commit(&mut self) -> Vec<u8> {
        let two = BigU::from_u64(2);
        loop {
            let r = self.curve.random_scalar();
            let m = self.curve.random_scalar();
            let s = r.add_mod(&m, &self.curve.r);
            if s.cmp_limbs(&two) != std::cmp::Ordering::Less
                && s.cmp_limbs(&self.curve.r) == std::cmp::Ordering::Less
            {
                if let Some(mp) = self.curve.scalar_mul(&m, self.pwe) {
                    let elem = self.curve.point_neg(mp);
                    self.rand = r;
                    self.scalar = s;
                    self.element = elem;
                    break;
                }
            }
        }
        let mut out = Vec::with_capacity(2 + 3 * N * 8);
        out.extend_from_slice(&self.curve.group_id.to_le_bytes());
        out.extend_from_slice(&self.scalar.to_be_bytes());
        out.extend_from_slice(&self.curve.encode_point(self.element));
        out
    }

    fn process_peer_commit(&mut self, body: &[u8]) -> Result<(), String> {
        let pl = N * 8;
        let need = 2 + 3 * pl;
        if body.len() < need {
            return Err("truncated SAE Commit".into());
        }
        let gid = u16::from_le_bytes([body[0], body[1]]);
        if gid != self.curve.group_id {
            return Err(format!("unexpected SAE group {gid}"));
        }
        let ps = BigU::from_be_bytes(&body[2..2 + pl]);
        let two = BigU::from_u64(2);
        if ps.cmp_limbs(&two) == std::cmp::Ordering::Less
            || ps.cmp_limbs(&self.curve.r) != std::cmp::Ordering::Less
        {
            return Err("invalid peer SAE scalar".into());
        }
        let pe = self.curve.decode_point(&body[2 + pl..need])?;
        if ps == self.scalar && pe == self.element {
            return Err("reflected SAE Commit rejected".into());
        }
        self.peer_scalar = ps;
        self.peer_element = pe;
        let sp = self.curve.scalar_mul(&ps, self.pwe).ok_or("degenerate SAE s*PWE")?;
        let base = self.curve.point_add(sp, pe).ok_or("degenerate SAE base")?;
        let shared = self.curve.scalar_mul(&self.rand, base).ok_or("degenerate SAE shared")?;
        let k_bytes = shared.0.to_be_bytes();
        let salt = vec![0u8; self.curve.hash_alg.digest_len()];
        let keyseed = hkdf_extract(self.curve.hash_alg, &salt, &k_bytes);
        let ctx = self.scalar.add_mod(&ps, &self.curve.r).to_be_bytes();
        let hlen = self.curve.hash_alg.digest_len();
        let kck_pmk = kdf_hash(self.curve.hash_alg, &keyseed, b"SAE KCK and PMK", &ctx, (hlen * 16) as u16);
        self.kck = kck_pmk[..hlen].to_vec();
        self.pmk = kck_pmk[hlen..].to_vec();
        self.pmkid = ctx[..16].to_vec();
        Ok(())
    }

    fn confirm_mac(&self, sc: u16, s1: &BigU<N>, e1: (BigU<N>, BigU<N>), s2: &BigU<N>, e2: (BigU<N>, BigU<N>)) -> Vec<u8> {
        let mut msg = Vec::with_capacity(2 + 6 * N * 8);
        msg.extend_from_slice(&sc.to_le_bytes());
        msg.extend_from_slice(&s1.to_be_bytes());
        msg.extend_from_slice(&self.curve.encode_point(e1));
        msg.extend_from_slice(&s2.to_be_bytes());
        msg.extend_from_slice(&self.curve.encode_point(e2));
        hmac(self.curve.hash_alg, &self.kck, &msg)
    }

    fn make_confirm(&mut self) -> Vec<u8> {
        self.send_confirm = self.send_confirm.wrapping_add(1);
        let mac = self.confirm_mac(self.send_confirm, &self.scalar, self.element, &self.peer_scalar, self.peer_element);
        let mut out = Vec::with_capacity(2 + mac.len());
        out.extend_from_slice(&self.send_confirm.to_le_bytes());
        out.extend_from_slice(&mac);
        out
    }

    fn verify_peer_confirm(&mut self, body: &[u8]) -> bool {
        let hlen = self.curve.hash_alg.digest_len();
        if body.len() < 2 + hlen || self.kck.is_empty() {
            return false;
        }
        let sc = u16::from_le_bytes([body[0], body[1]]);
        let got = &body[2..2 + hlen];
        let exp = self.confirm_mac(sc, &self.peer_scalar, self.peer_element, &self.scalar, self.element);
        let ok = ct_eq(got, &exp);
        if ok {
            self.confirmed = true;
        }
        ok
    }
}

#[derive(Clone)]
enum SaeSessionInner {
    P256(Box<SaeCore<4>>),
    P384(Box<SaeCore<6>>),
}

#[derive(Clone)]
pub struct SaeSession(SaeSessionInner);

impl SaeSession {
    pub fn new_h2e(group_id: u16, ssid: &[u8], passphrase: &str, mac1: &[u8; 6], mac2: &[u8; 6]) -> Result<Self, String> {
        match group_id {
            19 => {
                let c = p256_curve();
                let pt = c.derive_pt_h2e(ssid, passphrase);
                let pwe = c.derive_pwe_h2e(pt, mac1, mac2);
                Ok(Self(SaeSessionInner::P256(Box::new(SaeCore::new(c, pwe)))))
            }
            20 => {
                let c = p384_curve();
                let pt = c.derive_pt_h2e(ssid, passphrase);
                let pwe = c.derive_pwe_h2e(pt, mac1, mac2);
                Ok(Self(SaeSessionInner::P384(Box::new(SaeCore::new(c, pwe)))))
            }
            _ => Err(format!("unsupported SAE group {group_id}")),
        }
    }

    pub fn new_hp(group_id: u16, passphrase: &str, mac1: &[u8; 6], mac2: &[u8; 6]) -> Result<Self, String> {
        match group_id {
            19 => {
                let c = p256_curve();
                let pwe = c.derive_pwe_hp(passphrase, mac1, mac2)?;
                Ok(Self(SaeSessionInner::P256(Box::new(SaeCore::new(c, pwe)))))
            }
            20 => {
                let c = p384_curve();
                let pwe = c.derive_pwe_hp(passphrase, mac1, mac2)?;
                Ok(Self(SaeSessionInner::P384(Box::new(SaeCore::new(c, pwe)))))
            }
            _ => Err(format!("unsupported SAE group {group_id}")),
        }
    }

    pub fn make_commit(&mut self) -> Vec<u8> {
        match &mut self.0 {
            SaeSessionInner::P256(s) => s.make_commit(),
            SaeSessionInner::P384(s) => s.make_commit(),
        }
    }

    pub fn process_peer_commit(&mut self, body: &[u8]) -> Result<(), String> {
        match &mut self.0 {
            SaeSessionInner::P256(s) => s.process_peer_commit(body),
            SaeSessionInner::P384(s) => s.process_peer_commit(body),
        }
    }

    pub fn make_confirm(&mut self) -> Vec<u8> {
        match &mut self.0 {
            SaeSessionInner::P256(s) => s.make_confirm(),
            SaeSessionInner::P384(s) => s.make_confirm(),
        }
    }

    pub fn verify_peer_confirm(&mut self, body: &[u8]) -> bool {
        match &mut self.0 {
            SaeSessionInner::P256(s) => s.verify_peer_confirm(body),
            SaeSessionInner::P384(s) => s.verify_peer_confirm(body),
        }
    }

    pub fn pmk(&self) -> &[u8] {
        match &self.0 {
            SaeSessionInner::P256(s) => &s.pmk,
            SaeSessionInner::P384(s) => &s.pmk,
        }
    }

    pub fn pmkid(&self) -> &[u8] {
        match &self.0 {
            SaeSessionInner::P256(s) => &s.pmkid,
            SaeSessionInner::P384(s) => &s.pmkid,
        }
    }
}

// ===========================================================================
// 4. RSN / RSNX IEs, KDEs (incl. MLO KDEs), & 4-Way EAPOL-Key Framing
// ===========================================================================
pub fn build_rsn_ie(mode: &str, pmf_mode: Option<&str>) -> Result<Vec<u8>, String> {
    if mode == "open" {
        return Ok(Vec::new());
    }
    let pmf = pmf_mode.unwrap_or(match mode {
        "wpa3" | "wpa3-gcmp256" => "required",
        "transition" => "capable",
        _ => "disabled",
    });
    let pmf = crate::config::pmf_mode_named(pmf)?;
    let rsn_caps: u16 = match pmf {
        "required" => RSN_CAP_MFPC | RSN_CAP_MFPR,
        "capable" => RSN_CAP_MFPC,
        _ => 0,
    };
    let mut body = Vec::new();
    match mode {
        "wpa2" => {
            body.extend_from_slice(&1u16.to_le_bytes());
            body.extend_from_slice(&SUITE_CCMP_128);
            body.extend_from_slice(&1u16.to_le_bytes());
            body.extend_from_slice(&SUITE_CCMP_128);
            body.extend_from_slice(&1u16.to_le_bytes());
            body.extend_from_slice(&AKM_PSK);
            body.extend_from_slice(&rsn_caps.to_le_bytes());
            if pmf != "disabled" {
                body.extend_from_slice(&0u16.to_le_bytes());
                body.extend_from_slice(&SUITE_BIP_CMAC_128);
            }
        }
        "transition" => {
            let eff = rsn_caps | RSN_CAP_MFPC;
            body.extend_from_slice(&1u16.to_le_bytes());
            body.extend_from_slice(&SUITE_CCMP_128);
            body.extend_from_slice(&1u16.to_le_bytes());
            body.extend_from_slice(&SUITE_CCMP_128);
            body.extend_from_slice(&2u16.to_le_bytes());
            body.extend_from_slice(&AKM_PSK);
            body.extend_from_slice(&AKM_SAE);
            body.extend_from_slice(&eff.to_le_bytes());
            body.extend_from_slice(&0u16.to_le_bytes());
            body.extend_from_slice(&SUITE_BIP_CMAC_128);
        }
        "wpa3" => {
            body.extend_from_slice(&1u16.to_le_bytes());
            body.extend_from_slice(&SUITE_CCMP_128);
            body.extend_from_slice(&1u16.to_le_bytes());
            body.extend_from_slice(&SUITE_CCMP_128);
            body.extend_from_slice(&1u16.to_le_bytes());
            body.extend_from_slice(&AKM_SAE);
            body.extend_from_slice(&(RSN_CAP_MFPC | RSN_CAP_MFPR).to_le_bytes());
            body.extend_from_slice(&0u16.to_le_bytes());
            body.extend_from_slice(&SUITE_BIP_CMAC_128);
        }
        "wpa3-gcmp256" => {
            body.extend_from_slice(&1u16.to_le_bytes());
            body.extend_from_slice(&SUITE_GCMP_256);
            body.extend_from_slice(&1u16.to_le_bytes());
            body.extend_from_slice(&SUITE_GCMP_256);
            body.extend_from_slice(&1u16.to_le_bytes());
            body.extend_from_slice(&AKM_SAE_EXT_KEY);
            body.extend_from_slice(&(RSN_CAP_MFPC | RSN_CAP_MFPR).to_le_bytes());
            body.extend_from_slice(&0u16.to_le_bytes());
            body.extend_from_slice(&SUITE_BIP_GMAC_256);
        }
        _ => return Err(format!("unsupported security mode: {mode}")),
    }
    let mut ie = Vec::with_capacity(2 + body.len());
    ie.push(EID_RSN);
    ie.push(body.len() as u8);
    ie.extend_from_slice(&body);
    Ok(ie)
}

/// Parse the 16-bit RSN Capabilities field from an IEEE 802.11 RSN IE body (`EID_RSN = 48`).
pub fn parse_rsn_caps(body: &[u8]) -> Option<u16> {
    if body.len() < 8 || u16::from_le_bytes([body[0], body[1]]) != 1 {
        return None;
    }
    let pw_cnt = usize::from(u16::from_le_bytes([body[6], body[7]]));
    let akm_off = 8usize.checked_add(pw_cnt.checked_mul(4)?)?;
    if akm_off + 2 > body.len() {
        return None;
    }
    let akm_cnt = usize::from(u16::from_le_bytes([body[akm_off], body[akm_off + 1]]));
    let cap_off = akm_off + 2 + akm_cnt.checked_mul(4)?;
    if cap_off + 2 > body.len() {
        return None;
    }
    Some(u16::from_le_bytes([body[cap_off], body[cap_off + 1]]))
}

/// Find `EID_RSN` in a management IE list and return its 16-bit RSN Capabilities field.
pub fn rsn_caps_from_ies(ies: &[u8]) -> Option<u16> {
    let mut pos = 0usize;
    while pos + 2 <= ies.len() {
        let eid = ies[pos];
        let elen = usize::from(ies[pos + 1]);
        if pos + 2 + elen > ies.len() {
            break;
        }
        if eid == EID_RSN {
            return parse_rsn_caps(&ies[pos + 2..pos + 2 + elen]);
        }
        pos += 2 + elen;
    }
    None
}

pub fn build_rsnx_ie(mode: &str) -> Vec<u8> {
    if matches!(mode, "wpa3" | "wpa3-gcmp256" | "transition") {
        vec![EID_RSNX, 1, RSNX_SAE_H2E]
    } else {
        Vec::new()
    }
}

pub fn build_kde(data_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + payload.len());
    out.push(EID_VENDOR);
    out.push((4 + payload.len()) as u8);
    out.extend_from_slice(&RSN_OUI);
    out.push(data_type);
    out.extend_from_slice(payload);
    out
}

pub fn build_gtk_kde(key_id: u8, gtk: &[u8], tx: bool) -> Vec<u8> {
    let mut p = Vec::with_capacity(2 + gtk.len());
    p.push((key_id & 0x3) | if tx { 0x04 } else { 0 });
    p.push(0x00);
    p.extend_from_slice(gtk);
    build_kde(KDE_GTK, &p)
}

pub fn build_igtk_kde(key_id: u16, ipn: u64, igtk: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(8 + igtk.len());
    p.extend_from_slice(&key_id.to_le_bytes());
    p.extend_from_slice(&ipn.to_le_bytes()[..6]);
    p.extend_from_slice(igtk);
    build_kde(KDE_IGTK, &p)
}

pub fn build_mlo_gtk_kde(link_id: u8, key_id: u8, pn: u64, gtk: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(7 + gtk.len());
    p.push((key_id & 0x3) | ((link_id & 0xF) << 4));
    p.extend_from_slice(&pn.to_le_bytes()[..6]);
    p.extend_from_slice(gtk);
    build_kde(KDE_MLO_GTK, &p)
}

pub fn build_mlo_igtk_kde(link_id: u8, key_id: u16, ipn: u64, igtk: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(9 + igtk.len());
    p.extend_from_slice(&key_id.to_le_bytes());
    p.extend_from_slice(&ipn.to_le_bytes()[..6]);
    p.push((link_id & 0xF) << 4);
    p.extend_from_slice(igtk);
    build_kde(KDE_MLO_IGTK, &p)
}

pub fn build_mlo_link_kde(link_id: u8, link_mac: &[u8; 6], rsne: &[u8], rsnxe: &[u8]) -> Vec<u8> {
    let info = (link_id & 0xF)
        | if !rsne.is_empty() { 0x10 } else { 0 }
        | if !rsnxe.is_empty() { 0x20 } else { 0 };
    let mut p = Vec::with_capacity(7 + rsne.len() + rsnxe.len());
    p.push(info);
    p.extend_from_slice(link_mac);
    p.extend_from_slice(rsne);
    p.extend_from_slice(rsnxe);
    build_kde(KDE_MLO_LINK, &p)
}

pub fn pad_key_data(data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    if out.len() < 16 || (out.len() % 8) != 0 {
        out.push(0xDD);
        while out.len() < 16 || (out.len() % 8) != 0 {
            out.push(0x00);
        }
    }
    out
}

pub fn parse_kdes(buf: &[u8]) -> Vec<(u8, Option<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        let eid = buf[pos];
        if eid == EID_VENDOR && (pos + 1 >= buf.len() || buf[pos + 1] == 0) {
            break;
        }
        if pos + 2 > buf.len() {
            break;
        }
        let elen = buf[pos + 1] as usize;
        let end = (pos + 2 + elen).min(buf.len());
        let body = &buf[pos + 2..end];
        if eid == EID_VENDOR && body.len() >= 4 && body[..3] == RSN_OUI {
            out.push((eid, Some(body[3]), body[4..].to_vec()));
        } else {
            out.push((eid, None, body.to_vec()));
        }
        pos += 2 + elen;
    }
    out
}

pub fn eapol_mic_len(mode: &str) -> usize {
    if mode == "wpa3-gcmp256" { 24 } else { 16 }
}

pub fn eapol_key_version(mode: &str) -> u16 {
    if mode == "wpa2" { 2 } else { 0 }
}

pub fn compute_eapol_mic(mode: &str, kck: &[u8], zero_frame: &[u8]) -> Vec<u8> {
    match mode {
        "wpa2" => hmac(HashAlg::Sha1, kck, zero_frame)[..16].to_vec(),
        "wpa3" => aes_cmac_128(kck, zero_frame).to_vec(),
        "wpa3-gcmp256" => hmac(HashAlg::Sha384, kck, zero_frame)[..24].to_vec(),
        _ => Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_eapol_key(
    mode: &str,
    key_info: u16,
    key_len: u16,
    replay: u64,
    nonce: &[u8; 32],
    key_rsc: &[u8; 8],
    key_data: &[u8],
    kck: Option<&[u8]>,
) -> Vec<u8> {
    let mlen = eapol_mic_len(mode);
    let mut prefix = Vec::with_capacity(77);
    prefix.push(2u8); // RSN Key Descriptor
    prefix.extend_from_slice(&key_info.to_be_bytes());
    prefix.extend_from_slice(&key_len.to_be_bytes());
    prefix.extend_from_slice(&replay.to_be_bytes());
    prefix.extend_from_slice(nonce);
    prefix.extend_from_slice(&[0u8; 16]); // Key IV
    prefix.extend_from_slice(key_rsc);
    prefix.extend_from_slice(&[0u8; 8]); // Key ID
    let body_len = prefix.len() + mlen + 2 + key_data.len();
    let mut frame = Vec::with_capacity(4 + body_len);
    frame.push(2u8); // EAPOL v2
    frame.push(3u8); // EAPOL-Key
    frame.extend_from_slice(&(body_len as u16).to_be_bytes());
    frame.extend_from_slice(&prefix);
    let mic_off = frame.len();
    frame.extend(std::iter::repeat(0u8).take(mlen));
    frame.extend_from_slice(&(key_data.len() as u16).to_be_bytes());
    frame.extend_from_slice(key_data);
    if let Some(k) = kck {
        let mic = compute_eapol_mic(mode, k, &frame);
        frame[mic_off..mic_off + mlen].copy_from_slice(&mic[..mlen]);
    }
    frame
}

#[derive(Clone, Debug)]
pub struct ParsedEapolKey {
    pub key_info: u16,
    pub key_len: u16,
    pub replay: u64,
    pub nonce: [u8; 32],
    pub mic: Vec<u8>,
    pub key_data: Vec<u8>,
    pub zero_frame: Vec<u8>,
}

pub fn parse_eapol_key(mode: &str, frame: &[u8]) -> Option<ParsedEapolKey> {
    let mlen = eapol_mic_len(mode);
    let fixed = 77usize;
    if frame.len() < 4 + fixed + mlen + 2 {
        return None;
    }
    if frame[1] != 3 {
        return None;
    }
    let body_len = u16::from_be_bytes([frame[2], frame[3]]) as usize;
    if 4 + body_len > frame.len() {
        return None;
    }
    let body = &frame[4..4 + body_len];
    if body[0] != 2 || body.len() < fixed + mlen + 2 {
        return None;
    }
    let key_info = u16::from_be_bytes([body[1], body[2]]);
    let key_len = u16::from_be_bytes([body[3], body[4]]);
    let replay = u64::from_be_bytes([
        body[5], body[6], body[7], body[8], body[9], body[10], body[11], body[12],
    ]);
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&body[13..45]);
    let mic = body[fixed..fixed + mlen].to_vec();
    let kd_len = u16::from_be_bytes([body[fixed + mlen], body[fixed + mlen + 1]]) as usize;
    let kd_start = fixed + mlen + 2;
    if kd_start + kd_len > body.len() {
        return None;
    }
    let mut zero_frame = Vec::with_capacity(4 + kd_start + kd_len);
    zero_frame.extend_from_slice(&frame[..4 + fixed]);
    zero_frame.extend(std::iter::repeat(0u8).take(mlen));
    zero_frame.extend_from_slice(&body[fixed + mlen..kd_start + kd_len]);
    Some(ParsedEapolKey {
        key_info,
        key_len,
        replay,
        nonce,
        mic,
        key_data: body[kd_start..kd_start + kd_len].to_vec(),
        zero_frame,
    })
}

pub fn is_eapol_mpdu(mpdu: &[u8]) -> bool {
    if mpdu.len() < 32 || ((mpdu[0] >> 2) & 0x3) != 2 || (mpdu[1] & 0x40) != 0 {
        return false;
    }
    let Ok((hdr_len, _, _, _, _)) = mpdu_header_info(mpdu) else {
        return false;
    };
    mpdu.len() >= hdr_len + 8 && mpdu[hdr_len..hdr_len + 8] == EAPOL_PREFIX
}

// ===========================================================================
// 5. Split-MAC `SecurityManager`
// ===========================================================================
/// IEEE 802.11 / RFC 4303 64-packet CCMP/GCMP PN replay sliding window per `(STA, TID)`.
///
/// Allows valid out-of-order UL A-MPDU subframes within the 64-packet window while
/// rejecting `pn == 0`, duplicate replays, and packets older than `max_pn - 63`.
/// Crucially, `commit(pn)` is called ONLY after AEAD MIC authentication succeeds so
/// forged high-PN frames can never advance the replay window.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PnReplayWindow {
    pub max_pn: u64,
    pub bitmap: u64,
}

impl PnReplayWindow {
    pub const WINDOW_SIZE: u64 = 64;

    /// Check whether `pn` is eligible for decryption (does not mutate window).
    #[inline]
    pub fn check(&self, pn: u64) -> bool {
        if pn == 0 {
            return false;
        }
        if self.max_pn == 0 || pn > self.max_pn {
            return true;
        }
        let delta = self.max_pn - pn;
        if delta >= Self::WINDOW_SIZE {
            return false;
        }
        ((self.bitmap >> delta) & 1) == 0
    }

    /// Record an authenticated `pn` into the 64-packet sliding window.
    #[inline]
    pub fn commit(&mut self, pn: u64) {
        if pn == 0 {
            return;
        }
        if self.max_pn == 0 {
            self.max_pn = pn;
            self.bitmap = 1;
        } else if pn > self.max_pn {
            let shift = pn - self.max_pn;
            self.bitmap = if shift >= Self::WINDOW_SIZE {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.max_pn = pn;
        } else {
            let delta = self.max_pn - pn;
            if delta < Self::WINDOW_SIZE {
                self.bitmap |= 1u64 << delta;
            }
        }
    }
}

#[derive(Clone)]
pub struct StaSecurityState {
    pub sta_mac: [u8; 6],
    pub sta_mld_mac: [u8; 6],
    pub sae: Option<SaeSession>,
    pub sae_complete: bool,
    pub pmk: Vec<u8>,
    pub pmkid: Vec<u8>,
    pub anonce: [u8; 32],
    pub snonce: [u8; 32],
    pub replay: u64,
    pub stage: u8,
    pub kck: Vec<u8>,
    pub kek: Vec<u8>,
    pub tk: Vec<u8>,
    pub cached_aes: Option<AesKey>,
    pub key_id: u8,
    pub tx_pn: u64,
    pub mgmt_use_link_aad: bool,
    pub rx_pn_by_tid: HashMap<i8, PnReplayWindow>,
    pub authorized: bool,
    pub is_mlo: bool,
    pub sta_mode: String,
    pub sta_mfpc: bool,
}

impl StaSecurityState {
    pub fn new(sta_mac: [u8; 6], sta_mld_mac: [u8; 6]) -> Self {
        Self {
            sta_mac,
            sta_mld_mac,
            sae: None,
            sae_complete: false,
            pmk: Vec::new(),
            pmkid: Vec::new(),
            anonce: [0u8; 32],
            snonce: [0u8; 32],
            replay: 0,
            stage: 0,
            kck: Vec::new(),
            kek: Vec::new(),
            tk: Vec::new(),
            cached_aes: None,
            key_id: 0,
            tx_pn: 0,
            mgmt_use_link_aad: false,
            rx_pn_by_tid: HashMap::new(),
            authorized: false,
            is_mlo: false,
            sta_mode: String::new(),
            sta_mfpc: false,
        }
    }

    #[inline]
    pub fn cached_or_expand_aes(&mut self) -> Option<&AesKey> {
        if self.cached_aes.is_none() && (self.tk.len() == 16 || self.tk.len() == 32) {
            self.cached_aes = Some(AesKey::new(&self.tk));
        }
        self.cached_aes.as_ref()
    }
}

#[derive(Clone, Debug, Default)]
pub struct SecurityStats {
    pub sae_ok: u64,
    pub sae_fail: u64,
    pub eapol_m4: u64,
    pub mic_fail: u64,
    pub replay_drop: u64,
    pub unauth_drop: u64,
    /// Unmarked encrypted data from a station whose key is in the radio: the radio's replay window
    /// is the window of record for that station, so software never decrypts it.
    pub radio_keyed_encrypted: u64,
}

#[derive(Clone, Debug)]
pub struct PendingHwKeyInstall {
    pub sta_mac: [u8; 6],
    pub sta_mld_mac: [u8; 6],
    pub is_mlo: bool,
    pub cipher_id: u8,
    pub key_id: u8,
    pub tk: Vec<u8>,
    pub tx_pn: u64,
}

/// (mode, passphrase, pmf) of the access point.
pub type SecuritySettings = (String, String, String);

/// Effective settings of a security patch on top of `base`: the one place the patch rules live,
/// for the live state and for a change held behind a fast-path flush.
pub fn resolve_security(
    base: &SecuritySettings,
    mode: Option<&str>,
    passphrase: Option<&str>,
    pmf_mode: Option<&str>,
) -> Result<SecuritySettings, String> {
    let eff_mode = mode.unwrap_or(&base.0);
    let eff_pw = passphrase.unwrap_or(&base.1);
    // The mode's PMF default applies only when the mode really changes.
    let eff_pmf = pmf_mode.or(if eff_mode != base.0 { None } else { Some(base.2.as_str()) });
    Ok((eff_mode.to_string(), eff_pw.to_string(), resolve_pmf(eff_mode, eff_pw, eff_pmf)?))
}

fn resolve_pmf(mode: &str, passphrase: &str, pmf_mode: Option<&str>) -> Result<String, String> {
    if !SECURITY_MODES.contains(&mode) {
        return Err(format!("unsupported security mode: {mode}"));
    }
    if mode != "open" && passphrase.len() < 8 {
        return Err(format!("security mode {mode} requires passphrase >= 8 chars"));
    }
    let pmf = pmf_mode.unwrap_or(match mode {
        "wpa3" | "wpa3-gcmp256" => "required",
        "transition" => "capable",
        _ => "disabled",
    });
    let pmf = crate::config::pmf_mode_named(pmf)?;
    Ok(if matches!(mode, "wpa3" | "wpa3-gcmp256") {
        "required"
    } else if mode == "open" {
        "disabled"
    } else if mode == "transition" && pmf == "disabled" {
        "capable"
    } else {
        pmf
    }
    .to_string())
}

pub struct SecurityManager {
    pub mode: String,
    pub pmf_mode: String,
    pub ssid: Vec<u8>,
    pub passphrase: String,
    pub ap_mld_mac: [u8; 6],
    pub link_macs: HashMap<u8, [u8; 6]>,
    pub dual_band: bool,
    pub rsn_ie: Vec<u8>,
    pub rsnx_ie: Vec<u8>,
    pub pmf_required: bool,
    pub pmf_capable: bool,
    pub is_gcmp256: bool,
    pub tk_len: usize,
    pub hw_cipher_id: u8,
    pub overhead_bytes: usize,
    pub psk_pmk: Vec<u8>,
    pub gtk_id: u8,
    pub igtk_id: u16,
    pub gtk: HashMap<u8, Vec<u8>>,
    pub gtk_aes: HashMap<u8, AesKey>,
    pub gtk_pn: HashMap<u8, u64>,
    pub igtk: HashMap<u8, Vec<u8>>,
    pub igtk_ipn: HashMap<u8, u64>,
    pub stas: HashMap<[u8; 6], StaSecurityState>,
    pub stats: SecurityStats,
    pub pending_hw_key: Option<PendingHwKeyInstall>,
}

impl SecurityManager {
    pub fn new(
        mode: &str,
        ssid: &[u8],
        ap_mld_mac: [u8; 6],
        link_macs: HashMap<u8, [u8; 6]>,
        passphrase: &str,
        dual_band: bool,
        pmf_mode: Option<&str>,
    ) -> Result<Self, String> {
        let mut mgr = Self {
            mode: "open".into(),
            pmf_mode: "disabled".into(),
            ssid: ssid.to_vec(),
            passphrase: String::new(),
            ap_mld_mac,
            link_macs,
            dual_band,
            rsn_ie: Vec::new(),
            rsnx_ie: Vec::new(),
            pmf_required: false,
            pmf_capable: false,
            is_gcmp256: false,
            tk_len: 16,
            hw_cipher_id: CRYPTO_MODE_BYPASS,
            overhead_bytes: 0,
            psk_pmk: Vec::new(),
            gtk_id: 1,
            igtk_id: 4,
            gtk: HashMap::new(),
            gtk_aes: HashMap::new(),
            gtk_pn: HashMap::new(),
            igtk: HashMap::new(),
            igtk_ipn: HashMap::new(),
            stas: HashMap::new(),
            stats: SecurityStats::default(),
            pending_hw_key: None,
        };
        mgr.apply_params(mode, passphrase, pmf_mode)?;
        Ok(mgr)
    }

    pub fn apply_params(&mut self, mode: &str, passphrase: &str, pmf_mode: Option<&str>) -> Result<(), String> {
        let pmf = resolve_pmf(mode, passphrase, pmf_mode)?;
        self.mode = mode.to_string();
        self.pmf_mode = pmf.clone();
        self.passphrase = passphrase.to_string();
        self.rsn_ie = build_rsn_ie(mode, Some(&pmf))?;
        self.rsnx_ie = build_rsnx_ie(mode);
        self.pmf_required = pmf == "required";
        self.pmf_capable = pmf == "capable" || pmf == "required";
        self.is_gcmp256 = mode == "wpa3-gcmp256";
        self.tk_len = if self.is_gcmp256 { 32 } else { 16 };
        self.hw_cipher_id = if mode == "open" {
            CRYPTO_MODE_BYPASS
        } else if self.is_gcmp256 {
            CRYPTO_MODE_GCMP256
        } else {
            CRYPTO_MODE_CCMP128
        };
        self.overhead_bytes = if mode == "open" {
            0
        } else if self.is_gcmp256 {
            24
        } else {
            16
        };
        self.psk_pmk = if matches!(mode, "wpa2" | "transition") {
            pbkdf2_pmk(passphrase, &self.ssid).to_vec()
        } else {
            Vec::new()
        };
        self.renew_group_keys();
        Ok(())
    }

    /// New group keys (GTK, IGTK) for every link, numbers from 0.
    fn renew_group_keys(&mut self) {
        self.gtk.clear();
        self.gtk_aes.clear();
        self.gtk_pn.clear();
        self.igtk.clear();
        self.igtk_ipn.clear();
        for &lid in self.link_macs.keys() {
            let g = random_bytes(self.tk_len);
            if g.len() == 16 || g.len() == 32 {
                self.gtk_aes.insert(lid, AesKey::new(&g));
            }
            self.gtk.insert(lid, g);
            self.gtk_pn.insert(lid, 0);
            self.igtk.insert(lid, random_bytes(self.tk_len));
            self.igtk_ipn.insert(lid, 0);
        }
    }

    pub fn reconfigure(
        &mut self,
        mode: Option<&str>,
        passphrase: Option<&str>,
        pmf_mode: Option<&str>,
        ssid: Option<&[u8]>,
    ) -> Result<(), String> {
        if let Some(s) = ssid {
            self.ssid = s.to_vec();
        }
        let (eff_mode, eff_pw, eff_pmf) = resolve_security(&self.settings(), mode, passphrase, pmf_mode)?;
        self.apply_params(&eff_mode, &eff_pw, Some(&eff_pmf))?;
        self.stas.clear();
        Ok(())
    }

    /// Live (mode, passphrase, pmf).
    pub fn settings(&self) -> SecuritySettings {
        (self.mode.clone(), self.passphrase.clone(), self.pmf_mode.clone())
    }

    pub fn enabled(&self) -> bool {
        self.mode != "open"
    }

    pub fn capability_info(&self, base: u16) -> u16 {
        if self.enabled() { base | CAP_PRIVACY } else { base }
    }

    pub fn sta_eff_mode(&self, st: &StaSecurityState) -> String {
        if self.mode == "transition" {
            if !st.sta_mode.is_empty() {
                st.sta_mode.clone()
            } else if st.sae_complete {
                "wpa3".into()
            } else {
                "wpa2".into()
            }
        } else {
            self.mode.clone()
        }
    }

    pub fn sta_pmf_active(&self, st: Option<&StaSecurityState>) -> bool {
        if self.pmf_required {
            return true;
        }
        let Some(s) = st else {
            return false;
        };
        if self.mode == "transition" && self.sta_eff_mode(s) == "wpa3" {
            return true;
        }
        self.pmf_capable && s.sta_mfpc
    }

    pub fn get_or_create_sta(&mut self, sta_mac: [u8; 6], sta_mld_mac: Option<[u8; 6]>) -> &mut StaSecurityState {
        let entry = self
            .stas
            .entry(sta_mac)
            .or_insert_with(|| StaSecurityState::new(sta_mac, sta_mld_mac.unwrap_or(sta_mac)));
        if let Some(mld) = sta_mld_mac {
            entry.sta_mld_mac = mld;
        }
        entry
    }

    pub fn remove_sta(&mut self, sta_mac: &[u8; 6]) {
        self.stas.remove(sta_mac);
    }

    pub fn is_authorized(&self, sta_mac: &[u8; 6]) -> bool {
        if !self.enabled() {
            return true;
        }
        self.stas.get(sta_mac).map(|s| s.authorized).unwrap_or(false)
    }

    /// Process incoming Authentication frame body -> `(alg, seq, status, extra_body)`.
    pub fn handle_auth(
        &mut self,
        sta_mac: [u8; 6],
        auth_body: &[u8],
        link_id: u8,
        sta_mld_mac: Option<[u8; 6]>,
    ) -> (u16, u16, u16, Vec<u8>) {
        if auth_body.len() < 6 {
            return (AUTH_ALG_OPEN, 2, STATUS_UNSPECIFIED, Vec::new());
        }
        let alg = u16::from_le_bytes([auth_body[0], auth_body[1]]);
        let seq = u16::from_le_bytes([auth_body[2], auth_body[3]]);
        let status = u16::from_le_bytes([auth_body[4], auth_body[5]]);
        let extra = &auth_body[6..];

        if matches!(self.mode.as_str(), "open" | "wpa2")
            || (self.mode == "transition" && alg == AUTH_ALG_OPEN)
        {
            if alg != AUTH_ALG_OPEN || seq != 1 {
                return (alg, 2, STATUS_UNSUPPORTED_AUTH_ALG, Vec::new());
            }
            let psk = self.psk_pmk.clone();
            let is_psk = matches!(self.mode.as_str(), "wpa2" | "transition");
            let st = self.get_or_create_sta(sta_mac, sta_mld_mac);
            if is_psk {
                st.pmk = psk;
                st.sta_mode = "wpa2".into();
                st.sae_complete = false;
            }
            return (AUTH_ALG_OPEN, 2, STATUS_SUCCESS, Vec::new());
        }

        if alg != AUTH_ALG_SAE {
            self.stats.sae_fail += 1;
            return (alg, 2, STATUS_UNSUPPORTED_AUTH_ALG, Vec::new());
        }
        let local_id = if sta_mld_mac.is_some() {
            self.ap_mld_mac
        } else {
            *self.link_macs.get(&link_id).unwrap_or(&self.ap_mld_mac)
        };
        let ssid = self.ssid.clone();
        let pass = self.passphrase.clone();
        let mode_str = self.mode.clone();

        if seq == SAE_SEQ_COMMIT {
            if extra.len() < 2 {
                self.stats.sae_fail += 1;
                return (AUTH_ALG_SAE, SAE_SEQ_COMMIT, STATUS_UNSPECIFIED, Vec::new());
            }
            let gid = u16::from_le_bytes([extra[0], extra[1]]);
            if gid != 19 && gid != 20 {
                self.stats.sae_fail += 1;
                return (AUTH_ALG_SAE, SAE_SEQ_COMMIT, STATUS_UNSUPPORTED_GROUP, 19u16.to_le_bytes().to_vec());
            }
            let peer_id = {
                let st = self.get_or_create_sta(sta_mac, sta_mld_mac);
                st.sta_mld_mac
            };
            let use_h2e = status == STATUS_SAE_HASH_TO_ELEMENT;
            let sae_res = if use_h2e {
                SaeSession::new_h2e(gid, &ssid, &pass, &local_id, &peer_id)
            } else {
                SaeSession::new_hp(gid, &pass, &local_id, &peer_id)
            };
            let Ok(mut sae) = sae_res else {
                self.stats.sae_fail += 1;
                return (AUTH_ALG_SAE, SAE_SEQ_COMMIT, STATUS_UNSPECIFIED, Vec::new());
            };
            let ap_commit = sae.make_commit();
            if sae.process_peer_commit(extra).is_err() {
                self.stats.sae_fail += 1;
                return (AUTH_ALG_SAE, SAE_SEQ_COMMIT, STATUS_UNSPECIFIED, Vec::new());
            }
            let st = self.get_or_create_sta(sta_mac, sta_mld_mac);
            st.sae = Some(sae);
            st.sae_complete = false;
            st.sta_mode = if mode_str == "transition" { "wpa3".into() } else { mode_str };
            st.is_mlo = sta_mld_mac.is_some();
            let resp_st = if use_h2e { STATUS_SAE_HASH_TO_ELEMENT } else { STATUS_SUCCESS };
            return (AUTH_ALG_SAE, SAE_SEQ_COMMIT, resp_st, ap_commit);
        }

        if seq == SAE_SEQ_CONFIRM {
            let Some(st) = self.stas.get_mut(&sta_mac) else {
                self.stats.sae_fail += 1;
                return (AUTH_ALG_SAE, SAE_SEQ_CONFIRM, STATUS_CHALLENGE_FAIL, Vec::new());
            };
            let Some(ref mut sae) = st.sae else {
                self.stats.sae_fail += 1;
                return (AUTH_ALG_SAE, SAE_SEQ_CONFIRM, STATUS_CHALLENGE_FAIL, Vec::new());
            };
            if !sae.verify_peer_confirm(extra) {
                self.stats.sae_fail += 1;
                return (AUTH_ALG_SAE, SAE_SEQ_CONFIRM, STATUS_CHALLENGE_FAIL, Vec::new());
            }
            let ap_confirm = sae.make_confirm();
            st.pmk = sae.pmk().to_vec();
            st.pmkid = sae.pmkid().to_vec();
            st.sae_complete = true;
            st.sta_mode = if mode_str == "transition" { "wpa3".into() } else { mode_str };
            self.stats.sae_ok += 1;
            return (AUTH_ALG_SAE, SAE_SEQ_CONFIRM, STATUS_SUCCESS, ap_confirm);
        }

        self.stats.sae_fail += 1;
        (AUTH_ALG_SAE, seq, STATUS_UNSPECIFIED, Vec::new())
    }

    pub fn start_4way(
        &mut self,
        sta_mac: [u8; 6],
        sta_mld_mac: Option<[u8; 6]>,
        is_mlo: Option<bool>,
        sta_mfpc: bool,
    ) -> Option<Vec<u8>> {
        if !self.enabled() {
            return None;
        }
        let psk = self.psk_pmk.clone();
        let ap_mld = self.ap_mld_mac;
        let tk_len = self.tk_len as u16;
        let sec_mode = self.mode.clone();
        let eff_mode = {
            let st = self.get_or_create_sta(sta_mac, sta_mld_mac);
            // An accepted association always ends the old authorization, also when the
            // handshake cannot start yet (WPA3 station without a completed SAE exchange).
            st.authorized = false;
            st.stage = 0;
            st.sta_mfpc = sta_mfpc;
            let m = if sec_mode == "transition" {
                if !st.sta_mode.is_empty() { st.sta_mode.clone() }
                else if st.sae_complete { "wpa3".into() }
                else { "wpa2".into() }
            } else {
                sec_mode
            };
            if m == "wpa2" {
                st.pmk = psk;
            } else if !st.sae_complete || st.pmk.is_empty() {
                return None;
            }
            if let Some(flag) = is_mlo {
                st.is_mlo = flag;
            } else if sta_mld_mac.is_some() {
                st.is_mlo = true;
            }
            fill_random(&mut st.anonce);
            st.replay += 1;
            st.stage = 1;
            st.rx_pn_by_tid.clear();
            m
        };
        let st = self.stas.get(&sta_mac)?;
        let mut kd = Vec::new();
        if !st.pmkid.is_empty() {
            kd.extend_from_slice(&build_kde(KDE_PMKID, &st.pmkid));
        }
        if st.is_mlo {
            kd.extend_from_slice(&build_kde(KDE_MAC_ADDR, &ap_mld));
        }
        let info = KEY_INFO_PAIRWISE | KEY_INFO_ACK | eapol_key_version(&eff_mode);
        Some(build_eapol_key(&eff_mode, info, tk_len, st.replay, &st.anonce, &[0u8; 8], &kd, None))
    }

    fn build_m3_key_data(&self, st: &StaSecurityState, link_id: u8, active_links: Option<&[u8]>) -> Result<Vec<u8>, String> {
        let include_igtk = self.pmf_capable && self.sta_pmf_active(Some(st));
        let mut kd = Vec::new();
        kd.extend_from_slice(&self.rsn_ie);
        kd.extend_from_slice(&self.rsnx_ie);
        if st.is_mlo && self.dual_band {
            kd.extend_from_slice(&build_kde(KDE_MAC_ADDR, &self.ap_mld_mac));
            let mut lids: Vec<u8> = match active_links {
                Some(al) if !al.is_empty() => al.to_vec(),
                _ => self.link_macs.keys().copied().collect(),
            };
            lids.sort_unstable();
            lids.dedup();
            for lid in lids {
                let Some(lmac) = self.link_macs.get(&lid) else { continue };
                if let Some(gtk) = self.gtk.get(&lid) {
                    kd.extend_from_slice(&build_mlo_gtk_kde(lid, self.gtk_id, *self.gtk_pn.get(&lid).unwrap_or(&0), gtk));
                }
                if include_igtk {
                    if let Some(igtk) = self.igtk.get(&lid) {
                        kd.extend_from_slice(&build_mlo_igtk_kde(lid, self.igtk_id, *self.igtk_ipn.get(&lid).unwrap_or(&0), igtk));
                    }
                }
                kd.extend_from_slice(&build_mlo_link_kde(lid, lmac, &self.rsn_ie, &self.rsnx_ie));
            }
        } else {
            let lid = if self.gtk.contains_key(&link_id) { link_id } else { 0 };
            if let Some(gtk) = self.gtk.get(&lid) {
                kd.extend_from_slice(&build_gtk_kde(self.gtk_id, gtk, false));
            }
            if include_igtk {
                if let Some(igtk) = self.igtk.get(&lid) {
                    kd.extend_from_slice(&build_igtk_kde(self.igtk_id, *self.igtk_ipn.get(&lid).unwrap_or(&0), igtk));
                }
            }
        }
        aes_key_wrap(&st.kek, &pad_key_data(&kd))
    }

    pub fn handle_eapol_rx(
        &mut self,
        sta_mac: [u8; 6],
        eapol_frame: &[u8],
        link_id: u8,
        active_links: Option<&[u8]>,
    ) -> Option<Vec<u8>> {
        if !self.enabled() {
            return None;
        }
        let eff_mode = {
            let st = self.stas.get(&sta_mac)?;
            self.sta_eff_mode(st)
        };
        let pkt = parse_eapol_key(&eff_mode, eapol_frame)?;
        if (pkt.key_info & KEY_INFO_PAIRWISE) == 0 || (pkt.key_info & KEY_INFO_MIC) == 0 {
            return None;
        }
        let (stage, expected_replay) = {
            let st = self.stas.get(&sta_mac)?;
            (st.stage, st.replay)
        };
        if pkt.replay != expected_replay {
            return None;
        }

        // M2: Pairwise | MIC, Secure == 0
        if stage == 1 && (pkt.key_info & KEY_INFO_SECURE) == 0 {
            let mut mlo_mac_opt: Option<[u8; 6]> = None;
            for (_eid, ktype, kpay) in parse_kdes(&pkt.key_data) {
                if ktype == Some(KDE_MAC_ADDR) && kpay.len() == 6 {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(&kpay);
                    mlo_mac_opt = Some(m);
                }
            }
            let (pmk, anonce, is_mlo, sta_mld) = {
                let st = self.stas.get_mut(&sta_mac)?;
                if let Some(m) = mlo_mac_opt {
                    st.sta_mld_mac = m;
                    st.is_mlo = true;
                }
                (st.pmk.clone(), st.anonce, st.is_mlo, st.sta_mld_mac)
            };
            let aa = if is_mlo {
                self.ap_mld_mac
            } else {
                *self.link_macs.get(&link_id).unwrap_or(&self.ap_mld_mac)
            };
            let spa = if is_mlo { sta_mld } else { sta_mac };
            let (kck, kek, tk) = derive_ptk(&eff_mode, &pmk, &aa, &spa, &anonce, &pkt.nonce).ok()?;
            let exp_mic = compute_eapol_mic(&eff_mode, &kck, &pkt.zero_frame);
            if !ct_eq(&pkt.mic, &exp_mic) {
                self.stats.mic_fail += 1;
                return None;
            }
            {
                let st = self.stas.get_mut(&sta_mac)?;
                st.snonce = pkt.nonce;
                st.kck = kck;
                st.kek = kek;
                st.cached_aes = if tk.len() == 16 || tk.len() == 32 {
                    Some(AesKey::new(&tk))
                } else {
                    None
                };
                st.tk = tk;
                st.replay += 1;
                st.stage = 3;
            }
            let st_snap = self.stas.get(&sta_mac)?.clone();
            let wrapped = self.build_m3_key_data(&st_snap, link_id, active_links).ok()?;
            let info = KEY_INFO_PAIRWISE
                | KEY_INFO_INSTALL
                | KEY_INFO_ACK
                | KEY_INFO_MIC
                | KEY_INFO_SECURE
                | KEY_INFO_ENC_KEY_DATA
                | eapol_key_version(&eff_mode);
            return Some(build_eapol_key(
                &eff_mode,
                info,
                self.tk_len as u16,
                st_snap.replay,
                &st_snap.anonce,
                &[0u8; 8],
                &wrapped,
                Some(&st_snap.kck),
            ));
        }

        // M4: Pairwise | MIC | Secure
        if stage == 3 && (pkt.key_info & KEY_INFO_SECURE) != 0 {
            let kck = self.stas.get(&sta_mac)?.kck.clone();
            let exp_mic = compute_eapol_mic(&eff_mode, &kck, &pkt.zero_frame);
            if !ct_eq(&pkt.mic, &exp_mic) {
                self.stats.mic_fail += 1;
                return None;
            }
            let (kid, tk, pn, is_mlo, sta_mld_mac) = {
                let st = self.stas.get_mut(&sta_mac)?;
                st.stage = 4;
                st.authorized = true;
                st.tx_pn = 0;
                st.rx_pn_by_tid.clear();
                (st.key_id, st.tk.clone(), st.tx_pn, st.is_mlo, st.sta_mld_mac)
            };
            self.stats.eapol_m4 += 1;
            self.pending_hw_key = Some(PendingHwKeyInstall {
                sta_mac,
                sta_mld_mac,
                is_mlo,
                cipher_id: self.hw_cipher_id,
                key_id: kid,
                tk,
                tx_pn: pn,
            });
            return None;
        }
        None
    }

    pub fn encrypt_tx_data(&mut self, mpdu_no_fcs: &[u8], da: &[u8; 6], link_id: u8) -> Option<Vec<u8>> {
        if !self.enabled() || is_eapol_mpdu(mpdu_no_fcs) {
            return Some(mpdu_no_fcs.to_vec());
        }
        let is_mcast = (da[0] & 1) != 0;
        let is_gcmp = self.is_gcmp256;
        if is_mcast {
            let lid = if self.gtk.contains_key(&link_id) { link_id } else { 0 };
            let entry = self.gtk_pn.entry(lid).or_insert(0);
            *entry += 1;
            let pn = *entry;
            let kid = self.gtk_id;
            if let Some(aes) = self.gtk_aes.get(&lid) {
                return if is_gcmp {
                    gcmp256_encrypt_with_key(aes, mpdu_no_fcs, pn, kid, None).ok()
                } else {
                    ccmp128_encrypt_with_key(aes, mpdu_no_fcs, pn, kid, None).ok()
                };
            }
            let key = self.gtk.get(&lid)?;
            return if is_gcmp {
                gcmp256_encrypt(key, mpdu_no_fcs, pn, kid, None).ok()
            } else {
                ccmp128_encrypt(key, mpdu_no_fcs, pn, kid, None).ok()
            };
        }
        let ap_mld = self.ap_mld_mac;
        let st = self.stas.get_mut(da)?;
        if !st.authorized {
            self.stats.unauth_drop += 1;
            return None;
        }
        st.tx_pn += 1;
        let pn = pairwise_pn(st.tx_pn, data_pn_class(mpdu_no_fcs));
        let kid = st.key_id;
        let ov = if st.is_mlo {
            let mut a3 = [0u8; 6];
            a3.copy_from_slice(&mpdu_no_fcs[16..22]);
            Some((st.sta_mld_mac, ap_mld, a3))
        } else {
            None
        };
        let aes = st.cached_or_expand_aes()?;
        if is_gcmp {
            gcmp256_encrypt_with_key(aes, mpdu_no_fcs, pn, kid, ov).ok()
        } else {
            ccmp128_encrypt_with_key(aes, mpdu_no_fcs, pn, kid, ov).ok()
        }
    }

    pub fn decrypt_rx_data(&mut self, mpdu_no_fcs: &[u8], sa: &[u8; 6]) -> Option<Vec<u8>> {
        if !self.enabled() || is_eapol_mpdu(mpdu_no_fcs) {
            return Some(mpdu_no_fcs.to_vec());
        }
        let Ok((hdr_len, _, _, _, tid)) = mpdu_header_info(mpdu_no_fcs) else {
            self.stats.mic_fail += 1;
            return None;
        };
        let overhead = self.overhead_bytes;
        let ap_mld = self.ap_mld_mac;
        let is_gcmp = self.is_gcmp256;
        let Some(st) = self.stas.get_mut(sa) else {
            self.stats.unauth_drop += 1;
            return None;
        };
        if !st.authorized || (mpdu_no_fcs[1] & 0x40) == 0 {
            self.stats.unauth_drop += 1;
            return None;
        }
        if mpdu_no_fcs.len() < hdr_len + overhead {
            self.stats.mic_fail += 1;
            return None;
        }
        let Ok((pn, _)) = decode_sec_header(&mpdu_no_fcs[hdr_len..hdr_len + 8]) else {
            self.stats.mic_fail += 1;
            return None;
        };
        let replay_ok = st
            .rx_pn_by_tid
            .get(&(tid as i8))
            .copied()
            .unwrap_or_default()
            .check(pn);
        if !replay_ok {
            self.stats.replay_drop += 1;
            return None;
        }
        let ov = if st.is_mlo {
            let mut a3 = [0u8; 6];
            a3.copy_from_slice(&mpdu_no_fcs[16..22]);
            Some((ap_mld, st.sta_mld_mac, a3))
        } else {
            None
        };
        let Some(aes) = st.cached_or_expand_aes() else {
            self.stats.mic_fail += 1;
            return None;
        };
        let res = if is_gcmp {
            gcmp256_decrypt_with_key(aes, mpdu_no_fcs, ov)
        } else {
            ccmp128_decrypt_with_key(aes, mpdu_no_fcs, ov)
        };
        let Some((pt, dec_pn, _)) = res else {
            self.stats.mic_fail += 1;
            return None;
        };
        st.rx_pn_by_tid.entry(tid as i8).or_default().commit(dec_pn);
        Some(pt)
    }

    pub fn encrypt_tx_mgmt(&mut self, mpdu_no_fcs: &[u8], da: &[u8; 6], force_link_aad: Option<bool>) -> Vec<u8> {
        let pmf_on = self.sta_pmf_active(self.stas.get(da));
        if !pmf_on {
            return mpdu_no_fcs.to_vec();
        }
        let ap_mld = self.ap_mld_mac;
        let tk_len = self.tk_len;
        let is_gcmp = self.is_gcmp256;
        let Some(st) = self.stas.get_mut(da) else {
            return mpdu_no_fcs.to_vec();
        };
        if !st.authorized || st.tk.len() != tk_len {
            return mpdu_no_fcs.to_vec();
        }
        st.tx_pn += 1;
        let pn = pairwise_pn(st.tx_pn, PN_CLASS_MGMT);
        let kid = st.key_id;
        let use_link = force_link_aad.unwrap_or(st.mgmt_use_link_aad);
        let ov = if st.is_mlo && !use_link {
            Some((st.sta_mld_mac, ap_mld, ap_mld))
        } else {
            None
        };
        let Some(aes) = st.cached_or_expand_aes() else {
            return mpdu_no_fcs.to_vec();
        };
        if is_gcmp {
            gcmp256_encrypt_with_key(aes, mpdu_no_fcs, pn, kid, ov)
                .unwrap_or_else(|_| mpdu_no_fcs.to_vec())
        } else {
            ccmp128_encrypt_with_key(aes, mpdu_no_fcs, pn, kid, ov)
                .unwrap_or_else(|_| mpdu_no_fcs.to_vec())
        }
    }

    pub fn decrypt_rx_mgmt(&mut self, mpdu_no_fcs: &[u8], sa: &[u8; 6]) -> Option<Vec<u8>> {
        if (mpdu_no_fcs[1] & 0x40) == 0 {
            return Some(mpdu_no_fcs.to_vec());
        }
        if !self.sta_pmf_active(self.stas.get(sa)) {
            return None;
        }
        let (authorized, is_mlo, sta_mld, tk, replay_win) = {
            let st = self.stas.get(sa)?;
            (
                st.authorized,
                st.is_mlo,
                st.sta_mld_mac,
                st.tk.clone(),
                *st.rx_pn_by_tid.get(&-1).unwrap_or(&PnReplayWindow::default()),
            )
        };
        if !authorized {
            return None;
        }
        let ov = if is_mlo { Some((self.ap_mld_mac, sta_mld, self.ap_mld_mac)) } else { None };
        let mut res = if self.is_gcmp256 {
            gcmp256_decrypt(&tk, mpdu_no_fcs, ov)
        } else {
            ccmp128_decrypt(&tk, mpdu_no_fcs, ov)
        };
        let mut used_link_aad = false;
        if res.is_none() && is_mlo {
            res = if self.is_gcmp256 {
                gcmp256_decrypt(&tk, mpdu_no_fcs, None)
            } else {
                ccmp128_decrypt(&tk, mpdu_no_fcs, None)
            };
            if res.is_some() {
                used_link_aad = true;
            }
        }
        let Some((pt, pn, _)) = res else {
            self.stats.mic_fail += 1;
            return None;
        };
        if !replay_win.check(pn) {
            self.stats.replay_drop += 1;
            return None;
        }
        if let Some(st) = self.stas.get_mut(sa) {
            if used_link_aad {
                st.mgmt_use_link_aad = true;
            }
            st.rx_pn_by_tid.entry(-1).or_default().commit(pn);
        }
        Some(pt)
    }

    pub fn sign_broadcast_mgmt(&mut self, mgmt_mpdu: &[u8], link_id: u8) -> Vec<u8> {
        if !self.pmf_capable {
            return mgmt_mpdu.to_vec();
        }
        let lid = if self.igtk.contains_key(&link_id) { link_id } else { 0 };
        let ipn = {
            let e = self.igtk_ipn.entry(lid).or_insert(0);
            *e += 1;
            *e
        };
        let Some(igtk) = self.igtk.get(&lid) else {
            return mgmt_mpdu.to_vec();
        };
        bip_sign_mgmt(igtk, mgmt_mpdu, self.igtk_id, ipn, self.is_gcmp256)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "optional" (hostapd's wording) names "capable"; an unknown name lists the accepted ones.
    #[test]
    fn pmf_optional_is_capable() {
        let base = ("open".to_string(), String::new(), "disabled".to_string());
        let s = resolve_security(&base, Some("wpa2"), Some("password1"), Some("optional")).unwrap();
        assert_eq!(s.2, "capable");
        let e = resolve_security(&base, Some("wpa2"), Some("password1"), Some("sometimes")).unwrap_err();
        assert!(e.contains("accepted: disabled, capable or optional, required"), "{e}");
    }

    #[test]
    fn fips197_aes_and_annex_m1_ccmp_and_gcmp_and_pmf() {
        // FIPS 197 C.1 AES-128
        let k128: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        let aes128 = AesKey::new(&k128);
        let mut blk = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let orig = blk;
        aes128.encrypt_block(&mut blk);
        assert_eq!(blk, [0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a]);
        aes128.decrypt_block(&mut blk);
        assert_eq!(blk, orig);

        // IEEE 802.11-2020 Annex M.1.2 CCMP-128 Golden Vector
        let tk: [u8; 16] = [0xc9, 0x7c, 0x1f, 0x67, 0xce, 0x37, 0x11, 0x85, 0x51, 0x4a, 0x8a, 0x19, 0xf2, 0xbd, 0xd5, 0x2f];
        let mpdu: [u8; 44] = [
            0x08, 0x08, 0xc3, 0x2c,
            0x0f, 0xd2, 0xe1, 0x28, 0xa5, 0x7c,
            0x50, 0x30, 0xf1, 0x84, 0x44, 0x08,
            0xab, 0xae, 0xa5, 0xb8, 0xfc, 0xba,
            0x80, 0x33,
            0xf8, 0xba, 0x1a, 0x55, 0xd0, 0x2f, 0x85, 0xae,
            0x96, 0x7b, 0xb6, 0x2f, 0xb6, 0xcd, 0xa8, 0xeb,
            0x7e, 0x78, 0xa0, 0x50,
        ];
        let enc = ccmp128_encrypt(&tk, &mpdu, 0xB503_9776_E70C, 0, None).unwrap();
        assert_eq!(&enc[24..32], &[0x0c, 0xe7, 0x00, 0x20, 0x76, 0x97, 0x03, 0xb5]);
        assert_eq!(&enc[32..52], &[
            0xf3, 0xd0, 0xa2, 0xfe, 0x9a, 0x3d, 0xbf, 0x23,
            0x42, 0xa6, 0x43, 0xe4, 0x32, 0x46, 0xe8, 0x0c,
            0x3c, 0x04, 0xd0, 0x19,
        ]);
        assert_eq!(&enc[52..60], &[0x78, 0x45, 0xce, 0x0b, 0x16, 0xf9, 0x76, 0x23]);
        let (pt, pn, kid) = ccmp128_decrypt(&tk, &enc, None).unwrap();
        assert_eq!(pt, mpdu);
        assert_eq!((pn, kid), (0xB503_9776_E70C, 0));

        // AES-256-GCMP round-trip & tamper rejection
        let tk256 = [0x42u8; 32];
        let genc = gcmp256_encrypt(&tk256, &mpdu, 77, 1, None).unwrap();
        let (gpt, gpn, gkid) = gcmp256_decrypt(&tk256, &genc, None).unwrap();
        assert_eq!(gpt, mpdu);
        assert_eq!((gpn, gkid), (77, 1));
        let mut tampered = genc.clone();
        tampered[40] ^= 1;
        assert!(gcmp256_decrypt(&tk256, &tampered, None).is_none());

        // RFC 3394 Key Wrap/Unwrap
        let kek = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F];
        let kd = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let wrapped = aes_key_wrap(&kek, &kd).unwrap();
        assert_eq!(wrapped, [
            0x1F, 0xA6, 0x8B, 0x0A, 0x81, 0x12, 0xB4, 0x47,
            0xAE, 0xF3, 0x4B, 0xD8, 0xFB, 0x5A, 0x7B, 0x82,
            0x9D, 0x3E, 0x86, 0x23, 0x71, 0xD2, 0xCF, 0xE5,
        ]);
        assert_eq!(aes_key_unwrap(&kek, &wrapped).unwrap(), kd);

        // PMF 802.11w BIP-CMAC-128 & BIP-GMAC-256
        let mut deauth = vec![0xC0, 0x00, 0x00, 0x00];
        deauth.extend_from_slice(&[0xFF; 6]);
        deauth.extend_from_slice(&[0x02, 0x53, 0x44, 0x58, 0x01, 0x08]);
        deauth.extend_from_slice(&[0x02, 0x53, 0x44, 0x58, 0x01, 0x08]);
        deauth.extend_from_slice(&[0x10, 0x00, 0x01, 0x00]);
        let signed128 = bip_sign_mgmt(&tk, &deauth, 4, 9, false);
        assert_eq!(bip_verify_mgmt(&tk, &signed128, false), Some((4, 9)));
        let signed256 = bip_sign_mgmt(&tk256, &deauth, 4, 10, true);
        assert_eq!(bip_verify_mgmt(&tk256, &signed256, true), Some((4, 10)));
    }

    #[test]
    fn wpa3_sae_p256_h2e_and_mlo_4way_handshake_and_pmf_mgmt() {
        let ap_mld = [0x02, 0x53, 0x44, 0x58, 0x01, 0x08];
        let ap_l1 = [0x02, 0x53, 0x44, 0x58, 0x01, 0x09];
        let sta_mac = [0x94, 0x8B, 0xC1, 0x42, 0x10, 0x01];
        let sta_mld = [0x94, 0x8B, 0xC1, 0x42, 0x10, 0x00];
        let mut links = HashMap::new();
        links.insert(0, ap_mld);
        links.insert(1, ap_l1);
        let ssid = b"Siderix-MLO-WPA3";
        let pass = "SiderixWiFi8!";

        let mut ap = SecurityManager::new("wpa3", ssid, ap_mld, links, pass, true, None).unwrap();

        // Client SAE H2E Group 19
        let mut cli_sae = SaeSession::new_h2e(19, ssid, pass, &sta_mld, &ap_mld).unwrap();
        let cli_commit = cli_sae.make_commit();
        let mut auth1 = Vec::new();
        auth1.extend_from_slice(&AUTH_ALG_SAE.to_le_bytes());
        auth1.extend_from_slice(&SAE_SEQ_COMMIT.to_le_bytes());
        auth1.extend_from_slice(&STATUS_SAE_HASH_TO_ELEMENT.to_le_bytes());
        auth1.extend_from_slice(&cli_commit);
        let (alg, seq, st, ap_commit) = ap.handle_auth(sta_mac, &auth1, 0, Some(sta_mld));
        assert_eq!((alg, seq, st), (AUTH_ALG_SAE, SAE_SEQ_COMMIT, STATUS_SAE_HASH_TO_ELEMENT));

        cli_sae.process_peer_commit(&ap_commit).unwrap();
        let cli_confirm = cli_sae.make_confirm();
        let mut auth2 = Vec::new();
        auth2.extend_from_slice(&AUTH_ALG_SAE.to_le_bytes());
        auth2.extend_from_slice(&SAE_SEQ_CONFIRM.to_le_bytes());
        auth2.extend_from_slice(&STATUS_SUCCESS.to_le_bytes());
        auth2.extend_from_slice(&cli_confirm);
        let (alg2, seq2, st2, ap_confirm) = ap.handle_auth(sta_mac, &auth2, 0, Some(sta_mld));
        assert_eq!((alg2, seq2, st2), (AUTH_ALG_SAE, SAE_SEQ_CONFIRM, STATUS_SUCCESS));
        assert!(cli_sae.verify_peer_confirm(&ap_confirm));
        assert_eq!(cli_sae.pmk(), ap.stas.get(&sta_mac).unwrap().pmk.as_slice());

        // 4-Way MLO EAPOL Handshake
        let m1 = ap.start_4way(sta_mac, Some(sta_mld), Some(true), true).unwrap();
        let p_m1 = parse_eapol_key("wpa3", &m1).unwrap();
        let snonce = [0x33u8; 32];
        let (kck, kek, tk) = derive_ptk("wpa3", cli_sae.pmk(), &ap_mld, &sta_mld, &p_m1.nonce, &snonce).unwrap();
        let mut m2_kd = ap.rsn_ie.clone();
        m2_kd.extend_from_slice(&build_kde(KDE_MAC_ADDR, &sta_mld));
        let m2 = build_eapol_key("wpa3", KEY_INFO_PAIRWISE | KEY_INFO_MIC, 16, p_m1.replay, &snonce, &[0; 8], &m2_kd, Some(&kck));
        let m3 = ap.handle_eapol_rx(sta_mac, &m2, 0, Some(&[0, 1])).expect("AP returns M3");
        let p_m3 = parse_eapol_key("wpa3", &m3).unwrap();
        let unwrapped_m3 = aes_key_unwrap(&kek, &p_m3.key_data).unwrap();
        let kdes = parse_kdes(&unwrapped_m3);
        assert!(kdes.iter().any(|&(_, kt, _)| kt == Some(KDE_MLO_GTK)));
        assert!(kdes.iter().any(|&(_, kt, _)| kt == Some(KDE_MLO_IGTK)));
        assert!(kdes.iter().any(|&(_, kt, _)| kt == Some(KDE_MLO_LINK)));

        let m4 = build_eapol_key("wpa3", KEY_INFO_PAIRWISE | KEY_INFO_MIC | KEY_INFO_SECURE, 16, p_m3.replay, &[0; 32], &[0; 8], &[], Some(&kck));
        assert!(ap.handle_eapol_rx(sta_mac, &m4, 0, Some(&[0, 1])).is_none());
        assert!(ap.is_authorized(&sta_mac));
        assert!(ap.pending_hw_key.is_some());

        // PMF 802.11w Unicast Action decrypt with link-MAC AAD auto-detection
        let mut action = vec![0xD0, 0x00, 0x3A, 0x01];
        action.extend_from_slice(&ap_mld);
        action.extend_from_slice(&sta_mac);
        action.extend_from_slice(&ap_mld);
        action.extend_from_slice(&[0x10, 0x00, 0x03, 0x00, 0x01, 0x02, 0x10, 0x00, 0x00, 0x00, 0x00]);
        let enc_link_aad = ccmp128_encrypt(&tk, &action, 1, 0, None).unwrap();
        let dec = ap.decrypt_rx_mgmt(&enc_link_aad, &sta_mac).expect("auto-detect link AAD");
        assert_eq!(dec, action);
        assert!(ap.stas.get(&sta_mac).unwrap().mgmt_use_link_aad);
        // Replay rejected
        assert!(ap.decrypt_rx_mgmt(&enc_link_aad, &sta_mac).is_none());
    }

    #[test]
    fn wpa2_psk_4way_and_data_roundtrip() {
        let ap_mac = [0x02, 0x53, 0x44, 0x58, 0x01, 0x08];
        let sta_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01];
        let mut links = HashMap::new();
        links.insert(0, ap_mac);
        let mut ap = SecurityManager::new("wpa2", b"TestSSID", ap_mac, links, "SuperSecret123", false, None).unwrap();
        let auth = [0u8, 0, 1, 0, 0, 0];
        let (_, _, st, _) = ap.handle_auth(sta_mac, &auth, 0, None);
        assert_eq!(st, STATUS_SUCCESS);
        let m1 = ap.start_4way(sta_mac, None, Some(false), false).unwrap();
        let p_m1 = parse_eapol_key("wpa2", &m1).unwrap();
        let snonce = [0x77u8; 32];
        let pmk = pbkdf2_pmk("SuperSecret123", b"TestSSID");
        let (kck, _kek, tk) = derive_ptk("wpa2", &pmk, &ap_mac, &sta_mac, &p_m1.nonce, &snonce).unwrap();
        let m2 = build_eapol_key("wpa2", KEY_INFO_PAIRWISE | KEY_INFO_MIC | 2, 16, p_m1.replay, &snonce, &[0; 8], &ap.rsn_ie, Some(&kck));
        let m3 = ap.handle_eapol_rx(sta_mac, &m2, 0, None).unwrap();
        let p_m3 = parse_eapol_key("wpa2", &m3).unwrap();
        let m4 = build_eapol_key("wpa2", KEY_INFO_PAIRWISE | KEY_INFO_MIC | KEY_INFO_SECURE | 2, 16, p_m3.replay, &[0; 32], &[0; 8], &[], Some(&kck));
        ap.handle_eapol_rx(sta_mac, &m4, 0, None);
        assert!(ap.is_authorized(&sta_mac));

        // Data encrypt -> decrypt
        let mut data = vec![0x88, 0x02, 0x2C, 0x00];
        data.extend_from_slice(&sta_mac);
        data.extend_from_slice(&ap_mac);
        data.extend_from_slice(&ap_mac);
        data.extend_from_slice(&[0x10, 0x00, 0x00, 0x00]);
        data.extend_from_slice(&LLC_SNAP_HDR);
        data.extend_from_slice(&[0x08, 0x00, 0x45, 0x00, 0x00, 0x20]);
        let enc = ap.encrypt_tx_data(&data, &sta_mac, 0).unwrap();
        let (pt, pn, _) = ccmp128_decrypt(&tk, &enc, None).unwrap();
        assert_eq!(pt, data);
        assert_eq!(pn, pairwise_pn(1, 0), "first QoS TID 0 frame: n = 1, class = TID");

        // 64-packet CCMP PN replay sliding window: out-of-order UL A-MPDU delivery + replay/stale/forged-MIC rejection
        let mk_ul = |pn_v: u64, seq_v: u16| -> Vec<u8> {
            let mut ul = vec![0x88, 0x01, 0x2C, 0x00]; // QoS Data, ToDS=1
            ul.extend_from_slice(&ap_mac);
            ul.extend_from_slice(&sta_mac);
            ul.extend_from_slice(&ap_mac);
            ul.extend_from_slice(&(seq_v << 4).to_le_bytes());
            ul.extend_from_slice(&[0x00, 0x00]); // QoS TID 0
            ul.extend_from_slice(&LLC_SNAP_HDR);
            ul.extend_from_slice(&[0x08, 0x00, 0x45, 0x00, 0x00, 0x20]);
            ccmp128_encrypt(&tk, &ul, pn_v, 0, None).unwrap()
        };
        for &(pn_v, seq_v) in &[(10, 10), (8, 8), (9, 9), (12, 12), (7, 7), (11, 11)] {
            let f = mk_ul(pn_v, seq_v);
            assert!(ap.decrypt_rx_data(&f, &sta_mac).is_some(), "valid out-of-order PN {pn_v} rejected!");
        }
        assert_eq!(ap.stats.replay_drop, 0);
        // Duplicate PN 9 & PN 12 rejected as replay
        assert!(ap.decrypt_rx_data(&mk_ul(9, 9), &sta_mac).is_none());
        assert!(ap.decrypt_rx_data(&mk_ul(12, 12), &sta_mac).is_none());
        assert_eq!(ap.stats.replay_drop, 2);
        // Forged high-PN frame with corrupted MIC must NOT advance replay window!
        let mut forged = mk_ul(500, 500);
        let last = forged.len() - 1;
        forged[last] ^= 0xFF;
        assert!(ap.decrypt_rx_data(&forged, &sta_mac).is_none());
        assert_eq!(ap.stas.get(&sta_mac).unwrap().rx_pn_by_tid.get(&0).unwrap().max_pn, 12);
        // Advance window to PN 100, then verify PN 37 (delta=63) accepted and PN 36 (delta=64) rejected as stale
        assert!(ap.decrypt_rx_data(&mk_ul(100, 100), &sta_mac).is_some());
        assert!(ap.decrypt_rx_data(&mk_ul(37, 37), &sta_mac).is_some());
        assert!(ap.decrypt_rx_data(&mk_ul(36, 36), &sta_mac).is_none());
        assert_eq!(ap.stats.replay_drop, 3);
    }

    #[test]
    fn fast_aes_hw_and_ttable_and_shoup_ghash_match_reference_bit_for_bit() {
        // FIPS 197 Appendix C.1 (AES-128) & C.3 (AES-256)
        let k128 = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        ];
        let pt = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ];
        let exp128 = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
            0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a,
        ];
        let aes128 = AesKey::new(&k128);
        let mut s1 = pt;
        aes128.encrypt_block_scalar(&mut s1);
        assert_eq!(s1, exp128, "AES-128 T-table mismatch");
        let mut h1 = pt;
        aes128.encrypt_block(&mut h1);
        assert_eq!(h1, exp128, "AES-128 active backend ({}) mismatch", aes_accel_backend_name());

        let k256: [u8; 32] = core::array::from_fn(|i| i as u8);
        let exp256 = [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf,
            0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89,
        ];
        let aes256 = AesKey::new(&k256);
        let mut s2 = pt;
        aes256.encrypt_block_scalar(&mut s2);
        assert_eq!(s2, exp256, "AES-256 T-table mismatch");
        let mut h2 = pt;
        aes256.encrypt_block(&mut h2);
        assert_eq!(h2, exp256, "AES-256 active backend mismatch");

        // Verify 2-block and 4-block pipelined AES helpers match scalar bit-for-bit
        for aes in [&aes128, &aes256] {
            let mut b0 = [0x11u8; 16];
            let mut b1 = [0x22u8; 16];
            let mut b2 = [0x33u8; 16];
            let mut b3 = [0x44u8; 16];
            let (mut r0, mut r1, mut r2, mut r3) = (b0, b1, b2, b3);
            aes.encrypt_block_scalar(&mut r0);
            aes.encrypt_block_scalar(&mut r1);
            aes.encrypt_block_scalar(&mut r2);
            aes.encrypt_block_scalar(&mut r3);
            let (mut p0, mut p1) = (b0, b1);
            aes.encrypt_2blocks(&mut p0, &mut p1);
            assert_eq!((p0, p1), (r0, r1));
            aes.encrypt_4blocks(&mut b0, &mut b1, &mut b2, &mut b3);
            assert_eq!((b0, b1, b2, b3), (r0, r1, r2, r3));
        }

        // Verify 4-bit Shoup GHASH table matches reference bit-by-bit gf128_mul
        let h_vals = [
            0x66e9_4bd4_ef8a_2c3b_884c_fa59_ca34_2b2eu128,
            0xb83b_5337_08bf_535d_0aa6_e529_80d5_3b78u128,
            0xffff_ffff_ffff_ffff_ffff_ffff_ffff_ffffu128,
        ];
        for h in h_vals {
            let tab = GhashTable::new(h);
            for k in 0..32u128 {
                let x = h.wrapping_mul(k.wrapping_add(1)) ^ (k << 120) ^ (k * 0x0123_4567_89ab_cdef);
                assert_eq!(tab.mul(x), gf128_mul(x, h));
            }
        }
    }
}
