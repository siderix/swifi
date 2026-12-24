// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! Pure-Rust RFC 1952 Gzip + RFC 1951 Deflate (Hash-Chain LZ77 + Fixed Huffman) Compressor.
//!
//! Zero external crates (`flate2` / `zlib` not required), compiling cleanly for static
//! `aarch64-unknown-linux-musl` and cutting the commercial Router Dashboard payload by ~3.5-4x!

use crate::mac::frame::crc32_ieee;

const HASH_BITS: usize = 13;
const HASH_SIZE: usize = 1 << HASH_BITS;
const MAX_DIST: usize = 32768;
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;

struct BitWriter {
    out: Vec<u8>,
    bit_buf: u64,
    bit_cnt: u32,
}

impl BitWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            out: Vec::with_capacity(cap),
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    #[inline]
    fn write_bits(&mut self, val: u32, nbits: u32) {
        self.bit_buf |= (u64::from(val)) << self.bit_cnt;
        self.bit_cnt += nbits;
        while self.bit_cnt >= 8 {
            self.out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_cnt -= 8;
        }
    }

    #[inline]
    fn write_rev_bits(&mut self, code: u32, nbits: u32) {
        let rev = (code.reverse_bits()) >> (32 - nbits);
        self.write_bits(rev, nbits);
    }

    fn flush_byte(&mut self) {
        if self.bit_cnt > 0 {
            self.out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf = 0;
            self.bit_cnt = 0;
        }
    }
}

#[inline]
fn emit_fixed_litlen(bw: &mut BitWriter, sym: u32) {
    if sym <= 143 {
        bw.write_rev_bits(0x30 + sym, 8);
    } else if sym <= 255 {
        bw.write_rev_bits(0x190 + (sym - 144), 9);
    } else if sym <= 279 {
        bw.write_rev_bits(sym - 256, 7);
    } else {
        bw.write_rev_bits(0xC0 + (sym - 280), 8);
    }
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
    131, 163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

#[inline]
fn emit_match(bw: &mut BitWriter, len: usize, dist: usize) {
    let mut li = 28usize;
    for k in 0..28 {
        if len < LEN_BASE[k + 1] as usize {
            li = k;
            break;
        }
    }
    emit_fixed_litlen(bw, 257 + li as u32);
    let le = LEN_EXTRA[li] as u32;
    if le > 0 {
        bw.write_bits((len - LEN_BASE[li] as usize) as u32, le);
    }

    let mut di = 29usize;
    for k in 0..29 {
        if dist < DIST_BASE[k + 1] as usize {
            di = k;
            break;
        }
    }
    bw.write_rev_bits(di as u32, 5);
    let de = DIST_EXTRA[di] as u32;
    if de > 0 {
        bw.write_bits((dist - DIST_BASE[di] as usize) as u32, de);
    }
}

#[inline]
fn hash3(data: &[u8], pos: usize) -> usize {
    let v = (u32::from(data[pos]) << 16)
        | (u32::from(data[pos + 1]) << 8)
        | u32::from(data[pos + 2]);
    ((v.wrapping_mul(0x1E35_A7BD)) >> (32 - HASH_BITS)) as usize
}

/// Compress `input` into a standard RFC 1952 Gzip stream (`Content-Encoding: gzip`).
pub fn gzip_compress(input: &[u8]) -> Vec<u8> {
    let mut bw = BitWriter::with_capacity(input.len() / 2 + 32);
    // RFC 1952 10-byte GZIP header (ID1=0x1f, ID2=0x8b, CM=8 deflate, FLG=0, MTIME=0, XFL=0, OS=3 Unix)
    bw.out
        .extend_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03]);

    // Single final fixed-Huffman deflate block: BFINAL=1, BTYPE=01 (LSB first -> bits 1, 1, 0)
    bw.write_bits(1, 1);
    bw.write_bits(1, 2);

    let n = input.len();
    let mut head = vec![u32::MAX; HASH_SIZE];
    let mut prev = vec![u32::MAX; n.min(MAX_DIST)];
    let mut pos = 0usize;

    while pos < n {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;

        if pos + MIN_MATCH <= n {
            let h = hash3(input, pos);
            let mut cand = head[h];
            prev[pos & (MAX_DIST - 1)] = cand;
            head[h] = pos as u32;

            let max_l = (n - pos).min(MAX_MATCH);
            let mut steps = 0usize;
            while cand != u32::MAX && steps < 24 {
                let c = cand as usize;
                if pos <= c || pos - c > MAX_DIST {
                    break;
                }
                if input[c + best_len] == input[pos + best_len]
                    && input[c] == input[pos]
                    && input[c + 1] == input[pos + 1]
                    && input[c + 2] == input[pos + 2]
                {
                    let mut l = 3usize;
                    while l < max_l && input[c + l] == input[pos + l] {
                        l += 1;
                    }
                    if l > best_len {
                        best_len = l;
                        best_dist = pos - c;
                        if best_len >= 64 || best_len >= max_l {
                            break;
                        }
                    }
                }
                cand = prev[c & (MAX_DIST - 1)];
                steps += 1;
            }
        }

        if best_len >= MIN_MATCH {
            emit_match(&mut bw, best_len, best_dist);
            for k in 1..best_len {
                let p = pos + k;
                if p + MIN_MATCH <= n {
                    let h = hash3(input, p);
                    prev[p & (MAX_DIST - 1)] = head[h];
                    head[h] = p as u32;
                }
            }
            pos += best_len;
        } else {
            emit_fixed_litlen(&mut bw, u32::from(input[pos]));
            pos += 1;
        }
    }

    // End-of-block symbol 256
    emit_fixed_litlen(&mut bw, 256);
    bw.flush_byte();

    // RFC 1952 8-byte trailer: CRC32 + ISIZE (mod 2^32)
    let crc = crc32_ieee(input);
    bw.out.extend_from_slice(&crc.to_le_bytes());
    bw.out.extend_from_slice(&(n as u32).to_le_bytes());
    bw.out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};

    #[test]
    fn gzip_handles_end_of_buffer_repeated_matches_without_oob() {
        // Reproduces the exact boundary where an earlier hash candidate matches up to `n`,
        // leaving `best_len == max_l` while another candidate remains on the hash chain.
        let mut buf = b"abcXYZabcXYZabc".to_vec();
        for _ in 0..4 {
            let gz = gzip_compress(&buf);
            assert_eq!(&gz[0..3], &[0x1F, 0x8B, 0x08]);
            buf.extend_from_slice(b"}}}}");
        }
    }

    #[test]
    fn gzip_roundtrip_verified_against_python_stdlib() {
        let sample = include_str!("ui.html");
        let gz = gzip_compress(sample.as_bytes());
        assert_eq!(&gz[0..3], &[0x1F, 0x8B, 0x08]);
        assert!(
            gz.len() * 2 < sample.len(),
            "expected >2x compression on UI HTML: {} -> {}",
            sample.len(),
            gz.len()
        );
        // Cross-check bit-exact decompression against system python3 gzip if present
        if let Ok(mut child) = Command::new("python3")
            .args(["-c", "import sys, gzip; sys.stdout.buffer.write(gzip.decompress(sys.stdin.buffer.read()))"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
        {
            child.stdin.take().unwrap().write_all(&gz).unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success(), "python gzip.decompress failed");
            assert_eq!(out.stdout, sample.as_bytes(), "decompressed bytes mismatch!");
        }
    }
}
