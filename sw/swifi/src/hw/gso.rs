// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! Linux TAP legacy virtio_net_hdr (native endian). The callback consumes
//! each frame before its payload space is reused for the next header.
pub(super) const PREFIX: usize = 10;
// Full IP datagram plus Ethernet and two VLAN tags.
pub(super) const MAX_FRAME: usize = 65535 + 22;
const NEEDS_CSUM: u8 = 1;
const TCPV4: u8 = 1;
const TCPV6: u8 = 4;
const ECN: u8 = 0x80;

fn sum(bytes: &[u8]) -> u32 {
    let mut words = bytes.chunks_exact(2);
    let s: u32 = words
        .by_ref()
        .map(|p| u16::from_be_bytes([p[0], p[1]]) as u32)
        .sum();
    s + words.remainder().first().copied().unwrap_or(0) as u32 * 256
}

fn finish(mut s: u32) -> u16 {
    while s > 0xffff {
        s = (s >> 16) + (s & 0xffff);
    }
    !(s as u16)
}

fn put(b: &mut [u8], pos: usize, n: u16) {
    b[pos..pos + 2].copy_from_slice(&n.to_be_bytes());
}

/// Finish a single Ethernet frame in place, rejecting any unsegmented GSO.
pub(super) fn complete_frame(h: &[u8], frame: &mut [u8]) -> Option<()> {
    if h[1] != 0 {
        return None;
    }
    let start = u16::from_ne_bytes([h[6], h[7]]) as usize;
    let offset = u16::from_ne_bytes([h[8], h[9]]) as usize;
    if h[0] & NEEDS_CSUM != 0 {
        // CHECKSUM_PARTIAL already contains the uncomplemented pseudo-header seed.
        if start < 14 || start + offset + 2 > frame.len() {
            return None;
        }
        let c = finish(sum(&frame[start..]));
        put(
            frame,
            start + offset,
            if offset == 6 && c == 0 { 0xffff } else { c },
        );
    }
    Some(())
}

/// Reject malformed metadata before handing any part of a packet to the MAC.
/// hdr_len can include linear payload, so derive the split from the TCP offset.
pub(super) fn segment(buf: &mut [u8], vnet: bool, mut emit: impl FnMut(&[u8])) -> Option<()> {
    if !vnet {
        emit(buf);
        return Some(());
    }
    let (h, frame) = buf.split_at_mut_checked(PREFIX)?;
    if frame.len() < 14 || frame.len() > MAX_FRAME {
        return None;
    }
    if h[1] == 0 {
        complete_frame(h, frame)?;
        emit(frame);
        return Some(());
    }
    let field = |i: usize| u16::from_ne_bytes([h[i], h[i + 1]]) as usize;
    let (mss, start, offset) = (field(4), field(6), field(8));
    let mut ip = 14;
    let ether = |i| u16::from_be_bytes([frame[i - 2], frame[i - 1]]);
    while matches!(ether(ip), 0x8100 | 0x88a8) {
        ip += 4;
        if frame.len() < ip {
            return None;
        }
    }
    let v4 = h[1] & !ECN == TCPV4;
    let (tcp, addr_sum) = match (h[1] & !ECN, ether(ip), frame.get(ip)? >> 4) {
        (TCPV4, 0x0800, 4) => {
            let ihl = usize::from(frame[ip] & 15) * 4;
            if ihl < 20
                || *frame.get(ip + 9)? != 6
                || frame[ip + 6] & 0x3f != 0
                || frame[ip + 7] != 0
            {
                return None;
            }
            (ip + ihl, sum(frame.get(ip + 12..ip + 20)?))
        }
        (TCPV6, 0x86dd, 6) => {
            let mut proto = *frame.get(ip + 6)?;
            let mut t = ip + 40;
            while matches!(proto, 0 | 43 | 60) {
                proto = *frame.get(t)?;
                t += (usize::from(*frame.get(t + 1)?) + 1) * 8;
            }
            if proto != 6 {
                return None;
            }
            (t, sum(frame.get(ip + 8..ip + 40)?))
        }
        _ => return None,
    };
    let th = usize::from(frame.get(tcp + 12)? >> 4) * 4;
    let head = tcp + th;
    if th < 20
        || head >= frame.len()
        || mss == 0
        || (h[0] & NEEDS_CSUM != 0 && (start != tcp || offset != 16))
    {
        return None;
    }
    let seq = u32::from_be_bytes(frame[tcp + 4..tcp + 8].try_into().ok()?);
    let flags = frame[tcp + 13];
    let mut id = u16::from_be_bytes([frame[ip + 4], frame[ip + 5]]);
    let mut pos = 0;
    loop {
        let end = (pos + head + mss).min(frame.len());
        let last = end == frame.len();
        let f = &mut frame[pos..end];
        let n = f.len();
        if v4 {
            put(f, ip + 2, (n - ip) as u16);
            put(f, ip + 4, id);
            id = id.wrapping_add(1);
            put(f, ip + 10, 0);
            let c = finish(sum(&f[ip..tcp]));
            put(f, ip + 10, c);
        } else {
            put(f, ip + 4, (n - ip - 40) as u16);
        }
        f[tcp + 4..tcp + 8].copy_from_slice(&seq.wrapping_add(pos as u32).to_be_bytes());
        f[tcp + 13] = flags & if pos == 0 { 0xff } else { !0x80 } & if last { 0xff } else { !0x09 };
        put(f, tcp + 16, 0);
        let c = finish(addr_sum + 6 + (n - tcp) as u32 + sum(&f[tcp..]));
        put(f, tcp + 16, c);
        emit(f);
        if last {
            return Some(());
        }
        frame.copy_within(pos..pos + head, pos + mss);
        pos += mss;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::EthMloHeader;
    use std::hint::black_box;
    use std::time::Instant;

    fn tcp_packet(v6: bool, mss: u16, len: usize) -> Vec<u8> {
        let t = if v6 { 54 } else { 34 };
        let mut b = vec![0; PREFIX + t + 20 + len];
        b[0] = NEEDS_CSUM;
        b[1] = ECN | if v6 { TCPV6 } else { TCPV4 };
        b[4..6].copy_from_slice(&mss.to_ne_bytes());
        b[6..8].copy_from_slice(&(t as u16).to_ne_bytes());
        b[8..10].copy_from_slice(&16u16.to_ne_bytes());
        let f = &mut b[PREFIX..];
        if v6 {
            put(f, 12, 0x86dd);
            f[14] = 0x60;
            f[20] = 6;
            f[22..54].fill(0x23);
        } else {
            put(f, 12, 0x0800);
            f[14] = 0x45;
            f[23] = 6;
            put(f, 18, 0xffff);
            f[26..34].fill(0x34);
        }
        f[t + 4..t + 8].copy_from_slice(&0xfffffff0u32.to_be_bytes());
        f[t + 12] = 0x50;
        f[t + 13] = 0x99;
        put(f, t + 16, 123);
        for (i, x) in f[t + 20..].iter_mut().enumerate() {
            *x = i as u8;
        }
        b
    }

    // Independent byte-at-a-time checksum including a possible odd trailing octet.
    fn check(bytes: &[u8], seed: usize) -> u16 {
        let s = bytes
            .iter()
            .enumerate()
            .fold(seed, |s, (i, &x)| s + ((x as usize) << (8 * (1 - i % 2))));
        (0xffff - s % 0xffff) as u16
    }

    fn verify_tcp(v6: bool, mss: usize) {
        let t = if v6 { 54 } else { 34 };
        let mut b = tcp_packet(v6, mss as u16, 2 * mss + 3);
        let original = b.clone();
        let mut i = 0;
        segment(&mut b, true, |f| {
            let n = if i == 2 { 3 } else { mss };
            assert_eq!(f.len(), t + 20 + n);
            assert_eq!(&f[t + 20..], &original[PREFIX + t + 20 + i * mss..][..n]);
            assert_eq!(f[t + 13], [0x90, 0x10, 0x19][i]);
            assert_eq!(
                &f[t + 4..t + 8],
                &0xfffffff0u32.wrapping_add((i * mss) as u32).to_be_bytes()
            );
            let addr = if v6 {
                assert_eq!(&f[18..20], &((n + 20) as u16).to_be_bytes());
                &f[22..54]
            } else {
                assert_eq!(&f[16..18], &((n + 40) as u16).to_be_bytes());
                assert_eq!(&f[18..20], &0xffffu16.wrapping_add(i as u16).to_be_bytes());
                assert_eq!(check(&f[14..34], 0), 0xffff);
                &f[26..34]
            };
            assert_eq!(
                check(&f[t..], usize::from(!check(addr, 0)) + 6 + 20 + n),
                0xffff
            );
            i += 1;
        })
        .unwrap();
        assert_eq!(i, 3);
    }

    #[test]
    fn tcpv4_flags_id_seq_tail_checksums() {
        verify_tcp(false, 1460);
    }
    #[test]
    fn tcpv6_flags_seq_tail_checksum() {
        verify_tcp(true, 1440);
        verify_tcp(true, 17);
    }

    #[test]
    fn partial_tcp_udp_and_plain() {
        for offset in [6, 16] {
            let mut b = tcp_packet(false, 0, 11);
            b[1] = 0;
            b[8] = offset;
            let f = &mut b[PREFIX..];
            f[23] = if offset == 6 { 17 } else { 6 };
            let pos = 34 + offset as usize;
            let seed = usize::from(!check(&f[26..34], 0)) + f[23] as usize + f.len() - 34;
            put(f, pos, seed as u16);
            segment(&mut b, true, |f| assert_eq!(check(&f[34..], seed), 0xffff)).unwrap();
        }
        for vnet in [true, false] {
            let mut b = vec![0; if vnet { PREFIX } else { 0 }];
            b.extend_from_slice(&[77; 100]);
            segment(&mut b, vnet, |f| assert_eq!(f, &[77; 100])).unwrap();
        }
    }

    #[test]
    fn reject_truncated_and_invalid_offloads() {
        let mut b = tcp_packet(true, 100, 201);
        for n in 0..=PREFIX + 54 + 20 {
            assert!(segment(&mut b[..n], true, |_| panic!()).is_none());
        }
        b[8] = 255;
        assert!(segment(&mut b, true, |_| panic!()).is_none());
        b[1] = 0;
        assert!(segment(&mut b, true, |_| panic!()).is_none());
    }

    #[test]
    fn host_throughput() {
        let iterations = if cfg!(debug_assertions) { 4 } else { 10000 };
        let packet = tcp_packet(false, 1460, 64000);
        let mut buf = packet.clone();
        let start = Instant::now();
        for _ in 0..iterations {
            buf.copy_from_slice(black_box(&packet));
            let mut count = 0;
            segment(&mut buf, true, |f| {
                black_box(f);
                count += 1;
            })
            .unwrap();
            assert_eq!(count, 44);
        }
        let rate = |n: usize, start: Instant| {
            n as f64 * iterations as f64 / start.elapsed().as_secs_f64() / 1e6
        };
        eprintln!("GSO 64000 B -> 44 segments: {:.1} MB/s", rate(64000, start));
        let hdr = EthMloHeader {
            dst_mac: [0; 6],
            src_mac: [1; 6],
            version: crate::abi::ETH_MLO_VERSION,
            direction: crate::abi::ETH_DIR_RX,
            link_id: 0,
            word0: 0,
            word1: 0,
            mlo_meta: 0,
            payload_len: 0,
            frame_seq: 0,
        };
        let mut scratch = Vec::with_capacity(64000);
        let start = Instant::now();
        for _ in 0..iterations {
            let n = hdr
                .pack_frame_into(black_box(&packet[..64000]), &mut buf)
                .unwrap();
            let Some(crate::hw::RxEvent::Frame { psdu, .. }) =
                crate::hw::rx_event_reuse(black_box(&buf[..n]), &mut scratch)
            else {
                panic!()
            };
            scratch = black_box(psdu);
        }
        assert_eq!(scratch, packet[..64000]);
        eprintln!(
            "0x8958 TX pack + RX reuse 64000 B: {:.1} MB/s",
            rate(64000, start)
        );
    }
}
