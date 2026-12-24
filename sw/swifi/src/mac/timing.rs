// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! Hard timing of the MAC daemon in one place. Each constant names the requirement it derives
//! from; every relation between two of them is a compile-time assertion and a test below.

/// Requirement: Linux `TCP_RTO_MIN` (`include/net/tcp.h`, HZ / 5 = 200 ms); RFC 6298 2.4 allows it.
/// No hold in the daemon may reach it, or a missing frame becomes a transport timeout.
pub const TCP_RTO_MIN_NS: u64 = 200_000_000;

/// Requirement: Linux `nf_conntrack_udp_timeout_stream` default (120 s): a UDP entry that saw
/// traffic both ways expires after this without packets.
pub const LINUX_UDP_STREAM_TIMEOUT_NS: u64 = 120_000_000_000;

/// Requirement: IEEE 802.11-2020 10.25.6.6 (the reordering buffer release on timeout is left to
/// the implementation); value of mac80211 `HT_RX_REORDER_BUF_TIMEOUT` (HZ / 10 = 100 ms).
/// Frames behind a sequence number that does not arrive within it are delivered without it.
pub const RX_REORDER_RELEASE_NS: u64 = 100_000_000;

/// Requirement: design (fast-path maintenance: PL statistics poll, repeated `FLUSH_STA`, WAN
/// address read). !HEURISTIC!: 1 s keeps the command load negligible.
pub const FP_MAINTENANCE_NS: u64 = 1_000_000_000;

/// Requirement: design (the armed slot's rate follows the station: PL counters are read this
/// often and fed to the station's one rate controller; a reply returns well within it).
/// !HEURISTIC!: 100 ms, ten polls per maintenance period.
pub const FP_RATE_POLL_NS: u64 = 100_000_000;

/// Requirement: design (a station whose direct-path Block Ack session was recovered stays on the
/// processor path for a hold that doubles with each repeat, so recoveries cannot loop).
/// !HEURISTIC!: 1 s doubling to 64 s; the count is forgotten after 5 min without a stall.
// !HEURISTIC!: two full retry cycles of one MPDU at the 7-retry limit (8 tries and a BAR each).
/// Block Ack expiries without Block Ack progress before the watchdog recovers a station (with `ba_stall_polls`).
pub const FP_BA_STALL_TIMEOUTS: u64 = 18;
pub const FP_BA_STALL_HOLD_NS: u64 = 1_000_000_000;
pub const FP_BA_STALL_HOLD_MAX_DOUBLINGS: u32 = 6;
pub const FP_BA_STALL_FORGET_NS: u64 = 300_000_000_000;

/// Requirement: protocol (the fast path's Block Ack wait outlasts the exchange it guards: the
/// PPDU, SIFS and a Compressed BlockAck at 24 Mb/s). Facts: SIFS 16 us, BlockAck 32 us; the
/// SET_STA wait field holds at most 255 x 16 us. Without `FP_STAT_CAP_BA_WAIT_LONGEST` the
/// PPDU is capped so the exchange fits in the field.
pub const FP_BA_EXCHANGE_TAIL_US: f64 = 16.0 + 32.0;
pub const FP_BA_WAIT_FIELD_MAX_US: f64 = 255.0 * 16.0;

/// Requirement: hardware (the radio's ABI rev 2 counters are 8 bits and wrap: they must be read
/// before 255 events). !HEURISTIC!: at most one narrowing per TXOP and one bound hit per received
/// PPDU, and no exchange shorter than 80 us (shortest PPDU, SIFS, shortest reply).
pub const PHY_STATUS_POLL_NS: u64 = 20_000_000;

/// Requirement: design (one log line a second for the record path's slow sends and resets).
pub const TX_PATH_LOG_NS: u64 = 1_000_000_000;

/// Requirement: configuration (`mlo.max_inflight_bursts` is 1..=8).
pub const MAX_INFLIGHT_BURSTS_LIMIT: usize = 8;

/// Requirement: design. A record send still transferring after this is counted and logged as slow,
/// and waited out, never cut.
pub const TX_RECORD_SLOW_US: u64 = 10_000;

/// Requirement: configuration. The longest a whole record can wait to enter the radio: every record
/// that can be ahead of it (the processor's in-flight bursts at their configured limit, and one
/// A-MPDU per fast-path slot) holding the transmit path for the longest legal PPDU and its longest
/// Block Ack wait: (8 + 2) x (5,484 + 4,080) us = 95,640 us. Past it the DMA is reset.
/// !HEURISTIC!: time the medium is busy (channel access) is not in the bound.
pub const TX_RECORD_WAIT_BOUND_US: u64 = ((MAX_INFLIGHT_BURSTS_LIMIT + crate::abi::FP_MAX_STA_SLOTS) as u64)
    * (crate::abi::MAX_EHT_PPDU_US as u64 + FP_BA_WAIT_FIELD_MAX_US as u64);
const _: () = assert!(TX_RECORD_SLOW_US < TX_RECORD_WAIT_BOUND_US);

/// Requirement: hardware. !HEURISTIC!: on ABI rev 1 (v11d) fast-path aggregates of 32 KB stalled the
/// fabric's transmit path after about 9.5 MB and 16 KB ran clean over 90 MB (sw5 bench); the cause in
/// the fabric is not identified, so the measured clean size is the limit.
pub const FP_AGG_MAX_ABI_REV1: usize = 16_384;
/// Requirement: measurement. A direct-path slot's aggregation wait (us, counted from the last MPDU taken
/// in): long enough that the next largest segment (1,514 B) arrives before the burst closes, plus the
/// field's 1 us resolution. The intake rate is the release agent's measured 0.869 B per 4 ns clock with
/// encryption on (59,046 B over 67,968 clocks, swifi/b2d02/agg_c10/logs/agg_lat.log, row T4r AGG_LAT):
/// ceil(1,514 / 0.869 = 1,743 clocks = 6.97 us) + 1 = 8 us. Revision 1 keeps its 4 us.
pub const FP_AGG_WAIT_US: u8 = ((1_514 * 1_000u32).div_ceil(869).div_ceil(250) + 1) as u8;
pub const FP_AGG_WAIT_US_ABI_REV1: u8 = 4;
const MIN_EXCHANGE_NS: u64 = 80_000;

/// Requirement: design (a carried connection with no PL hit for this long leaves the PL; the
/// station's slot is released with its last one). !HEURISTIC!: 30 s, an integer number of
/// maintenance periods, below the UDP conntrack stream timeout.
pub const FP_CONN_IDLE_NS: u64 = 30_000_000_000;

/// Requirement: design (both sides of one packet through Linux's translation are seen within
/// it). !HEURISTIC!: one pass through the kernel takes well under 1 ms; 200 ms bounds how long
/// an unmatched header is kept.
pub const FP_MATCH_WINDOW_NS: u64 = 200_000_000;

/// Requirement: design (a learned connection waits at most this long for its station's slot,
/// then counts as `tid0_busy`). !HEURISTIC!: two maintenance periods.
pub const FP_PENDING_NS: u64 = 2 * FP_MAINTENANCE_NS;

const _: () = assert!(RX_REORDER_RELEASE_NS < TCP_RTO_MIN_NS);
const _: () = assert!(FP_MATCH_WINDOW_NS <= FP_PENDING_NS);
const _: () = assert!(FP_CONN_IDLE_NS % FP_MAINTENANCE_NS == 0 && FP_CONN_IDLE_NS / FP_MAINTENANCE_NS <= 255);
const _: () = assert!(FP_CONN_IDLE_NS < LINUX_UDP_STREAM_TIMEOUT_NS);
const _: () = assert!(FP_MAINTENANCE_NS < FP_PENDING_NS);
const _: () = assert!(PHY_STATUS_POLL_NS <= 255 * MIN_EXCHANGE_NS);
const _: () = assert!(FP_RATE_POLL_NS < FP_MAINTENANCE_NS && FP_MAINTENANCE_NS % FP_RATE_POLL_NS == 0);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reorder_release_is_below_tcp_minimum_rto() {
        assert!(RX_REORDER_RELEASE_NS < TCP_RTO_MIN_NS);
    }

    #[test]
    fn match_window_fits_in_the_pending_wait() {
        assert!(FP_MATCH_WINDOW_NS <= FP_PENDING_NS);
    }

    #[test]
    fn idle_timeout_is_whole_maintenance_periods_in_a_u8() {
        assert_eq!(FP_CONN_IDLE_NS % FP_MAINTENANCE_NS, 0);
        assert!(FP_CONN_IDLE_NS / FP_MAINTENANCE_NS <= 255);
    }

    #[test]
    fn idle_timeout_is_below_the_udp_conntrack_stream_timeout() {
        assert!(FP_CONN_IDLE_NS < LINUX_UDP_STREAM_TIMEOUT_NS);
    }

    #[test]
    fn phy_status_poll_reads_the_8_bit_counters_before_they_wrap() {
        assert!(PHY_STATUS_POLL_NS / MIN_EXCHANGE_NS <= 255);
    }

    #[test]
    fn rate_poll_divides_the_maintenance_period() {
        assert!(FP_RATE_POLL_NS < FP_MAINTENANCE_NS);
        assert_eq!(FP_MAINTENANCE_NS % FP_RATE_POLL_NS, 0);
    }

    #[test]
    fn pending_wait_spans_more_than_one_maintenance_period() {
        assert!(FP_MAINTENANCE_NS < FP_PENDING_NS);
    }
}
