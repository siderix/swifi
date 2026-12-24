# SWiFi throughput measurements

Use `PATCH /api/v1/config` to set the following `mlo` fields. Reassociate
before measuring new RX capabilities.

| Field | Behavior |
| --- | --- |
| `rx_max_ampdu_bytes` | Defaults to 65,535. Status reports the largest HT step (8,191, 16,383, 32,767 or 65,535) within the request and the radio operating set. Without a table the AP advertises 8,191. |
| `wmm_be_aifsn` | Omitted by default. Set to 3 for standard OFDM WMM or 2 through 15 for a best-effort AIFSN trial. Set to null to omit the element. |

Only raise the operating-set limit after radio verification including HT admission.
The aggregate limit leaves the individual MPDU code and A-MSDU policy unchanged.
PL requires a 64-entry TX BlockAck window. The MAC finishes software TID 0
before handoff and pauses TAP intake under ordinary ACK pressure.

## Counters

Take separate `GET /api/v1/status` snapshot pairs around download and upload.
Under `fastpath.slots[]`, match slot, station and generation within one daemon
run. Require non-null `traffic` and increasing `samples`. The first enabled
reply establishes the baseline. Raw `stats` retain hardware lifetime values.

Use differences of the 64-bit `traffic` counters. Divide `dl_new_mpdus`
by `dl_ampdus` for new packets per launch. Adding `dl_retry_marks` and
subtracting `dl_drops` in the numerator estimates attempts. Retry marks
represent queued work and drops mix ingest and retry-limit losses. The
radio does not report exact attempts. `ul_packets` and `ul_bytes` count
uplink forwarding, including reverse traffic during a download.

For software BlockAck, `stats.tx_ba_ppdus`, `tx_ba_new_mpdus` and
`tx_ba_retx_mpdus` count accepted submissions per link copy, including
singletons. Ordinary stop-and-wait traffic is excluded.
