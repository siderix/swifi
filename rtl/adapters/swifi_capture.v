// SPDX-License-Identifier: CERN-OHL-S-2.0
// Copyright (c) 2026 SWiFi Contributors @ UCSD
`timescale 1ns/1ps
// Wi-Fi 7/8 dual-path fir_compiler (18-bit signed in 24-bit byte-aligned lanes)
// combinational unpack/saturation wrappers over unmodified radio transport
// primitives (`rtl/adapters/transport.v`).

// Combinational unpack and signed 16-bit saturation of two byte-aligned FIR lanes.
module swifi_iq_saturate #(
    parameter integer SAMPLE_BITS = 18,
    parameter integer FIR_LANE_BITS = 24
)(
    input wire [2*FIR_LANE_BITS-1:0] data,
    output wire [31:0] packed_iq
);
    genvar lane;
    generate if (SAMPLE_BITS > 16 || FIR_LANE_BITS != 16) begin: unpack_iq
        for (lane = 0; lane < 2; lane = lane + 1) begin: lanes
            wire [SAMPLE_BITS-1:0] value = data[lane*FIR_LANE_BITS +: SAMPLE_BITS];
            if (SAMPLE_BITS > 16) begin: sat
                wire [SAMPLE_BITS-16:0] high = value[SAMPLE_BITS-1:15];
                wire saturated = |high && !(&high);
                assign packed_iq[16*lane +: 16] = saturated ?
                    {value[SAMPLE_BITS-1], {15{!value[SAMPLE_BITS-1]}}} : value[15:0];
            end else begin: pass
                assign packed_iq[16*lane +: 16] = value[15:0];
            end
        end
    end else begin: direct_iq
        assign packed_iq = data;
    end endgenerate
endmodule

// Output-registered capture wrapper (delegates state to `radio_capture`).
module swifi_capture #(
    parameter integer SAMPLE_BITS = 18,
    parameter integer FIR_LANE_BITS = 24
)(
    input wire clk, rst_n, enable,
    input wire [2*FIR_LANE_BITS-1:0] data,
    input wire valid, source_fault,
    output wire [31:0] fifo_data,
    output wire fifo_valid,
    input wire fifo_ready,
    output wire [31:0] faults, samples
);
    wire [31:0] packed_iq;
    swifi_iq_saturate #(.SAMPLE_BITS(SAMPLE_BITS), .FIR_LANE_BITS(FIR_LANE_BITS))
        unpack(.data(data), .packed_iq(packed_iq));
    radio_capture capture(
        .clk(clk), .rst_n(rst_n), .enable(enable),
        .data(packed_iq), .valid(valid), .source_fault(source_fault),
        .fifo_data(fifo_data), .fifo_valid(fifo_valid), .fifo_ready(fifo_ready),
        .faults(faults), .samples(samples));
endmodule

// Output-registered RX sample adapter wrapper (delegates state to `radio_rx_samples`).
module swifi_rx_samples #(
    parameter PACKETIZED = 0,
    parameter integer SAMPLE_BITS = 18,
    parameter integer FIR_LANE_BITS = 24
)(
    input wire clk, rst_n,
    input wire [31:0] control, converter_faults,
    output wire [31:0] status,
    output wire filter_reset_n,
    input wire [2*FIR_LANE_BITS-1:0] fir_data,
    input wire fir_valid,
    output wire [31:0] fifo_data,
    output wire fifo_valid,
    input wire fifo_ready
);
    wire [31:0] packed_iq;
    wire raw_filter_reset_n;
    (* dont_touch = "yes" *) reg filter_reset_n_q = 1'b0;
    always @(posedge clk) filter_reset_n_q <= raw_filter_reset_n;
    assign filter_reset_n = filter_reset_n_q;
    swifi_iq_saturate #(.SAMPLE_BITS(SAMPLE_BITS), .FIR_LANE_BITS(FIR_LANE_BITS))
        unpack(.data(fir_data), .packed_iq(packed_iq));
    radio_rx_samples #(.PACKETIZED(PACKETIZED)) rx(
        .clk(clk), .rst_n(rst_n), .control(control),
        .converter_faults(converter_faults), .status(status),
        .filter_reset_n(raw_filter_reset_n), .fir_data(packed_iq), .fir_valid(fir_valid),
        .fifo_data(fifo_data), .fifo_valid(fifo_valid), .fifo_ready(fifo_ready));
endmodule
