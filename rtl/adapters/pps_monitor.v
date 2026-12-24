// SPDX-License-Identifier: CERN-OHL-S-2.0
// Copyright (c) 2026 SWiFi Contributors @ UCSD
`timescale 1ns/1ps
// Board-level 1PPS / IRIG comparator monitor and registered AXI4-Stream
// valid-only pin/status latch for RFSoC radio platforms (no input registers,
// registered outputs only).

module radio_pps_monitor #(
    parameter integer CLOCK_HZ = 250000000
) (
    (* X_INTERFACE_INFO = "xilinx.com:signal:clock:1.0 clk CLK" *)
    (* X_INTERFACE_PARAMETER = "ASSOCIATED_RESET rst_n" *)
    input  wire        clk,
    (* X_INTERFACE_INFO = "xilinx.com:signal:reset:1.0 rst_n RST" *)
    (* X_INTERFACE_PARAMETER = "POLARITY ACTIVE_LOW" *)
    input  wire        rst_n,
    input  wire        pps_in,
    output wire [31:0] pps_status,
    output wire [31:0] pps_count
);
    localparam [31:0] MIN_INTERVAL_CC = (CLOCK_HZ / 10) * 9;  // 0.9 s guard
    localparam [31:0] LOST_TIMEOUT_CC = (CLOCK_HZ / 10) * 15; // 1.5 s timeout

    (* ASYNC_REG = "TRUE" *) reg pps_meta_q;
    (* ASYNC_REG = "TRUE" *) reg pps_sync_q;
    reg        pps_sync_d_q;
    reg [3:0]  arm_cnt_q;
    reg        seen_q;
    reg        lost_q;
    reg        extra_q;
    reg [31:0] elapsed_q;
    reg [27:0] period_q;
    reg [31:0] count_q;

    wire armed  = (arm_cnt_q == 4'd15);
    wire rising = pps_sync_q && !pps_sync_d_q;

    always @(posedge clk) begin
        if (!rst_n) begin
            pps_meta_q   <= 1'b0;
            pps_sync_q   <= 1'b0;
            pps_sync_d_q <= 1'b0;
            arm_cnt_q    <= 4'd0;
            seen_q       <= 1'b0;
            lost_q       <= 1'b0;
            extra_q      <= 1'b0;
            elapsed_q    <= 32'd0;
            period_q     <= 28'd0;
            count_q      <= 32'd0;
        end else begin
            pps_meta_q   <= pps_in;
            pps_sync_q   <= pps_meta_q;
            pps_sync_d_q <= pps_sync_q;
            if (!armed)
                arm_cnt_q <= arm_cnt_q + 4'd1;
            if (elapsed_q != 32'hFFFF_FFFF)
                elapsed_q <= elapsed_q + 32'd1;
            if (armed && rising) begin
                if (!seen_q || (elapsed_q >= MIN_INTERVAL_CC)) begin
                    if (seen_q && !lost_q)
                        period_q <= elapsed_q[27:0];
                    seen_q    <= 1'b1;
                    lost_q    <= 1'b0;
                    elapsed_q <= 32'd0;
                    count_q   <= count_q + 32'd1;
                end else begin
                    extra_q <= 1'b1;
                end
            end else if (seen_q && (elapsed_q > LOST_TIMEOUT_CC)) begin
                lost_q <= 1'b1;
            end
        end
    end

    assign pps_status = {period_q, 1'b0, extra_q, lost_q, seen_q};
    assign pps_count  = count_q;
endmodule

// Fail-safe registered holding latch for a valid-only AXI4-Stream output
// (e.g., hardware TDD TX-enable pad pair or live status GPIO).
// `data_out` resets to 0; complementary `data_out_n` resets to all-1s on the
// exact same clock edge for active-low or dual-control SPDT T/R switches.
module radio_axis_latch #(
    parameter integer DATA_BITS = 8,
    parameter integer OUT_BITS  = 1
) (
    (* X_INTERFACE_INFO = "xilinx.com:signal:clock:1.0 clk CLK" *)
    (* X_INTERFACE_PARAMETER = "ASSOCIATED_BUSIF s_axis, ASSOCIATED_RESET rst_n" *)
    input  wire                clk,
    (* X_INTERFACE_INFO = "xilinx.com:signal:reset:1.0 rst_n RST" *)
    (* X_INTERFACE_PARAMETER = "POLARITY ACTIVE_LOW" *)
    input  wire                rst_n,
    input  wire [DATA_BITS-1:0] s_axis_tdata,
    input  wire                s_axis_tvalid,
    output reg  [OUT_BITS-1:0] data_out = {OUT_BITS{1'b0}},
    output reg  [OUT_BITS-1:0] data_out_n = {OUT_BITS{1'b1}}
);
    always @(posedge clk) begin
        if (!rst_n) begin
            data_out   <= {OUT_BITS{1'b0}};
            data_out_n <= {OUT_BITS{1'b1}};
        end else if (s_axis_tvalid) begin
            data_out   <= s_axis_tdata[OUT_BITS-1:0];
            data_out_n <= ~s_axis_tdata[OUT_BITS-1:0];
        end
    end
endmodule
