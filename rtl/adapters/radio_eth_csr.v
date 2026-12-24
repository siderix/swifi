// SPDX-License-Identifier: CERN-OHL-S-2.0
// Copyright (c) 2026 SWiFi Contributors @ UCSD
`timescale 1ns/1ps

// The fronthaul transport's whole software view, on the kernel clock: link
// state, the frame counters, and the accept filter software may set.
// Word addresses, byte offset in brackets:
//   0 [0x00] R  link up in bit 0
//   1 [0x04] R  frames delivered to the fabric
//   2 [0x08] R  frames the wire delivered that the fabric did not get
//   3 [0x0C] R  frames transmitted
//   4 [0x10] RW accepted destination MAC, low 32 bits
//   5 [0x14] RW {VLAN filter[29], MAC filter[28], VLAN identifier[27:16],
//                accepted destination MAC high 16 bits[15:0]}
//   6 [0x18] R  {29'b0, rx_block_lock[2], rx_status[1], hi_ber[0]} (25G);
//                100G reads zero.
//   7 (0x1c) R fixed RS-FEC capability.
//   8 (0x20) R FEC faults/alignment; reading latches the counter snapshot.
//   9..11 (0x24..0x2c) R corrected/uncorrected codewords and corrected symbols.
//  12 (0x30) R frames the fabric delivered toward the processor (S2MM)
//  13 (0x34) R processor-bound frames refused for lack of a whole-frame credit
//               or cut at the frame limit; 12 and 13 read zero without that stage.
// Both filters are off at reset, which accepts every frame the link delivers.
// A filter written while frames are arriving cannot split one: the decision is
// taken once, on a frame's first beat.
//
// Byte strobes are ignored: every register is one 32-bit word. Address bits
// above the map alias onto it. Read data and writable controls are registered.
module radio_eth_csr #(parameter RS_FEC = 0) (
    (* X_INTERFACE_INFO = "xilinx.com:signal:clock:1.0 clk CLK" *)
    (* X_INTERFACE_PARAMETER = "ASSOCIATED_BUSIF s_axi, ASSOCIATED_RESET rst_n" *)
    input wire clk,
    (* X_INTERFACE_INFO = "xilinx.com:signal:reset:1.0 rst_n RST" *)
    (* X_INTERFACE_PARAMETER = "POLARITY ACTIVE_LOW" *)
    input wire rst_n,
    input wire [15:0] s_axi_awaddr,
    input wire [2:0] s_axi_awprot,
    input wire s_axi_awvalid,
    output wire s_axi_awready,
    input wire [31:0] s_axi_wdata,
    input wire [3:0] s_axi_wstrb,
    input wire s_axi_wvalid,
    output wire s_axi_wready,
    output wire [1:0] s_axi_bresp,
    output wire s_axi_bvalid,
    input wire s_axi_bready,
    input wire [15:0] s_axi_araddr,
    input wire [2:0] s_axi_arprot,
    input wire s_axi_arvalid,
    output wire s_axi_arready,
    output wire [31:0] s_axi_rdata,
    output wire [1:0] s_axi_rresp,
    output wire s_axi_rvalid,
    input wire s_axi_rready,

    input wire link_status,
    input wire [31:0] rx_frames, rx_drops, tx_frames, ps_rx_frames, ps_rx_drops,
    input wire [2:0] pcs_status,
    output reg [31:0] filter_low, filter_high,
    input wire [96:0] fec_status,
    input wire [1:0] fec_faults
);
    // Reading status latches one coherent set of cumulative FEC counters.
    reg [96:0] fec_snapshot;
    always @(posedge clk) begin
        if (!rst_n) fec_snapshot <= 0;
        else if (s_axi_arvalid && s_axi_arready && s_axi_araddr[5:2] == 8)
            fec_snapshot <= fec_status;
    end

    reg written, read;
    reg [31:0] value;
    wire writing = s_axi_awvalid && s_axi_wvalid && (!written || s_axi_bready);
    wire reading = s_axi_arvalid && (!read || s_axi_rready);
    assign s_axi_awready = writing;
    assign s_axi_wready = writing;
    assign s_axi_bvalid = written;
    assign s_axi_bresp = 2'b00;
    assign s_axi_arready = reading;
    assign s_axi_rvalid = read;
    assign s_axi_rresp = 2'b00;
    assign s_axi_rdata = value;
    always @(posedge clk) begin
        if (!rst_n) begin
            written <= 1'b0; read <= 1'b0; value <= 32'd0;
            filter_low <= 32'd0; filter_high <= 32'd0;
        end else begin
            if (writing) begin
                written <= 1'b1;
                if (s_axi_awaddr[4:2] == 3'd4) filter_low <= s_axi_wdata;
                if (s_axi_awaddr[4:2] == 3'd5) filter_high <= s_axi_wdata;
            end else if (s_axi_bready) written <= 1'b0;
            if (reading) begin
                read <= 1'b1;
                case (s_axi_araddr[5:2])
                    4'd0: value <= {31'd0, link_status};
                    4'd1: value <= rx_frames;
                    4'd2: value <= rx_drops;
                    4'd3: value <= tx_frames;
                    4'd4: value <= filter_low;
                    4'd5: value <= filter_high;
                    4'd6: value <= {29'b0, pcs_status};
                    4'd7: value <= RS_FEC;
                4'd8: value <= RS_FEC ? {29'd0, fec_faults, fec_status[0]} : 32'd0;
                4'd9: value <= RS_FEC ? fec_snapshot[32:1] : 32'd0;
                4'd10: value <= RS_FEC ? fec_snapshot[64:33] : 32'd0;
                4'd11: value <= RS_FEC ? fec_snapshot[96:65] : 32'd0;
                4'd12: value <= ps_rx_frames;
                4'd13: value <= ps_rx_drops;
                default: value <= 32'd0;
                endcase
            end else if (s_axi_rready) read <= 1'b0;
        end
    end
endmodule
