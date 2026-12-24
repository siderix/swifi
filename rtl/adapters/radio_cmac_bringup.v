// SPDX-License-Identifier: CERN-OHL-S-2.0
// Copyright (c) 2026 SWiFi Contributors @ UCSD
`timescale 1ns/1ps

// Processor-free CMAC bring-up: an AXI4-Lite master that runs the link start
// sequence in fabric, so the fronthaul link stands up on the board's own clocks
// with no software and no driver.
//
// The proven RFSoC 4x2 configuration includes the GT and shared logic in the
// core and controls the link over AXI4-Lite, so bring-up is a register
// sequence, not discrete pins. This is the RFSoC-PYNQ `cmac.py start()`
// sequence, issued by hardware:
//   1. CONFIGURATION_RX_REG1 (0x0014) = 0x1   enable RX
//   2. (optional) RS-FEC enable register      match the link partner
//   3. CONFIGURATION_TX_REG1 (0x000C) = 0x10  TX sends remote fault
//   4. poll STAT_RX_STATUS_REG (0x0204) bit 1 wait for RX alignment
//   5. CONFIGURATION_TX_REG1 (0x000C) = 0x1   enable TX, which is link up
// Alignment is re-read while up; losing it restarts the sequence.
//
// Ported from the RayNet 100 GbE driver, which proved this sequence on this
// board's QSFP28 cage.
module radio_cmac_bringup #(
    parameter integer RS_FEC_ENABLE = 0,
    // RS-FEC enable register (PG203), written with RSFEC_VALUE when enabled.
    parameter [31:0] RSFEC_ADDR = 32'h107C,
    parameter [31:0] RSFEC_VALUE = 32'h0000_0003,       // transmit and receive
    parameter integer POLL_PERIOD = 32'd65536           // re-read alignment when up
)(
    (* X_INTERFACE_INFO = "xilinx.com:signal:clock:1.0 clk CLK" *)
    (* X_INTERFACE_PARAMETER = "ASSOCIATED_BUSIF M_AXI, ASSOCIATED_RESET rst" *)
    input wire clk,
    (* X_INTERFACE_INFO = "xilinx.com:signal:reset:1.0 rst RST" *)
    (* X_INTERFACE_PARAMETER = "POLARITY ACTIVE_HIGH" *)
    input wire rst,

    output reg [31:0] m_axi_awaddr,
    output reg m_axi_awvalid,
    input wire m_axi_awready,
    output wire [2:0] m_axi_awprot,
    output reg [31:0] m_axi_wdata,
    output wire [3:0] m_axi_wstrb,
    output reg m_axi_wvalid,
    input wire m_axi_wready,
    input wire [1:0] m_axi_bresp,
    input wire m_axi_bvalid,
    output reg m_axi_bready,
    output reg [31:0] m_axi_araddr,
    output reg m_axi_arvalid,
    input wire m_axi_arready,
    output wire [2:0] m_axi_arprot,
    input wire [31:0] m_axi_rdata,
    input wire [1:0] m_axi_rresp,
    input wire m_axi_rvalid,
    output reg m_axi_rready,

    output reg link_up
);
    assign m_axi_awprot = 3'b000;
    assign m_axi_arprot = 3'b000;
    assign m_axi_wstrb = 4'b1111;

    // `rst` is the core's receive-user-clock reset while this master runs on the
    // free-running initialization clock, so reset release is synchronized here.
    // The raw hop is the only crossing, and the constraints exclude it.
    reg rst_meta = 1'b1, rst_i = 1'b1;
    always @(posedge clk) begin
        rst_meta <= rst;
        rst_i <= rst_meta;
    end

    localparam [3:0]
        S_RX_EN = 4'd0, S_FEC = 4'd1, S_TX_RFI = 4'd2, S_POLL = 4'd3, S_TX_EN = 4'd4,
        S_UP = 4'd5, W_ADDR = 4'd6, W_RESP = 4'd7, R_ADDR = 4'd8, R_DATA = 4'd9;
    reg [3:0] state, ret;
    reg [31:0] poll;

    task do_write(input [31:0] address, input [31:0] data, input [3:0] resume);
        begin
            m_axi_awaddr <= address; m_axi_awvalid <= 1'b1;
            m_axi_wdata <= data; m_axi_wvalid <= 1'b1;
            ret <= resume; state <= W_ADDR;
        end
    endtask
    task do_read(input [31:0] address, input [3:0] resume);
        begin
            m_axi_araddr <= address; m_axi_arvalid <= 1'b1;
            ret <= resume; state <= R_ADDR;
        end
    endtask

    always @(posedge clk) begin
        if (rst_i) begin
            state <= S_RX_EN; ret <= S_RX_EN; link_up <= 1'b0; poll <= 32'd0;
            m_axi_awvalid <= 1'b0; m_axi_wvalid <= 1'b0; m_axi_bready <= 1'b0;
            m_axi_arvalid <= 1'b0; m_axi_rready <= 1'b0;
            m_axi_awaddr <= 32'd0; m_axi_wdata <= 32'd0; m_axi_araddr <= 32'd0;
        end else begin
            case (state)
                S_RX_EN: do_write(32'h0014, 32'h0000_0001, RS_FEC_ENABLE ? S_FEC : S_TX_RFI);
                S_FEC: do_write(RSFEC_ADDR, RSFEC_VALUE, S_TX_RFI);
                S_TX_RFI: do_write(32'h000C, 32'h0000_0010, S_POLL);
                S_POLL: do_read(32'h0204, S_POLL);
                S_TX_EN: do_write(32'h000C, 32'h0000_0001, S_UP);
                S_UP: begin
                    link_up <= 1'b1;
                    if (poll >= POLL_PERIOD[31:0]) begin
                        poll <= 32'd0;
                        do_read(32'h0204, S_UP);
                    end else poll <= poll + 32'd1;
                end
                W_ADDR: begin
                    if (m_axi_awready) m_axi_awvalid <= 1'b0;
                    if (m_axi_wready) m_axi_wvalid <= 1'b0;
                    if ((!m_axi_awvalid || m_axi_awready) && (!m_axi_wvalid || m_axi_wready)) begin
                        m_axi_bready <= 1'b1;
                        state <= W_RESP;
                    end
                end
                W_RESP: if (m_axi_bvalid) begin
                    m_axi_bready <= 1'b0;
                    state <= ret;
                end
                R_ADDR: if (m_axi_arready) begin
                    m_axi_arvalid <= 1'b0;
                    m_axi_rready <= 1'b1;
                    state <= R_DATA;
                end
                R_DATA: if (m_axi_rvalid) begin
                    m_axi_rready <= 1'b0;
                    // Receive alignment is bit 1 of the status register.
                    if (ret == S_POLL) state <= m_axi_rdata[1] ? S_TX_EN : S_POLL;
                    else if (ret == S_UP) begin
                        if (!m_axi_rdata[1]) begin link_up <= 1'b0; state <= S_RX_EN; end
                        else state <= S_UP;
                    end else state <= ret;
                end
                default: state <= S_RX_EN;
            endcase
        end
    end
endmodule
