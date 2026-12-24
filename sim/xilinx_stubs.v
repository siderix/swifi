// SPDX-License-Identifier: CERN-OHL-S-2.0
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//
// Lightweight Verilog port stubs for AMD/Xilinx UltraScale+ primitives, XPM
// macros, and Vivado catalog IP cores instantiated by SWiFi RTL.
// Strictly for offline `iverilog -g2012 -tnull` syntax and hierarchy audits;
// NOT for synthesis or functional simulation (Vivado supplies the real models).

`timescale 1ns/1ps

module LUT6 #(
    parameter [63:0] INIT = 64'h0000000000000000
) (
    output wire O,
    input  wire I0,
    input  wire I1,
    input  wire I2,
    input  wire I3,
    input  wire I4,
    input  wire I5
);
    assign O = INIT[{I5, I4, I3, I2, I1, I0}];
endmodule

module DSP48E2 #(
    parameter integer ACASCREG = 1,
    parameter integer ADREG = 1,
    parameter integer ALUMODEREG = 1,
    parameter AMULTSEL = "A",
    parameter integer AREG = 1,
    parameter AUTORESET_PATDET = "NO_RESET",
    parameter AUTORESET_PRIORITY = "RESET",
    parameter A_INPUT = "DIRECT",
    parameter integer BCASCREG = 1,
    parameter BMULTSEL = "B",
    parameter integer BREG = 1,
    parameter B_INPUT = "DIRECT",
    parameter integer CARRYINREG = 1,
    parameter integer CARRYINSELREG = 1,
    parameter integer CREG = 1,
    parameter integer DREG = 1,
    parameter integer INMODEREG = 1,
    parameter [3:0] IS_ALUMODE_INVERTED = 4'b0000,
    parameter [0:0] IS_CARRYIN_INVERTED = 1'b0,
    parameter [0:0] IS_CLK_INVERTED = 1'b0,
    parameter [4:0] IS_INMODE_INVERTED = 5'b00000,
    parameter [8:0] IS_OPMODE_INVERTED = 9'b000000000,
    parameter [0:0] IS_RSTALLCARRYIN_INVERTED = 1'b0,
    parameter [0:0] IS_RSTALUMODE_INVERTED = 1'b0,
    parameter [0:0] IS_RSTA_INVERTED = 1'b0,
    parameter [0:0] IS_RSTB_INVERTED = 1'b0,
    parameter [0:0] IS_RSTCTRL_INVERTED = 1'b0,
    parameter [0:0] IS_RSTC_INVERTED = 1'b0,
    parameter [0:0] IS_RSTD_INVERTED = 1'b0,
    parameter [0:0] IS_RSTINMODE_INVERTED = 1'b0,
    parameter [0:0] IS_RSTM_INVERTED = 1'b0,
    parameter [0:0] IS_RSTP_INVERTED = 1'b0,
    parameter [47:0] MASK = 48'h3FFFFFFFFFFF,
    parameter integer MREG = 1,
    parameter integer OPMODEREG = 1,
    parameter [47:0] PATTERN = 48'h000000000000,
    parameter PREADDINSEL = "A",
    parameter integer PREG = 1,
    parameter RND = 48'h000000000000,
    parameter SEL_MASK = "MASK",
    parameter SEL_PATTERN = "PATTERN",
    parameter USE_MULT = "MULTIPLY",
    parameter USE_PATTERN_DETECT = "NO_PATDET",
    parameter USE_SIMD = "ONE48",
    parameter USE_WIDEXOR = "FALSE",
    parameter XORSIMD = "XOR24_48_96"
) (
    output wire [29:0] ACOUT,
    output wire [17:0] BCOUT,
    output wire        CARRYCASCOUT,
    output wire [3:0]  CARRYOUT,
    output wire        MULTSIGNOUT,
    output wire        OVERFLOW,
    output wire [47:0] P,
    output wire        PATTERNBDETECT,
    output wire        PATTERNDETECT,
    output wire [47:0] PCOUT,
    output wire        UNDERFLOW,
    output wire [7:0]  XOROUT,
    input  wire [29:0] A,
    input  wire [29:0] ACIN,
    input  wire [3:0]  ALUMODE,
    input  wire [17:0] B,
    input  wire [17:0] BCIN,
    input  wire [47:0] C,
    input  wire        CARRYCASCIN,
    input  wire        CARRYIN,
    input  wire [2:0]  CARRYINSEL,
    input  wire        CEA1,
    input  wire        CEA2,
    input  wire        CEAD,
    input  wire        CEALUMODE,
    input  wire        CEB1,
    input  wire        CEB2,
    input  wire        CEC,
    input  wire        CECARRYIN,
    input  wire        CECTRL,
    input  wire        CED,
    input  wire        CEINMODE,
    input  wire        CEM,
    input  wire        CEP,
    input  wire        CLK,
    input  wire [26:0] D,
    input  wire [4:0]  INMODE,
    input  wire        MULTSIGNIN,
    input  wire [8:0]  OPMODE,
    input  wire [47:0] PCIN,
    input  wire        RSTA,
    input  wire        RSTALLCARRYIN,
    input  wire        RSTALUMODE,
    input  wire        RSTB,
    input  wire        RSTC,
    input  wire        RSTCTRL,
    input  wire        RSTD,
    input  wire        RSTINMODE,
    input  wire        RSTM,
    input  wire        RSTP
);
    assign ACOUT = 30'd0;
    assign BCOUT = 18'd0;
    assign CARRYCASCOUT = 1'b0;
    assign CARRYOUT = 4'd0;
    assign MULTSIGNOUT = 1'b0;
    assign OVERFLOW = 1'b0;
    assign P = 48'd0;
    assign PATTERNBDETECT = 1'b0;
    assign PATTERNDETECT = 1'b0;
    assign PCOUT = 48'd0;
    assign UNDERFLOW = 1'b0;
    assign XOROUT = 8'd0;
endmodule

module URAM288 #(
    parameter integer AUTO_SLEEP_LATENCY = 8,
    parameter integer AVG_CONS_INACTIVE_CYCLES = 10,
    parameter BWE_MODE_A = "PARITY_INTERLEAVED",
    parameter BWE_MODE_B = "PARITY_INTERLEAVED",
    parameter CASCADE_ORDER_A = "NONE",
    parameter CASCADE_ORDER_B = "NONE",
    parameter EN_AUTO_SLEEP_MODE = "FALSE",
    parameter EN_ECC_RD_A = "FALSE",
    parameter EN_ECC_RD_B = "FALSE",
    parameter EN_ECC_WR_A = "FALSE",
    parameter EN_ECC_WR_B = "FALSE",
    parameter IREG_PRE_A = "FALSE",
    parameter IREG_PRE_B = "FALSE",
    parameter [0:0] IS_CLK_INVERTED = 1'b0,
    parameter [0:0] IS_EN_A_INVERTED = 1'b0,
    parameter [0:0] IS_EN_B_INVERTED = 1'b0,
    parameter [0:0] IS_RDB_WR_A_INVERTED = 1'b0,
    parameter [0:0] IS_RDB_WR_B_INVERTED = 1'b0,
    parameter [0:0] IS_RST_A_INVERTED = 1'b0,
    parameter [0:0] IS_RST_B_INVERTED = 1'b0,
    parameter MATRIX_ID = "NONE",
    parameter integer NUM_UNIQUE_SELF_ADDR_A = 1,
    parameter integer NUM_UNIQUE_SELF_ADDR_B = 1,
    parameter integer NUM_URAM_IN_MATRIX = 1,
    parameter OREG_A = "FALSE",
    parameter OREG_B = "FALSE",
    parameter OREG_ECC_A = "FALSE",
    parameter OREG_ECC_B = "FALSE",
    parameter REG_CAS_A = "FALSE",
    parameter REG_CAS_B = "FALSE",
    parameter RST_MODE_A = "SYNC",
    parameter RST_MODE_B = "SYNC",
    parameter [10:0] SELF_ADDR_A = 11'h000,
    parameter [10:0] SELF_ADDR_B = 11'h000,
    parameter [10:0] SELF_MASK_A = 11'h7ff,
    parameter [10:0] SELF_MASK_B = 11'h7ff,
    parameter USE_EXT_CE_A = "FALSE",
    parameter USE_EXT_CE_B = "FALSE"
) (
    output wire [22:0] CAS_OUT_ADDR_A,
    output wire [22:0] CAS_OUT_ADDR_B,
    output wire [8:0]  CAS_OUT_BWE_A,
    output wire [8:0]  CAS_OUT_BWE_B,
    output wire        CAS_OUT_DBITERR_A,
    output wire        CAS_OUT_DBITERR_B,
    output wire [71:0] CAS_OUT_DIN_A,
    output wire [71:0] CAS_OUT_DIN_B,
    output wire [71:0] CAS_OUT_DOUT_A,
    output wire [71:0] CAS_OUT_DOUT_B,
    output wire        CAS_OUT_EN_A,
    output wire        CAS_OUT_EN_B,
    output wire        CAS_OUT_RDACCESS_A,
    output wire        CAS_OUT_RDACCESS_B,
    output wire        CAS_OUT_RDB_WR_A,
    output wire        CAS_OUT_RDB_WR_B,
    output wire        CAS_OUT_SBITERR_A,
    output wire        CAS_OUT_SBITERR_B,
    output wire        DBITERR_A,
    output wire        DBITERR_B,
    output wire [71:0] DOUT_A,
    output wire [71:0] DOUT_B,
    output wire        RDACCESS_A,
    output wire        RDACCESS_B,
    output wire        SBITERR_A,
    output wire        SBITERR_B,
    input  wire [22:0] ADDR_A,
    input  wire [22:0] ADDR_B,
    input  wire [8:0]  BWE_A,
    input  wire [8:0]  BWE_B,
    input  wire [22:0] CAS_IN_ADDR_A,
    input  wire [22:0] CAS_IN_ADDR_B,
    input  wire [8:0]  CAS_IN_BWE_A,
    input  wire [8:0]  CAS_IN_BWE_B,
    input  wire        CAS_IN_DBITERR_A,
    input  wire        CAS_IN_DBITERR_B,
    input  wire [71:0] CAS_IN_DIN_A,
    input  wire [71:0] CAS_IN_DIN_B,
    input  wire [71:0] CAS_IN_DOUT_A,
    input  wire [71:0] CAS_IN_DOUT_B,
    input  wire        CAS_IN_EN_A,
    input  wire        CAS_IN_EN_B,
    input  wire        CAS_IN_RDACCESS_A,
    input  wire        CAS_IN_RDACCESS_B,
    input  wire        CAS_IN_RDB_WR_A,
    input  wire        CAS_IN_RDB_WR_B,
    input  wire        CAS_IN_SBITERR_A,
    input  wire        CAS_IN_SBITERR_B,
    input  wire        CLK,
    input  wire [71:0] DIN_A,
    input  wire [71:0] DIN_B,
    input  wire        EN_A,
    input  wire        EN_B,
    input  wire        INJECT_DBITERR_A,
    input  wire        INJECT_DBITERR_B,
    input  wire        INJECT_SBITERR_A,
    input  wire        INJECT_SBITERR_B,
    input  wire        OREG_CE_A,
    input  wire        OREG_CE_B,
    input  wire        OREG_ECC_CE_A,
    input  wire        OREG_ECC_CE_B,
    input  wire        RDB_WR_A,
    input  wire        RDB_WR_B,
    input  wire        RST_A,
    input  wire        RST_B,
    input  wire        SLEEP
);
    assign CAS_OUT_ADDR_A = 23'd0;
    assign CAS_OUT_ADDR_B = 23'd0;
    assign CAS_OUT_BWE_A = 9'd0;
    assign CAS_OUT_BWE_B = 9'd0;
    assign CAS_OUT_DBITERR_A = 1'b0;
    assign CAS_OUT_DBITERR_B = 1'b0;
    assign CAS_OUT_DIN_A = 72'd0;
    assign CAS_OUT_DIN_B = 72'd0;
    assign CAS_OUT_DOUT_A = 72'd0;
    assign CAS_OUT_DOUT_B = 72'd0;
    assign CAS_OUT_EN_A = 1'b0;
    assign CAS_OUT_EN_B = 1'b0;
    assign CAS_OUT_RDACCESS_A = 1'b0;
    assign CAS_OUT_RDACCESS_B = 1'b0;
    assign CAS_OUT_RDB_WR_A = 1'b0;
    assign CAS_OUT_RDB_WR_B = 1'b0;
    assign CAS_OUT_SBITERR_A = 1'b0;
    assign CAS_OUT_SBITERR_B = 1'b0;
    assign DBITERR_A = 1'b0;
    assign DBITERR_B = 1'b0;
    assign DOUT_A = 72'd0;
    assign DOUT_B = 72'd0;
    assign RDACCESS_A = 1'b0;
    assign RDACCESS_B = 1'b0;
    assign SBITERR_A = 1'b0;
    assign SBITERR_B = 1'b0;
endmodule

module xpm_cdc_single #(
    parameter integer DEST_SYNC_FF = 2,
    parameter integer INIT_SYNC_FF = 0,
    parameter integer SIM_ASSERT_CHK = 0,
    parameter integer SRC_INPUT_REG = 1
) (
    output wire dest_out,
    input  wire dest_clk,
    input  wire src_clk,
    input  wire src_in
);
    assign dest_out = src_in;
endmodule

module xpm_cdc_sync_rst #(
    parameter integer DEST_SYNC_FF = 2,
    parameter integer INIT = 1,
    parameter integer INIT_SYNC_FF = 0,
    parameter integer SIM_ASSERT_CHK = 0
) (
    output wire dest_rst,
    input  wire dest_clk,
    input  wire src_rst
);
    assign dest_rst = src_rst;
endmodule

module xpm_cdc_array_single #(
    parameter integer DEST_SYNC_FF = 2,
    parameter integer INIT_SYNC_FF = 0,
    parameter integer SIM_ASSERT_CHK = 0,
    parameter integer SRC_INPUT_REG = 1,
    parameter integer WIDTH = 2
) (
    output wire [WIDTH-1:0] dest_out,
    input  wire             dest_clk,
    input  wire             src_clk,
    input  wire [WIDTH-1:0] src_in
);
    assign dest_out = src_in;
endmodule

module xpm_cdc_gray #(
    parameter integer DEST_SYNC_FF = 2,
    parameter integer INIT_SYNC_FF = 0,
    parameter integer REG_OUTPUT = 0,
    parameter integer SIM_ASSERT_CHK = 0,
    parameter integer SIM_LOSSLESS_GRAY_CHK = 0,
    parameter integer WIDTH = 2
) (
    output wire [WIDTH-1:0] dest_out_bin,
    input  wire             dest_clk,
    input  wire             src_clk,
    input  wire [WIDTH-1:0] src_in_bin
);
    assign dest_out_bin = src_in_bin;
endmodule

module xpm_fifo_async #(
    parameter integer CASCADE_HEIGHT = 0,
    parameter integer CDC_SYNC_STAGES = 2,
    parameter integer DOUT_RESET_VALUE = 0,
    parameter ECC_MODE = "no_ecc",
    parameter integer FIFO_MEMORY_TYPE = 0,
    parameter integer FIFO_READ_LATENCY = 1,
    parameter integer FIFO_WRITE_DEPTH = 2048,
    parameter integer FULL_RESET_VALUE = 0,
    parameter integer PROG_EMPTY_THRESH = 10,
    parameter integer PROG_FULL_THRESH = 10,
    parameter integer RD_DATA_COUNT_WIDTH = 1,
    parameter READ_DATA_WIDTH = 32,
    parameter READ_MODE = "std",
    parameter integer RELATED_CLOCKS = 0,
    parameter integer SIM_ASSERT_CHK = 0,
    parameter USE_ADV_FEATURES = "0707",
    parameter integer WAKEUP_TIME = 0,
    parameter integer WRITE_DATA_WIDTH = 32,
    parameter integer WR_DATA_COUNT_WIDTH = 1
) (
    output wire                           almost_empty,
    output wire                           almost_full,
    output wire                           data_valid,
    output wire                           dbiterr,
    output wire [READ_DATA_WIDTH-1:0]     dout,
    output wire                           empty,
    output wire                           full,
    output wire                           overflow,
    output wire                           prog_empty,
    output wire                           prog_full,
    output wire [RD_DATA_COUNT_WIDTH-1:0] rd_data_count,
    output wire                           rd_rst_busy,
    output wire                           sbiterr,
    output wire                           underflow,
    output wire                           wr_ack,
    output wire [WR_DATA_COUNT_WIDTH-1:0] wr_data_count,
    output wire                           wr_rst_busy,
    input  wire [WRITE_DATA_WIDTH-1:0]    din,
    input  wire                           injectdbiterr,
    input  wire                           injectsbiterr,
    input  wire                           rd_clk,
    input  wire                           rd_en,
    input  wire                           rst,
    input  wire                           sleep,
    input  wire                           wr_clk,
    input  wire                           wr_en
);
    assign almost_empty = 1'b1;
    assign almost_full = 1'b0;
    assign data_valid = 1'b0;
    assign dbiterr = 1'b0;
    assign dout = {READ_DATA_WIDTH{1'b0}};
    assign empty = 1'b1;
    assign full = 1'b0;
    assign overflow = 1'b0;
    assign prog_empty = 1'b1;
    assign prog_full = 1'b0;
    assign rd_data_count = {RD_DATA_COUNT_WIDTH{1'b0}};
    assign rd_rst_busy = 1'b0;
    assign sbiterr = 1'b0;
    assign underflow = 1'b0;
    assign wr_ack = 1'b0;
    assign wr_data_count = {WR_DATA_COUNT_WIDTH{1'b0}};
    assign wr_rst_busy = 1'b0;
endmodule

module xpm_memory_tdpram #(
    parameter integer ADDR_WIDTH_A = 10,
    parameter integer ADDR_WIDTH_B = 10,
    parameter integer AUTO_SLEEP_TIME = 0,
    parameter integer BYTE_WRITE_WIDTH_A = 32,
    parameter integer BYTE_WRITE_WIDTH_B = 32,
    parameter integer CASCADE_HEIGHT = 0,
    parameter CLOCKING_MODE = "common_clock",
    parameter ECC_MODE = "no_ecc",
    parameter integer MEMORY_DEPTH = 1024,
    parameter MEMORY_INIT_FILE = "none",
    parameter MEMORY_INIT_PARAM = "0",
    parameter MEMORY_OPTIMIZATION = "true",
    parameter MEMORY_PRIMITIVE = "block",
    parameter integer MEMORY_SIZE = 32768,
    parameter integer MESSAGE_CONTROL = 0,
    parameter integer READ_DATA_WIDTH_A = 32,
    parameter integer READ_DATA_WIDTH_B = 32,
    parameter integer READ_LATENCY_A = 1,
    parameter integer READ_LATENCY_B = 1,
    parameter READ_RESET_VALUE_A = "0",
    parameter READ_RESET_VALUE_B = "0",
    parameter RST_MODE_A = "SYNC",
    parameter RST_MODE_B = "SYNC",
    parameter integer SIM_ASSERT_CHK = 0,
    parameter integer USE_EMBEDDED_CONSTRAINT = 0,
    parameter integer USE_MEM_INIT = 0,
    parameter integer USE_MEM_INIT_MMI = 0,
    parameter WAKEUP_TIME = "disable_sleep",
    parameter integer WRITE_DATA_WIDTH_A = 32,
    parameter integer WRITE_DATA_WIDTH_B = 32,
    parameter WRITE_MODE_A = "no_change",
    parameter WRITE_MODE_B = "no_change",
    parameter integer WRITE_PROTECT = 1
) (
    output wire                         dbiterra,
    output wire                         dbiterrb,
    output wire [READ_DATA_WIDTH_A-1:0] douta,
    output wire [READ_DATA_WIDTH_B-1:0] doutb,
    output wire                         sbiterra,
    output wire                         sbiterrb,
    input  wire [ADDR_WIDTH_A-1:0]      addra,
    input  wire [ADDR_WIDTH_B-1:0]      addrb,
    input  wire                         clka,
    input  wire                         clkb,
    input  wire [WRITE_DATA_WIDTH_A-1:0] dina,
    input  wire [WRITE_DATA_WIDTH_B-1:0] dinb,
    input  wire                         ena,
    input  wire                         enb,
    input  wire                         injectdbiterra,
    input  wire                         injectdbiterrb,
    input  wire                         injectsbiterra,
    input  wire                         injectsbiterrb,
    input  wire                         regcea,
    input  wire                         regceb,
    input  wire                         rsta,
    input  wire                         rstb,
    input  wire                         sleep,
    input  wire [WRITE_DATA_WIDTH_A/BYTE_WRITE_WIDTH_A-1:0] wea,
    input  wire [WRITE_DATA_WIDTH_B/BYTE_WRITE_WIDTH_B-1:0] web
);
    assign dbiterra = 1'b0;
    assign dbiterrb = 1'b0;
    assign douta = {READ_DATA_WIDTH_A{1'b0}};
    assign doutb = {READ_DATA_WIDTH_B{1'b0}};
    assign sbiterra = 1'b0;
    assign sbiterrb = 1'b0;
endmodule

// Runtime-generated AMD xfft:9.1 streaming cores (see scripts/vendor_xfft.tcl)
`define SWIFI_XFFT_STUB(MOD_NAME, CFG_W) \
module MOD_NAME ( \
    input  wire             aclk, \
    input  wire             aresetn, \
    input  wire [CFG_W-1:0] s_axis_config_tdata, \
    input  wire             s_axis_config_tvalid, \
    output wire             s_axis_config_tready, \
    input  wire [47:0]      s_axis_data_tdata, \
    input  wire             s_axis_data_tvalid, \
    output wire             s_axis_data_tready, \
    input  wire             s_axis_data_tlast, \
    output wire [47:0]      m_axis_data_tdata, \
    output wire             m_axis_data_tvalid, \
    input  wire             m_axis_data_tready, \
    output wire             m_axis_data_tlast, \
    output wire             event_frame_started, \
    output wire             event_tlast_unexpected, \
    output wire             event_tlast_missing, \
    output wire             event_status_channel_halt, \
    output wire             event_data_in_channel_halt, \
    output wire             event_data_out_channel_halt \
); \
    assign s_axis_config_tready = 1'b1; \
    assign s_axis_data_tready = 1'b1; \
    assign m_axis_data_tdata = 48'd0; \
    assign m_axis_data_tvalid = 1'b0; \
    assign m_axis_data_tlast = 1'b0; \
    assign event_frame_started = 1'b0; \
    assign event_tlast_unexpected = 1'b0; \
    assign event_tlast_missing = 1'b0; \
    assign event_status_channel_halt = 1'b0; \
    assign event_data_in_channel_halt = 1'b0; \
    assign event_data_out_channel_halt = 1'b0; \
endmodule

`SWIFI_XFFT_STUB(siderix_xfft_4058e04992a7370b, 24)
`SWIFI_XFFT_STUB(siderix_xfft_60b25da8760e408c, 24)
`SWIFI_XFFT_STUB(siderix_xfft_f079a1cf2a33f96e, 24)
`SWIFI_XFFT_STUB(siderix_xfft_a9de4f24e2a697c9, 24)
`undef SWIFI_XFFT_STUB
