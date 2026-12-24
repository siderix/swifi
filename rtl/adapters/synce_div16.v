// SPDX-License-Identifier: CERN-OHL-S-2.0
// Copyright (c) 2026 SWiFi Contributors @ UCSD
// Divide 25GbE recovered RX clock (390.625 MHz) by 16 to 24.4140625 MHz
// (50% duty cycle) for optional external SyncE clock cleaner (8A34001-EVK CLK0).
module radio_synce_div16 (
    (* X_INTERFACE_INFO = "xilinx.com:signal:clock:1.0 rx_clk CLK" *)
    (* X_INTERFACE_PARAMETER = "ASSOCIATED_RESET rx_rst" *)
    input wire rx_clk,
    (* X_INTERFACE_INFO = "xilinx.com:signal:reset:1.0 rx_rst RST" *)
    (* X_INTERFACE_PARAMETER = "POLARITY ACTIVE_HIGH" *)
    input wire rx_rst,
    output wire synce_rec_clk
);
    reg [3:0] count = 4'd0;
    always @(posedge rx_clk) begin
        if (rx_rst) count <= 4'd0;
        else count <= count + 4'd1;
    end
    assign synce_rec_clk = count[3];
endmodule
