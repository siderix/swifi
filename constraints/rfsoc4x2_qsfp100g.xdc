# SPDX-License-Identifier: CERN-OHL-S-2.0
# Copyright (c) 2026 SWiFi Contributors @ UCSD
set_property PACKAGE_PIN AA33 [get_ports qsfp_refclk_clk_p]
set_property PACKAGE_PIN AA34 [get_ports qsfp_refclk_clk_n]
set_property PACKAGE_PIN AL21 [get_ports qsfp_reset_l]
set_property PACKAGE_PIN AN22 [get_ports qsfp_lpmode]
set_property PACKAGE_PIN AK22 [get_ports qsfp_modsel_l]
set_property IOSTANDARD LVCMOS18 [get_ports {qsfp_reset_l qsfp_lpmode qsfp_modsel_l}]
