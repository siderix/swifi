# SPDX-License-Identifier: CERN-OHL-S-2.0
# Copyright (c) 2026 SWiFi Contributors @ UCSD
set_property PACKAGE_PIN AF16 [get_ports "PMOD0_0"]
set_property PACKAGE_PIN AG17 [get_ports "PMOD0_1"]
set_property IOSTANDARD LVCMOS18 [get_ports {PMOD0_0 PMOD0_1}]
set_property PULLTYPE PULLDOWN [get_ports "PMOD0_0"]
if {[llength [get_ports -quiet "PMOD0_4"]] == 0} { set_property PULLTYPE PULLUP [get_ports "PMOD0_1"] } else { set_property PULLTYPE PULLDOWN [get_ports "PMOD0_1"] }
set tr_switch_pads [get_ports {PMOD0_0 PMOD0_1}]
set tr_switch_regs [filter [all_fanin -flat -startpoints_only -only_cells -to $tr_switch_pads] {IS_SEQUENTIAL == 1}]
set_max_delay -datapath_only -from $tr_switch_regs -to $tr_switch_pads 50.0
