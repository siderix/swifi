# SPDX-License-Identifier: CERN-OHL-S-2.0
# Copyright (c) 2026 SWiFi Contributors @ UCSD
set_property PACKAGE_PIN AJ13     [get_ports "radio_pps"]
set_property IOSTANDARD  LVCMOS18 [get_ports "radio_pps"]
set_false_path -from [get_ports "radio_pps"]
