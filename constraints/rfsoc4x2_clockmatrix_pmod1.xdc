# SPDX-License-Identifier: CERN-OHL-S-2.0
# Copyright (c) 2026 SWiFi Contributors @ UCSD
set_property PACKAGE_PIN AW13     [get_ports clockmatrix_i2c_scl_io]
set_property PACKAGE_PIN AR13     [get_ports clockmatrix_i2c_sda_io]
set_property IOSTANDARD  LVCMOS18 [get_ports {clockmatrix_i2c_scl_io clockmatrix_i2c_sda_io}]
set_property PULLTYPE    PULLUP   [get_ports {clockmatrix_i2c_scl_io clockmatrix_i2c_sda_io}]
set_property PACKAGE_PIN AU13     [get_ports synce_rec_clk]
set_property IOSTANDARD  LVCMOS18 [get_ports synce_rec_clk]
set_false_path -from [get_ports {clockmatrix_i2c_scl_io clockmatrix_i2c_sda_io}]
set_false_path -to   [get_ports {clockmatrix_i2c_scl_io clockmatrix_i2c_sda_io synce_rec_clk}]
