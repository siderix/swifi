# SPDX-License-Identifier: CERN-OHL-S-2.0
# Copyright (c) 2026 SWiFi Contributors @ UCSD
set script_dir [file dirname [file normalize [info script]]]
if {![info exists repo_root]} { set repo_root [file normalize "$script_dir/.."] }
if {![info exists build_dir]} { set build_dir [file normalize "$repo_root/build"] }
set ip_root [file normalize "$build_dir/ip_repo/swifi"]
if {[file exists $ip_root]} { file delete -force $ip_root }
set ip_proj [file normalize "$build_dir/ip_packager_project/swifi"]
if {[file exists $ip_proj]} { file delete -force $ip_proj }
create_project package_swifi $ip_proj -part xczu48dr-ffvg1517-2-e -force
set_property target_language Verilog [current_project]
source "$script_dir/vendor_xfft.tcl"
set ooc_xdc "$ip_proj/kernel_ooc.xdc"
set fd [open $ooc_xdc w]
puts $fd {create_clock -name clk -period 4.000000000 [get_ports clk]}
close $fd
add_files -fileset constrs_1 -norecurse $ooc_xdc
set_property USED_IN {synthesis implementation out_of_context} [get_files $ooc_xdc]
set kernel_rtl [file normalize "$repo_root/rtl/core/swifi.v"]
add_files -norecurse $kernel_rtl
set_property file_type SystemVerilog [get_files $kernel_rtl]
set_property top swifi [current_fileset]
update_compile_order -fileset sources_1
ipx::package_project -root_dir $ip_root -vendor siderix.io -library siderix -taxonomy /Siderix -import_files -force
set core [ipx::current_core]
set_property name swifi $core
set_property version 1.0 $core
set_property display_name {Siderix swifi} $core
proc siderix_add_port_map {bus logical physical} {
  set map [ipx::add_port_map $logical $bus]
  set_property physical_name $physical $map
}
proc siderix_add_bus_parameter {bus name value} {
  set param [ipx::add_bus_parameter $name $bus]
  set_property value $value $param
}
set clk_bus [ipx::add_bus_interface clk $core]
set_property abstraction_type_vlnv xilinx.com:signal:clock_rtl:1.0 $clk_bus
set_property bus_type_vlnv xilinx.com:signal:clock:1.0 $clk_bus
set_property interface_mode slave $clk_bus
siderix_add_port_map $clk_bus CLK clk
siderix_add_bus_parameter $clk_bus FREQ_HZ 250000000
siderix_add_bus_parameter $clk_bus ASSOCIATED_BUSIF {wan_rx:cmac_tx:ps_rx:crypto_status_out:dac:ldpc_ctrl:ldpc_din:tdd_tx_en:status_out:dac1:ldpc1_ctrl:ldpc1_din:tdd1_tx_en:mlo_status_out:phy_status2_out:phy_status3_out:idle_readout_out:cmac_rx:wan_tx:ps_tx:crypto_key_cmd:adc:ldpc_status:ldpc_dout:adc1:ldpc1_status:ldpc1_dout}
siderix_add_bus_parameter $clk_bus ASSOCIATED_RESET rst_n
set rst_bus [ipx::add_bus_interface rst_n $core]
set_property abstraction_type_vlnv xilinx.com:signal:reset_rtl:1.0 $rst_bus
set_property bus_type_vlnv xilinx.com:signal:reset:1.0 $rst_bus
set_property interface_mode slave $rst_bus
siderix_add_port_map $rst_bus RST rst_n
siderix_add_bus_parameter $rst_bus POLARITY ACTIVE_LOW
set axis_bus [ipx::add_bus_interface wan_rx $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode master $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 8
siderix_add_port_map $axis_bus TDATA wan_rx_tdata
siderix_add_port_map $axis_bus TVALID wan_rx_tvalid
siderix_add_port_map $axis_bus TKEEP wan_rx_tkeep
siderix_add_port_map $axis_bus TREADY wan_rx_tready
siderix_add_port_map $axis_bus TLAST wan_rx_tlast
set axis_bus [ipx::add_bus_interface cmac_tx $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode master $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 8
siderix_add_port_map $axis_bus TDATA cmac_tx_tdata
siderix_add_port_map $axis_bus TVALID cmac_tx_tvalid
siderix_add_port_map $axis_bus TKEEP cmac_tx_tkeep
siderix_add_port_map $axis_bus TREADY cmac_tx_tready
siderix_add_port_map $axis_bus TLAST cmac_tx_tlast
set axis_bus [ipx::add_bus_interface ps_rx $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode master $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 8
siderix_add_port_map $axis_bus TDATA ps_rx_tdata
siderix_add_port_map $axis_bus TVALID ps_rx_tvalid
siderix_add_port_map $axis_bus TKEEP ps_rx_tkeep
siderix_add_port_map $axis_bus TREADY ps_rx_tready
siderix_add_port_map $axis_bus TLAST ps_rx_tlast
set axis_bus [ipx::add_bus_interface crypto_status_out $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode master $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 4
siderix_add_port_map $axis_bus TDATA crypto_status_out_tdata
siderix_add_port_map $axis_bus TVALID crypto_status_out_tvalid
set axis_bus [ipx::add_bus_interface dac $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode master $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 4
siderix_add_port_map $axis_bus TDATA dac_tdata
siderix_add_port_map $axis_bus TVALID dac_tvalid
siderix_add_port_map $axis_bus TREADY dac_tready
siderix_add_port_map $axis_bus TLAST dac_tlast
set axis_bus [ipx::add_bus_interface ldpc_ctrl $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode master $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 4
siderix_add_port_map $axis_bus TDATA ldpc_ctrl_tdata
siderix_add_port_map $axis_bus TVALID ldpc_ctrl_tvalid
siderix_add_port_map $axis_bus TREADY ldpc_ctrl_tready
set axis_bus [ipx::add_bus_interface ldpc_din $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode master $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 16
siderix_add_port_map $axis_bus TDATA ldpc_din_tdata
siderix_add_port_map $axis_bus TVALID ldpc_din_tvalid
siderix_add_port_map $axis_bus TREADY ldpc_din_tready
siderix_add_port_map $axis_bus TLAST ldpc_din_tlast
set axis_bus [ipx::add_bus_interface tdd_tx_en $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode master $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 1
siderix_add_port_map $axis_bus TDATA tdd_tx_en_tdata
siderix_add_port_map $axis_bus TVALID tdd_tx_en_tvalid
set axis_bus [ipx::add_bus_interface status_out $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode master $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 4
siderix_add_port_map $axis_bus TDATA status_out_tdata
siderix_add_port_map $axis_bus TVALID status_out_tvalid
set axis_bus [ipx::add_bus_interface dac1 $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode master $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 4
siderix_add_port_map $axis_bus TDATA dac1_tdata
siderix_add_port_map $axis_bus TVALID dac1_tvalid
siderix_add_port_map $axis_bus TREADY dac1_tready
siderix_add_port_map $axis_bus TLAST dac1_tlast
set axis_bus [ipx::add_bus_interface ldpc1_ctrl $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode master $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 4
siderix_add_port_map $axis_bus TDATA ldpc1_ctrl_tdata
siderix_add_port_map $axis_bus TVALID ldpc1_ctrl_tvalid
siderix_add_port_map $axis_bus TREADY ldpc1_ctrl_tready
set axis_bus [ipx::add_bus_interface ldpc1_din $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode master $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 16
siderix_add_port_map $axis_bus TDATA ldpc1_din_tdata
siderix_add_port_map $axis_bus TVALID ldpc1_din_tvalid
siderix_add_port_map $axis_bus TREADY ldpc1_din_tready
siderix_add_port_map $axis_bus TLAST ldpc1_din_tlast
set axis_bus [ipx::add_bus_interface tdd1_tx_en $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode master $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 1
siderix_add_port_map $axis_bus TDATA tdd1_tx_en_tdata
siderix_add_port_map $axis_bus TVALID tdd1_tx_en_tvalid
set axis_bus [ipx::add_bus_interface mlo_status_out $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode master $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 4
siderix_add_port_map $axis_bus TDATA mlo_status_out_tdata
siderix_add_port_map $axis_bus TVALID mlo_status_out_tvalid
set axis_bus [ipx::add_bus_interface phy_status2_out $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode master $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 4
siderix_add_port_map $axis_bus TDATA phy_status2_out_tdata
siderix_add_port_map $axis_bus TVALID phy_status2_out_tvalid
set axis_bus [ipx::add_bus_interface phy_status3_out $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode master $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 4
siderix_add_port_map $axis_bus TDATA phy_status3_out_tdata
siderix_add_port_map $axis_bus TVALID phy_status3_out_tvalid
set axis_bus [ipx::add_bus_interface idle_readout_out $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode master $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 4
siderix_add_port_map $axis_bus TDATA idle_readout_out_tdata
siderix_add_port_map $axis_bus TVALID idle_readout_out_tvalid
set axis_bus [ipx::add_bus_interface cmac_rx $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode slave $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 8
siderix_add_port_map $axis_bus TDATA cmac_rx_tdata
siderix_add_port_map $axis_bus TVALID cmac_rx_tvalid
siderix_add_port_map $axis_bus TKEEP cmac_rx_tkeep
siderix_add_port_map $axis_bus TREADY cmac_rx_tready
siderix_add_port_map $axis_bus TLAST cmac_rx_tlast
set axis_bus [ipx::add_bus_interface wan_tx $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode slave $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 8
siderix_add_port_map $axis_bus TDATA wan_tx_tdata
siderix_add_port_map $axis_bus TVALID wan_tx_tvalid
siderix_add_port_map $axis_bus TKEEP wan_tx_tkeep
siderix_add_port_map $axis_bus TREADY wan_tx_tready
siderix_add_port_map $axis_bus TLAST wan_tx_tlast
set axis_bus [ipx::add_bus_interface ps_tx $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode slave $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 8
siderix_add_port_map $axis_bus TDATA ps_tx_tdata
siderix_add_port_map $axis_bus TVALID ps_tx_tvalid
siderix_add_port_map $axis_bus TKEEP ps_tx_tkeep
siderix_add_port_map $axis_bus TREADY ps_tx_tready
siderix_add_port_map $axis_bus TLAST ps_tx_tlast
set axis_bus [ipx::add_bus_interface crypto_key_cmd $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode slave $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 4
siderix_add_port_map $axis_bus TDATA crypto_key_cmd_tdata
siderix_add_port_map $axis_bus TVALID crypto_key_cmd_tvalid
siderix_add_port_map $axis_bus TREADY crypto_key_cmd_tready
set axis_bus [ipx::add_bus_interface adc $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode slave $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 4
siderix_add_port_map $axis_bus TDATA adc_tdata
siderix_add_port_map $axis_bus TVALID adc_tvalid
siderix_add_port_map $axis_bus TREADY adc_tready
set axis_bus [ipx::add_bus_interface ldpc_status $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode slave $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 4
siderix_add_port_map $axis_bus TDATA ldpc_status_tdata
siderix_add_port_map $axis_bus TVALID ldpc_status_tvalid
siderix_add_port_map $axis_bus TREADY ldpc_status_tready
set axis_bus [ipx::add_bus_interface ldpc_dout $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode slave $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 16
siderix_add_port_map $axis_bus TDATA ldpc_dout_tdata
siderix_add_port_map $axis_bus TVALID ldpc_dout_tvalid
siderix_add_port_map $axis_bus TREADY ldpc_dout_tready
siderix_add_port_map $axis_bus TLAST ldpc_dout_tlast
set axis_bus [ipx::add_bus_interface adc1 $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode slave $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 4
siderix_add_port_map $axis_bus TDATA adc1_tdata
siderix_add_port_map $axis_bus TVALID adc1_tvalid
siderix_add_port_map $axis_bus TREADY adc1_tready
set axis_bus [ipx::add_bus_interface ldpc1_status $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode slave $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 4
siderix_add_port_map $axis_bus TDATA ldpc1_status_tdata
siderix_add_port_map $axis_bus TVALID ldpc1_status_tvalid
siderix_add_port_map $axis_bus TREADY ldpc1_status_tready
set axis_bus [ipx::add_bus_interface ldpc1_dout $core]
set_property abstraction_type_vlnv xilinx.com:interface:axis_rtl:1.0 $axis_bus
set_property bus_type_vlnv xilinx.com:interface:axis:1.0 $axis_bus
set_property interface_mode slave $axis_bus
siderix_add_bus_parameter $axis_bus TDATA_NUM_BYTES 16
siderix_add_port_map $axis_bus TDATA ldpc1_dout_tdata
siderix_add_port_map $axis_bus TVALID ldpc1_dout_tvalid
siderix_add_port_map $axis_bus TREADY ldpc1_dout_tready
siderix_add_port_map $axis_bus TLAST ldpc1_dout_tlast
ipx::update_checksums $core
ipx::check_integrity $core
ipx::save_core $core
close_project
puts "Siderix IP packaged: $ip_root/component.xml"
