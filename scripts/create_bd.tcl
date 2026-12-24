# SPDX-License-Identifier: CERN-OHL-S-2.0
# Copyright (c) 2026 SWiFi Contributors @ UCSD
set script_dir [file dirname [file normalize [info script]]]
if {![info exists repo_root]} { set repo_root [file normalize "$script_dir/.."] }
set coeff_dir [file normalize "$repo_root/deploy/coefficients"]
set design_name swifi_soc
proc siderix_bd_object {command name} {
  set objects [$command -quiet $name]
  if {[llength $objects] != 1} {error "expected one $command endpoint: $name"}
  return $objects
}
create_bd_design $design_name
current_bd_design $design_name
if {[package vcompare [version -short] {2022.1}] < 0} {
  error "board requires Vivado 2022.1 or newer; running [version -short]"
}
set required_ips [list {siderix.io:siderix:swifi:1.0} {xilinx.com:ip:axi_dma:7.1} {xilinx.com:ip:axi_fifo_mm_s:4.3} {xilinx.com:ip:axi_gpio:2.0} {xilinx.com:ip:axi_iic:2.1} {xilinx.com:ip:axis_data_fifo:2.0} {xilinx.com:ip:axis_dwidth_converter:1.1} {xilinx.com:ip:c_counter_binary:12.0} {xilinx.com:ip:clk_wiz:6.0} {xilinx.com:ip:cmac_usplus:3.1} {xilinx.com:ip:fir_compiler:7.2} {xilinx.com:ip:proc_sys_reset:5.0} {xilinx.com:ip:sd_fec:1.1} {xilinx.com:ip:smartconnect:1.0} {xilinx.com:ip:usp_rf_data_converter:2.6} {xilinx.com:ip:xlconstant:1.1} {xilinx.com:ip:xlslice:1.0} {xilinx.com:ip:xpm_cdc_gen:1.0} {xilinx.com:ip:zynq_ultra_ps_e:3.5}]
set missing_ips [list]
foreach ip_vlnv $required_ips {
  if {[get_ipdefs -all $ip_vlnv] eq ""} { lappend missing_ips $ip_vlnv }
}
if {[llength $missing_ips] != 0} { error "Missing IP definitions: $missing_ips" }
set PMOD0_0 [create_bd_port -dir O PMOD0_0]
set PMOD0_1 [create_bd_port -dir O PMOD0_1]
set PMOD0_4 [create_bd_port -dir O PMOD0_4]
set PMOD0_5 [create_bd_port -dir O PMOD0_5]
set adc0_clk [create_bd_intf_port -mode Slave -vlnv xilinx.com:interface:diff_clock_rtl:1.0 adc0_clk]
set_property -dict [list \
  CONFIG.FREQ_HZ {500000000} \
] $adc0_clk
set adc2_clk [create_bd_intf_port -mode Slave -vlnv xilinx.com:interface:diff_clock_rtl:1.0 adc2_clk]
set_property -dict [list \
  CONFIG.FREQ_HZ {500000000} \
] $adc2_clk
set clockmatrix_i2c [create_bd_intf_port -mode Master -vlnv xilinx.com:interface:iic_rtl:1.0 clockmatrix_i2c]
set dac0_clk [create_bd_intf_port -mode Slave -vlnv xilinx.com:interface:diff_clock_rtl:1.0 dac0_clk]
set_property -dict [list \
  CONFIG.FREQ_HZ {500000000} \
] $dac0_clk
set dac2_clk [create_bd_intf_port -mode Slave -vlnv xilinx.com:interface:diff_clock_rtl:1.0 dac2_clk]
set_property -dict [list \
  CONFIG.FREQ_HZ {500000000} \
] $dac2_clk
set qsfp_gt [create_bd_intf_port -mode Master -vlnv xilinx.com:interface:gt_rtl:1.0 qsfp_gt]
set qsfp_lpmode [create_bd_port -dir O qsfp_lpmode]
set qsfp_modsel_l [create_bd_port -dir O qsfp_modsel_l]
set qsfp_refclk [create_bd_intf_port -mode Slave -vlnv xilinx.com:interface:diff_clock_rtl:1.0 qsfp_refclk]
set_property -dict [list \
  CONFIG.FREQ_HZ {156250000} \
] $qsfp_refclk
set qsfp_reset_l [create_bd_port -dir O qsfp_reset_l]
set radio_pps [create_bd_port -dir I radio_pps]
set synce_rec_clk [create_bd_port -dir O synce_rec_clk]
set sysref_in [create_bd_intf_port -mode Slave -vlnv xilinx.com:display_usp_rf_data_converter:diff_pins_rtl:1.0 sysref_in]
set vin0_23 [create_bd_intf_port -mode Slave -vlnv xilinx.com:interface:diff_analog_io_rtl:1.0 vin0_23]
set vin2_23 [create_bd_intf_port -mode Slave -vlnv xilinx.com:interface:diff_analog_io_rtl:1.0 vin2_23]
set vout00 [create_bd_intf_port -mode Master -vlnv xilinx.com:interface:diff_analog_io_rtl:1.0 vout00]
set vout20 [create_bd_intf_port -mode Master -vlnv xilinx.com:interface:diff_analog_io_rtl:1.0 vout20]
set ap_cfg_gpio [create_bd_cell -type ip -vlnv xilinx.com:ip:axi_gpio:2.0 ap_cfg_gpio]
set clockmatrix_iic [create_bd_cell -type ip -vlnv xilinx.com:ip:axi_iic:2.1 clockmatrix_iic]
set control [create_bd_cell -type ip -vlnv xilinx.com:ip:smartconnect:1.0 control]
set converter160_adc_reset [create_bd_cell -type ip -vlnv xilinx.com:ip:proc_sys_reset:5.0 converter160_adc_reset]
set converter160_reset [create_bd_cell -type ip -vlnv xilinx.com:ip:proc_sys_reset:5.0 converter160_reset]
set converter_adc_reset [create_bd_cell -type ip -vlnv xilinx.com:ip:proc_sys_reset:5.0 converter_adc_reset]
set converter_reset [create_bd_cell -type ip -vlnv xilinx.com:ip:proc_sys_reset:5.0 converter_reset]
set eth_bringup [create_bd_cell -type module -reference radio_cmac_bringup eth_bringup]
set eth_cmac [create_bd_cell -type ip -vlnv xilinx.com:ip:cmac_usplus:3.1 eth_cmac]
set eth_csr [create_bd_cell -type module -reference radio_eth_csr eth_csr]
set eth_fec_flt_off [create_bd_cell -type ip -vlnv xilinx.com:ip:xlconstant:1.1 eth_fec_flt_off]
set eth_fec_st_off [create_bd_cell -type ip -vlnv xilinx.com:ip:xlconstant:1.1 eth_fec_st_off]
set eth_frame [create_bd_cell -type module -reference radio_eth_frame eth_frame]
set eth_link_cdc [create_bd_cell -type ip -vlnv xilinx.com:ip:xpm_cdc_gen:1.0 eth_link_cdc]
set eth_pcs_off [create_bd_cell -type ip -vlnv xilinx.com:ip:xlconstant:1.1 eth_pcs_off]
set eth_ps_zero [create_bd_cell -type ip -vlnv xilinx.com:ip:xlconstant:1.1 eth_ps_zero]
set eth_rst_cdc [create_bd_cell -type ip -vlnv xilinx.com:ip:xpm_cdc_gen:1.0 eth_rst_cdc]
set eth_rx_buffer [create_bd_cell -type ip -vlnv xilinx.com:ip:axis_data_fifo:2.0 eth_rx_buffer]
set eth_rx_width [create_bd_cell -type ip -vlnv xilinx.com:ip:axis_dwidth_converter:1.1 eth_rx_width]
set eth_tx_fifo [create_bd_cell -type ip -vlnv xilinx.com:ip:axis_data_fifo:2.0 eth_tx_fifo]
set eth_tx_width [create_bd_cell -type ip -vlnv xilinx.com:ip:axis_dwidth_converter:1.1 eth_tx_width]
set f_crypto [create_bd_cell -type ip -vlnv xilinx.com:ip:axi_fifo_mm_s:4.3 f_crypto]
set f_ldpc_ctrl_0 [create_bd_cell -type ip -vlnv xilinx.com:ip:axis_data_fifo:2.0 f_ldpc_ctrl_0]
set f_ldpc_ctrl_1 [create_bd_cell -type ip -vlnv xilinx.com:ip:axis_data_fifo:2.0 f_ldpc_ctrl_1]
set f_ldpc_din_0 [create_bd_cell -type ip -vlnv xilinx.com:ip:axis_data_fifo:2.0 f_ldpc_din_0]
set f_ldpc_din_1 [create_bd_cell -type ip -vlnv xilinx.com:ip:axis_data_fifo:2.0 f_ldpc_din_1]
set f_ldpc_dout_0 [create_bd_cell -type ip -vlnv xilinx.com:ip:axis_data_fifo:2.0 f_ldpc_dout_0]
set f_ldpc_dout_1 [create_bd_cell -type ip -vlnv xilinx.com:ip:axis_data_fifo:2.0 f_ldpc_dout_1]
set f_ldpc_st_0 [create_bd_cell -type ip -vlnv xilinx.com:ip:axis_data_fifo:2.0 f_ldpc_st_0]
set f_ldpc_st_1 [create_bd_cell -type ip -vlnv xilinx.com:ip:axis_data_fifo:2.0 f_ldpc_st_1]
set fp_clock [create_bd_cell -type ip -vlnv xilinx.com:ip:c_counter_binary:12.0 fp_clock]
set idle_readout_latch [create_bd_cell -type module -reference radio_axis_latch idle_readout_latch]
set kernel_reset [create_bd_cell -type ip -vlnv xilinx.com:ip:proc_sys_reset:5.0 kernel_reset]
set mlo_cfg_gpio [create_bd_cell -type ip -vlnv xilinx.com:ip:axi_gpio:2.0 mlo_cfg_gpio]
set mlo_status_latch [create_bd_cell -type module -reference radio_axis_latch mlo_status_latch]
set one [create_bd_cell -type ip -vlnv xilinx.com:ip:xlconstant:1.1 one]
set phy_gpio [create_bd_cell -type ip -vlnv xilinx.com:ip:axi_gpio:2.0 phy_gpio]
set phy_status2_gpio [create_bd_cell -type ip -vlnv xilinx.com:ip:axi_gpio:2.0 phy_status2_gpio]
set phy_status2_latch [create_bd_cell -type module -reference radio_axis_latch phy_status2_latch]
set phy_status3_latch [create_bd_cell -type module -reference radio_axis_latch phy_status3_latch]
set pps_gpio [create_bd_cell -type ip -vlnv xilinx.com:ip:axi_gpio:2.0 pps_gpio]
set pps_mon [create_bd_cell -type module -reference radio_pps_monitor pps_mon]
set ps [create_bd_cell -type ip -vlnv xilinx.com:ip:zynq_ultra_ps_e:3.5 ps]
set ps_dma [create_bd_cell -type ip -vlnv xilinx.com:ip:axi_dma:7.1 ps_dma]
set ps_dma_hp0 [create_bd_cell -type ip -vlnv xilinx.com:ip:smartconnect:1.0 ps_dma_hp0]
set ps_reset [create_bd_cell -type ip -vlnv xilinx.com:ip:proc_sys_reset:5.0 ps_reset]
set radio_clock [create_bd_cell -type ip -vlnv xilinx.com:ip:clk_wiz:6.0 radio_clock]
set rfdc [create_bd_cell -type ip -vlnv xilinx.com:ip:usp_rf_data_converter:2.6 rfdc]
set rx1_adapter [create_bd_cell -type module -reference swifi_rx_samples rx1_adapter]
set rx1_converter_adapter [create_bd_cell -type module -reference radio_adc rx1_converter_adapter]
set rx1_converter_fifo [create_bd_cell -type ip -vlnv xilinx.com:ip:axis_data_fifo:2.0 rx1_converter_fifo]
set rx1_datapath_reset [create_bd_cell -type ip -vlnv xilinx.com:ip:proc_sys_reset:5.0 rx1_datapath_reset]
set rx1_fir [create_bd_cell -type ip -vlnv xilinx.com:ip:fir_compiler:7.2 rx1_fir]
set rx1_gpio [create_bd_cell -type ip -vlnv xilinx.com:ip:axi_gpio:2.0 rx1_gpio]
set rx1_mode [create_bd_cell -type ip -vlnv xilinx.com:ip:xlslice:1.0 rx1_mode]
set rx1_samples [create_bd_cell -type ip -vlnv xilinx.com:ip:axis_data_fifo:2.0 rx1_samples]
set rx_adapter [create_bd_cell -type module -reference swifi_rx_samples rx_adapter]
set rx_cfg_gpio [create_bd_cell -type ip -vlnv xilinx.com:ip:axi_gpio:2.0 rx_cfg_gpio]
set rx_converter_adapter [create_bd_cell -type module -reference radio_adc rx_converter_adapter]
set rx_converter_fifo [create_bd_cell -type ip -vlnv xilinx.com:ip:axis_data_fifo:2.0 rx_converter_fifo]
set rx_datapath_reset [create_bd_cell -type ip -vlnv xilinx.com:ip:proc_sys_reset:5.0 rx_datapath_reset]
set rx_fir [create_bd_cell -type ip -vlnv xilinx.com:ip:fir_compiler:7.2 rx_fir]
set rx_fir_out_fifo [create_bd_cell -type ip -vlnv xilinx.com:ip:axis_data_fifo:2.0 rx_fir_out_fifo]
set rx_fir_reset [create_bd_cell -type ip -vlnv xilinx.com:ip:proc_sys_reset:5.0 rx_fir_reset]
set rx_gpio [create_bd_cell -type ip -vlnv xilinx.com:ip:axi_gpio:2.0 rx_gpio]
set rx_mode [create_bd_cell -type ip -vlnv xilinx.com:ip:xlslice:1.0 rx_mode]
set rx_samples [create_bd_cell -type ip -vlnv xilinx.com:ip:axis_data_fifo:2.0 rx_samples]
set status_latch [create_bd_cell -type module -reference radio_axis_latch status_latch]
set swifi [create_bd_cell -type ip -vlnv siderix.io:siderix:swifi:1.0 swifi]
set swifi_ldpc_dec_0 [create_bd_cell -type ip -vlnv xilinx.com:ip:sd_fec:1.1 swifi_ldpc_dec_0]
set swifi_ldpc_dec_1 [create_bd_cell -type ip -vlnv xilinx.com:ip:sd_fec:1.1 swifi_ldpc_dec_1]
set synce_div [create_bd_cell -type module -reference radio_synce_div16 synce_div]
set tdd1_latch [create_bd_cell -type module -reference radio_axis_latch tdd1_latch]
set tdd_latch [create_bd_cell -type module -reference radio_axis_latch tdd_latch]
set tx1_adapter [create_bd_cell -type module -reference radio_tx_samples tx1_adapter]
set tx1_converter_adapter [create_bd_cell -type module -reference radio_dac tx1_converter_adapter]
set tx1_converter_fifo [create_bd_cell -type ip -vlnv xilinx.com:ip:axis_data_fifo:2.0 tx1_converter_fifo]
set tx1_datapath_reset [create_bd_cell -type ip -vlnv xilinx.com:ip:proc_sys_reset:5.0 tx1_datapath_reset]
set tx1_fir [create_bd_cell -type ip -vlnv xilinx.com:ip:fir_compiler:7.2 tx1_fir]
set tx1_fir_capture [create_bd_cell -type module -reference swifi_capture tx1_fir_capture]
set tx1_gpio [create_bd_cell -type ip -vlnv xilinx.com:ip:axi_gpio:2.0 tx1_gpio]
set tx1_mode [create_bd_cell -type ip -vlnv xilinx.com:ip:xlslice:1.0 tx1_mode]
set tx1_samples [create_bd_cell -type ip -vlnv xilinx.com:ip:axis_data_fifo:2.0 tx1_samples]
set tx_adapter [create_bd_cell -type module -reference radio_tx_samples tx_adapter]
set tx_converter_adapter [create_bd_cell -type module -reference radio_dac tx_converter_adapter]
set tx_converter_fifo [create_bd_cell -type ip -vlnv xilinx.com:ip:axis_data_fifo:2.0 tx_converter_fifo]
set tx_datapath_reset [create_bd_cell -type ip -vlnv xilinx.com:ip:proc_sys_reset:5.0 tx_datapath_reset]
set tx_fir [create_bd_cell -type ip -vlnv xilinx.com:ip:fir_compiler:7.2 tx_fir]
set tx_fir_capture [create_bd_cell -type module -reference swifi_capture tx_fir_capture]
set tx_gpio [create_bd_cell -type ip -vlnv xilinx.com:ip:axi_gpio:2.0 tx_gpio]
set tx_mode [create_bd_cell -type ip -vlnv xilinx.com:ip:xlslice:1.0 tx_mode]
set tx_samples [create_bd_cell -type ip -vlnv xilinx.com:ip:axis_data_fifo:2.0 tx_samples]
set wan_dma [create_bd_cell -type ip -vlnv xilinx.com:ip:axi_dma:7.1 wan_dma]
set wan_dma_hp1 [create_bd_cell -type ip -vlnv xilinx.com:ip:smartconnect:1.0 wan_dma_hp1]
set zero [create_bd_cell -type ip -vlnv xilinx.com:ip:xlconstant:1.1 zero]
apply_bd_automation -rule xilinx.com:bd_rule:zynq_ultra_ps_e -config {apply_board_preset 1} [get_bd_cells ps]
set_property -dict [list \
  CONFIG.C_ALL_OUTPUTS {1} \
  CONFIG.C_ALL_OUTPUTS_2 {1} \
  CONFIG.C_GPIO2_WIDTH {32} \
  CONFIG.C_GPIO_WIDTH {32} \
  CONFIG.C_IS_DUAL {1} \
] $ap_cfg_gpio
set_property -dict [list \
  CONFIG.C_SCL_INERTIAL_DELAY {5} \
  CONFIG.C_SDA_INERTIAL_DELAY {5} \
  CONFIG.IIC_FREQ_KHZ {100} \
] $clockmatrix_iic
set_property -dict [list \
  CONFIG.NUM_CLKS {2} \
  CONFIG.NUM_MI {16} \
  CONFIG.NUM_SI {1} \
] $control
set_property -dict [list \
  CONFIG.RS_FEC_ENABLE {1} \
] $eth_bringup
set_property -dict [list \
  CONFIG.CMAC_CAUI4_MODE {1} \
  CONFIG.CMAC_CORE_SELECT {CMACE4_X0Y0} \
  CONFIG.ENABLE_AXI_INTERFACE {1} \
  CONFIG.GT_GROUP_SELECT {X0Y4~X0Y7} \
  CONFIG.GT_REF_CLK_FREQ {156.25} \
  CONFIG.INCLUDE_RS_FEC {1} \
  CONFIG.INCLUDE_STATISTICS_COUNTERS {0} \
  CONFIG.NUM_LANES {4x25} \
  CONFIG.RX_EQ_MODE {DFE} \
  CONFIG.RX_FLOW_CONTROL {0} \
  CONFIG.RX_FRAME_CRC_CHECKING {Enable FCS Stripping} \
  CONFIG.TX_FLOW_CONTROL {0} \
  CONFIG.TX_FRAME_CRC_CHECKING {Enable FCS Insertion} \
  CONFIG.USER_INTERFACE {AXIS} \
] $eth_cmac
set_property -dict [list \
  CONFIG.RS_FEC {1} \
] $eth_csr
set_property -dict [list \
  CONFIG.CONST_VAL {0} \
  CONFIG.CONST_WIDTH {2} \
] $eth_fec_flt_off
set_property -dict [list \
  CONFIG.CONST_VAL {0} \
  CONFIG.CONST_WIDTH {97} \
] $eth_fec_st_off
set_property -dict [list \
  CONFIG.DEPTH {512} \
  CONFIG.FRAME_BEATS {144} \
  CONFIG.RECORDS {16} \
] $eth_frame
set_property -dict [list \
  CONFIG.CDC_TYPE {xpm_cdc_single} \
  CONFIG.DEST_SYNC_FF {2} \
  CONFIG.INIT_SYNC_FF {true} \
  CONFIG.SRC_INPUT_REG {true} \
  CONFIG.WIDTH {1} \
] $eth_link_cdc
set_property -dict [list \
  CONFIG.CONST_VAL {0} \
  CONFIG.CONST_WIDTH {3} \
] $eth_pcs_off
set_property -dict [list \
  CONFIG.CONST_VAL {0} \
  CONFIG.CONST_WIDTH {32} \
] $eth_ps_zero
set_property -dict [list \
  CONFIG.CDC_TYPE {xpm_cdc_async_rst} \
  CONFIG.DEST_SYNC_FF {4} \
  CONFIG.INIT_SYNC_FF {true} \
  CONFIG.RST_ACTIVE_HIGH {true} \
] $eth_rst_cdc
set_property -dict [list \
  CONFIG.FIFO_DEPTH {8192} \
  CONFIG.FIFO_MEMORY_TYPE {block} \
  CONFIG.HAS_TKEEP {1} \
  CONFIG.HAS_TLAST {1} \
  CONFIG.IS_ACLK_ASYNC {0} \
  CONFIG.TDATA_NUM_BYTES {64} \
] $eth_rx_buffer
set_property -dict [list \
  CONFIG.HAS_MI_TKEEP {1} \
  CONFIG.HAS_TKEEP {1} \
  CONFIG.HAS_TLAST {1} \
  CONFIG.M_TDATA_NUM_BYTES {8} \
  CONFIG.S_TDATA_NUM_BYTES {64} \
] $eth_rx_width
set_property -dict [list \
  CONFIG.FIFO_DEPTH {512} \
  CONFIG.FIFO_MODE {2} \
  CONFIG.HAS_TKEEP {1} \
  CONFIG.HAS_TLAST {1} \
  CONFIG.IS_ACLK_ASYNC {1} \
  CONFIG.TDATA_NUM_BYTES {64} \
] $eth_tx_fifo
set_property -dict [list \
  CONFIG.HAS_MI_TKEEP {1} \
  CONFIG.HAS_TKEEP {1} \
  CONFIG.HAS_TLAST {1} \
  CONFIG.M_TDATA_NUM_BYTES {64} \
  CONFIG.S_TDATA_NUM_BYTES {8} \
] $eth_tx_width
set_property -dict [list \
  CONFIG.C_HAS_AXIS_TKEEP {0} \
  CONFIG.C_USE_RX_DATA {1} \
  CONFIG.C_USE_TX_CTRL {0} \
  CONFIG.C_USE_TX_DATA {1} \
] $f_crypto
set_property -dict [list \
  CONFIG.FIFO_DEPTH {32} \
  CONFIG.HAS_TLAST {0} \
  CONFIG.TDATA_NUM_BYTES {4} \
] $f_ldpc_ctrl_0
set_property -dict [list \
  CONFIG.FIFO_DEPTH {32} \
  CONFIG.HAS_TLAST {0} \
  CONFIG.TDATA_NUM_BYTES {4} \
] $f_ldpc_ctrl_1
set_property -dict [list \
  CONFIG.FIFO_DEPTH {512} \
  CONFIG.HAS_TLAST {1} \
  CONFIG.TDATA_NUM_BYTES {16} \
] $f_ldpc_din_0
set_property -dict [list \
  CONFIG.FIFO_DEPTH {512} \
  CONFIG.HAS_TLAST {1} \
  CONFIG.TDATA_NUM_BYTES {16} \
] $f_ldpc_din_1
set_property -dict [list \
  CONFIG.FIFO_DEPTH {256} \
  CONFIG.HAS_TLAST {1} \
  CONFIG.TDATA_NUM_BYTES {16} \
] $f_ldpc_dout_0
set_property -dict [list \
  CONFIG.FIFO_DEPTH {256} \
  CONFIG.HAS_TLAST {1} \
  CONFIG.TDATA_NUM_BYTES {16} \
] $f_ldpc_dout_1
set_property -dict [list \
  CONFIG.FIFO_DEPTH {32} \
  CONFIG.HAS_TLAST {0} \
  CONFIG.TDATA_NUM_BYTES {4} \
] $f_ldpc_st_0
set_property -dict [list \
  CONFIG.FIFO_DEPTH {32} \
  CONFIG.HAS_TLAST {0} \
  CONFIG.TDATA_NUM_BYTES {4} \
] $f_ldpc_st_1
set_property -dict [list \
  CONFIG.Output_Width {32} \
] $fp_clock
set_property -dict [list \
  CONFIG.DATA_BITS {32} \
  CONFIG.OUT_BITS {32} \
] $idle_readout_latch
set_property -dict [list \
  CONFIG.C_ALL_INPUTS_2 {1} \
  CONFIG.C_ALL_OUTPUTS {1} \
  CONFIG.C_GPIO2_WIDTH {32} \
  CONFIG.C_GPIO_WIDTH {32} \
  CONFIG.C_IS_DUAL {1} \
] $mlo_cfg_gpio
set_property -dict [list \
  CONFIG.DATA_BITS {32} \
  CONFIG.OUT_BITS {32} \
] $mlo_status_latch
set_property -dict [list \
  CONFIG.CONST_VAL {1} \
] $one
set_property -dict [list \
  CONFIG.C_ALL_INPUTS_2 {1} \
  CONFIG.C_ALL_OUTPUTS {1} \
  CONFIG.C_GPIO2_WIDTH {32} \
  CONFIG.C_GPIO_WIDTH {32} \
  CONFIG.C_IS_DUAL {1} \
] $phy_gpio
set_property -dict [list \
  CONFIG.C_ALL_INPUTS {1} \
  CONFIG.C_ALL_INPUTS_2 {1} \
  CONFIG.C_GPIO2_WIDTH {32} \
  CONFIG.C_GPIO_WIDTH {32} \
  CONFIG.C_IS_DUAL {1} \
] $phy_status2_gpio
set_property -dict [list \
  CONFIG.DATA_BITS {32} \
  CONFIG.OUT_BITS {32} \
] $phy_status2_latch
set_property -dict [list \
  CONFIG.DATA_BITS {32} \
  CONFIG.OUT_BITS {32} \
] $phy_status3_latch
set_property -dict [list \
  CONFIG.C_ALL_INPUTS {1} \
  CONFIG.C_ALL_INPUTS_2 {1} \
  CONFIG.C_GPIO2_WIDTH {32} \
  CONFIG.C_GPIO_WIDTH {32} \
  CONFIG.C_IS_DUAL {1} \
] $pps_gpio
set_property -dict [list \
  CONFIG.CLOCK_HZ {250000000} \
] $pps_mon
set_property -dict [list \
  CONFIG.PSU__CRL_APB__PL0_REF_CTRL__FREQMHZ {100.000000} \
  CONFIG.PSU__FPGA_PL0_ENABLE {1} \
  CONFIG.PSU__PL_CLK0_BUF {TRUE} \
  CONFIG.PSU__SAXIGP2__DATA_WIDTH {64} \
  CONFIG.PSU__SAXIGP3__DATA_WIDTH {64} \
  CONFIG.PSU__USE__IRQ0 {1} \
  CONFIG.PSU__USE__M_AXI_GP0 {1} \
  CONFIG.PSU__USE__M_AXI_GP1 {0} \
  CONFIG.PSU__USE__M_AXI_GP2 {0} \
  CONFIG.PSU__USE__S_AXI_GP0 {0} \
  CONFIG.PSU__USE__S_AXI_GP2 {1} \
  CONFIG.PSU__USE__S_AXI_GP3 {1} \
] $ps
set_property -dict [list \
  CONFIG.c_addr_width {64} \
  CONFIG.c_include_mm2s_dre {1} \
  CONFIG.c_include_s2mm_dre {1} \
  CONFIG.c_include_sg {0} \
  CONFIG.c_m_axi_mm2s_data_width {64} \
  CONFIG.c_m_axi_s2mm_data_width {64} \
  CONFIG.c_m_axis_mm2s_tdata_width {64} \
  CONFIG.c_mm2s_burst_size {64} \
  CONFIG.c_s2mm_burst_size {64} \
  CONFIG.c_s_axis_s2mm_tdata_width {64} \
  CONFIG.c_sg_length_width {23} \
] $ps_dma
set_property -dict [list \
  CONFIG.NUM_CLKS {1} \
  CONFIG.NUM_MI {1} \
  CONFIG.NUM_SI {2} \
] $ps_dma_hp0
set_property -dict [list \
  CONFIG.CLKOUT1_REQUESTED_OUT_FREQ {100.0} \
  CONFIG.CLKOUT2_REQUESTED_OUT_FREQ {250.0} \
  CONFIG.CLKOUT2_USED {true} \
  CONFIG.CLKOUT3_REQUESTED_OUT_FREQ {500.0} \
  CONFIG.CLKOUT3_USED {true} \
  CONFIG.CLKOUT4_REQUESTED_OUT_FREQ {200.0} \
  CONFIG.CLKOUT4_USED {true} \
  CONFIG.CLKOUT5_REQUESTED_OUT_FREQ {333.333} \
  CONFIG.CLKOUT5_USED {true} \
  CONFIG.NUM_OUT_CLKS {5} \
  CONFIG.PRIM_IN_FREQ {125.0} \
  CONFIG.PRIM_SOURCE {No_buffer} \
  CONFIG.RESET_TYPE {ACTIVE_LOW} \
] $radio_clock
set_property -dict [list \
  CONFIG.ADC0_Outclk_Freq {125.000} \
  CONFIG.ADC0_PLL_Enable {true} \
  CONFIG.ADC0_Refclk_Freq {500.000} \
  CONFIG.ADC0_Sampling_Rate {4.0} \
  CONFIG.ADC2_Outclk_Freq {125.000} \
  CONFIG.ADC2_PLL_Enable {true} \
  CONFIG.ADC2_Refclk_Freq {500.000} \
  CONFIG.ADC2_Sampling_Rate {4.0} \
  CONFIG.ADC_Data_Type02 {1} \
  CONFIG.ADC_Data_Type22 {1} \
  CONFIG.ADC_Data_Width02 {1} \
  CONFIG.ADC_Data_Width22 {1} \
  CONFIG.ADC_Decimation_Mode02 {40} \
  CONFIG.ADC_Decimation_Mode22 {20} \
  CONFIG.ADC_Mixer_Mode02 {0} \
  CONFIG.ADC_Mixer_Mode22 {0} \
  CONFIG.ADC_Mixer_Type02 {2} \
  CONFIG.ADC_Mixer_Type22 {2} \
  CONFIG.ADC_NCO_Freq02 {1.563} \
  CONFIG.ADC_NCO_Freq22 {-1.25} \
  CONFIG.ADC_Nyquist02 {1} \
  CONFIG.ADC_Nyquist22 {0} \
  CONFIG.ADC_Slice00_Enable {false} \
  CONFIG.ADC_Slice02_Enable {true} \
  CONFIG.ADC_Slice22_Enable {true} \
  CONFIG.DAC0_Outclk_Freq {125.000} \
  CONFIG.DAC0_PLL_Enable {true} \
  CONFIG.DAC0_Refclk_Freq {500.000} \
  CONFIG.DAC0_Sampling_Rate {4.0} \
  CONFIG.DAC2_Outclk_Freq {125.000} \
  CONFIG.DAC2_PLL_Enable {true} \
  CONFIG.DAC2_Refclk_Freq {500.000} \
  CONFIG.DAC2_Sampling_Rate {4.0} \
  CONFIG.DAC_Data_Type00 {0} \
  CONFIG.DAC_Data_Type20 {0} \
  CONFIG.DAC_Data_Width00 {2} \
  CONFIG.DAC_Data_Width20 {2} \
  CONFIG.DAC_Interpolation_Mode00 {40} \
  CONFIG.DAC_Interpolation_Mode20 {20} \
  CONFIG.DAC_Mixer_Mode00 {0} \
  CONFIG.DAC_Mixer_Mode20 {0} \
  CONFIG.DAC_Mixer_Type00 {2} \
  CONFIG.DAC_Mixer_Type20 {2} \
  CONFIG.DAC_NCO_Freq00 {-1.563} \
  CONFIG.DAC_NCO_Freq20 {1.25} \
  CONFIG.DAC_Nyquist00 {1} \
  CONFIG.DAC_Nyquist20 {0} \
  CONFIG.DAC_Slice00_Enable {true} \
  CONFIG.DAC_Slice20_Enable {true} \
] $rfdc
set_property -dict [list \
  CONFIG.FIR_LANE_BITS {24} \
  CONFIG.PACKETIZED {0} \
  CONFIG.SAMPLE_BITS {18} \
] $rx1_adapter
set_property -dict [list \
  CONFIG.CLOCKS_SHARED {0} \
] $rx1_converter_adapter
set_property -dict [list \
  CONFIG.FIFO_DEPTH {1024} \
  CONFIG.HAS_RD_DATA_COUNT {1} \
  CONFIG.HAS_TLAST {0} \
  CONFIG.HAS_WR_DATA_COUNT {1} \
  CONFIG.IS_ACLK_ASYNC {1} \
  CONFIG.TDATA_NUM_BYTES {4} \
] $rx1_converter_fifo
set_property -dict [list \
  CONFIG.C_AUX_RESET_HIGH {1} \
] $rx1_datapath_reset
set_property -dict [list \
  CONFIG.Clock_Frequency {250} \
  CONFIG.CoefficientSource {COE_File} \
  CONFIG.Coefficient_File "${coeff_dir}/rx.coe" \
  CONFIG.Coefficient_Fractional_Bits {17} \
  CONFIG.Coefficient_Width {18} \
  CONFIG.Data_Fractional_Bits {0} \
  CONFIG.Data_Width {16} \
  CONFIG.Decimation_Rate {5} \
  CONFIG.Filter_Type {Decimation} \
  CONFIG.Has_ARESETn {true} \
  CONFIG.Interpolation_Rate {4} \
  CONFIG.M_DATA_Has_TREADY {false} \
  CONFIG.Number_Paths {2} \
  CONFIG.Output_Rounding_Mode {Convergent_Rounding_to_Even} \
  CONFIG.Output_Width {18} \
  CONFIG.Quantization {Quantize_Only} \
  CONFIG.RateSpecification {Frequency_Specification} \
  CONFIG.Rate_Change_Type {Fixed_Fractional} \
  CONFIG.Reset_Data_Vector {false} \
  CONFIG.Sample_Frequency {100.0} \
] $rx1_fir
set_property -dict [list \
  CONFIG.C_ALL_INPUTS_2 {1} \
  CONFIG.C_ALL_OUTPUTS {1} \
  CONFIG.C_GPIO2_WIDTH {32} \
  CONFIG.C_GPIO_WIDTH {32} \
  CONFIG.C_IS_DUAL {1} \
] $rx1_gpio
set_property -dict [list \
  CONFIG.DIN_FROM {1} \
  CONFIG.DIN_TO {0} \
  CONFIG.DIN_WIDTH {32} \
  CONFIG.DOUT_WIDTH {2} \
] $rx1_mode
set_property -dict [list \
  CONFIG.FIFO_DEPTH {8192} \
  CONFIG.HAS_RD_DATA_COUNT {1} \
  CONFIG.HAS_TLAST {0} \
  CONFIG.HAS_WR_DATA_COUNT {1} \
  CONFIG.IS_ACLK_ASYNC {0} \
  CONFIG.TDATA_NUM_BYTES {4} \
] $rx1_samples
set_property -dict [list \
  CONFIG.FIR_LANE_BITS {24} \
  CONFIG.PACKETIZED {0} \
  CONFIG.SAMPLE_BITS {18} \
] $rx_adapter
set_property -dict [list \
  CONFIG.C_ALL_INPUTS_2 {1} \
  CONFIG.C_ALL_OUTPUTS {1} \
  CONFIG.C_GPIO2_WIDTH {32} \
  CONFIG.C_GPIO_WIDTH {32} \
  CONFIG.C_IS_DUAL {1} \
] $rx_cfg_gpio
set_property -dict [list \
  CONFIG.CLOCKS_SHARED {0} \
] $rx_converter_adapter
set_property -dict [list \
  CONFIG.FIFO_DEPTH {1024} \
  CONFIG.HAS_RD_DATA_COUNT {1} \
  CONFIG.HAS_TLAST {0} \
  CONFIG.HAS_WR_DATA_COUNT {1} \
  CONFIG.IS_ACLK_ASYNC {1} \
  CONFIG.TDATA_NUM_BYTES {4} \
] $rx_converter_fifo
set_property -dict [list \
  CONFIG.C_AUX_RESET_HIGH {1} \
] $rx_datapath_reset
set_property -dict [list \
  CONFIG.Clock_Frequency {333.333} \
  CONFIG.CoefficientSource {COE_File} \
  CONFIG.Coefficient_File "${coeff_dir}/rx.coe" \
  CONFIG.Coefficient_Fractional_Bits {17} \
  CONFIG.Coefficient_Width {18} \
  CONFIG.Data_Fractional_Bits {0} \
  CONFIG.Data_Width {16} \
  CONFIG.Decimation_Rate {5} \
  CONFIG.Filter_Type {Decimation} \
  CONFIG.Has_ARESETn {true} \
  CONFIG.Interpolation_Rate {4} \
  CONFIG.M_DATA_Has_TREADY {false} \
  CONFIG.Number_Paths {2} \
  CONFIG.Output_Rounding_Mode {Convergent_Rounding_to_Even} \
  CONFIG.Output_Width {18} \
  CONFIG.Quantization {Quantize_Only} \
  CONFIG.RateSpecification {Frequency_Specification} \
  CONFIG.Rate_Change_Type {Fixed_Fractional} \
  CONFIG.Reset_Data_Vector {false} \
  CONFIG.Sample_Frequency {200.0} \
] $rx_fir
set_property -dict [list \
  CONFIG.FIFO_DEPTH {64} \
  CONFIG.HAS_TLAST {0} \
  CONFIG.IS_ACLK_ASYNC {1} \
  CONFIG.TDATA_NUM_BYTES {6} \
] $rx_fir_out_fifo
set_property -dict [list \
  CONFIG.C_AUX_RESET_HIGH {1} \
] $rx_fir_reset
set_property -dict [list \
  CONFIG.C_ALL_INPUTS_2 {1} \
  CONFIG.C_ALL_OUTPUTS {1} \
  CONFIG.C_GPIO2_WIDTH {32} \
  CONFIG.C_GPIO_WIDTH {32} \
  CONFIG.C_IS_DUAL {1} \
] $rx_gpio
set_property -dict [list \
  CONFIG.DIN_FROM {1} \
  CONFIG.DIN_TO {0} \
  CONFIG.DIN_WIDTH {32} \
  CONFIG.DOUT_WIDTH {2} \
] $rx_mode
set_property -dict [list \
  CONFIG.FIFO_DEPTH {8192} \
  CONFIG.HAS_RD_DATA_COUNT {1} \
  CONFIG.HAS_TLAST {0} \
  CONFIG.HAS_WR_DATA_COUNT {1} \
  CONFIG.IS_ACLK_ASYNC {0} \
  CONFIG.TDATA_NUM_BYTES {4} \
] $rx_samples
set_property -dict [list \
  CONFIG.DATA_BITS {32} \
  CONFIG.OUT_BITS {32} \
] $status_latch
set_property -dict [list \
  CONFIG.LDPC_Decode {true} \
  CONFIG.LDPC_Decode_Code_Definition "${coeff_dir}/wifi8_decode.txt" \
  CONFIG.LDPC_Encode {false} \
  CONFIG.Parameter_Interface {Initialized} \
  CONFIG.Standard {Custom} \
] $swifi_ldpc_dec_0
set_property -dict [list \
  CONFIG.LDPC_Decode {true} \
  CONFIG.LDPC_Decode_Code_Definition "${coeff_dir}/wifi8_decode.txt" \
  CONFIG.LDPC_Encode {false} \
  CONFIG.Parameter_Interface {Initialized} \
  CONFIG.Standard {Custom} \
] $swifi_ldpc_dec_1
set_property -dict [list \
  CONFIG.DATA_BITS {8} \
  CONFIG.OUT_BITS {1} \
] $tdd1_latch
set_property -dict [list \
  CONFIG.DATA_BITS {8} \
  CONFIG.OUT_BITS {1} \
] $tdd_latch
set_property -dict [list \
  CONFIG.PACKETIZED {0} \
  CONFIG.RATE_DENOMINATOR {25} \
  CONFIG.RATE_NUMERATOR {8} \
] $tx1_adapter
set_property -dict [list \
  CONFIG.CLOCKS_SHARED {0} \
] $tx1_converter_adapter
set_property -dict [list \
  CONFIG.FIFO_DEPTH {1024} \
  CONFIG.HAS_RD_DATA_COUNT {1} \
  CONFIG.HAS_TLAST {0} \
  CONFIG.HAS_WR_DATA_COUNT {1} \
  CONFIG.IS_ACLK_ASYNC {1} \
  CONFIG.TDATA_NUM_BYTES {4} \
] $tx1_converter_fifo
set_property -dict [list \
  CONFIG.C_AUX_RESET_HIGH {1} \
] $tx1_datapath_reset
set_property -dict [list \
  CONFIG.Clock_Frequency {250} \
  CONFIG.CoefficientSource {COE_File} \
  CONFIG.Coefficient_File "${coeff_dir}/tx.coe" \
  CONFIG.Coefficient_Fractional_Bits {17} \
  CONFIG.Coefficient_Width {18} \
  CONFIG.Data_Fractional_Bits {0} \
  CONFIG.Data_Width {16} \
  CONFIG.Decimation_Rate {4} \
  CONFIG.Filter_Type {Interpolation} \
  CONFIG.Has_ARESETn {true} \
  CONFIG.Interpolation_Rate {5} \
  CONFIG.M_DATA_Has_TREADY {false} \
  CONFIG.Number_Paths {2} \
  CONFIG.Output_Rounding_Mode {Convergent_Rounding_to_Even} \
  CONFIG.Output_Width {18} \
  CONFIG.Quantization {Quantize_Only} \
  CONFIG.RateSpecification {Frequency_Specification} \
  CONFIG.Rate_Change_Type {Fixed_Fractional} \
  CONFIG.Reset_Data_Vector {false} \
  CONFIG.Sample_Frequency {80.0} \
] $tx1_fir
set_property -dict [list \
  CONFIG.FIR_LANE_BITS {24} \
  CONFIG.SAMPLE_BITS {18} \
] $tx1_fir_capture
set_property -dict [list \
  CONFIG.C_ALL_INPUTS_2 {1} \
  CONFIG.C_ALL_OUTPUTS {1} \
  CONFIG.C_GPIO2_WIDTH {32} \
  CONFIG.C_GPIO_WIDTH {32} \
  CONFIG.C_IS_DUAL {1} \
] $tx1_gpio
set_property -dict [list \
  CONFIG.DIN_FROM {1} \
  CONFIG.DIN_TO {0} \
  CONFIG.DIN_WIDTH {32} \
  CONFIG.DOUT_WIDTH {2} \
] $tx1_mode
set_property -dict [list \
  CONFIG.FIFO_DEPTH {4096} \
  CONFIG.HAS_RD_DATA_COUNT {1} \
  CONFIG.HAS_TLAST {1} \
  CONFIG.HAS_WR_DATA_COUNT {1} \
  CONFIG.IS_ACLK_ASYNC {0} \
  CONFIG.TDATA_NUM_BYTES {4} \
] $tx1_samples
set_property -dict [list \
  CONFIG.PACKETIZED {0} \
  CONFIG.RATE_DENOMINATOR {25} \
  CONFIG.RATE_NUMERATOR {16} \
] $tx_adapter
set_property -dict [list \
  CONFIG.CLOCKS_SHARED {0} \
] $tx_converter_adapter
set_property -dict [list \
  CONFIG.FIFO_DEPTH {1024} \
  CONFIG.HAS_RD_DATA_COUNT {1} \
  CONFIG.HAS_TLAST {0} \
  CONFIG.HAS_WR_DATA_COUNT {1} \
  CONFIG.IS_ACLK_ASYNC {1} \
  CONFIG.TDATA_NUM_BYTES {4} \
] $tx_converter_fifo
set_property -dict [list \
  CONFIG.C_AUX_RESET_HIGH {1} \
] $tx_datapath_reset
set_property -dict [list \
  CONFIG.Clock_Frequency {250} \
  CONFIG.CoefficientSource {COE_File} \
  CONFIG.Coefficient_File "${coeff_dir}/tx.coe" \
  CONFIG.Coefficient_Fractional_Bits {17} \
  CONFIG.Coefficient_Width {18} \
  CONFIG.ColumnConfig {61,60} \
  CONFIG.Data_Fractional_Bits {0} \
  CONFIG.Data_Width {16} \
  CONFIG.Decimation_Rate {4} \
  CONFIG.Filter_Type {Interpolation} \
  CONFIG.Has_ARESETn {true} \
  CONFIG.Interpolation_Rate {5} \
  CONFIG.M_DATA_Has_TREADY {false} \
  CONFIG.Multi_Column_Support {Custom} \
  CONFIG.Number_Paths {2} \
  CONFIG.Output_Rounding_Mode {Convergent_Rounding_to_Even} \
  CONFIG.Output_Width {18} \
  CONFIG.Quantization {Quantize_Only} \
  CONFIG.RateSpecification {Frequency_Specification} \
  CONFIG.Rate_Change_Type {Fixed_Fractional} \
  CONFIG.Reset_Data_Vector {false} \
  CONFIG.Sample_Frequency {160.0} \
] $tx_fir
set_property -dict [list \
  CONFIG.FIR_LANE_BITS {24} \
  CONFIG.SAMPLE_BITS {18} \
] $tx_fir_capture
set_property -dict [list \
  CONFIG.C_ALL_INPUTS_2 {1} \
  CONFIG.C_ALL_OUTPUTS {1} \
  CONFIG.C_GPIO2_WIDTH {32} \
  CONFIG.C_GPIO_WIDTH {32} \
  CONFIG.C_IS_DUAL {1} \
] $tx_gpio
set_property -dict [list \
  CONFIG.DIN_FROM {1} \
  CONFIG.DIN_TO {0} \
  CONFIG.DIN_WIDTH {32} \
  CONFIG.DOUT_WIDTH {2} \
] $tx_mode
set_property -dict [list \
  CONFIG.FIFO_DEPTH {4096} \
  CONFIG.HAS_RD_DATA_COUNT {1} \
  CONFIG.HAS_TLAST {1} \
  CONFIG.HAS_WR_DATA_COUNT {1} \
  CONFIG.IS_ACLK_ASYNC {0} \
  CONFIG.TDATA_NUM_BYTES {4} \
] $tx_samples
set_property -dict [list \
  CONFIG.c_addr_width {64} \
  CONFIG.c_include_mm2s_dre {1} \
  CONFIG.c_include_s2mm_dre {1} \
  CONFIG.c_include_sg {0} \
  CONFIG.c_m_axi_mm2s_data_width {64} \
  CONFIG.c_m_axi_s2mm_data_width {64} \
  CONFIG.c_m_axis_mm2s_tdata_width {64} \
  CONFIG.c_mm2s_burst_size {64} \
  CONFIG.c_s2mm_burst_size {64} \
  CONFIG.c_s_axis_s2mm_tdata_width {64} \
  CONFIG.c_sg_length_width {23} \
] $wan_dma
set_property -dict [list \
  CONFIG.NUM_CLKS {1} \
  CONFIG.NUM_MI {1} \
  CONFIG.NUM_SI {2} \
] $wan_dma_hp1
set_property -dict [list \
  CONFIG.CONST_VAL {0} \
] $zero
connect_bd_intf_net -intf_net ps_M_AXI_HPM0_FPD_to_control_S00_AXI [siderix_bd_object get_bd_intf_pins ps/M_AXI_HPM0_FPD] [siderix_bd_object get_bd_intf_pins control/S00_AXI]
connect_bd_intf_net -intf_net control_M00_AXI_to_rfdc_s_axi [siderix_bd_object get_bd_intf_pins control/M00_AXI] [siderix_bd_object get_bd_intf_pins rfdc/s_axi]
connect_bd_intf_net -intf_net control_M01_AXI_to_phy_gpio_S_AXI [siderix_bd_object get_bd_intf_pins control/M01_AXI] [siderix_bd_object get_bd_intf_pins phy_gpio/S_AXI]
connect_bd_intf_net -intf_net control_M02_AXI_to_tx_gpio_S_AXI [siderix_bd_object get_bd_intf_pins control/M02_AXI] [siderix_bd_object get_bd_intf_pins tx_gpio/S_AXI]
connect_bd_intf_net -intf_net control_M03_AXI_to_rx_gpio_S_AXI [siderix_bd_object get_bd_intf_pins control/M03_AXI] [siderix_bd_object get_bd_intf_pins rx_gpio/S_AXI]
connect_bd_intf_net -intf_net control_M04_AXI_to_ap_cfg_gpio_S_AXI [siderix_bd_object get_bd_intf_pins control/M04_AXI] [siderix_bd_object get_bd_intf_pins ap_cfg_gpio/S_AXI]
connect_bd_intf_net -intf_net control_M05_AXI_to_pps_gpio_S_AXI [siderix_bd_object get_bd_intf_pins control/M05_AXI] [siderix_bd_object get_bd_intf_pins pps_gpio/S_AXI]
connect_bd_intf_net -intf_net control_M06_AXI_to_eth_csr_s_axi [siderix_bd_object get_bd_intf_pins control/M06_AXI] [siderix_bd_object get_bd_intf_pins eth_csr/s_axi]
connect_bd_intf_net -intf_net control_M07_AXI_to_tx1_gpio_S_AXI [siderix_bd_object get_bd_intf_pins control/M07_AXI] [siderix_bd_object get_bd_intf_pins tx1_gpio/S_AXI]
connect_bd_intf_net -intf_net control_M08_AXI_to_rx1_gpio_S_AXI [siderix_bd_object get_bd_intf_pins control/M08_AXI] [siderix_bd_object get_bd_intf_pins rx1_gpio/S_AXI]
connect_bd_intf_net -intf_net control_M09_AXI_to_mlo_cfg_gpio_S_AXI [siderix_bd_object get_bd_intf_pins control/M09_AXI] [siderix_bd_object get_bd_intf_pins mlo_cfg_gpio/S_AXI]
connect_bd_intf_net -intf_net control_M10_AXI_to_clockmatrix_iic_S_AXI [siderix_bd_object get_bd_intf_pins control/M10_AXI] [siderix_bd_object get_bd_intf_pins clockmatrix_iic/S_AXI]
connect_bd_intf_net -intf_net control_M11_AXI_to_f_crypto_S_AXI [siderix_bd_object get_bd_intf_pins control/M11_AXI] [siderix_bd_object get_bd_intf_pins f_crypto/S_AXI]
connect_bd_intf_net -intf_net control_M12_AXI_to_ps_dma_S_AXI_LITE [siderix_bd_object get_bd_intf_pins control/M12_AXI] [siderix_bd_object get_bd_intf_pins ps_dma/S_AXI_LITE]
connect_bd_intf_net -intf_net control_M13_AXI_to_wan_dma_S_AXI_LITE [siderix_bd_object get_bd_intf_pins control/M13_AXI] [siderix_bd_object get_bd_intf_pins wan_dma/S_AXI_LITE]
connect_bd_intf_net -intf_net control_M14_AXI_to_phy_status2_gpio_S_AXI [siderix_bd_object get_bd_intf_pins control/M14_AXI] [siderix_bd_object get_bd_intf_pins phy_status2_gpio/S_AXI]
connect_bd_intf_net -intf_net control_M15_AXI_to_rx_cfg_gpio_S_AXI [siderix_bd_object get_bd_intf_pins control/M15_AXI] [siderix_bd_object get_bd_intf_pins rx_cfg_gpio/S_AXI]
connect_bd_intf_net -intf_net clockmatrix_iic_IIC_to_clockmatrix_i2c [siderix_bd_object get_bd_intf_pins clockmatrix_iic/IIC] [siderix_bd_object get_bd_intf_ports clockmatrix_i2c]
connect_bd_intf_net -intf_net dac0_clk_to_rfdc_dac0_clk [siderix_bd_object get_bd_intf_ports dac0_clk] [siderix_bd_object get_bd_intf_pins rfdc/dac0_clk]
connect_bd_intf_net -intf_net adc0_clk_to_rfdc_adc0_clk [siderix_bd_object get_bd_intf_ports adc0_clk] [siderix_bd_object get_bd_intf_pins rfdc/adc0_clk]
connect_bd_intf_net -intf_net vout00_to_rfdc_vout00 [siderix_bd_object get_bd_intf_ports vout00] [siderix_bd_object get_bd_intf_pins rfdc/vout00]
connect_bd_intf_net -intf_net vin0_23_to_rfdc_vin0_23 [siderix_bd_object get_bd_intf_ports vin0_23] [siderix_bd_object get_bd_intf_pins rfdc/vin0_23]
connect_bd_intf_net -intf_net dac2_clk_to_rfdc_dac2_clk [siderix_bd_object get_bd_intf_ports dac2_clk] [siderix_bd_object get_bd_intf_pins rfdc/dac2_clk]
connect_bd_intf_net -intf_net adc2_clk_to_rfdc_adc2_clk [siderix_bd_object get_bd_intf_ports adc2_clk] [siderix_bd_object get_bd_intf_pins rfdc/adc2_clk]
connect_bd_intf_net -intf_net vout20_to_rfdc_vout20 [siderix_bd_object get_bd_intf_ports vout20] [siderix_bd_object get_bd_intf_pins rfdc/vout20]
connect_bd_intf_net -intf_net vin2_23_to_rfdc_vin2_23 [siderix_bd_object get_bd_intf_ports vin2_23] [siderix_bd_object get_bd_intf_pins rfdc/vin2_23]
connect_bd_intf_net -intf_net sysref_in_to_rfdc_sysref_in [siderix_bd_object get_bd_intf_ports sysref_in] [siderix_bd_object get_bd_intf_pins rfdc/sysref_in]
connect_bd_intf_net -intf_net eth_cmac_gt_serial_port_to_qsfp_gt [siderix_bd_object get_bd_intf_pins eth_cmac/gt_serial_port] [siderix_bd_object get_bd_intf_ports qsfp_gt]
connect_bd_intf_net -intf_net qsfp_refclk_to_eth_cmac_gt_ref_clk [siderix_bd_object get_bd_intf_ports qsfp_refclk] [siderix_bd_object get_bd_intf_pins eth_cmac/gt_ref_clk]
connect_bd_intf_net -intf_net eth_bringup_M_AXI_to_eth_cmac_s_axi [siderix_bd_object get_bd_intf_pins eth_bringup/M_AXI] [siderix_bd_object get_bd_intf_pins eth_cmac/s_axi]
connect_bd_intf_net -intf_net eth_cmac_axis_rx_to_eth_frame_s_rx [siderix_bd_object get_bd_intf_pins eth_cmac/axis_rx] [siderix_bd_object get_bd_intf_pins eth_frame/s_rx]
connect_bd_intf_net -intf_net eth_frame_m_fronthaul_to_eth_rx_buffer_S_AXIS [siderix_bd_object get_bd_intf_pins eth_frame/m_fronthaul] [siderix_bd_object get_bd_intf_pins eth_rx_buffer/S_AXIS]
connect_bd_intf_net -intf_net eth_rx_buffer_M_AXIS_to_eth_rx_width_S_AXIS [siderix_bd_object get_bd_intf_pins eth_rx_buffer/M_AXIS] [siderix_bd_object get_bd_intf_pins eth_rx_width/S_AXIS]
connect_bd_intf_net -intf_net eth_rx_width_M_AXIS_to_swifi_cmac_rx [siderix_bd_object get_bd_intf_pins eth_rx_width/M_AXIS] [siderix_bd_object get_bd_intf_pins swifi/cmac_rx]
connect_bd_intf_net -intf_net swifi_wan_rx_to_wan_dma_S_AXIS_S2MM [siderix_bd_object get_bd_intf_pins swifi/wan_rx] [siderix_bd_object get_bd_intf_pins wan_dma/S_AXIS_S2MM]
connect_bd_intf_net -intf_net wan_dma_M_AXIS_MM2S_to_swifi_wan_tx [siderix_bd_object get_bd_intf_pins wan_dma/M_AXIS_MM2S] [siderix_bd_object get_bd_intf_pins swifi/wan_tx]
connect_bd_intf_net -intf_net swifi_cmac_tx_to_eth_tx_width_S_AXIS [siderix_bd_object get_bd_intf_pins swifi/cmac_tx] [siderix_bd_object get_bd_intf_pins eth_tx_width/S_AXIS]
connect_bd_intf_net -intf_net eth_tx_width_M_AXIS_to_eth_frame_s_fronthaul [siderix_bd_object get_bd_intf_pins eth_tx_width/M_AXIS] [siderix_bd_object get_bd_intf_pins eth_frame/s_fronthaul]
connect_bd_intf_net -intf_net eth_frame_m_tx_to_eth_tx_fifo_S_AXIS [siderix_bd_object get_bd_intf_pins eth_frame/m_tx] [siderix_bd_object get_bd_intf_pins eth_tx_fifo/S_AXIS]
connect_bd_intf_net -intf_net eth_tx_fifo_M_AXIS_to_eth_cmac_axis_tx [siderix_bd_object get_bd_intf_pins eth_tx_fifo/M_AXIS] [siderix_bd_object get_bd_intf_pins eth_cmac/axis_tx]
connect_bd_intf_net -intf_net ps_dma_M_AXIS_MM2S_to_swifi_ps_tx [siderix_bd_object get_bd_intf_pins ps_dma/M_AXIS_MM2S] [siderix_bd_object get_bd_intf_pins swifi/ps_tx]
connect_bd_intf_net -intf_net swifi_ps_rx_to_ps_dma_S_AXIS_S2MM [siderix_bd_object get_bd_intf_pins swifi/ps_rx] [siderix_bd_object get_bd_intf_pins ps_dma/S_AXIS_S2MM]
connect_bd_intf_net -intf_net ps_dma_M_AXI_MM2S_to_ps_dma_hp0_S00_AXI [siderix_bd_object get_bd_intf_pins ps_dma/M_AXI_MM2S] [siderix_bd_object get_bd_intf_pins ps_dma_hp0/S00_AXI]
connect_bd_intf_net -intf_net ps_dma_M_AXI_S2MM_to_ps_dma_hp0_S01_AXI [siderix_bd_object get_bd_intf_pins ps_dma/M_AXI_S2MM] [siderix_bd_object get_bd_intf_pins ps_dma_hp0/S01_AXI]
connect_bd_intf_net -intf_net ps_dma_hp0_M00_AXI_to_ps_S_AXI_HP0_FPD [siderix_bd_object get_bd_intf_pins ps_dma_hp0/M00_AXI] [siderix_bd_object get_bd_intf_pins ps/S_AXI_HP0_FPD]
connect_bd_intf_net -intf_net wan_dma_M_AXI_MM2S_to_wan_dma_hp1_S00_AXI [siderix_bd_object get_bd_intf_pins wan_dma/M_AXI_MM2S] [siderix_bd_object get_bd_intf_pins wan_dma_hp1/S00_AXI]
connect_bd_intf_net -intf_net wan_dma_M_AXI_S2MM_to_wan_dma_hp1_S01_AXI [siderix_bd_object get_bd_intf_pins wan_dma/M_AXI_S2MM] [siderix_bd_object get_bd_intf_pins wan_dma_hp1/S01_AXI]
connect_bd_intf_net -intf_net wan_dma_hp1_M00_AXI_to_ps_S_AXI_HP1_FPD [siderix_bd_object get_bd_intf_pins wan_dma_hp1/M00_AXI] [siderix_bd_object get_bd_intf_pins ps/S_AXI_HP1_FPD]
connect_bd_intf_net -intf_net f_crypto_AXI_STR_TXD_to_swifi_crypto_key_cmd [siderix_bd_object get_bd_intf_pins f_crypto/AXI_STR_TXD] [siderix_bd_object get_bd_intf_pins swifi/crypto_key_cmd]
connect_bd_intf_net -intf_net swifi_dac_to_tx_samples_S_AXIS [siderix_bd_object get_bd_intf_pins swifi/dac] [siderix_bd_object get_bd_intf_pins tx_samples/S_AXIS]
connect_bd_intf_net -intf_net rx_samples_M_AXIS_to_swifi_adc [siderix_bd_object get_bd_intf_pins rx_samples/M_AXIS] [siderix_bd_object get_bd_intf_pins swifi/adc]
connect_bd_intf_net -intf_net rx_converter_fifo_M_AXIS_to_rx_fir_S_AXIS_DATA [siderix_bd_object get_bd_intf_pins rx_converter_fifo/M_AXIS] [siderix_bd_object get_bd_intf_pins rx_fir/S_AXIS_DATA]
connect_bd_intf_net -intf_net swifi_dac1_to_tx1_samples_S_AXIS [siderix_bd_object get_bd_intf_pins swifi/dac1] [siderix_bd_object get_bd_intf_pins tx1_samples/S_AXIS]
connect_bd_intf_net -intf_net rx1_samples_M_AXIS_to_swifi_adc1 [siderix_bd_object get_bd_intf_pins rx1_samples/M_AXIS] [siderix_bd_object get_bd_intf_pins swifi/adc1]
connect_bd_intf_net -intf_net rx1_converter_fifo_M_AXIS_to_rx1_fir_S_AXIS_DATA [siderix_bd_object get_bd_intf_pins rx1_converter_fifo/M_AXIS] [siderix_bd_object get_bd_intf_pins rx1_fir/S_AXIS_DATA]
connect_bd_intf_net -intf_net swifi_ldpc_ctrl_to_f_ldpc_ctrl_0_S_AXIS [siderix_bd_object get_bd_intf_pins swifi/ldpc_ctrl] [siderix_bd_object get_bd_intf_pins f_ldpc_ctrl_0/S_AXIS]
connect_bd_intf_net -intf_net f_ldpc_ctrl_0_M_AXIS_to_swifi_ldpc_dec_0_S_AXIS_CTRL [siderix_bd_object get_bd_intf_pins f_ldpc_ctrl_0/M_AXIS] [siderix_bd_object get_bd_intf_pins swifi_ldpc_dec_0/S_AXIS_CTRL]
connect_bd_intf_net -intf_net swifi_ldpc_din_to_f_ldpc_din_0_S_AXIS [siderix_bd_object get_bd_intf_pins swifi/ldpc_din] [siderix_bd_object get_bd_intf_pins f_ldpc_din_0/S_AXIS]
connect_bd_intf_net -intf_net f_ldpc_din_0_M_AXIS_to_swifi_ldpc_dec_0_S_AXIS_DIN [siderix_bd_object get_bd_intf_pins f_ldpc_din_0/M_AXIS] [siderix_bd_object get_bd_intf_pins swifi_ldpc_dec_0/S_AXIS_DIN]
connect_bd_intf_net -intf_net swifi_ldpc_dec_0_M_AXIS_STATUS_to_f_ldpc_st_0_S_AXIS [siderix_bd_object get_bd_intf_pins swifi_ldpc_dec_0/M_AXIS_STATUS] [siderix_bd_object get_bd_intf_pins f_ldpc_st_0/S_AXIS]
connect_bd_intf_net -intf_net f_ldpc_st_0_M_AXIS_to_swifi_ldpc_status [siderix_bd_object get_bd_intf_pins f_ldpc_st_0/M_AXIS] [siderix_bd_object get_bd_intf_pins swifi/ldpc_status]
connect_bd_intf_net -intf_net swifi_ldpc_dec_0_M_AXIS_DOUT_to_f_ldpc_dout_0_S_AXIS [siderix_bd_object get_bd_intf_pins swifi_ldpc_dec_0/M_AXIS_DOUT] [siderix_bd_object get_bd_intf_pins f_ldpc_dout_0/S_AXIS]
connect_bd_intf_net -intf_net f_ldpc_dout_0_M_AXIS_to_swifi_ldpc_dout [siderix_bd_object get_bd_intf_pins f_ldpc_dout_0/M_AXIS] [siderix_bd_object get_bd_intf_pins swifi/ldpc_dout]
connect_bd_intf_net -intf_net swifi_ldpc1_ctrl_to_f_ldpc_ctrl_1_S_AXIS [siderix_bd_object get_bd_intf_pins swifi/ldpc1_ctrl] [siderix_bd_object get_bd_intf_pins f_ldpc_ctrl_1/S_AXIS]
connect_bd_intf_net -intf_net f_ldpc_ctrl_1_M_AXIS_to_swifi_ldpc_dec_1_S_AXIS_CTRL [siderix_bd_object get_bd_intf_pins f_ldpc_ctrl_1/M_AXIS] [siderix_bd_object get_bd_intf_pins swifi_ldpc_dec_1/S_AXIS_CTRL]
connect_bd_intf_net -intf_net swifi_ldpc1_din_to_f_ldpc_din_1_S_AXIS [siderix_bd_object get_bd_intf_pins swifi/ldpc1_din] [siderix_bd_object get_bd_intf_pins f_ldpc_din_1/S_AXIS]
connect_bd_intf_net -intf_net f_ldpc_din_1_M_AXIS_to_swifi_ldpc_dec_1_S_AXIS_DIN [siderix_bd_object get_bd_intf_pins f_ldpc_din_1/M_AXIS] [siderix_bd_object get_bd_intf_pins swifi_ldpc_dec_1/S_AXIS_DIN]
connect_bd_intf_net -intf_net swifi_ldpc_dec_1_M_AXIS_STATUS_to_f_ldpc_st_1_S_AXIS [siderix_bd_object get_bd_intf_pins swifi_ldpc_dec_1/M_AXIS_STATUS] [siderix_bd_object get_bd_intf_pins f_ldpc_st_1/S_AXIS]
connect_bd_intf_net -intf_net f_ldpc_st_1_M_AXIS_to_swifi_ldpc1_status [siderix_bd_object get_bd_intf_pins f_ldpc_st_1/M_AXIS] [siderix_bd_object get_bd_intf_pins swifi/ldpc1_status]
connect_bd_intf_net -intf_net swifi_ldpc_dec_1_M_AXIS_DOUT_to_f_ldpc_dout_1_S_AXIS [siderix_bd_object get_bd_intf_pins swifi_ldpc_dec_1/M_AXIS_DOUT] [siderix_bd_object get_bd_intf_pins f_ldpc_dout_1/S_AXIS]
connect_bd_intf_net -intf_net f_ldpc_dout_1_M_AXIS_to_swifi_ldpc1_dout [siderix_bd_object get_bd_intf_pins f_ldpc_dout_1/M_AXIS] [siderix_bd_object get_bd_intf_pins swifi/ldpc1_dout]
connect_bd_intf_net -intf_net swifi_tdd_tx_en_to_tdd_latch_s_axis [siderix_bd_object get_bd_intf_pins swifi/tdd_tx_en] [siderix_bd_object get_bd_intf_pins tdd_latch/s_axis]
connect_bd_intf_net -intf_net swifi_tdd1_tx_en_to_tdd1_latch_s_axis [siderix_bd_object get_bd_intf_pins swifi/tdd1_tx_en] [siderix_bd_object get_bd_intf_pins tdd1_latch/s_axis]
connect_bd_intf_net -intf_net swifi_status_out_to_status_latch_s_axis [siderix_bd_object get_bd_intf_pins swifi/status_out] [siderix_bd_object get_bd_intf_pins status_latch/s_axis]
connect_bd_intf_net -intf_net swifi_mlo_status_out_to_mlo_status_latch_s_axis [siderix_bd_object get_bd_intf_pins swifi/mlo_status_out] [siderix_bd_object get_bd_intf_pins mlo_status_latch/s_axis]
connect_bd_intf_net -intf_net swifi_phy_status2_out_to_phy_status2_latch_s_axis [siderix_bd_object get_bd_intf_pins swifi/phy_status2_out] [siderix_bd_object get_bd_intf_pins phy_status2_latch/s_axis]
connect_bd_intf_net -intf_net swifi_phy_status3_out_to_phy_status3_latch_s_axis [siderix_bd_object get_bd_intf_pins swifi/phy_status3_out] [siderix_bd_object get_bd_intf_pins phy_status3_latch/s_axis]
connect_bd_intf_net -intf_net swifi_idle_readout_out_to_idle_readout_latch_s_axis [siderix_bd_object get_bd_intf_pins swifi/idle_readout_out] [siderix_bd_object get_bd_intf_pins idle_readout_latch/s_axis]
connect_bd_net -net ps_clk [siderix_bd_object get_bd_pins ps/pl_clk0] [siderix_bd_object get_bd_pins ps/maxihpm0_fpd_aclk] [siderix_bd_object get_bd_pins control/aclk] [siderix_bd_object get_bd_pins rfdc/s_axi_aclk] [siderix_bd_object get_bd_pins ps_reset/slowest_sync_clk] [siderix_bd_object get_bd_pins eth_cmac/init_clk] [siderix_bd_object get_bd_pins eth_cmac/s_axi_aclk] [siderix_bd_object get_bd_pins eth_cmac/drp_clk] [siderix_bd_object get_bd_pins eth_bringup/clk] [siderix_bd_object get_bd_pins eth_rst_cdc/dest_clk] [siderix_bd_object get_bd_pins eth_link_cdc/src_clk] [siderix_bd_object get_bd_pins clockmatrix_iic/s_axi_aclk]
connect_bd_net -net rfdc_ref_clk [siderix_bd_object get_bd_pins rfdc/clk_dac2] [siderix_bd_object get_bd_pins radio_clock/clk_in1]
connect_bd_net -net ps_ext_rst_n [siderix_bd_object get_bd_pins ps/pl_resetn0] [siderix_bd_object get_bd_pins ps_reset/ext_reset_in] [siderix_bd_object get_bd_pins kernel_reset/ext_reset_in] [siderix_bd_object get_bd_pins converter_reset/ext_reset_in] [siderix_bd_object get_bd_pins converter_adc_reset/ext_reset_in] [siderix_bd_object get_bd_pins converter160_reset/ext_reset_in] [siderix_bd_object get_bd_pins converter160_adc_reset/ext_reset_in] [siderix_bd_object get_bd_pins radio_clock/resetn]
connect_bd_net -net const_one [siderix_bd_object get_bd_pins one/dout] [siderix_bd_object get_bd_pins ps_reset/dcm_locked] [siderix_bd_object get_bd_ports qsfp_reset_l] [siderix_bd_object get_bd_pins rx_fir_out_fifo/m_axis_tready] [siderix_bd_object get_bd_pins f_crypto/axi_str_rxd_tlast]
connect_bd_net -net crypto_status_tdata [siderix_bd_object get_bd_pins swifi/crypto_status_out_tdata] [siderix_bd_object get_bd_pins f_crypto/axi_str_rxd_tdata]
connect_bd_net -net crypto_status_tvalid [siderix_bd_object get_bd_pins swifi/crypto_status_out_tvalid] [siderix_bd_object get_bd_pins f_crypto/axi_str_rxd_tvalid]
connect_bd_net -net const_zero [siderix_bd_object get_bd_pins zero/dout] [siderix_bd_object get_bd_ports qsfp_lpmode] [siderix_bd_object get_bd_ports qsfp_modsel_l] [siderix_bd_object get_bd_pins tx_datapath_reset/aux_reset_in] [siderix_bd_object get_bd_pins tx_datapath_reset/mb_debug_sys_rst] [siderix_bd_object get_bd_pins rx_datapath_reset/aux_reset_in] [siderix_bd_object get_bd_pins rx_datapath_reset/mb_debug_sys_rst] [siderix_bd_object get_bd_pins rx_fir_reset/aux_reset_in] [siderix_bd_object get_bd_pins rx_fir_reset/mb_debug_sys_rst] [siderix_bd_object get_bd_pins tx_fir_capture/source_fault] [siderix_bd_object get_bd_pins tx1_datapath_reset/aux_reset_in] [siderix_bd_object get_bd_pins tx1_datapath_reset/mb_debug_sys_rst] [siderix_bd_object get_bd_pins rx1_datapath_reset/aux_reset_in] [siderix_bd_object get_bd_pins rx1_datapath_reset/mb_debug_sys_rst] [siderix_bd_object get_bd_pins tx1_fir_capture/source_fault] [siderix_bd_object get_bd_pins eth_cmac/gtwiz_reset_tx_datapath] [siderix_bd_object get_bd_pins eth_cmac/gtwiz_reset_rx_datapath] [siderix_bd_object get_bd_pins eth_cmac/pm_tick] [siderix_bd_object get_bd_pins eth_cmac/core_rx_reset] [siderix_bd_object get_bd_pins eth_cmac/core_tx_reset] [siderix_bd_object get_bd_pins eth_cmac/core_drp_reset] [siderix_bd_object get_bd_pins eth_cmac/sys_reset] [siderix_bd_object get_bd_pins eth_cmac/s_axi_sreset] [siderix_bd_object get_bd_pins eth_frame/s_rx_timestamp] [siderix_bd_object get_bd_pins eth_frame/s_rx_timestamp_valid]
connect_bd_net -net clock_locked [siderix_bd_object get_bd_pins radio_clock/locked] [siderix_bd_object get_bd_pins kernel_reset/dcm_locked] [siderix_bd_object get_bd_pins converter_reset/dcm_locked] [siderix_bd_object get_bd_pins converter_adc_reset/dcm_locked] [siderix_bd_object get_bd_pins converter160_reset/dcm_locked] [siderix_bd_object get_bd_pins converter160_adc_reset/dcm_locked] [siderix_bd_object get_bd_pins tx_datapath_reset/dcm_locked] [siderix_bd_object get_bd_pins rx_datapath_reset/dcm_locked] [siderix_bd_object get_bd_pins rx_fir_reset/dcm_locked] [siderix_bd_object get_bd_pins tx1_datapath_reset/dcm_locked] [siderix_bd_object get_bd_pins rx1_datapath_reset/dcm_locked]
connect_bd_net -net ps_aresetn [siderix_bd_object get_bd_pins ps_reset/peripheral_aresetn] [siderix_bd_object get_bd_pins control/aresetn] [siderix_bd_object get_bd_pins rfdc/s_axi_aresetn] [siderix_bd_object get_bd_pins clockmatrix_iic/s_axi_aresetn]
connect_bd_net -net converter_clk [siderix_bd_object get_bd_pins radio_clock/clk_out1] [siderix_bd_object get_bd_pins rfdc/s0_axis_aclk] [siderix_bd_object get_bd_pins rfdc/m0_axis_aclk] [siderix_bd_object get_bd_pins converter_reset/slowest_sync_clk] [siderix_bd_object get_bd_pins converter_adc_reset/slowest_sync_clk] [siderix_bd_object get_bd_pins tx1_converter_adapter/clk] [siderix_bd_object get_bd_pins tx1_converter_fifo/m_axis_aclk] [siderix_bd_object get_bd_pins rx1_converter_adapter/clk] [siderix_bd_object get_bd_pins rx1_converter_fifo/s_axis_aclk]
connect_bd_net -net converter_aresetn [siderix_bd_object get_bd_pins converter_reset/peripheral_aresetn] [siderix_bd_object get_bd_pins rfdc/s0_axis_aresetn] [siderix_bd_object get_bd_pins tx1_converter_adapter/rst_n]
connect_bd_net -net converter_adc_aresetn [siderix_bd_object get_bd_pins converter_adc_reset/peripheral_aresetn] [siderix_bd_object get_bd_pins rfdc/m0_axis_aresetn] [siderix_bd_object get_bd_pins rx1_converter_adapter/rst_n]
connect_bd_net -net converter160_clk [siderix_bd_object get_bd_pins radio_clock/clk_out4] [siderix_bd_object get_bd_pins rfdc/s2_axis_aclk] [siderix_bd_object get_bd_pins rfdc/m2_axis_aclk] [siderix_bd_object get_bd_pins converter160_reset/slowest_sync_clk] [siderix_bd_object get_bd_pins converter160_adc_reset/slowest_sync_clk] [siderix_bd_object get_bd_pins tx_converter_adapter/clk] [siderix_bd_object get_bd_pins tx_converter_fifo/m_axis_aclk] [siderix_bd_object get_bd_pins rx_converter_adapter/clk] [siderix_bd_object get_bd_pins rx_converter_fifo/s_axis_aclk]
connect_bd_net -net converter160_aresetn [siderix_bd_object get_bd_pins converter160_reset/peripheral_aresetn] [siderix_bd_object get_bd_pins rfdc/s2_axis_aresetn] [siderix_bd_object get_bd_pins tx_converter_adapter/rst_n]
connect_bd_net -net converter160_adc_aresetn [siderix_bd_object get_bd_pins converter160_adc_reset/peripheral_aresetn] [siderix_bd_object get_bd_pins rfdc/m2_axis_aresetn] [siderix_bd_object get_bd_pins rx_converter_adapter/rst_n]
connect_bd_net -net kernel_clk [siderix_bd_object get_bd_pins radio_clock/clk_out2] [siderix_bd_object get_bd_pins control/aclk1] [siderix_bd_object get_bd_pins kernel_reset/slowest_sync_clk] [siderix_bd_object get_bd_pins swifi/clk] [siderix_bd_object get_bd_pins fp_clock/CLK] [siderix_bd_object get_bd_pins phy_gpio/s_axi_aclk] [siderix_bd_object get_bd_pins ap_cfg_gpio/s_axi_aclk] [siderix_bd_object get_bd_pins pps_gpio/s_axi_aclk] [siderix_bd_object get_bd_pins mlo_cfg_gpio/s_axi_aclk] [siderix_bd_object get_bd_pins phy_status2_gpio/s_axi_aclk] [siderix_bd_object get_bd_pins rx_cfg_gpio/s_axi_aclk] [siderix_bd_object get_bd_pins pps_mon/clk] [siderix_bd_object get_bd_pins tdd_latch/clk] [siderix_bd_object get_bd_pins tdd1_latch/clk] [siderix_bd_object get_bd_pins status_latch/clk] [siderix_bd_object get_bd_pins mlo_status_latch/clk] [siderix_bd_object get_bd_pins phy_status2_latch/clk] [siderix_bd_object get_bd_pins phy_status3_latch/clk] [siderix_bd_object get_bd_pins idle_readout_latch/clk] [siderix_bd_object get_bd_pins eth_frame/clk] [siderix_bd_object get_bd_pins eth_rx_buffer/s_axis_aclk] [siderix_bd_object get_bd_pins eth_rx_width/aclk] [siderix_bd_object get_bd_pins eth_tx_width/aclk] [siderix_bd_object get_bd_pins eth_tx_fifo/s_axis_aclk] [siderix_bd_object get_bd_pins eth_csr/clk] [siderix_bd_object get_bd_pins ps/saxihp0_fpd_aclk] [siderix_bd_object get_bd_pins ps/saxihp1_fpd_aclk] [siderix_bd_object get_bd_pins ps_dma_hp0/aclk] [siderix_bd_object get_bd_pins wan_dma_hp1/aclk] [siderix_bd_object get_bd_pins ps_dma/s_axi_lite_aclk] [siderix_bd_object get_bd_pins ps_dma/m_axi_mm2s_aclk] [siderix_bd_object get_bd_pins ps_dma/m_axi_s2mm_aclk] [siderix_bd_object get_bd_pins wan_dma/s_axi_lite_aclk] [siderix_bd_object get_bd_pins wan_dma/m_axi_mm2s_aclk] [siderix_bd_object get_bd_pins wan_dma/m_axi_s2mm_aclk] [siderix_bd_object get_bd_pins tx_gpio/s_axi_aclk] [siderix_bd_object get_bd_pins tx_fir/aclk] [siderix_bd_object get_bd_pins tx_samples/s_axis_aclk] [siderix_bd_object get_bd_pins tx_converter_fifo/s_axis_aclk] [siderix_bd_object get_bd_pins tx_adapter/clk] [siderix_bd_object get_bd_pins tx_fir_capture/clk] [siderix_bd_object get_bd_pins tx_converter_adapter/control_clk] [siderix_bd_object get_bd_pins tx_datapath_reset/slowest_sync_clk] [siderix_bd_object get_bd_pins rx_gpio/s_axi_aclk] [siderix_bd_object get_bd_pins rx_samples/s_axis_aclk] [siderix_bd_object get_bd_pins rx_fir_out_fifo/m_axis_aclk] [siderix_bd_object get_bd_pins rx_adapter/clk] [siderix_bd_object get_bd_pins rx_converter_adapter/control_clk] [siderix_bd_object get_bd_pins rx_datapath_reset/slowest_sync_clk] [siderix_bd_object get_bd_pins tx1_gpio/s_axi_aclk] [siderix_bd_object get_bd_pins tx1_fir/aclk] [siderix_bd_object get_bd_pins tx1_samples/s_axis_aclk] [siderix_bd_object get_bd_pins tx1_converter_fifo/s_axis_aclk] [siderix_bd_object get_bd_pins tx1_adapter/clk] [siderix_bd_object get_bd_pins tx1_fir_capture/clk] [siderix_bd_object get_bd_pins tx1_converter_adapter/control_clk] [siderix_bd_object get_bd_pins tx1_datapath_reset/slowest_sync_clk] [siderix_bd_object get_bd_pins rx1_gpio/s_axi_aclk] [siderix_bd_object get_bd_pins rx1_fir/aclk] [siderix_bd_object get_bd_pins rx1_samples/s_axis_aclk] [siderix_bd_object get_bd_pins rx1_converter_fifo/m_axis_aclk] [siderix_bd_object get_bd_pins rx1_adapter/clk] [siderix_bd_object get_bd_pins rx1_converter_adapter/control_clk] [siderix_bd_object get_bd_pins rx1_datapath_reset/slowest_sync_clk] [siderix_bd_object get_bd_pins swifi_ldpc_dec_0/s_axi_aclk] [siderix_bd_object get_bd_pins swifi_ldpc_dec_0/s_axis_ctrl_aclk] [siderix_bd_object get_bd_pins swifi_ldpc_dec_0/s_axis_din_aclk] [siderix_bd_object get_bd_pins swifi_ldpc_dec_0/m_axis_status_aclk] [siderix_bd_object get_bd_pins swifi_ldpc_dec_0/m_axis_dout_aclk] [siderix_bd_object get_bd_pins swifi_ldpc_dec_1/s_axi_aclk] [siderix_bd_object get_bd_pins swifi_ldpc_dec_1/s_axis_ctrl_aclk] [siderix_bd_object get_bd_pins swifi_ldpc_dec_1/s_axis_din_aclk] [siderix_bd_object get_bd_pins swifi_ldpc_dec_1/m_axis_status_aclk] [siderix_bd_object get_bd_pins swifi_ldpc_dec_1/m_axis_dout_aclk] [siderix_bd_object get_bd_pins f_crypto/s_axi_aclk] [siderix_bd_object get_bd_pins f_ldpc_ctrl_0/s_axis_aclk] [siderix_bd_object get_bd_pins f_ldpc_din_0/s_axis_aclk] [siderix_bd_object get_bd_pins f_ldpc_st_0/s_axis_aclk] [siderix_bd_object get_bd_pins f_ldpc_dout_0/s_axis_aclk] [siderix_bd_object get_bd_pins f_ldpc_ctrl_1/s_axis_aclk] [siderix_bd_object get_bd_pins f_ldpc_din_1/s_axis_aclk] [siderix_bd_object get_bd_pins f_ldpc_st_1/s_axis_aclk] [siderix_bd_object get_bd_pins f_ldpc_dout_1/s_axis_aclk]
connect_bd_net -net rx_fir_clk [siderix_bd_object get_bd_pins radio_clock/clk_out5] [siderix_bd_object get_bd_pins rx_fir/aclk] [siderix_bd_object get_bd_pins rx_converter_fifo/m_axis_aclk] [siderix_bd_object get_bd_pins rx_fir_out_fifo/s_axis_aclk] [siderix_bd_object get_bd_pins rx_fir_reset/slowest_sync_clk]
connect_bd_net -net sdfec_core_clk [siderix_bd_object get_bd_pins radio_clock/clk_out3] [siderix_bd_object get_bd_pins swifi_ldpc_dec_0/core_clk] [siderix_bd_object get_bd_pins swifi_ldpc_dec_1/core_clk]
connect_bd_net -net kernel_aresetn [siderix_bd_object get_bd_pins kernel_reset/peripheral_aresetn] [siderix_bd_object get_bd_pins swifi/rst_n] [siderix_bd_object get_bd_pins phy_gpio/s_axi_aresetn] [siderix_bd_object get_bd_pins ap_cfg_gpio/s_axi_aresetn] [siderix_bd_object get_bd_pins pps_gpio/s_axi_aresetn] [siderix_bd_object get_bd_pins mlo_cfg_gpio/s_axi_aresetn] [siderix_bd_object get_bd_pins phy_status2_gpio/s_axi_aresetn] [siderix_bd_object get_bd_pins rx_cfg_gpio/s_axi_aresetn] [siderix_bd_object get_bd_pins pps_mon/rst_n] [siderix_bd_object get_bd_pins tdd_latch/rst_n] [siderix_bd_object get_bd_pins tdd1_latch/rst_n] [siderix_bd_object get_bd_pins status_latch/rst_n] [siderix_bd_object get_bd_pins mlo_status_latch/rst_n] [siderix_bd_object get_bd_pins phy_status2_latch/rst_n] [siderix_bd_object get_bd_pins phy_status3_latch/rst_n] [siderix_bd_object get_bd_pins idle_readout_latch/rst_n] [siderix_bd_object get_bd_pins eth_frame/rst_n] [siderix_bd_object get_bd_pins eth_rx_buffer/s_axis_aresetn] [siderix_bd_object get_bd_pins eth_rx_width/aresetn] [siderix_bd_object get_bd_pins eth_tx_width/aresetn] [siderix_bd_object get_bd_pins eth_tx_fifo/s_axis_aresetn] [siderix_bd_object get_bd_pins eth_csr/rst_n] [siderix_bd_object get_bd_pins ps_dma_hp0/aresetn] [siderix_bd_object get_bd_pins wan_dma_hp1/aresetn] [siderix_bd_object get_bd_pins ps_dma/axi_resetn] [siderix_bd_object get_bd_pins wan_dma/axi_resetn] [siderix_bd_object get_bd_pins tx_gpio/s_axi_aresetn] [siderix_bd_object get_bd_pins tx_adapter/rst_n] [siderix_bd_object get_bd_pins rx_gpio/s_axi_aresetn] [siderix_bd_object get_bd_pins rx_adapter/rst_n] [siderix_bd_object get_bd_pins tx1_gpio/s_axi_aresetn] [siderix_bd_object get_bd_pins tx1_adapter/rst_n] [siderix_bd_object get_bd_pins rx1_gpio/s_axi_aresetn] [siderix_bd_object get_bd_pins rx1_adapter/rst_n] [siderix_bd_object get_bd_pins swifi_ldpc_dec_0/reset_n] [siderix_bd_object get_bd_pins swifi_ldpc_dec_1/reset_n] [siderix_bd_object get_bd_pins f_crypto/s_axi_aresetn] [siderix_bd_object get_bd_pins f_ldpc_ctrl_0/s_axis_aresetn] [siderix_bd_object get_bd_pins f_ldpc_din_0/s_axis_aresetn] [siderix_bd_object get_bd_pins f_ldpc_st_0/s_axis_aresetn] [siderix_bd_object get_bd_pins f_ldpc_dout_0/s_axis_aresetn] [siderix_bd_object get_bd_pins f_ldpc_ctrl_1/s_axis_aresetn] [siderix_bd_object get_bd_pins f_ldpc_din_1/s_axis_aresetn] [siderix_bd_object get_bd_pins f_ldpc_st_1/s_axis_aresetn] [siderix_bd_object get_bd_pins f_ldpc_dout_1/s_axis_aresetn]
connect_bd_net -net eth_rx_usrclk [siderix_bd_object get_bd_pins eth_cmac/gt_rxusrclk2] [siderix_bd_object get_bd_pins eth_cmac/rx_clk] [siderix_bd_object get_bd_pins eth_link_cdc/dest_clk] [siderix_bd_object get_bd_pins eth_frame/rx_clk] [siderix_bd_object get_bd_pins synce_div/rx_clk]
connect_bd_net -net eth_rx_usrrst [siderix_bd_object get_bd_pins eth_cmac/usr_rx_reset] [siderix_bd_object get_bd_pins eth_rst_cdc/src_arst] [siderix_bd_object get_bd_pins eth_frame/rx_rst] [siderix_bd_object get_bd_pins synce_div/rx_rst]
connect_bd_net -net eth_bringup_rst [siderix_bd_object get_bd_pins eth_rst_cdc/dest_arst] [siderix_bd_object get_bd_pins eth_bringup/rst]
connect_bd_net -net synce_rec_clk_w [siderix_bd_object get_bd_pins synce_div/synce_rec_clk] [siderix_bd_object get_bd_ports synce_rec_clk]
connect_bd_net -net clockmatrix_i2c_irpt [siderix_bd_object get_bd_pins clockmatrix_iic/iic2intc_irpt] [siderix_bd_object get_bd_pins ps/pl_ps_irq0]
connect_bd_net -net eth_tx_usrclk [siderix_bd_object get_bd_pins eth_cmac/gt_txusrclk2] [siderix_bd_object get_bd_pins eth_tx_fifo/m_axis_aclk]
connect_bd_net -net eth_link_up_ps [siderix_bd_object get_bd_pins eth_bringup/link_up] [siderix_bd_object get_bd_pins eth_link_cdc/src_in]
connect_bd_net -net eth_link_up [siderix_bd_object get_bd_pins eth_link_cdc/dest_out] [siderix_bd_object get_bd_pins eth_frame/link_up]
connect_bd_net -net eth_link_st [siderix_bd_object get_bd_pins eth_frame/link_status] [siderix_bd_object get_bd_pins eth_csr/link_status]
connect_bd_net -net eth_rx_frames_w [siderix_bd_object get_bd_pins eth_frame/rx_frames] [siderix_bd_object get_bd_pins eth_csr/rx_frames]
connect_bd_net -net eth_rx_drops_w [siderix_bd_object get_bd_pins eth_frame/rx_drops] [siderix_bd_object get_bd_pins eth_csr/rx_drops]
connect_bd_net -net eth_tx_frames_w [siderix_bd_object get_bd_pins eth_frame/tx_frames] [siderix_bd_object get_bd_pins eth_csr/tx_frames]
connect_bd_net -net eth_filter_lo_w [siderix_bd_object get_bd_pins eth_csr/filter_low] [siderix_bd_object get_bd_pins eth_frame/filter_low]
connect_bd_net -net eth_filter_hi_w [siderix_bd_object get_bd_pins eth_csr/filter_high] [siderix_bd_object get_bd_pins eth_frame/filter_high]
connect_bd_net -net eth_pcs_off_w [siderix_bd_object get_bd_pins eth_pcs_off/dout] [siderix_bd_object get_bd_pins eth_csr/pcs_status]
connect_bd_net -net eth_fec_st_off_w [siderix_bd_object get_bd_pins eth_fec_st_off/dout] [siderix_bd_object get_bd_pins eth_csr/fec_status]
connect_bd_net -net eth_fec_flt_off_w [siderix_bd_object get_bd_pins eth_fec_flt_off/dout] [siderix_bd_object get_bd_pins eth_csr/fec_faults]
connect_bd_net -net eth_ps_zero_w [siderix_bd_object get_bd_pins eth_ps_zero/dout] [siderix_bd_object get_bd_pins eth_csr/ps_rx_frames] [siderix_bd_object get_bd_pins eth_csr/ps_rx_drops]
connect_bd_net -net ctrl_gpio_w [siderix_bd_object get_bd_pins phy_gpio/gpio_io_o] [siderix_bd_object get_bd_pins swifi/in_param_0]
connect_bd_net -net status_gpio_w [siderix_bd_object get_bd_pins status_latch/data_out] [siderix_bd_object get_bd_pins phy_gpio/gpio2_io_i]
connect_bd_net -net ap_mac_lo_w [siderix_bd_object get_bd_pins ap_cfg_gpio/gpio_io_o] [siderix_bd_object get_bd_pins swifi/in_param_1]
connect_bd_net -net ap_mac_hi_cca_w [siderix_bd_object get_bd_pins ap_cfg_gpio/gpio2_io_o] [siderix_bd_object get_bd_pins swifi/in_param_2]
connect_bd_net -net mlo_cfg_w [siderix_bd_object get_bd_pins mlo_cfg_gpio/gpio_io_o] [siderix_bd_object get_bd_pins swifi/in_param_5]
connect_bd_net -net rx_carrier_cfg_w [siderix_bd_object get_bd_pins rx_cfg_gpio/gpio_io_o] [siderix_bd_object get_bd_pins swifi/in_param_6]
connect_bd_net -net fp_clock_w [siderix_bd_object get_bd_pins fp_clock/Q] [siderix_bd_object get_bd_pins swifi/in_param_7]
connect_bd_net -net mlo_status_gpio_w [siderix_bd_object get_bd_pins mlo_status_latch/data_out] [siderix_bd_object get_bd_pins mlo_cfg_gpio/gpio2_io_i]
connect_bd_net -net phy_status2_gpio_w [siderix_bd_object get_bd_pins phy_status2_latch/data_out] [siderix_bd_object get_bd_pins phy_status2_gpio/gpio_io_i]
connect_bd_net -net phy_status3_gpio_w [siderix_bd_object get_bd_pins phy_status3_latch/data_out] [siderix_bd_object get_bd_pins phy_status2_gpio/gpio2_io_i]
connect_bd_net -net idle_readout_gpio_w [siderix_bd_object get_bd_pins idle_readout_latch/data_out] [siderix_bd_object get_bd_pins rx_cfg_gpio/gpio2_io_i]
connect_bd_net -net radio_pps_net [siderix_bd_object get_bd_ports radio_pps] [siderix_bd_object get_bd_pins pps_mon/pps_in]
connect_bd_net -net pps_status_w [siderix_bd_object get_bd_pins pps_mon/pps_status] [siderix_bd_object get_bd_pins pps_gpio/gpio_io_i]
connect_bd_net -net pps_count_w [siderix_bd_object get_bd_pins pps_mon/pps_count] [siderix_bd_object get_bd_pins pps_gpio/gpio2_io_i]
connect_bd_net -net pmod0_tdd_tx_en [siderix_bd_object get_bd_pins tdd_latch/data_out] [siderix_bd_object get_bd_ports PMOD0_0]
connect_bd_net -net pmod0_tdd1_tx_en [siderix_bd_object get_bd_pins tdd1_latch/data_out] [siderix_bd_object get_bd_ports PMOD0_1]
connect_bd_net -net pmod0_tdd_tx_en_n [siderix_bd_object get_bd_pins tdd_latch/data_out_n] [siderix_bd_object get_bd_ports PMOD0_4]
connect_bd_net -net pmod0_tdd1_tx_en_n [siderix_bd_object get_bd_pins tdd1_latch/data_out_n] [siderix_bd_object get_bd_ports PMOD0_5]
connect_bd_net -net tx_ctrl_w [siderix_bd_object get_bd_pins tx_gpio/gpio_io_o] [siderix_bd_object get_bd_pins tx_adapter/control] [siderix_bd_object get_bd_pins tx_mode/Din]
connect_bd_net -net tx_mode_w [siderix_bd_object get_bd_pins tx_mode/Dout] [siderix_bd_object get_bd_pins tx_converter_adapter/control]
connect_bd_net -net tx_status_w [siderix_bd_object get_bd_pins tx_adapter/status] [siderix_bd_object get_bd_pins tx_gpio/gpio2_io_i]
connect_bd_net -net tx_filter_rstn [siderix_bd_object get_bd_pins tx_adapter/filter_reset_n] [siderix_bd_object get_bd_pins tx_fir/aresetn] [siderix_bd_object get_bd_pins tx_datapath_reset/ext_reset_in]
connect_bd_net -net tx_dp_rstn [siderix_bd_object get_bd_pins tx_datapath_reset/peripheral_aresetn] [siderix_bd_object get_bd_pins tx_samples/s_axis_aresetn] [siderix_bd_object get_bd_pins tx_converter_fifo/s_axis_aresetn] [siderix_bd_object get_bd_pins tx_fir_capture/rst_n]
connect_bd_net -net tx_conv_faults [siderix_bd_object get_bd_pins tx_converter_adapter/faults] [siderix_bd_object get_bd_pins tx_adapter/converter_faults]
connect_bd_net -net tx_cap_en [siderix_bd_object get_bd_pins tx_adapter/capture_enable] [siderix_bd_object get_bd_pins tx_fir_capture/enable]
connect_bd_net -net tx_cap_faults [siderix_bd_object get_bd_pins tx_fir_capture/faults] [siderix_bd_object get_bd_pins tx_adapter/producer_faults]
connect_bd_net -net tx_s_data [siderix_bd_object get_bd_pins tx_samples/m_axis_tdata] [siderix_bd_object get_bd_pins tx_adapter/fifo_data]
connect_bd_net -net tx_s_valid [siderix_bd_object get_bd_pins tx_samples/m_axis_tvalid] [siderix_bd_object get_bd_pins tx_adapter/fifo_valid] [siderix_bd_object get_bd_pins swifi/in_param_3]
connect_bd_net -net tx_s_ready [siderix_bd_object get_bd_pins tx_samples/m_axis_tready] [siderix_bd_object get_bd_pins tx_adapter/fifo_ready]
connect_bd_net -net tx_s_count [siderix_bd_object get_bd_pins tx_samples/axis_rd_data_count] [siderix_bd_object get_bd_pins tx_adapter/fifo_count]
connect_bd_net -net tx_fir_in_d [siderix_bd_object get_bd_pins tx_adapter/fir_data] [siderix_bd_object get_bd_pins tx_fir/s_axis_data_tdata]
connect_bd_net -net tx_fir_in_v [siderix_bd_object get_bd_pins tx_adapter/fir_valid] [siderix_bd_object get_bd_pins tx_fir/s_axis_data_tvalid]
connect_bd_net -net tx_fir_in_r [siderix_bd_object get_bd_pins tx_adapter/fir_ready] [siderix_bd_object get_bd_pins tx_fir/s_axis_data_tready]
connect_bd_net -net tx_fir_out_d [siderix_bd_object get_bd_pins tx_fir/m_axis_data_tdata] [siderix_bd_object get_bd_pins tx_fir_capture/data]
connect_bd_net -net tx_fir_out_v [siderix_bd_object get_bd_pins tx_fir/m_axis_data_tvalid] [siderix_bd_object get_bd_pins tx_fir_capture/valid]
connect_bd_net -net tx_cdc_in_d [siderix_bd_object get_bd_pins tx_fir_capture/fifo_data] [siderix_bd_object get_bd_pins tx_converter_fifo/s_axis_tdata]
connect_bd_net -net tx_cdc_in_v [siderix_bd_object get_bd_pins tx_fir_capture/fifo_valid] [siderix_bd_object get_bd_pins tx_converter_fifo/s_axis_tvalid]
connect_bd_net -net tx_cdc_in_r [siderix_bd_object get_bd_pins tx_fir_capture/fifo_ready] [siderix_bd_object get_bd_pins tx_converter_fifo/s_axis_tready]
connect_bd_net -net tx_cdc_out_d [siderix_bd_object get_bd_pins tx_converter_fifo/m_axis_tdata] [siderix_bd_object get_bd_pins tx_converter_adapter/fifo_data]
connect_bd_net -net tx_cdc_out_v [siderix_bd_object get_bd_pins tx_converter_fifo/m_axis_tvalid] [siderix_bd_object get_bd_pins tx_converter_adapter/fifo_valid]
connect_bd_net -net tx_cdc_out_r [siderix_bd_object get_bd_pins tx_converter_fifo/m_axis_tready] [siderix_bd_object get_bd_pins tx_converter_adapter/fifo_ready]
connect_bd_net -net tx_cdc_count [siderix_bd_object get_bd_pins tx_converter_fifo/axis_rd_data_count] [siderix_bd_object get_bd_pins tx_converter_adapter/fifo_count]
connect_bd_net -net tx_dac_d [siderix_bd_object get_bd_pins tx_converter_adapter/dac_data] [siderix_bd_object get_bd_pins rfdc/s20_axis_tdata]
connect_bd_net -net tx_dac_v [siderix_bd_object get_bd_pins tx_converter_adapter/dac_valid] [siderix_bd_object get_bd_pins rfdc/s20_axis_tvalid]
connect_bd_net -net tx_dac_r [siderix_bd_object get_bd_pins tx_converter_adapter/dac_ready] [siderix_bd_object get_bd_pins rfdc/s20_axis_tready]
connect_bd_net -net rx_ctrl_w [siderix_bd_object get_bd_pins rx_gpio/gpio_io_o] [siderix_bd_object get_bd_pins rx_adapter/control] [siderix_bd_object get_bd_pins rx_mode/Din]
connect_bd_net -net rx_mode_w [siderix_bd_object get_bd_pins rx_mode/Dout] [siderix_bd_object get_bd_pins rx_converter_adapter/control]
connect_bd_net -net rx_status_w [siderix_bd_object get_bd_pins rx_adapter/status] [siderix_bd_object get_bd_pins rx_gpio/gpio2_io_i]
connect_bd_net -net rx_filter_rstn [siderix_bd_object get_bd_pins rx_adapter/filter_reset_n] [siderix_bd_object get_bd_pins rx_datapath_reset/ext_reset_in] [siderix_bd_object get_bd_pins rx_fir_reset/ext_reset_in]
connect_bd_net -net rx_fir_aresetn [siderix_bd_object get_bd_pins rx_fir_reset/peripheral_aresetn] [siderix_bd_object get_bd_pins rx_fir/aresetn] [siderix_bd_object get_bd_pins rx_fir_out_fifo/s_axis_aresetn]
connect_bd_net -net rx_dp_rstn [siderix_bd_object get_bd_pins rx_datapath_reset/peripheral_aresetn] [siderix_bd_object get_bd_pins rx_samples/s_axis_aresetn]
connect_bd_net -net rx_adc_rstn [siderix_bd_object get_bd_pins rx_converter_adapter/filter_reset_n] [siderix_bd_object get_bd_pins rx_converter_fifo/s_axis_aresetn]
connect_bd_net -net rx_conv_faults [siderix_bd_object get_bd_pins rx_converter_adapter/faults] [siderix_bd_object get_bd_pins rx_adapter/converter_faults]
connect_bd_net -net rx_adc_i_d [siderix_bd_object get_bd_pins rx_converter_adapter/adc_i] [siderix_bd_object get_bd_pins rfdc/m22_axis_tdata]
connect_bd_net -net rx_adc_i_v [siderix_bd_object get_bd_pins rx_converter_adapter/adc_valid_i] [siderix_bd_object get_bd_pins rfdc/m22_axis_tvalid]
connect_bd_net -net rx_adc_i_r [siderix_bd_object get_bd_pins rx_converter_adapter/adc_ready_i] [siderix_bd_object get_bd_pins rfdc/m22_axis_tready]
connect_bd_net -net rx_adc_q_d [siderix_bd_object get_bd_pins rx_converter_adapter/adc_q] [siderix_bd_object get_bd_pins rfdc/m23_axis_tdata]
connect_bd_net -net rx_adc_q_v [siderix_bd_object get_bd_pins rx_converter_adapter/adc_valid_q] [siderix_bd_object get_bd_pins rfdc/m23_axis_tvalid]
connect_bd_net -net rx_adc_q_r [siderix_bd_object get_bd_pins rx_converter_adapter/adc_ready_q] [siderix_bd_object get_bd_pins rfdc/m23_axis_tready]
connect_bd_net -net rx_cdc_in_d [siderix_bd_object get_bd_pins rx_converter_adapter/fifo_data] [siderix_bd_object get_bd_pins rx_converter_fifo/s_axis_tdata]
connect_bd_net -net rx_cdc_in_v [siderix_bd_object get_bd_pins rx_converter_adapter/fifo_valid] [siderix_bd_object get_bd_pins rx_converter_fifo/s_axis_tvalid]
connect_bd_net -net rx_cdc_in_r [siderix_bd_object get_bd_pins rx_converter_adapter/fifo_ready] [siderix_bd_object get_bd_pins rx_converter_fifo/s_axis_tready]
connect_bd_net -net rx_fir_out_d [siderix_bd_object get_bd_pins rx_fir/m_axis_data_tdata] [siderix_bd_object get_bd_pins rx_fir_out_fifo/s_axis_tdata]
connect_bd_net -net rx_fir_out_v [siderix_bd_object get_bd_pins rx_fir/m_axis_data_tvalid] [siderix_bd_object get_bd_pins rx_fir_out_fifo/s_axis_tvalid]
connect_bd_net -net rx_fir_cdc_d [siderix_bd_object get_bd_pins rx_fir_out_fifo/m_axis_tdata] [siderix_bd_object get_bd_pins rx_adapter/fir_data]
connect_bd_net -net rx_fir_cdc_v [siderix_bd_object get_bd_pins rx_fir_out_fifo/m_axis_tvalid] [siderix_bd_object get_bd_pins rx_adapter/fir_valid]
connect_bd_net -net rx_s_in_d [siderix_bd_object get_bd_pins rx_adapter/fifo_data] [siderix_bd_object get_bd_pins rx_samples/s_axis_tdata]
connect_bd_net -net rx_s_in_v [siderix_bd_object get_bd_pins rx_adapter/fifo_valid] [siderix_bd_object get_bd_pins rx_samples/s_axis_tvalid]
connect_bd_net -net rx_s_in_r [siderix_bd_object get_bd_pins rx_adapter/fifo_ready] [siderix_bd_object get_bd_pins rx_samples/s_axis_tready]
connect_bd_net -net tx1_ctrl_w [siderix_bd_object get_bd_pins tx1_gpio/gpio_io_o] [siderix_bd_object get_bd_pins tx1_adapter/control] [siderix_bd_object get_bd_pins tx1_mode/Din]
connect_bd_net -net tx1_mode_w [siderix_bd_object get_bd_pins tx1_mode/Dout] [siderix_bd_object get_bd_pins tx1_converter_adapter/control]
connect_bd_net -net tx1_status_w [siderix_bd_object get_bd_pins tx1_adapter/status] [siderix_bd_object get_bd_pins tx1_gpio/gpio2_io_i]
connect_bd_net -net tx1_filter_rstn [siderix_bd_object get_bd_pins tx1_adapter/filter_reset_n] [siderix_bd_object get_bd_pins tx1_fir/aresetn] [siderix_bd_object get_bd_pins tx1_datapath_reset/ext_reset_in]
connect_bd_net -net tx1_dp_rstn [siderix_bd_object get_bd_pins tx1_datapath_reset/peripheral_aresetn] [siderix_bd_object get_bd_pins tx1_samples/s_axis_aresetn] [siderix_bd_object get_bd_pins tx1_converter_fifo/s_axis_aresetn] [siderix_bd_object get_bd_pins tx1_fir_capture/rst_n]
connect_bd_net -net tx1_conv_faults [siderix_bd_object get_bd_pins tx1_converter_adapter/faults] [siderix_bd_object get_bd_pins tx1_adapter/converter_faults]
connect_bd_net -net tx1_cap_en [siderix_bd_object get_bd_pins tx1_adapter/capture_enable] [siderix_bd_object get_bd_pins tx1_fir_capture/enable]
connect_bd_net -net tx1_cap_faults [siderix_bd_object get_bd_pins tx1_fir_capture/faults] [siderix_bd_object get_bd_pins tx1_adapter/producer_faults]
connect_bd_net -net tx1_s_data [siderix_bd_object get_bd_pins tx1_samples/m_axis_tdata] [siderix_bd_object get_bd_pins tx1_adapter/fifo_data]
connect_bd_net -net tx1_s_valid [siderix_bd_object get_bd_pins tx1_samples/m_axis_tvalid] [siderix_bd_object get_bd_pins tx1_adapter/fifo_valid] [siderix_bd_object get_bd_pins swifi/in_param_4]
connect_bd_net -net tx1_s_ready [siderix_bd_object get_bd_pins tx1_samples/m_axis_tready] [siderix_bd_object get_bd_pins tx1_adapter/fifo_ready]
connect_bd_net -net tx1_s_count [siderix_bd_object get_bd_pins tx1_samples/axis_rd_data_count] [siderix_bd_object get_bd_pins tx1_adapter/fifo_count]
connect_bd_net -net tx1_fir_in_d [siderix_bd_object get_bd_pins tx1_adapter/fir_data] [siderix_bd_object get_bd_pins tx1_fir/s_axis_data_tdata]
connect_bd_net -net tx1_fir_in_v [siderix_bd_object get_bd_pins tx1_adapter/fir_valid] [siderix_bd_object get_bd_pins tx1_fir/s_axis_data_tvalid]
connect_bd_net -net tx1_fir_in_r [siderix_bd_object get_bd_pins tx1_adapter/fir_ready] [siderix_bd_object get_bd_pins tx1_fir/s_axis_data_tready]
connect_bd_net -net tx1_fir_out_d [siderix_bd_object get_bd_pins tx1_fir/m_axis_data_tdata] [siderix_bd_object get_bd_pins tx1_fir_capture/data]
connect_bd_net -net tx1_fir_out_v [siderix_bd_object get_bd_pins tx1_fir/m_axis_data_tvalid] [siderix_bd_object get_bd_pins tx1_fir_capture/valid]
connect_bd_net -net tx1_cdc_in_d [siderix_bd_object get_bd_pins tx1_fir_capture/fifo_data] [siderix_bd_object get_bd_pins tx1_converter_fifo/s_axis_tdata]
connect_bd_net -net tx1_cdc_in_v [siderix_bd_object get_bd_pins tx1_fir_capture/fifo_valid] [siderix_bd_object get_bd_pins tx1_converter_fifo/s_axis_tvalid]
connect_bd_net -net tx1_cdc_in_r [siderix_bd_object get_bd_pins tx1_fir_capture/fifo_ready] [siderix_bd_object get_bd_pins tx1_converter_fifo/s_axis_tready]
connect_bd_net -net tx1_cdc_out_d [siderix_bd_object get_bd_pins tx1_converter_fifo/m_axis_tdata] [siderix_bd_object get_bd_pins tx1_converter_adapter/fifo_data]
connect_bd_net -net tx1_cdc_out_v [siderix_bd_object get_bd_pins tx1_converter_fifo/m_axis_tvalid] [siderix_bd_object get_bd_pins tx1_converter_adapter/fifo_valid]
connect_bd_net -net tx1_cdc_out_r [siderix_bd_object get_bd_pins tx1_converter_fifo/m_axis_tready] [siderix_bd_object get_bd_pins tx1_converter_adapter/fifo_ready]
connect_bd_net -net tx1_cdc_count [siderix_bd_object get_bd_pins tx1_converter_fifo/axis_rd_data_count] [siderix_bd_object get_bd_pins tx1_converter_adapter/fifo_count]
connect_bd_net -net tx1_dac_d [siderix_bd_object get_bd_pins tx1_converter_adapter/dac_data] [siderix_bd_object get_bd_pins rfdc/s00_axis_tdata]
connect_bd_net -net tx1_dac_v [siderix_bd_object get_bd_pins tx1_converter_adapter/dac_valid] [siderix_bd_object get_bd_pins rfdc/s00_axis_tvalid]
connect_bd_net -net tx1_dac_r [siderix_bd_object get_bd_pins tx1_converter_adapter/dac_ready] [siderix_bd_object get_bd_pins rfdc/s00_axis_tready]
connect_bd_net -net rx1_ctrl_w [siderix_bd_object get_bd_pins rx1_gpio/gpio_io_o] [siderix_bd_object get_bd_pins rx1_adapter/control] [siderix_bd_object get_bd_pins rx1_mode/Din]
connect_bd_net -net rx1_mode_w [siderix_bd_object get_bd_pins rx1_mode/Dout] [siderix_bd_object get_bd_pins rx1_converter_adapter/control]
connect_bd_net -net rx1_status_w [siderix_bd_object get_bd_pins rx1_adapter/status] [siderix_bd_object get_bd_pins rx1_gpio/gpio2_io_i]
connect_bd_net -net rx1_filter_rstn [siderix_bd_object get_bd_pins rx1_adapter/filter_reset_n] [siderix_bd_object get_bd_pins rx1_fir/aresetn] [siderix_bd_object get_bd_pins rx1_datapath_reset/ext_reset_in]
connect_bd_net -net rx1_dp_rstn [siderix_bd_object get_bd_pins rx1_datapath_reset/peripheral_aresetn] [siderix_bd_object get_bd_pins rx1_samples/s_axis_aresetn]
connect_bd_net -net rx1_adc_rstn [siderix_bd_object get_bd_pins rx1_converter_adapter/filter_reset_n] [siderix_bd_object get_bd_pins rx1_converter_fifo/s_axis_aresetn]
connect_bd_net -net rx1_conv_faults [siderix_bd_object get_bd_pins rx1_converter_adapter/faults] [siderix_bd_object get_bd_pins rx1_adapter/converter_faults]
connect_bd_net -net rx1_adc_i_d [siderix_bd_object get_bd_pins rx1_converter_adapter/adc_i] [siderix_bd_object get_bd_pins rfdc/m02_axis_tdata]
connect_bd_net -net rx1_adc_i_v [siderix_bd_object get_bd_pins rx1_converter_adapter/adc_valid_i] [siderix_bd_object get_bd_pins rfdc/m02_axis_tvalid]
connect_bd_net -net rx1_adc_i_r [siderix_bd_object get_bd_pins rx1_converter_adapter/adc_ready_i] [siderix_bd_object get_bd_pins rfdc/m02_axis_tready]
connect_bd_net -net rx1_adc_q_d [siderix_bd_object get_bd_pins rx1_converter_adapter/adc_q] [siderix_bd_object get_bd_pins rfdc/m03_axis_tdata]
connect_bd_net -net rx1_adc_q_v [siderix_bd_object get_bd_pins rx1_converter_adapter/adc_valid_q] [siderix_bd_object get_bd_pins rfdc/m03_axis_tvalid]
connect_bd_net -net rx1_adc_q_r [siderix_bd_object get_bd_pins rx1_converter_adapter/adc_ready_q] [siderix_bd_object get_bd_pins rfdc/m03_axis_tready]
connect_bd_net -net rx1_cdc_in_d [siderix_bd_object get_bd_pins rx1_converter_adapter/fifo_data] [siderix_bd_object get_bd_pins rx1_converter_fifo/s_axis_tdata]
connect_bd_net -net rx1_cdc_in_v [siderix_bd_object get_bd_pins rx1_converter_adapter/fifo_valid] [siderix_bd_object get_bd_pins rx1_converter_fifo/s_axis_tvalid]
connect_bd_net -net rx1_cdc_in_r [siderix_bd_object get_bd_pins rx1_converter_adapter/fifo_ready] [siderix_bd_object get_bd_pins rx1_converter_fifo/s_axis_tready]
connect_bd_net -net rx1_fir_out_d [siderix_bd_object get_bd_pins rx1_fir/m_axis_data_tdata] [siderix_bd_object get_bd_pins rx1_adapter/fir_data]
connect_bd_net -net rx1_fir_out_v [siderix_bd_object get_bd_pins rx1_fir/m_axis_data_tvalid] [siderix_bd_object get_bd_pins rx1_adapter/fir_valid]
connect_bd_net -net rx1_s_in_d [siderix_bd_object get_bd_pins rx1_adapter/fifo_data] [siderix_bd_object get_bd_pins rx1_samples/s_axis_tdata]
connect_bd_net -net rx1_s_in_v [siderix_bd_object get_bd_pins rx1_adapter/fifo_valid] [siderix_bd_object get_bd_pins rx1_samples/s_axis_tvalid]
connect_bd_net -net rx1_s_in_r [siderix_bd_object get_bd_pins rx1_adapter/fifo_ready] [siderix_bd_object get_bd_pins rx1_samples/s_axis_tready]
assign_bd_address -offset 0x00000000 -range 0x00010000 -target_address_space [get_bd_addr_spaces eth_bringup/M_AXI] [get_bd_addr_segs eth_cmac/s_axi/Reg] -force
assign_bd_address -offset 0xa0000000 -range 0x00040000 -target_address_space [get_bd_addr_spaces ps/Data] [get_bd_addr_segs rfdc/s_axi/Reg] -force
assign_bd_address -offset 0xa0040000 -range 0x00010000 -target_address_space [get_bd_addr_spaces ps/Data] [get_bd_addr_segs phy_gpio/S_AXI/Reg] -force
assign_bd_address -offset 0xa0050000 -range 0x00010000 -target_address_space [get_bd_addr_spaces ps/Data] [get_bd_addr_segs tx_gpio/S_AXI/Reg] -force
assign_bd_address -offset 0xa0060000 -range 0x00010000 -target_address_space [get_bd_addr_spaces ps/Data] [get_bd_addr_segs rx_gpio/S_AXI/Reg] -force
assign_bd_address -offset 0xa0070000 -range 0x00010000 -target_address_space [get_bd_addr_spaces ps/Data] [get_bd_addr_segs ap_cfg_gpio/S_AXI/Reg] -force
assign_bd_address -offset 0xa00b0000 -range 0x00010000 -target_address_space [get_bd_addr_spaces ps/Data] [get_bd_addr_segs f_crypto/S_AXI/Mem0] -force
assign_bd_address -offset 0xa00d0000 -range 0x00010000 -target_address_space [get_bd_addr_spaces ps/Data] [get_bd_addr_segs pps_gpio/S_AXI/Reg] -force
assign_bd_address -offset 0xa00c0000 -range 0x00010000 -target_address_space [get_bd_addr_spaces ps/Data] [get_bd_addr_segs clockmatrix_iic/S_AXI/Reg] -force
assign_bd_address -offset 0xa00e0000 -range 0x00010000 -target_address_space [get_bd_addr_spaces ps/Data] [get_bd_addr_segs eth_csr/s_axi/reg0] -force
assign_bd_address -offset 0xa00f0000 -range 0x00010000 -target_address_space [get_bd_addr_spaces ps/Data] [get_bd_addr_segs tx1_gpio/S_AXI/Reg] -force
assign_bd_address -offset 0xa0100000 -range 0x00010000 -target_address_space [get_bd_addr_spaces ps/Data] [get_bd_addr_segs rx1_gpio/S_AXI/Reg] -force
assign_bd_address -offset 0xa0110000 -range 0x00010000 -target_address_space [get_bd_addr_spaces ps/Data] [get_bd_addr_segs mlo_cfg_gpio/S_AXI/Reg] -force
assign_bd_address -offset 0xa0140000 -range 0x00010000 -target_address_space [get_bd_addr_spaces ps/Data] [get_bd_addr_segs phy_status2_gpio/S_AXI/Reg] -force
assign_bd_address -offset 0xa0150000 -range 0x00010000 -target_address_space [get_bd_addr_spaces ps/Data] [get_bd_addr_segs rx_cfg_gpio/S_AXI/Reg] -force
assign_bd_address -offset 0xa0120000 -range 0x00010000 -target_address_space [get_bd_addr_spaces ps/Data] [get_bd_addr_segs ps_dma/S_AXI_LITE/Reg] -force
assign_bd_address -offset 0xa0130000 -range 0x00010000 -target_address_space [get_bd_addr_spaces ps/Data] [get_bd_addr_segs wan_dma/S_AXI_LITE/Reg] -force
assign_bd_address -offset 0x00000000 -range 0x80000000 -target_address_space [get_bd_addr_spaces ps_dma/Data_MM2S] [get_bd_addr_segs ps/SAXIGP2/HP0_DDR_LOW] -force
assign_bd_address -offset 0x800000000 -range 0x80000000 -target_address_space [get_bd_addr_spaces ps_dma/Data_MM2S] [get_bd_addr_segs ps/SAXIGP2/HP0_DDR_HIGH] -force
assign_bd_address -offset 0x00000000 -range 0x80000000 -target_address_space [get_bd_addr_spaces ps_dma/Data_S2MM] [get_bd_addr_segs ps/SAXIGP2/HP0_DDR_LOW] -force
assign_bd_address -offset 0x800000000 -range 0x80000000 -target_address_space [get_bd_addr_spaces ps_dma/Data_S2MM] [get_bd_addr_segs ps/SAXIGP2/HP0_DDR_HIGH] -force
assign_bd_address -offset 0x00000000 -range 0x80000000 -target_address_space [get_bd_addr_spaces wan_dma/Data_MM2S] [get_bd_addr_segs ps/SAXIGP3/HP1_DDR_LOW] -force
assign_bd_address -offset 0x800000000 -range 0x80000000 -target_address_space [get_bd_addr_spaces wan_dma/Data_MM2S] [get_bd_addr_segs ps/SAXIGP3/HP1_DDR_HIGH] -force
assign_bd_address -offset 0x00000000 -range 0x80000000 -target_address_space [get_bd_addr_spaces wan_dma/Data_S2MM] [get_bd_addr_segs ps/SAXIGP3/HP1_DDR_LOW] -force
assign_bd_address -offset 0x800000000 -range 0x80000000 -target_address_space [get_bd_addr_spaces wan_dma/Data_S2MM] [get_bd_addr_segs ps/SAXIGP3/HP1_DDR_HIGH] -force
validate_bd_design
save_bd_design
