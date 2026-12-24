# SPDX-License-Identifier: CERN-OHL-S-2.0
# Copyright (c) 2026 SWiFi Contributors @ UCSD
# Mark CMAC bring-up 2-FF reset synchronizer (`radio_cmac_bringup.v`) with ASYNC_REG
# so Vivado places both stages adjacently and reports 0 TIMING-10 / No-ASYNC_REG CDC warnings.
# (`eth_bringup/link_up` -> `eth_frame/link_up` is synchronized by `eth_link_cdc` xpm_cdc_single.)
set_property ASYNC_REG TRUE [get_cells -hier -filter {NAME =~ *eth_bringup*rst_meta_reg* || NAME =~ *eth_bringup*rst_i_reg*}]
