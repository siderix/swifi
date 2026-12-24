# SPDX-License-Identifier: CERN-OHL-S-2.0
# Copyright (c) 2026 SWiFi Contributors @ UCSD
# CMAC bring-up reset entering its free-running initialization clock.
# Only the 100 GbE construction instantiates this synchronizer.
set_false_path -to [get_pins -hier -filter {NAME =~ */rst_meta_reg/D}]
