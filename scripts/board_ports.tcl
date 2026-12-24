# SPDX-License-Identifier: CERN-OHL-S-2.0
# Copyright (c) 2026 SWiFi Contributors @ UCSD
# Board facts shared with foundry.manifest.json.
set rfdc_ports [dict create]
dict set rfdc_ports ADC_A [dict create analog_port vin2_23 axis_i m22 axis_q m23 driver_block 1 kind adc label ADCA physical_block 2 tile 2]
dict set rfdc_ports ADC_B [dict create analog_port vin2_01 axis_i m20 axis_q m21 driver_block 0 kind adc label ADCB physical_block 0 tile 2]
dict set rfdc_ports ADC_C [dict create analog_port vin0_23 axis_i m02 axis_q m03 driver_block 1 kind adc label ADCC physical_block 2 tile 0]
dict set rfdc_ports ADC_D [dict create analog_port vin0_01 axis_i m00 axis_q m01 driver_block 0 kind adc label ADCD physical_block 0 tile 0]
dict set rfdc_ports DAC_A [dict create analog_port vout20 axis_i s20 driver_block 0 kind dac label DACA physical_block 0 tile 2]
dict set rfdc_ports DAC_B [dict create analog_port vout00 axis_i s00 driver_block 0 kind dac label DACB physical_block 0 tile 0]
