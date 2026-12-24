# SPDX-License-Identifier: CERN-OHL-S-2.0
# Copyright (c) 2026 SWiFi Contributors @ UCSD
#
# Self-contained Vivado 2025.2 synthesis, implementation, sign-off, and
# bitstream build script for SWiFi on AMD RFSoC 4x2 (xczu48dr-ffvg1517-2-e).
#
# Usage (prefer ./scripts/run_build.sh):
#   vivado -mode batch -source scripts/build_bitstream.tcl \
#     -tclargs <repo_root> <build_dir> [validate|synth|bitstream]

set repo_root [file normalize [lindex $argv 0]]
set build_dir [file normalize [lindex $argv 1]]
set stage     [expr {[llength $argv] >= 3 ? [lindex $argv 2] : "bitstream"}]
if {$stage ni {validate synth bitstream}} {
    error "Expected stage 'validate', 'synth', or 'bitstream', got '$stage'"
}

set script_dir [file normalize [file dirname [info script]]]
set nthreads [expr {[info exists ::env(SWIFI_THREADS)] && $::env(SWIFI_THREADS) ne "" ? $::env(SWIFI_THREADS) : 8}]
set_param general.maxThreads $nthreads

proc swifi_check_stage {run step} {
    set status [get_property STATUS [get_runs $run]]
    if {$status eq "$step Complete!" ||
        ($step eq "route_design" && $status eq "route_design Complete, Failed Timing!") ||
        ($step eq "synth_design" && $status eq "Using cached IP results")} {
        return
    }
    set directory [get_property DIRECTORY [get_runs $run]]
    if {[string match "Not started *" $status] &&
        [file exists $directory/.$step.end.rst] && ![file exists $directory/.$step.error.rst]} {
        return
    }
    error "$run: $step did not complete ($status)"
}

proc swifi_require_safe_clock_interaction {report} {
    set text [report_clock_interaction -delay_type min_max -significant_digits 3 -return_string]
    set handle [open $report w]
    puts $handle $text
    close $handle
    set unsafe {}
    foreach line [split $text \n] {
        set at [string first {(unsafe)} $line]
        if {$at < 0} { continue }
        set columns [regexp -all -inline {\S+(?: \S+)*} [string range $line 0 [expr {$at - 1}]]]
        lappend unsafe "[lindex $columns 0] -> [lindex $columns 1]: [lindex $columns end] (unsafe)"
    }
    if {[llength $unsafe]} {
        error "Unsafe clock interaction, no declared crossing: [join $unsafe {; }] ($report)"
    }
}

# 1. Package the Siderix-compiled `swifi` core IP (with local AMD xfft:9.1 cores)
source "$script_dir/package_ip.tcl"

# 2. Create the RFSoC 4x2 Vivado project and register constraints + adapters
source "$script_dir/create_project.tcl"

# Reuse cached OOC synthesis checkpoints for unchanged vendor IPs when requested.
set ip_cache_dir [expr {[info exists ::env(SWIFI_IP_CACHE)] && $::env(SWIFI_IP_CACHE) ne "" ? [file normalize $::env(SWIFI_IP_CACHE)] : [file normalize "$build_dir/vivado_ip_cache"]}]
file mkdir $ip_cache_dir
config_ip_cache -use_cache_location $ip_cache_dir

# 3. Compose and validate the `swifi_soc` Block Design
source "$script_dir/create_bd.tcl"
save_bd_design
puts "PASS swifi_rfsoc4x2 Block Design validated (swifi + xfft:9.1 + Hard SD-FEC + 100GbE CMAC + RFDC)"
if {$stage eq "validate"} { exit }

set artifacts_dir [file normalize "$build_dir/artifacts"]
file mkdir $artifacts_dir

if {$stage eq "synth"} {
    generate_target all [get_files ${design_name}.bd]
    add_files -norecurse [make_wrapper -files [get_files ${design_name}.bd] -top]
    set_property top ${design_name}_wrapper [current_fileset]
    launch_runs synth_1 -jobs $nthreads
    wait_on_run synth_1
    swifi_check_stage synth_1 synth_design
    open_run synth_1
    report_utilization -file "$artifacts_dir/utilization_synth.rpt"
    report_timing_summary -file "$artifacts_dir/timing_synth.rpt"
    puts "PASS swifi_rfsoc4x2 synthesis complete"
    exit
}

# Clear stale bitstream outputs before launching a fresh implementation run.
foreach stale {swifi_rfsoc4x2.bit swifi_rfsoc4x2.hwh swifi_rfsoc4x2.opset.toml} {
    file delete -force "$artifacts_dir/$stale"
}

# 4. Out-of-context & top-level synthesis with performance retiming
set_property strategy Flow_PerfOptimized_high [get_runs synth_1]
set_property -name {STEPS.SYNTH_DESIGN.ARGS.MORE OPTIONS} -value {-retiming} -objects [get_runs synth_1]
generate_target all [get_files ${design_name}.bd]
create_ip_run [get_files ${design_name}.bd]
foreach r [get_runs -quiet *swifi_0_synth_1] {
    set_property strategy Flow_PerfOptimized_high $r
    set_property -name {STEPS.SYNTH_DESIGN.ARGS.MORE OPTIONS} -value {-retiming} -objects $r
}
add_files -norecurse [make_wrapper -files [get_files ${design_name}.bd] -top]
set_property top ${design_name}_wrapper [current_fileset]
launch_runs synth_1 -jobs $nthreads
wait_on_run synth_1
swifi_check_stage synth_1 synth_design

# 5. Placement, physical optimization, and routing @ 250 MHz core / 500 MHz SD-FEC
open_run synth_1
puts "POST-SYNTH WNS = [get_property SLACK [get_timing_paths -delay_type max -max_paths 1]] ns"
opt_design -directive ExploreWithRemap
opt_design -control_set_merge -merge_equivalent_drivers
swifi_require_safe_clock_interaction "$artifacts_dir/clock_interaction_opt.rpt"

place_design -directive AltSpreadLogic_medium
write_checkpoint -force "$artifacts_dir/placed.dcp"
set wns [get_property SLACK [get_timing_paths -delay_type max -max_paths 1]]
puts "POST-PLACE WNS = $wns ns"
if {$wns < 0.0} {
    phys_opt_design -directive AggressiveFanoutOpt
    set wns [get_property SLACK [get_timing_paths -delay_type max -max_paths 1]]
    puts "AFTER PRE-ROUTE PHYS_OPT #1 (FanoutOpt) WNS = $wns ns"
}
if {$wns < 0.0} {
    phys_opt_design -retime
    set wns [get_property SLACK [get_timing_paths -delay_type max -max_paths 1]]
    puts "AFTER PRE-ROUTE PHYS_OPT #2 (Retime) WNS = $wns ns"
}
if {$wns < -0.050} {
    phys_opt_design -directive AggressiveExplore
    set wns [get_property SLACK [get_timing_paths -delay_type max -max_paths 1]]
    puts "AFTER PRE-ROUTE PHYS_OPT #3 (AggressiveExplore) WNS = $wns ns"
}
write_checkpoint -force "$artifacts_dir/placed_physopt.dcp"

route_design -directive AggressiveExplore
set wns [get_property SLACK [get_timing_paths -delay_type max -max_paths 1]]
set whs [get_property SLACK [get_timing_paths -delay_type min -max_paths 1]]
puts "POST-ROUTE INITIAL TIMING: WNS = $wns ns, WHS = $whs ns"

# Bounded post-route closure passes targeting strict WNS >= 0.000 ns, WHS >= 0.000 ns
if {$wns < 0.0} {
    phys_opt_design -directive AggressiveExplore
    route_design -tns_cleanup
    set wns [get_property SLACK [get_timing_paths -delay_type max -max_paths 1]]
    puts "AFTER POST-ROUTE PASS #1 WNS = $wns ns"
}
if {$wns < 0.0} {
    phys_opt_design -directive AggressiveFanoutOpt
    phys_opt_design -directive AlternateReplication
    route_design -tns_cleanup
    set wns [get_property SLACK [get_timing_paths -delay_type max -max_paths 1]]
    puts "AFTER POST-ROUTE PASS #2 WNS = $wns ns"
}
if {$wns < 0.0} {
    phys_opt_design -directive AggressiveExplore
    route_design -directive AggressiveExplore
    phys_opt_design -directive AggressiveExplore
    set wns [get_property SLACK [get_timing_paths -delay_type max -max_paths 1]]
    puts "AFTER POST-ROUTE PASS #3 WNS = $wns ns"
}
set whs [get_property SLACK [get_timing_paths -delay_type min -max_paths 1]]
if {$whs < 0.0} {
    phys_opt_design -hold_fix
    route_design -directive Explore
    set wns [get_property SLACK [get_timing_paths -delay_type max -max_paths 1]]
    if {$wns < 0.0} {
        phys_opt_design -directive AggressiveExplore
        route_design -tns_cleanup
    }
}
write_checkpoint -force "$artifacts_dir/routed.dcp"

# 6. Unified sign-off reports and strict closure gates
report_utilization -file "$artifacts_dir/utilization.rpt"
report_utilization -hierarchical -hierarchical_depth 4 -file "$artifacts_dir/utilization_hier_d4.rpt"
report_timing_summary -check_timing_verbose -file "$artifacts_dir/timing.rpt"
report_methodology -file "$artifacts_dir/methodology.rpt"
report_drc -name drc_signoff -file "$artifacts_dir/drc.rpt"
report_cdc -details -file "$artifacts_dir/cdc.rpt"
swifi_require_safe_clock_interaction "$artifacts_dir/clock_interaction.rpt"

set boxes [get_cells -hier -quiet -filter {IS_BLACKBOX == 1}]
if {[llength $boxes] > 0} {
    error "Sign-off failed: unresolved black boxes: $boxes"
}

set drc_errs [get_drc_violations -quiet -name drc_signoff -filter {SEVERITY == "Error"}]
if {[llength $drc_errs] > 0} {
    error "Sign-off failed: [llength $drc_errs] DRC Error(s) found ($artifacts_dir/drc.rpt)"
}

set cdc_crit [report_cdc -details -severity Critical -no_header -return_string]
set bad_cdc {}
foreach line [split $cdc_crit \n] {
    if {[regexp {^\s*\d+\s+(CDC-[12346])\s+} $line -> cid]} {
        lappend bad_cdc "$cid: [string trim $line]"
    }
}
if {[llength $bad_cdc] > 0} {
    error "Sign-off failed: unsafe structural CDC(s): [join $bad_cdc {; }] ($artifacts_dir/cdc.rpt)"
}

set pw_viols [string trim [report_pulse_width -all_violators -no_header -return_string]]
if {$pw_viols ne ""} {
    error "Sign-off failed: Pulse-width violation(s) detected:\n$pw_viols"
}

set wns [get_property SLACK [get_timing_paths -delay_type max -max_paths 1]]
set whs [get_property SLACK [get_timing_paths -delay_type min -max_paths 1]]
if {$wns < 0.0 || $whs < 0.0} {
    error "Sign-off failed: timing not closed (WNS=$wns ns, WHS=$whs ns)"
}

# 7. Write bitstream, hardware handoff (.hwh), and SHA-256-matched operating set
write_bitstream -force "$artifacts_dir/swifi_rfsoc4x2.bit"
set hwh_src "[get_property DIRECTORY [current_project]]/[get_property NAME [current_project]].gen/sources_1/bd/${design_name}/hw_handoff/${design_name}.hwh"
file copy -force $hwh_src "$artifacts_dir/swifi_rfsoc4x2.hwh"

set opset_src "$repo_root/deploy/swifi_rfsoc4x2.opset.toml"
if {[file isfile $opset_src]} {
    set bit_sha [lindex [split [exec sha256sum "$artifacts_dir/swifi_rfsoc4x2.bit"]] 0]
    set fin [open $opset_src r]
    set opset_txt [read $fin]
    close $fin
    regsub -line {^bitstream_sha256\s*=\s*"[^"]*"} $opset_txt "bitstream_sha256 = \"$bit_sha\"" opset_txt
    set fout [open "$artifacts_dir/swifi_rfsoc4x2.opset.toml" w]
    puts -nonewline $fout $opset_txt
    close $fout
}

puts "SIGN-OFF PASS: WNS=$wns ns, WHS=$whs ns, WPWS >= 0.0 ns, 0 DRC Errors, 0 unsafe CDC"
puts "  Bitstream : $artifacts_dir/swifi_rfsoc4x2.bit"
puts "  HWH       : $artifacts_dir/swifi_rfsoc4x2.hwh"
puts "  Op-Set    : $artifacts_dir/swifi_rfsoc4x2.opset.toml"
exit
