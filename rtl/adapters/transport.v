// SPDX-License-Identifier: CERN-OHL-S-2.0
// Copyright (c) 2026 SWiFi Contributors @ UCSD
`timescale 1ns/1ps
// Converter/sample boundaries only. PHY and rate conversion remain Siderix
// kernels and vendor FIRs. Stream outputs each have one holding register;
// no module registers its inputs. CDC latency belongs to the vendor boundary.
// One command aligns reset, phase and acquisition across active antenna paths.
// Local enable/reset still remove an unused path from the configured maximum.

// A queued descriptor names the clock at which the existing sample adapter
// receives its quota trigger. The physical plan accounts for adapter, FIR and
// converter latency once when translating the antenna timestamp to this clock.
// Each antenna/path has its own queue; packet arrival never sets radio time.
module radio_timed_command #(
    parameter CLOCK_HZ = 245760000,
    parameter TRANSMIT = 0
)(
    input wire clk, rst_n, enable, time_valid,
    input wire [31:0] time_seconds, time_cycles,
    input wire [31:0] command_seconds, command_cycles,
    input wire [15:0] command_samples,
    input wire command_valid,
    output wire command_ready,
    input wire [31:0] available_samples, path_faults,
    output wire [31:0] control,
    output reg [3:0] faults,
    output reg started
);
    reg trigger;
    reg [15:0] samples;
    reg active;
    wire due = time_seconds == command_seconds && time_cycles == command_cycles;
    wire late = time_seconds > command_seconds ||
                (time_seconds == command_seconds && time_cycles > command_cycles);
    wire invalid = command_cycles >= CLOCK_HZ || command_samples == 0;
    wire missing = TRANSMIT && available_samples < command_samples;
    wire running = enable && time_valid && faults == 0 && path_faults == 0;
    assign command_ready = running && due && !invalid && !missing;
    // Keep the filters clocked between scheduled windows. A fault mutes the
    // path and requires explicit disarm before another epoch can be accepted.
    assign control = {samples,13'b0,trigger,enable,running};
    always @(posedge clk) begin
        started <= 0;
        if (!rst_n || !enable) begin
            trigger <= 0; samples <= 0; faults <= 0; active <= 0;
        end else begin
            if (time_valid) active <= 1;
            if (active && !time_valid) faults[0] <= 1;
            if (path_faults != 0) faults[1] <= 1;
            if (running && command_valid) begin
                if (late || invalid) faults[2] <= 1;
                else if (due && missing) faults[3] <= 1;
                else if (command_ready) begin
                    samples <= command_samples;
                    trigger <= !trigger;
                    started <= 1;
                end
            end
        end
    end
endmodule

module radio_path_control(
    input wire [31:0] command, local_control,
    output wire [31:0] control
);
    assign control = {command[31:16],local_control[15:3],command[2],
                      local_control[1:0] & command[1:0]};
endmodule

module radio_converter_status #(
    parameter CLOCKS_SHARED = 0
)(
    input wire control_clk, converter_clk,
    input wire [1:0] control,
    input wire [31:0] faults,
    output wire [1:0] converter_control,
    output wire [31:0] status
);
    generate if (CLOCKS_SHARED) begin
        assign converter_control = control;
        assign status = faults;
    end else begin
        // Independent enable/reset levels; neither is an encoded multibit state.
        xpm_cdc_array_single #(.WIDTH(2), .SRC_INPUT_REG(0), .DEST_SYNC_FF(2),
            .INIT_SYNC_FF(1), .SIM_ASSERT_CHK(1)) control_cdc (
            .src_clk(control_clk), .src_in(control),
            .dest_clk(converter_clk), .dest_out(converter_control));
        // Fault telemetry is an eventual coherent snapshot. The control side
        // may skip intermediate counts when the converter clock is faster;
        // producers update by one locally, except for reset convergence to 0.
        xpm_cdc_gray #(.WIDTH(32), .DEST_SYNC_FF(2), .REG_OUTPUT(1),
            .INIT_SYNC_FF(1), .SIM_ASSERT_CHK(0), .SIM_LOSSLESS_GRAY_CHK(0)) counter_cdc (
            .src_clk(converter_clk), .src_in_bin(faults),
            .dest_clk(control_clk), .dest_out_bin(status));
    end endgenerate
endmodule

// One output holding register turns an unstallable source into a FIFO producer.
// On overflow retain the pending beat, count the lost input, and preserve AXIS.
module radio_capture(
    input wire clk, rst_n, enable,
    input wire [31:0] data,
    input wire valid, source_fault,
    output reg [31:0] fifo_data,
    output reg fifo_valid,
    input wire fifo_ready,
    output reg [31:0] faults, samples
);
    always @(posedge clk) begin
        if (!rst_n) begin
            fifo_data <= 0; fifo_valid <= 0; faults <= 0; samples <= 0;
        end else begin
            if (!fifo_valid || fifo_ready) begin
                fifo_valid <= enable && valid;
                if (enable && valid) fifo_data <= data;
            end
            if (enable && (source_fault || (valid && fifo_valid && !fifo_ready)))
                faults <= faults + 1;
            if (fifo_valid && fifo_ready) samples <= samples + 1;
        end
    end
endmodule

module radio_tx_samples #(
    parameter RATE_NUMERATOR = 2,
    parameter RATE_DENOMINATOR = 25,
    parameter PACKETIZED = 1
)(
    input wire clk, rst_n,
    input wire [31:0] control,
    output reg [31:0] status,
    output wire filter_reset_n,
    output wire capture_enable,
    input wire [31:0] fifo_data, fifo_count, converter_faults, producer_faults,
    input wire fifo_valid,
    output wire fifo_ready,
    output reg [31:0] fir_data,
    output reg fir_valid,
    input wire fir_ready
);
    localparam PHASE_BITS = RATE_DENOMINATOR > 1 ? $clog2(RATE_DENOMINATOR) : 1;
    reg [PHASE_BITS-1:0] phase;
    wire [PHASE_BITS:0] next_phase = {1'b0,phase} + RATE_NUMERATOR;
    reg [15:0] remaining;
    reg trigger;
    reg [31:0] faults, samples;
    wire tick = phase < RATE_NUMERATOR;
    wire active = control[0] && (!PACKETIZED || remaining != 0);
    wire requested = PACKETIZED && trigger != control[2];
    // Consecutive symbols may retrigger on the clock of the previous last sample.
    wire free = remaining == 0 || (remaining == 1 && tick);
    wire available = !fir_valid || fir_ready;
    assign filter_reset_n = rst_n && control[1];
    assign capture_enable = filter_reset_n && control[0];
    // Idle zero samples flush the unstallable FIR and keep converter cadence.
    assign fifo_ready = filter_reset_n && tick && available && active;
    // Registered: the fault sum gates the timed command that enables this path.
    always @(posedge clk)
        status <= control[5:4] == 0 ? faults + converter_faults + producer_faults :
                  control[5:4] == 1 ? {16'b0,remaining} :
                  control[5:4] == 2 ? samples : fifo_count;
    always @(posedge clk) begin
        if (!filter_reset_n) begin
            phase <= 0; remaining <= 0; trigger <= control[2];
            faults <= 0; samples <= 0; fir_valid <= 0; fir_data <= 0;
        end else begin
            if (available) begin
                fir_valid <= tick;
                if (tick) fir_data <= active && fifo_valid ? fifo_data : 32'b0;
            end
            phase <= next_phase >= RATE_DENOMINATOR ? next_phase - RATE_DENOMINATOR : next_phase;
            trigger <= control[2];
            if (!control[0]) remaining <= 0;
            else if (requested && free) remaining <= control[31:16];
            else if (PACKETIZED && active && tick) remaining <= remaining - 1;
            if ((tick && (!available || (active && !fifo_valid))) ||
                (requested && !free)) faults <= faults + 1;
            if (fifo_ready && fifo_valid) samples <= samples + 1;
        end
    end
endmodule

module radio_dac #(
    parameter CLOCKS_SHARED = 0,
    parameter START_SAMPLES = 64
)(
    input wire clk, rst_n, control_clk,
    input wire [1:0] control,
    output wire [31:0] faults,
    input wire [31:0] fifo_data, fifo_count,
    input wire fifo_valid,
    output wire fifo_ready,
    output reg [31:0] dac_data,
    output wire dac_valid,
    input wire dac_ready
);
    wire [1:0] mode;
    reg [31:0] errors;
    reg started;
    radio_converter_status #(.CLOCKS_SHARED(CLOCKS_SHARED)) status_cdc (
        control_clk, clk, control, errors, mode, faults);
    // !HEURISTIC!: Prefill absorbs measured FIR burst/CDC phase variation.
    // Each radio plan must pass the vendor transport test without underflow.
    assign fifo_ready = started && rst_n && mode[1] && dac_ready;
    assign dac_valid = 1'b1;
    always @(posedge clk) begin
        if (!rst_n || !mode[1]) begin started <= 0; errors <= 0; dac_data <= 0; end
        else begin
            if (dac_ready) dac_data <= mode[0] && started && fifo_valid ? fifo_data : 32'b0;
            if (fifo_count >= START_SAMPLES) started <= 1;
            if (mode[0] && started && (!fifo_valid || !dac_ready)) errors <= errors + 1;
        end
    end
endmodule

module radio_adc #(
    parameter CLOCKS_SHARED = 0
)(
    input wire clk, rst_n, control_clk,
    input wire [1:0] control,
    output wire [31:0] faults,
    input wire [15:0] adc_i, adc_q,
    input wire adc_valid_i, adc_valid_q,
    output wire adc_ready_i, adc_ready_q,
    output wire [31:0] fifo_data,
    output wire fifo_valid,
    input wire fifo_ready,
    output wire filter_reset_n
);
    wire [1:0] mode;
    wire [31:0] errors;
    radio_converter_status #(.CLOCKS_SHARED(CLOCKS_SHARED)) status_cdc (
        control_clk, clk, control, errors, mode, faults);
    assign adc_ready_i = 1'b1;
    assign adc_ready_q = 1'b1;
    assign filter_reset_n = rst_n && mode[1];
    radio_capture capture(clk, filter_reset_n, mode[0], {adc_q,adc_i},
        adc_valid_i && adc_valid_q, adc_valid_i != adc_valid_q,
        fifo_data, fifo_valid, fifo_ready, errors, );
endmodule

module radio_rx_samples #(
    parameter PACKETIZED = 0
)(
    input wire clk, rst_n,
    input wire [31:0] control, converter_faults,
    output reg [31:0] status,
    output wire filter_reset_n,
    input wire [31:0] fir_data,
    input wire fir_valid,
    output wire [31:0] fifo_data,
    output wire fifo_valid,
    input wire fifo_ready
);
    wire [31:0] faults, samples;
    reg [15:0] remaining;
    reg trigger;
    wire requested = PACKETIZED && trigger != control[2];
    wire active = control[0] && (!PACKETIZED || remaining != 0);
    wire free = remaining == 0 || (remaining == 1 && fir_valid);
    assign filter_reset_n = rst_n && control[1];
    // Registered for the same fault gate as the transmit adapter.
    always @(posedge clk)
        status <= control[5:4] == 0 ? faults + converter_faults :
                  PACKETIZED && control[5:4] == 1 ? {16'b0,remaining} : samples;
    // A finite acquisition owns exactly the next quota of valid FIR samples.
    // The converter/FIR keep running between acquisitions; only capture stops.
    always @(posedge clk) begin
        if (!filter_reset_n) begin remaining <= 0; trigger <= control[2]; end
        else begin
            trigger <= control[2];
            if (!control[0]) remaining <= 0;
            else if (requested && free) remaining <= control[31:16];
            else if (PACKETIZED && active && fir_valid) remaining <= remaining - 1;
        end
    end
    radio_capture capture(clk, filter_reset_n, active, fir_data, fir_valid,
        requested && !free, fifo_data, fifo_valid, fifo_ready, faults, samples);
endmodule
