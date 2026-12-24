// SPDX-License-Identifier: CERN-OHL-S-2.0
// Copyright (c) 2026 SWiFi Contributors @ UCSD
`timescale 1ns/1ps

// Fronthaul frame stage: one Ethernet frame per AXI-Stream packet, both
// directions, on the kernel clock. Application-neutral -- it knows destination
// MAC, VLAN tag and frame boundaries, and nothing above them.
//
// The CMAC receive stream has no TREADY and carries no FCS: the core checks the
// FCS, strips it, and raises TUSER with TLAST on a frame that failed. Because
// nothing can stall the core, a frame is admitted only when the frame FIFO's
// free words cover a maximum-size frame and a descriptor slot is free. Each
// word's credit returns when it is forwarded or discarded; the descriptor's
// when the frame's final word is. Every admitted frame leaves one descriptor
// carrying its length, verdict and optional timestamp, written after its last
// beat, so the kernel side reads it before forwarding the first beat and never
// publishes a partial or corrupted frame. The FIFO stores plain 512-bit words:
// TKEEP and TLAST leave derived from the descriptor's length, which holds for
// the frames this stage takes (full beats, the last beat's bytes contiguous
// from byte 0). A refused frame writes nothing and is counted where it is refused.
//
// Received frames per second are bounded by one idle clock per frame, that is
// KERNEL_HZ/(beats+1); at 245.76 MHz that is far above this fronthaul's 60k and
// below a sustained minimum-size flood, which is not fronthaul traffic.
//
// Registers: the receive path's output registers are the frame FIFO's first-word
// fall-through register and the derived TKEEP/TLAST. The transmit path is combinational by construction --
// it gates and counts a stream that the clock-crossing FIFO behind it buffers.
module radio_eth_frame #(
    parameter integer FRAME_BEATS = 144,    // largest frame admitted, 64-byte words
    parameter integer DEPTH = 512,          // frame FIFO words
    parameter integer RECORDS = 16,         // descriptor FIFO depth, one per held frame
    parameter integer TIMESTAMP_WIDTH = 0,
    parameter integer LENGTH_ENABLE = 0
)(
    (* X_INTERFACE_INFO = "xilinx.com:signal:clock:1.0 rx_clk CLK" *)
    (* X_INTERFACE_PARAMETER = "ASSOCIATED_BUSIF s_rx, ASSOCIATED_RESET rx_rst" *)
    input wire rx_clk,
    (* X_INTERFACE_INFO = "xilinx.com:signal:reset:1.0 rx_rst RST" *)
    (* X_INTERFACE_PARAMETER = "POLARITY ACTIVE_HIGH" *)
    input wire rx_rst,
    input wire [511:0] s_rx_tdata,
    input wire [63:0] s_rx_tkeep,
    input wire s_rx_tvalid, s_rx_tlast, s_rx_tuser,
    input wire [(TIMESTAMP_WIDTH > 0 ? TIMESTAMP_WIDTH : 1)-1:0] s_rx_timestamp,

    input wire s_rx_timestamp_valid,

    (* X_INTERFACE_INFO = "xilinx.com:signal:clock:1.0 clk CLK" *)
    (* X_INTERFACE_PARAMETER = "ASSOCIATED_BUSIF m_fronthaul:s_fronthaul:m_tx, ASSOCIATED_RESET rst_n" *)
    input wire clk,
    (* X_INTERFACE_INFO = "xilinx.com:signal:reset:1.0 rst_n RST" *)
    (* X_INTERFACE_PARAMETER = "POLARITY ACTIVE_LOW" *)
    input wire rst_n,
    output wire [511:0] m_fronthaul_tdata,
    output wire [63:0] m_fronthaul_tkeep,
    output wire m_fronthaul_tvalid, m_fronthaul_tlast,
    output wire [(TIMESTAMP_WIDTH > 0 ? TIMESTAMP_WIDTH : 1)-1:0] m_fronthaul_timestamp,
    output wire m_fronthaul_timestamp_valid,
    output wire [15:0] m_fronthaul_length,
    input wire m_fronthaul_tready,
    input wire [511:0] s_fronthaul_tdata,
    input wire [63:0] s_fronthaul_tkeep,
    input wire s_fronthaul_tvalid, s_fronthaul_tlast,
    output wire s_fronthaul_tready,
    output wire [511:0] m_tx_tdata,
    output wire [63:0] m_tx_tkeep,
    output wire m_tx_tvalid, m_tx_tlast,
    input wire m_tx_tready,

    input wire link_up,                     // bring-up master, its own clock
    input wire [31:0] filter_low, filter_high,
    output wire [31:0] rx_frames, rx_drops, tx_frames,
    output wire link_status
);
    localparam integer WIDTH = 512;         // plain payload words
    // XPM async FIFOs take a power-of-two depth of at least sixteen and go full
    // one word short of it. Not parameters: a block design freezes a derived
    // parameter default at the module's own defaults.
    localparam integer CAPACITY = DEPTH - 1, FRAMES = RECORDS - 1;
    localparam integer WORD_BITS = $clog2(DEPTH) + 1, FRAME_BITS = $clog2(RECORDS) + 1;
    initial begin
        if (FRAME_BEATS > CAPACITY) $fatal(1, "The frame FIFO holds no whole frame");
        if (64 * FRAME_BEATS > 16'hffff) $fatal(1, "The frame length exceeds its 16-bit descriptor field");
        if (RECORDS < 16 || RECORDS != 1 << $clog2(RECORDS)) $fatal(1, "XPM needs a power-of-two depth of at least 16");
    end
    localparam integer VERDICT_WIDTH = 1 + (TIMESTAMP_WIDTH > 0 ? TIMESTAMP_WIDTH + 1 : 0);
    localparam integer DESCRIPTOR_WIDTH = VERDICT_WIDTH + 16;

    // Frame byte `index` of a stored beat: byte 0 is the first on the wire.
    function [7:0] octet(input [WIDTH-1:0] beat_word, input integer index);
        octet = beat_word[8*index +: 8];
    endfunction

    // ---- receive, CMAC clock: admit, write, describe --------------------
    wire kernel_reset_rx, wr_busy, data_full, descriptor_full;
    xpm_cdc_sync_rst #(.DEST_SYNC_FF(2), .INIT(1), .INIT_SYNC_FF(1), .SIM_ASSERT_CHK(0))
        reset_cdc (.src_rst(!rst_n), .dest_clk(rx_clk), .dest_rst(kernel_reset_rx));
    wire rx_reset = rx_rst | kernel_reset_rx;

    reg active, writing;
    localparam integer BEAT_BITS = FRAME_BEATS > 0 ? $clog2(FRAME_BEATS + 1) : 1;
    reg [BEAT_BITS-1:0] beat;
    wire [BEAT_BITS-1:0] next_beat = beat + 1'b1;
    reg [31:0] refused;
    wire start = s_rx_tvalid && !active;
    reg admission_room, read_epoch_ready;
    wire read_epoch_ready_rx;
    wire room = admission_room && !rx_reset;
    wire accept = start && room;
    wire take = start ? room : writing;
    // A frame longer than the admitted maximum is cut here and described as
    // damaged, so every frame the FIFO holds ends within its admitted words.
    wire cut = take && (beat == FRAME_BEATS - 1) && !s_rx_tlast;
    wire write = s_rx_tvalid && take;
    wire close = write && (s_rx_tlast || cut);
    // Invariant: a frame is admitted only while the free words cover FRAME_BEATS
    // and it writes at most FRAME_BEATS words, so an admitted frame always fits;
    // frames held never exceed the FRAMES the descriptor FIFO holds.
    // Counts are cyclic. The registered look-ahead includes this edge's write
    // and admission, so even a one-beat next frame cannot spend the last credit
    // twice. No downstream-ready combinational path reaches the receive-clock
    // admission decision.
    reg [WORD_BITS-1:0] written, popped;
    reg [FRAME_BITS-1:0] admitted, retired;
    wire [WORD_BITS-1:0] popped_rx;
    wire [FRAME_BITS-1:0] retired_rx;
    // Compare registered occupancy against pre-decremented thresholds so write/accept
    // (derived from s_rx_tvalid) select in one final LUT instead of entering the CARRY8 chain.
    wire [WORD_BITS-1:0] words_used = written - popped_rx;
    wire [FRAME_BITS-1:0] frames_used = admitted - retired_rx;
    wire words_room = write ? (words_used < CAPACITY - FRAME_BEATS) : (words_used <= CAPACITY - FRAME_BEATS);
    wire frames_room = accept ? (frames_used < FRAMES - 1) : (frames_used < FRAMES);
`ifndef SYNTHESIS
    wire [WORD_BITS-1:0] words_after = written + write - popped_rx;
    wire [FRAME_BITS-1:0] frames_after = admitted + accept - retired_rx;
`endif
    always @(posedge rx_clk) begin
        if (rx_reset) begin written <= 0; admitted <= 0; admission_room <= 0; end
        else begin
            written <= written + write;
            admitted <= admitted + accept;
            admission_room <= !wr_busy && read_epoch_ready_rx && words_room && frames_room;
        end
    end
    // A FIFO reset flushes the entire credit epoch, on both clocks. Admission
    // waits for the read side to leave that reset, as well as FIFO wr_rst_busy.
    wire reset_read, pop, closing;
    always @(posedge clk) begin
        if (reset_read) begin popped <= 0; retired <= 0; read_epoch_ready <= 0; end
        else begin
            read_epoch_ready <= 1;
            popped <= popped + pop;
            retired <= retired + closing;
        end
    end
    xpm_cdc_gray #(.DEST_SYNC_FF(2), .INIT_SYNC_FF(1), .REG_OUTPUT(1), .WIDTH(WORD_BITS))
        word_return (.src_clk(clk), .src_in_bin(popped), .dest_clk(rx_clk), .dest_out_bin(popped_rx));
    xpm_cdc_gray #(.DEST_SYNC_FF(2), .INIT_SYNC_FF(1), .REG_OUTPUT(1), .WIDTH(FRAME_BITS))
        credit_return (.src_clk(clk), .src_in_bin(retired), .dest_clk(rx_clk), .dest_out_bin(retired_rx));
    xpm_cdc_single #(.DEST_SYNC_FF(2), .INIT_SYNC_FF(1), .SRC_INPUT_REG(0))
        credit_epoch (.src_clk(clk), .src_in(read_epoch_ready), .dest_clk(rx_clk), .dest_out(read_epoch_ready_rx));
    always @(posedge rx_clk) begin
        if (rx_reset) begin
            active <= 1'b0; writing <= 1'b0; beat <= 0;
        end else if (s_rx_tvalid) begin
            active <= !s_rx_tlast;
            writing <= take && !s_rx_tlast && !cut;
            beat <= (take && !s_rx_tlast && !cut) ? next_beat : 0;
        end
        // Every count is monotonic between fabric resets. A link that drops and
        // retrains must not rewrite one, both because the diagnostic is worth
        // more that way and because this one crosses clocks as a gray code,
        // which only a step of one is defined for.
        if (kernel_reset_rx) refused <= 32'd0;
        else if (s_rx_tvalid && start && !room) refused <= refused + 32'd1;
    end

    // ---- receive, kernel clock: verdict, filter, publish ----------------
    wire [WIDTH-1:0] frame_out;
    wire frame_empty, descriptor_empty, rd_busy, desc_rd_busy;
    wire [DESCRIPTOR_WIDTH-1:0] descriptor_in, descriptor_out;
    wire descriptor_ok = descriptor_out[0];
    assign reset_read = !rst_n || rd_busy || desc_rd_busy;
    wire [47:0] destination = {octet(frame_out, 0), octet(frame_out, 1), octet(frame_out, 2),
                               octet(frame_out, 3), octet(frame_out, 4), octet(frame_out, 5)};
    wire [15:0] protocol = {octet(frame_out, 12), octet(frame_out, 13)};
    wire [15:0] control_tag = {octet(frame_out, 14), octet(frame_out, 15)};
    wire [47:0] accepted_mac = {filter_high[15:0], filter_low};
    wire mac_ok = !filter_high[28] || destination == accepted_mac || &destination;
    wire vlan_ok = !filter_high[29] ||
                   (protocol == 16'h8100 && control_tag[11:0] == filter_high[27:16]);

    localparam IDLE = 2'd0, FORWARD = 2'd1, DISCARD = 2'd2;
    reg [1:0] state;
    reg [31:0] delivered, discarded;
    wire open_frame = state == IDLE && !descriptor_empty && !frame_empty;
    assign pop = (state == FORWARD && m_fronthaul_tready && !frame_empty) ||
                 (state == DISCARD && !frame_empty);
    assign closing = pop && m_fronthaul_tlast;
    generate if (TIMESTAMP_WIDTH > 0) begin : timestamp
        reg [TIMESTAMP_WIDTH-1:0] value;
        reg valid;
        assign descriptor_in[VERDICT_WIDTH-1:0] = {s_rx_timestamp_valid, s_rx_timestamp, s_rx_tlast && !s_rx_tuser};
        assign m_fronthaul_timestamp = value;
        assign m_fronthaul_timestamp_valid = m_fronthaul_tvalid && valid;
        always @(posedge clk) begin
            if (reset_read) begin value <= 0; valid <= 0; end
            else if (open_frame) begin
                value <= descriptor_out[1 +: TIMESTAMP_WIDTH];
                valid <= descriptor_out[VERDICT_WIDTH-1];
            end
        end
    end else begin
        assign descriptor_in[VERDICT_WIDTH-1:0] = s_rx_tlast && !s_rx_tuser;
        assign m_fronthaul_timestamp = 0;
        assign m_fronthaul_timestamp_valid = 0;
    end endgenerate
    // All preceding words are full. In a contiguous low-byte mask, length
    // bit k is set when the end falls in the upper half of a 2^(k+1) group.
    wire [5:0] tail_bytes;
    for (genvar k=0; k<6; k=k+1) begin: tail_length
        localparam integer GROUP = 2 << k;
        wire [64/GROUP-1:0] upper_half;
        for (genvar g=0; g<64/GROUP; g=g+1) begin: group_end
            assign upper_half[g] = s_rx_tkeep[g*GROUP + GROUP/2 - 1] &&
                                  !s_rx_tkeep[(g+1)*GROUP - 1];
        end
        assign tail_bytes[k] = |upper_half;
    end
    wire [9:0] whole_words = s_rx_tkeep[63] ? next_beat : beat;
    wire [15:0] count = {whole_words, tail_bytes};
    // TKEEP/TLAST of the head word, registered from the bytes the open frame
    // has left: its descriptor's length at opening, 64 fewer per word popped.
    reg [15:0] remaining, length_value;
    reg [63:0] keep;
    reg final_word;
    wire [15:0] length = descriptor_out[VERDICT_WIDTH +: 16];
    wire [15:0] left = open_frame ? length : remaining - 16'd64;
    assign descriptor_in[VERDICT_WIDTH +: 16] = count;
    always @(posedge clk) begin
        if (reset_read) begin remaining <= 0; keep <= 0; final_word <= 0; length_value <= 0; end
        else if (open_frame || pop) begin
            remaining <= left;
            keep <= left >= 16'd64 ? ~64'd0 : ~(~64'd0 << left[5:0]);
            final_word <= left <= 16'd64;
            if (open_frame) length_value <= length;
        end
    end
    assign m_fronthaul_length = LENGTH_ENABLE ? length_value : 16'd0;
    assign m_fronthaul_tvalid = state == FORWARD && !frame_empty;
    assign {m_fronthaul_tlast, m_fronthaul_tkeep, m_fronthaul_tdata} = {final_word, keep, frame_out};
    always @(posedge clk) begin
        if (reset_read) state <= IDLE;
        else if (state == IDLE) begin
            if (open_frame) state <= (descriptor_ok && mac_ok && vlan_ok) ? FORWARD : DISCARD;
        end else if (closing) state <= IDLE;
        if (!rst_n) begin
            delivered <= 32'd0; discarded <= 32'd0;
        end else if (closing) begin
            if (state == FORWARD) delivered <= delivered + 32'd1;
            else discarded <= discarded + 32'd1;
        end
    end

    wire [31:0] refused_read;
    // The simulation check holds the count to the step of one a gray crossing
    // is defined for; the destination is allowed to skip values, so the
    // lossless check, which forbids that, stays off.
    xpm_cdc_gray #(.DEST_SYNC_FF(2), .INIT_SYNC_FF(1), .REG_OUTPUT(1),
                   .SIM_ASSERT_CHK(1), .SIM_LOSSLESS_GRAY_CHK(0), .WIDTH(32))
        refused_cdc (.src_clk(rx_clk), .src_in_bin(refused),
                     .dest_clk(clk), .dest_out_bin(refused_read));
    assign rx_frames = delivered;
    assign rx_drops = refused_read + discarded;

    xpm_fifo_async #(.CDC_SYNC_STAGES(2), .DOUT_RESET_VALUE("0"), .ECC_MODE("no_ecc"),
                     .FIFO_MEMORY_TYPE("block"), .FIFO_READ_LATENCY(0),
                     .FIFO_WRITE_DEPTH(DEPTH), .FULL_RESET_VALUE(0),
                     .RD_DATA_COUNT_WIDTH(1),
                     .READ_DATA_WIDTH(WIDTH), .READ_MODE("fwft"), .RELATED_CLOCKS(0),
                     .SIM_ASSERT_CHK(1), .USE_ADV_FEATURES("0000"), .WAKEUP_TIME(0),
                     .WRITE_DATA_WIDTH(WIDTH), .WR_DATA_COUNT_WIDTH(1))
        frames (.din(s_rx_tdata), .wr_en(write),
                .wr_clk(rx_clk), .rst(rx_reset), .prog_full(),
                .wr_rst_busy(wr_busy), .dout(frame_out), .rd_en(pop), .rd_clk(clk),
                .empty(frame_empty), .rd_rst_busy(rd_busy),
                .almost_empty(), .almost_full(), .data_valid(), .dbiterr(), .full(data_full),
                .injectdbiterr(1'b0), .injectsbiterr(1'b0), .overflow(), .prog_empty(),
                .rd_data_count(), .sbiterr(), .sleep(1'b0), .underflow(), .wr_ack(),
                .wr_data_count());
    xpm_fifo_async #(.CDC_SYNC_STAGES(2), .DOUT_RESET_VALUE("0"), .ECC_MODE("no_ecc"),
                     .FIFO_MEMORY_TYPE("distributed"), .FIFO_READ_LATENCY(0),
                     .FIFO_WRITE_DEPTH(RECORDS), .FULL_RESET_VALUE(0),
                     .RD_DATA_COUNT_WIDTH(1),
                     .READ_DATA_WIDTH(DESCRIPTOR_WIDTH), .READ_MODE("fwft"), .RELATED_CLOCKS(0),
                     .SIM_ASSERT_CHK(1), .USE_ADV_FEATURES("0000"), .WAKEUP_TIME(0),
                     .WRITE_DATA_WIDTH(DESCRIPTOR_WIDTH), .WR_DATA_COUNT_WIDTH(1))
        descriptors (.din(descriptor_in), .wr_en(close), .wr_clk(rx_clk),
                     .rst(rx_reset), .prog_full(), .dout(descriptor_out),
                     .rd_en(open_frame), .rd_clk(clk), .empty(descriptor_empty),
                     .rd_rst_busy(desc_rd_busy), .almost_empty(), .almost_full(),
                     .data_valid(), .dbiterr(), .full(descriptor_full), .injectdbiterr(1'b0),
                     .injectsbiterr(1'b0), .overflow(), .prog_empty(), .rd_data_count(),
                     .sbiterr(), .sleep(1'b0), .underflow(), .wr_ack(), .wr_data_count(),
                     .wr_rst_busy());

    // XPM's optional unconditional increment checker cannot express an epoch
    // reset. Check the actual reset-aware credit contract instead, without
    // disabling any FIFO assertions or adding a second admission predicate.
`ifndef SYNTHESIS
    reg [FRAME_BITS-1:0] previous_retired;
    reg [WORD_BITS-1:0] previous_popped;
    reg previous_epoch = 0;
    always @(posedge clk) begin
        if (!reset_read && previous_epoch)
            if (!(retired == previous_retired || retired == previous_retired + 1'b1) ||
                !(popped == previous_popped || popped == previous_popped + 1'b1))
                $fatal(1, "Credit return changed by more than one within its epoch");
        previous_epoch <= !reset_read;
        previous_retired <= retired;
        previous_popped <= popped;
    end
    always @(posedge rx_clk) if (!rx_reset && !wr_busy && read_epoch_ready_rx) begin
        if (words_after > CAPACITY || frames_after > FRAMES) $fatal(1, "Frame credit overflow");
        if (write && data_full) $fatal(1, "Word reservation failed");
        if (close && descriptor_full) $fatal(1, "Descriptor reservation failed");
        if (write && (s_rx_tlast ? (s_rx_tkeep & (s_rx_tkeep + 64'd1)) != 0 || (!s_rx_tkeep && !start) : !(&s_rx_tkeep)))
            $fatal(1, "TKEEP is not derivable from the frame length");
    end
`endif

    // ---- transmit: gate on the link, count what leaves ------------------
    // A frame offered while the link is down is consumed and dropped, so a link
    // that never comes up cannot block the producer inside a frame.
    reg sending, gated;
    reg [31:0] sent;
    wire pass = sending ? gated : link_status;
    assign m_tx_tvalid = s_fronthaul_tvalid && pass;
    assign s_fronthaul_tready = pass ? m_tx_tready : 1'b1;
    assign {m_tx_tdata, m_tx_tkeep, m_tx_tlast} =
        {s_fronthaul_tdata, s_fronthaul_tkeep, s_fronthaul_tlast};
    always @(posedge clk) begin
        if (!rst_n) begin
            sending <= 1'b0; gated <= 1'b0; sent <= 32'd0;
        end else if (s_fronthaul_tvalid && s_fronthaul_tready) begin
            sending <= !s_fronthaul_tlast;
            gated <= pass;
            if (s_fronthaul_tlast && pass) sent <= sent + 32'd1;
        end
    end
    assign tx_frames = sent;

    xpm_cdc_single #(.DEST_SYNC_FF(2), .INIT_SYNC_FF(1), .SIM_ASSERT_CHK(0), .SRC_INPUT_REG(1))
        link_cdc (.src_clk(rx_clk), .src_in(link_up), .dest_clk(clk), .dest_out(link_status));
endmodule
