from migen import *
from migen.genlib.record import Record, layout_len
from misoc.interconnect.csr import *
from misoc.interconnect import stream

from artiq.gateware.rtio import dma
from artiq.gateware.rtio.cri import commands as cri_commands
from artiq.coredevice.comm_analyzer import MessageType, ExceptionType


__all__ = ["Analyzer", "AnalyzerTelemetry"]


input_output_layout = [
    ("message_type", 2),
    ("channel", 30),
    ("timestamp", 64),
    ("rtio_counter", 64),
    ("address_padding", 32),
    ("data", 64)
]

exception_layout = [
    ("message_type", 2),
    ("channel", 30),
    ("padding0", 64),
    ("rtio_counter", 64),
    ("exception_type", 8),
    ("padding1", 88)
]

stopped_layout = [
    ("message_type", 2),
    ("padding0", 94),
    ("rtio_counter", 64),
    ("padding1", 96)
]

message_len = 256

assert layout_len(input_output_layout) == message_len
assert layout_len(exception_layout) == message_len
assert layout_len(stopped_layout) == message_len


# Versioned metadata in the otherwise unused output-address bits.
# Keep the 8-bit physical address and 24-bit CRI channel intact.
TRACE_MAGIC = 0b101101
TRACE_DIAGNOSTIC = 0x70
TRACE_RESET_SNAPSHOT = 0x71
TRACE_LIFECYCLE = 0x72
TRACE_ACCEPTED = 1
TRACE_SEQUENCE = 2
TRACE_UNDERFLOW = 3
TRACE_QUASHED = 4
TRACE_FIFO_REJECTED = 5
TRACE_RESET = 6


class AnalyzerTelemetry(Module):
    """Read-only standalone Kasli trace interface, in the CRI clock domain."""
    def __init__(self, sed, reset, initiator):
        lane = sed.lane_dist
        self.metadata = Signal(24)
        self.reset = reset
        self.collision = sed.collision
        self.collision_channel = sed.collision_channel
        self.busy = sed.busy
        self.busy_channel = sed.busy_channel
        self.reset_generation = Signal(32)
        # Sample before the synchronous rio reset clears the FIFO levels.
        # This crate has eight lanes. Zero pad smaller simulation instances.
        assert len(sed.fifos.trace_levels) <= 8
        self.fifo_levels = Signal(64)
        self.comb += self.fifo_levels.eq(Cat(*[
            Cat(level, Constant(0, 8 - len(level))) if len(level) < 8 else level
            for level in sed.fifos.trace_levels
        ]))
        selected_lane = Signal(5)
        level = Signal(8)
        outcome = Signal(3)
        source = Signal()
        # The current SED supports up to 32 lanes, occupancy up to depth+1.
        assert len(sed.fifos.trace_levels) <= 32
        assert max(len(x) for x in sed.fifos.trace_levels) <= 8
        self.comb += [
            selected_lane.eq(lane.trace_lane),
            level.eq(Array(sed.fifos.trace_levels)[lane.trace_lane]),
            source.eq(initiator != 0),
            outcome.eq(0),
            If(reset, outcome.eq(TRACE_RESET)
            ).Elif(lane.trace_quash, outcome.eq(TRACE_QUASHED)
            ).Elif(lane.trace_underflow, outcome.eq(TRACE_UNDERFLOW)
            ).Elif(lane.trace_sequence_error, outcome.eq(TRACE_SEQUENCE)
            ).Elif(lane.trace_write,
                If(lane.trace_writable, outcome.eq(TRACE_ACCEPTED)
                ).Else(outcome.eq(TRACE_FIFO_REJECTED))
            ),
            self.metadata.eq(Cat(selected_lane, outcome, source,
                lane.trace_spread, level, Constant(TRACE_MAGIC, 6)))
        ]
        self.sync += If(reset, self.reset_generation.eq(self.reset_generation + 1))


class MessageEncoder(Module, AutoCSR):
    def __init__(self, tsc, cri, enable, telemetry=None, trace_enable=None):
        self.source = stream.Endpoint([("data", message_len)])

        # Diagnostic injection is independent of the CRI and SED. The
        # runtime serializes requests; acknowledgment reports FIFO admission,
        # never waits on or applies backpressure to the experiment.
        self.marker_kind = Signal(8)
        self.marker_context = Signal(64)
        self.marker_request = Signal()
        self.marker_result = Signal(2)
        self.marker_sequence = Signal(32)
        self.marker_completed = Signal(32)
        marker_outgoing = Signal()
        marker = Record(exception_layout)
        self.comb += [
            marker.message_type.eq(MessageType.exception.value),
            marker.channel.eq(0),
            marker.rtio_counter.eq(tsc.full_ts_cri),
            marker.exception_type.eq(TRACE_LIFECYCLE),
            marker.padding0.eq(self.marker_context),
            marker.padding1.eq(Cat(self.marker_kind, self.marker_sequence + 1)),
        ]

        self.overflow = CSRStatus()
        self.overflow_reset = CSR()

        if trace_enable is None:
            trace_enable = Constant(0, 1)

        # # #

        read_wait_event = cri.i_status[2]
        read_wait_event_r = Signal()
        read_done = Signal()
        read_overflow = Signal()
        self.sync += read_wait_event_r.eq(read_wait_event)
        self.comb += \
            If(read_wait_event_r & ~read_wait_event,
                If(~cri.i_status[0], read_done.eq(1)),
                If(cri.i_status[1], read_overflow.eq(1))
            )

        read_start = Signal(64)
        if telemetry is not None:
            self.sync += If(cri.cmd == cri_commands["read"],
                            read_start.eq(tsc.full_ts_cri))

        input_output_stb = Signal()
        input_output = Record(input_output_layout)
        self.comb += [
            input_output.channel.eq(cri.chan_sel),
            input_output.address_padding.eq(cri.o_address),
            input_output.rtio_counter.eq(tsc.full_ts_cri),
            If(cri.cmd == cri_commands["write"],
                input_output.message_type.eq(MessageType.output.value),
                input_output.timestamp.eq(cri.o_timestamp),
                input_output.data.eq(cri.o_data)
            ).Else(
                input_output.message_type.eq(MessageType.input.value),
                input_output.timestamp.eq(cri.i_timestamp),
                input_output.data.eq(cri.i_data)
            ),
            input_output_stb.eq((cri.cmd == cri_commands["write"]) | read_done)
        ]

        if telemetry is not None:
            self.comb += If(trace_enable,
                If(cri.cmd == cri_commands["write"],
                    input_output.address_padding.eq(Cat(cri.o_address, telemetry.metadata))
                ).Else(
                    # Input data is 32 bits. In extended records the remaining
                    # 64 bits preserve the exact CRI read request counter.
                    input_output.address_padding.eq(read_start[:32]),
                    input_output.data.eq(Cat(cri.i_data, read_start[32:]))
                )
            )

        exception_stb = Signal()
        exception = Record(exception_layout)
        self.comb += [
            exception.message_type.eq(MessageType.exception.value),
            exception.channel.eq(cri.chan_sel),
            exception.rtio_counter.eq(tsc.full_ts_cri),
        ]
        just_written = Signal()
        self.sync += just_written.eq(cri.cmd == cri_commands["write"])
        self.comb += [
            If(just_written & cri.o_status[1] & ~trace_enable,
                exception_stb.eq(1),
                exception.exception_type.eq(ExceptionType.o_underflow.value)
            ),
            If(read_overflow,
                exception_stb.eq(1),
                exception.exception_type.eq(ExceptionType.i_overflow.value)
            )
        ]

        # Sparse, combined diagnostic record: detection counter plus flags
        # and independent collision/busy/timeout channel numbers. This
        # captures the hardware's existing error signals, not physical
        # completion of every scheduled event.
        diagnostic = Record(exception_layout)
        diagnostic_stb = Signal()
        if telemetry is not None:
            timeout = Signal()
            flags = Signal(8)
            collision_channel = Signal(16)
            busy_channel = Signal(16)
            timeout_channel = Signal(16)
            self.comb += [
                timeout.eq(read_wait_event_r & ~read_wait_event
                           & cri.i_status[0] & ~cri.i_status[1] & ~cri.i_status[3]),
                flags.eq(Cat(telemetry.reset, telemetry.collision, telemetry.busy, timeout)),
                collision_channel.eq(telemetry.collision_channel),
                busy_channel.eq(telemetry.busy_channel),
                timeout_channel.eq(cri.chan_sel[:16]),
                diagnostic_stb.eq(trace_enable & (flags != 0)),
                diagnostic.message_type.eq(MessageType.exception.value),
                diagnostic.channel.eq(0),
                diagnostic.rtio_counter.eq(tsc.full_ts_cri),
                diagnostic.exception_type.eq(Mux(telemetry.reset,
                    TRACE_RESET_SNAPSHOT, TRACE_DIAGNOSTIC)),
                diagnostic.padding0.eq(Mux(telemetry.reset,
                    telemetry.fifo_levels, Mux(timeout, read_start, 0))),
                diagnostic.padding1.eq(Cat(flags,
                    Mux(telemetry.collision, collision_channel, 0),
                    Mux(telemetry.busy, busy_channel, 0),
                    Mux(timeout, timeout_channel, 0),
                    Mux(telemetry.reset, telemetry.reset_generation + 1, 0)[:32]))
            ]

        stopped = Record(stopped_layout)
        self.comb += [
            stopped.message_type.eq(MessageType.stopped.value),
            stopped.rtio_counter.eq(tsc.full_ts_cri),
        ]

        marker_stb = Signal()
        reset_stb = Signal()
        if telemetry is not None:
            self.comb += [
                marker_stb.eq(trace_enable & self.marker_request),
                reset_stb.eq(trace_enable & telemetry.reset),
            ]
        enable_r = Signal()
        stopping = Signal()
        self.sync += [
            If(self.marker_request,
                self.marker_sequence.eq(self.marker_sequence + 1),
                # If reset wins the arbitration, or capture is off, explicitly reject.
                self.marker_result.eq(Mux(enable & ~stopping & marker_stb & ~reset_stb, 0, 2)),
                If(~(enable & ~stopping & marker_stb & ~reset_stb),
                    self.marker_completed.eq(self.marker_sequence + 1)
                )
            ).Elif(marker_outgoing,
                self.marker_completed.eq(self.marker_sequence),
                self.marker_result.eq(Mux(self.source.ack, 1, 2))
            ),
            marker_outgoing.eq(enable & ~stopping & marker_stb & ~reset_stb),
        ]
        self.sync += [
            enable_r.eq(enable),
            If(~enable & enable_r, stopping.eq(1)),

            If(~stopping,
                If(reset_stb,
                    self.source.data.eq(diagnostic.raw_bits())
                ).Elif(marker_stb,
                    self.source.data.eq(marker.raw_bits())
                ).Elif(trace_enable & input_output_stb,
                    self.source.data.eq(input_output.raw_bits())
                ).Elif(exception_stb,
                    self.source.data.eq(exception.raw_bits())
                ).Elif(input_output_stb,
                    self.source.data.eq(input_output.raw_bits())
                ).Else(
                    self.source.data.eq(diagnostic.raw_bits())
                ),
                self.source.eop.eq(0),
                self.source.stb.eq(enable &
                                  (input_output_stb | exception_stb | diagnostic_stb | marker_stb)),

                If(self.overflow_reset.re, self.overflow.status.eq(0)),
                If(self.source.stb & ~self.source.ack,
                    self.overflow.status.eq(1)
                )
            ).Else(
                self.source.data.eq(stopped.raw_bits()),
                self.source.eop.eq(1),
                self.source.stb.eq(1),
                If(self.source.ack, stopping.eq(0))
            )
        ]


        if telemetry is not None:
            self.trace_generated = Signal(32)
            self.trace_enqueued = Signal(32)
            self.trace_dropped = Signal(32)
            candidates = Signal(3)
            outgoing = Signal()
            accepted = Signal()
            lost = Signal()
            suppressed = Signal(3)
            self.comb += [
                candidates.eq((cri.cmd == cri_commands["write"]) + read_done
                              + exception_stb + diagnostic_stb + marker_stb),
                outgoing.eq(self.source.stb & ~self.source.eop),
                accepted.eq(outgoing & self.source.ack),
                lost.eq(outgoing & ~self.source.ack),
                suppressed.eq(Mux(candidates > 0, candidates - 1, 0))
            ]
            self.sync += If(trace_enable,
                If(enable & ~stopping,
                    self.trace_generated.eq(self.trace_generated + candidates),
                    self.trace_dropped.eq(self.trace_dropped + suppressed + lost),
                    If(suppressed != 0, self.overflow.status.eq(1))
                ).Elif(lost,
                    self.trace_dropped.eq(self.trace_dropped + 1)
                ),
                If(accepted, self.trace_enqueued.eq(self.trace_enqueued + 1))
            )


class DMAWriter(Module, AutoCSR):
    def __init__(self, membus, cpu_dw):
        aw = len(membus.adr)
        dw = len(membus.dat_w)
        messages_per_dw = dw//message_len
        data_alignment = log2_int(dw//8)

        self.reset = CSR()  # only apply when shut down
        # All numbers in bytes
        self.base_address = CSRStorage(aw + data_alignment,
                                       alignment_bits=data_alignment)
        self.last_address = CSRStorage(aw + data_alignment,
                                       alignment_bits=data_alignment)
        self.byte_count = CSRStatus(64)  # only read when shut down

        self.sink = stream.Endpoint(
            [("data", dw),
             ("valid_token_count", bits_for(messages_per_dw))])

        # # #

        self.comb += [
            membus.cyc.eq(self.sink.stb),
            membus.stb.eq(self.sink.stb),
            self.sink.ack.eq(membus.ack),
            membus.we.eq(1),
            membus.dat_w.eq(dma.convert_signal(self.sink.data, cpu_dw//8))
        ]
        if messages_per_dw > 1:
            for i in range(dw//8):
                self.comb += membus.sel[i].eq(
                    self.sink.valid_token_count >= i//(256//8))
        else:
            self.comb += membus.sel.eq(2**(dw//8)-1)

        self.sync += [
            If(self.reset.re,
                membus.adr.eq(self.base_address.storage)),
            If(membus.ack,
                If(membus.adr == self.last_address.storage,
                    membus.adr.eq(self.base_address.storage)
                ).Else(
                    membus.adr.eq(membus.adr + 1)
                ),
            )
        ]

        message_count = Signal(64 - log2_int(message_len//8))
        self.comb += self.byte_count.status.eq(
            message_count << log2_int(message_len//8))
        self.sync += [
            If(self.reset.re, message_count.eq(0)),
            If(membus.ack, message_count.eq(
                message_count + self.sink.valid_token_count))
        ]


class Analyzer(Module, AutoCSR):
    def __init__(self, tsc, cri, membus, fifo_depth=128, cpu_dw=32, telemetry=None):
        # shutdown procedure: set enable to 0, wait until busy=0
        self.enable = CSRStorage()
        self.busy = CSRStatus()

        trace_enable = Signal() if telemetry is not None else None
        self.submodules.message_encoder = MessageEncoder(
            tsc, cri, self.enable.storage, telemetry, trace_enable)
        self.submodules.fifo = stream.SyncFIFO(
            [("data", message_len)], fifo_depth, True)
        self.submodules.converter = stream.Converter(
            message_len, len(membus.dat_w), reverse=True,
            report_valid_token_count=True)
        self.submodules.dma = DMAWriter(membus, cpu_dw)

        if telemetry is not None:
            # Append CSRs AFTER the original encoder and DMA CSRs, preserving
            # every existing address. Latch a coherent snapshot in one cycle.
            self.trace_enable = CSRStorage()
            self.trace_latch = CSR()
            self.trace_committed = CSRStatus(64)
            self.trace_generated = CSRStatus(32)
            self.trace_enqueued = CSRStatus(32)
            self.trace_dropped = CSRStatus(32)
            self.trace_fifo_high_water = CSRStatus(8)
            self.trace_reset_generation = CSRStatus(32)
            self.trace_counter = CSRStatus(64)
            self.trace_marker_kind = CSRStorage(8)
            self.trace_marker_context = CSRStorage(64)
            self.trace_marker = CSR()
            self.trace_marker_result = CSRStatus(2)
            self.trace_marker_sequence = CSRStatus(32)
            self.trace_marker_completed = CSRStatus(32)
            self.comb += [
                self.message_encoder.marker_kind.eq(self.trace_marker_kind.storage),
                self.message_encoder.marker_context.eq(self.trace_marker_context.storage),
                self.message_encoder.marker_request.eq(self.trace_marker.re),
                self.trace_marker_result.status.eq(self.message_encoder.marker_result),
                self.trace_marker_sequence.status.eq(self.message_encoder.marker_sequence),
                self.trace_marker_completed.status.eq(self.message_encoder.marker_completed),
            ]
            fifo_level = self.fifo.fifo.level
            high_water = Signal(8)
            self.comb += trace_enable.eq(self.trace_enable.storage)
            self.sync += [
                If(trace_enable & (fifo_level > high_water),
                    high_water.eq(fifo_level)),
                If(self.trace_latch.re,
                    self.trace_committed.status.eq(self.dma.byte_count.status),
                    self.trace_generated.status.eq(self.message_encoder.trace_generated),
                    self.trace_enqueued.status.eq(self.message_encoder.trace_enqueued),
                    self.trace_dropped.status.eq(self.message_encoder.trace_dropped),
                    self.trace_fifo_high_water.status.eq(high_water),
                    self.trace_reset_generation.status.eq(telemetry.reset_generation),
                    self.trace_counter.status.eq(tsc.full_ts_cri)
                )
            ]

        enable_r = Signal()
        self.sync += [
            enable_r.eq(self.enable.storage),
            If(self.enable.storage & ~enable_r,
                self.busy.status.eq(1)),
            If(self.dma.sink.stb & self.dma.sink.ack & self.dma.sink.eop,
                self.busy.status.eq(0))
        ]

        self.comb += [
            self.message_encoder.source.connect(self.fifo.sink),
            self.fifo.source.connect(self.converter.sink),
            self.converter.source.connect(self.dma.sink)
        ]
