import unittest
from types import SimpleNamespace

from migen import *
from artiq.gateware.rtio import cri
from artiq.gateware.rtio.tsc import TSC
from artiq.gateware.rtio.sed.lane_distributor import LaneDistributor
from artiq.gateware.rtio.sed.fifos import FIFOs
from artiq.gateware.rtio.sed.layouts import seqn_width
from artiq.gateware.rtio.analyzer import AnalyzerTelemetry, MessageEncoder
from artiq.coredevice.analyzer_telemetry import decode_record


class DUT(Module):
    def __init__(self, lane_count=4):
        layout = [("channel", 4), ("timestamp", 64), ("address", 8), ("data", 64)]
        self.submodules.tsc = TSC(glbl_fine_ts_width=3)
        self.submodules.lanes = ResetInserter()(LaneDistributor(lane_count, seqn_width(lane_count, 8),
            layout, [0, 2]+[0]*14, 3, quash_channels=[7]))
        self.submodules.fifos = ResetInserter()(FIFOs(lane_count, 8, 2, layout))
        for a,b in zip(self.lanes.output, self.fifos.input):
            self.comb += a.connect(b)
        self.sed = SimpleNamespace(lane_dist=self.lanes, fifos=self.fifos,
                                  collision=Signal(), busy=Signal(),
                                  collision_channel=Signal(16), busy_channel=Signal(16))
        self.reset = Signal()
        self.comb += [self.lanes.reset.eq(self.reset), self.fifos.reset.eq(self.reset)]
        self.initiator = Signal()
        self.trace_enable = Signal(reset=1)
        self.enable = Signal(reset=1)
        self.submodules.trace = AnalyzerTelemetry(self.sed, self.reset, self.initiator)
        self.submodules.encoder = MessageEncoder(self.tsc, self.lanes.cri,
            self.enable, self.trace, self.trace_enable)
        self.ack = Signal(reset=1)
        self.comb += self.encoder.source.ack.eq(self.ack)
        self.sync += self.lanes.minimum_coarse_timestamp.eq(self.tsc.coarse_ts+12)


def run_case(stimulus, lane_count=4):
    dut = DUT(lane_count)
    records = []
    enqueues = []
    counts = {}
    @passive
    def monitor():
        while True:
            if (yield dut.encoder.source.stb) and (yield dut.encoder.source.ack):
                records.append((yield dut.encoder.source.data).to_bytes(32,"big"))
            for n, lane in enumerate(dut.fifos.input):
                if (yield lane.we) and (yield lane.writable):
                    enqueues.append((n,(yield lane.payload.channel),(yield lane.payload.timestamp),
                                     (yield dut.fifos.trace_levels[n])))
            yield
    def gen():
        yield from stimulus(dut)
        for _ in range(8): yield
        counts.update(generated=(yield dut.encoder.trace_generated),
                      enqueued=(yield dut.encoder.trace_enqueued),
                      dropped=(yield dut.encoder.trace_dropped),
                      overflow=(yield dut.encoder.overflow.status),
                      reset_generation=(yield dut.trace.reset_generation))
    run_simulation(dut,[gen(),monitor()])
    return records,enqueues,counts


def send(dut, channel, timestamp, value=0x1122334455667788, address=0x55, dma=0):
    c=dut.lanes.cri
    yield c.chan_sel.eq(channel)
    yield c.o_timestamp.eq(timestamp)
    yield c.o_data.eq(value)
    yield c.o_address.eq(address)
    yield dut.initiator.eq(dma)
    yield
    yield c.cmd.eq(cri.commands["write"])
    yield
    yield c.cmd.eq(cri.commands["nop"])
    yield
    yield


class TestAnalyzerTelemetry(unittest.TestCase):
    def test_actual_fifo_ingress_and_rejection(self):
        def stimulus(d):
            for n in range(5):
                yield from send(d, 0, 10000, value=n, dma=n%2)
            yield from send(d, 7, 10000)
            yield from send(d, 0, 0)
            # compensated channel; real FIFO timestamp advances 16 mu.
            yield from send(d, 1, 10000)
        raw,accepted,counts=run_case(stimulus)
        rows=[decode_record(r,extended=True) for r in raw]
        self.assertEqual(len(rows),8)
        self.assertEqual([r["outcome"] for r in rows],
                         ["accepted"]*4+["sequence_error","quashed","underflow","accepted"])
        actual=[(r["lane"],r["channel"],r["timestamp"]+(16 if r["channel"]==1 else 0),r["fifo_level"])
                for r in rows if r["outcome"]=="accepted"]
        self.assertEqual(actual,accepted)
        self.assertEqual([r["initiator"] for r in rows[:5]],["cpu","dma","cpu","dma","cpu"])
        self.assertTrue(all(r["address"]==0x55 for r in rows))
        self.assertEqual(counts["generated"],8)
        self.assertEqual(counts["enqueued"],8)
        self.assertEqual(counts["dropped"],0)
        self.assertEqual(counts["overflow"],0)

    def test_spread_and_fifo_full(self):
        def stimulus(d):
            yield d.lanes.enable_spread.eq(1)
            for n in range(4):
                yield from send(d,0,10000+8*n)
            yield d.lanes.enable_spread.eq(0)
            for n in range(20):
                yield from send(d,0,11000+8*n)
        raw,accepted,counts=run_case(stimulus)
        rows=[decode_record(r,extended=True) for r in raw]
        self.assertTrue(any(r["forced_spread"] for r in rows))
        self.assertTrue(any(r["outcome"]=="fifo_rejected" for r in rows))
        actual=[(r["lane"],r["channel"],r["timestamp"],r["fifo_level"])
                for r in rows if r["outcome"]=="accepted"]
        self.assertEqual(actual,accepted)
        self.assertGreater(max(r["fifo_level"] for r in rows if r["fifo_level"] is not None),1)
        self.assertEqual(counts["generated"],counts["enqueued"])

    def test_input_wait_timeout_reset_and_combined_error(self):
        def stimulus(d):
            c=d.lanes.cri
            yield c.chan_sel.eq(3)
            yield c.cmd.eq(cri.commands["read"])
            yield c.i_status.eq(4)
            yield
            yield c.cmd.eq(cri.commands["nop"])
            for _ in range(8): yield
            yield c.i_data.eq(0xdeadbeef)
            yield c.i_timestamp.eq(24)
            yield c.i_status.eq(0)
            for _ in range(3): yield
            yield c.chan_sel.eq(4)
            yield c.cmd.eq(cri.commands["read"])
            yield c.i_status.eq(4)
            yield
            yield c.cmd.eq(cri.commands["nop"])
            for _ in range(5): yield
            yield c.i_status.eq(1)
            for _ in range(3): yield
            yield d.reset.eq(1)
            yield d.sed.collision.eq(1)
            yield d.sed.collision_channel.eq(5)
            yield d.sed.busy.eq(1)
            yield d.sed.busy_channel.eq(6)
            yield
            yield d.reset.eq(0)
            yield d.sed.collision.eq(0)
            yield d.sed.busy.eq(0)
            yield
        raw,_,counts=run_case(stimulus)
        rows=[decode_record(r,extended=True) for r in raw]
        self.assertEqual(len(rows),3)
        self.assertEqual(rows[0]["data"],0xdeadbeef)
        self.assertEqual(rows[0]["channel"],3)
        self.assertGreaterEqual(rows[0]["read_wait_mu"],64)
        self.assertEqual(rows[0]["read_wait_mu"],rows[0]["counter"]-rows[0]["read_start"])
        self.assertEqual(rows[1]["timeout_channel"],4)
        self.assertGreater(rows[1]["read_wait_mu"],0)
        self.assertEqual(rows[2]["collision_channel"],5)
        self.assertEqual(rows[2]["busy_channel"],6)
        self.assertTrue(rows[2]["reset"])
        self.assertEqual(counts["reset_generation"],1)
        self.assertEqual(counts["generated"],3)
        self.assertEqual(counts["dropped"],0)

    def test_arbitration_and_backpressure_loss_accounting(self):
        def stimulus(d):
            c=d.lanes.cri
            yield c.chan_sel.eq(0)
            yield c.o_timestamp.eq(10000)
            yield
            yield c.cmd.eq(cri.commands["write"])
            yield d.sed.collision.eq(1)
            yield
            yield c.cmd.eq(cri.commands["nop"])
            yield d.sed.collision.eq(0)
            for _ in range(3): yield
            yield d.ack.eq(0)
            yield from send(d,0,11000)
            yield d.ack.eq(1)
            for _ in range(3): yield
            yield from send(d,0,12000)
        raw,_,counts=run_case(stimulus)
        self.assertEqual(len(raw),2)
        self.assertEqual(counts["generated"],4)
        self.assertEqual(counts["enqueued"],2)
        self.assertEqual(counts["dropped"],2)
        self.assertEqual(counts["overflow"],1)

    def test_reset_snapshot_matches_live_fifo_contents(self):
        levels = []
        def stimulus(d):
            yield from send(d, 0, 10000, value=10)
            yield from send(d, 0, 10008, value=11)
            yield from send(d, 0, 10000, value=12)
            yield from send(d, 0, 10008, value=13)
            # Retire only the oldest item in lane zero, before the reset.
            yield d.fifos.output[0].re.eq(1)
            yield
            yield d.fifos.output[0].re.eq(0)
            for _ in range(4): yield
            for level in d.fifos.trace_levels:
                levels.append((yield level))
            yield d.reset.eq(1)
            yield
            yield d.reset.eq(0)
            for _ in range(3): yield
            for level in d.fifos.trace_levels:
                self.assertEqual((yield level), 0)
            yield from send(d, 0, 10000, value=14)
        raw, accepted, counts = run_case(stimulus)
        rows = [decode_record(r, extended=True) for r in raw]
        reset, = [r for r in rows if r.get("reset")]
        self.assertEqual(levels, [1, 2, 0, 0])
        self.assertEqual(reset["fifo_levels"], levels + [0]*4)
        self.assertEqual(reset["reset_generation"], 1)
        self.assertEqual([r["data"] for r in rows if r.get("outcome") == "accepted"],
                         [10,11,12,13,14])
        self.assertEqual(counts["dropped"], 0)

    def test_reset_snapshot_all_eight_lanes(self):
        def stimulus(d):
            for n in range(8):
                yield from send(d, 0, 10000, value=n)
            yield d.fifos.output[3].re.eq(1)
            yield
            yield d.fifos.output[3].re.eq(0)
            for _ in range(4): yield
            yield d.reset.eq(1)
            yield
            yield d.reset.eq(0)
            for _ in range(3): yield
            for level in d.fifos.trace_levels:
                self.assertEqual((yield level), 0)
        raw, accepted, counts = run_case(stimulus, lane_count=8)
        rows = [decode_record(r, extended=True) for r in raw]
        self.assertEqual({r["lane"] for r in rows if r.get("outcome") == "accepted"}, set(range(8)))
        reset, = [r for r in rows if r.get("reset")]
        self.assertEqual(reset["fifo_levels"], [1,1,1,0,1,1,1,1])
        self.assertEqual(counts["dropped"], 0)

    def test_marker_ack_and_explicit_loss(self):
        def marker(d, kind, rid, kernel_id, expected_result, expected_seq):
            enc = d.encoder
            yield enc.marker_kind.eq(kind)
            yield enc.marker_context.eq((kernel_id << 32) | rid)
            yield enc.marker_request.eq(1)
            yield
            yield enc.marker_request.eq(0)
            for _ in range(3): yield
            self.assertEqual((yield enc.marker_completed), expected_seq)
            self.assertEqual((yield enc.marker_result), expected_result)
        def stimulus(d):
            yield from marker(d, 1, 1234, 0, 1, 1)
            yield from marker(d, 6, 1234, 88, 1, 2)
            yield d.ack.eq(0)
            yield from marker(d, 7, 1234, 88, 2, 3)
            yield d.ack.eq(1)
            yield from marker(d, 2, 1234, 0, 1, 4)
        raw, accepted, counts = run_case(stimulus)
        self.assertEqual(accepted, [])
        rows = [decode_record(r, extended=True) for r in raw]
        self.assertEqual([(r["marker_kind"],r["rid"],r["kernel_id"],r["marker_sequence"]) for r in rows],
                         [(1,1234,0,1),(6,1234,88,2),(2,1234,0,4)])
        self.assertEqual(counts["generated"], 4)
        self.assertEqual(counts["enqueued"], 3)
        self.assertEqual(counts["dropped"], 1)
        self.assertEqual(counts["overflow"], 1)

    def test_reset_priority_over_marker(self):
        def stimulus(d):
            enc = d.encoder
            yield enc.marker_kind.eq(2)
            yield enc.marker_context.eq(1234)
            yield enc.marker_request.eq(1)
            yield d.reset.eq(1)
            yield
            yield enc.marker_request.eq(0)
            yield d.reset.eq(0)
            for _ in range(3): yield
            self.assertEqual((yield enc.marker_completed), 1)
            self.assertEqual((yield enc.marker_result), 2)
        raw, _, counts = run_case(stimulus)
        row, = [decode_record(r, extended=True) for r in raw]
        self.assertTrue(row["reset"])
        self.assertEqual(counts["generated"], 2)
        self.assertEqual(counts["enqueued"], 1)
        self.assertEqual(counts["dropped"], 1)

    def test_legacy_disabled(self):
        def stimulus(d):
            yield d.trace_enable.eq(0)
            yield
            yield from send(d,0,10000)
            yield d.sed.collision.eq(1)
            yield
            yield d.sed.collision.eq(0)
            yield
        raw,_,counts=run_case(stimulus)
        self.assertEqual(len(raw),1)
        row=decode_record(raw[0])
        self.assertEqual(row["address"],0x55)
        self.assertEqual(row["data"],0x1122334455667788)
        self.assertEqual(counts["generated"],0)
        self.assertEqual(counts["dropped"],0)
