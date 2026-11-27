"""Version 1 of the optional standalone Kasli analyser telemetry.

Only interpret input/diagnostic fields when the extended capture format was
explicitly negotiated. Output metadata also carries a six-bit signature.
The original 32-byte record size and byte order are unchanged.
"""
import struct

RECORD = struct.Struct(">QIQQI")
TRACE_MAGIC = 0b101101
DIAGNOSTIC = 0x70
OUTCOMES = {
    0: "unknown", 1: "accepted", 2: "sequence_error", 3: "underflow",
    4: "quashed", 5: "fifo_rejected", 6: "reset",
}


def decode_record(raw, *, extended=False):
    if len(raw) != RECORD.size:
        raise ValueError("expected one 32-byte analyser record")
    data, address, counter, timestamp, type_channel = RECORD.unpack(raw)
    kind, channel = type_channel & 3, type_channel >> 2
    row = dict(kind=kind, channel=channel, counter=counter)
    if kind == 0:
        row.update(data=data, address=address, timestamp=timestamp)
        if extended:
            if address >> 26 != TRACE_MAGIC:
                raise ValueError("missing output trace signature")
            outcome = OUTCOMES.get((address >> 13) & 7, "unknown")
            row.update(address=address & 255,
                       lane=(address >> 8) & 31 if outcome in
                       ("accepted", "sequence_error", "fifo_rejected") else None,
                       outcome=outcome,
                       initiator="dma" if address & (1 << 16) else "cpu",
                       forced_spread=bool(address & (1 << 17)),
                       fifo_level=(address >> 18) & 255 if outcome in
                       ("accepted", "sequence_error", "fifo_rejected") else None)
    elif kind == 1:
        row.update(timestamp=timestamp, data=data)
        if extended:
            start = ((data >> 32) << 32) | address
            if start > counter:
                raise ValueError("input read request follows completion")
            row.update(data=data & 0xffffffff, read_start=start,
                       read_wait_mu=counter-start)
    elif kind == 2:
        row["exception_type"] = raw[11]
        if extended and raw[11] == DIAGNOSTIC:
            bits = int.from_bytes(raw[:11], "big")
            flags = bits & 255
            if not flags or flags & ~15:
                raise ValueError("invalid diagnostic flags")
            row.update(reset=bool(flags & 1),
                       collision_channel=(bits >> 8) & 0xffff if flags & 2 else None,
                       busy_channel=(bits >> 24) & 0xffff if flags & 4 else None,
                       timeout_channel=(bits >> 40) & 0xffff if flags & 8 else None,
                       read_start=timestamp if flags & 8 else None,
                       read_wait_mu=counter-timestamp if flags & 8 else None)
    return row


def legacy_record(raw, *, extended=False):
    """Convert extended primary records for an old reader. Sparse new
    diagnostics have no exact legacy representation, return None for those.
    """
    if not extended:
        return raw
    row = decode_record(raw, extended=True)
    kind = row["kind"]
    data, address, counter, timestamp, type_channel = RECORD.unpack(raw)
    if kind == 0:
        return RECORD.pack(data, row["address"], counter, timestamp, type_channel)
    if kind == 1:
        return RECORD.pack(row["data"], 0, counter, timestamp, type_channel)
    if kind == 2 and row["exception_type"] == DIAGNOSTIC:
        return None
    return raw
