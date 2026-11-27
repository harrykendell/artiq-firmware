// Laboratory standalone Kasli: continuous telemetry only.
// The historical destructive analyser is retained in the qualified v1 tag,
// not as an alternate runtime mode.
use board_misoc::{csr, clock};
use sched::Io;

#[cfg(any(has_drtio, not(rtio_analyzer_telemetry = "1")))]
compile_error!("Lab analyser requires standalone Kasli telemetry gateware");

const BUFFER_SIZE: usize = 2 * 1024 * 1024;

#[path = "analyzer_snapshot.rs"]
mod snapshot;

#[repr(align(64))]
struct Buffer {
    data: [u8; BUFFER_SIZE],
}

static mut BUFFER: Buffer = Buffer {
    data: [0; BUFFER_SIZE]
};

fn arm() {
    unsafe {
        let base_addr = &mut BUFFER.data[0] as *mut _ as usize;
        let last_addr = &mut BUFFER.data[BUFFER_SIZE - 1] as *mut _ as usize;
        csr::rtio_analyzer::message_encoder_overflow_reset_write(1);
        csr::rtio_analyzer::dma_base_address_write(base_addr as u64);
        csr::rtio_analyzer::dma_last_address_write(last_addr as u64);
        csr::rtio_analyzer::dma_reset_write(1);
        csr::rtio_analyzer::enable_write(1);
    }
}

// A marker is acknowledged only if the analyser FIFO accepted it. This
// does not guarantee delivery: ring/encoder loss is still tracked. No yield
// between CSR writes, so management and kernel calls cannot interleave.
pub fn marker(kind: u8, context: u64) -> bool {
    unsafe {
        let expected = csr::rtio_analyzer::trace_marker_sequence_read().wrapping_add(1);
        csr::rtio_analyzer::trace_marker_kind_write(kind);
        csr::rtio_analyzer::trace_marker_context_write(context);
        csr::rtio_analyzer::trace_marker_write(1);
        let start = clock::get_us();
        loop {
            if csr::rtio_analyzer::trace_marker_completed_read() == expected {
                return csr::rtio_analyzer::trace_marker_result_read() == 1;
            }
            if clock::get_us() - start >= 100 {
                return false;
            }
        }
    }
}

pub fn thread(io: Io) {
    snapshot::run(&io);
}
