// Continuous standalone Kasli capture, RTQ9/RTP4 on port 1392.
// RTQ9: little-endian absolute byte cursor and 16-byte acquisition token.
// RTS1: flags, requested/start/end/observed counters, capacity, log channel.
// A private copy is followed by a latched RTP4 status trailer. A client
// advances only after a complete validated response.
use super::{arm, BUFFER, BUFFER_SIZE};
use alloc::vec::Vec;
use board_misoc::{cache, clock, csr, mem};
use board_artiq::{mailbox, rpc_queue};
use core::ptr::{addr_of, read_volatile};
use core::sync::atomic::{fence, Ordering};
use io::{Read, Write, Error as IoError};
use sched::{Io, TcpListener, TcpStream, Error as SchedError};

#[path = "analyzer_snapshot_window.rs"]
mod window;
use self::window::*;

const GUARD: u64 = 64; // leave two records before the in-flight writer
const MAX_PAYLOAD: usize = 64 * 1024;
const CAPACITY: u64 = BUFFER_SIZE as u64;
const PORT: u16 = 1392;
const SMALL_RX: usize = 1024;
const SMALL_TX: usize = 8192;
const PRIORITY_TIMEOUT_US: u64 = 1_000_000;
const NORMAL_RATE: u64 = 256 * 1024;

fn count() -> Option<u64> {
    unsafe {
        csr::rtio_analyzer::trace_latch_write(1);
        let value = csr::rtio_analyzer::trace_committed_read();
        if value % RECORD == 0 { Some(value) } else { None }
    }
}

fn overflow() -> u32 {
    if unsafe { csr::rtio_analyzer::message_encoder_overflow_read() } != 0 {
        ENCODER_OVERFLOW
    } else { 0 }
}

#[derive(Default)]
struct Profile {
    cache_us: u64,
    copy_us: u64,
    enqueue_us: u64,
    max_cache_slice_us: u64,
    max_copy_slice_us: u64,
    max_enqueue_slice_us: u64,
    yields: u64,
    priority_wait_us: u64,
    priority_deferrals: u64,
    rate_wait_us: u64,
    accept_us: u64,
}

// Priority is a hint, not a hard RTIO latency guarantee. A pending
// communication is never consumed by this thread. A long deferral closes
// the response; clients keep their old cursor and retry.
fn defer_priority(io: &Io, p: &mut Profile) -> Result<(), SchedError> {
    if mailbox::pending() || !rpc_queue::empty() {
        let start = clock::get_us();
        p.priority_deferrals += 1;
        while mailbox::pending() || !rpc_queue::empty() {
            if clock::get_us() - start >= PRIORITY_TIMEOUT_US {
                return Err(SchedError::TimedOut);
            }
            io.sleep(1)?;
        }
        p.priority_wait_us += clock::get_us() - start;
    }
    Ok(())
}

fn yield_slice(io: &Io, p: &mut Profile) -> Result<(), SchedError> {
    p.yields += 1;
    io.relinquish()?;
    defer_priority(io, p)
}

fn copy_ring(io: &Io, start: u64, data: &mut [u8],
             p: &mut Profile) -> Result<(), SchedError> {
    let base = unsafe { addr_of!(BUFFER.data) as *const u8 };
    let t = clock::get_us();
    cache::flush_cpu_dcache();
    const L2: usize = 128 * 1024;
    const LINE: usize = 16;
    // BU2402001 has this fixed direct-mapped cache geometry. A size or
    // placement mismatch must use cooperative full eviction, not panic.
    if csr::CONFIG_L2_SIZE as usize == L2 &&
        base as usize >= mem::MAIN_RAM_BASE + L2 {
        // Actual bitstream: tag_mem[0:8191], 16 byte-wide data grains;
        // cache indices are physical address bits [16:4]. Eviction range
        // is the first 128 KiB of main RAM, which is outside BUFFER.
        // The CPU D-cache was invalidated above: conflicting reads refill
        // the selected L2 sets. 32-byte aligned windows cover full lines.
        for block in (0..data.len()).step_by(16 * 1024) {
            let slice_start = clock::get_us();
            for i in (block..(block + 16*1024).min(data.len())).step_by(LINE) {
                let physical = (base as usize) + (((start as usize).wrapping_add(i)) & (BUFFER_SIZE - 1));
                let conflict = mem::MAIN_RAM_BASE + ((physical - mem::MAIN_RAM_BASE) & (L2 - 1));
                unsafe { read_volatile(conflict as *const u32); }
            }
            p.max_cache_slice_us = p.max_cache_slice_us.max(clock::get_us()-slice_start);
            yield_slice(io, p)?;
        }
        cache::flush_cpu_dcache();
    } else {
        // Walk two cache sizes, as upstream does, but never use the
        // actively written ring as eviction storage. On BU2402001 the
        // first region is selected; the other handles an altered layout.
        let end = 2 * csr::CONFIG_L2_SIZE as usize;
        let eviction_base = if base as usize >= mem::MAIN_RAM_BASE + end {
            mem::MAIN_RAM_BASE
        } else {
            (base as usize) + BUFFER_SIZE
        };
        if end == 0 || eviction_base + end > mem::MAIN_RAM_BASE + mem::MAIN_RAM_SIZE {
            warn!("no safe analyser cache eviction range");
            return Err(SchedError::TimedOut);
        }
        for offset in (0..end).step_by(16 * 1024) {
            let slice_start = clock::get_us();
            for i in (offset..(offset + 16 * 1024).min(end)).step_by(4) {
                unsafe { read_volatile((eviction_base + i) as *const u32); }
            }
            p.max_cache_slice_us = p.max_cache_slice_us.max(clock::get_us() - slice_start);
            yield_slice(io, p)?;
        }
        // Drop any L1 lines populated by the eviction walk/other tasks.
        cache::flush_cpu_dcache();
    }
    fence(Ordering::SeqCst);
    p.cache_us = clock::get_us() - t;
    let t = clock::get_us();
    for (block, chunk) in data.chunks_mut(4096).enumerate() {
        let slice_start = clock::get_us();
        let mut offset = ((start as usize).wrapping_add(block * 4096)) & (BUFFER_SIZE - 1);
        for word in chunk.chunks_exact_mut(4) {
            let value = unsafe { read_volatile(base.add(offset) as *const u32) };
            word.copy_from_slice(&value.to_ne_bytes());
            offset = (offset + 4) & (BUFFER_SIZE - 1);
        }
        p.max_copy_slice_us = p.max_copy_slice_us.max(clock::get_us() - slice_start);
        yield_slice(io, p)?;
    }
    fence(Ordering::SeqCst);
    p.copy_us = clock::get_us() - t;
    Ok(())
}

// RTP4 status values are coherently latched at the end of the response,
// not necessarily at the earlier copy-validation counter in the header.
// 32-bit hardware counts wrap modulo 2^32.
fn trace_status() -> [u64; 8] {
    unsafe {
        csr::rtio_analyzer::trace_latch_write(1);
        [1, csr::rtio_analyzer::trace_counter_read(),
         csr::rtio_analyzer::trace_committed_read(),
         csr::rtio_analyzer::trace_generated_read() as u64,
         csr::rtio_analyzer::trace_enqueued_read() as u64,
         csr::rtio_analyzer::trace_dropped_read() as u64,
         csr::rtio_analyzer::trace_reset_generation_read() as u64,
         csr::rtio_analyzer::trace_fifo_high_water_read() as u64]
    }
}

fn trailer(stream: &mut TcpStream, p: &Profile, epoch: &Epoch) -> Result<(), IoError<SchedError>> {
    let mut bytes = [0u8; 172];
    bytes[..4].copy_from_slice(b"RTP4");
    for (i, value) in [p.cache_us, p.copy_us, p.enqueue_us, p.max_cache_slice_us,
                      p.max_copy_slice_us, p.max_enqueue_slice_us, p.yields,
                      p.priority_wait_us, p.priority_deferrals, p.rate_wait_us,
                      p.accept_us].iter().enumerate() {
        bytes[4+i*8..12+i*8].copy_from_slice(&value.to_le_bytes());
    }
    bytes[92..108].copy_from_slice(epoch.token());
    for (i, value) in trace_status().iter().enumerate() {
        bytes[108+i*8..116+i*8].copy_from_slice(&value.to_le_bytes());
    }
    stream.write_all(&bytes)?;
    Ok(())
}

fn header(stream: &mut TcpStream, requested: u64, start: u64, end: u64,
          observed: u64, flags: u32) -> Result<(), IoError<SchedError>> {
    let mut bytes = [0u8; 48];
    bytes[..4].copy_from_slice(b"RTS1");
    bytes[4..8].copy_from_slice(&(flags | overflow()).to_le_bytes());
    for (i, value) in [requested, start, end, observed].iter().enumerate() {
        bytes[8+i*8..16+i*8].copy_from_slice(&value.to_le_bytes());
    }
    bytes[40..44].copy_from_slice(&(CAPACITY as u32).to_le_bytes());
    bytes[44..48].copy_from_slice(&(csr::CONFIG_RTIO_LOG_CHANNEL as u32).to_le_bytes());
    stream.write_all(&bytes)?;
    Ok(())
}

// One full chunk of burst credit. Charge actual bytes before copying, even
// if the response subsequently fails. The deadline is global across clients.
fn rate_delay(io: &Io, next: u64, p: &mut Profile) -> Result<(), SchedError> {
    let start = clock::get_us();
    while clock::get_us() < next {
        let wait = next.saturating_sub(clock::get_us()).saturating_add(999) / 1000;
        io.sleep(wait.max(1))?;
    }
    p.rate_wait_us += clock::get_us() - start;
    Ok(())
}

fn worker(io: &Io, stream: &mut TcpStream, staging: &mut [u8],
          next_read: &mut u64, accept_us: u64, epoch: &mut Epoch) -> Result<bool, IoError<SchedError>> {
    let mut request = [0u8; 28];
    stream.read_exact(&mut request)?;
    if &request[..4] != b"RTQ9" { return Ok(false); }
    stream.set_timeout(Some(6000));
    let mut cursor = [0u8; 8];
    cursor.copy_from_slice(&request[4..12]);
    let requested = u64::from_le_bytes(cursor);
    let mut p = Profile { accept_us, ..Profile::default() };
    let mut token = [0u8; 16];
    token.copy_from_slice(&request[12..]);
    let flags = epoch.bind(requested, token);
    if flags != 0 {
        let written = count().unwrap_or(0);
        header(stream, requested, written, written, written, flags)?;
        trailer(stream, &p, epoch)?;
        return Ok(true);
    }

    let written = match count() {
        Some(w) => w,
        None => {
            header(stream, requested, 0, 0, 0, RETRY)?;
            trailer(stream, &p, epoch)?;
            return Ok(true);
        }
    };
    let mut w = select(requested, written, CAPACITY, GUARD, MAX_PAYLOAD as u64);
    let mut observed = written;
    if w.end > w.start {
        rate_delay(io, *next_read, &mut p)?;
        // Refresh the plan after a pause; do not copy an overwritten window.
        observed = match count() {
            Some(v) => v,
            None => {
                header(stream, requested, 0, 0, 0, RETRY)?;
                trailer(stream, &p, epoch)?;
                return Ok(true);
            }
        };
        w = select(requested, observed, CAPACITY, GUARD, MAX_PAYLOAD as u64);
    }
    let n = (w.end - w.start) as usize;
    if n == 0 {
        header(stream, requested, w.start, w.end, observed, w.flags)?;
        trailer(stream, &p, epoch)?;
        return Ok(true);
    }
    defer_priority(io, &mut p)?;
    *next_read = clock::get_us() + (n as u64 * 1_000_000 + NORMAL_RATE - 1) / NORMAL_RATE;
    copy_ring(io, w.start, &mut staging[..n], &mut p)?;
    observed = match count() {
        Some(v) => v,
        None => {
            header(stream, requested, 0, 0, 0, RETRY)?;
            trailer(stream, &p, epoch)?;
            return Ok(true);
        }
    };
    if !still_valid(&w, observed, CAPACITY, GUARD) {
        header(stream, requested, observed, observed, observed, RETRY)?;
        trailer(stream, &p, epoch)?;
        return Ok(true);
    }
    let t = clock::get_us();
    header(stream, requested, w.start, w.end, observed, w.flags)?;
    // The ring may wrap while TCP blocks: send only the private copy.
    for chunk in staging[..n].chunks(4096) {
        let slice_start = clock::get_us();
        stream.write_all(chunk)?;
        p.max_enqueue_slice_us = p.max_enqueue_slice_us.max(clock::get_us()-slice_start);
        yield_slice(io, &mut p)?;
    }
    p.enqueue_us = clock::get_us()-t;
    trailer(stream, &p, epoch)?;
    Ok(true)
}

fn serve(io: &Io, mut stream: TcpStream, staging: &mut [u8],
         next_read: &mut u64, mut accept_us: u64,
         epoch: &mut Epoch) {
    stream.set_timeout(Some(2000));
    loop {
        match worker(io, &mut stream, staging, next_read, accept_us, epoch) {
            Ok(true) => { accept_us = 0; let _ = io.relinquish(); }
            Ok(false) => break,
            Err(e) => { debug!("snapshot request failed: {}", e); break; }
        }
    }
    if let Err(e) = stream.close() {
        debug!("snapshot close: {}", e);
    }
    let _ = io.relinquish();
}

pub(super) fn run(io: &Io) {
    let mut staging: Vec<u8> = vec![0; MAX_PAYLOAD];
    let mut next_read = 0;
    let mut epoch = Epoch::default();
    let listener = TcpListener::new_asymmetric(io, SMALL_RX, SMALL_TX);
    listener.listen(PORT).expect("snapshot analyzer: cannot listen");
    unsafe { csr::rtio_analyzer::trace_enable_write(1); }
    arm();
    info!("paced snapshot analyzer active on port {}, {} bytes", PORT, BUFFER_SIZE);
    loop {
        if io.until(|| listener.ready_to_accept()).is_err() { continue; }
        let t = clock::get_us();
        match listener.accept() {
            Ok(stream) => serve(io, stream, &mut staging, &mut next_read,
                clock::get_us()-t, &mut epoch),
            Err(e) => { warn!("snapshot accept: {}", e); let _ = io.relinquish(); }
        }
    }
}
