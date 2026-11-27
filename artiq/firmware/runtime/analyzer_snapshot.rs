// Experimental non-destructive finite reads, standalone Kasli only.
// Port 1392, selected instead of the stock listener by boot configuration.
// Request: b"RTQ1", little-endian u64 absolute byte cursor.
// Response: b"RTS1", flags:u32, requested/start/end/observed:u64,
// capacity:u32, log_channel:u32, followed by end-start unchanged RTIO bytes.
// No cursor is consumed on the device; client advances only after receipt.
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
const SMALL_PORT: u16 = 1393;
const SMALL_RX: usize = 1024;
const SMALL_TX: usize = 8192;
const PRIORITY_TIMEOUT_US: u64 = 1_000_000;
const NORMAL_RATE: u64 = 256 * 1024;
const TEST_RATE: u64 = 512 * 1024;

#[cfg(rtio_analyzer_telemetry = "1")]
fn count() -> Option<u64> {
    unsafe {
        csr::rtio_analyzer::trace_latch_write(1);
        let value = csr::rtio_analyzer::trace_committed_read();
        if value % RECORD == 0 { Some(value) } else { None }
    }
}

#[cfg(not(rtio_analyzer_telemetry = "1"))]
fn count() -> Option<u64> {
    // Generated CSR reads are eight 8-bit portions, not atomic. Only accept
    // matching aligned observations. Bound retries during dense activity.
    for _ in 0..16 {
        let a = unsafe { csr::rtio_analyzer::dma_byte_count_read() };
        let b = unsafe { csr::rtio_analyzer::dma_byte_count_read() };
        if a == b && a % RECORD == 0 {
            return Some(a);
        }
    }
    None
}

fn overflow() -> u32 {
    if unsafe { csr::rtio_analyzer::message_encoder_overflow_read() } != 0 {
        ENCODER_OVERFLOW
    } else { 0 }
}

// RTQ1: unchanged original interface. RTQ3: original algorithm, instrumented.
// RTQ2: cooperative cache eviction, copy and send. Same full eviction and
// integrity checks.
// RTQ4: targeted eviction of verified standalone BU2402001 direct-mapped
// 128 KiB L2, 16-byte lines, using conflicting SDRAM addresses. Experimental;
// only enabled for this geometry and never use a cached ring alias.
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
fn defer_priority(io: &Io, p: &mut Profile, priority: bool) -> Result<(), SchedError> {
    if priority && (mailbox::pending() || !rpc_queue::empty()) {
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

fn yield_slice(io: &Io, p: &mut Profile, priority: bool) -> Result<(), SchedError> {
    p.yields += 1;
    io.relinquish()?;
    defer_priority(io, p, priority)
}

fn copy_ring(io: &Io, start: u64, data: &mut [u8], cooperative: bool,
             targeted: bool, priority: bool, p: &mut Profile) -> Result<(), SchedError> {
    let base = unsafe { addr_of!(BUFFER.data) as *const u8 };
    let t = clock::get_us();
    cache::flush_cpu_dcache();
    if targeted {
        const L2: usize = 128 * 1024;
        const LINE: usize = 16;
        // Actual bitstream: tag_mem[0:8191], 16 byte-wide data grains;
        // cache indices are physical address bits [16:4]. Eviction range
        // is the first 128 KiB of main RAM, which is outside BUFFER.
        // The CPU D-cache was invalidated above: conflicting reads refill
        // the selected L2 sets. 32-byte aligned windows cover full lines.
        assert!(csr::CONFIG_L2_SIZE as usize == L2);
        assert!(base as usize >= mem::MAIN_RAM_BASE + L2);
        for block in (0..data.len()).step_by(16 * 1024) {
            let slice_start = clock::get_us();
            for i in (block..(block + 16*1024).min(data.len())).step_by(LINE) {
                let physical = (base as usize) + (((start as usize).wrapping_add(i)) & (BUFFER_SIZE - 1));
                let conflict = mem::MAIN_RAM_BASE + ((physical - mem::MAIN_RAM_BASE) & (L2 - 1));
                unsafe { read_volatile(conflict as *const u32); }
            }
            p.max_cache_slice_us = p.max_cache_slice_us.max(clock::get_us()-slice_start);
            yield_slice(io, p, priority)?;
        }
        cache::flush_cpu_dcache();
    } else if cooperative {
        // Exactly the same eviction range as upstream; break long CPU work
        // into 16 KiB intervals. No other task accesses the analyser buffer.
        let end = 2 * csr::CONFIG_L2_SIZE as usize;
        for offset in (0..end).step_by(16 * 1024) {
            let slice_start = clock::get_us();
            for i in (offset..(offset + 16 * 1024).min(end)).step_by(4) {
                unsafe { read_volatile((mem::MAIN_RAM_BASE + i) as *const u32); }
            }
            p.max_cache_slice_us = p.max_cache_slice_us.max(clock::get_us() - slice_start);
            yield_slice(io, p, priority)?;
        }
        // Drop any L1 lines populated by the eviction walk/other tasks.
        cache::flush_cpu_dcache();
    } else {
        cache::flush_l2_cache();
        p.max_cache_slice_us = clock::get_us() - t;
    }
    fence(Ordering::SeqCst);
    p.cache_us = clock::get_us() - t;
    let t = clock::get_us();
    if cooperative {
        for (block, chunk) in data.chunks_mut(4096).enumerate() {
            let slice_start = clock::get_us();
            let mut offset = ((start as usize).wrapping_add(block * 4096)) & (BUFFER_SIZE - 1);
            for word in chunk.chunks_exact_mut(4) {
                let value = unsafe { read_volatile(base.add(offset) as *const u32) };
                word.copy_from_slice(&value.to_ne_bytes());
                offset = (offset + 4) & (BUFFER_SIZE - 1);
            }
            p.max_copy_slice_us = p.max_copy_slice_us.max(clock::get_us() - slice_start);
            yield_slice(io, p, priority)?;
        }
    } else {
        for (i, word) in data.chunks_exact_mut(4).enumerate() {
            let offset = ((start + (i as u64)*4) % CAPACITY) as usize;
            let value = unsafe { read_volatile(base.add(offset) as *const u32) };
            word.copy_from_slice(&value.to_ne_bytes());
        }
        p.max_copy_slice_us = clock::get_us() - t;
    }
    fence(Ordering::SeqCst);
    p.copy_us = clock::get_us() - t;
    Ok(())
}

// RTP4 status values are coherently latched at the end of the response,
// not necessarily at the earlier copy-validation counter in the header.
// 32-bit hardware counts wrap modulo 2^32.
#[cfg(rtio_analyzer_telemetry = "1")]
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

#[cfg(not(rtio_analyzer_telemetry = "1"))]
fn trace_status() -> [u64; 8] {
    [0, 0, count().unwrap_or(0), 0, 0, 0, 0, 0]
}

fn trailer(stream: &mut TcpStream, p: &Profile, mode: u8, epoch: &Epoch) -> Result<(), IoError<SchedError>> {
    if mode != b'1' {
        let mut bytes = [0u8; 172];
        bytes[..4].copy_from_slice(if mode == b'9' { b"RTP4" } else if mode >= b'5' { b"RTP3" } else { b"RTP2" });
        for (i, value) in [p.cache_us, p.copy_us, p.enqueue_us, p.max_cache_slice_us,
                          p.max_copy_slice_us, p.max_enqueue_slice_us, p.yields,
                          p.priority_wait_us, p.priority_deferrals, p.rate_wait_us,
                          p.accept_us].iter().enumerate() {
            bytes[4+i*8..12+i*8].copy_from_slice(&value.to_le_bytes());
        }
        if mode == b'9' {
            bytes[92..108].copy_from_slice(epoch.token());
            for (i, value) in trace_status().iter().enumerate() {
                bytes[108+i*8..116+i*8].copy_from_slice(&value.to_le_bytes());
            }
        }
        stream.write_all(&bytes[..if mode == b'9' {172} else if mode >= b'5' {92} else {60}])?;
    }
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
// The trial-only 512KiB/s mode is for measuring capacity, not deployment.
fn rate_for(mode: u8) -> u64 {
    match mode { b'7' | b'9' => NORMAL_RATE, b'8' => TEST_RATE, _ => 0 }
}

fn rate_delay(io: &Io, next: u64, p: &mut Profile) -> Result<(), SchedError> {
    let start = clock::get_us();
    while clock::get_us() < next {
        let wait = next.saturating_sub(clock::get_us()).saturating_add(999) / 1000;
        io.sleep(wait.max(1))?;
    }
    p.rate_wait_us += clock::get_us() - start;
    Ok(())
}

// RTQ4: previous one-shot targeted path, with packed header.
// RTQ5: persistent, targeted. RTQ6 adds kernel communication priority.
// RTQ7/8 additionally pace nonempty requests at 256/512 KiB/s.
fn worker(io: &Io, stream: &mut TcpStream, staging: &mut [u8],
          next_read: &mut u64, accept_us: u64, production: bool, epoch: &mut Epoch) -> Result<bool, IoError<SchedError>> {
    let mut request = [0u8; 12];
    stream.read_exact(&mut request)?;
    let mode = request[3];
    if &request[..3] != b"RTQ" || (production && mode != b'9') ||
       (!production && (mode < b'1' || mode > b'8')) { return Ok(false); }
    let persistent = mode >= b'5';
    let targeted = mode >= b'4';
    let cooperative = targeted || mode == b'2';
    let priority = mode >= b'6';
    let rate = rate_for(mode);
    if persistent { stream.set_timeout(Some(6000)); }
    let mut cursor = [0u8; 8];
    cursor.copy_from_slice(&request[4..]);
    let requested = u64::from_le_bytes(cursor);
    let mut p = Profile { accept_us, ..Profile::default() };
    if production {
        let mut token = [0u8; 16];
        stream.read_exact(&mut token)?;
        let flags = epoch.bind(requested, token);
        if flags != 0 {
            let written = count().unwrap_or(0);
            header(stream, requested, written, written, written, flags)?;
            trailer(stream, &p, mode, epoch)?;
            return Ok(persistent);
        }
    }

    let written = match count() {
        Some(w) => w,
        None => {
            header(stream, requested, 0, 0, 0, RETRY)?;
            trailer(stream, &p, mode, epoch)?;
            return Ok(persistent);
        }
    };
    let mut w = select(requested, written, CAPACITY, GUARD, MAX_PAYLOAD as u64);
    let mut observed = written;
    if w.end > w.start && rate != 0 {
        rate_delay(io, *next_read, &mut p)?;
        // Refresh the plan after a pause; do not copy an overwritten window.
        observed = match count() {
            Some(v) => v,
            None => {
                header(stream, requested, 0, 0, 0, RETRY)?;
                trailer(stream, &p, mode, epoch)?;
                return Ok(persistent);
            }
        };
        w = select(requested, observed, CAPACITY, GUARD, MAX_PAYLOAD as u64);
    }
    let n = (w.end - w.start) as usize;
    if n == 0 {
        header(stream, requested, w.start, w.end, observed, w.flags)?;
        trailer(stream, &p, mode, epoch)?;
        return Ok(persistent);
    }
    defer_priority(io, &mut p, priority)?;
    if rate != 0 {
        *next_read = clock::get_us() + (n as u64 * 1_000_000 + rate - 1) / rate;
    }
    copy_ring(io, w.start, &mut staging[..n], cooperative, targeted, priority, &mut p)?;
    observed = match count() {
        Some(v) => v,
        None => {
            header(stream, requested, 0, 0, 0, RETRY)?;
            trailer(stream, &p, mode, epoch)?;
            return Ok(persistent);
        }
    };
    if !still_valid(&w, observed, CAPACITY, GUARD) {
        header(stream, requested, observed, observed, observed, RETRY)?;
        trailer(stream, &p, mode, epoch)?;
        return Ok(persistent);
    }
    let t = clock::get_us();
    header(stream, requested, w.start, w.end, observed, w.flags)?;
    // The ring may wrap while TCP blocks: send only the private copy.
    if cooperative {
        for chunk in staging[..n].chunks(4096) {
            let slice_start = clock::get_us();
            stream.write_all(chunk)?;
            p.max_enqueue_slice_us = p.max_enqueue_slice_us.max(clock::get_us()-slice_start);
            yield_slice(io, &mut p, priority)?;
        }
    } else {
        stream.write_all(&staging[..n])?;
        p.max_enqueue_slice_us = clock::get_us()-t;
    }
    p.enqueue_us = clock::get_us()-t;
    trailer(stream, &p, mode, epoch)?;
    Ok(persistent)
}

fn serve(io: &Io, mut stream: TcpStream, staging: &mut [u8],
         next_read: &mut u64, mut accept_us: u64, production: bool,
         epoch: &mut Epoch) {
    stream.set_timeout(Some(2000));
    loop {
        match worker(io, &mut stream, staging, next_read, accept_us, production, epoch) {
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

pub(super) fn run(io: &Io, production: bool) {
    let mut staging: Vec<u8> = vec![0; MAX_PAYLOAD];
    let mut next_read = 0;
    let mut epoch = Epoch::default();
    if production {
        // Exactly one small, paced listener, and no uncapped debug modes.
        let listener = TcpListener::new_asymmetric(io, SMALL_RX, SMALL_TX);
        listener.listen(PORT).expect("snapshot analyzer: cannot listen");
        #[cfg(rtio_analyzer_telemetry = "1")]
        unsafe { csr::rtio_analyzer::trace_enable_write(1); }
        arm();
        info!("paced snapshot analyzer active on port {}, {} bytes", PORT, BUFFER_SIZE);
        loop {
            if io.until(|| listener.ready_to_accept()).is_err() { continue; }
            let t = clock::get_us();
            match listener.accept() {
                Ok(stream) => serve(io, stream, &mut staging, &mut next_read,
                    clock::get_us()-t, true, &mut epoch),
                Err(e) => { warn!("snapshot accept: {}", e); let _ = io.relinquish(); }
            }
        }
    }
    // Experimental comparison paths: both ports share one reader.
    let large = TcpListener::new(io, 65535);
    let small = TcpListener::new_asymmetric(io, SMALL_RX, SMALL_TX);
    large.listen(PORT).expect("snapshot analyzer: cannot listen");
    small.listen(SMALL_PORT).expect("snapshot analyzer: cannot listen on small port");
    arm();
    info!("trial snapshot analyzer active on ports {} and {}, {} bytes",
          PORT, SMALL_PORT, BUFFER_SIZE);
    loop {
        if io.until(|| large.ready_to_accept() || small.ready_to_accept()).is_err() {
            continue;
        }
        let t = clock::get_us();
        let result = if large.ready_to_accept() { large.accept() } else { small.accept() };
        match result {
            Ok(stream) => serve(io, stream, &mut staging, &mut next_read,
                clock::get_us()-t, false, &mut epoch),
            Err(e) => { warn!("snapshot accept: {}", e); let _ = io.relinquish(); }
        }
    }
}
