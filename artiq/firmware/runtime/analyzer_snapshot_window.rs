// Absolute byte positions. All ranges are half-open and record-aligned.
pub const RECORD: u64 = 32;
pub const TAIL: u64 = u64::MAX;
pub const OLDEST: u64 = u64::MAX - 1;
pub const GAP: u32 = 1;
pub const ENCODER_OVERFLOW: u32 = 2;
pub const RETRY: u32 = 4;
pub const RESET: u32 = 8;
pub const BAD_REQUEST: u32 = 16;

// Host-generated acquisition token, stored only in volatile runtime RAM.
// A reboot loses the binding, so an old ordinary cursor is rejected even
// if the new hardware counter happens to have reached the same value.
#[derive(Default)]
pub struct Epoch {
    token: [u8; 16],
}

impl Epoch {
    pub fn token(&self) -> &[u8; 16] { &self.token }

    pub fn bind(&mut self, requested: u64, token: [u8; 16]) -> u32 {
        if token == [0; 16] { return BAD_REQUEST; }
        if self.token == token { return 0; }
        if requested == TAIL || requested == OLDEST {
            self.token = token;
            return 0;
        }
        RESET
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Window {
    pub start: u64,
    pub end: u64,
    pub flags: u32,
}

pub fn select(requested: u64, written: u64, capacity: u64,
              guard: u64, max_payload: u64) -> Window {
    let empty = |flags| Window { start: written, end: written, flags };
    if requested == TAIL {
        return empty(0);
    }
    if requested != OLDEST && requested % RECORD != 0 {
        return empty(BAD_REQUEST);
    }
    if requested != OLDEST && requested > written {
        return empty(RESET);
    }
    let oldest = written.saturating_sub(capacity - guard);
    let start = if requested == OLDEST { oldest } else { requested.max(oldest) };
    let end = written.min(start.saturating_add(max_payload));
    Window {
        start, end,
        flags: if requested != OLDEST && start > requested { GAP } else { 0 },
    }
}

pub fn still_valid(window: &Window, observed: u64, capacity: u64,
                   guard: u64) -> bool {
    if observed < window.end {
        return false;
    }
    window.start == window.end || observed - window.start <= capacity - guard
}

#[cfg(test)]
mod tests {
    use super::*;
    const B: u64 = 512 * 1024;
    const G: u64 = 64;
    const M: u64 = 64 * 1024;
    fn plan(r: u64, w: u64) -> Window { select(r, w, B, G, M) }

    #[test]
    fn empty_and_tail() {
        assert_eq!(plan(0, 0), Window { start:0, end:0, flags:0 });
        assert_eq!(plan(TAIL, B*3), Window { start:B*3, end:B*3, flags:0 });
    }
    #[test]
    fn normal_wrap_not_loss() {
        let w = plan(B - 32, B + 64);
        assert_eq!(w, Window {start:B-32, end:B+64, flags:0});
        assert!(still_valid(&w, B+96, B, G));
    }
    #[test]
    fn overwritten_cursor_reports_gap() {
        let w = plan(0, B*2);
        assert_eq!(w.start, B+G);
        assert_eq!(w.end-w.start, M);
        assert_eq!(w.flags, GAP);
        assert!(still_valid(&w, B*2, B, G));
        assert!(!still_valid(&w, B*2+32, B, G));
    }
    #[test]
    fn oldest_is_explicitly_selected() {
        let w = plan(OLDEST, B*2);
        assert_eq!(w.start, B+G);
        assert_eq!(w.flags, 0);
    }
    #[test]
    fn new_data_does_not_invalidate_earlier_records() {
        let w = plan(64, 128);
        assert!(still_valid(&w, 256, B, G));
        assert!(!still_valid(&w, 96, B, G));
    }
    #[test]
    fn rejects_bad_and_ahead_cursors() {
        assert_eq!(plan(1, 128).flags, BAD_REQUEST);
        assert_eq!(plan(256, 128).flags, RESET);
    }
    #[test]
    fn two_mib_ring_wrap_and_large_cursor() {
        let b = 2 * 1024 * 1024;
        let start = 3 * b - 32;
        let w = select(start, start + 65536, b, G, M);
        assert_eq!(w, Window { start, end: start + 65536, flags: 0 });
        assert!(still_valid(&w, start + b - G, b, G));
        assert!(!still_valid(&w, start + b - G + RECORD, b, G));
        let written = (1u64 << 40) + b;
        let w = select(written - 2*b, written, b, G, M);
        assert_eq!(w.start, written-b+G);
        assert_eq!(w.flags, GAP);
    }

    #[test]
    fn epoch_requires_explicit_initial_binding_and_detects_reboot() {
        let token = [1; 16];
        let other = [2; 16];
        let mut e = Epoch::default();
        assert_eq!(e.bind(64, token), RESET);
        assert_eq!(e.bind(TAIL, [0; 16]), BAD_REQUEST);
        assert_eq!(e.bind(TAIL, token), 0);
        assert_eq!(e.bind(64, token), 0);
        assert_eq!(e.bind(64, other), RESET);
        assert_eq!(e.bind(TAIL, other), 0);
        assert_eq!(e.bind(64, token), RESET);
        e = Epoch::default();
        assert_eq!(e.bind(64, other), RESET);
        assert_eq!(e.bind(OLDEST, other), 0);
        assert_eq!(*e.token(), other);
    }

    #[test]
    fn exhaustive_small_ring() {
        let b=256; let g=64; let m=96;
        for written in (0..4096).step_by(32) {
            for requested in (0..=written).step_by(32) {
                let w=select(requested,written,b,g,m);
                assert!(w.start>=requested && w.end>=w.start && w.end<=written);
                assert!(w.end-w.start<=m);
                assert!(written-w.start<=b-g);
                assert_eq!(w.flags==GAP,w.start>requested);
                assert!(still_valid(&w,written,b,g));
            }
        }
    }
}
