//! 16550 UART (host side) and QEMU debugcon sinks, generic over `PortIo`.

use crate::Sink;
use fv_arch::port::PortIo;

// 16550 register offsets (DLAB=0 unless noted).
const THR: u16 = 0;
const IER: u16 = 1;
const FCR: u16 = 2;
const LCR: u16 = 3;
const MCR: u16 = 4;
const LSR: u16 = 5;
const LSR_THRE: u8 = 1 << 5;

pub struct Uart16550<P: PortIo + Copy> {
    base: u16,
    io: spin::Mutex<P>,
}

impl<P: PortIo + Copy> Uart16550<P> {
    pub const fn new(base: u16, io: P) -> Self {
        Self {
            base,
            io: spin::Mutex::new(io),
        }
    }
    /// 115200 8N1, FIFOs on, interrupts off (polling).
    pub fn init(&self) {
        let mut io = self.io.lock();
        let b = self.base;
        io.outb(b + IER, 0x00);
        io.outb(b + LCR, 0x80); // DLAB
        io.outb(b, 1); // divisor 1 => 115200
        io.outb(b + 1, 0);
        io.outb(b + LCR, 0x03); // 8N1
        io.outb(b + FCR, 0xC7);
        io.outb(b + MCR, 0x03); // DTR|RTS
    }
    pub fn put(&self, c: u8) {
        let mut io = self.io.lock();
        for _ in 0..100_000 {
            if io.inb(self.base + LSR) & LSR_THRE != 0 {
                break;
            }
        }
        io.outb(self.base + THR, c);
    }
}

impl<P: PortIo + Copy + Send> Sink for Uart16550<P> {
    fn write_str(&self, s: &str) {
        for &c in s.as_bytes() {
            if c == b'\n' {
                self.put(b'\r');
            }
            self.put(c);
        }
    }
}

/// QEMU `isa-debugcon` (port 0xE9).
pub struct Debugcon<P: PortIo + Copy> {
    io: spin::Mutex<P>,
}
impl<P: PortIo + Copy> Debugcon<P> {
    pub const fn new(io: P) -> Self {
        Self {
            io: spin::Mutex::new(io),
        }
    }
}
impl<P: PortIo + Copy + Send> Sink for Debugcon<P> {
    fn write_str(&self, s: &str) {
        let mut io = self.io.lock();
        for &c in s.as_bytes() {
            io.outb(0xE9, c);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[derive(Clone, Copy)]
    struct Mock(*mut Vec<(u16, u8)>);
    // SAFETY: test-only; the raw pointer targets a Vec that outlives the mock and is used from
    // one thread.
    unsafe impl Send for Mock {}
    impl PortIo for Mock {
        fn inb(&mut self, _p: u16) -> u8 {
            LSR_THRE
        }
        fn outb(&mut self, p: u16, v: u8) {
            // SAFETY: see the `Send` impl above: the pointer is valid for the whole test.
            unsafe { (*self.0).push((p, v)) }
        }
    }

    #[test]
    fn uart_init_and_crlf() {
        let mut log: Vec<(u16, u8)> = Vec::new();
        let u = Uart16550::new(0x3f8, Mock(&mut log));
        u.init();
        assert!(log.contains(&(0x3f8 + LCR, 0x80)) && log.contains(&(0x3f8, 1)));
        log.clear();
        u.write_str("a\n");
        assert_eq!(log, [(0x3f8, b'a'), (0x3f8, b'\r'), (0x3f8, b'\n')]);
    }

    #[test]
    fn debugcon_raw() {
        let mut log: Vec<(u16, u8)> = Vec::new();
        let d = Debugcon::new(Mock(&mut log));
        d.write_str("hi");
        assert_eq!(log, [(0xE9, b'h'), (0xE9, b'i')]);
    }
}
