//! Minimal IOAPIC (8 pins — Linux touches every pin at boot and each access is an exit, ADR-024, MMIO at 0xFEC00000): IOREGSEL/IOWIN, redirection table,
//! edge and level triggers with remote-IRR handling.

pub const BASE: u64 = 0xFEC0_0000;
pub const PINS: usize = 8;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Delivery {
    pub vector: u8,
    /// delivery mode (0 fixed, 1 lowest priority, 2 SMI, 4 NMI, 5 INIT, 7 ExtINT)
    pub mode: u8,
    /// destination APIC id (physical mode) or logical mask
    pub dest: u8,
    pub logical: bool,
    pub level: bool,
}

#[derive(Debug, Clone)]
pub struct IoApic {
    id: u8,
    sel: u8,
    redir: [u64; PINS],
    /// current electrical level of each input
    line: [bool; PINS],
    /// an edge that rose while the pin was masked: delivered when the guest unmasks it (the
    /// device lines are level-like: status stays set until the guest acknowledges)
    latched: [bool; PINS],
    /// the last [`TRACE_LEN`] state changes, for [`IoApic::diag`] (fixed size: no heap on the exit path)
    trace: [IrqEvent; TRACE_LEN],
    /// number of events recorded so far (the next one goes to `seq % TRACE_LEN`)
    seq: u64,
    /// redirection-table reads since the guest last wrote a register through IOWIN (IOREGSEL writes
    /// do not count: every read selects first). A guest that polls an entry without ever writing is
    /// waiting for a state the model does not change: see [`IoApic::poll_streak`]
    reads_since_write: u32,
}

/// Length of the event trace.
pub const TRACE_LEN: usize = 64;

/// One recorded IOAPIC state change (diagnostics only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrqEvent {
    None,
    /// an input line changed level (`latched`: the rising edge came while the pin was masked)
    Line {
        pin: u8,
        high: bool,
        latched: bool,
    },
    /// an interrupt was handed to the LAPICs; `why`: 'l' line, 'e' EOI re-delivery, 'u' unmask
    Deliver {
        pin: u8,
        vector: u8,
        level: bool,
        why: u8,
    },
    /// EOI broadcast for `vector`: `pin` whose remote IRR it cleared, if any
    Eoi {
        vector: u8,
        pin: Option<u8>,
    },
    /// the guest wrote one half of a redirection entry; `rte` is the whole entry afterwards
    Rte {
        pin: u8,
        high_half: bool,
        rte: u64,
    },
}

const MASK: u64 = 1 << 16;
const LEVEL: u64 = 1 << 15;
const REMOTE_IRR: u64 = 1 << 14;
const WRITABLE: u64 = 0xFF00_0000_0001_FFFF & !REMOTE_IRR & !(1 << 12);

impl Default for IoApic {
    fn default() -> Self {
        Self::new()
    }
}

impl IoApic {
    pub fn with_id(mut self, id: u8) -> Self {
        self.id = id;
        self
    }

    pub fn new() -> Self {
        Self {
            id: 0,
            sel: 0,
            redir: [MASK; PINS],
            line: [false; PINS],
            latched: [false; PINS],
            trace: [IrqEvent::None; TRACE_LEN],
            seq: 0,
            reads_since_write: 0,
        }
    }

    fn record(&mut self, e: IrqEvent) {
        self.trace[(self.seq % TRACE_LEN as u64) as usize] = e;
        self.seq += 1;
    }

    fn deliver(&mut self, pin: usize, why: u8) -> Delivery {
        let d = self.delivery(pin);
        self.record(IrqEvent::Deliver {
            pin: pin as u8,
            vector: d.vector,
            level: d.level,
            why,
        });
        d
    }

    /// Redirection-table reads since the guest last wrote a register through IOWIN.
    pub fn poll_streak(&self) -> u32 {
        self.reads_since_write
    }

    /// Recorded events, oldest first, with their sequence numbers.
    pub fn events(&self) -> impl Iterator<Item = (u64, IrqEvent)> + '_ {
        let n = self.seq.min(TRACE_LEN as u64);
        (self.seq - n..self.seq).map(|i| (i, self.trace[(i % TRACE_LEN as u64) as usize]))
    }

    /// Multi-line state report: every redirection entry with its input line, then the event trace.
    pub fn diag(&self, out: &mut dyn core::fmt::Write) -> core::fmt::Result {
        writeln!(
            out,
            "ioapic: {} events, {} redirection reads since the last write",
            self.seq, self.reads_since_write
        )?;
        for pin in 0..PINS {
            let r = self.redir[pin];
            writeln!(
                out,
                "ioapic pin {pin}: rte={r:#018x} vec={:#04x} {} {}{} line={} latched={}",
                r as u8,
                if r & LEVEL != 0 { "level" } else { "edge" },
                if r & MASK != 0 { "masked" } else { "unmasked" },
                if r & REMOTE_IRR != 0 {
                    " remote-irr"
                } else {
                    ""
                },
                self.line[pin] as u8,
                self.latched[pin] as u8,
            )?;
        }
        for (i, e) in self.events() {
            match e {
                IrqEvent::None => {}
                IrqEvent::Line { pin, high, latched } => writeln!(
                    out,
                    "ioapic ev {i}: line pin {pin} -> {}{}",
                    high as u8,
                    if latched { " (latched, masked)" } else { "" }
                )?,
                IrqEvent::Deliver {
                    pin,
                    vector,
                    level,
                    why,
                } => writeln!(
                    out,
                    "ioapic ev {i}: deliver pin {pin} vec {vector:#04x} {} ({})",
                    if level { "level" } else { "edge" },
                    match why {
                        b'e' => "eoi re-delivery",
                        b'u' => "unmask",
                        _ => "line",
                    }
                )?,
                IrqEvent::Eoi { vector, pin } => match pin {
                    Some(p) => {
                        writeln!(out, "ioapic ev {i}: eoi vec {vector:#04x} clears pin {p}")?
                    }
                    None => writeln!(out, "ioapic ev {i}: eoi vec {vector:#04x} (no pin)")?,
                },
                IrqEvent::Rte {
                    pin,
                    high_half,
                    rte,
                } => writeln!(
                    out,
                    "ioapic ev {i}: write pin {pin} {} -> rte={rte:#018x}",
                    if high_half { "hi" } else { "lo" }
                )?,
            }
        }
        Ok(())
    }

    fn delivery(&self, pin: usize) -> Delivery {
        let r = self.redir[pin];
        Delivery {
            vector: r as u8,
            mode: ((r >> 8) & 7) as u8,
            dest: (r >> 56) as u8,
            logical: r & (1 << 11) != 0,
            level: r & LEVEL != 0,
        }
    }

    /// Change the level of an input pin; returns an interrupt to deliver, if any.
    pub fn set_line(&mut self, pin: usize, high: bool) -> Option<Delivery> {
        if pin >= PINS {
            return None;
        }
        let was = self.line[pin];
        self.line[pin] = high;
        let r = self.redir[pin];
        if !high {
            self.latched[pin] = false;
        }
        if r & MASK != 0 {
            // a rising edge while masked is not lost: it is delivered at unmask (otherwise a
            // device that raised its line before the guest driver unmasked it would stay high
            // with no further edge, and the guest would never see the interrupt)
            self.latched[pin] |= high && !was;
            if high != was {
                self.record(IrqEvent::Line {
                    pin: pin as u8,
                    high,
                    latched: high,
                });
            }
            return None;
        }
        if high != was {
            self.record(IrqEvent::Line {
                pin: pin as u8,
                high,
                latched: false,
            });
        }
        if r & LEVEL != 0 {
            if high && r & REMOTE_IRR == 0 {
                self.redir[pin] |= REMOTE_IRR;
                return Some(self.deliver(pin, b'l'));
            }
            None
        } else if high && !was {
            Some(self.deliver(pin, b'l'))
        } else {
            None
        }
    }

    /// EOI broadcast for a level-triggered `vector`. Re-delivers if the line is still high.
    pub fn eoi(&mut self, vector: u8) -> Option<Delivery> {
        let mut matched = false;
        for pin in 0..PINS {
            let r = self.redir[pin];
            if r & LEVEL != 0 && r & REMOTE_IRR != 0 && r as u8 == vector {
                self.redir[pin] &= !REMOTE_IRR;
                self.record(IrqEvent::Eoi {
                    vector,
                    pin: Some(pin as u8),
                });
                if self.line[pin] && self.redir[pin] & MASK == 0 {
                    self.redir[pin] |= REMOTE_IRR;
                    return Some(self.deliver(pin, b'e'));
                }
                matched = true;
            }
        }
        if !matched {
            self.record(IrqEvent::Eoi { vector, pin: None });
        }
        None
    }

    pub fn mmio_read(&mut self, off: u64) -> u32 {
        match off {
            0x00 => self.sel as u32,
            0x10 => {
                if (0x10..=0x3F).contains(&self.sel) {
                    self.reads_since_write = self.reads_since_write.saturating_add(1);
                }
                self.read_reg(self.sel)
            }
            _ => 0,
        }
    }

    /// Returns a delivery if the write unmasked/changed a pin whose level line is high.
    pub fn mmio_write(&mut self, off: u64, val: u32) -> Option<Delivery> {
        match off {
            0x00 => {
                self.sel = val as u8;
                None
            }
            0x10 => {
                self.reads_since_write = 0;
                self.write_reg(self.sel, val)
            }
            _ => None,
        }
    }

    fn read_reg(&self, sel: u8) -> u32 {
        match sel {
            0 => (self.id as u32) << 24,
            1 => ((PINS as u32 - 1) << 16) | 0x11,
            2 => (self.id as u32) << 24,
            0x10..=0x3F => {
                let pin = (sel as usize - 0x10) / 2;
                if pin >= PINS {
                    return 0;
                }
                // guest-chosen index: keep the speculative access in bounds (I12)
                let pin = fv_arch::nospec::index(pin, PINS);
                let r = self.redir[pin];
                if sel & 1 == 0 {
                    r as u32
                } else {
                    (r >> 32) as u32
                }
            }
            _ => 0,
        }
    }

    fn write_reg(&mut self, sel: u8, val: u32) -> Option<Delivery> {
        match sel {
            0 => {
                self.id = (val >> 24) as u8;
                None
            }
            0x10..=0x3F => {
                let pin = (sel as usize - 0x10) / 2;
                if pin >= PINS {
                    return None;
                }
                let pin = fv_arch::nospec::index(pin, PINS);
                let old = self.redir[pin];
                let mut r = old;
                if sel & 1 == 0 {
                    r = (r & !0xFFFF_FFFF)
                        | (val as u64 & WRITABLE & 0xFFFF_FFFF)
                        | (old & REMOTE_IRR);
                } else {
                    r = (r & 0xFFFF_FFFF) | ((val as u64) << 32 & WRITABLE);
                }
                self.redir[pin] = r;
                // switching to edge clears remote IRR
                if r & LEVEL == 0 {
                    self.redir[pin] &= !REMOTE_IRR;
                }
                self.record(IrqEvent::Rte {
                    pin: pin as u8,
                    high_half: sel & 1 != 0,
                    rte: self.redir[pin],
                });
                // unmasking an edge pin whose edge came while it was masked delivers it now
                if old & MASK != 0
                    && r & MASK == 0
                    && r & LEVEL == 0
                    && self.latched[pin]
                    && self.line[pin]
                {
                    self.latched[pin] = false;
                    return Some(self.deliver(pin, b'u'));
                }
                // unmasking a level pin whose line is high delivers now
                if old & MASK != 0
                    && r & MASK == 0
                    && r & LEVEL != 0
                    && self.line[pin]
                    && r & REMOTE_IRR == 0
                {
                    self.redir[pin] |= REMOTE_IRR;
                    return Some(self.deliver(pin, b'u'));
                }
                None
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn program(io: &mut IoApic, pin: u8, vector: u8, level: bool, masked: bool) {
        io.mmio_write(0, 0x10 + 2 * pin as u32);
        let mut lo = vector as u32;
        if level {
            lo |= 1 << 15;
        }
        if masked {
            lo |= 1 << 16;
        }
        io.mmio_write(0x10, lo);
        io.mmio_write(0, 0x11 + 2 * pin as u32);
        io.mmio_write(0x10, 0); // dest apic 0
    }

    #[test]
    fn identification() {
        let mut io = IoApic::new();
        io.mmio_write(0, 1);
        assert_eq!(io.mmio_read(0x10), ((PINS as u32 - 1) << 16) | 0x11);
        // all pins masked after reset
        io.mmio_write(0, 0x10);
        assert_eq!(io.mmio_read(0x10) & (1 << 16), 1 << 16);
    }

    #[test]
    fn edge_raised_while_masked_is_delivered_at_unmask() {
        let mut io = IoApic::new();
        program(&mut io, 5, 0x20, false, true);
        assert_eq!(io.set_line(5, true), None, "masked");
        assert_eq!(io.set_line(5, true), None);
        // unmask: the edge that came earlier is delivered once
        io.mmio_write(0, 0x10 + 10);
        let d = io.mmio_write(0x10, 0x20);
        assert_eq!(d.map(|d| d.vector), Some(0x20));
        io.mmio_write(0, 0x10 + 10);
        assert_eq!(io.mmio_write(0x10, 0x20 | (1 << 16)), None);
        assert_eq!(io.mmio_write(0x10, 0x20), None, "only once");
        // a line that went low again in between delivers nothing
        let mut io = IoApic::new();
        program(&mut io, 5, 0x20, false, true);
        io.set_line(5, true);
        io.set_line(5, false);
        io.mmio_write(0, 0x10 + 10);
        assert_eq!(io.mmio_write(0x10, 0x20), None);
    }

    #[test]
    fn edge_triggered_delivers_on_rising_edge_only() {
        let mut io = IoApic::new();
        assert_eq!(io.set_line(4, true), None, "masked");
        program(&mut io, 4, 0x34, false, false);
        io.set_line(4, false);
        let d = io.set_line(4, true).unwrap();
        assert_eq!((d.vector, d.level, d.dest), (0x34, false, 0));
        assert_eq!(io.set_line(4, true), None, "no new edge");
    }

    #[test]
    fn level_triggered_remote_irr_cycle() {
        let mut io = IoApic::new();
        program(&mut io, 6, 0x50, true, false);
        let d = io.set_line(6, true).unwrap();
        assert!(d.level);
        // line stays high but remote IRR blocks a second delivery
        assert_eq!(io.set_line(6, true), None);
        io.mmio_write(0, 0x10 + 12);
        assert!(io.mmio_read(0x10) & (1 << 14) != 0);
        // EOI with line still high: re-delivered
        assert_eq!(io.eoi(0x50).unwrap().vector, 0x50);
        // line drops, EOI: nothing more
        io.set_line(6, false);
        assert_eq!(io.eoi(0x50), None);
        io.mmio_write(0, 0x10 + 12);
        assert_eq!(io.mmio_read(0x10) & (1 << 14), 0);
    }

    #[test]
    fn unmask_with_asserted_level_delivers() {
        let mut io = IoApic::new();
        program(&mut io, 5, 0x41, true, true);
        assert_eq!(io.set_line(5, true), None);
        io.mmio_write(0, 0x10 + 10);
        let d = io.mmio_write(0x10, 0x41 | (1 << 15));
        assert_eq!(d.unwrap().vector, 0x41);
    }

    #[test]
    fn trace_records_changes_and_diag_reports_them() {
        let mut io = IoApic::new();
        program(&mut io, 5, 0x21, false, false);
        io.set_line(5, true);
        io.set_line(5, true); // no change: not recorded
        io.set_line(5, false);
        let ev: std::vec::Vec<_> = io.events().map(|(_, e)| e).collect();
        assert_eq!(
            ev[ev.len() - 3..],
            [
                IrqEvent::Line {
                    pin: 5,
                    high: true,
                    latched: false
                },
                IrqEvent::Deliver {
                    pin: 5,
                    vector: 0x21,
                    level: false,
                    why: b'l'
                },
                IrqEvent::Line {
                    pin: 5,
                    high: false,
                    latched: false
                },
            ]
        );
        let mut s = std::string::String::new();
        io.diag(&mut s).unwrap();
        assert!(
            s.contains(
                "ioapic pin 5: rte=0x0000000000000021 vec=0x21 edge unmasked line=0 latched=0"
            ),
            "{s}"
        );
        assert!(s.contains("deliver pin 5 vec 0x21 edge (line)"), "{s}");
        // the ring keeps the last TRACE_LEN events
        for _ in 0..TRACE_LEN {
            io.set_line(6, true);
            io.set_line(6, false);
        }
        assert_eq!(io.events().count(), TRACE_LEN);
        assert_eq!(io.events().next().unwrap().0, io.seq - TRACE_LEN as u64);
    }

    #[test]
    fn poll_streak_counts_redirection_reads_until_a_write() {
        let mut io = IoApic::new();
        program(&mut io, 5, 0x21, false, false);
        assert_eq!(io.poll_streak(), 0);
        io.mmio_write(0, 0x10 + 10);
        for _ in 0..3 {
            io.mmio_read(0x10);
        }
        io.mmio_read(0); // IOREGSEL read does not count
        io.mmio_write(0, 0x10 + 10); // selecting is no write: a polling guest selects every time
        io.mmio_read(0x10);
        assert_eq!(io.poll_streak(), 4);
        io.mmio_write(0, 1);
        io.mmio_read(0x10); // version register does not count
        assert_eq!(io.poll_streak(), 4);
        io.mmio_write(0, 0);
        io.mmio_write(0x10, 0x0100_0000); // IOWIN write ends the streak
        assert_eq!(io.poll_streak(), 0);
    }

    #[test]
    fn out_of_range_accesses_are_harmless() {
        let mut io = IoApic::new();
        io.mmio_write(0, 0xFF);
        assert_eq!(io.mmio_read(0x10), 0);
        assert_eq!(io.mmio_write(0x10, 0xFFFF_FFFF), None);
        assert_eq!(io.set_line(99, true), None);
        assert_eq!(io.mmio_read(0x77), 0);
    }
}
