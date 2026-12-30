//! 16550A UART model (COM1, ADR-007): THR/RBR/IER/IIR/FCR/LCR/MCR/LSR/MSR/SCR + DLAB
//! divisor latch. Transmit is instantaneous; the byte is handed to the caller.

pub const THR: u16 = 0;
pub const IER: u16 = 1;
pub const IIR: u16 = 2;
pub const LCR: u16 = 3;
pub const MCR: u16 = 4;
pub const LSR: u16 = 5;
pub const MSR: u16 = 6;
pub const SCR: u16 = 7;

const LSR_DR: u8 = 1;
const LSR_THRE: u8 = 1 << 5;
const LSR_TEMT: u8 = 1 << 6;
const IER_RDI: u8 = 1;
const IER_THRI: u8 = 2;

#[derive(Debug, Clone)]
pub struct Uart16550 {
    ier: u8,
    lcr: u8,
    mcr: u8,
    scr: u8,
    dll: u8,
    dlm: u8,
    fcr: u8,
    /// THR-empty interrupt is pending until IIR is read (or THR written)
    thri_pending: bool,
    rx: [u8; 16],
    rx_len: usize,
}

impl Default for Uart16550 {
    fn default() -> Self {
        Self::new()
    }
}

impl Uart16550 {
    pub const fn new() -> Self {
        Self {
            ier: 0,
            lcr: 0,
            mcr: 0,
            scr: 0,
            dll: 0,
            dlm: 0,
            fcr: 0,
            thri_pending: false,
            rx: [0; 16],
            rx_len: 0,
        }
    }

    fn dlab(&self) -> bool {
        self.lcr & 0x80 != 0
    }
    fn loopback(&self) -> bool {
        self.mcr & 0x10 != 0
    }

    fn msr(&self) -> u8 {
        if self.loopback() {
            // CTS<-RTS, DSR<-DTR, RI<-OUT1, DCD<-OUT2 (SDM-style 16550 loopback wiring)
            let mut m = 0;
            if self.mcr & 2 != 0 {
                m |= 0x10;
            }
            if self.mcr & 1 != 0 {
                m |= 0x20;
            }
            if self.mcr & 4 != 0 {
                m |= 0x40;
            }
            if self.mcr & 8 != 0 {
                m |= 0x80;
            }
            m
        } else {
            0xB0 // DCD|DSR|CTS asserted: a connected terminal
        }
    }

    /// Level of the interrupt line (to the IOAPIC pin).
    pub fn irq_level(&self) -> bool {
        // OUT2 gates the interrupt output on a PC
        (self.mcr & 8 != 0 || self.loopback())
            && ((self.ier & IER_RDI != 0 && self.rx_len > 0)
                || (self.ier & IER_THRI != 0 && self.thri_pending))
    }

    pub fn push_rx(&mut self, b: u8) {
        if self.rx_len < self.rx.len() {
            self.rx[self.rx_len] = b;
            self.rx_len += 1;
        }
    }

    /// Port read at register offset 0..=7.
    pub fn read(&mut self, reg: u16) -> u8 {
        match reg & 7 {
            THR if self.dlab() => self.dll,
            THR => {
                if self.rx_len > 0 {
                    let b = self.rx[0];
                    self.rx.copy_within(1..self.rx_len, 0);
                    self.rx_len -= 1;
                    b
                } else {
                    0
                }
            }
            IER if self.dlab() => self.dlm,
            IER => self.ier,
            IIR => {
                let fifo = if self.fcr & 1 != 0 { 0xC0 } else { 0 };
                if self.ier & IER_RDI != 0 && self.rx_len > 0 {
                    fifo | 0x04
                } else if self.ier & IER_THRI != 0 && self.thri_pending {
                    self.thri_pending = false; // reading IIR clears the THRE interrupt
                    fifo | 0x02
                } else {
                    fifo | 0x01
                }
            }
            LCR => self.lcr,
            MCR => self.mcr,
            LSR => LSR_THRE | LSR_TEMT | if self.rx_len > 0 { LSR_DR } else { 0 },
            MSR => self.msr(),
            _ => self.scr,
        }
    }

    /// Port write; a transmitted byte is passed to `tx`.
    pub fn write(&mut self, reg: u16, val: u8, tx: &mut impl FnMut(u8)) {
        match reg & 7 {
            THR if self.dlab() => self.dll = val,
            THR => {
                if self.loopback() {
                    self.push_rx(val);
                } else {
                    tx(val);
                }
                self.thri_pending = true;
            }
            IER if self.dlab() => self.dlm = val,
            IER => {
                let enabling = val & IER_THRI != 0 && self.ier & IER_THRI == 0;
                self.ier = val & 0x0F;
                if enabling {
                    self.thri_pending = true; // THR is empty: interrupt right away
                }
            }
            IIR => self.fcr = val & 0xC9, // FCR: keep enable + trigger bits
            LCR => self.lcr = val,
            MCR => self.mcr = val & 0x1F,
            LSR | MSR => {}
            _ => self.scr = val,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn transmit_and_status() {
        let mut u = Uart16550::new();
        let mut out = Vec::new();
        for b in b"hi" {
            u.write(THR, *b, &mut |c| out.push(c));
        }
        assert_eq!(out, b"hi");
        assert_eq!(u.read(LSR) & 0x60, 0x60);
        assert_eq!(u.read(LSR) & 1, 0);
    }

    #[test]
    fn divisor_latch_and_scratch() {
        let mut u = Uart16550::new();
        let mut sink = |_| panic!("no tx expected");
        u.write(LCR, 0x80, &mut sink);
        u.write(THR, 0x01, &mut sink);
        u.write(IER, 0x00, &mut sink);
        assert_eq!((u.read(THR), u.read(IER)), (1, 0));
        u.write(LCR, 0x03, &mut sink);
        u.write(SCR, 0xA5, &mut sink);
        assert_eq!(u.read(SCR), 0xA5);
        assert_eq!(u.read(LCR), 3);
    }

    #[test]
    fn linux_autoconfig_loopback_probe() {
        // serial8250_autoconfig: MCR = LOOP | 0x0A, then (MSR & 0xF0) must be 0x90
        let mut u = Uart16550::new();
        u.write(MCR, 0x10 | 0x0A, &mut |_| {});
        assert_eq!(u.read(MSR) & 0xF0, 0x90);
        // loopback data path
        u.write(THR, 0x42, &mut |_| {
            panic!("loopback must not reach the sink")
        });
        assert_eq!(u.read(LSR) & 1, 1);
        assert_eq!(u.read(THR), 0x42);
        // FIFO detection: enabling FIFOs shows up in IIR bits 7:6
        u.write(MCR, 0x03, &mut |_| {});
        u.write(IIR, 0x01, &mut |_| {});
        assert_eq!(u.read(IIR) & 0xC0, 0xC0);
    }

    #[test]
    fn thre_interrupt_cycle() {
        let mut u = Uart16550::new();
        u.write(MCR, 0x08, &mut |_| {}); // OUT2
        assert!(!u.irq_level());
        u.write(IER, 0x02, &mut |_| {});
        assert!(u.irq_level());
        assert_eq!(u.read(IIR) & 0x0F, 0x02);
        assert!(!u.irq_level(), "reading IIR acknowledges THRE");
        assert_eq!(u.read(IIR) & 0x0F, 0x01);
        u.write(THR, b'x', &mut |_| {});
        assert!(u.irq_level());
    }

    #[test]
    fn rx_interrupt() {
        let mut u = Uart16550::new();
        u.write(MCR, 0x08, &mut |_| {});
        u.write(IER, 0x01, &mut |_| {});
        u.push_rx(b'a');
        assert!(u.irq_level());
        assert_eq!(u.read(IIR) & 0x0F, 0x04);
        assert_eq!(u.read(THR), b'a');
        assert!(!u.irq_level());
    }
}
