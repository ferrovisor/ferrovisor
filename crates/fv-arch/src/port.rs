//! Port I/O behind a trait so device models and the UART driver are host-testable.

pub trait PortIo {
    fn inb(&mut self, port: u16) -> u8;
    fn outb(&mut self, port: u16, val: u8);
}

/// Real port I/O (ring 0 only).
#[derive(Clone, Copy, Default)]
pub struct HwPort;

impl PortIo for HwPort {
    #[inline]
    fn inb(&mut self, port: u16) -> u8 {
        inb(port)
    }
    #[inline]
    fn outb(&mut self, port: u16, val: u8) {
        outb(port, val)
    }
}

#[inline]
pub fn outb(port: u16, val: u8) {
    // SAFETY: `out` has no memory effects; callers choose legitimate ports. Running at
    // CPL0 (the hypervisor) is a precondition of the whole crate.
    unsafe {
        core::arch::asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags))
    };
}

#[inline]
pub fn inb(port: u16) -> u8 {
    let v: u8;
    // SAFETY: see `outb`.
    unsafe {
        core::arch::asm!("in al, dx", in("dx") port, out("al") v, options(nomem, nostack, preserves_flags))
    };
    v
}

#[inline]
pub fn inl(port: u16) -> u32 {
    let v: u32;
    // SAFETY: see `outb`.
    unsafe {
        core::arch::asm!("in eax, dx", in("dx") port, out("eax") v, options(nomem, nostack, preserves_flags))
    };
    v
}

#[inline]
pub fn inw(port: u16) -> u16 {
    let v: u16;
    // SAFETY: see `outb`.
    unsafe {
        core::arch::asm!("in ax, dx", in("dx") port, out("ax") v, options(nomem, nostack, preserves_flags))
    };
    v
}

#[inline]
pub fn outw(port: u16, val: u16) {
    // SAFETY: see `outb`.
    unsafe {
        core::arch::asm!("out dx, ax", in("dx") port, in("ax") val, options(nomem, nostack, preserves_flags))
    };
}
