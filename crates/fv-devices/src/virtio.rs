//! virtio-mmio transport, version 2 (virtio 1.2 §4.2) and the device trait the device models
//! (console, blk, net) implement.

use crate::virtq::{QueueError, Virtq};
use alloc::boxed::Box;
use alloc::vec::Vec;
use fv_mm::GuestMemory;

pub const MAGIC: u32 = 0x7472_6976; // "virt"
pub const VERSION: u32 = 2;
pub const VENDOR: u32 = 0x4656_5648; // "FVVH"
pub const MMIO_SIZE: u64 = 0x1000;

// device ids (virtio 1.2 §5)
pub const ID_NET: u32 = 1;
pub const ID_BLK: u32 = 2;
pub const ID_CONSOLE: u32 = 3;

// feature bits
pub const F_VERSION_1: u64 = 1 << 32;

// status bits (§2.1)
pub const S_ACKNOWLEDGE: u32 = 1;
pub const S_DRIVER: u32 = 2;
pub const S_DRIVER_OK: u32 = 4;
pub const S_FEATURES_OK: u32 = 8;
pub const S_NEEDS_RESET: u32 = 0x40;
pub const S_FAILED: u32 = 0x80;

// interrupt status bits
pub const INT_USED: u32 = 1;
pub const INT_CONFIG: u32 = 2;

// register offsets (§4.2.2)
const R_MAGIC: u64 = 0x000;
const R_VERSION: u64 = 0x004;
const R_DEVICE_ID: u64 = 0x008;
const R_VENDOR_ID: u64 = 0x00C;
const R_DEV_FEATURES: u64 = 0x010;
const R_DEV_FEATURES_SEL: u64 = 0x014;
const R_DRV_FEATURES: u64 = 0x020;
const R_DRV_FEATURES_SEL: u64 = 0x024;
const R_QUEUE_SEL: u64 = 0x030;
const R_QUEUE_NUM_MAX: u64 = 0x034;
const R_QUEUE_NUM: u64 = 0x038;
const R_QUEUE_READY: u64 = 0x044;
const R_QUEUE_NOTIFY: u64 = 0x050;
const R_INT_STATUS: u64 = 0x060;
const R_INT_ACK: u64 = 0x064;
const R_STATUS: u64 = 0x070;
const R_QUEUE_DESC_LO: u64 = 0x080;
const R_QUEUE_DESC_HI: u64 = 0x084;
const R_QUEUE_DRIVER_LO: u64 = 0x090;
const R_QUEUE_DRIVER_HI: u64 = 0x094;
const R_QUEUE_DEVICE_LO: u64 = 0x0A0;
const R_QUEUE_DEVICE_HI: u64 = 0x0A4;
const R_CONFIG_GEN: u64 = 0x0FC;
const R_CONFIG: u64 = 0x100;

/// Work one notification may do (ADR-034): the hypervisor runs device models inside a VM
/// exit with interrupts off, so a queue is processed in batches. A device stops after this many
/// chains (or [`NOTIFY_BUDGET_BYTES`] of data, whichever comes first, at least one chain); the
/// transport reports the rest through [`VirtioMmio::has_work`] and the hypervisor continues before
/// the next VM entry.
pub const NOTIFY_BUDGET_CHAINS: usize = 32;
pub const NOTIFY_BUDGET_BYTES: usize = 1 << 20;

/// What a device model provides to the transport.
pub trait VirtioDevice: Send {
    fn device_id(&self) -> u32;
    /// For the hypervisor to reach device-specific state (console output, statistics).
    fn as_any(&mut self) -> &mut dyn core::any::Any;
    /// Device feature bits offered (64-bit space; must include [`F_VERSION_1`]).
    fn features(&self) -> u64;
    fn num_queues(&self) -> usize;
    fn queue_max(&self, q: usize) -> u16;
    /// Read device config space; bytes past the end read as 0.
    fn config_read(&self, off: u64, out: &mut [u8]);
    fn config_write(&mut self, _off: u64, _data: &[u8]) {}
    fn reset(&mut self) {}
    /// A copy of this device's state for a forked VM (`None` = device cannot be forked).
    fn fork(&self) -> Option<Box<dyn VirtioDevice>> {
        None
    }
    /// Does the device use up queue `q` by itself? Not a receive queue: the driver fills it with empty buffers, which wait
    /// there until data comes in. They are no work that is left ([`VirtioMmio::has_work`]).
    fn drains(&self, _q: usize) -> bool {
        true
    }
    /// The driver kicked queue `q`. Returns true if the interrupt line should be raised
    /// (used buffers were published and the driver did not suppress interrupts).
    fn notify(
        &mut self,
        q: usize,
        queues: &mut [Virtq],
        mem: &mut dyn GuestMemory,
    ) -> Result<bool, QueueError>;
}

pub struct VirtioMmio {
    pub dev: Box<dyn VirtioDevice>,
    status: u32,
    dev_feat_sel: u32,
    drv_feat_sel: u32,
    drv_features: u64,
    queue_sel: u32,
    queues: Vec<Virtq>,
    int_status: u32,
    config_gen: u32,
    pub notifies: u64,
}

fn bytes_of(v: u32, off: u64, size: usize) -> u32 {
    let sh = 8 * (off & 3) as u32;
    let m = if size >= 4 {
        u32::MAX
    } else {
        (1u32 << (8 * size)) - 1
    };
    (v >> sh) & m
}

impl VirtioMmio {
    /// Copy transport registers, queues and device state (snapshot/fork, P1.10).
    pub fn try_fork(&self) -> Option<VirtioMmio> {
        Some(VirtioMmio {
            dev: self.dev.fork()?,
            status: self.status,
            dev_feat_sel: self.dev_feat_sel,
            drv_feat_sel: self.drv_feat_sel,
            drv_features: self.drv_features,
            queue_sel: self.queue_sel,
            queues: self.queues.clone(),
            int_status: self.int_status,
            config_gen: self.config_gen,
            notifies: self.notifies,
        })
    }

    pub fn new(dev: Box<dyn VirtioDevice>) -> Self {
        let n = dev.num_queues();
        VirtioMmio {
            dev,
            status: 0,
            dev_feat_sel: 0,
            drv_feat_sel: 0,
            drv_features: 0,
            queue_sel: 0,
            queues: (0..n).map(|_| Virtq::new()).collect(),
            int_status: 0,
            config_gen: 0,
            notifies: 0,
        }
    }

    /// State of the (level-style) interrupt line.
    pub fn irq_level(&self) -> bool {
        self.int_status != 0
    }

    pub fn status(&self) -> u32 {
        self.status
    }

    pub fn needs_reset(&self) -> bool {
        self.status & S_NEEDS_RESET != 0
    }

    fn reset(&mut self) {
        self.status = 0;
        self.drv_features = 0;
        self.dev_feat_sel = 0;
        self.drv_feat_sel = 0;
        self.queue_sel = 0;
        self.int_status = 0;
        for q in &mut self.queues {
            q.reset();
        }
        self.dev.reset();
    }

    fn cur_queue(&mut self) -> Option<&mut Virtq> {
        fv_arch::nospec::get_mut(&mut self.queues, self.queue_sel as usize)
    }

    /// Guest MMIO read of `size` bytes (1, 2, 4) at `off`.
    pub fn read(&self, off: u64, size: usize) -> u32 {
        if off >= R_CONFIG {
            let mut b = [0u8; 4];
            let n = size.min(4);
            self.dev.config_read(off - R_CONFIG, &mut b[..n]);
            return u32::from_le_bytes(b);
        }
        let aligned = off & !3;
        let v = match aligned {
            R_MAGIC => MAGIC,
            R_VERSION => VERSION,
            R_DEVICE_ID => self.dev.device_id(),
            R_VENDOR_ID => VENDOR,
            R_DEV_FEATURES => {
                let f = self.dev.features();
                match self.dev_feat_sel {
                    0 => f as u32,
                    1 => (f >> 32) as u32,
                    _ => 0,
                }
            }
            R_QUEUE_NUM_MAX => match fv_arch::nospec::get(&self.queues, self.queue_sel as usize) {
                Some(_) => self.dev.queue_max(self.queue_sel as usize) as u32,
                None => 0,
            },
            R_QUEUE_READY => fv_arch::nospec::get(&self.queues, self.queue_sel as usize)
                .map(|q| q.ready as u32)
                .unwrap_or(0),
            R_INT_STATUS => self.int_status,
            R_STATUS => self.status,
            R_CONFIG_GEN => self.config_gen,
            _ => 0, // write-only or reserved registers read as 0
        };
        bytes_of(v, off, size)
    }

    /// Guest MMIO write. Returns the queue index if the driver kicked a queue.
    pub fn write(&mut self, off: u64, size: usize, val: u32) -> Option<usize> {
        if off >= R_CONFIG {
            let b = val.to_le_bytes();
            self.dev.config_write(off - R_CONFIG, &b[..size.min(4)]);
            return None;
        }
        if size != 4 || off & 3 != 0 {
            return None; // the register file only accepts aligned 32-bit writes
        }
        match off {
            R_DEV_FEATURES_SEL => self.dev_feat_sel = val,
            R_DRV_FEATURES_SEL => self.drv_feat_sel = val,
            R_DRV_FEATURES => match self.drv_feat_sel {
                0 => self.drv_features = (self.drv_features & !0xFFFF_FFFF) | val as u64,
                1 => self.drv_features = (self.drv_features & 0xFFFF_FFFF) | ((val as u64) << 32),
                _ => {}
            },
            R_QUEUE_SEL => self.queue_sel = val,
            R_QUEUE_NUM => {
                let max = self.dev.queue_max(self.queue_sel as usize);
                if let Some(q) = self.cur_queue() {
                    if val <= max as u32 && Virtq::valid_size(val as u16) {
                        q.size = val as u16;
                    }
                }
            }
            R_QUEUE_READY => {
                if let Some(q) = self.cur_queue() {
                    q.ready = val & 1 != 0 && Virtq::valid_size(q.size);
                }
            }
            R_QUEUE_DESC_LO => self.set_addr(|q| &mut q.desc, val, false),
            R_QUEUE_DESC_HI => self.set_addr(|q| &mut q.desc, val, true),
            R_QUEUE_DRIVER_LO => self.set_addr(|q| &mut q.avail, val, false),
            R_QUEUE_DRIVER_HI => self.set_addr(|q| &mut q.avail, val, true),
            R_QUEUE_DEVICE_LO => self.set_addr(|q| &mut q.used, val, false),
            R_QUEUE_DEVICE_HI => self.set_addr(|q| &mut q.used, val, true),
            R_QUEUE_NOTIFY => {
                self.notifies += 1;
                if (val as usize) < self.queues.len() && self.status & S_DRIVER_OK != 0 {
                    return Some(val as usize);
                }
            }
            R_INT_ACK => self.int_status &= !val,
            R_STATUS => self.write_status(val),
            _ => {}
        }
        None
    }

    fn set_addr(&mut self, f: impl Fn(&mut Virtq) -> &mut u64, val: u32, high: bool) {
        if let Some(q) = self.cur_queue() {
            if q.ready {
                return; // not allowed while the queue is live
            }
            let a = f(q);
            *a = if high {
                (*a & 0xFFFF_FFFF) | ((val as u64) << 32)
            } else {
                (*a & !0xFFFF_FFFF) | val as u64
            };
        }
    }

    fn write_status(&mut self, val: u32) {
        if val == 0 {
            self.reset();
            return;
        }
        let mut new = val;
        // FEATURES_OK is only accepted if the driver selected a subset of our features
        // including VERSION_1 (§3.1.1 step 6).
        if new & S_FEATURES_OK != 0 && self.status & S_FEATURES_OK == 0 {
            let ok = self.drv_features & !self.dev.features() == 0
                && self.drv_features & F_VERSION_1 != 0;
            if !ok {
                new &= !S_FEATURES_OK;
            }
        }
        // DRIVER_OK requires FEATURES_OK to have been set and kept
        if new & S_DRIVER_OK != 0 && new & S_FEATURES_OK == 0 {
            new &= !S_DRIVER_OK;
        }
        // the device owns NEEDS_RESET; the driver cannot clear it except by resetting
        self.status = new | (self.status & S_NEEDS_RESET);
    }

    /// Is work left on queue `q` (budget exhausted, more chains available)? While there is, the vCPU does not sleep.
    pub fn has_work(&self, q: usize, mem: &dyn GuestMemory) -> bool {
        !self.needs_reset()
            && self.dev.drains(q)
            && self
                .queues
                .get(q)
                .is_some_and(|x| x.has_work(mem).unwrap_or(false))
    }

    /// Run the device model for a kicked queue. Returns true if the IRQ line changed to
    /// asserted (`irq_level()` is the authoritative level).
    pub fn process(&mut self, q: usize, mem: &mut dyn GuestMemory) -> bool {
        let before = self.irq_level();
        match self.dev.notify(q, &mut self.queues, mem) {
            Ok(true) => self.int_status |= INT_USED,
            Ok(false) => {}
            Err(e) => {
                // a broken queue only disables this device (§2.1.2 DEVICE_NEEDS_RESET)
                log_queue_error(e);
                self.status |= S_NEEDS_RESET;
                self.int_status |= INT_CONFIG;
                self.config_gen = self.config_gen.wrapping_add(1);
            }
        }
        !before && self.irq_level()
    }
}

fn log_queue_error(_e: QueueError) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtq::testutil::*;
    use crate::virtq::DESC_F_WRITE;

    /// echo device: copies each readable chain into its writable buffers
    struct Echo {
        seen: u32,
    }
    impl VirtioDevice for Echo {
        fn device_id(&self) -> u32 {
            99
        }
        fn as_any(&mut self) -> &mut dyn core::any::Any {
            self
        }
        fn features(&self) -> u64 {
            F_VERSION_1 | 1 << 5
        }
        fn num_queues(&self) -> usize {
            1
        }
        fn queue_max(&self, _: usize) -> u16 {
            8
        }
        fn config_read(&self, off: u64, out: &mut [u8]) {
            for (i, b) in out.iter_mut().enumerate() {
                *b = (off as u8).wrapping_add(i as u8);
            }
        }
        fn notify(
            &mut self,
            q: usize,
            queues: &mut [Virtq],
            mem: &mut dyn GuestMemory,
        ) -> Result<bool, QueueError> {
            let mut any = false;
            while let Some(c) = queues[q].pop(mem)? {
                let mut buf = [0u8; 64];
                let n = c.read_into(mem, &mut buf)?;
                let w = c.write_from(mem, &buf[..n])?;
                queues[q].push_used(mem, c.head, w as u32)?;
                self.seen += 1;
                any = true;
            }
            Ok(any && queues[q].wants_interrupt(mem))
        }
    }

    fn w(d: &mut VirtioMmio, off: u64, v: u32) -> Option<usize> {
        d.write(off, 4, v)
    }

    /// Drive the full initialization sequence like a Linux driver.
    fn init(d: &mut VirtioMmio, accept: u64) {
        w(d, R_STATUS, S_ACKNOWLEDGE);
        w(d, R_STATUS, S_ACKNOWLEDGE | S_DRIVER);
        w(d, R_DRV_FEATURES_SEL, 0);
        w(d, R_DRV_FEATURES, accept as u32);
        w(d, R_DRV_FEATURES_SEL, 1);
        w(d, R_DRV_FEATURES, (accept >> 32) as u32);
        w(d, R_STATUS, S_ACKNOWLEDGE | S_DRIVER | S_FEATURES_OK);
    }

    fn setup_queue(d: &mut VirtioMmio) {
        w(d, R_QUEUE_SEL, 0);
        assert_eq!(d.read(R_QUEUE_NUM_MAX, 4), 8);
        w(d, R_QUEUE_NUM, 8);
        w(d, R_QUEUE_DESC_LO, DESC as u32);
        w(d, R_QUEUE_DRIVER_LO, AVAIL as u32);
        w(d, R_QUEUE_DEVICE_LO, USED as u32);
        w(d, R_QUEUE_READY, 1);
    }

    #[test]
    fn identification_registers() {
        let d = VirtioMmio::new(Box::new(Echo { seen: 0 }));
        assert_eq!(d.read(R_MAGIC, 4), MAGIC);
        assert_eq!(d.read(R_VERSION, 4), 2);
        assert_eq!(d.read(R_DEVICE_ID, 4), 99);
        assert_eq!(d.read(R_VENDOR_ID, 4), VENDOR);
        // config space byte reads
        assert_eq!(d.read(R_CONFIG + 2, 1), 2);
        assert_eq!(d.read(R_CONFIG + 4, 4), 0x0706_0504);
    }

    #[test]
    fn feature_negotiation_and_status_machine() {
        let mut d = VirtioMmio::new(Box::new(Echo { seen: 0 }));
        w(&mut d, R_DEV_FEATURES_SEL, 1);
        assert_eq!(d.read(R_DEV_FEATURES, 4), 1); // VERSION_1 = bit 32
        w(&mut d, R_DEV_FEATURES_SEL, 0);
        assert_eq!(d.read(R_DEV_FEATURES, 4), 1 << 5);
        // driver without VERSION_1: FEATURES_OK is refused
        init(&mut d, 1 << 5);
        assert_eq!(d.status() & S_FEATURES_OK, 0);
        w(&mut d, R_STATUS, 0);
        assert_eq!(d.status(), 0);
        // driver asks for a feature we do not offer
        init(&mut d, F_VERSION_1 | 1 << 7);
        assert_eq!(d.status() & S_FEATURES_OK, 0);
        w(&mut d, R_STATUS, 0);
        // proper negotiation
        init(&mut d, F_VERSION_1);
        assert_eq!(d.status() & S_FEATURES_OK, S_FEATURES_OK);
        let st = d.status();
        w(&mut d, R_STATUS, st | S_DRIVER_OK);
        assert_eq!(d.status() & S_DRIVER_OK, S_DRIVER_OK);
    }

    #[test]
    fn driver_ok_without_features_ok_is_dropped() {
        let mut d = VirtioMmio::new(Box::new(Echo { seen: 0 }));
        w(&mut d, R_STATUS, S_ACKNOWLEDGE | S_DRIVER | S_DRIVER_OK);
        assert_eq!(d.status() & S_DRIVER_OK, 0);
    }

    #[test]
    fn queue_roundtrip_irq_and_ack() {
        let mut d = VirtioMmio::new(Box::new(Echo { seen: 0 }));
        let (mut m, _) = setup(8);
        init(&mut d, F_VERSION_1);
        setup_queue(&mut d);
        let st = d.status();
        w(&mut d, R_STATUS, st | S_DRIVER_OK);
        m.write(DATA, b"ping").unwrap();
        set_desc(&mut m, 0, DATA, 4, crate::virtq::DESC_F_NEXT, 1);
        set_desc(&mut m, 1, DATA + 0x100, 16, DESC_F_WRITE, 0);
        publish(&mut m, 8, 0, 0);
        let q = w(&mut d, R_QUEUE_NOTIFY, 0).expect("kick");
        assert!(d.process(q, &mut m));
        assert!(d.irq_level());
        assert_eq!(d.read(R_INT_STATUS, 4), INT_USED);
        let mut r = [0u8; 4];
        m.read(DATA + 0x100, &mut r).unwrap();
        assert_eq!(&r, b"ping");
        assert_eq!(used_entry(&m, 8, 0), (0, 4));
        w(&mut d, R_INT_ACK, INT_USED);
        assert!(!d.irq_level());
    }

    /// The receive buffers that every idle guest has posted are no reason to keep its vCPU awake.
    #[test]
    fn posted_receive_buffers_are_no_work() {
        let mut d = VirtioMmio::new(Box::new(crate::virtio_console::VirtioConsole::new()));
        let (mut m, _) = setup(8);
        init(&mut d, F_VERSION_1);
        for q in 0..2 {
            w(&mut d, R_QUEUE_SEL, q);
            w(&mut d, R_QUEUE_NUM, 8);
            w(&mut d, R_QUEUE_DESC_LO, DESC as u32);
            w(&mut d, R_QUEUE_DRIVER_LO, AVAIL as u32);
            w(&mut d, R_QUEUE_DEVICE_LO, USED as u32);
            w(&mut d, R_QUEUE_READY, 1);
        }
        let st = d.status();
        w(&mut d, R_STATUS, st | S_DRIVER_OK);
        set_desc(&mut m, 0, DATA, 64, DESC_F_WRITE, 0);
        publish(&mut m, 8, 0, 0);
        d.process(0, &mut m);
        assert!(!d.has_work(0, &m), "an empty buffer waits for input");
        // the same ring as the transmit queue: a chain that is there is work until it is sent
        assert!(d.has_work(1, &m));
        d.process(1, &mut m);
        assert!(!d.has_work(1, &m));
    }

    #[test]
    fn notify_before_driver_ok_is_ignored_and_reset_clears_queues() {
        let mut d = VirtioMmio::new(Box::new(Echo { seen: 0 }));
        init(&mut d, F_VERSION_1);
        setup_queue(&mut d);
        assert!(w(&mut d, R_QUEUE_NOTIFY, 0).is_none());
        w(&mut d, R_STATUS, 0);
        w(&mut d, R_QUEUE_SEL, 0);
        assert_eq!(d.read(R_QUEUE_READY, 4), 0);
        // out-of-range queue select reads 0
        w(&mut d, R_QUEUE_SEL, 5);
        assert_eq!(d.read(R_QUEUE_NUM_MAX, 4), 0);
    }

    #[test]
    fn queue_addresses_are_frozen_while_ready_and_sizes_validated() {
        let mut d = VirtioMmio::new(Box::new(Echo { seen: 0 }));
        init(&mut d, F_VERSION_1);
        w(&mut d, R_QUEUE_SEL, 0);
        w(&mut d, R_QUEUE_NUM, 3); // not a power of two
        w(&mut d, R_QUEUE_READY, 1);
        assert_eq!(d.read(R_QUEUE_READY, 4), 0);
        w(&mut d, R_QUEUE_NUM, 16); // above queue_max
        w(&mut d, R_QUEUE_READY, 1);
        assert_eq!(d.read(R_QUEUE_READY, 4), 0);
        setup_queue(&mut d);
        w(&mut d, R_QUEUE_DESC_LO, 0xdead_0000);
        assert_eq!(d.queues[0].desc, DESC);
    }

    #[test]
    fn broken_queue_sets_needs_reset_instead_of_panicking() {
        let mut d = VirtioMmio::new(Box::new(Echo { seen: 0 }));
        let (mut m, _) = setup(8);
        init(&mut d, F_VERSION_1);
        setup_queue(&mut d);
        let st = d.status();
        w(&mut d, R_STATUS, st | S_DRIVER_OK);
        m.write_u16(AVAIL + 2, 200).unwrap(); // avail overrun
        let q = w(&mut d, R_QUEUE_NOTIFY, 0).unwrap();
        d.process(q, &mut m);
        assert!(d.needs_reset());
        assert_eq!(d.read(R_INT_STATUS, 4) & INT_CONFIG, INT_CONFIG);
        // the driver cannot clear NEEDS_RESET without a reset
        w(&mut d, R_STATUS, S_ACKNOWLEDGE);
        assert!(d.needs_reset());
        w(&mut d, R_STATUS, 0);
        assert!(!d.needs_reset());
    }

    #[test]
    fn narrow_and_misaligned_register_writes_are_ignored() {
        let mut d = VirtioMmio::new(Box::new(Echo { seen: 0 }));
        d.write(R_STATUS, 1, 0xFF);
        assert_eq!(d.status(), 0);
        d.write(R_STATUS + 2, 4, 0xFF);
        assert_eq!(d.status(), 0);
        assert_eq!(d.read(R_STATUS + 1, 1), 0);
    }
}
