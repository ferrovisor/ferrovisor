//! virtio-net (device id 1, virtio 1.2 §5.1) with a pluggable backend. Queue 0 = receiveq,
//! queue 1 = transmitq. No offloads, no multi-queue, no mergeable buffers.

use crate::virtio::{VirtioDevice, F_VERSION_1, ID_NET};
use crate::virtq::{QueueError, Virtq};
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use fv_mm::GuestMemory;

pub const F_MAC: u64 = 1 << 5;
pub const F_STATUS: u64 = 1 << 16;
pub const STATUS_LINK_UP: u16 = 1;
/// sizeof(struct virtio_net_hdr_v1) (with `num_buffers`, used since VERSION_1)
pub const HDR_LEN: usize = 12;
pub const MAX_FRAME: usize = 65535;

/// Where transmitted frames go and received frames come from.
pub trait NetBackend: Send {
    /// A frame left the guest.
    fn transmit(&mut self, frame: &[u8]);
    /// Next frame for the guest, if any.
    fn receive(&mut self) -> Option<Vec<u8>>;
}

/// Everything sent comes straight back to the sender. Bounded like a switch port: 256 frames
/// and `LOOPBACK_BYTES`; frames beyond that are dropped.
#[derive(Default)]
pub struct Loopback {
    q: VecDeque<Vec<u8>>,
    bytes: usize,
    pub dropped: u64,
}

pub const LOOPBACK_BYTES: usize = 256 << 10;

impl NetBackend for Loopback {
    fn transmit(&mut self, frame: &[u8]) {
        if self.q.len() < 256 && self.bytes + frame.len() <= LOOPBACK_BYTES {
            self.bytes += frame.len();
            self.q.push_back(frame.to_vec());
        } else {
            self.dropped += 1;
        }
    }
    fn receive(&mut self) -> Option<Vec<u8>> {
        let f = self.q.pop_front()?;
        self.bytes -= f.len();
        Some(f)
    }
}

pub struct VirtioNet {
    mac: [u8; 6],
    backend: Box<dyn NetBackend>,
    pending: Option<Vec<u8>>,
    pub tx_frames: u64,
    pub rx_frames: u64,
    pub rx_dropped: u64,
}

impl VirtioNet {
    pub fn new(mac: [u8; 6], backend: Box<dyn NetBackend>) -> Self {
        VirtioNet {
            mac,
            backend,
            pending: None,
            tx_frames: 0,
            rx_frames: 0,
            rx_dropped: 0,
        }
    }

    /// Replace the backend (a fork attaches its own switch port).
    pub fn set_backend(&mut self, backend: Box<dyn NetBackend>) {
        self.backend = backend;
        self.pending = None;
    }

    /// Change the MAC shown in the config space (a fork has its own address).
    pub fn set_mac(&mut self, mac: [u8; 6]) {
        self.mac = mac;
    }

    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// Hand backend frames to the guest while it has receive buffers.
    fn deliver(
        &mut self,
        queues: &mut [Virtq],
        mem: &mut dyn GuestMemory,
    ) -> Result<bool, QueueError> {
        let mut any = false;
        while let Some(frame) = self.pending.take().or_else(|| self.backend.receive()) {
            let Some(c) = queues[0].pop(mem)? else {
                self.pending = Some(frame); // wait for the guest to post buffers
                break;
            };
            if (c.writable_len() as usize) < HDR_LEN + frame.len() {
                // buffer too small and no mergeable buffers: drop the frame (§5.1.6.3)
                self.rx_dropped += 1;
                queues[0].push_used(mem, c.head, 0)?;
                any = true;
                continue;
            }
            let mut buf = Vec::with_capacity(HDR_LEN + frame.len());
            buf.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]); // num_buffers = 1
            buf.extend_from_slice(&frame);
            let w = c.write_from(mem, &buf)?;
            queues[0].push_used(mem, c.head, w as u32)?;
            self.rx_frames += 1;
            any = true;
        }
        Ok(any && queues[0].wants_interrupt(mem))
    }
}

impl VirtioDevice for VirtioNet {
    /// A copy for a snapshot or a fork: same MAC and counters of zero, a loopback placeholder as
    /// backend (the owner of the copy attaches a switch port with `set_backend`). Refused while a
    /// received frame waits for a buffer: it would be lost silently.
    fn fork(&self) -> Option<Box<dyn VirtioDevice>> {
        if self.pending.is_some() {
            return None;
        }
        Some(Box::new(VirtioNet::new(
            self.mac,
            Box::<Loopback>::default(),
        )))
    }
    fn device_id(&self) -> u32 {
        ID_NET
    }
    fn as_any(&mut self) -> &mut dyn core::any::Any {
        self
    }
    fn features(&self) -> u64 {
        F_VERSION_1 | F_MAC | F_STATUS
    }
    fn num_queues(&self) -> usize {
        2
    }
    fn queue_max(&self, _: usize) -> u16 {
        256
    }
    fn config_read(&self, off: u64, out: &mut [u8]) {
        let mut cfg = [0u8; 8];
        cfg[..6].copy_from_slice(&self.mac);
        cfg[6..8].copy_from_slice(&STATUS_LINK_UP.to_le_bytes());
        for (i, o) in out.iter_mut().enumerate() {
            *o = cfg.get(off as usize + i).copied().unwrap_or(0);
        }
    }
    fn reset(&mut self) {
        self.pending = None;
    }
    fn drains(&self, q: usize) -> bool {
        q != 0
    }
    fn notify(
        &mut self,
        q: usize,
        queues: &mut [Virtq],
        mem: &mut dyn GuestMemory,
    ) -> Result<bool, QueueError> {
        if q == 0 {
            return self.deliver(queues, mem);
        }
        let mut irq = false;
        let mut frame = Vec::new();
        // B10: a bounded batch per notify (frames are at most 64 KiB each)
        for _ in 0..crate::virtio::NOTIFY_BUDGET_CHAINS {
            let Some(c) = queues[1].pop(mem)? else { break };
            let len = (c.readable_len() as usize).min(HDR_LEN + MAX_FRAME);
            frame.clear();
            frame.resize(len, 0);
            c.read_into(mem, &mut frame)?;
            if len > HDR_LEN {
                self.backend.transmit(&frame[HDR_LEN..]);
                self.tx_frames += 1;
            }
            queues[1].push_used(mem, c.head, 0)?;
            irq |= queues[1].wants_interrupt(mem);
        }
        // the backend may have produced frames for the receive side
        irq |= self.deliver(queues, mem)?;
        Ok(irq)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtq::testutil::*;
    use crate::virtq::DESC_F_WRITE;

    fn queues() -> Vec<Virtq> {
        // rx and tx need separate rings; use two regions of the test memory
        let mk = |d, a, u| Virtq::with_rings(8, d, a, u);
        std::vec![mk(0x1000, 0x2000, 0x3000), mk(0x4000, 0x5000, 0x6000)]
    }

    #[allow(clippy::too_many_arguments)]
    fn set(
        m: &mut fv_mm::VecGuestMemory,
        desc: u64,
        avail: u64,
        i: u16,
        addr: u64,
        len: u32,
        flags: u16,
        n: u16,
    ) {
        let b = desc + 16 * i as u64;
        m.write_u64(b, addr).unwrap();
        m.write_u32(b + 8, len).unwrap();
        m.write_u16(b + 12, flags).unwrap();
        m.write_u16(b + 14, 0).unwrap();
        m.write_u16(avail + 4 + 2 * (n % 8) as u64, i).unwrap();
        m.write_u16(avail + 2, n + 1).unwrap();
    }

    #[test]
    fn tx_loops_back_into_rx() {
        let mut d = VirtioNet::new([2, 0, 0, 0, 0, 1], Box::new(Loopback::default()));
        let (mut m, _) = setup(8);
        let mut qs = queues();
        // rx buffer (one big writable descriptor)
        set(
            &mut m,
            0x1000,
            0x2000,
            0,
            DATA + 0x2000,
            2048,
            DESC_F_WRITE,
            0,
        );
        // tx: 12-byte header + 14+10 byte frame
        let mut f = std::vec![0u8; HDR_LEN];
        f.extend_from_slice(&[0xFF; 6]);
        f.extend_from_slice(&[2, 0, 0, 0, 0, 1]);
        f.extend_from_slice(&[0x88, 0xB5]);
        f.extend_from_slice(b"0123456789");
        m.write(DATA, &f).unwrap();
        set(&mut m, 0x4000, 0x5000, 0, DATA, f.len() as u32, 0, 0);
        assert!(d.notify(1, &mut qs, &mut m).unwrap());
        assert_eq!((d.tx_frames, d.rx_frames), (1, 1));
        let mut r = std::vec![0u8; HDR_LEN + 24];
        m.read(DATA + 0x2000, &mut r).unwrap();
        assert_eq!(&r[HDR_LEN..], &f[HDR_LEN..]);
        assert_eq!(r[10], 1); // num_buffers
                              // used lengths
        let mut u = [0u8; 4];
        m.read(0x3000 + 4 + 4, &mut u).unwrap();
        assert_eq!(u32::from_le_bytes(u) as usize, HDR_LEN + 24);
    }

    #[test]
    fn frames_wait_for_rx_buffers_and_oversized_are_dropped() {
        let mut d = VirtioNet::new([0; 6], Box::new(Loopback::default()));
        let (mut m, _) = setup(8);
        let mut qs = queues();
        let mut f = std::vec![0u8; HDR_LEN + 100];
        f[HDR_LEN] = 0xAA;
        m.write(DATA, &f).unwrap();
        set(&mut m, 0x4000, 0x5000, 0, DATA, f.len() as u32, 0, 0);
        assert!(d.notify(1, &mut qs, &mut m).unwrap()); // tx completion interrupt
        assert_eq!(d.rx_frames, 0); // no rx buffers: frame is held
        set(
            &mut m,
            0x1000,
            0x2000,
            0,
            DATA + 0x2000,
            50,
            DESC_F_WRITE,
            0,
        ); // too small
        d.notify(0, &mut qs, &mut m).unwrap();
        assert_eq!(d.rx_dropped, 1);
        // nothing left, a new frame fits into a big buffer
        set(&mut m, 0x4000, 0x5000, 1, DATA, f.len() as u32, 0, 1);
        set(
            &mut m,
            0x1000,
            0x2000,
            1,
            DATA + 0x2000,
            2048,
            DESC_F_WRITE,
            1,
        );
        d.notify(1, &mut qs, &mut m).unwrap();
        assert_eq!(d.rx_frames, 1);
    }

    #[test]
    fn config_has_mac_and_link_up() {
        let d = VirtioNet::new([2, 1, 2, 3, 4, 5], Box::new(Loopback::default()));
        let mut c = [0u8; 8];
        d.config_read(0, &mut c);
        assert_eq!(c, [2, 1, 2, 3, 4, 5, 1, 0]);
    }

    #[test]
    fn runt_tx_frames_are_ignored() {
        let mut d = VirtioNet::new([0; 6], Box::new(Loopback::default()));
        let (mut m, _) = setup(8);
        let mut qs = queues();
        set(&mut m, 0x4000, 0x5000, 0, DATA, 4, 0, 0);
        d.notify(1, &mut qs, &mut m).unwrap();
        assert_eq!(d.tx_frames, 0);
    }

    #[test]
    fn fork_copies_mac_and_takes_a_new_backend() {
        let mac = [2, 0x46, 0x56, 1, 0, 9];
        let mut n = VirtioNet::new(mac, Box::<Loopback>::default());
        n.tx_frames = 7;
        let mut f = n.fork().expect("fork");
        let f = f.as_any().downcast_mut::<VirtioNet>().unwrap();
        assert_eq!(f.mac(), mac);
        assert_eq!(f.tx_frames, 0);
        f.set_mac([2, 0x46, 0x56, 1, 0, 10]);
        let mut cfg = [0u8; 6];
        f.config_read(0, &mut cfg);
        assert_eq!(cfg, [2, 0x46, 0x56, 1, 0, 10]);
        // a frame waiting for a buffer would be lost: no fork
        n.pending = Some(std::vec![1, 2, 3]);
        assert!(n.fork().is_none());
    }
}
