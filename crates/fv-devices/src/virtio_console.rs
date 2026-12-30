//! virtio-console (device id 3, virtio 1.2 §5.3): a single port, no multiport.
//! Queue 0 = receiveq (host -> guest), queue 1 = transmitq (guest -> host).

use crate::virtio::{VirtioDevice, F_VERSION_1, ID_CONSOLE};
use crate::virtq::{QueueError, Virtq};
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use fv_mm::GuestMemory;

/// Bytes of guest output buffered between two `take_output` calls; the hypervisor keeps a
/// console ring of about this size anyway, so more would only cost heap (ADR-027).
pub const OUT_CAP: usize = 64 << 10;

pub struct VirtioConsole {
    /// bytes the guest wrote, not yet collected by the hypervisor (at most `OUT_CAP`)
    out: Vec<u8>,
    /// bytes dropped because `out` was full
    pub out_dropped: u64,
    /// bytes waiting for delivery to the guest
    input: VecDeque<u8>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

impl Default for VirtioConsole {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtioConsole {
    pub fn new() -> Self {
        VirtioConsole {
            out: Vec::new(),
            out_dropped: 0,
            input: VecDeque::new(),
            tx_bytes: 0,
            rx_bytes: 0,
        }
    }

    /// Collect (and clear) what the guest has written so far.
    pub fn take_output(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.out)
    }

    /// Queue bytes for the guest; delivered on the next `deliver_input`/rx kick.
    pub fn push_input(&mut self, data: &[u8]) {
        self.input.extend(data.iter().copied());
    }

    /// Move queued input into receive buffers. Returns whether anything was delivered.
    pub fn deliver_input(
        &mut self,
        queues: &mut [Virtq],
        mem: &mut dyn GuestMemory,
    ) -> Result<bool, QueueError> {
        let mut any = false;
        while !self.input.is_empty() {
            let Some(c) = queues[0].pop(mem)? else { break };
            let mut tmp = [0u8; 256];
            let cap = (c.writable_len() as usize).min(tmp.len());
            let n = cap.min(self.input.len());
            for b in tmp.iter_mut().take(n) {
                *b = self.input.pop_front().unwrap_or(0);
            }
            let w = c.write_from(mem, &tmp[..n])?;
            self.rx_bytes += w as u64;
            queues[0].push_used(mem, c.head, w as u32)?;
            any = true;
        }
        Ok(any && queues[0].wants_interrupt(mem))
    }
}

impl VirtioDevice for VirtioConsole {
    fn fork(&self) -> Option<Box<dyn VirtioDevice>> {
        Some(Box::new(VirtioConsole {
            out: Vec::new(),
            out_dropped: 0,
            input: self.input.clone(),
            tx_bytes: 0,
            rx_bytes: 0,
        }))
    }
    fn device_id(&self) -> u32 {
        ID_CONSOLE
    }
    fn as_any(&mut self) -> &mut dyn core::any::Any {
        self
    }
    fn features(&self) -> u64 {
        F_VERSION_1
    }
    fn num_queues(&self) -> usize {
        2
    }
    fn queue_max(&self, _: usize) -> u16 {
        64
    }
    fn config_read(&self, off: u64, out: &mut [u8]) {
        // cols u16, rows u16, max_nr_ports u32, emerg_wr u32 — all zero (no SIZE/MULTIPORT/EMERG_WRITE)
        let _ = off;
        out.fill(0);
    }
    fn reset(&mut self) {
        self.input.clear();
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
            return self.deliver_input(queues, mem);
        }
        let mut any = false;
        // B10: a bounded number of chains per notify, and only what still fits into `out` is
        // read; the rest of a chain is counted as dropped without touching guest memory
        for _ in 0..crate::virtio::NOTIFY_BUDGET_CHAINS {
            let Some(c) = queues[1].pop(mem)? else { break };
            let mut tmp = [0u8; 256];
            let mut total = 0u64;
            for b in c.bufs().iter().filter(|b| !b.write) {
                let mut done = 0u32;
                while done < b.len {
                    let room = OUT_CAP - self.out.len();
                    if room == 0 {
                        self.out_dropped += (b.len - done) as u64;
                        total += (b.len - done) as u64;
                        break;
                    }
                    let n = ((b.len - done) as usize).min(tmp.len()).min(room);
                    mem.read(b.addr + done as u64, &mut tmp[..n])?;
                    self.out.extend_from_slice(&tmp[..n]);
                    done += n as u32;
                    total += n as u64;
                }
            }
            self.tx_bytes += total;
            queues[1].push_used(mem, c.head, 0)?;
            any = true;
        }
        Ok(any && queues[1].wants_interrupt(mem))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtq::testutil::*;
    use crate::virtq::DESC_F_WRITE;

    fn queues(n: usize, size: u16) -> Vec<Virtq> {
        (0..n)
            .map(|_| Virtq::with_rings(size, DESC, AVAIL, USED))
            .collect()
    }

    #[test]
    fn transmit_collects_output() {
        let mut c = VirtioConsole::new();
        let (mut m, _) = setup(8);
        let mut qs = queues(2, 8);
        // queue 1 uses the same ring memory as the helpers
        m.write(DATA, b"FV-GUEST-OK\n").unwrap();
        set_desc(&mut m, 0, DATA, 12, 0, 0);
        publish(&mut m, 8, 0, 0);
        assert!(c.notify(1, &mut qs, &mut m).unwrap());
        assert_eq!(c.take_output(), b"FV-GUEST-OK\n");
        assert_eq!(c.tx_bytes, 12);
        assert!(c.take_output().is_empty());
        assert_eq!(used_entry(&m, 8, 0), (0, 0));
    }

    #[test]
    fn transmit_is_bounded_per_notify() {
        // B10: 40 chains of 960 KiB each; only OUT_CAP bytes are read, the rest is counted, and
        // one notify handles at most NOTIFY_BUDGET_CHAINS chains
        const LEN: u64 = 0xF0000;
        let mut c = VirtioConsole::new();
        let (mut m, _) = setup(64);
        let mut qs = queues(2, 64);
        for i in 0..40u16 {
            set_desc(&mut m, i, DATA, LEN as u32, 0, 0);
            publish(&mut m, 64, i, i);
        }
        c.notify(1, &mut qs, &mut m).unwrap();
        let budget = crate::virtio::NOTIFY_BUDGET_CHAINS as u64;
        assert_eq!(c.tx_bytes, budget * LEN);
        assert_eq!(c.take_output().len(), OUT_CAP);
        assert_eq!(c.out_dropped, budget * LEN - OUT_CAP as u64);
        assert!(
            qs[1].has_work(&m).unwrap(),
            "the rest waits for the next round"
        );
        c.notify(1, &mut qs, &mut m).unwrap();
        assert!(!qs[1].has_work(&m).unwrap());
        assert_eq!(c.tx_bytes, 40 * LEN);
    }

    #[test]
    fn large_chains_are_chunked() {
        let mut c = VirtioConsole::new();
        let (mut m, _) = setup(8);
        let mut qs = queues(2, 8);
        let data: Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
        m.write(DATA, &data).unwrap();
        set_desc(&mut m, 0, DATA, 1000, 0, 0);
        publish(&mut m, 8, 0, 0);
        c.notify(1, &mut qs, &mut m).unwrap();
        assert_eq!(c.take_output(), data);
    }

    #[test]
    fn input_goes_to_receive_buffers() {
        let mut c = VirtioConsole::new();
        let (mut m, _) = setup(8);
        let mut qs = queues(2, 8);
        c.push_input(b"hello");
        // no buffers yet
        assert!(!c.notify(0, &mut qs, &mut m).unwrap());
        set_desc(&mut m, 0, DATA, 3, DESC_F_WRITE, 0);
        set_desc(&mut m, 1, DATA + 0x10, 16, DESC_F_WRITE, 0);
        publish(&mut m, 8, 0, 0);
        publish(&mut m, 8, 1, 1);
        assert!(c.notify(0, &mut qs, &mut m).unwrap());
        let mut r = [0u8; 3];
        m.read(DATA, &mut r).unwrap();
        assert_eq!(&r, b"hel");
        let mut r = [0u8; 2];
        m.read(DATA + 0x10, &mut r).unwrap();
        assert_eq!(&r, b"lo");
        assert_eq!(c.rx_bytes, 5);
    }
}
