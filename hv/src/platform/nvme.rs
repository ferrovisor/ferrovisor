//! NVMe controller driver (polling): reset/enable, admin queue, Identify, one I/O queue pair per
//! pCPU, READ/WRITE/FLUSH. Command encoding and PRP arithmetic are in `fv-drivers::nvme`.
//! DMA buffers are identity-mapped host memory; reads/writes go through a per-queue bounce buffer
//! (ADR-021) because the virtio-blk model reaches guest memory through `GuestMemory`.

use crate::vmx::alloc_zeroed_frame;
use crate::{pci, time};
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{fence, AtomicBool, AtomicU32, Ordering};
use fv_block::{BlockBackend, BlockError, SECTOR};
use fv_drivers::nvme::*;
use spin::Mutex;

#[derive(Debug)]
#[allow(dead_code)] // payloads are read through Debug when reporting
pub enum NvmeError {
    NoController,
    Bar,
    Timeout(&'static str),
    Fatal,
    Unsupported(&'static str),
    Command { opcode: u8, sct: u8, sc: u8 },
    OutOfMemory,
}

const QDEPTH: u16 = 32;
const BOUNCE_PAGES: usize = 16; // 64 KiB per queue
const CMD_TIMEOUT_US: u64 = 5_000_000;

/// Test hook (B23): the next command is abandoned right after its doorbell, as if it had timed out.
static ABANDON_NEXT: AtomicBool = AtomicBool::new(false);
/// Controller resets done to recover from a timeout.
pub static RESETS: AtomicU32 = AtomicU32::new(0);

struct Queue {
    qid: u16,
    qs: QueueState,
    sq: u64,
    cq: u64,
    bounce: u64,
    prp_list: u64,
    next_cid: u16,
    /// a command timed out and may still be owned by the controller (B23): the queue, its bounce
    /// buffer and PRP list must not be reused until the controller has been reset
    broken: bool,
}

pub struct Nvme {
    regs: u64,
    cap: Cap,
    admin: Mutex<Queue>,
    io: Vec<Mutex<Queue>>,
    pub serial: String,
    pub model: String,
    pub nsze: u64,
    pub lba_size: u32,
}

static NVME: spin::Once<Nvme> = spin::Once::new();

fn rd32(base: u64, off: usize) -> u32 {
    // SAFETY: `base` is the mapped (UC) BAR0 of the controller; `off` is a defined register.
    unsafe { core::ptr::read_volatile((base + off as u64) as *const u32) }
}
fn rd64(base: u64, off: usize) -> u64 {
    // SAFETY: as above (64-bit registers are 8-byte aligned).
    unsafe { core::ptr::read_volatile((base + off as u64) as *const u64) }
}
fn wr32(base: u64, off: usize, v: u32) {
    // SAFETY: as in `rd32`.
    unsafe { core::ptr::write_volatile((base + off as u64) as *mut u32, v) }
}
fn wr64(base: u64, off: usize, v: u64) {
    // SAFETY: as in `rd64`.
    unsafe { core::ptr::write_volatile((base + off as u64) as *mut u64, v) }
}

fn wait_rdy(regs: u64, want: bool, ms: u32, what: &'static str) -> Result<(), NvmeError> {
    let end = time::now_us() + ms as u64 * 1000;
    loop {
        let csts = rd32(regs, REG_CSTS);
        if csts & CSTS_CFS != 0 {
            return Err(NvmeError::Fatal);
        }
        if (csts & CSTS_RDY != 0) == want {
            return Ok(());
        }
        if time::now_us() > end {
            return Err(NvmeError::Timeout(what));
        }
        core::hint::spin_loop();
    }
}

impl Queue {
    fn new(qid: u16, with_bounce: bool) -> Result<Queue, NvmeError> {
        let a = |n| alloc_zeroed_frame(n).map_err(|_| NvmeError::OutOfMemory);
        Ok(Queue {
            qid,
            qs: QueueState::new(QDEPTH),
            sq: a(1)?,
            cq: a(1)?,
            bounce: if with_bounce { a(BOUNCE_PAGES)? } else { 0 },
            prp_list: if with_bounce { a(1)? } else { 0 },
            next_cid: 1,
            broken: false,
        })
    }

    /// Forget all queue state after a controller reset: zeroed rings, fresh head/tail/phase.
    fn reset_state(&mut self) {
        for page in [self.sq, self.cq] {
            // SAFETY: `sq`/`cq` are our own 4 KiB queue frames; the controller is disabled, so no
            // DMA targets them.
            unsafe { core::ptr::write_bytes(page as *mut u8, 0, 4096) };
        }
        self.qs = QueueState::new(QDEPTH);
        self.broken = false;
    }

    /// Submit one command and poll for its completion.
    fn exec(&mut self, regs: u64, cap: &Cap, mut sqe: Sqe) -> Result<Cqe, NvmeError> {
        if self.broken {
            return Err(NvmeError::Timeout("queue awaits controller reset"));
        }
        let slot = self.qs.push().ok_or(NvmeError::Timeout("queue full"))?;
        sqe.cid = self.next_cid;
        self.next_cid = self.next_cid.wrapping_add(1).max(1);
        let bytes = sqe.to_bytes();
        // SAFETY: `sq` is our queue page; `slot < QDEPTH` so the 64-byte entry is inside it.
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                (self.sq + slot as u64 * SQE_SIZE as u64) as *mut u8,
                SQE_SIZE,
            )
        };
        fence(Ordering::SeqCst);
        wr32(regs, cap.sq_doorbell(self.qid), self.qs.sq_tail as u32);
        if ABANDON_NEXT.swap(false, Ordering::AcqRel) {
            // without a look at the completion queue: a fast controller may have answered already
            self.broken = true;
            return Err(NvmeError::Timeout("command abandoned"));
        }
        let end = time::now_us() + CMD_TIMEOUT_US;
        loop {
            let mut raw = [0u8; CQE_SIZE];
            // SAFETY: `cq` is our CQ page; `cq_head < QDEPTH`; the device writes it by DMA.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (self.cq + self.qs.cq_head as u64 * CQE_SIZE as u64) as *const u8,
                    raw.as_mut_ptr(),
                    CQE_SIZE,
                )
            };
            let cqe = Cqe::parse(&raw);
            if self.qs.is_new(&cqe) {
                self.qs.pop(&cqe);
                fence(Ordering::SeqCst);
                wr32(regs, cap.cq_doorbell(self.qid), self.qs.cq_head as u32);
                if cqe.cid != sqe.cid {
                    self.broken = true;
                    return Err(NvmeError::Fatal);
                }
                if !cqe.ok() {
                    return Err(NvmeError::Command {
                        opcode: sqe.opcode,
                        sct: cqe.sct,
                        sc: cqe.sc,
                    });
                }
                return Ok(cqe);
            }
            if time::now_us() > end {
                self.broken = true;
                return Err(NvmeError::Timeout("command completion"));
            }
            core::hint::spin_loop();
        }
    }
}

/// Controller reset (CC.EN 0 -> 1) with a fresh admin queue. A reset ends all outstanding commands.
fn enable(regs: u64, cap: &Cap, admin: &mut Queue) -> Result<(), NvmeError> {
    wr32(regs, REG_CC, 0);
    wait_rdy(regs, false, cap.timeout_ms, "disable")?;
    wr32(regs, REG_INTMS, 0xFFFF_FFFF); // polling: mask everything
    admin.reset_state();
    wr32(
        regs,
        REG_AQA,
        ((QDEPTH as u32 - 1) << 16) | (QDEPTH as u32 - 1),
    );
    wr64(regs, REG_ASQ, admin.sq);
    wr64(regs, REG_ACQ, admin.cq);
    wr32(regs, REG_CC, cc_enable());
    wait_rdy(regs, true, cap.timeout_ms, "enable")
}

/// Ask for `n` I/O queue pairs; returns how many the controller grants.
fn set_queues(regs: u64, cap: &Cap, admin: &mut Queue, n: usize) -> Result<usize, NvmeError> {
    let r = admin.exec(regs, cap, Sqe::set_num_queues(0, n as u16, n as u16))?;
    Ok(((r.dw0 & 0xFFFF) as usize + 1).min((r.dw0 >> 16) as usize + 1))
}

/// Find the first NVMe controller (class 01:08:02), bring it up and publish it.
pub fn init(ncpus: usize) -> Result<&'static Nvme, NvmeError> {
    if let Some(n) = NVME.get() {
        return Ok(n);
    }
    let dev = pci::scan()
        .into_iter()
        .find(|d| d.class == 1 && d.subclass == 8 && d.prog_if == 2)
        .ok_or(NvmeError::NoController)?;
    log::info!(
        "nvme: controller at {} (vendor {:04x} device {:04x})",
        dev.bdf,
        dev.vendor,
        dev.device
    );
    let bar = pci::probe_bar(dev.bdf, 0).ok_or(NvmeError::Bar)?;
    crate::mem::map_mmio(bar.base, bar.size).map_err(|_| NvmeError::Bar)?;
    pci::enable(dev.bdf);
    let regs = bar.base;
    let cap = Cap::decode(rd64(regs, REG_CAP));
    log::info!("nvme: VS={:#x} {:?}", rd32(regs, REG_VS), cap);
    if !cap.nvm_css || cap.mpsmin > PAGE || cap.mpsmax < PAGE {
        return Err(NvmeError::Unsupported("command set / page size"));
    }
    let mut admin = Queue::new(0, false)?;
    enable(regs, &cap, &mut admin)?;

    let buf = alloc_zeroed_frame(1).map_err(|_| NvmeError::OutOfMemory)?;
    let ident = |nsid: u32, cns: u32, admin: &mut Queue| -> Result<[u8; 4096], NvmeError> {
        admin.exec(regs, &cap, Sqe::identify(0, nsid, cns, buf))?;
        let mut b = [0u8; 4096];
        // SAFETY: `buf` is a 4 KiB frame the controller just filled.
        unsafe { core::ptr::copy_nonoverlapping(buf as *const u8, b.as_mut_ptr(), 4096) };
        Ok(b)
    };
    let c = ident(0, 1, &mut admin)?;
    let (serial, model) = ident_ctrl_strings(&c);
    let n = ident(1, 0, &mut admin)?;
    let (nsze, lba_size) = ident_ns(&n);
    log::info!("nvme: model={model:?} serial={serial:?} ns1: {nsze} blocks x {lba_size} B");

    // queue count: ask for one pair per pCPU, use what the controller grants
    let granted = set_queues(regs, &cap, &mut admin, ncpus)?;
    let nq = ncpus.min(granted).max(1);
    let mut io = Vec::new();
    for i in 0..nq {
        let qid = i as u16 + 1;
        let q = Queue::new(qid, true)?;
        admin.exec(regs, &cap, Sqe::create_cq(0, qid, QDEPTH, q.cq))?;
        admin.exec(regs, &cap, Sqe::create_sq(0, qid, QDEPTH, q.sq, qid))?;
        io.push(Mutex::new(q));
    }
    log::info!("nvme: {nq} I/O queue pair(s) created (polling)");
    Ok(NVME.call_once(|| Nvme {
        regs,
        cap,
        admin: Mutex::new(admin),
        io,
        serial,
        model,
        nsze,
        lba_size,
    }))
}

impl Nvme {
    /// Test-only: Identify Controller with the data buffer at `addr` (used by `vtd_fault` to make
    /// the device DMA to an address its IOMMU domain does not map).
    pub fn identify_to(&self, addr: u64) -> Result<(), NvmeError> {
        let (regs, cap) = (self.regs, self.cap);
        // the admin guard must be gone before a reset takes the lock again
        let r = self
            .admin
            .lock()
            .exec(regs, &cap, Sqe::identify(0, 0, 1, addr));
        r.map(|_| ()).or_else(|e| self.after_error(e))
    }

    /// Test hook (B23): abandon the next command right after submission, like a timeout.
    pub fn abandon_next_command(&self) {
        ABANDON_NEXT.store(true, Ordering::Release);
    }

    /// After a timeout or a stray completion, reset the controller so that nothing it may still
    /// own is reused (B23); the error is passed on, the next command works again.
    fn after_error<T>(&self, e: NvmeError) -> Result<T, NvmeError> {
        if matches!(e, NvmeError::Timeout(_) | NvmeError::Fatal) {
            if let Err(r) = self.reset() {
                log::error!("nvme: controller reset after {e:?} failed: {r:?}");
            }
        }
        Err(e)
    }

    /// Reset the controller and recreate all queues. Takes the admin lock, then every I/O queue in
    /// order (callers hold none of them); no-op if another CPU already recovered.
    fn reset(&self) -> Result<(), NvmeError> {
        let (regs, cap) = (self.regs, self.cap);
        let mut admin = self.admin.lock();
        let mut io: Vec<_> = self.io.iter().map(|q| q.lock()).collect();
        if !admin.broken && !io.iter().any(|q| q.broken) {
            return Ok(());
        }
        log::warn!("nvme: command timed out, resetting the controller");
        // every queue is marked first: if the reset fails nothing is reused
        admin.broken = true;
        io.iter_mut().for_each(|q| q.broken = true);
        enable(regs, &cap, &mut admin)?;
        set_queues(regs, &cap, &mut admin, io.len())?;
        for q in io.iter_mut() {
            q.reset_state();
            let (qid, sq, cq) = (q.qid, q.sq, q.cq);
            admin.exec(regs, &cap, Sqe::create_cq(0, qid, QDEPTH, cq))?;
            admin.exec(regs, &cap, Sqe::create_sq(0, qid, QDEPTH, sq, qid))?;
        }
        RESETS.fetch_add(1, Ordering::Relaxed);
        log::info!(
            "nvme: controller reset, {} I/O queue pair(s) recreated",
            io.len()
        );
        Ok(())
    }

    /// The I/O queue of the calling pCPU.
    fn queue(&self) -> &Mutex<Queue> {
        let i = crate::percpu::current()
            .map(|p| p.index as usize)
            .unwrap_or(0);
        &self.io[i % self.io.len()]
    }

    pub fn sectors(&self) -> u64 {
        if self.lba_size as usize == SECTOR {
            self.nsze
        } else {
            0
        }
    }

    fn transfer(
        &self,
        write: bool,
        sector: u64,
        data: *mut u8,
        len: usize,
    ) -> Result<(), NvmeError> {
        self.transfer_locked(write, sector, data, len)
            .or_else(|e| self.after_error(e))
    }

    fn transfer_locked(
        &self,
        write: bool,
        sector: u64,
        data: *mut u8,
        len: usize,
    ) -> Result<(), NvmeError> {
        let mut q = self.queue().lock();
        // SAFETY (copies below): `bounce` is BOUNCE_PAGES contiguous frames; len <= their size;
        // `data` is a caller buffer of `len` bytes.
        if write {
            unsafe { core::ptr::copy_nonoverlapping(data, q.bounce as *mut u8, len) };
        }
        let plan = plan_prps(q.bounce, len);
        let prp2 = match plan.build_lists(&[q.prp_list]) {
            Some((prp2, lists)) => {
                for (page, entries) in lists {
                    for (i, e) in entries.iter().enumerate() {
                        // SAFETY: `prp_list` is our 4 KiB PRP list page, entries <= 512.
                        unsafe { core::ptr::write_volatile((page + 8 * i as u64) as *mut u64, *e) };
                    }
                }
                prp2
            }
            None => return Err(NvmeError::Fatal),
        };
        let blocks = (len / SECTOR) as u32;
        let (regs, cap) = (self.regs, self.cap);
        let sqe = Sqe::rw(write, 0, 1, sector, blocks, plan.prp1, prp2);
        q.exec(regs, &cap, sqe)?;
        if !write {
            // SAFETY: as above.
            unsafe { core::ptr::copy_nonoverlapping(q.bounce as *const u8, data, len) };
        }
        Ok(())
    }

    pub fn flush(&self) -> Result<(), NvmeError> {
        let (regs, cap) = (self.regs, self.cap);
        let r = self.queue().lock().exec(regs, &cap, Sqe::flush(0, 1));
        r.map(|_| ()).or_else(|e| self.after_error(e))
    }

    /// Admin queue is idle after init; kept for later management commands.
    #[allow(dead_code)]
    pub fn admin_lock(&self) -> spin::MutexGuard<'_, impl Sized> {
        self.admin.lock()
    }
}

/// The namespace as a [`BlockBackend`] (raw device; FVVOL metadata sits on top).
pub struct NvmeNs(pub &'static Nvme);

fn map_err(e: NvmeError) -> BlockError {
    log::error!("nvme I/O error: {e:?}");
    BlockError::Io
}

impl BlockBackend for NvmeNs {
    fn sectors(&self) -> u64 {
        self.0.sectors()
    }
    fn read_only(&self) -> bool {
        false
    }
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        fv_block::check_range(self.sectors(), sector, buf.len())?;
        let mut s = sector;
        for chunk in buf.chunks_mut(BOUNCE_PAGES * 4096) {
            self.0
                .transfer(false, s, chunk.as_mut_ptr(), chunk.len())
                .map_err(map_err)?;
            s += (chunk.len() / SECTOR) as u64;
        }
        Ok(())
    }
    fn write(&mut self, sector: u64, buf: &[u8]) -> Result<(), BlockError> {
        fv_block::check_range(self.sectors(), sector, buf.len())?;
        let mut s = sector;
        for chunk in buf.chunks(BOUNCE_PAGES * 4096) {
            // the bounce copy only reads from `chunk`
            self.0
                .transfer(true, s, chunk.as_ptr() as *mut u8, chunk.len())
                .map_err(map_err)?;
            s += (chunk.len() / SECTOR) as u64;
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<(), BlockError> {
        self.0.flush().map_err(map_err)
    }
}
