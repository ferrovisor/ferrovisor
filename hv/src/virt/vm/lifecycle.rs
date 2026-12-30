//! Scheduling interface, snapshot/CoW and slice finish.

use super::*;

impl Vcpu {
    // ------------------------------------------------------------------ scheduling interface
    /// Called by the scheduler: can this vCPU make progress now? Programs the VMCS of a
    /// boot CPU / freshly started AP on first use (the calling pCPU becomes its owner).
    pub fn poll_runnable(&mut self, p: &PerCpu, caps: &VmxCaps, now: u64) -> bool {
        if self.vm.stopping.load(Ordering::Acquire) && self.state != VcpuState::Done {
            return true; // run_slice finishes it
        }
        match self.state {
            VcpuState::New => {
                let layout = self.boot.take();
                match layout.as_ref().map(|l| self.setup(p, caps, Some(l), 0)) {
                    Some(Ok(())) => {
                        let restore = self.vm.pending_restore.lock().take();
                        if let Some(snap) = restore {
                            self.apply_snapshot(&snap);
                        }
                        self.state = VcpuState::Ready
                    }
                    other => {
                        log::error!(
                            "vm{} vcpu{}: VMCS setup failed: {other:?}",
                            self.vm.id,
                            self.idx
                        );
                        self.vm
                            .request_stop(StopReason::Fault(VmFault::Internal("setup")));
                    }
                }
                true
            }
            VcpuState::Offline => {
                let s = self.vm.sipi[self.idx].swap(0, Ordering::AcqRel);
                if s & 0x100 == 0 {
                    return false;
                }
                let vector = s as u8;
                match self.setup(p, caps, None, vector) {
                    Ok(()) => {
                        log::debug!(
                            "vm{} vcpu{} started at {:#x}000",
                            self.vm.id,
                            self.idx,
                            vector
                        );
                        self.state = VcpuState::Ready;
                        true
                    }
                    Err(e) => {
                        log::error!("vm{} vcpu{}: AP setup failed: {e:?}", self.vm.id, self.idx);
                        self.vm
                            .request_stop(StopReason::Fault(VmFault::Internal("ap setup")));
                        true
                    }
                }
            }
            VcpuState::Ready => true,
            VcpuState::Blocked => {
                self.service_net();
                let gnow = now.wrapping_add(self.tsc_offset);
                let mut l = self.lapic();
                if let Some(d) = l.next_deadline() {
                    if d.wrapping_sub(gnow) as i64 <= 0 {
                        l.fire_timer(gnow);
                    }
                }
                l.pending().is_some()
            }
            VcpuState::Done => false,
        }
    }

    /// Earliest TSC value at which a blocked vCPU wants to be woken.
    pub fn wake_deadline(&self) -> Option<u64> {
        match self.state {
            // the scheduler compares with the host TSC
            VcpuState::Blocked => self
                .lapic()
                .next_deadline()
                .map(|d| d.wrapping_sub(self.tsc_offset)),
            _ => None,
        }
    }

    /// Copy-on-write fault of a forked VM: a write to a read-only shared page. Returns true if it
    /// was one (the page is private and writable afterwards; the instruction re-executes).
    pub(super) fn cow_fault(&mut self, qual: u64) -> bool {
        let Some(c) = self.vm.cow.as_ref() else {
            return false;
        };
        let gpa = vmread(vmcs::GUEST_PHYS_ADDR);
        if qual & 2 == 0 || !self.vm.ram_map.contains(gpa, 1) {
            return false;
        }
        match c.make_private(gpa) {
            Ok(()) => {
                self.stats.cow_faults += 1;
                true
            }
            // no host frame for the copy: only this fork ends, with a clear reason (the run
            // loop checks `stopping` before the next entry)
            Err(_) => {
                self.vm
                    .request_stop(StopReason::Fault(VmFault::OutOfMemory));
                true
            }
        }
    }

    /// Freeze this (single-vCPU) VM into a snapshot; called from the `FV_READY` hypercall.
    pub(super) fn take_snapshot(&mut self) -> Result<(), &'static str> {
        use crate::snapshot::*;
        if self.vm.nvcpus != 1 || self.vm.cow.is_some() {
            return Err("only a single-vCPU, non-fork VM can be snapshotted");
        }
        // devices first: a VM that cannot be forked must keep running with its CPU state (N3)
        let dev = {
            let d = self.vm.dev.lock();
            let mut virtio = Vec::new();
            for v in &d.virtio {
                virtio.push(v.try_fork().ok_or("a virtio device cannot be forked")?);
            }
            DevSnap {
                uart: d.uart.clone(),
                pic: d.pic.clone(),
                cmos: d.cmos.clone(),
                ioapic: d.ioapic.clone(),
                virtio,
            }
        };
        // pull the guest's MSR/XSAVE state out of the hardware
        self.cpu_state.save();
        let cpu = self.cpu_state.clone_state();
        let fields: Vec<(u32, u64)> = GUEST_FIELDS.iter().map(|&f| (f, vmread(f))).collect();
        let vcpu = VcpuSnap {
            regs: self.regs,
            fields,
            lapic: self.lapic().clone(),
            cpu,
            apic_base: self.apic_base,
            tsc_adjust: self.tsc_adjust,
            guest_tsc: self.guest_tsc(),
            kvm_epoch_tsc: self.vm.kvm_epoch_tsc,
            spec_ctrl: self.spec_ctrl,
            pvclock_gpa: self.pvclock_gpa,
            pending_exc: self.pending_exc,
            reinject: self.reinject,
            virtio_more: self.virtio_more,
        };
        let Some(ram) = self.vm.ram_blocks.lock().clone() else {
            return Err("snapshot of a VM without RAM");
        };
        *self.vm.snapshot.lock() = Some(Arc::new(Snapshot {
            inner: Mutex::new(SnapInner { vcpu, dev }),
            ram,
            map: self.vm.ram_map.clone(),
            ram_size: self.vm.ram_map.total(),
            template_id: self.vm.id,
            taken_tsc: regs::rdtsc(),
        }));
        // the template's NIC is closed: its address and MAC are free again, frames queued for it are
        // dropped, and the forks bring their own ports
        self.vm.close_net_port();
        log::info!(
            "vm{}: snapshot taken at FV_READY (rip {:#x})",
            self.vm.id,
            vmread(vmcs::GUEST_RIP)
        );
        Ok(())
    }

    /// Install a snapshot's vCPU state into a fresh VMCS (fork).
    pub(super) fn apply_snapshot(&mut self, snap: &Arc<crate::snapshot::Snapshot>) {
        let inner = snap.inner.lock();
        let v = &inner.vcpu;
        for &(f, val) in &v.fields {
            let _ = vmwrite(f, val);
        }
        self.regs = v.regs;
        self.regs.rax = self.vm.id as u64; // FV_READY returns the fork's identity
        *self.lapic() = v.lapic.clone();
        self.cpu_state = v.cpu.clone_state();
        self.apic_base = v.apic_base;
        self.tsc_adjust = v.tsc_adjust;
        // the guest's TSC goes on from where the snapshot stopped: the time the template spent frozen
        // is not elapsed time for the fork (soft-lockup watchdog, timers, kvmclock)
        self.tsc_offset = v.guest_tsc.wrapping_sub(regs::rdtsc());
        let _ = vmwrite(vmcs::TSC_OFFSET, self.tsc_offset);
        self.spec_ctrl = v.spec_ctrl;
        self.pvclock_gpa = v.pvclock_gpa;
        self.pending_exc = v.pending_exc;
        self.reinject = v.reinject;
        self.virtio_more = v.virtio_more;
    }

    pub(super) fn finish(&mut self, r: Option<StopReason>) -> SliceEnd {
        if let Some(r) = r {
            self.vm.request_stop(r);
        }
        self.state = VcpuState::Done;
        {
            let mut st = self.vm.stats.lock();
            let o = &self.stats;
            st.total += o.total;
            st.io += o.io;
            st.hlt += o.hlt;
            st.cpuid += o.cpuid;
            st.ext_intr += o.ext_intr;
            st.msr += o.msr;
            st.mmio += o.mmio;
            st.mmio_ioapic += o.mmio_ioapic;
            st.mmio_virtio += o.mmio_virtio;
            st.intr_window += o.intr_window;
            st.cow_faults += o.cow_faults;
            st.injected += o.injected;
            st.other += o.other;
            st.max_exit_tsc = st.max_exit_tsc.max(o.max_exit_tsc);
            for (a, b) in st.by_reason.iter_mut().zip(o.by_reason.iter()) {
                *a += *b;
            }
        }
        if self.vmcs_pa != 0 {
            let _ = vmx::vmclear(self.vmcs_pa);
        }
        {
            let mut g = mem::MM.lock();
            if let Some(st) = g.as_mut() {
                for (pa, n) in self.frames.drain(..) {
                    let _ = st.fa.free_contiguous(pa, n);
                    self.vm.vcpu_frames.fetch_sub(n as u64, Ordering::Relaxed);
                }
            }
        }
        self.vmcs_pa = 0;
        if self.vm.live.fetch_sub(1, Ordering::AcqRel) == 1 {
            // last vCPU: a VM whose vCPUs all halted without a reset ended with `Halted`
            let mut s = self.vm.stop.lock();
            if s.is_none() {
                *s = Some(StopReason::Halted);
            }
        }
        SliceEnd::Done
    }
}
