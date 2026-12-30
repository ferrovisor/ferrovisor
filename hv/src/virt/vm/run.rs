//! The VM-entry/exit loop.

use super::*;

impl Vcpu {
    // ------------------------------------------------------------------ run loop
    /// Run until `slice_end` (TSC), a block (HLT with IF=1) or the end of the vCPU.
    pub fn run_slice(&mut self, slice_end: u64) -> SliceEnd {
        // everything allocated while this vCPU runs (exit handlers, devices) is the VM's
        let _charge = crate::account::charge_to(self.vm.account);
        if self.vm.stopping.load(Ordering::Acquire) {
            return self.finish(None);
        }
        if vmx::vmptrld(self.vmcs_pa).is_err() {
            return self.finish(Some(StopReason::Fault(VmFault::Internal("vmptrld"))));
        }
        self.slice_end = slice_end;
        self.slice_start = regs::rdtsc();
        self.host_timer = None;
        self.state = VcpuState::Ready;
        // a different VM than the last one on this CPU: flush indirect-branch state
        if let Some(p) = crate::percpu::current() {
            if p.last_vm.swap(self.vm.id, Ordering::Relaxed) != self.vm.id {
                crate::mitigations::on_vm_switch();
            }
        }
        let t0 = regs::rdtsc();
        self.cpu_state.load();
        let r = self.run_inner();
        self.cpu_state.save();
        let dt = regs::rdtsc().saturating_sub(t0);
        self.vm.vcpu_run_tsc[self.idx].fetch_add(dt, Ordering::Relaxed);
        r
    }

    pub(super) fn run_inner(&mut self) -> SliceEnd {
        let mut exit_at: Option<u64> = None;
        loop {
            if self.vm.stopping.load(Ordering::Acquire) {
                return self.finish(None);
            }
            self.pre_entry();
            if let Some(t) = exit_at.take() {
                let dt = regs::rdtsc().saturating_sub(t);
                self.stats.max_exit_tsc = self.stats.max_exit_tsc.max(dt);
            }
            if self.idx == 0 && !self.launched {
                let _ = self.vm.t_first_entry.compare_exchange(
                    0,
                    regs::rdtsc(),
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                );
            }
            crate::mitigations::on_entry(self.spec_ctrl);
            // SAFETY: the VMCS is current on this CPU and fully programmed; `regs` is a valid
            // GuestRegs the asm stub reads from / writes to.
            let r = unsafe { fv_vmx_run(&mut self.regs, self.launched as u64) };
            crate::mitigations::on_exit(self.spec_ctrl);
            if r != 0 {
                let rep = self.entry_failure_report();
                return self.finish(Some(StopReason::Fault(VmFault::EntryFailed(rep))));
            }
            self.launched = true;
            exit_at = Some(regs::rdtsc());
            self.stats.total += 1;
            let raw = vmread(vmcs::EXIT_REASON) as u32;
            let reason = xd::decode_reason(raw);
            if let Some(c) = self.stats.by_reason.get_mut((raw & 0xFFFF) as usize) {
                *c += 1;
            }
            if reason.entry_failure {
                let rep = self.dump(raw, "VM-entry failure exit");
                return self.finish(Some(StopReason::Fault(VmFault::EntryFailed(rep))));
            }
            // an event interrupted by this exit must be re-delivered
            let vec_info = vmread(vmcs::IDT_VECTORING_INFO) as u32;
            if vec_info & (1 << 31) != 0 {
                let err = if vec_info & (1 << 11) != 0 {
                    vmread(vmcs::IDT_VECTORING_ERROR) as u32
                } else {
                    0
                };
                self.reinject = Some((
                    fv_vmx::exit::reinject_info(vec_info),
                    err,
                    vmread(vmcs::EXIT_INSN_LEN),
                ));
            }
            let qual = vmread(vmcs::EXIT_QUALIFICATION);
            let stop = self
                .handle_exit(raw, reason.basic, reason.raw_basic, qual)
                .or_else(|| self.heap_check());
            // also here: a long exit ends the slice and never reaches the next pre_entry
            if let Some(t) = exit_at {
                let dt = regs::rdtsc().saturating_sub(t);
                self.stats.max_exit_tsc = self.stats.max_exit_tsc.max(dt);
            }
            if let Some(stop) = stop {
                // HLT with IF=0 only ends this CPU; every other stop ends the VM
                let only_me = stop == StopReason::Halted;
                return self.finish(if only_me { None } else { Some(stop) });
            }
            if self.kicked {
                // B21: another vCPU was queued on (or woken for) this pCPU
                self.kicked = false;
                if !self.want_block {
                    return SliceEnd::Preempted;
                }
            }
            if self.want_block {
                self.want_block = false;
                // virtio work left over from a budgeted batch keeps the vCPU running (B10)
                if self.lapic().pending().is_none() && self.virtio_more == 0 {
                    self.state = VcpuState::Blocked;
                    return SliceEnd::Blocked;
                }
            }
            let now = regs::rdtsc();
            if now >= self.slice_end {
                if let Some(end) = self.slice_expired() {
                    return end;
                }
                return SliceEnd::Preempted;
            }
        }
    }

    /// Watchdog: a vCPU that spends `watchdog_ms` of consecutive slices with interrupts off and
    /// without a single exit other than host interrupts is killed. The quiet time is the sum of
    /// the slices' real lengths (5 ms, or 50 ms when alone on the pCPU: B20).
    pub(super) fn slice_expired(&mut self) -> Option<SliceEnd> {
        let wd = self.vm.watchdog_ms;
        if wd == 0 {
            return None;
        }
        let nonintr = self.stats.total - self.stats.ext_intr;
        let if_off = vmread(vmcs::GUEST_RFLAGS) & 0x200 == 0;
        let now = regs::rdtsc();
        if if_off && nonintr == self.last_nonintr {
            self.quiet_tsc = self
                .quiet_tsc
                .saturating_add(now.saturating_sub(self.slice_start));
        } else {
            self.quiet_tsc = 0;
        }
        self.last_nonintr = nonintr;
        let wd_tsc = fv_arch::tsc::us_to_ticks(wd.saturating_mul(1000), self.vm.tsc_hz);
        if self.quiet_tsc >= wd_tsc {
            log::error!(
                "FV-WATCHDOG vm={} vcpu={} killed: no exit for {} ms with interrupts disabled",
                self.vm.id,
                self.idx,
                wd
            );
            return Some(self.finish(Some(StopReason::Fault(VmFault::Internal("watchdog")))));
        }
        None
    }

    /// Skip the emulated instruction. Like on hardware, completing an instruction ends blocking by
    /// STI / MOV SS (interruptibility bits 0-1), so an interrupt pending after e.g. `sti; cpuid` is
    /// injected at the next entry instead of after an extra interrupt-window exit (B17).
    pub(super) fn advance_rip(&self) {
        self.advance_rip_by(vmread(vmcs::EXIT_INSN_LEN));
    }

    /// [`Vcpu::advance_rip`] for an instruction the hypervisor decoded itself (MMIO).
    pub(super) fn advance_rip_by(&self, len: u64) {
        // RIP wraps at the top of the address space like on hardware (N4: no overflow panic)
        let _ = vmwrite(vmcs::GUEST_RIP, vmread(vmcs::GUEST_RIP).wrapping_add(len));
        let intr = vmread(vmcs::GUEST_INTERRUPTIBILITY);
        if intr & 3 != 0 {
            let _ = vmwrite(vmcs::GUEST_INTERRUPTIBILITY, intr & !3);
        }
    }

    // ------------------------------------------------------------------ interrupts & timers
    /// The guest's TSC: the host's plus the VMCS offset (a fork continues its template's TSC).
    pub(super) fn guest_tsc(&self) -> u64 {
        regs::rdtsc().wrapping_add(self.tsc_offset)
    }

    pub(super) fn check_timer(&mut self) {
        let now = self.guest_tsc();
        let mut l = self.lapic();
        if let Some(d) = l.next_deadline() {
            if d <= now {
                l.fire_timer(now);
            }
        }
    }

    /// Program the host timer for the earlier of the guest's LAPIC deadline and the slice end.
    pub(super) fn arm_host_timer(&mut self) {
        let mut d = self.slice_end;
        if let Some(g) = self.lapic().next_deadline() {
            d = d.min(g);
        }
        if self.host_timer != Some(d) {
            let now = self.guest_tsc();
            apic::arm_deadline(d.saturating_sub(now).max(1));
            self.host_timer = Some(d);
        }
    }

    /// Everything that must happen right before VM entry: timer expiry, injection.
    /// Hand frames queued by the vswitch to the guest's virtio-net device (vCPU 0 only).
    pub(super) fn service_net(&mut self) {
        if self.idx != 0 || !self.vm.net_rx.swap(false, Ordering::AcqRel) {
            return;
        }
        let vm = self.vm.clone();
        let mut d = vm.dev.lock();
        let mut ram = vm.ram();
        // fixed-size: no heap on this per-exit path (one entry per virtio slot)
        const SLOTS: usize = 8;
        let mut deliveries: [Option<_>; SLOTS] = core::array::from_fn(|_| None);
        for (n, slot) in deliveries.iter_mut().enumerate().take(d.virtio.len()) {
            if d.virtio[n].dev.device_id() != virtio::ID_NET {
                continue;
            }
            d.virtio[n].process(0, &mut ram);
            let lvl = d.virtio[n].irq_level();
            *slot = d.ioapic.set_line(VIRTIO_PIN0 as usize + n, lvl);
        }
        drop(d);
        for x in deliveries.into_iter().flatten() {
            self.deliver_irq(x);
        }
    }

    /// The VM went over its heap limit in this exit: it stops (the memory comes back at
    /// destroy). Every guest-driven allocation is bounded by design; this is the safety net.
    fn heap_check(&self) -> Option<StopReason> {
        if !crate::account::ACCOUNTS.over_limit(self.vm.account) {
            return None;
        }
        let u = crate::account::usage(self.vm.account)?;
        log::warn!(
            "vm{}: heap budget exceeded ({} B > limit {} B), stopping the VM",
            self.vm.id,
            u.bytes,
            u.limit
        );
        Some(StopReason::Fault(VmFault::HeapBudget(u.bytes, u.limit)))
    }

    pub(super) fn pre_entry(&mut self) {
        if self.vm.irq_diag.load(Ordering::Relaxed) & (IRQ_DIAG_POLL | IRQ_DIAG_CONSOLE) != 0 {
            let why = self
                .vm
                .irq_diag
                .fetch_and(!(IRQ_DIAG_POLL | IRQ_DIAG_CONSOLE), Ordering::AcqRel);
            self.irq_diag(why & (IRQ_DIAG_POLL | IRQ_DIAG_CONSOLE));
        }
        if self.virtio_more != 0 {
            self.virtio_resume();
        }
        self.service_net();
        self.check_timer();
        let mut inject: Option<u32> = None;
        let mut err: Option<u32> = None;
        let mut insn_len = 0;
        // `pending_exc` comes only from instruction exits (RDMSR/WRMSR/XSETBV/CR4/RDPMC/MONITOR/
        // MWAIT), which never interrupt an event delivery: both at once would be a hypervisor bug
        if self.reinject.is_some() && self.pending_exc.is_some() {
            log::debug!(
                "vm{}: exception queued while re-injecting an event",
                self.vm.id
            );
        }
        if let Some((info, e, len)) = self.reinject.take() {
            inject = Some(info);
            err = (info & (1 << 11) != 0).then_some(e);
            insn_len = len;
        } else if let Some((vec, e)) = self.pending_exc.take() {
            inject = Some((1 << 31) | (3 << 8) | vec | if e.is_some() { 1 << 11 } else { 0 });
            err = e;
        }
        let mut want_window = false;
        if inject.is_none() {
            let pend = self.lapic().pending();
            if let Some(v) = pend {
                let rflags = vmread(vmcs::GUEST_RFLAGS);
                let blocked = vmread(vmcs::GUEST_INTERRUPTIBILITY) & 3 != 0;
                if rflags & 0x200 != 0 && !blocked {
                    let more = {
                        let mut l = self.lapic();
                        l.ack(v);
                        l.pending().is_some()
                    };
                    inject = Some((1 << 31) | v as u32);
                    self.stats.injected += 1;
                    // more pending behind this one? keep the window open
                    want_window = more;
                } else {
                    want_window = true;
                }
            }
        }
        if let Some(info) = inject {
            let _ = vmwrite(vmcs::ENTRY_INTR_INFO, info as u64);
            if let Some(e) = err {
                let _ = vmwrite(vmcs::ENTRY_EXC_ERROR_CODE, e as u64);
            }
            if (4..=6).contains(&((info >> 8) & 7)) {
                let _ = vmwrite(vmcs::ENTRY_INSN_LEN, insn_len);
            }
        }
        let has = self.proc_ctls & proc::INTR_WINDOW_EXITING != 0;
        if want_window != has {
            self.proc_ctls = if want_window {
                self.proc_ctls | proc::INTR_WINDOW_EXITING
            } else {
                self.proc_ctls & !proc::INTR_WINDOW_EXITING
            };
            let _ = vmwrite(vmcs::PROC_BASED_CTLS, self.proc_ctls as u64);
        }
        self.arm_host_timer();
    }
}
