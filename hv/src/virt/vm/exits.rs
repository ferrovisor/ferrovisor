//! VM-exit dispatch.

use super::*;

impl Vcpu {
    pub(super) fn handle_exit(
        &mut self,
        raw: u32,
        basic: Basic,
        raw_basic: u16,
        qual: u64,
    ) -> Option<StopReason> {
        match basic {
            Basic::Io => {
                self.stats.io += 1;
                let io = xd::decode_io(qual);
                // deliberately not emulated (ADR-030): no device needs it; only this VM stops
                if io.string {
                    return Some(StopReason::Fault(VmFault::Unsupported("string I/O")));
                }
                if io.is_in {
                    let v = self.port_in(io.port, io.size);
                    let mask = if io.size == 4 {
                        0xFFFF_FFFF
                    } else {
                        (1u64 << (8 * io.size)) - 1
                    };
                    self.regs.rax = if io.size == 4 {
                        v as u64 & mask
                    } else {
                        (self.regs.rax & !mask) | (v as u64 & mask)
                    };
                } else if let Some(stop) = self.port_out(io.port, io.size, self.regs.rax as u32) {
                    return Some(stop);
                }
                self.advance_rip();
            }
            Basic::Hlt => {
                self.stats.hlt += 1;
                self.advance_rip();
                if vmread(vmcs::GUEST_RFLAGS) & 0x200 == 0 {
                    return Some(StopReason::Halted);
                }
                self.want_block = true;
            }
            Basic::Cpuid => {
                self.stats.cpuid += 1;
                let (leaf, sub) = (self.regs.rax as u32, self.regs.rcx as u32);
                let host = core::arch::x86_64::__cpuid_count(leaf, sub);
                let model = super::cpu_model::get();
                let pol = cpuid_policy::Policy {
                    apic_id: self.vm.apic_ids[self.idx],
                    vcpus: self.vm.nvcpus as u32,
                    guest_cr4: vmread(vmcs::GUEST_CR4),
                    invpcid: self.invpcid,
                    rdtscp: self.rdtscp,
                    host_max_basic: model.max_basic,
                    host_max_ext: model.max_ext,
                    xcr0_allowed: model.xcr0_allowed,
                    xsave_size: model.xsave_size,
                    spec: model.spec,
                };
                let r = cpuid_policy::apply(
                    leaf,
                    sub,
                    cpuid_policy::Leaf {
                        eax: host.eax,
                        ebx: host.ebx,
                        ecx: host.ecx,
                        edx: host.edx,
                    },
                    &pol,
                );
                self.regs.rax = r.eax as u64;
                self.regs.rbx = r.ebx as u64;
                self.regs.rcx = r.ecx as u64;
                self.regs.rdx = r.edx as u64;
                self.advance_rip();
            }
            Basic::Rdmsr => {
                self.stats.msr += 1;
                let m = self.regs.rcx as u32;
                match self.rdmsr(m) {
                    Some(v) => {
                        self.regs.rax = v & 0xFFFF_FFFF;
                        self.regs.rdx = v >> 32;
                    }
                    None => {
                        // #GP is a fault: RIP must keep pointing at the RDMSR
                        self.pending_exc = Some((GP, Some(0)));
                        return None;
                    }
                }
                self.advance_rip();
            }
            Basic::Wrmsr => {
                self.stats.msr += 1;
                let m = self.regs.rcx as u32;
                let v = (self.regs.rdx << 32) | (self.regs.rax & 0xFFFF_FFFF);
                if !self.wrmsr(m, v) {
                    self.pending_exc = Some((GP, Some(0)));
                    return None;
                }
                self.advance_rip();
            }
            Basic::Xsetbv => {
                let ecx = self.regs.rcx as u32;
                let val = (self.regs.rdx << 32) | (self.regs.rax & 0xFFFF_FFFF);
                // only what the guest's CPU model offers (CPUID.0DH), not every host component
                let supported = super::cpu_model::get().xcr0_allowed;
                if !fv_vmx::xcr0::valid(ecx, val, supported) {
                    self.pending_exc = Some((GP, Some(0)));
                    return None;
                } else {
                    // SAFETY: `xcr0::valid` checked every rule XSETBV enforces (supported bits,
                    // x87, SSE for AVX, paired MPX/AVX-512/AMX components); CR4.OSXSAVE is
                    // set on every CPU by `cpu_features_init`. The value is remembered so that
                    // `CpuState` restores it when the vCPU is scheduled again.
                    unsafe {
                        core::arch::asm!("xsetbv", in("ecx") 0u32, in("eax") val as u32, in("edx") (val >> 32) as u32, options(nomem, nostack))
                    };
                    self.cpu_state.xcr0 = val;
                }
                self.advance_rip();
            }
            // hypercalls only from CPL 0 (I6): user space goes through the guest kernel's
            // /dev/fvhv; SS.DPL is the CPL
            Basic::Vmcall if (vmread(vmcs::GUEST_SS_AR) >> 5) & 3 != 0 => {
                self.regs.rax = fv_hypercall::Errno::Perm.ret();
                self.advance_rip();
            }
            Basic::Vmcall
                if fv_hypercall::decode_rax(self.regs.rax)
                    == Some(fv_hypercall::Nr::Ready as u32) =>
            {
                self.advance_rip();
                self.regs.rax = 0; // the original VM sees 0, a fork sees its own id
                if self.vm.snap_on_ready.swap(false, Ordering::AcqRel) {
                    match self.take_snapshot() {
                        Ok(()) => return Some(StopReason::Stopped),
                        Err(e) => log::error!("vm{}: snapshot failed: {e}", self.vm.id),
                    }
                }
            }
            Basic::Vmcall => {
                // Ferrovisor ABI (fv-hypercall) when RAX carries the magic; everything else is a
                // KVM-style hypercall, which we do not implement (-KVM_ENOSYS = -1000).
                self.regs.rax = if fv_hypercall::decode_rax(self.regs.rax).is_some() {
                    let args = [self.regs.rbx, self.regs.rcx, self.regs.rdx, self.regs.rsi];
                    crate::hypercall::dispatch(&self.vm, self.regs.rax, args)
                } else {
                    (-1000i64) as u64
                };
                self.advance_rip();
            }
            Basic::CrAccess if matches!(xd::decode_cr(qual).cr, 0 | 4) => {
                // MOV to CR4 touching a host-owned bit (ADR-029: #GP(0), as on a CPU without the
                // feature; MCE is emulated, B13), or to CR0 touching CD/NW (N6: absorbed into the
                // read shadow). The guest-owned bits never exit.
                let q = xd::decode_cr(qual);
                let caps = crate::vmx::CAPS.get();
                let val = self.gpr(q.gpr);
                let ok = q.access == xd::CR_MOV_TO
                    && if q.cr == 4 {
                        self.mov_to_cr4(val, caps)
                    } else {
                        self.mov_to_cr0(val, caps)
                    };
                if !ok {
                    self.pending_exc = Some((GP, Some(0)));
                    return None;
                }
                self.advance_rip();
            }
            // the PMU is not offered (CPUID.0AH = 0): no counter exists (B16)
            Basic::Rdpmc => {
                self.pending_exc = Some((GP, Some(0)));
                return None;
            }
            // CPUID.1:ECX.MONITOR = 0: the instructions do not exist for the guest (B16)
            Basic::Monitor | Basic::Mwait => {
                self.pending_exc = Some((UD, None));
                return None;
            }
            // caches are coherent for this VM (no passthrough device): nothing to write back
            // INVD would drop dirty lines; in a VM it is treated like WBINVD (ADR-030)
            Basic::Wbinvd | Basic::Invd => self.advance_rip(),
            // VMX is not offered (CPUID, CR4.VMXE refused): the instructions do not exist
            Basic::Vmx => {
                self.pending_exc = Some((UD, None));
                return None;
            }
            Basic::InterruptWindow => {
                self.stats.intr_window += 1; // handled in pre_entry
            }
            Basic::ExternalInterrupt => {
                self.stats.ext_intr += 1;
                let info = xd::decode_intr_info(vmread(vmcs::EXIT_INTR_INFO) as u32);
                if info.valid {
                    // Acknowledged on exit: run the host handler directly.
                    crate::smp::irq_dispatch(info.vector);
                    if info.vector == apic::TIMER_VECTOR {
                        self.host_timer = None;
                    }
                    if info.vector == apic::KICK_VECTOR {
                        self.kicked = true;
                    }
                }
            }
            Basic::ExceptionOrNmi => {
                self.stats.other += 1;
                let info = xd::decode_intr_info(vmread(vmcs::EXIT_INTR_INFO) as u32);
                if info.kind == 2 {
                    // a host NMI that arrived in guest mode: counted like one in root mode (B13);
                    // during a fatal stop this CPU parks instead
                    crate::fatal::park_if_stopping();
                    crate::traps::NMIS.fetch_add(1, Ordering::Relaxed);
                } else if info.kind == 3 && info.vector == 18 {
                    crate::fatal::machine_check(Some(self.vm.id), vmread(vmcs::GUEST_RIP));
                } else {
                    return Some(StopReason::Fault(VmFault::Unhandled(0)));
                }
            }
            Basic::EptViolation if self.cow_fault(qual) => {}
            Basic::EptViolation => {
                let gpa = vmread(vmcs::GUEST_PHYS_ADDR);
                // one device-lock round trip per MMIO exit (B25)
                let (virtio_slot, msix) = {
                    let d = self.vm.dev.lock();
                    let slot = if gpa >= VIRTIO_BASE {
                        let n = ((gpa - VIRTIO_BASE) / virtio::MMIO_SIZE) as usize;
                        // guest-chosen GPA -> index: keep it in bounds under speculation (I12)
                        (n < d.virtio.len()).then_some(fv_arch::nospec::index(n, d.virtio.len()))
                    } else {
                        None
                    };
                    let msix = d
                        .pci
                        .device()
                        .and_then(|dev| dev.msix_trap())
                        .filter(|&(s, e)| (s..e).contains(&gpa));
                    (slot, msix)
                };
                let target = if (IOAPIC_GPA..IOAPIC_GPA + 0x1000).contains(&gpa) {
                    Some((MmioTarget::IoApic, gpa - IOAPIC_GPA))
                } else if let Some((s, _)) = msix {
                    Some((MmioTarget::Msix, gpa - s))
                } else {
                    virtio_slot.map(|n| {
                        (
                            MmioTarget::Virtio(n),
                            (gpa - VIRTIO_BASE) % virtio::MMIO_SIZE,
                        )
                    })
                };
                if let Some((t, off)) = target {
                    self.stats.mmio += 1;
                    match t {
                        MmioTarget::IoApic => self.stats.mmio_ioapic += 1,
                        MmioTarget::Virtio(_) => self.stats.mmio_virtio += 1,
                        MmioTarget::Msix => {}
                    }
                    if let Err(why) = self.emulate_mmio(t, off, qual) {
                        log::error!("{}", self.dump(raw, why));
                        return Some(StopReason::Fault(VmFault::Internal(why)));
                    }
                } else {
                    log::error!("{}", self.dump(raw, "EPT violation"));
                    return Some(StopReason::Fault(VmFault::EptViolation { gpa, qual }));
                }
            }
            Basic::TripleFault => {
                log::error!("{}", self.dump(raw, "triple fault"));
                return Some(StopReason::Fault(VmFault::TripleFault));
            }
            other => {
                self.stats.other += 1;
                log::error!("{}", self.dump(raw, "unhandled exit"));
                let n = match other {
                    Basic::Other(n) => n,
                    _ => raw_basic,
                };
                return Some(StopReason::Fault(VmFault::Unhandled(n)));
            }
        }
        None
    }
}
