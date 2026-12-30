//! GPR access and MMIO emulation.

use super::*;

impl Vcpu {
    // ------------------------------------------------------------------ MMIO emulation
    pub(super) fn gpr(&self, i: u8) -> u64 {
        let r = &self.regs;
        match i {
            0 => r.rax,
            1 => r.rcx,
            2 => r.rdx,
            3 => r.rbx,
            4 => vmread(vmcs::GUEST_RSP),
            5 => r.rbp,
            6 => r.rsi,
            7 => r.rdi,
            8 => r.r8,
            9 => r.r9,
            10 => r.r10,
            11 => r.r11,
            12 => r.r12,
            13 => r.r13,
            14 => r.r14,
            _ => r.r15,
        }
    }

    pub(super) fn set_gpr(&mut self, i: u8, v: u64) {
        let r = &mut self.regs;
        match i {
            0 => r.rax = v,
            1 => r.rcx = v,
            2 => r.rdx = v,
            3 => r.rbx = v,
            4 => {
                let _ = vmwrite(vmcs::GUEST_RSP, v);
            }
            5 => r.rbp = v,
            6 => r.rsi = v,
            7 => r.rdi = v,
            8 => r.r8 = v,
            9 => r.r9 = v,
            10 => r.r10 = v,
            11 => r.r11 = v,
            12 => r.r12 = v,
            13 => r.r13 = v,
            14 => r.r14 = v,
            _ => r.r15 = v,
        }
    }

    /// Code-segment mode and paging mode of the guest right now.
    fn code_and_paging(&self) -> (CodeMode, Option<PagingMode>) {
        let efer = vmread(vmcs::GUEST_EFER);
        let cs_ar = vmread(vmcs::GUEST_CS_AR);
        let long = efer & msr::EFER_LMA != 0 && cs_ar & (1 << 13) != 0;
        let code = CodeMode {
            long,
            default16: !long && cs_ar & (1 << 14) == 0,
        };
        let pdptes = [
            vmread(vmcs::GUEST_PDPTE0),
            vmread(vmcs::GUEST_PDPTE1),
            vmread(vmcs::GUEST_PDPTE2),
            vmread(vmcs::GUEST_PDPTE3),
        ];
        let paging = mmio::paging_mode(
            vmread(vmcs::GUEST_CR0),
            vmread(vmcs::GUEST_CR4),
            efer,
            pdptes,
        );
        (code, paging)
    }

    /// Read the bytes at CS:RIP, page by page, up to 15 or the first page that is not mapped
    /// (B24: an instruction at the end of the last mapped page is fine). Returns the byte count.
    pub(super) fn fetch_insn(
        &self,
        buf: &mut [u8; 15],
        code: CodeMode,
        paging: PagingMode,
    ) -> usize {
        let mut la = vmread(vmcs::GUEST_CS_BASE).wrapping_add(vmread(vmcs::GUEST_RIP));
        if !code.long {
            la &= 0xFFFF_FFFF;
        }
        let cr3 = vmread(vmcs::GUEST_CR3);
        let ram = self.vm.ram();
        let mut n = 0;
        while n < buf.len() {
            let at = la.wrapping_add(n as u64);
            let Some(gpa) = mmio::translate(&ram, paging, cr3, at) else {
                break;
            };
            let take = ((4096 - (at & 0xFFF)) as usize).min(buf.len() - n);
            if ram.read(gpa, &mut buf[n..n + take]).is_err() {
                break;
            }
            n += take;
        }
        n
    }

    pub(super) fn mmio_write(&mut self, t: MmioTarget, off: u64, size: u8, val: u64) {
        let vm = self.vm.clone();
        match t {
            MmioTarget::IoApic => {
                if size == 4 || size == 8 {
                    let d = vm.dev.lock().ioapic.mmio_write(off, val as u32);
                    if let Some(d) = d {
                        self.deliver_irq(d);
                    }
                }
            }
            MmioTarget::Msix => {
                if size == 4 || size == 8 {
                    let mut ev = None;
                    {
                        let mut d = vm.dev.lock();
                        if let Some(dev) = d.pci.device_mut() {
                            ev = dev.msix_write(off, val as u32);
                            if size == 8 {
                                ev = dev.msix_write(off + 4, (val >> 32) as u32).or(ev);
                            }
                        }
                    }
                    if ev.is_some() {
                        crate::passthrough::msix_resync(&vm);
                    }
                }
            }
            MmioTarget::Virtio(n) => {
                let kick = vm.dev.lock().virtio[n].write(off, size as usize, val as u32);
                match kick {
                    Some(q) => self.virtio_kick(n, q),
                    None => self.virtio_irq(n),
                }
            }
        }
    }

    /// Emulate a MOV to CR4 that exited; false = #GP(0).
    pub(super) fn mov_to_cr4(&mut self, val: u64, caps: Option<&fv_vmx::caps::VmxCaps>) -> bool {
        let fixed0 = caps.map_or(regs::CR4_VMXE, |c| c.cr4_fixed0);
        let fixed1 = caps.map_or(u64::MAX, |c| c.cr4_fixed1);
        match fv_vmx::cr4::mov_to_cr4(val, fixed0).filter(|real| real & !fixed1 == 0) {
            Some(real) => {
                let _ = vmwrite(vmcs::GUEST_CR4, real);
                let _ = vmwrite(vmcs::CR4_READ_SHADOW, fv_vmx::cr4::shadow(val));
                true
            }
            None => false,
        }
    }

    /// Emulate a MOV to CR0 that exited (CD/NW changed, N6); false = #GP(0). A change of PG
    /// switches IA-32e mode like the hardware would (EFER.LMA, the IA-32e entry control).
    pub(super) fn mov_to_cr0(&mut self, val: u64, caps: Option<&fv_vmx::caps::VmxCaps>) -> bool {
        use fv_vmx::cr0::{PE, PG};
        // unrestricted guest: PE and PG may be 0
        let fixed0 = caps.map_or(0, |c| c.cr0_fixed0) & !(PE | PG);
        let fixed1 = caps.map_or(u64::MAX, |c| c.cr0_fixed1);
        let Some((real, view)) = fv_vmx::cr0::mov_to_cr0(val, fixed0, fixed1) else {
            return false;
        };
        let old = vmread(vmcs::GUEST_CR0);
        if (old ^ real) & PG != 0 {
            let efer = vmread(vmcs::GUEST_EFER);
            let long = real & PG != 0 && efer & msr::EFER_LME != 0;
            let efer = if long {
                efer | msr::EFER_LMA
            } else {
                efer & !msr::EFER_LMA
            };
            let ctl = vmread(vmcs::ENTRY_CTLS);
            let ia32e = fv_vmx::controls::entry::IA32E_MODE_GUEST as u64;
            let _ = vmwrite(vmcs::GUEST_EFER, efer);
            let _ = vmwrite(
                vmcs::ENTRY_CTLS,
                if long { ctl | ia32e } else { ctl & !ia32e },
            );
        }
        let _ = vmwrite(vmcs::GUEST_CR0, real);
        let _ = vmwrite(vmcs::CR0_READ_SHADOW, view);
        true
    }

    /// Run one budgeted batch of virtio device `n`, queue `q` (B10): collect console output,
    /// update the interrupt line, and remember the queue if work is left for the next entry.
    pub(super) fn virtio_kick(&mut self, n: usize, q: usize) {
        let vm = self.vm.clone();
        {
            let mut d = vm.dev.lock();
            let mut ram = vm.ram();
            d.virtio[n].process(q, &mut ram);
            let more = d.virtio[n].has_work(q, &ram);
            let bit = 1u32 << (n * 4 + q.min(3));
            if more {
                self.virtio_more |= bit;
            } else {
                self.virtio_more &= !bit;
            }
            // console output collected by the model joins the VM console
            let out = d.virtio[n]
                .dev
                .as_any()
                .downcast_mut::<VirtioConsole>()
                .map(|c| c.take_output());
            if let Some(out) = out {
                for b in out {
                    d.virtio_bytes += 1;
                    console_byte(&mut d, &vm, b);
                }
            }
        }
        self.virtio_irq(n);
    }

    fn virtio_irq(&mut self, n: usize) {
        let vm = self.vm.clone();
        let mut d = vm.dev.lock();
        let lvl = d.virtio[n].irq_level();
        if let Some(x) = d.ioapic.set_line(VIRTIO_PIN0 as usize + n, lvl) {
            drop(d);
            self.deliver_irq(x);
        }
    }

    /// Continue the queues that had work left (one batch each per entry).
    pub(super) fn virtio_resume(&mut self) {
        let mut more = self.virtio_more;
        while more != 0 {
            let bit = more.trailing_zeros() as usize;
            more &= more - 1;
            self.virtio_kick(bit / 4, bit % 4);
        }
    }

    pub(super) fn mmio_read(&mut self, t: MmioTarget, off: u64, size: u8) -> u64 {
        match t {
            MmioTarget::IoApic => {
                let (v, streak) = {
                    let mut d = self.vm.dev.lock();
                    (d.ioapic.mmio_read(off), d.ioapic.poll_streak())
                };
                if streak == IRQ_DIAG_POLL_READS {
                    self.vm.request_irq_diag(IRQ_DIAG_POLL);
                }
                v as u64
            }
            MmioTarget::Virtio(n) => self.vm.dev.lock().virtio[n].read(off, size as usize) as u64,
            MmioTarget::Msix => {
                let d = self.vm.dev.lock();
                let Some(dev) = d.pci.device() else { return 0 };
                let dw = dev.msix_read(off & !3) as u64;
                match size {
                    8 => dw | (dev.msix_read((off & !3) + 4) as u64) << 32,
                    4 => dw,
                    _ => dw >> (8 * (off & 3)),
                }
            }
        }
    }

    pub(super) fn emulate_mmio(
        &mut self,
        t: MmioTarget,
        off: u64,
        qual: u64,
    ) -> Result<(), &'static str> {
        if qual & 4 != 0 {
            return Err("instruction fetch from MMIO");
        }
        let (code, paging) = self.code_and_paging();
        let paging = paging.ok_or("5-level paging is not offered")?;
        let mut buf = [0u8; 15];
        let n = self.fetch_insn(&mut buf, code, paging);
        if n == 0 {
            return Err("cannot fetch faulting instruction");
        }
        let insn = mmio::decode_mode(&buf[..n], code).ok_or("unsupported MMIO instruction")?;
        // another vCPU may have rewritten the code since the exit (ADR-030)
        if !mmio::matches_exit(&insn.op, qual) {
            return Err("MMIO instruction changed under the exit");
        }
        match insn.op {
            Op::Store { src, size, .. } => {
                let val = match src {
                    Operand::Reg(r) => self.gpr(r),
                    Operand::Imm(v) => v,
                };
                self.mmio_write(t, off, size, val);
            }
            Op::Load {
                dst,
                size,
                high_byte,
            } => {
                let v = self.mmio_read(t, off, size);
                match size {
                    // 32-bit destinations are zero-extended, 64-bit ones replaced
                    8 => self.set_gpr(dst, v),
                    4 => self.set_gpr(dst, v & 0xFFFF_FFFF),
                    _ => {
                        let mask = (1u64 << (8 * size)) - 1;
                        let val = v & mask;
                        if mmio::is_movzx(&buf[..n]) {
                            self.set_gpr(dst, val);
                        } else if high_byte {
                            let r = self.gpr(dst - 4);
                            self.set_gpr(dst - 4, (r & !0xFF00) | ((val & 0xFF) << 8));
                        } else {
                            let r = self.gpr(dst);
                            self.set_gpr(dst, (r & !mask) | val);
                        }
                    }
                }
            }
        }
        self.advance_rip_by(insn.len as u64);
        Ok(())
    }
}
