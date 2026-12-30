//! Failure reports and register dumps.

use super::*;

impl Vcpu {
    // ------------------------------------------------------------------ diagnostics
    pub(super) fn entry_failure_report(&self) -> String {
        let mut s = String::new();
        let err = vmread(vmcs::VM_INSTRUCTION_ERROR) as u32;
        let _ = writeln!(
            s,
            "VMLAUNCH/VMRESUME failed: VM-instruction error {} ({})",
            err,
            xd::instruction_error_name(err)
        );
        s.push_str(&self.dump(0, "entry failure"));
        s
    }

    /// Interrupt-state dump (`FV-IRQ-DIAG`) of this VM, taken on this vCPU before its next entry: the
    /// vCPU's interrupt window, the IOAPIC (redirection entries, input lines, the last events) and every
    /// LAPIC. Triggered at most once per reason and VM (`Vm::request_irq_diag`). Header at WARN so that a
    /// failing scenario's summary shows it; the details at INFO. A reported stall that a slow hypercall of the VM
    /// explains (its vCPU stood still in the hypervisor) is logged at INFO with that call.
    pub(super) fn irq_diag(&self, why: u8) {
        let reason = match why {
            IRQ_DIAG_POLL => "guest polls the IOAPIC without writing it",
            IRQ_DIAG_CONSOLE => "guest kernel reports a lockup or stall",
            _ => "guest polls the IOAPIC and reports a lockup",
        };
        match self.vm.stall_explained().filter(|_| why == IRQ_DIAG_CONSOLE) {
            Some((nr, took, ago)) => log::info!(
                "FV-IRQ-DIAG vm{} vcpu{}: {reason}, explained by hypercall {nr:?} that held it {took} ms (ended {ago} ms ago); interrupt state follows",
                self.vm.id,
                self.idx
            ),
            None => log::warn!(
                "FV-IRQ-DIAG vm{} vcpu{}: {reason}; interrupt state follows",
                self.vm.id,
                self.idx
            ),
        }
        let mut s = String::new();
        let _ = write!(
            s,
            "RIP={:#x} RFLAGS={:#x} (IF={}) interruptibility={:#x} activity={} entry_intr_info={:#x} intr_window_exiting={} reinject={:?} pending_exc={:?} injected={}",
            vmread(vmcs::GUEST_RIP),
            vmread(vmcs::GUEST_RFLAGS),
            (vmread(vmcs::GUEST_RFLAGS) >> 9) & 1,
            vmread(vmcs::GUEST_INTERRUPTIBILITY),
            vmread(vmcs::GUEST_ACTIVITY_STATE),
            vmread(vmcs::ENTRY_INTR_INFO),
            (self.proc_ctls & proc::INTR_WINDOW_EXITING != 0) as u8,
            self.reinject,
            self.pending_exc,
            self.stats.injected,
        );
        self.irq_diag_line(&s);
        s.clear();
        let _ = self.vm.dev.lock().ioapic.diag(&mut s);
        for l in s.lines() {
            self.irq_diag_line(l);
        }
        for (i, l) in self.vm.lapics.iter().enumerate() {
            s.clear();
            let _ = write!(s, "vcpu{i} ");
            let _ = l.lock().diag(&mut s);
            self.irq_diag_line(&s);
        }
    }

    fn irq_diag_line(&self, l: &str) {
        log::info!("FV-IRQ-DIAG vm{}: {l}", self.vm.id);
    }

    /// Diagnostic dump required by CLAUDE.md for entry failures / unexpected exits.
    pub fn dump(&self, raw_reason: u32, what: &str) -> String {
        let mut s = String::new();
        let _ = write!(
            s,
            "FV-VMFAULT vm={} vcpu={} {what}: exit_reason={raw_reason:#x} qual={:#x} gpa={:#x} instr_err={} | guest RIP={:#x} RSP={:#x} RFLAGS={:#x} CR0={:#x} CR3={:#x} CR4={:#x} EFER={:#x} | CS={:#x}/ar{:#x} SS ar={:#x} TR ar={:#x} act={} intr={:#x}",
            self.vm.id,
            self.idx,
            vmread(vmcs::EXIT_QUALIFICATION),
            vmread(vmcs::GUEST_PHYS_ADDR),
            vmread(vmcs::VM_INSTRUCTION_ERROR),
            vmread(vmcs::GUEST_RIP),
            vmread(vmcs::GUEST_RSP),
            vmread(vmcs::GUEST_RFLAGS),
            vmread(vmcs::GUEST_CR0),
            vmread(vmcs::GUEST_CR3),
            vmread(vmcs::GUEST_CR4),
            vmread(vmcs::GUEST_EFER),
            vmread(vmcs::GUEST_CS_SEL),
            vmread(vmcs::GUEST_CS_AR),
            vmread(vmcs::GUEST_SS_AR),
            vmread(vmcs::GUEST_TR_AR),
            vmread(vmcs::GUEST_ACTIVITY_STATE),
            vmread(vmcs::GUEST_INTERRUPTIBILITY),
        );
        if let Some(c) = vmx::CAPS.get() {
            let g0 = vmread(vmcs::GUEST_CR0);
            let g4 = vmread(vmcs::GUEST_CR4);
            let f0 = c.cr0_fixed0 & !0x8000_0001; // unrestricted guest relaxes PE/PG
            let _ = write!(
                s,
                "\n  fixed bits: CR0 fixed0={:#x} fixed1={:#x} -> guest ok={}; CR4 fixed0={:#x} fixed1={:#x} -> guest ok={}; host CR0={:#x} CR4={:#x}",
                c.cr0_fixed0,
                c.cr0_fixed1,
                g0 & f0 == f0 && g0 & !c.cr0_fixed1 == 0,
                c.cr4_fixed0,
                c.cr4_fixed1,
                g4 & c.cr4_fixed0 == c.cr4_fixed0 && g4 & !c.cr4_fixed1 == 0,
                vmread(vmcs::HOST_CR0),
                vmread(vmcs::HOST_CR4),
            );
        }
        let _ = write!(
            s,
            "\n  regs: rax={:#x} rbx={:#x} rcx={:#x} rdx={:#x} rsi={:#x} rdi={:#x} rbp={:#x}",
            self.regs.rax,
            self.regs.rbx,
            self.regs.rcx,
            self.regs.rdx,
            self.regs.rsi,
            self.regs.rdi,
            self.regs.rbp
        );
        // last console bytes help to see where Linux died
        let tail: String = self
            .vm
            .dev
            .lock()
            .line
            .chars()
            .rev()
            .take(200)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        let _ = write!(s, "\n  console tail: {tail:?}");
        s
    }
}
