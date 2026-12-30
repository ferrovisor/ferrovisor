//! Vcpu construction and VMCS/guest-state setup.

use super::*;

impl Vcpu {
    pub(super) fn new(vm: Arc<Vm>, idx: usize, boot: Option<Layout>) -> Vcpu {
        let bsp = idx == 0;
        Vcpu {
            vm,
            idx,
            regs: GuestRegs::default(),
            vmcs_pa: 0,
            launched: false,
            stats: ExitStats {
                by_reason: alloc::vec![0; 80],
                ..Default::default()
            },
            state: if bsp {
                VcpuState::New
            } else {
                VcpuState::Offline
            },
            boot,
            proc_ctls: 0,
            invpcid: false,
            rdtscp: false,
            apic_base: LAPIC_GPA | (1 << 10) | (1 << 11) | if bsp { 1 << 8 } else { 0 },
            tsc_adjust: 0,
            tsc_offset: 0,
            spec_ctrl: 0,
            cpu_state: crate::xstate::CpuState::new(),
            pvclock_gpa: None,
            pending_exc: None,
            reinject: None,
            host_timer: None,
            want_block: false,
            virtio_more: 0,
            kicked: false,
            slice_end: 0,
            quiet_tsc: 0,
            slice_start: 0,
            last_nonintr: 0,
            frames: Vec::new(),
        }
    }

    pub(super) fn lapic(&self) -> spin::MutexGuard<'_, Lapic> {
        self.vm.lapics[self.idx].lock()
    }

    /// Program the VMCS for a 64-bit paging guest described by `layout`.
    /// `long`: boot CPU state (64-bit paging guest); `None`: real-mode application processor
    /// starting at `sipi_vector << 12`.
    pub(super) fn setup(
        &mut self,
        p: &PerCpu,
        caps: &VmxCaps,
        long: Option<&Layout>,
        sipi_vector: u8,
    ) -> Result<(), VmxError> {
        self.vmcs_pa = vmx::alloc_zeroed_frame(1)?;
        self.frames.push((self.vmcs_pa, 1));
        self.vm.vcpu_frames.fetch_add(1, Ordering::Relaxed);
        // SAFETY: region is a zeroed frame we own.
        unsafe { core::ptr::write_volatile(self.vmcs_pa as *mut u32, caps.revision) };
        vmx::vmclear(self.vmcs_pa)?;
        vmx::vmptrld(self.vmcs_pa)?;
        let vpid = next_vpid();

        let io_bitmaps = vmx::alloc_zeroed_frame(2)?;
        self.frames.push((io_bitmaps, 2));
        self.vm.vcpu_frames.fetch_add(2, Ordering::Relaxed);
        let msr_bitmap = vmx::alloc_zeroed_frame(1)?;
        self.frames.push((msr_bitmap, 1));
        self.vm.vcpu_frames.fetch_add(1, Ordering::Relaxed);
        // SAFETY: freshly allocated blocks; all-ones = intercept every port / MSR.
        unsafe {
            core::ptr::write_bytes(io_bitmaps as *mut u8, 0xFF, 8192);
            core::ptr::write_bytes(msr_bitmap as *mut u8, 0xFF, 4096);
        }
        setup_msr_bitmap(msr_bitmap);
        let adj = |what: &'static str, want: u32, cap: u64| {
            adjust_controls(want, cap).map_err(|e| VmxError::Control(what, e.missing))
        };
        let opt = |want: u32, cap: u64| want & controls::allowed1(cap);

        let pin_c = adj(
            "pin-based",
            pin::EXT_INTR_EXITING | pin::NMI_EXITING,
            caps.pin,
        )?;
        let proc_c = adj(
            "primary",
            // RDPMC/MONITOR/MWAIT are hidden in CPUID and must not run natively (B16, ADR-029)
            proc::HLT_EXITING
                | proc::USE_TSC_OFFSETTING
                | proc::MWAIT_EXITING
                | proc::RDPMC_EXITING
                | proc::MONITOR_EXITING
                | proc::USE_IO_BITMAPS
                | proc::USE_MSR_BITMAPS
                | proc::SECONDARY,
            caps.procbased,
        )?;
        // WBINVD flushes the whole pCPU's caches (noisy neighbour): a no-op for VMs without a
        // passthrough device; one with a device may need it for non-coherent DMA
        let wbinvd = if self.vm.dev.lock().pci_bdf.is_none() {
            proc2::WBINVD_EXITING
        } else {
            0
        };
        let opt2 = opt(proc2::RDTSCP | proc2::INVPCID | wbinvd, caps.procbased2);
        self.invpcid = opt2 & proc2::INVPCID != 0;
        self.rdtscp = opt2 & proc2::RDTSCP != 0;
        let proc2_c = adj(
            "secondary",
            proc2::EPT | proc2::VPID | proc2::UNRESTRICTED_GUEST | opt2,
            caps.procbased2,
        )?;
        let exit_c = adj(
            "exit",
            // DR7/DEBUGCTL belong to the guest (isolation contract, B15); with the TRUE capability
            // MSRs these default1 controls may be allowed-0 (e.g. nested KVM), so ask explicitly
            xc::HOST_ADDR_SPACE_SIZE
                | xc::SAVE_DEBUG_CONTROLS
                | xc::ACK_INTR_ON_EXIT
                | xc::SAVE_EFER
                | xc::LOAD_EFER
                | xc::SAVE_PAT
                | xc::LOAD_PAT,
            caps.exit,
        )?;
        let entry_c = adj(
            "entry",
            if long.is_some() {
                entry::IA32E_MODE_GUEST
            } else {
                0
            } | entry::LOAD_EFER
                | entry::LOAD_PAT
                | entry::LOAD_DEBUG_CONTROLS,
            caps.entry,
        )?;
        self.proc_ctls = proc_c;

        vmwrite(vmcs::PIN_BASED_CTLS, pin_c as u64)?;
        vmwrite(vmcs::PROC_BASED_CTLS, proc_c as u64)?;
        vmwrite(vmcs::PROC_BASED_CTLS2, proc2_c as u64)?;
        // the guest's TSC is the host's plus this (0; forks continue their template's TSC)
        vmwrite(vmcs::TSC_OFFSET, self.tsc_offset)?;
        vmwrite(vmcs::EXIT_CTLS, exit_c as u64)?;
        vmwrite(vmcs::ENTRY_CTLS, entry_c as u64)?;
        // #MC exits so a machine check in guest mode stops only that VM (B13)
        vmwrite(vmcs::EXCEPTION_BITMAP, 1 << 18)?;
        vmwrite(vmcs::PF_ERROR_MASK, 0)?;
        vmwrite(vmcs::PF_ERROR_MATCH, 0)?;
        vmwrite(vmcs::CR3_TARGET_COUNT, 0)?;
        vmwrite(vmcs::EXIT_MSR_STORE_COUNT, 0)?;
        vmwrite(vmcs::EXIT_MSR_LOAD_COUNT, 0)?;
        vmwrite(vmcs::ENTRY_MSR_LOAD_COUNT, 0)?;
        vmwrite(vmcs::ENTRY_INTR_INFO, 0)?;
        vmwrite(vmcs::IO_BITMAP_A, io_bitmaps)?;
        vmwrite(vmcs::IO_BITMAP_B, io_bitmaps + 4096)?;
        vmwrite(vmcs::MSR_BITMAP, msr_bitmap)?;
        vmwrite(vmcs::EPT_POINTER, eptp(self.vm.ept.root, false))?;
        vmwrite(vmcs::VPID, vpid as u64)?;
        vmwrite(vmcs::VMCS_LINK_POINTER, u64::MAX)?;

        // ---- host state
        vmwrite(vmcs::HOST_CR0, regs::read_cr0())?;
        vmwrite(vmcs::HOST_CR3, regs::read_cr3())?;
        vmwrite(vmcs::HOST_CR4, regs::read_cr4())?;
        vmwrite(vmcs::HOST_CS_SEL, fv_arch::desc::SEL_CODE as u64)?;
        for f in [vmcs::HOST_SS_SEL, vmcs::HOST_DS_SEL, vmcs::HOST_ES_SEL] {
            vmwrite(f, fv_arch::desc::SEL_DATA as u64)?;
        }
        vmwrite(vmcs::HOST_FS_SEL, 0)?;
        vmwrite(vmcs::HOST_GS_SEL, 0)?;
        vmwrite(vmcs::HOST_TR_SEL, fv_arch::desc::SEL_TSS as u64)?;
        vmwrite(vmcs::HOST_FS_BASE, 0)?;
        vmwrite(vmcs::HOST_GS_BASE, p.self_ptr)?;
        vmwrite(vmcs::HOST_TR_BASE, &p.tables.tss as *const _ as u64)?;
        vmwrite(vmcs::HOST_GDTR_BASE, p.tables.gdt.as_ptr() as u64)?;
        vmwrite(vmcs::HOST_IDTR_BASE, crate::traps::idt_base())?;
        vmwrite(vmcs::HOST_SYSENTER_CS, 0)?;
        vmwrite(vmcs::HOST_SYSENTER_ESP, 0)?;
        vmwrite(vmcs::HOST_SYSENTER_EIP, 0)?;
        vmwrite(vmcs::HOST_EFER, msr::rdmsr(msr::IA32_EFER))?;
        vmwrite(vmcs::HOST_PAT, msr::rdmsr(msr::IA32_PAT))?;
        // SAFETY: address of the asm exit stub only.
        vmwrite(vmcs::HOST_RIP, unsafe { &fv_vmx_exit as *const u8 as u64 })?;

        match long {
            Some(l) => self.guest_state_long(caps, l)?,
            None => self.guest_state_real(caps, sipi_vector)?,
        }
        self.regs = GuestRegs {
            rsi: long.map(|l| l.rsi).unwrap_or(0),
            ..GuestRegs::default()
        };
        self.launched = false;
        if caps.invvpid_single() {
            vmx::invvpid(1, vpid);
        } else if caps.invvpid_all() {
            vmx::invvpid(2, 0);
        }
        if caps.invept_single() {
            vmx::invept(1, eptp(self.vm.ept.root, false));
        } else if caps.invept_all() {
            vmx::invept(2, 0);
        }
        Ok(())
    }

    pub(super) fn guest_state_long(
        &mut self,
        caps: &VmxCaps,
        layout: &Layout,
    ) -> Result<(), VmxError> {
        // ---- guest state: 64-bit long mode, flat segments
        let cr0 = controls::adjust_cr(0x8000_0033, caps.cr0_fixed0 & !0x8000_0001, caps.cr0_fixed1);
        let cr4 = controls::adjust_cr(regs::CR4_PAE, caps.cr4_fixed0, caps.cr4_fixed1);
        vmwrite(vmcs::GUEST_CR0, cr0)?;
        vmwrite(vmcs::GUEST_CR3, layout.cr3)?;
        // real CR4 keeps MCE set; the guest sees its own value (B13)
        vmwrite(vmcs::GUEST_CR4, cr4 | fv_vmx::cr4::FORCED)?;
        // CD/NW are host-owned (N6)
        vmwrite(vmcs::CR0_GUEST_HOST_MASK, fv_vmx::cr0::HOST_MASK)?;
        vmwrite(vmcs::CR0_READ_SHADOW, cr0)?;
        // the guest owns only the CR4 bits of its CPU model (ADR-029); VMXE stays hidden
        vmwrite(vmcs::CR4_GUEST_HOST_MASK, fv_vmx::cr4::HOST_MASK)?;
        vmwrite(vmcs::CR4_READ_SHADOW, fv_vmx::cr4::shadow(cr4))?;
        vmwrite(vmcs::GUEST_EFER, msr::EFER_LME | msr::EFER_LMA)?;
        vmwrite(vmcs::GUEST_PAT, 0x0007_0406_0007_0406)?;
        vmwrite(vmcs::GUEST_DEBUGCTL, 0)?;
        vmwrite(vmcs::GUEST_DR7, 0x400)?;
        vmwrite(vmcs::GUEST_RIP, layout.entry)?;
        vmwrite(vmcs::GUEST_RSP, layout.stack_top)?;
        vmwrite(vmcs::GUEST_RFLAGS, 2)?;
        vmwrite(vmcs::GUEST_INTERRUPTIBILITY, 0)?;
        vmwrite(vmcs::GUEST_ACTIVITY_STATE, 0)?;
        vmwrite(vmcs::GUEST_PENDING_DBG, 0)?;
        vmwrite(vmcs::GUEST_SYSENTER_CS, 0)?;
        vmwrite(vmcs::GUEST_SYSENTER_ESP, 0)?;
        vmwrite(vmcs::GUEST_SYSENTER_EIP, 0)?;

        const CODE_AR: u64 = 0xA09B; // G, L, P, S, execute/read accessed
        const DATA_AR: u64 = 0xC093; // G, D/B, P, S, read/write accessed
        let seg = |sel: u16, base, limit, ar, v: (u32, u32, u32, u32)| -> Result<(), VmxError> {
            vmwrite(v.0, sel as u64)?;
            vmwrite(v.1, base)?;
            vmwrite(v.2, limit)?;
            vmwrite(v.3, ar)
        };
        let (cs, ds) = (layout.cs, layout.ds);
        seg(
            cs,
            0,
            0xFFFF_FFFF,
            CODE_AR,
            (
                vmcs::GUEST_CS_SEL,
                vmcs::GUEST_CS_BASE,
                vmcs::GUEST_CS_LIMIT,
                vmcs::GUEST_CS_AR,
            ),
        )?;
        seg(
            ds,
            0,
            0xFFFF_FFFF,
            DATA_AR,
            (
                vmcs::GUEST_SS_SEL,
                vmcs::GUEST_SS_BASE,
                vmcs::GUEST_SS_LIMIT,
                vmcs::GUEST_SS_AR,
            ),
        )?;
        seg(
            ds,
            0,
            0xFFFF_FFFF,
            DATA_AR,
            (
                vmcs::GUEST_DS_SEL,
                vmcs::GUEST_DS_BASE,
                vmcs::GUEST_DS_LIMIT,
                vmcs::GUEST_DS_AR,
            ),
        )?;
        seg(
            ds,
            0,
            0xFFFF_FFFF,
            DATA_AR,
            (
                vmcs::GUEST_ES_SEL,
                vmcs::GUEST_ES_BASE,
                vmcs::GUEST_ES_LIMIT,
                vmcs::GUEST_ES_AR,
            ),
        )?;
        seg(
            ds,
            0,
            0xFFFF_FFFF,
            DATA_AR,
            (
                vmcs::GUEST_FS_SEL,
                vmcs::GUEST_FS_BASE,
                vmcs::GUEST_FS_LIMIT,
                vmcs::GUEST_FS_AR,
            ),
        )?;
        seg(
            ds,
            0,
            0xFFFF_FFFF,
            DATA_AR,
            (
                vmcs::GUEST_GS_SEL,
                vmcs::GUEST_GS_BASE,
                vmcs::GUEST_GS_LIMIT,
                vmcs::GUEST_GS_AR,
            ),
        )?;
        seg(
            0,
            0,
            0xFFFF,
            0x10000,
            (
                vmcs::GUEST_LDTR_SEL,
                vmcs::GUEST_LDTR_BASE,
                vmcs::GUEST_LDTR_LIMIT,
                vmcs::GUEST_LDTR_AR,
            ),
        )?; // unusable
        seg(
            0,
            0,
            0x67,
            0x8B,
            (
                vmcs::GUEST_TR_SEL,
                vmcs::GUEST_TR_BASE,
                vmcs::GUEST_TR_LIMIT,
                vmcs::GUEST_TR_AR,
            ),
        )?; // busy 64-bit TSS
        vmwrite(vmcs::GUEST_GDTR_BASE, layout.gdt_base)?;
        vmwrite(vmcs::GUEST_GDTR_LIMIT, layout.gdt_limit as u64)?;
        vmwrite(vmcs::GUEST_IDTR_BASE, 0)?;
        vmwrite(vmcs::GUEST_IDTR_LIMIT, 0)?;
        Ok(())
    }

    pub(super) fn guest_state_real(&mut self, caps: &VmxCaps, vector: u8) -> Result<(), VmxError> {
        // Real mode (unrestricted guest): CR0.PE = PG = 0, flat 64 KiB segments (SDM 3C 27.3.1.2).
        let cr0 = controls::adjust_cr(0x30, caps.cr0_fixed0 & !0x8000_0001, caps.cr0_fixed1);
        let cr4 = controls::adjust_cr(0, caps.cr4_fixed0, caps.cr4_fixed1);
        vmwrite(vmcs::GUEST_CR0, cr0)?;
        vmwrite(vmcs::GUEST_CR3, 0)?;
        vmwrite(vmcs::GUEST_CR4, cr4 | fv_vmx::cr4::FORCED)?;
        vmwrite(vmcs::CR0_GUEST_HOST_MASK, fv_vmx::cr0::HOST_MASK)?;
        vmwrite(vmcs::CR0_READ_SHADOW, cr0)?;
        vmwrite(vmcs::CR4_GUEST_HOST_MASK, fv_vmx::cr4::HOST_MASK)?;
        vmwrite(vmcs::CR4_READ_SHADOW, fv_vmx::cr4::shadow(cr4))?;
        vmwrite(vmcs::GUEST_EFER, 0)?;
        vmwrite(vmcs::GUEST_PAT, 0x0007_0406_0007_0406)?;
        vmwrite(vmcs::GUEST_DEBUGCTL, 0)?;
        vmwrite(vmcs::GUEST_DR7, 0x400)?;
        vmwrite(vmcs::GUEST_RIP, 0)?;
        vmwrite(vmcs::GUEST_RSP, 0)?;
        vmwrite(vmcs::GUEST_RFLAGS, 2)?;
        vmwrite(vmcs::GUEST_INTERRUPTIBILITY, 0)?;
        vmwrite(vmcs::GUEST_ACTIVITY_STATE, 0)?;
        vmwrite(vmcs::GUEST_PENDING_DBG, 0)?;
        vmwrite(vmcs::GUEST_SYSENTER_CS, 0)?;
        vmwrite(vmcs::GUEST_SYSENTER_ESP, 0)?;
        vmwrite(vmcs::GUEST_SYSENTER_EIP, 0)?;
        let seg = |sel: u64, base, limit, ar, v: (u32, u32, u32, u32)| -> Result<(), VmxError> {
            vmwrite(v.0, sel)?;
            vmwrite(v.1, base)?;
            vmwrite(v.2, limit)?;
            vmwrite(v.3, ar)
        };
        seg(
            (vector as u64) << 8,
            (vector as u64) << 12,
            0xFFFF,
            0x9B,
            (
                vmcs::GUEST_CS_SEL,
                vmcs::GUEST_CS_BASE,
                vmcs::GUEST_CS_LIMIT,
                vmcs::GUEST_CS_AR,
            ),
        )?;
        for v in [
            (
                vmcs::GUEST_SS_SEL,
                vmcs::GUEST_SS_BASE,
                vmcs::GUEST_SS_LIMIT,
                vmcs::GUEST_SS_AR,
            ),
            (
                vmcs::GUEST_DS_SEL,
                vmcs::GUEST_DS_BASE,
                vmcs::GUEST_DS_LIMIT,
                vmcs::GUEST_DS_AR,
            ),
            (
                vmcs::GUEST_ES_SEL,
                vmcs::GUEST_ES_BASE,
                vmcs::GUEST_ES_LIMIT,
                vmcs::GUEST_ES_AR,
            ),
            (
                vmcs::GUEST_FS_SEL,
                vmcs::GUEST_FS_BASE,
                vmcs::GUEST_FS_LIMIT,
                vmcs::GUEST_FS_AR,
            ),
            (
                vmcs::GUEST_GS_SEL,
                vmcs::GUEST_GS_BASE,
                vmcs::GUEST_GS_LIMIT,
                vmcs::GUEST_GS_AR,
            ),
        ] {
            seg(0, 0, 0xFFFF, 0x93, v)?;
        }
        seg(
            0,
            0,
            0xFFFF,
            0x10000,
            (
                vmcs::GUEST_LDTR_SEL,
                vmcs::GUEST_LDTR_BASE,
                vmcs::GUEST_LDTR_LIMIT,
                vmcs::GUEST_LDTR_AR,
            ),
        )?;
        seg(
            0,
            0,
            0xFFFF,
            0x8B,
            (
                vmcs::GUEST_TR_SEL,
                vmcs::GUEST_TR_BASE,
                vmcs::GUEST_TR_LIMIT,
                vmcs::GUEST_TR_AR,
            ),
        )?;
        vmwrite(vmcs::GUEST_GDTR_BASE, 0)?;
        vmwrite(vmcs::GUEST_GDTR_LIMIT, 0xFFFF)?;
        vmwrite(vmcs::GUEST_IDTR_BASE, 0)?;
        vmwrite(vmcs::GUEST_IDTR_LIMIT, 0xFFFF)?;
        Ok(())
    }
}
