//! Intel VT-x hardware layer: VMXON, VMCS access, VM entry/exit stub.
//! Pure logic (encodings, control adjustment, decoding) lives in `fv-vmx`; the VM object
//! with exit handling lives in `vm.rs`.

use crate::mem;
use crate::percpu::PerCpu;
use core::arch::{asm, global_asm};
use core::sync::atomic::Ordering;
use fv_arch::{msr, regs};
use fv_vmx::caps::VmxCaps;
use fv_vmx::controls;

#[derive(Debug)]
#[allow(dead_code)] // payloads are read through Debug when reporting
pub enum VmxError {
    NoVmx,
    Caps(fv_vmx::caps::CapError),
    FeatureControlLocked,
    VmxonFailed,
    OutOfMemory,
    /// admission refused: the VM's heap limit does not fit (ADR-027)
    HeapBudget,
    Control(&'static str, u32),
    VmcsOp(&'static str),
}

pub static CAPS: spin::Once<VmxCaps> = spin::Once::new();

pub fn read_caps() -> &'static VmxCaps {
    CAPS.call_once(|| VmxCaps::from_msrs(msr::rdmsr))
}

// ----------------------------------------------------------------- VMX instructions
pub fn vmread(field: u32) -> u64 {
    let v: u64;
    let fail: u8;
    // SAFETY: VMREAD with a VMCS loaded on this CPU; failure is reported via flags.
    unsafe {
        asm!("vmread {v}, {f}", "setbe {e}", v = out(reg) v, f = in(reg) field as u64, e = out(reg_byte) fail, options(nostack))
    };
    if fail != 0 {
        log::error!("vmread({field:#x}) failed");
        return 0;
    }
    v
}

pub fn vmwrite(field: u32, val: u64) -> Result<(), VmxError> {
    let fail: u8;
    // SAFETY: VMWRITE to the current VMCS; failure is reported via flags.
    unsafe {
        asm!("vmwrite {f}, {v}", "setbe {e}", f = in(reg) field as u64, v = in(reg) val, e = out(reg_byte) fail, options(nostack))
    };
    if fail != 0 {
        log::error!("vmwrite({field:#x}, {val:#x}) failed");
        return Err(VmxError::VmcsOp("vmwrite"));
    }
    Ok(())
}

pub fn vmclear(pa: u64) -> Result<(), VmxError> {
    let fail: u8;
    // SAFETY: `pa` is the physical address of a VMCS region owned by us.
    unsafe {
        asm!("vmclear [{p}]", "setbe {e}", p = in(reg) &pa, e = out(reg_byte) fail, options(nostack))
    };
    if fail != 0 {
        return Err(VmxError::VmcsOp("vmclear"));
    }
    Ok(())
}

pub fn vmptrld(pa: u64) -> Result<(), VmxError> {
    let fail: u8;
    // SAFETY: as for vmclear.
    unsafe {
        asm!("vmptrld [{p}]", "setbe {e}", p = in(reg) &pa, e = out(reg_byte) fail, options(nostack))
    };
    if fail != 0 {
        return Err(VmxError::VmcsOp("vmptrld"));
    }
    Ok(())
}

fn vmxon(pa: u64) -> bool {
    let fail: u8;
    // SAFETY: CR4.VMXE set, fixed bits satisfied, `pa` is a VMXON region with the right revision id.
    unsafe {
        asm!("vmxon [{p}]", "setbe {e}", p = in(reg) &pa, e = out(reg_byte) fail, options(nostack))
    };
    fail == 0
}

/// INVVPID (type 1 = single context) / INVEPT (type 1 = single context, 2 = all).
pub fn invvpid(kind: u64, vpid: u16) {
    let desc: [u64; 2] = [vpid as u64, 0];
    // SAFETY: descriptor is a valid 128-bit INVVPID descriptor on the stack.
    unsafe { asm!("invvpid {k}, [{d}]", k = in(reg) kind, d = in(reg) &desc, options(nostack)) };
}
pub fn invept(kind: u64, eptp: u64) {
    let desc: [u64; 2] = [eptp, 0];
    // SAFETY: descriptor is a valid 128-bit INVEPT descriptor on the stack.
    unsafe { asm!("invept {k}, [{d}]", k = in(reg) kind, d = in(reg) &desc, options(nostack)) };
}

// ----------------------------------------------------------------- per-CPU enable
pub fn alloc_zeroed_frame(n: usize) -> Result<u64, VmxError> {
    let mut g = mem::MM.lock();
    let st = g.as_mut().ok_or(VmxError::OutOfMemory)?;
    let pa = st
        .fa
        .alloc_contiguous(n, 1)
        .map_err(|_| VmxError::OutOfMemory)?;
    // SAFETY: freshly allocated frames inside identity-mapped RAM.
    unsafe { core::ptr::write_bytes(pa as *mut u8, 0, n * 4096) };
    Ok(pa)
}

/// Enter VMX operation on the calling CPU (idempotent).
pub fn enable_this_cpu(p: &PerCpu) -> Result<&'static VmxCaps, VmxError> {
    if regs::cpuid(1, 0).2 & (1 << 5) == 0 {
        return Err(VmxError::NoVmx);
    }
    let caps = read_caps();
    caps.check_required().map_err(VmxError::Caps)?;
    if p.vmxon_pa.load(Ordering::Acquire) != 0 {
        return Ok(caps);
    }
    // IA32_FEATURE_CONTROL: lock bit 0, "VMXON outside SMX" bit 2.
    let fc = msr::rdmsr(msr::IA32_FEATURE_CONTROL);
    if fc & 1 == 0 {
        // SAFETY: firmware left the MSR unlocked; set VMXON-outside-SMX and lock (SDM 3C §23.7).
        unsafe { msr::wrmsr(msr::IA32_FEATURE_CONTROL, fc | 0b101) };
    } else if fc & 0b100 == 0 {
        return Err(VmxError::FeatureControlLocked);
    }
    let cr0 = controls::adjust_cr(regs::read_cr0(), caps.cr0_fixed0, caps.cr0_fixed1);
    let cr4 = controls::adjust_cr(
        regs::read_cr4() | regs::CR4_VMXE,
        caps.cr4_fixed0,
        caps.cr4_fixed1,
    );
    // SAFETY: values adjusted to the VMX fixed bits; only sets bits the CPU requires.
    unsafe {
        regs::write_cr0(cr0);
        regs::write_cr4(cr4);
    }
    let region = alloc_zeroed_frame(1)?;
    // SAFETY: region is a zeroed 4 KiB frame we own; first dword = VMCS revision id.
    unsafe { core::ptr::write_volatile(region as *mut u32, caps.revision) };
    if !vmxon(region) {
        return Err(VmxError::VmxonFailed);
    }
    p.vmxon_pa.store(region, Ordering::Release);
    log::info!("cpu{}: {caps}", p.index);
    Ok(caps)
}

// ----------------------------------------------------------------- guest registers + entry asm
#[repr(C)]
#[derive(Default, Clone, Copy, Debug)]
pub struct GuestRegs {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
}

global_asm!(
    r#"
    .macro LOAD_GUEST
    mov rax, [rcx + 0]
    mov rbx, [rcx + 8]
    mov rdx, [rcx + 24]
    mov rsi, [rcx + 32]
    mov rdi, [rcx + 40]
    mov rbp, [rcx + 48]
    mov r8,  [rcx + 56]
    mov r9,  [rcx + 64]
    mov r10, [rcx + 72]
    mov r11, [rcx + 80]
    mov r12, [rcx + 88]
    mov r13, [rcx + 96]
    mov r14, [rcx + 104]
    mov r15, [rcx + 112]
    mov rcx, [rcx + 16]
    .endm

    .section .text
    .global fv_vmx_run
    .global fv_vmx_exit
// u64 fv_vmx_run(GuestRegs *regs /*rcx*/, u64 launched /*rdx*/)  -- win64 ABI
// returns 0 after a VM exit, 1 if VMLAUNCH/VMRESUME failed
fv_vmx_run:
    push rbx
    push rbp
    push rdi
    push rsi
    push r12
    push r13
    push r14
    push r15
    push rcx                    // [rsp] = regs pointer, also HOST_RSP
    mov eax, 0x6C14             // HOST_RSP
    vmwrite rax, rsp
    jbe 9f
    test edx, edx
    jnz 1f
    LOAD_GUEST
    vmlaunch
    jmp 9f
1:  LOAD_GUEST
    vmresume
9:  add rsp, 8
    mov eax, 1
    jmp 8f
fv_vmx_exit:
    xchg [rsp], rcx             // rcx = regs pointer, [rsp] = guest rcx
    mov [rcx + 0], rax
    mov [rcx + 8], rbx
    mov [rcx + 24], rdx
    mov [rcx + 32], rsi
    mov [rcx + 40], rdi
    mov [rcx + 48], rbp
    mov [rcx + 56], r8
    mov [rcx + 64], r9
    mov [rcx + 72], r10
    mov [rcx + 80], r11
    mov [rcx + 88], r12
    mov [rcx + 96], r13
    mov [rcx + 104], r14
    mov [rcx + 112], r15
    pop rax
    mov [rcx + 16], rax
    // no guest value stays in a register the host does not restore below (isolation contract)
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    xor r10d, r10d
    xor r11d, r11d
    xor eax, eax
8:  pop r15
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rdi
    pop rbp
    pop rbx
    ret
"#
);

extern "C" {
    pub fn fv_vmx_run(regs: *mut GuestRegs, launched: u64) -> u64;
    pub static fv_vmx_exit: u8;
}
