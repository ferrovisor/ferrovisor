//! GDT/TSS/IDT, exception stubs and the fatal-exception dump with backtrace.

use core::arch::global_asm;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use fv_arch::desc::{self, Tss};

#[repr(C)]
pub struct TrapFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub vector: u64,
    pub error: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

// Stubs: vectors with a hardware error code push only the vector; the others push a
// dummy 0 first so the frame layout is uniform. Table `fv_isr_table` holds the entry points.
global_asm!(
    r#"
    .section .text
    .p2align 4
    .irp v, 0,1,2,3,4,5,6,7,9,15,16,18,19,20,22,23,24,25,26,27,28,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,64,65,66,67,68,69,70,71,72,73,74,75,76,77,78,79,80,81,82,83,84,85,86,87,88,89,90,91,92,93,94,95,96,97,98,99,100,101,102,103,104,105,106,107,108,109,110,111,112,113,114,115,116,117,118,119,120,121,122,123,124,125,126,127,128,129,130,131,132,133,134,135,136,137,138,139,140,141,142,143,144,145,146,147,148,149,150,151,152,153,154,155,156,157,158,159,160,161,162,163,164,165,166,167,168,169,170,171,172,173,174,175,176,177,178,179,180,181,182,183,184,185,186,187,188,189,190,191,192,193,194,195,196,197,198,199,200,201,202,203,204,205,206,207,208,209,210,211,212,213,214,215,216,217,218,219,220,221,222,223,224,225,226,227,228,229,230,231,232,233,234,235,236,237,238,239,240,241,242,243,244,245,246,247,248,249,250,251,252,253,254,255
    .p2align 4
fv_isr_\v:
    push 0
    push \v
    jmp fv_isr_common
    .endr
    .irp v, 8,10,11,12,13,14,17,21,29,30
    .p2align 4
fv_isr_\v:
    push \v
    jmp fv_isr_common
    .endr

fv_isr_common:
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
    mov rcx, rsp          // win64 ABI (x86_64-unknown-uefi): first arg in rcx
    cld
    sub rsp, 32           // win64 shadow space; rsp stays 16-byte aligned
    call {dispatch}
    add rsp, 32
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    add rsp, 16
    iretq

    .section .rodata
    .p2align 3
    .global fv_isr_table
fv_isr_table:
    .irp v, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,64,65,66,67,68,69,70,71,72,73,74,75,76,77,78,79,80,81,82,83,84,85,86,87,88,89,90,91,92,93,94,95,96,97,98,99,100,101,102,103,104,105,106,107,108,109,110,111,112,113,114,115,116,117,118,119,120,121,122,123,124,125,126,127,128,129,130,131,132,133,134,135,136,137,138,139,140,141,142,143,144,145,146,147,148,149,150,151,152,153,154,155,156,157,158,159,160,161,162,163,164,165,166,167,168,169,170,171,172,173,174,175,176,177,178,179,180,181,182,183,184,185,186,187,188,189,190,191,192,193,194,195,196,197,198,199,200,201,202,203,204,205,206,207,208,209,210,211,212,213,214,215,216,217,218,219,220,221,222,223,224,225,226,227,228,229,230,231,232,233,234,235,236,237,238,239,240,241,242,243,244,245,246,247,248,249,250,251,252,253,254,255
    .quad fv_isr_\v
    .endr
    .section .text
"#,
    dispatch = sym exception_dispatch,
);

extern "C" {
    static fv_isr_table: [u64; 256];
}

#[repr(C, align(16))]
struct Idt([(u64, u64); 256]);
static IDT: spin::Mutex<Idt> = spin::Mutex::new(Idt([(0, 0); 256]));

#[repr(C, packed)]
pub struct DescPtr {
    pub limit: u16,
    pub base: u64,
}

/// Known-good stack ranges, so the backtrace walker never dereferences wild pointers.
const MAX_STACKS: usize = 64;
static STACK_RANGES: spin::Mutex<[(u64, u64); MAX_STACKS]> = spin::Mutex::new([(0, 0); MAX_STACKS]);

pub fn register_stack(base: u64, top: u64) {
    let mut g = STACK_RANGES.lock();
    if let Some(s) = g.iter_mut().find(|s| s.0 == 0) {
        *s = (base, top);
    }
}

fn readable_stack_word(addr: u64) -> Option<u64> {
    let g = STACK_RANGES.try_lock()?;
    if g.iter().any(|&(b, t)| b != 0 && addr >= b && addr + 8 <= t) {
        // SAFETY: the address lies inside a registered, mapped hypervisor stack.
        Some(unsafe { core::ptr::read_volatile(addr as *const u64) })
    } else {
        None
    }
}

pub fn idt_base() -> u64 {
    &IDT.lock().0 as *const _ as u64
}

/// Fill the shared IDT (once, on the BSP).
pub fn init_idt() {
    let mut idt = IDT.lock();
    for (v, gate) in idt.0.iter_mut().enumerate() {
        // SAFETY: fv_isr_table is a 256-entry table emitted by the global_asm above.
        let h = unsafe { fv_isr_table[v] };
        *gate = desc::idt_gate(h, desc::SEL_CODE, desc::ist_for(v as u8), 0);
    }
}

/// Load this CPU's GDT (with its private TSS), the shared IDT, and segment registers.
/// `gdt` must stay alive and unmoved forever (it lives inside the leaked `PerCpu`).
pub fn load_cpu(gdt: &DescPtr) {
    let idt_ptr = DescPtr {
        limit: 256 * 16 - 1,
        base: &IDT.lock().0 as *const _ as u64,
    };
    load_tables(gdt, &idt_ptr);
}

/// Per-CPU descriptor tables: GDT with a TSS descriptor referring to `tss`.
#[repr(C, align(16))]
pub struct CpuTables {
    pub gdt: [u64; 5],
    pub tss: Tss,
}

impl CpuTables {
    pub fn new(ist_tops: [u64; 3]) -> Self {
        let mut t = CpuTables {
            gdt: [0; 5],
            tss: Tss::new(),
        };
        for (i, top) in ist_tops.iter().enumerate() {
            t.tss.ist[i] = *top;
        }
        t.gdt[1] = desc::GDT_CODE64;
        t.gdt[2] = desc::GDT_DATA;
        t
    }
    /// Finish the TSS descriptor once the struct has its final address.
    pub fn finalize(&mut self) {
        let base = &self.tss as *const Tss as u64;
        let (lo, hi) = desc::tss_descriptor(base, (core::mem::size_of::<Tss>() - 1) as u32);
        self.gdt[3] = lo;
        self.gdt[4] = hi;
    }
    pub fn gdt_ptr(&self) -> DescPtr {
        DescPtr {
            limit: 5 * 8 - 1,
            base: self.gdt.as_ptr() as u64,
        }
    }
}

/// Load GDT/IDT, reload segment registers and the task register.
fn load_tables(gdt: &DescPtr, idt: &DescPtr) {
    // SAFETY: the descriptor tables are static, fully initialised, and contain a valid
    // 64-bit code segment, flat data segment and an available TSS at the selectors used.
    unsafe {
        core::arch::asm!(
            "lgdt [{gdt}]",
            "lidt [{idt}]",
            "push {cs}",
            "lea {tmp}, [rip + 2f]",
            "push {tmp}",
            "retfq",
            "2:",
            "mov ax, {ds}",
            "mov ds, ax",
            "mov es, ax",
            "mov ss, ax",
            "xor eax, eax",
            "mov fs, ax",
            "mov gs, ax",
            "mov ax, {tss}",
            "ltr ax",
            gdt = in(reg) gdt,
            idt = in(reg) idt,
            cs = const desc::SEL_CODE as u64,
            ds = const desc::SEL_DATA,
            tss = const desc::SEL_TSS,
            tmp = lateout(reg) _,
            out("rax") _,
        );
    }
}

pub static BREAKPOINTS: AtomicU32 = AtomicU32::new(0);
/// vector + 1 of an exception a debug scenario deliberately provokes (0 = none)
pub static EXPECT_FAULT: AtomicU32 = AtomicU32::new(0);

const NAMES: [&str; 32] = [
    "#DE divide error",
    "#DB debug",
    "NMI",
    "#BP breakpoint",
    "#OF overflow",
    "#BR bound range",
    "#UD invalid opcode",
    "#NM device not available",
    "#DF double fault",
    "coprocessor overrun",
    "#TS invalid TSS",
    "#NP segment not present",
    "#SS stack fault",
    "#GP general protection",
    "#PF page fault",
    "reserved",
    "#MF x87 fp",
    "#AC alignment check",
    "#MC machine check",
    "#XM simd fp",
    "#VE virtualization",
    "#CP control protection",
    "reserved",
    "reserved",
    "reserved",
    "reserved",
    "reserved",
    "reserved",
    "#HV hypervisor injection",
    "#VC vmm communication",
    "#SX security",
    "reserved",
];

/// NMIs taken by the hypervisor (root mode and NMI exits from guest mode).
pub static NMIS: AtomicU64 = AtomicU64::new(0);

pub fn nmi_count() -> u64 {
    NMIS.load(Ordering::Relaxed)
}

extern "C" fn exception_dispatch(f: &mut TrapFrame) {
    if f.vector >= 32 {
        crate::smp::irq_dispatch(f.vector as u8);
        return;
    }
    if f.vector == 2 {
        // an NMI in root mode: nobody here sends NMIs on purpose (no NMI watchdog); count it and
        // continue instead of stopping the host (B13)
        crate::fatal::park_if_stopping();
        NMIS.fetch_add(1, Ordering::Relaxed);
        return;
    }
    if f.vector == 3 {
        BREAKPOINTS.fetch_add(1, Ordering::SeqCst);
        log::info!("FV-EXC: #BP at {:#x} handled", f.rip);
        return;
    }
    if f.vector == 18 {
        crate::fatal::machine_check(None, f.rip)
    }
    dump_frame(f);
    let expected = EXPECT_FAULT.load(Ordering::SeqCst);
    if expected != 0 && expected - 1 == f.vector as u32 {
        crate::fatal!(
            "FV-TEST: PASS (expected exception vector {} caught, dump above)",
            f.vector
        );
        crate::exit_qemu(true);
    }
    crate::fatal!("FV-PANIC unexpected exception vector {}", f.vector);
    crate::fatal::fatal_stop(
        crate::fatal::Kind::Exception,
        Some(f.rip),
        format_args!(
            "unexpected exception vector {} ({}) error={:#x}",
            f.vector,
            name_of(f.vector),
            f.error
        ),
    )
}

fn name_of(vector: u64) -> &'static str {
    NAMES
        .get(vector as usize)
        .copied()
        .unwrap_or("external/other")
}

pub fn dump_frame(f: &TrapFrame) {
    let name = NAMES
        .get(f.vector as usize)
        .copied()
        .unwrap_or("external/other");
    crate::fatal!(
        "FV-EXCEPTION vector={} ({}) error={:#x}",
        f.vector,
        name,
        f.error
    );
    crate::fatal!(
        "  RIP={:#018x} CS={:#x} RFLAGS={:#x} RSP={:#018x} SS={:#x}",
        f.rip,
        f.cs,
        f.rflags,
        f.rsp,
        f.ss
    );
    crate::fatal!(
        "  CR0={:#x} CR2={:#018x} CR3={:#x} CR4={:#x}",
        fv_arch::regs::read_cr0(),
        fv_arch::regs::read_cr2(),
        fv_arch::regs::read_cr3(),
        fv_arch::regs::read_cr4()
    );
    crate::fatal!(
        "  RAX={:#018x} RBX={:#018x} RCX={:#018x} RDX={:#018x}",
        f.rax,
        f.rbx,
        f.rcx,
        f.rdx
    );
    crate::fatal!(
        "  RSI={:#018x} RDI={:#018x} RBP={:#018x} R8 ={:#018x}",
        f.rsi,
        f.rdi,
        f.rbp,
        f.r8
    );
    crate::fatal!(
        "  R9 ={:#018x} R10={:#018x} R11={:#018x} R12={:#018x}",
        f.r9,
        f.r10,
        f.r11,
        f.r12
    );
    crate::fatal!(
        "  R13={:#018x} R14={:#018x} R15={:#018x}",
        f.r13,
        f.r14,
        f.r15
    );
    backtrace(f.rip, f.rbp);
}

pub fn backtrace(rip: u64, rbp: u64) {
    crate::fatal!("  backtrace:");
    crate::fatal!("    #0 {:#018x}", rip);
    let mut i = 1;
    fv_arch::backtrace::walk(rbp, 24, readable_stack_word, |ret| {
        crate::fatal!("    #{} {:#018x}", i, ret);
        i += 1;
    });
}
