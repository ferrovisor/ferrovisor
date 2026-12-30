//! The hypervisor as a library (ADR-052): [`boot`] is the whole boot path. Two binaries call it:
//! the production image `hv` (`src/main.rs`, no hooks) and the test image `hv-test`
//! (`hv-test` in the test repository, with the scenario dispatcher of `fv-scenarios`).
//!
//! `hv` is not published and has no API promise. The modules below marked `#[doc(hidden)]` are
//! public only because the test scenarios (`fv-scenarios`) use them:
//!
//! - arch: `acpi`, `apic`, `fatal`, `mitigations`, `percpu`, `reset`, `smp`, `time`, `traps`, `wdt`
//! - mm: `account`, `mem`
//! - platform: `nvme`, `passthrough`, `pci`, `vtd`
//! - services: `console` (for the `fatal!` macro), `fbcon`, `hypercall`, `images`, `logring`,
//!   `mgmt`, `vsw`
//! - virt: `linux_boot`, `sched`, `vm`, `vmm`, `vmx`
//! - `boot_cfg`, `payloads`, `production`
//! - root items: [`exit_qemu`], [`BOOT_HOLD_S`], the `fatal!` macro
//!
//! Test-only knobs (`guest_seg_max=`, `pool_scrub=`, `vm_create_stall_s=`, `mgmt_pause_s=`, `pci_noquirks`) are compiled only with the cargo feature
//! `test-hooks`, which the production build never enables.
#![no_std]

extern crate alloc;

mod arch;
#[doc(hidden)]
pub mod boot_cfg;
mod mm;
#[doc(hidden)]
pub mod payloads;
mod platform;
#[doc(hidden)]
pub mod production;
mod prompt;
mod services;
mod virt;

// short paths: `crate::smp`, `crate::vm`, `crate::pci`, ... keep working; the `pub` ones are the
// surface the test scenarios use (list above)
use arch::xstate;
#[doc(hidden)]
pub use arch::{acpi, apic, fatal, mitigations, percpu, reset, smp, time, traps, wdt};
#[doc(hidden)]
pub use mm::{account, mem};
use mm::{guestmem, snapshot};
#[doc(hidden)]
pub use platform::{nvme, passthrough, pci, vtd};
use services::supervisor;
#[doc(hidden)]
pub use services::{console, fbcon, hypercall, images, logring, mgmt, vsw};
#[doc(hidden)]
pub use virt::{linux_boot, sched, vm, vmm, vmx};

use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use fv_boot::args::BootArgs;
use fv_mm::FrameAllocator;
use uefi::boot::{self, AllocateType, MemoryType};
use uefi::mem::memory_map::MemoryMap;

const HEAP_SIZE: usize = 64 << 20;
const STACK_PAGES: usize = 64; // 256 KiB incl. guard page
const IST_PAGES: usize = 8; // 32 KiB incl. guard page
const PT_POOL_PAGES: usize = 512; // 2 MiB for the boot page tables

/// Report to QEMU via isa-debug-exit (0x10 pass / 0x11 fail) and park the CPU.
pub fn exit_qemu(pass: bool) -> ! {
    fbcon::final_banner(pass);
    fv_arch::port::outb(0xF4, if pass { 0x10 } else { 0x11 });
    wdt::disable();
    reset::maybe_reset_after_exit();
    fv_arch::regs::halt_forever()
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    fatal!("FV-PANIC {}", info);
    traps::backtrace(0, fv_arch::regs::read_rbp());
    fatal::fatal_stop(fatal::Kind::Panic, None, format_args!("{}", info.message()))
}

/// What a test image adds to the boot path. The production image passes [`Hooks::NONE`].
#[derive(Clone, Copy)]
pub struct Hooks {
    /// Called with the scenario name and the boot arguments when `scenario=<name>` is given, at
    /// the point where production would start (`production::run`). `None`: such a boot fails with
    /// "this build has no test scenarios".
    pub scenario: Option<fn(&str, &BootArgs) -> !>,
}

impl Hooks {
    pub const NONE: Hooks = Hooks { scenario: None };
}

struct Boot {
    hooks: Hooks,
    args: BootArgs,
    stack: (u64, u64),
    ist: [(u64, u64); 3],
    pool: (u64, u64),
    trampoline: u64,
    rsdp: u64,
    image: (u64, u64),
}
static BOOT: spin::Once<Boot> = spin::Once::new();
/// `hold=N` boot argument (u32::MAX = run until power-off); read by hw_mgmt.
pub static BOOT_HOLD_S: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(u32::MAX);

fn alloc_pages(n: usize, max_addr: Option<u64>) -> u64 {
    let ty = match max_addr {
        Some(a) => AllocateType::MaxAddress(a),
        None => AllocateType::AnyPages,
    };
    boot::allocate_pages(ty, MemoryType::LOADER_DATA, n)
        .expect("allocate_pages")
        .as_ptr() as u64
}

/// The arguments (load options win over `fv.cfg`) and their text: the boot prompt offers the text
/// for editing, file first so that the load options still win when it is parsed again.
fn load_args() -> (BootArgs, alloc::string::String) {
    use uefi::proto::loaded_image::LoadedImage;
    let mut from_opts = BootArgs::default();
    let mut text = alloc::string::String::new();
    let mut opts_text = alloc::string::String::new();
    if let Ok(li) = boot::open_protocol_exclusive::<LoadedImage>(boot::image_handle()) {
        if let Ok(s) = li.load_options_as_cstr16() {
            from_opts = BootArgs::parse_ucs2(s.to_u16_slice());
            opts_text = fv_boot::args::load_options_text(s.to_u16_slice());
        }
    }
    let mut from_file = BootArgs::default();
    if let Ok(fs) = boot::get_image_file_system(boot::image_handle()) {
        let mut fs = uefi::fs::FileSystem::new(fs);
        if let Ok(data) = fs.read(uefi::cstr16!("\\fv.cfg")) {
            if let Ok(t) = core::str::from_utf8(&data) {
                from_file = BootArgs::parse(t);
                text = fv_boot::args::one_line(t);
            }
        }
    }
    if !opts_text.is_empty() {
        if !text.is_empty() {
            text.push(' ');
        }
        text.push_str(&opts_text);
    }
    (from_opts.or(&from_file), text)
}

/// The boot path, called from the UEFI entry of a binary (after `#[uefi::entry]` has set up the
/// firmware tables). Never returns.
pub fn boot(hooks: Hooks) -> ! {
    // Early console and heap first (argument parsing allocates), then args decide the rest.
    console::init_early();
    let heap_base = alloc_pages(HEAP_SIZE / 4096, None);
    // SAFETY: freshly allocated LOADER_DATA pages, never freed.
    unsafe { mem::claim_heap(heap_base, HEAP_SIZE) };
    let (args, args_text) = load_args();
    reset::RESET_AFTER_S.store(args.reset_s.unwrap_or(u32::MAX), Ordering::Relaxed);
    logring::init(args.ring);
    // production boot: the boot menu runs on the firmware console, `display=fb` takes effect after
    // it (then the log so far is replayed onto the screen). Scenarios open the framebuffer at once.
    let early = if args.scenario.is_none() {
        BootArgs { fb: false, ..args }
    } else {
        args
    };
    console::apply_args(&early);
    console::add_ring_sink();
    if fbcon::active() {
        log::info!("display: framebuffer console {}", fbcon::info());
    }
    log::info!(
        "Ferrovisor {} {}",
        env!("CARGO_PKG_VERSION"),
        env!("FV_GIT_SHA")
    );
    if args.unknown > 0 {
        log::warn!("{} unrecognised boot argument(s)", args.unknown);
    }
    // production boot: a short window to override the arguments from the keyboard (firmware input)
    let args = if args.scenario.is_none() {
        let after = prompt::run(
            args,
            &args_text,
            fv_boot::config::resolve(&args).0.boot_wait_s,
        );
        // `display=fb` (from the file or typed at the prompt), `serial=`, `log=` take effect here
        console::reconfigure(&early, &after);
        after
    } else {
        args
    };
    // failure policy (ADR-041): production only; scenarios keep `exit_qemu` unless they arm it
    if args.scenario.is_none() {
        fatal::arm(fv_boot::config::resolve(&args).0.on_panic);
    }
    // heap= (ADR-027, N14): the first 64 MiB are claimed above; more comes as a second span
    let heap_mib = fv_boot::config::resolve(&args).0.heap_mib as usize;
    if heap_mib > HEAP_SIZE >> 20 {
        let extra = (heap_mib << 20) - HEAP_SIZE;
        let base = alloc_pages(extra / 4096, None);
        // SAFETY: freshly allocated LOADER_DATA pages, never freed.
        unsafe { mem::claim_heap(base, extra) };
        log::info!(
            "heap: {heap_mib} MiB (heap=), second span {base:#x}+{} MiB",
            extra >> 20
        );
    }

    // Everything we need before ExitBootServices.
    let stack = alloc_pages(STACK_PAGES, None);
    let ist = [0, 1, 2].map(|_| alloc_pages(IST_PAGES, None));
    let pool = alloc_pages(PT_POOL_PAGES, None);
    let trampoline = alloc_pages(smp::TRAMP_PAGES, Some(0xF_F000));
    let rsdp = uefi::system::with_config_table(|t| {
        let find = |g| t.iter().find(|e| e.guid == g).map(|e| e.address as u64);
        find(uefi::table::cfg::ConfigTableEntry::ACPI2_GUID)
            .or_else(|| find(uefi::table::cfg::ConfigTableEntry::ACPI_GUID))
    })
    .unwrap_or(0);
    let image = {
        use uefi::proto::loaded_image::LoadedImage;
        let li = boot::open_protocol_exclusive::<LoadedImage>(boot::image_handle())
            .expect("LoadedImage");
        let (b, s) = li.info();
        (b as u64, s)
    };
    log::info!(
        "image {:#x}+{:#x}, rsdp {:#x}, trampoline {:#x}, heap {:#x}+{} MiB",
        image.0,
        image.1,
        rsdp,
        trampoline,
        heap_base,
        HEAP_SIZE >> 20
    );

    let stack_t = (stack, stack + (STACK_PAGES as u64) * 4096);
    BOOT.call_once(|| Boot {
        hooks,
        args,
        stack: stack_t,
        ist: ist.map(|b| (b, b + (IST_PAGES as u64) * 4096)),
        pool: (pool, (PT_POOL_PAGES as u64) * 4096),
        trampoline,
        rsdp,
        image,
    });
    // Keep the UEFI stack only until our own exists: switch now.
    // SAFETY: `stack_t.1` is the top of a fresh 256 KiB region; stage2 never returns.
    unsafe {
        core::arch::asm!(
            "mov rsp, {top}",
            "xor ebp, ebp",
            "call {f}",
            top = in(reg) stack_t.1,
            f = sym stage2,
            options(noreturn)
        )
    }
}

extern "C" fn stage2() -> ! {
    let b = BOOT.get().unwrap();
    traps::register_stack(b.stack.0, b.stack.1);
    for s in b.ist {
        traps::register_stack(s.0, s.1);
    }

    log::info!("exiting boot services");
    console::FIRMWARE_GONE.store(true, Ordering::SeqCst);
    // SAFETY: no boot-services calls or protocols are used after this point
    // (ConOut sink disabled via FIRMWARE_GONE, allocator is our own).
    let map = unsafe { boot::exit_boot_services(None) };
    // From here: never touch firmware again.
    // SAFETY: interrupts must stay off until our IDT is loaded.
    unsafe { core::arch::asm!("cli", options(nomem, nostack)) };
    traps::init_idt();
    let bsp = percpu::create(
        0,
        fv_arch::regs::cpuid(0xB, 0).3,
        b.stack,
        [b.ist[0].1, b.ist[1].1, b.ist[2].1],
    );
    percpu::activate(bsp);

    let mut regions: Vec<mem::Region> = map
        .entries()
        .map(|d| mem::Region {
            start: d.phys_start,
            end: d.phys_start + d.page_count * 4096,
            kind: mem::classify(d.ty),
        })
        .collect();
    // The map buffer lives in boot-services memory that we are about to recycle; it must
    // not be freed through firmware.
    core::mem::forget(map);
    mem::normalize(&mut regions);

    let mut total_free = 0u64;
    let mut fa = FrameAllocator::new();
    for r in regions.iter().filter(|r| r.kind == mem::Kind::Free) {
        // Low memory (< 1 MiB) stays out of the allocator (trampoline, legacy areas).
        let s = r.start.max(1 << 20);
        if r.end > s {
            fa.add_region(s, r.end - s);
            total_free += r.end - s;
        }
    }
    log::info!(
        "memory: {} regions, {} MiB allocatable",
        regions.len(),
        total_free >> 20
    );
    for r in &regions {
        log::debug!("  {:#012x}-{:#012x} {:?}", r.start, r.end, r.kind);
    }

    smp::install_trampoline(b.trampoline);
    fbcon::suspend();
    if let Err(e) = mem::build_and_switch(&regions, b.pool, b.image, b.trampoline, fa) {
        fatal!("FV-PANIC page table setup failed: {e}");
        fatal::fatal_stop(
            fatal::Kind::Init,
            None,
            format_args!("page table setup failed: {e}"),
        );
    }
    fbcon::resume();
    // Guard pages: lowest page of each of our stacks.
    mem::guard_page(b.stack.0);
    for s in b.ist {
        mem::guard_page(s.0);
    }
    log::info!(
        "own page tables active (NX, WP, SMEP); trampoline page {:#x}, rsdp {:#x}",
        b.trampoline,
        b.rsdp
    );

    match acpi::init(b.rsdp) {
        Ok(a) => log::info!(
            "acpi: {} tables, {} cpus ({} enabled), {} ioapic, hpet={}, mcfg={}, dmar units={}",
            a.tables.len(),
            a.cpus.len(),
            a.cpus.iter().filter(|c| c.enabled).count(),
            a.ioapics.len(),
            a.hpet.is_some(),
            a.mcfg.len(),
            a.drhd.len()
        ),
        Err(e) => log::error!("acpi: init failed: {e:?}"),
    }

    // Platform: TSC frequency, x2APIC on the BSP.
    smp::TRAMPOLINE.store(b.trampoline, Ordering::SeqCst);
    if let Some(a) = acpi::INFO.get() {
        time::init(a);
    }
    let (x2, dl) = apic::supported();
    if !x2 || !dl {
        fatal!("FV-PANIC CPU lacks x2APIC ({x2}) or TSC-deadline ({dl})");
        fatal::fatal_stop(
            fatal::Kind::Init,
            None,
            format_args!("CPU lacks x2APIC ({x2}) or TSC-deadline ({dl})"),
        );
    }
    apic::disable_pic();
    smp::cpu_features_init();
    apic::enable_local();
    log::info!("x2APIC enabled on BSP, apic id {}", apic::id());
    if let Some(a) = acpi::INFO.get() {
        apic::mask_ioapics(&a.ioapics);
    }

    mitigations::init();
    mitigations::check_floor(b.args.ucode_min, b.args.ucode_strict);
    smp::SMT_ALLOWED.store(b.args.smt, Ordering::Release);
    // DMA / interrupt remapping before any device DMA starts.
    let ram: Vec<(u64, u64)> = regions
        .iter()
        .filter(|r| matches!(r.kind, mem::Kind::Free | mem::Kind::Used | mem::Kind::Acpi))
        .map(|r| (r.start, r.end))
        .collect();
    if b.args.vtd_off {
        log::info!("vtd: skipped (vtd=off)");
        vtd::set_state(fv_boot::nicplan::VtdState::OffByArg);
    } else {
        vtd::TRACE.store(b.args.vtd_trace, Ordering::Relaxed);
        vtd::FORCE_FLUSH.store(b.args.vtd_flush, Ordering::Relaxed);
        match vtd::init(&ram) {
            Ok(true) => vtd::set_state(fv_boot::nicplan::VtdState::On),
            Ok(false) => {
                log::info!("vtd: not available");
                vtd::set_state(fv_boot::nicplan::VtdState::NoHardware);
            }
            Err(e) => {
                log::error!("vtd: init failed: {e:?}");
                vtd::set_state(fv_boot::nicplan::VtdState::Failed(alloc::format!("{e:?}")));
            }
        }
    }

    BOOT_HOLD_S.store(b.args.hold_s.unwrap_or(u32::MAX), Ordering::Relaxed);
    if let Some(p) = b.args.fork_cow_pct {
        vmm::set_fork_cow_pct(p);
    }
    if let Some(m) = b.args.guest_low_mib {
        vmm::set_guest_low_mib(m);
    }
    #[cfg(feature = "test-hooks")]
    if let Some(m) = b.args.guest_seg_max_mib {
        vmm::set_guest_seg_max_mib(m);
    }
    #[cfg(feature = "test-hooks")]
    if b.args.pool_scrub == Some(false) {
        vmm::POOL_SCRUB.store(false, Ordering::Relaxed);
        log::info!("pool: no background zeroing (pool_scrub=off)");
    }
    #[cfg(feature = "test-hooks")]
    if let Some(s) = b.args.vm_create_stall_s {
        hypercall::VM_CREATE_STALL_S.store(s, Ordering::Relaxed);
    }
    #[cfg(feature = "test-hooks")]
    if let Some(s) = b.args.mgmt_pause_s {
        supervisor::PAUSE_S.store(s, Ordering::Relaxed);
    }
    supervisor::NET_FAIL_RESET.store(b.args.mgmt_net_reset, Ordering::Relaxed);
    if let Some(s) = b.args.mgmt_boot_timeout_s {
        supervisor::BOOT_TIMEOUT_S.store(s, Ordering::Relaxed);
    }
    if let Some(n) = b.args.wdt_s {
        wdt::enable(n);
    }
    #[cfg(feature = "test-hooks")]
    if b.args.pci_noquirks {
        platform::pci_quirks::disable();
    }
    pci::NOASPM.store(b.args.pci_noaspm, Ordering::Relaxed);
    if b.args.pci_census {
        if let Some(a) = acpi::INFO.get() {
            if pci::init(&a.mcfg) {
                pci::census(b.args.pci_quiesce);
            }
        }
    }

    match (b.args.scenario, b.hooks.scenario) {
        (Some(s), Some(run)) => run(s.as_str(), &b.args),
        (Some(s), None) => {
            log::error!(
                "scenario `{}` requested, but this build has no test scenarios",
                s.as_str()
            );
            exit_qemu(false)
        }
        (None, _) => production::run(&b.args),
    }
}
