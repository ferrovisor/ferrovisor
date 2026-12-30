# 04 — Architecture & technology plan

This document describes the implemented design. Parts that are designed but not built yet are marked
**(planned)**. Decisions and their reasons: `02-decisions.md`.

## 1. Overview
```
┌──────────────┐ ┌─────────┐ ┌─────────┐ ┌─────────┐
│  mgmt VM (1) │ │ worker1 │ │ worker2 │ │ workerN │      Linux guests
│ Linux, fvctl │ │         │ │         │ │         │
│ igc/e1000e ◄─┼─┼─ NIC (passthrough via VT-d)                │
└──────┬───────┘ └────┬────┘ └────┬────┘ └────┬────┘
   VMCALL (priv)      │ virtio-mmio: console / blk / net
───────┴──────────────┴───────────┴───────────┴─────────────────────
 Ferrovisor (Rust, no_std, UEFI PE, identity-mapped)
  boot · mm · smp · sched · vmx/ept · vcpu exits · vdev (uart, x2apic, ioapic,
  virtio) · vswitch · block (NVMe, volumes) · vt-d · hypercalls · log
─────────────────────────────────────────────────────────────────────
 Hardware: Intel CPU (VT-x, VT-d) · NVMe · NIC · UART / framebuffer console
```

## 2. Host boot flow
1. UEFI loads `ferrovisor.efi`; `efi_main` runs with firmware services.
2. Read load options (`key=value`) / `\fv.cfg`; init early console (UEFI ConOut +
   16550 + debugcon).
3. Collect: memory map, RSDP (ACPI 2.0 config table), SMBIOS (info only).
4. Allocate with UEFI before exit:
   - AP trampoline pages **below 1 MiB**,
   - the heap (64 MiB, fixed; per-VM accounting and admission in ADR-027),
   - boot stack, IST stacks, a pool for the boot page tables.
   The persistent log ring lives in a reserved RAM region (ADR-014).
5. `ExitBootServices`. From here: no firmware calls.
6. Own GDT/TSS/IDT, own page tables (identity map; image W^X), enable NX, WP, SMEP, PAT setup.
   (SMAP is not enabled.)
7. Frame allocator from the final memory map (conventional + boot-services memory);
   heap on top.
8. ACPI: MADT (CPUs, APIC IDs), MCFG (ECAM), DMAR (VT-d units), FADT (reset reg),
   SPCR (serial console location), HPET (calibration fallback).
9. x2APIC on BSP; TSC frequency from CPUID 0x15/0x16, else calibrate against HPET /
   ACPI PM timer.
10. VT-d (DMA and interrupt remapping) before any device DMA.
11. Start APs on first use (INIT-SIPI-SIPI → trampoline 16→32→64-bit → per-CPU entry);
    per-CPU data via `GS` base, idle loop; VMXON when a CPU first runs a vCPU.
12. With `scenario=<name>` (test image `hv-test`, ADR-052): run that scenario through the scenario hook. Without one
    (production image, `cargo xtask build --production`, ADR-040..043):
    1. boot arguments from `fv.cfg` and the load options; `boot_wait` seconds of "press any key" on the firmware
       console (menu: continue / edit the arguments, prefilled / no NIC / halt / clear the crash counter);
       `display=fb` opens the framebuffer console after the menu and replays the log so far onto it;
    2. crash guard (ADR-041): `FV-PREV-CRASH`, safe mode (no management VM) after `crash_limit` crashes in a row;
       `fatal::arm(on_panic)`: from here every fatal host error is `fatal_stop` (crash record, reset or halt);
    3. management VM start (`services::supervisor::start`: NIC choice with fallback, `mgmt_mem`/`mgmt_vcpus`);
    4. the boot CPU runs the scheduler forever; its hook polls the supervisor (ADR-042) and marks the boot healthy
       after `healthy_s`.

## 3. Host memory
- Identity mapping of all RAM and MMIO ranges that are used (MMIO mapped UC via PAT).
- Physical memory classes: hypervisor image, heap, per-CPU stacks (with guard pages),
  page-table pool, **guest page pool** (2 MiB pages in several extents, sized from the machine, ADR-044; a VM's RAM is up to
  64 runs of it, ADR-045; pre-zeroed list +
  dirty list; also the source of the copy-on-write frames of forks, with a promise per fork),
  log region, DMA buffers (identity-mapped for devices; VT-d maps them for the
  hypervisor's own devices too).
- `fv-mm` provides `FrameAllocator`, `PageTableBuilder` (generic over paging levels,
  reused for host tables, EPT, guest boot tables, VT-d second-level tables).

## 4. Virtualization core (VMX)
- Per-pCPU VMXON region; per-vCPU VMCS + MSR bitmap + I/O bitmap (I/O bitmaps: trap
  all ports). No virtual-APIC page: the x2APIC is emulated through MSR exits.
- Controls computed from `IA32_VMX_TRUE_*` capability MSRs ("allowed-0/1"); a pure
  function, unit-tested.
- Used features: EPT (4-level, no A/D bits), VPID, unrestricted guest,
  "use MSR bitmaps", "use I/O bitmaps", "secondary controls", "enable RDTSCP" and
  "enable INVPCID" (as available), exits on HLT, RDPMC, MONITOR, MWAIT and (without a
  passthrough device) WBINVD, load/save of EFER, PAT and the debug controls. Not used: VMX
  preemption timer (slices end through the host APIC timer, ADR-019), XSAVES, APICv.
- Guest XCR0/XSAVE: the components of the guest CPU model (x87/SSE/AVX[/AVX-512]; guest
  `XSETBV` validated by `fv_vmx::xcr0::valid`); extended state, CR2 and DR0-3/DR6 are switched once per scheduling
  slice by `CpuState` (XSAVE/XRSTOR with the full host mask, ADR-028). Every piece of guest-
  reachable CPU state and how it is isolated: `docs/08-isolation.md`.
- **vCPU run loop** (per pCPU):
  ```
  loop {
    pick vCPU from run queue (or idle → HLT with interrupts on)
    inject pending interrupt (or request interrupt-window exit)
    arm the host APIC timer = min(slice end, guest LAPIC deadline)
    VMRESUME/VMLAUNCH
    handle exit → Continue | Block(until) | Yield | Kill(VmFault)
  }
  ```
- **Exit handling (worker VMs)**

| Exit | Handling |
|---|---|
| CPUID | Allow-listed host values + hypervisor leaves (§6) |
| RDMSR/WRMSR | Allow-list: EFER/STAR/LSTAR/… via VMCS or pass-through bitmap; x2APIC MSRs (0x800–0x8FF) emulated; TSC_DEADLINE; kvmclock MSRs; MISC_ENABLE; else #GP |
| I/O | 0x3F8–0x3FF UART; PIC (0x20/0x21, 0xA0/0xA1) and CMOS (0x70/0x71) minimal models; 0x64 (write 0xFE) and 0xCF9 = reset → VM stops; 0x80 ignore; 0xCF8–0xCFF virtual PCI conf1 (every VM; only the management VM has a device behind it); string I/O stops the VM; all else: reads → all-ones, writes ignored, noted once (64 notes per VM) |
| EPT violation | MMIO dispatch (virtio-mmio, IOAPIC, passthrough BARs) via instruction decoding of the faulting MOV; CoW faults for forked VMs; else VmFault |
| HLT | Block vCPU until interrupt or timer |
| External interrupt | Host handles it (ack exiting); the host APIC timer ends the slice or fires the guest's LAPIC timer |
| Interrupt window | Inject pending vector |
| Triple fault | VM stops (guest reboot = stop, `reboot=k`/`reboot=t`) |
| INIT / SIPI | AP startup (real mode at SIPI vector via unrestricted guest) |
| VMCALL | Hypercall dispatch (§9) |
| XSETBV | Validated against the guest CPU model, else #GP |
| MOV to CR4 (host-owned bit) | #GP (ADR-029) |
| RDPMC / MONITOR, MWAIT / VMX instructions | #GP / #UD / #UD |
| INVD, WBINVD | No-op (WBINVD native with a passthrough device) |
| MOV DR | No exit; DR0-3/DR6 switched per slice, DR7 by the VMCS |
| EPT misconfig, VM-entry failure | Bug → kill VM, full diagnostic dump |

- **Interrupt-state dump `FV-IRQ-DIAG`:** when a guest reads the IOAPIC redirection table 10,000 times without
  writing it (a kernel spinning in `synchronize_irq`), or its console shows a kernel soft lockup, RCU stall or hung
  task, the vCPU dumps the VM's interrupt state before its next entry: RFLAGS.IF, interruptibility, pending
  injection, every IOAPIC redirection entry with its input line, the IOAPIC's last 64 state changes
  (`fv_devices::ioapic::IrqEvent`) and every LAPIC's IRR/ISR/TMR. Header at WARN, details at INFO; at most once
  per reason and VM (the trigger is guest-controlled, so the dump is bounded to two times ~80 lines per VM).

- **MMIO instruction decoding:** a small decoder for the MOV forms Linux uses on MMIO
  (`mov r/m, reg`, `mov reg, r/m`, `movzx`, 8/16/32/64-bit) in every paging and code mode
  (ADR-030). Pure logic, fuzzed.

## 5. Guest platform (worker VM)

### Guest physical memory map
| Range | Use |
|---|---|
| 0x0000_0000 – 0x0000_0FFF | reserved (zeroed) |
| 0x0000_1000 – 0x0000_6FFF | boot page tables (identity, 4 GiB, 2 MiB pages) |
| 0x0000_7000 | guest GDT (64-bit boot) |
| 0x0000_8000 | `boot_params` (zero page) |
| 0x0000_9000 | kernel command line (max 4 KiB) |
| 0x0001_0000 – 0x0009_EFFF | usable low RAM (Linux real-mode trampoline) |
| 0x0009_F000 – 0x000F_FFFF | reserved; MP floating pointer + MP config table at 0xF_0000 |
| 0x0010_0000 – … | RAM; kernel loaded at its ELF segment addresses / `pref_address` |
| top of RAM | initrd |
| 0xD000_0000 + n·0x1000 | virtio-mmio device n |
| 0xFEC0_0000 | IOAPIC (8 pins, ADR-024) |
| 0xFEE0_0000 | LAPIC MMIO (unused; x2APIC only — reserved) |
| 0x1_0000_0000 – … | RAM above `guest_low` (high region, ADR-045) |

Guest RAM is a low region from GPA 0 (ADR-018) of at most `guest_low=` MiB (default 3072) and, for the rest, a high
region from 4 GiB (ADR-045). Both are backed by up to 64 runs of guest-pool pages (ADR-044), described by the VM's
`GuestRamMap`. Kernel, initrd and boot data live in the low region; the e820 map lists both. Workers and the management VM
are limited to 56 GiB (`GUEST_MEM_MAX`); the pool decides what is available (the management VM's low region is at
least 256 MiB).

### Fatal host errors (ADR-041)
`fatal::fatal_stop` is the single exit: NMI to the other CPUs, `FV-CRASH:` record in the RAM log ring (with a crash counter in the
ring header), reset or halt per `on_panic=`. The next boot logs `FV-PREV-CRASH:`; after `crash_limit` crashes in a row it starts
in safe mode without the management VM. A boot clears the counter after `healthy_s` seconds of management VM uptime.

### Supervision of the management VM (ADR-042)
`supervisor::poll` runs in the boot CPU's scheduler hook. It notices a stopped management VM, logs the reason and the console tail,
destroys the VM (NIC reset, IOMMU domain freed) and relaunches it with back-off 0, 1, 2, 4 ... 60 s; five unexpected stops within ten
minutes are followed by a pause of ten minutes (`FV-MGMT-GIVEUP`), then it starts over. A restart the VM asks for with `HV_RESTART_MGMT` is planned and does not count. A management VM that
runs but hangs is caught by its heartbeat: `fvctl daemon` calls `HV_HEARTBEAT` every 5 s through its API lock; once the first one arrived,
60 s without one is logged as `FV-MGMT-HANG` (with the console tail) and the VM is stopped and relaunched like one that stopped by itself
(an unexpected stop). The restarted `fvctl`
takes the workers back from `VM_LIST` (name, egress policy and address are in each worker's owner blob) and re-installs the nft rules.

### Devices & interrupts
- virtio-mmio n → IOAPIC pin `5 + n` → vector programmed by Linux in the IOAPIC
  redirection table → injected into the target vCPU's virtual x2APIC.
- Kernel cmdline (worker, baseline, `hv/src/boot_cfg.rs`):
  `reboot=k panic=-1 acpi=off pci=off tsc=reliable no_timer_check nokaslr console=hvc0
  8250.nr_uarts=0 virtio_mmio.device=4K@0xd0000000:5 …` (the 16550 with `earlyprintk` is a
  debugging option; the management VM uses `pci=conf1`).
- Console output (virtio-console or 16550) goes into a per-VM byte ring (64 KiB) that the
  management VM reads with `VM_CONSOLE`.

### Timekeeping
- TSC passed through (no TSC exiting); invariant TSC required on the host.
- kvmclock (ADR-008) gives the guest TSC frequency and wall clock.
- LAPIC timer: TSC-deadline mode (and one-shot/periodic); the hypervisor arms the host APIC
  timer (TSC-deadline) for the earlier of slice end and guest deadline while the vCPU runs,
  and for the wake-up while it is blocked. Guest TSC = host TSC + the VMCS TSC offset (0 for cold VMs; a fork continues its template's TSC, ADR-046); the scheduler converts deadlines to host TSC.

## 6. CPUID policy (guest CPU model, ADR-029)
- **Allow-list** in `fv-vmx::cpuid` (unit-tested): per leaf and register, the guest sees host ∩
  allow; a leaf or bit not listed reads as 0. Max basic leaf 0xD, max extended leaf 0x80000008.
  Synthesized: x2APIC, TSC-deadline, hypervisor bit, OSXSAVE (mirrors guest CR4), topology
  (leaf 0xB) and APIC IDs from the VM's vCPU count.
- Not offered: VMX/SMX, MONITOR/MWAIT, PMU (leaf 0xA), PKU, LA57 (48-bit linear addresses in
  0x80000008), CET, UINTR, KL, WAITPKG, TSX, AMX, MPX, SGX, PT, RDT, ARCH_LBR, hybrid, XSAVES.
- Leaf 0xD: x87/SSE/AVX, plus the AVX-512 group when the host has all of it; the size in ECX is
  computed for exactly these components.
- Speculation controls the hypervisor emulates (IBRS/IBPB, STIBP, L1D_FLUSH, SSBD,
  ARCH_CAPABILITIES) are shown when the host has them. IA32_ARCH_CAPABILITIES is filtered to its
  vulnerability bits (`fv_arch::mitigations::guest_arch_caps`).
- CR4 (`fv-vmx::cr4`) and XCR0 refuse with #GP what CPUID hides. RDPMC raises #GP and
  MONITOR/MWAIT raise #UD. WBINVD is a no-op except in VMs with a passthrough device.
- 0x40000000: max leaf + "KVMKVMKVM\0\0\0".
- 0x40000001: features = CLOCKSOURCE2 (+ STABLE bit), extended as implemented.
- New leaves or bits need a row in `docs/08-isolation.md` and a check in `hostile_cpu_model`.

## 7. Management VM
- Same kernel family with `mgmt` config: PCI, NIC drivers (e1000e/igb/igc), nftables,
  virtio.
- Initramfs: busybox + `fvctl` (Rust, static musl: the binary `fvctl-daemon` of `mgmt/fvctl-daemon`, installed as
  `/bin/fvctl`, ADR-057) + `ip`/`nft`.
- Gets: 1 vCPU on pCPU 0, 512 MiB RAM (default; 256 MiB minimum, no staging window since ADR-048),
  virtual PCI bus with the passed-through NIC, one virtio-net "hub port" (`vmnet0`), a
  console. It is the first VM at boot but not "VM 1" by rule: a restarted management VM has a higher id,
  the `privileged` flag is what counts. The supervisor (`hv/src/services/supervisor.rs`, ADR-042) restarts it with back-off after any
  stop, releases the NIC, and the fresh `fvctl` rebuilds its table and nft rules from the per-VM owner blob (`VM_LIST`,
  ABI 3.0). `POST /restart` asks for a planned restart (`HV_RESTART_MGMT`). **(planned)** a second vCPU, a
  virtio-blk state volume.
- The API (`fvctl daemon`, HTTP JSON on port 8080) is closed to workers and limited on the uplink
  to the `mgmt_admin=` allow-list (ADR-031); remote callers send a bearer token whose hash is `mgmt_token=` (ADR-049).
  Its request and reply records, and the API version (`GET /version` reports `api`), are defined once in the crate
  `ferrovisor` (`ferrovisor::api`); the daemon builds its replies from them, and `ferrovisor::Client` is the client
  library (ADR-056). The command line's client commands are the published crate `fvctl` (`fvctl::cli::run`); the
  daemon (`mgmt/fvctl-daemon`) adds `daemon` to that command line as an extension (ADR-057).
- **Passthrough implementation**
  - VT-d: root/context tables; device's domain uses second-level tables that mirror
    the mgmt VM's guest-physical → host-physical map (built by the same
    `PageTableBuilder`).
  - Interrupt remapping: device MSI → IRTE → host vector on the mgmt VM's pCPU →
    injected as the guest vector the mgmt VM programmed into the (emulated) MSI
    capability. Posted interrupts later.
  - Virtual PCI config space (conf1 ports): only passthrough devices visible; BARs keep
    their host addresses and are mapped 1:1 in EPT (UC, ADR-022); MSI/MSI-X
    capability and table emulated; other config writes filtered.
  - Device reset before handing to the mgmt VM and at release: FLR, secondary bus reset, device-specific reset
    (`fv_drivers::pci_quirks`, `hv/src/platform/pci_quirks.rs`: Intel CTRL.RST), D3hot->D0 checked with Cache Line Size;
    none of them works -> panic (`FV-PCI-RESET-FAILED`, ADR-022 amendment 2026-11-14).

## 8. Network (hub-and-spoke vswitch)
- Ports: mgmt (port 0, `vmnet0`) and one per worker virtio-net.
- Worker → anything: copied into the mgmt port's RX queue. Source MAC checked = assigned MAC;
  a worker port is also bound to its IPv4 address: only IPv4 from that address and ARP naming
  that MAC and address are forwarded, everything else is dropped and counted (`spoofed`,
  `filtered`; ADR-033).
- Mgmt → worker: forwarded by destination MAC; broadcast from mgmt → all workers
  (ARP); worker broadcast → mgmt only.
- Addressing: mgmt `vmnet0` = 10.200.0.1/16; workers get an address from the management VM's
  pool (10.200.0.2 .. 10.200.255.254, lowest free first, reused after destroy) and the MAC
  `02:46:56:01:<ip3>:<ip4>`, passed in the VM spec; the hypervisor validates the pair, binds the
  switch port to it and refuses duplicates. The IP reaches the worker via the kernel cmdline
  (`ip=` param) — no DHCP needed in workers.
- mgmt VM: `nft` NAT; `forward` chain default drop with one accept rule per worker (`ip saddr`
  = its bound address, `ip daddr` in its allow-list or, for `allow`, outside the private ranges) that marks
  the connection with the VM's id; later packets pass only for the live VM with that id and address
  (ADR-060); worker-to-worker traffic through
  the management VM and new connections from the uplink to workers are dropped. Egress entries
  are validated as IPv4/CIDR; a rule nft rejects destroys the worker, and without the table no
  networked worker is created (fail closed).
- Copy path in hypervisor: batch processing per notification, byte budget per receive queue
  (256 KiB per worker, 2 MiB at the hub; frames are charged to the receiver, ADR-027);
  zero-copy later.

## 9. Hypercall ABI (`fv-hypercall` crate, shared by hv and fvctl)
- `VMCALL`, `RAX = 0x4656_0000 | nr`, args in RBX, RCX, RDX, RSI; result in RAX
  (0 = ok, negative errno-style).
- Buffers are guest-physical addresses of the caller; the hypervisor validates ranges.
- Unprivileged (any VM): `FV_VERSION`, `FV_LOG_WRITE` (rate-limited), `FV_READY` (snapshot
  point; returns 0 in the original and the VM id in a fork), `FV_CONFIG_READ` (the VM's configuration blob: host
  wall clock, fresh entropy, host name, user data), `FV_STATE` (the guest reports `READY`; `VM_STATUS` flag). ABI 4.0, ADR-046.
- Privileged (mgmt VM only): `VM_CREATE(spec_gpa)` (names the kernel and initramfs images; `-EAGAIN` while it zeroes the RAM in slices, ABI 5.2), `IMG_CREATE(size, name)`,
  `IMG_WRITE(img, offset, gpa, len)`, `IMG_SEAL`, `IMG_DELETE`, `IMG_LIST` (images, ABI 5.0, ADR-048),
  `VM_START`, `VM_STOP`, `VM_DESTROY`, `VM_STATUS`, `VM_CONSOLE`, `VM_SNAPSHOT`, `VM_FORK`,
  `VM_LIST`, `LOG_READ`, `HV_STATS`, `HV_RESET`, `HV_RESTART_MGMT` (ABI 3.0, ADR-042), `HV_HEARTBEAT` (ABI 5.1, ADR-042). Reserved numbers that return `-ENOSYS`: `VOL_LIST`,
  `NET_PORT_CONFIG` **(planned)**.
- Hypercalls are accepted from CPL 0 only (`-EPERM` otherwise, ADR-037): user space goes through
  the guest kernels' `/dev/fvhv` (one ioctl per hypercall, buffers copied by the driver).
- Images (ADR-048): kernels and initramfs are objects of the hypervisor, uploaded in pieces of at most 64 KiB (the size of
  the `/dev/fvhv` buffer; `IMG_WRITE` appends front to back), sealed, named, listed and deleted; a VM created from them keeps them
  until it started. They live in guest-pool pages as one run each, charged to an image budget of a quarter of the pool, and are
  gone after a host reset (the client uploads again).
- VM spec (versioned, hand-written codec, ADR-023): the kernel and initramfs image ids, memory, vCPUs, cmdline, flags (network,
  16550 console, test disk), watchdog, worker MAC and IPv4 address (with the network flag), and the owner blob (256 bytes,
  ADR-042), and the host name and user data of the configuration blob. `VM_FORK` takes a `ForkSpec` (owner and
  configuration). `VM_STATUS` and `VM_LIST` return the owner blob. Volumes and limits **(planned)**.
- Events: the daemon polls `VM_STATUS`/`VM_CONSOLE`. **(planned)** an events channel (virtio
  device or vsock).

## 10. Storage
- NVMe driver: admin queue, identify, one I/O queue pair per pCPU, **polling** with bounce
  buffers (ADR-021). **(planned)** MSI-X completions, guest pages as DMA buffers.
- On-disk layout: LBA 0..N = `FVVOL` header + volume table (name, id, extents,
  flags, generation, checksum); rest = extent pool.
- virtio-blk backend: request → bounds-checked extent mapping → NVMe command through a
  bounce buffer. The hypervisor's VT-d domain identity-maps all RAM (known gap, ADR-022).
- Volumes are used by scenarios only; the hypercall ABI has no volume calls yet.
- Later: read-only shared base volumes + CoW overlay volumes (block-level), erofs
  images produced in the mgmt VM.

## 11. Snapshot / fork (fast start)
- Template VM (single vCPU) boots to a "ready" point and calls `FV_READY`.
- `VM_SNAPSHOT` arms the snapshot; at `FV_READY` the vCPU and device state are captured and
  the template stops. Its RAM becomes a shared, reference-counted block.
- `VM_FORK` creates a new VM whose EPT maps the shared block read-only at 2 MiB; the first
  write to a page copies it (4 KiB CoW; the private pages are found through the fork's EPT).
  `FV_READY` returns the fork's VM id.
- Hygiene (ADR-046): the fork's configuration blob has fresh entropy and the host's wall clock; the guest agent
  (`fv-agent`) reseeds the kernel, sets the host name, runs the post-fork command and reports `FV_STATE(READY)`.
  The read shadows of CR0/CR4 are part of the snapshot. The fork's CMOS clock starts at host time.
- NIC (ADR-047): a template with a NIC can be snapshotted; its port is closed at the freeze (address and MAC free again). A fork
  with `F_NET` gets a port bound to its own pool address and MAC; the agent applies them (MAC, address, /16, default route) and until
  then the switch drops what the fork sends with the template's address. `fvctl vm fork --net` allocates the address, installs the
  egress rule (default deny) and gives both back at destroy or `ttl_s`.
- Forks have a console and optionally a NIC: no disk, one vCPU. **(planned)** disks and more vCPUs, see
  `fork-design-notes.md`.

## 12. Logging & observability
- One logger with pluggable sinks (16550, debugcon, framebuffer console, RAM ring that survives
  a warm reset; ADR-014). Per-pCPU lock-free rings are **(planned)**. Log lines a guest
  can trigger are rate-limited per VM (ADR-027).
- Counters per VM: exits by reason, interrupts injected, net/blk ops, CoW faults, memory
  (RAM, CoW, EPT, heap with limit and peak) in `VM_STATUS`.
- `HV_STATS` hypercall → `fvctl stats` / `GET /stats`. **(planned)** Prometheus metrics.

## 13. Security
- Spectre/MDS/L1TF class mitigations on VM transitions: L1D flush on VM entry (if
  needed by CPU), VERW on entry, IBPB when switching between VMs, RSB stuffing on exit,
  `IA32_SPEC_CTRL` save/restore, SSBD per guest as host default.
- Rely on firmware microcode; the revision is logged at boot.
- Isolation contract for CPU state: `08-isolation.md`. Guest CPU model as allow-lists (§6).
- Per-VM heap accounting, limits and admission (ADR-027); a hostile-guest test tier
  (`hostile_*` scenarios, in the tests repository).
- All guest-provided indices/addresses are validated; device models are fuzzed.
- VT-d is mandatory for passthrough and for the hypervisor's own DMA devices.

## 14. Code layout
```
ferrovisor/
├── hv/src/                 library `hv` + production binary (no_std). Only glue + hardware access; logic lives in crates/
│   ├── lib.rs              `hv::boot(Hooks)`: boot, argument handling, dispatch; the list of modules public for the scenarios
│   ├── main.rs             production binary `hv.efi`: `hv::boot(Hooks::NONE)`
│   ├── boot_cfg.rs         helpers shared by production code and the scenarios (all_cpus, guest cmdlines)
│   ├── arch/               CPU/platform bring-up: acpi apic mitigations percpu reset smp time traps wdt xstate
│   ├── mm/                 mem (frame allocator, heap), guestmem (guest RAM access, CoW), snapshot (fork templates)
│   ├── virt/               vmx (VMXON/VMCS plumbing), vm/ (Vm, Vcpu, exit handling), vmm (VM registry), sched
│   ├── platform/           host hardware glue, one file per driver: pci vtd nvme passthrough
│   └── services/           hypercall, vsw (vswitch), console, logring, fbcon
├── crates/                 host-testable libraries (see "Layering" below)
│   ├── fv-arch/            cpuid, msr, port io, gdt/idt/tss, apic, tsc, acpi tables
│   ├── fv-mm/              frame allocator, page-table builder, guest memory
│   ├── fv-vmx/             vmcs, controls, ept, exit decode, cpuid policy, insn decoder
│   ├── fv-boot/            bzImage, boot_params, e820, MP table, cmdline, boot args, hw_all campaign
│   ├── fv-devices/         guest-visible device models: uart16550, lapic, ioapic, virtio core + console/blk/net, pci-virt
│   ├── fv-drivers/         pure parts of host drivers: nvme, vtd, pci (config decoding, topology)
│   ├── fv-net/             vswitch
│   ├── fv-block/           volumes, FVVOL format
│   ├── fv-hypercall/       ABI (no_std + std)
│   ├── fv-log/ fv-logring/ fv-fbcon/   log sinks, persistent ring, framebuffer console
├── ferrovisor/             published crate: API records (`ferrovisor::api`) and the blocking client (ADR-056)
├── fvctl/                  published crate: the command line (`fvctl::cli`) and the client binary `fvctl` (ADR-057)
├── mgmt/
│   └── fvctl-daemon/       mgmt-VM daemon, not published; its binary is the VM's `fvctl` (std, musl)
├── guest/                  inputs of the guest image build: kernel configs, initramfs recipes
├── fuzz/                   fuzz targets with their own seeded driver (`cargo xtask fuzz`)
├── xtask/                  public build tooling: production image, guest kernels, audits, layering, fuzz (library + binary, ADR-053)
└── .github/workflows/      CI
```

The scenarios, the test image and the test-guest programs are in the test repository, not in this tree.

### Layering rules
- Dependencies point downwards only. Layer 0: `ferrovisor` (published: no path dependencies at all), `fv-arch`, `fv-mm`, `fv-block`, `fv-net`, `fv-hypercall`, `fv-logring`,
  `fv-fbcon`, `fv-drivers`; layer 1: `fv-log`, `fv-vmx`, `fv-boot`, `fv-devices`, `fv-agent`, `fvctl` (published: path
  dependencies on published crates only); layer 2: `fv-agent-linux`, `hv`, `mgmt/fvctl-daemon`; layer 3: the test crates `guest-init`, `db-init`, `fv-scenarios`; layer 4: `hv-test` (all in the test repository).
  The table is in `xtask/src/layering.rs` (the test crates have their own table in the test repository); `cargo xtask layering` checks it.
- Production code in `hv` cannot reach the scenarios (they are a crate above it, ADR-052); shared helpers go to
  `boot_cfg.rs` or the layer they belong to. Test-only knobs in `hv` sit behind the feature `test-hooks`, which only
  `fv-scenarios`/`hv-test` enable; `cargo xtask check-production` checks that the production image has no scenario code.
- Test-only code lives in the test repository (scenario bodies in `fv-scenarios`), `fuzz/` and the `#[cfg(test)]` modules of the crates.
- A new exit handler goes into the matching file of `hv/src/virt/vm/` (`exits.rs`, `pio_msr.rs`, `mmio_emul.rs`, ...);
  decoding logic that does not need the VMCS belongs into `fv-vmx` with a host test.

### Adding a host driver (checklist)
1. `crates/fv-drivers/src/<dev>.rs`: register layouts, command/queue encodings, state machines and topology/decision
   logic behind traits (`ConfigRead`, ...), with host unit tests. No `unsafe`, no raw addresses.
2. `hv/src/platform/<dev>.rs`: only the hardware access (volatile MMIO, DMA buffers, interrupts) with `// SAFETY:` comments.
3. Add the file to `xtask/src/audit.rs` (`why` table) and run `cargo xtask unsafe-audit --write`.
4. A scenario (descriptor and body, in the test repository), plus a `hw_` variant if it needs real hardware.
5. An ADR in `docs/02-decisions.md` when a decision is involved.

### Adding a device model
`crates/fv-devices/src/<model>.rs`: a state machine driven by the exit handlers through small traits (`GuestMemory`,
`PortIo`, `Mmio`), host-tested; wire it up in `hv/src/virt/vm/` (device bus in `mod.rs`, port/MMIO dispatch in `pio_msr.rs` /
`mmio_emul.rs`).
