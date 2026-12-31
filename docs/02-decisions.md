# 02 — Architecture decisions

Format: short ADRs. Status is `accepted` unless noted. Change a decision only by
editing it here (with date and reason) — never silently in code.

---

## ADR-001 Bare-metal type-1, not a KVM-based VMM
**Decision:** Ferrovisor runs directly on hardware. No Linux host, no KVM.
**Why:** minimal TCB, full control over scheduling and memory, learning goal.
**Consequences:** we must do OS work ourselves (boot, memory, SMP, interrupts, IOMMU,
drivers). Mitigated by ADR-010 (NIC drivers live in the management VM) and a very
short hardware list. Accepted cost: ~60 % of effort is "being an OS".

## ADR-002 Rust, stable toolchain, `x86_64-unknown-uefi` target
**Decision:** Rust stable pinned in `rust-toolchain.toml`. The hypervisor is a
`no_std`/`no_main` UEFI PE binary. Inline/global `asm!` for low-level entry code.
**Why:** the UEFI target ships prebuilt `core`/`alloc`, no `build-std` or nightly needed.
**Consequences:** if a nightly feature becomes necessary, document it here first.

## ADR-003 Intel VT-x only
**Decision:** Support Intel VMX with EPT, VPID and *unrestricted guest*. No AMD SVM.
**Why:** the development host and the planned lab mini PC are Intel; Intel adds
AMT (remote console) and well-documented TCO watchdog; one vendor halves the hardest
code.
**Minimum CPU features:** VMX, EPT, VPID, unrestricted guest, x2APIC with TSC-deadline
timer, invariant TSC; VT-d with interrupt remapping for passthrough. (The VMX preemption
timer and EPT A/D bits were on this list but are not used: slices end through the host APIC
timer, ADR-019.)
**Optional (detected, used if present):** APIC virtualization / posted interrupts,
TSC scaling.

## ADR-004 Host boot via UEFI, single-file artifact
**Decision:** The hypervisor is `ferrovisor.efi`, loaded by UEFI (locally from an ESP
or via iPXE/HTTP netboot). The management-VM kernel + initramfs (and in test builds
the test guests) are **embedded** in the same file.
**Why:** one artifact to netboot; no filesystem driver needed after ExitBootServices.
**Boot arguments:** UEFI load options (e.g. passed by iPXE `chain ferrovisor.efi
key=value ...`), falling back to `\fv.cfg` on the boot volume. Only a handful of keys
(`log=`, `scenario=`, `serial=`, ...); the production keys (`mgmt_mem=`, `mgmt_vcpus=`, `mgmt_nic=`, `heap=`,
`on_panic=`, `boot_wait=`) are ADR-040; `crash_limit=` and `healthy_s=` are ADR-041; the management VM supervision is ADR-042.

## ADR-005 Host platform: identity-mapped, x2APIC, MSI only, static ACPI only
**Decision:** The hypervisor runs identity-mapped (VA == PA) with its own page tables
(1 GiB/2 MiB pages for RAM, 4 KiB with W^X for the hypervisor image). Host interrupts
via x2APIC; devices only via MSI/MSI-X. Parse static ACPI tables (RSDP→XSDT: MADT,
MCFG, DMAR, HPET, SPCR, FADT for reset) — **no AML interpreter**.
**Why:** removes whole subsystems (legacy PIC/IOAPIC routing, ACPI bytecode).
**Consequences:** devices without MSI are unsupported.

## ADR-006 Guest boot: Linux 64-bit boot protocol, no guest firmware
**Decision:** Load an x86 `bzImage`, build `boot_params` (zero page), e820 map, command
line, initrd; enter the kernel's 64-bit entry point (load address + 0x200) in long
mode with identity-mapped page tables prepared by the hypervisor.
**Why:** fastest possible boot, no real-mode BIOS emulation.
**Consequences:** AP startup still uses INIT/SIPI with Linux's real-mode trampoline →
requires *unrestricted guest* (ADR-003).

## ADR-007 Guest platform: virtio-mmio, x2APIC, minimal IOAPIC, MP table, no ACPI
**Decision:** Worker guests see:
- virtio-mmio (virtio 1.x "modern") devices announced on the kernel command line
  (`virtio_mmio.device=4K@0x…:IRQ`): console, blk, net, later vsock;
- an emulated 16550 UART at 0x3F8 (early boot / debug console only);
- an emulated x2APIC (MSR interface) with TSC-deadline timer;
- a minimal emulated IOAPIC at 0xFEC00000 (pins for virtio-mmio IRQs);
- an MP table (`acpi=off`), no PCI (`pci=off`) — except the management VM, which
  gets a virtual PCI bus via legacy config ports (`pci=conf1`) for passthrough.
**Why:** smallest device model Linux accepts; no PCI enumeration on worker boot.

## ADR-008 Look like KVM to the guest (paravirt subset)
**Decision:** CPUID leaf `0x40000000` returns the signature `KVMKVMKVM`; we implement a
subset of KVM's paravirtual interface, starting with **kvmclock**
(`MSR_KVM_SYSTEM_TIME_NEW`, `MSR_KVM_WALL_CLOCK_NEW`). Feature bits in CPUID
`0x40000001` advertise **only** what we implement.
**Why:** unmodified Linux gets a stable clock, TSC frequency, and accepts x2APIC
without interrupt remapping — without guest patches.
**Later candidates:** PV EOI, steal time, PV send-IPI.
**Own hypercalls** use `VMCALL` with numbers in a range that cannot clash with KVM's
(`0x4656_0000 + n`, "FV").

## ADR-009 Control plane in a privileged management VM
**Decision:** A Linux management VM ("mgmt VM", VM id 0) is started automatically at
boot from the embedded image. It is the only VM allowed privileged hypercalls
(create/destroy VMs, load images, configure network/volumes, read logs). It runs the
API (`fvctl` daemon), image handling, logging/metrics export and later the
orchestrator integration.
**Why:** keeps TCP/IP, HTTP, TLS, image formats out of the hypervisor.
**Consequences:** mgmt VM is part of the TCB for management; if it crashes, the
hypervisor restarts it (worker VMs keep running).

## ADR-010 Network via driver domain (NIC passthrough to mgmt VM)
**Decision:** The physical NIC is passed through (VT-d) to the mgmt VM and driven by
Linux's own driver. Worker VMs get virtio-net. The hypervisor implements a
**hub-and-spoke switch**: frames from a worker always go to the mgmt VM's port; frames
from the mgmt VM are delivered by destination MAC to the worker. Workers cannot talk
to each other directly. The mgmt VM routes/NATs/filters with nftables (L3, one /32 per
worker).
**Why:** zero NIC drivers in the hypervisor; any NIC Linux supports works; filtering
and routing with standard tools.
**Consequences:** extra copy + mgmt-VM CPU on the data path (fine for homelab/CI).
Later options: native driver for one NIC family, or SR-IOV VFs passed to workers.
Anti-spoofing (source MAC per port) is enforced by the hypervisor.

## ADR-011 Storage: native NVMe driver, simple volumes
**Decision:** The hypervisor drives NVMe itself (one spec covers all SSDs). Disk space
is managed as simple extent-based volumes described by an on-disk header (`FVVOL`).
Workers get virtio-blk backed by a volume. Later: shared read-only base images
(erofs) + per-VM copy-on-write overlay.
**Safety:** the hypervisor only ever writes to disks/namespaces carrying a valid
`FVVOL` header; initializing a disk requires an explicit mgmt-VM command.

## ADR-012 Memory: static, no overcommit, large pages
**Decision:** Guest RAM is allocated up front from a pool of 2 MiB pages, mapped with
2 MiB EPT entries (1 GiB where possible for the mgmt VM). Pages are pre-zeroed in the
background. No ballooning, no swapping. Snapshot/fork uses EPT write-protection and
copy-on-write at 4 KiB/2 MiB granularity.

## ADR-013 CPU scheduling: per-pCPU run queues, no migration (initially)
**Decision:** Each vCPU is assigned to a pCPU at creation. Each pCPU runs a simple
round-robin over its vCPUs with time slices enforced by the host APIC timer (ADR-019;
the original plan was the VMX preemption timer).
pCPU 0 is reserved for hypervisor housekeeping and the mgmt VM's first vCPU.
**Later:** load balancing on VM creation, optional pinning.

## ADR-014 Logging
**Decision:** One lock-free log ring per pCPU plus a global ring in a reserved RAM
region (survives warm reset, read at next boot like Linux pstore). Sinks: 16550 UART,
QEMU debugcon (port 0xE9), later xHCI DbC / AMT SOL; forwarded to the mgmt VM by
hypercall. Log lines carry pCPU, VM id, vCPU id, TSC timestamp.

## ADR-015 Testing strategy
**Decision:**
- Pure-logic crates have host unit tests (`cargo test`), device models get fuzz
  targets (`cargo fuzz`, host).
- Integration tests are **scenarios**: the hypervisor is built with a scenario
  selected by boot argument, runs in QEMU with nested KVM, reports `FV-TEST: PASS|FAIL`
  on serial and exits QEMU via `isa-debug-exit`. `cargo xtask test` runs all.
- CI runs both on the Forgejo runner (needs `/dev/kvm` with nested VMX).
- Phase 2 adds hardware scenarios run through the lab controller.

## ADR-016 Repository layout: cargo workspace
See `04-architecture.md` § "Code layout". Rule: hardware access only in `hv/` and
`fv-drivers`/`fv-vmx`; everything else is host-testable.

## ADR-017 Guest kernel: pinned LTS, own minimal configs
**Decision:** One pinned Linux LTS version, built by `cargo xtask guest-kernel` from
config fragments in `guest/kernel/` (`base`, `worker`, `mgmt`). Tarball checksum is
verified. Built kernels are cached, never committed.

## ADR-018 Early guest platform details (added during P1.4, 2026-11-03)
**Decision:** The details that turned out to matter when booting an unmodified Linux 6.12:
- **Low-memory layout** (guest GPA): 0x1000–0x6FFF identity page tables (4 GiB, 2 MiB pages),
  0x7000 GDT (`__BOOT_CS`=0x10, `__BOOT_DS`=0x18), 0x8000 `boot_params`, 0x9000 command line,
  MP floating pointer + table at 0xF0000 (inside the BIOS area). e820: `[0,64K)` reserved,
  `[64K,0x9F000)` usable (Linux needs low RAM for its real-mode trampoline), `[0x9F000,1M)`
  reserved, `[1M,RAM)` usable. (ADR-045: RAM above the split point is a further e820 entry from 4 GiB.)
- The vCPU starts with `IA32_APIC_BASE` = `0xFEE00000 | BSP | EN | EXTD`, i.e. "x2APIC enabled by
  firmware"; Linux then switches to x2APIC ops without needing interrupt remapping.
- **CPUID** (`fv-vmx::cpuid`): as in `04-architecture.md` § 6, plus: leaves 6/0xA/0x14–0x1F zeroed,
  OSXSAVE mirrors guest CR4, INVPCID/RDTSCP only advertised if the VMCS control is enabled,
  IBRS/STIBP/SSBD/L1D_FLUSH bits hidden, KVM feature leaf = CLOCKSOURCE2 + STABLE only.
- **KVM hypercalls** (`VMCALL`) return `-KVM_ENOSYS` (-1000) until Ferrovisor hypercalls exist
  (Linux's `ptp_kvm` probes `KVM_HC_CLOCK_PAIRING` and oopses on `#UD`).
- Faulting emulation (`#GP` for unknown MSRs) must **not** advance RIP — Linux's `rdmsr_safe`
  fixups compare the faulting RIP.
- `IA32_SPEC_CTRL` (0x48) was a software-only register at this point. Superseded by ADR-025: the
  guest value is applied around VM entry/exit.
**Why:** each item above was a concrete boot failure; recording them avoids rediscovery.
**Consequences:** XCR0 was not switched at this point; since P1.5 `CpuState` switches it per
scheduling slice (ADR-028).

## ADR-019: Multi-vCPU VMs, scheduler, guest page pool (P1.5)
**Status:** accepted (2026-11-05)
**Decision:**
- `hv::vm::Vm` is the *shared* VM object (RAM, EPT, devices behind one `Mutex<Devices>`, one
  `Mutex<Lapic>` per vCPU, stop flag, live-vCPU counter); `Vcpu` holds the VMCS, registers and
  per-vCPU MSR state. Lock order: `dev` -> `lapics[i]` -> leaf locks (`notes`, `stats`, `stop`).
  Interrupts are queued into the target's LAPIC under its lock; if the target is bound to
  another pCPU a host `KICK_VECTOR` IPI (0x42) forces an exit / wakes it from `hlt`.
- Every vCPU is bound to one pCPU at start (no migration): `PerCpu::runq` receives it, the
  pCPU's `sched::run` owns it afterwards. Round robin with a 5 ms quantum. **Deviation from the
  guide:** the quantum is enforced with the host APIC TSC-deadline timer (external-interrupt
  exits, already needed for guest timers) instead of the VMX preemption timer; one mechanism fewer,
  works the same in nested virtualization. A halted vCPU (HLT with IF=1) is *blocked*; the pCPU
  sleeps with `sti; hlt` until the earliest guest timer deadline or a kick.
- x2APIC ICR: fixed IPIs to any vCPU of the VM (physical, logical-cluster and shorthand
  destinations, `fv_devices::lapic::ipi_targets`), INIT is accepted (APs park in wait-for-SIPI
  from creation), SIPI makes the owning pCPU program a **real-mode** VMCS (CS=`vector<<8`, base
  `vector<<12`, unrestricted guest) and start the vCPU.
- VM stop: the first stop reason wins and is broadcast (`stopping` + kicks); HLT with IF=0 only
  ends that vCPU (the VM ends `Halted` when all vCPUs are gone). **Watchdog:** a vCPU that
  spends `watchdog_ms` worth of consecutive slices with interrupts off and no exit except host
  interrupts is killed (`FV-WATCHDOG`); off by default.
- Guest RAM comes from `GuestPool` (`fv-mm::pool`): one contiguous region of 2 MiB pages carved
  from the frame allocator on first use (3/4 of free memory, max 1 GiB by default). Pages start
  dirty, are zeroed synchronously on allocation if still dirty, and freed pages go back to the
  dirty list; the idle loop of every pCPU scrubs them in the background, one page at a time (pCPU 0 alone
  until 2026-11-18: it also runs the management VM, so the pool stayed dirty and `VM_CREATE` zeroed synchronously
  on that VM's vCPU, 48-62 s for 512 MiB on a loaded nested CI host). Since 2026-12-30 an idle pCPU works in pieces of 16 KiB, keeps the progress
  of an unfinished page and stops as soon as one of its vCPUs can run. A piece that takes more than 200 us shows an outer hypervisor that first has to
  find the memory, which slows down every pCPU: then only one pCPU zeroes, with pauses of 30 times the piece's time (nested QEMU with 4 GiB: a
  command in a sandbox took 4-19 s for two minutes after the start, now 0.6-0.9 s at once). Hardware never gets there. **`VM_CREATE` zeroes in slices** (ABI 5.2):
  before allocating, it zeroes the dirty pages of the placement the allocation will take (`GuestPool::dirty_in_plan`,
  the same choice as `alloc_runs`) for at most `ZERO_SLICE_US` = 50 ms (at least one page) and returns `-EAGAIN`
  while some are left; the management daemon repeats the call. Its kernel runs between the slices: one call
  zeroing 512 MiB at once had frozen it for 22 s (a soft lockup, FV-IRQ-DIAG) even with every pCPU scrubbing, since
  the pool starts dirty and nested QEMU first-touches memory slowly. Only the pages of that placement are zeroed,
  not the whole pool; the total is logged (`pool: N page(s) for a new VM zeroed in K slice(s)`). The management VM
  itself, image pages (`IMG_CREATE`) and forks' copy-on-write chunks still zero synchronously (no guest of
  theirs waits, or a few pages). `Vm::destroy` returns RAM and
  frees the EPT table frames (`PageTable::table_frames`). VMs live in a generation-counted table
  (`fv-mm::table::GenTable`), ids are never reused.
**Why:** smallest design that satisfies P1.5 and keeps the VMCS single-owner rule.
**Consequences:** vCPUs of one VM share a single device lock (the UART is the contended device);
INIT of a running CPU and NMI/SMI IPIs are ignored; lowest-priority delivery picks the first
match; XCR0 is still not switched on entry/exit.

## ADR-020: virtio-mmio devices and the hvc0 console (P1.6)
**Status:** accepted (2026-11-05)
**Decision:**
- Pure device models in `fv-devices`: `virtio` (MMIO transport v2 + `VirtioDevice` trait),
  `virtq` (split rings over `GuestMemory`), `virtio_console`, `virtio_blk` (over
  `fv_block::BlockBackend`), `virtio_net` (over `NetBackend`; `Loopback` backend). Features offered:
  `VERSION_1` (+ `SEG_MAX`, `BLK_SIZE`, `FLUSH`, `RO` for blk; `MAC`, `STATUS` for net). No indirect
  descriptors, no `EVENT_IDX`, no mergeable RX buffers, no multiport.
- A malformed queue (avail overrun, descriptor loop, bad index/address, wrong direction order)
  never panics: the device sets `DEVICE_NEEDS_RESET` and raises a config interrupt.
- Devices live in the VM's device state: slot `n` at GPA `0xD000_0000 + n*0x1000`, IOAPIC pin `5+n`
  (edge ISA routing from the MP table; the line follows `InterruptStatus != 0`), announced via
  `virtio_mmio.device=4K@<base>:<irq>` on the kernel command line. Slot order: console, blk, net.
  Accesses arrive as EPT violations and use the same instruction decoder as the IOAPIC.
- **Default guest console is hvc0** (`console=hvc0 8250.nr_uarts=0`). Boot time (nested dev VM)
  fell from ≈ 8.9 s to ≈ 0.8 s because the 16550 cost ~2 exits per byte. Limitation: hvc0 has no
  early console on x86, so kernel messages printed before the virtio-console driver probes
  (≈ 0.3 s) are lost; scenarios that assert on the full boot log (`linux_boot`, `linux_smp`) use
  the 16550 (`LinuxCfg::uart_console`).
- Test disk: `cargo xtask guest-kernel` builds `target/guest/out/test-disk.erofs` with
  `mkfs.erofs` (`/testfile` = deterministic pattern from `fv_block::testdata`, `/hello.txt`) and
  `hv/build.rs` embeds it as `TEST_EROFS`. The guest `/init` (`fvtest=blk|net|nproc`) reports
  checksums / frame counts that the hypervisor scenario verifies.
- Fuzzing: `fuzz/virtqueue.rs` is a seeded, structure-aware generator (no libFuzzer/nightly) that
  drives the real device models; `cargo xtask fuzz virtqueue --time N`.
**Consequences:** the VM's single device lock covers virtio processing; large block I/O is copied
through a 4 KiB stack bounce buffer per chunk (zero-copy comes with the NVMe volume work).

## ADR-021: PCI/NVMe driver (polling) and the FVVOL volume layer (P1.7)
**Status:** accepted (2026-11-05)
**Decision:**
- PCI: ECAM from MCFG (config pages mapped UC on demand), enumeration of bus 0 plus bridge
  secondary buses firmware already numbered, BAR sizing with decoding off, memory + bus-master
  enable, INTx masked. Pure decoding in `fv-drivers::pci`, hardware glue in `hv/src/platform/pci.rs`.
- NVMe (`fv-drivers::nvme` pure encoding/queue/PRP logic, `hv/src/platform/nvme.rs` MMIO + DMA glue):
  reset/enable, admin queue (depth 32), Identify controller/namespace, Set Features (queue count),
  one I/O CQ/SQ pair **per pCPU**, READ/WRITE/FLUSH, **polling completions** with a 5 s timeout.
  MSI-X completion is not implemented yet (interrupts masked); the PCI capability walker exists.
- **Deviation (task 5, bounce-buffer-free I/O):** each I/O queue owns a 64 KiB bounce buffer and
  data is copied. virtio-blk reaches guest memory through `GuestMemory`, so zero-copy PRPs would
  need the block model to expose guest pages to the backend; PRP list construction is already
  implemented and tested (`plan_prps`, chaining beyond 512 entries) and used for the bounce buffer.
  Only 512-byte-LBA namespaces are accepted.
- FVVOL (`fv-block::volume`): 4 KiB header + 4 KiB table (32 x 64-byte entries), versioned,
  CRC-32 over header and table, single contiguous extent per volume (first-fit allocator),
  strict validation on load (overlaps, bounds, duplicate names). `VolDisk::open` refuses blank or
  corrupt devices; `VolDisk::init` (the `VOL_INIT` operation) refuses unless the caller names the
  device's serial number. `VolumeBackend` translates and bounds-checks every access and is the
  `BlockBackend` virtio-blk uses. Hypercall plumbing for `VOL_INIT` is out of scope for now; the
  scenarios call it directly.
- Test harness: scenario descriptors may attach an NVMe disk (`nvme_disk`), reuse another
  scenario's image (`disk_from`) and chain a follow-up run (`then` / `follow_up`), which is how
  `nvme_volume` -> `nvme_volume_persist` implements "second QEMU run on the same disk".
**Consequences:** completion latency is polled (fine in QEMU, to be revisited with MSI-X + VT-d in
P1.8); the volume table is rewritten on every create/delete (no journal; a crash mid-write is
detected by the CRC but not repaired).

---

## Open questions
| # | Question | Notes |
|---|---|---|
| Q1 | License | Decided 2026-11-16: AGPL-3.0-only for everything in the repository (`LICENSE`), except the Linux kernel driver `guest/kernel/fvhv`, which is GPL-2.0. |
| Q2 | Lab hardware model | Mini PC with COM port + Intel i226 (preferred) vs. NUC vPro with AMT. |
| Q3 | vsock vs. custom virtio device for the agent channel | vsock preferred (standard Linux support). |
| Q4 | Orchestration target | Virtual Kubelet provider vs. own small scheduler for CI/sandbox use cases first. |
| Q5 | Secure Boot | Off in the lab; later sign `ferrovisor.efi` with own key? |

## ADR-022: VT-d driver, management VM and device passthrough (P1.8)
**Decision**
- *VT-d* (`hv/src/platform/vtd.rs`, pure encodings in `fv-drivers::vtd`): legacy-mode translation with
  4-level second-level tables (`fv-mm::VtdFormat`), **queued invalidation only** (context cache,
  IOTLB and interrupt entry cache; the register interface is unusable once QI is on and IR needs QI
  anyway), a global flush after every table change (mandatory with `caching-mode=on`).
  Single DRHD (first of segment 0); additional units are logged and ignored.
- *Domains*: domain 1 = hypervisor (NVMe). It identity-maps all RAM, because the NVMe bounce
  buffers and queues come from the general frame allocator — a tighter "DMA pool only" map needs a
  dedicated DMA allocator first (known gap). Every other function has no context entry and is
  blocked. A passthrough device gets its own domain mirroring the VM's guest-physical → host map.
- *Interrupt remapping*: enabled with EIM; compatibility-format interrupts stay blocked (CFI off).
  Device MSI/MSI-X messages are always rewritten to remappable format (IRTE with source-id check
  SVT=1) pointing at a host vector 0x60..0x67 on the pCPU of the VM's vCPU 0; the host handler
  (`passthrough::dispatch`) injects the vector/destination the guest programmed.
- *Virtual PCI* (`fv-devices::pci_virt`): legacy conf1 ports; host bridge 00:00.0, assigned device
  00:01.0. BARs are identity-mapped (no relocation; sizing is emulated, relocation attempts are
  counted and ignored), I/O BARs and the option ROM are hidden, command register filtered with INTx
  forced off, MSI and MSI-X emulated (MSI-X table pages are trapped, never mapped), everything
  else is read-only passthrough, no extended config space. FLR at assignment and
  release; without FLR a Secondary Bus Reset of the bridge above the device if it is the only function behind
  that bridge (BARs saved/restored), otherwise a manual clear. Devices covered by an RMRR are refused.
- *Why MSI-X is emulated and not only MSI*: the Linux e1000e driver self-tests plain MSI by
  raising RXSEQ, which QEMU's e1000e model cannot deliver (IMS rejects the bit); the driver then
  falls back to legacy INTx, which a PCI bus without IOAPIC routing cannot serve. MSI-X skips the
  test. The MSI path is implemented and unit-tested but cannot be exercised end to end with this
  device model.
- *Management VM*: separate `mgmt` kernel build (`guest/kernel/mgmt.config`: PCI, e1000e,
  netfilter) next to the worker kernel, own source tree per variant; initramfs = busybox
  (`busybox-static` from apt, signature-checked by apt) + shell init script
  (`guest/mgmt/init.sh`). Console is the 16550 for now.
**Consequences:** two kernels are embedded in the hypervisor image (+4 MiB). DHCP is done by
busybox `udhcpc` inside the mgmt VM, so the hypervisor stays free of network code. Posted
interrupts, scalable mode, ATS and multiple DRHDs are future work.
*Amendment 2026-11-11:* every reset (FLR or secondary bus reset) saves and restores BAR0-5, the
expansion ROM and the interrupt line, and waits until the function answers again; an I225-V came
out of its FLR with base-0 BARs, which passthrough then identity-mapped over the management VM's
page tables (triple fault on its first instruction). `PassDev::check_layout` refuses BARs that are
unassigned or overlap guest RAM, the IOAPIC/LAPIC pages or the virtio MMIO window. The management
kernel carries e1000e, igb, igc and r8169.
*Amendment 2026-11-14 (device-specific resets, verified PM reset):* the "manual clear" (decoding, bus master and MSI off, then
D3hot->D0) did not reset QEMU's e1000e: receive stayed enabled with the previous VM's ring, and when the next management VM's driver set
bus master the NIC took descriptors from that VM's RAM (`FV-VTD-FAULT ... 0xccccccccccccc000`, CI). The reset order is now FLR, secondary
bus reset, a device-specific reset, D3hot->D0. Device-specific resets live in `fv_drivers::pci_quirks` (table, host-tested) and
`hv/src/platform/pci_quirks.rs` (register access), like Linux's `pci_dev_specific_reset`; the first one is Intel CTRL.RST for e1000,
e1000e (including the I219-LM of a business desktop) and igb, checked afterwards (RCTL.EN and TCTL.EN clear). D3hot->D0 only counts if
Cache Line Size, set before, reads 0 afterwards. If no method works, or FLR / bus reset leave the function absent, `pci::reset` panics
(`FV-PCI-RESET-FAILED`): ADR-041's policy resets or halts the machine, and repeated failures end in the safe-mode boot without the
management VM. `pci=noquirks` (scenario builds) turns the quirks off for the test of that path.
*Amendment 2026-11-13 (non-coherent table walks):* a unit with ECAP.C = 0 (the lab box; common on Intel
client chipsets) reads root/context entries, IRTEs and second-level tables from RAM without snooping the
CPU caches. The driver now writes every such change back with CLFLUSH + MFENCE before the invalidation
(entries in `write_entry`, freshly zeroed root/IRT/context frames, all frames of a second-level table after
a mapping), as Linux does. Before, a freshly written IRTE could stay "not present" for the unit and the
passthrough NIC's interrupts were dropped (r8169 `Link is Down`, no DHCP lease after the second management
VM restart). `vtd=flush` forces the path on coherent units (QEMU scenario `mgmt_restart_vtdflush`). The
production supervisor logs pending VT-d fault records once a second as `FV-VTD-FAULT` (WARN); they were
only read by test scenarios before.

## ADR-023: Hypercalls, fvctl, vswitch and worker networking (P1.9)
**Decision**
- *ABI* (`fv-hypercall`): `RAX = 0x4656_0000 | nr`, args RBX/RCX/RDX/RSI, result RAX (≥ 0 value,
  negative = -errno). Structs (`VmSpec` v1, `VmStatus`, `HvStats`) are encoded by hand,
  little-endian, with strict decoders (no `zerocopy`: the layouts are tiny and the hand codec is
  fuzz/unit-testable without `unsafe`). Implemented: `FV_VERSION`, `FV_LOG_WRITE` (token bucket
  2 KiB/s per VM), `VM_CREATE/LOAD/START/STOP/DESTROY/STATUS`, `VM_CONSOLE`, `HV_STATS`.
  `LOG_READ`, `NET_PORT_CONFIG`, `VOL_LIST` return `-ENOSYS`. `VM_SNAPSHOT/VM_FORK` and the
  unprivileged `FV_READY` were added by P1.10 (ADR-024).
  *Amended 2026-11-10 (ABI 2.0):* `VmStatus` and `HvStats` (version 2, 96 bytes each) start with
  the same `version:u32, size:u32` header as `VmSpec`; a reader rejects another version or a size
  below the fields it knows, a larger size (fields appended in the same version) is accepted.
  `HvStats` reports bytes instead of MiB and adds the hypervisor heap (`heap_total`, `heap_used`,
  `heap_allocs`); `VmStatus` adds a memory group (`ram`, `cow`, `ept`, `staged` bytes) as the first
  per-VM resource counters (ADR-027). While the project is in development the ABI has no
  compatibility promise: hypervisor and `fvctl` are built and shipped together.
  *Amended 2026-11-10 (B4):* `VmStatus` (136 bytes) adds per-VM `vcpu` frames and the heap
  account (`heap`, `heap_peak`, `heap_limit`, `heap_allocs`); `HvStats` (120 bytes) adds
  `heap_hv` and live/draining account counts (ADR-027). `VM_CONSOLE` replies like `LOG_READ`:
  `[start][total][bytes]`, because the console is a ring and old bytes can be gone.
  Privileged calls require `Vm::privileged` (set only for the management VM); the management VM
  itself cannot be stopped/destroyed through the ABI.
- *Buffers*: every pointer is a guest-physical address in the *caller's* RAM, bounds-checked by
  `HostGuestMem`; images are copied into hypervisor memory at `VM_LOAD` (≤ 64 MiB each) and
  consumed by `VM_START`.
- *Userspace → hypervisor*: `fvctl` executes `VMCALL` from ring 3 (VMCALL exits unconditionally in
  VMX non-root; SDM Vol 3C §25.1.2 — no ring-0 shim needed). Buffers live in a 128 MiB window of
  the mgmt VM's RAM that Linux does not use (`memmap=128M$256M`, accessed with `pread/pwrite` on
  `/dev/mem`, `CONFIG_DEVMEM`, no `STRICT_DEVMEM`). The window must lie *inside* RAM, otherwise
  `/dev/mem` refuses it (`valid_phys_addr_range`).
- *Events*: instead of a dedicated "fv-events" device the daemon polls `VM_STATUS`/`VM_CONSOLE`
  (Q14). Console streaming is `GET /vms/{id}/console?offset=N` (snapshot + next offset).
- *Network* (`fv-net`, `hv/src/services/vsw.rs`): hub-and-spoke as in ADR-010. Port 0 = management VM's
  virtio-net (`vmnet0`), one port per worker, MAC `02:46:56:00:hi:lo` from the VM id, source-MAC
  anti-spoofing counted per port. Delivery to the receiver is asynchronous: the sender sets
  `Vm::net_rx` and kicks vCPU 0, which services the RX queue in `pre_entry`/`poll_runnable`
  (lock order `vm.dev` → switch; the switch lock is never held while taking a device lock).
  Worker address `10.200.(id>>8).(id&255)/16`, gateway `10.200.0.1` via the kernel `ip=` option
  (`CONFIG_IP_PNP`); the management VM must therefore be VM 1.
- *fvctl*: one binary, `daemon` (HTTP/1.1 JSON on :8080) + CLI that talks HTTP to the daemon. API
  layer is transport-independent and unit-tested against a fake hypervisor. NAT = nftables
  `masquerade` on `uplink0`, per-VM egress policy = one tagged `forward` rule per VM. The mgmt
  initramfs carries the host's `nft` with its shared libraries (Q15).
**Consequences:** the mgmt VM RAM is fixed at 512 MiB with a 128 MiB staging hole; VM state is
only known to the daemon (no VM listing hypercall); images are served from `/images` inside the
mgmt initramfs for now.

## ADR-024: Fast boot, snapshot and fork (P1.10)
**Decision**
- *Direct vmlinux boot*: `fv_boot::linux::load` detects an ELF kernel and boots the stripped
  `vmlinux` (PT_LOAD segments at their physical addresses, entry = `e_entry`/`phys_startup_64`,
  64-bit boot protocol state, synthesized setup header) — no decompressor. bzImage stays supported
  (`LinuxCfg.bzimage`). `cargo xtask guest-kernel` produces `<name>-vmlinux` next to the bzImage.
  Worth ≈ 50 ms in the production configuration and ≈ 420 ms on the UART/earlyprintk configuration.
- *Fewer exits*: the emulated IOAPIC has 8 pins instead of 24 (Linux touched every pin: 912 → 336
  MMIO exits during boot); a vCPU alone on its pCPU gets 50 ms slices instead of 5 ms (fewer host
  timer exits). ≈ −165 ms nested.
- *Snapshot* (`hv/src/mm/snapshot.rs`): taken inside the `FV_READY` hypercall (unprivileged call 3)
  of a single-vCPU VM that was armed with `snap_on_ready`. Captured: GPRs, 51 VMCS guest-state
  fields, XSAVE image + XCR0 + syscall MSRs (`CpuState`), LAPIC, UART/PIC/CMOS/IOAPIC and virtio
  transports (devices must implement `VirtioDevice::fork`; only the console does so far). The
  template then stops (frozen); its RAM block moves into an `Arc<SharedRam>` that is freed by the
  last of {template, snapshot, forks} — no manual refcounting of frames.
- *Fork* (`Vm::new_fork`): fresh VMCS/EPT/VPID; the EPT maps the shared block **read-only/exec at
  2 MiB**; the first write to a page raises an EPT violation, `CowMem::make_private` allocates a
  4 KiB frame, copies it and maps it RWX (the 2 MiB entry splits lazily). `HostGuestMem` carries
  an optional `&'static CowMem`, so every host-side access (device models, hypercalls, instruction
  fetch) reads private pages where they exist and copies before writing. `INVEPT single-context`
  after each remap (forks are single-vCPU and bound to one pCPU). Guest TSC is the host TSC (no
  offsetting), so timers/kvmclock see the time spent frozen as elapsed time. *Amended by ADR-046: a fork continues its template's TSC.*
- *Identity*: `FV_READY` returns 0 in the original and the new VM id in a fork, so the guest agent
  (`fvtest=template` in guest-init) learns its identity without an events channel. Network identity
  (MAC/IP) of forks is **not** implemented: the template must not have a NIC (Q17).
**Consequences:** a fork costs ≈ 1 ms to create and reaches its first console line ≈ 67 ms later
(nested), versus 310 ms for a cold boot, while copying 0.4 % of a 128 MiB guest.

## ADR-025: Hardening I — mitigations, fuzzing, unsafe audit, device fuzzing (P1.11)
**Decision**
- *Mitigations* (`fv_arch::mitigations` = pure policy, `hv/src/arch/mitigations.rs` = execution): feature
  detection via CPUID.7.0:EDX / CPUID.80000008:EBX and IA32_ARCH_CAPABILITIES; every MSR access is
  gated by enumeration (an outer hypervisor that hides a feature never sees the access). Actions:
  **IBPB** when a pCPU changes VM, **L1D flush** before entry unless RDCL_NO/SKIP_L1DFL_VMENTRY,
  **VERW** before entry where MD_CLEAR is enumerated and the CPU is not MDS/TAA-immune, **RSB refill**
  (32 calls) after every exit (software, always on), **SPEC_CTRL** switched around entry/exit
  (host = 0, guest = its value with SSBD forced on if the CPU has it and is not SSB_NO). Guest
  writes to PRED_CMD/FLUSH_CMD are executed for real, reserved SPEC_CTRL bits raise #GP.
- *Fuzzing*: `fuzz/` has five targets (virtqueue, mmio_decode, bootparams incl. ELF loader and boot
  arguments, hypercall incl. fvctl's HTTP parser, vswitch), all driven by `fuzz/common.rs`;
  `cargo xtask fuzz all --time 60`. Findings are fixed with regression unit tests.
- *Unsafe audit*: `cargo xtask unsafe-audit` (lexer-based, comments/strings aware) lists every
  `unsafe` block/fn/impl, requires `SAFETY:` (or `# Safety` docs), keeps device models, parsers and
  the API layer unsafe-free, and generates `docs/unsafe-audit.md`; it runs as part of
  `cargo xtask test`.
- *Device robustness*: `fvtest=devfuzz` (guest-init) writes random values to every emulated register
  from ring 3 (`iopl` + `/dev/mem`); scenario `devfuzz` requires that healthy VMs on the same and on
  another CPU are unaffected and that a new VM boots afterwards.
**Consequences:** two more kernel options (`DEVMEM`, `X86_IOPL_IOPERM`) in `worker.config`; each VM
switch on a CPU costs one IBPB, each exit one RSB refill (+VERW/SPEC_CTRL writes where applicable).

## ADR-026: Code structure — test code separation and layering (2026-11-09)
*Amended by ADR-052 (2026-11-16): the scenario bodies left `hv` for the crate `fv-scenarios` (test repository); the cargo feature
`scenarios` is gone.*
**Decision:**
- Test code is separate from production code: scenario bodies live in `hv/src/scenarios/` behind the cargo
  feature `scenarios` (default on until the production boot path exists), scenario descriptions and the test-guest
  `/init` in a separate test directory. Production modules never import `scenarios`; what both need is in `hv/src/boot_cfg.rs`.
- `hv/src` is grouped into `arch/ mm/ virt/ platform/ services/ scenarios/`; `main.rs` re-exports the modules so
  `crate::smp`, `crate::vm`, ... stay short. `virt/vm/` splits the VM implementation by concern
  (setup, lifecycle, run loop, exits, irq, port/MSR emulation, MMIO emulation, diagnostics).
- Driver rule: pure logic behind traits in `crates/fv-drivers` (host-tested; e.g. `pci::ConfigRead`), hardware access only in
  `hv/src/platform/<dev>.rs`.
- Crates have layers; dependencies point downwards only; `cargo xtask layering` enforces it (CI, `cargo xtask test`).
**Consequences:** pure moves — no behaviour change (suite 55/55 after every step). A feature-off build is not a
product yet: the management VM is only started by a scenario; designing the production entry point is the next step.

## ADR-027: Per-VM memory accounting and caps (review findings B4/B12/I3, 2026-11-10)
**Context:** the hypervisor heap is 64 MiB and a failed allocation panics the host. Guests could
grow it without limit (console text, unknown-MSR notes, CoW bookkeeping, `VM_LOAD` images, switch
queues of 16 MiB per port), and nobody could tell which VM held what.
**Decision**
- *Accounting in the allocator:* the global allocator wraps talc and puts a 16-byte header with
  an account id in front of every block (`fv_mm::account`, `hv/src/mm/account.rs`). The account
  is the one current on the CPU (`PerCpu::charge`): the VM's during its vCPU slices, VM
  creation/start, `VM_LOAD`/`VM_START`; the receiver's for queued switch frames; the hypervisor's
  (account 0) for shared global containers (run queues, VM table, port table) and everything
  else. 1024 accounts; an account closes at destroy and becomes free when its last byte is freed,
  so a leak has a known owner (soak and hostile tier check that every account drains).
- *Limits:* each VM gets a heap limit from its configuration (`vm::heap_limit`: 64 KiB base,
  16 KiB per vCPU, console ring, 64 KiB virtio-console staging, switch queue and two frames with
  a NIC, hub queue + 1 MiB for the management VM). Exceeding it is a safety net, not a normal
  path: the run loop checks after every exit and stops the VM (`VmFault::HeapBudget`).
- *Admission:* `VM_CREATE`/`VM_FORK` are refused (`HeapBudget` → `-ENOMEM`) unless the limits of
  all live VMs, the bytes still held by destroyed ones, the new limit and an 8 MiB hypervisor
  reserve fit the heap. With every VM below its limit, a heap allocation cannot fail.
- *Bounded by design:* console = per-VM byte ring (default 64 KiB, `VmParams::console_cap`);
  unknown MSR/port notes = 64 per kind; guest-triggered log lines = token bucket (burst 200,
  10/s, summary line); switch queues 256 KiB per worker, 2 MiB at the hub, loopback 256 KiB;
  CoW pages are found through the fork's EPT (no heap per page); `VM_LOAD` images live in
  guest-pool pages (`-ENOMEM` when the pool is full); `LOG_READ`/`VM_CONSOLE` copy through a
  4 KiB stack buffer. A failed CoW copy stops only that fork (`VmFault::OutOfMemory`).
**Consequences:** +16 bytes per allocation and an atomic add per alloc/free. A Linux fork costs
~5 KB heap and has a ~208 KiB limit, so 64 MiB admit ~250 forks; if that is too few, the heap
size becomes a boot argument. Limits are checked after each exit, so a VM can overshoot by what
one exit allocates (≤ ~130 KiB, covered by the reserve). Host frames (EPT tables, CoW copies) are
counted per VM (`VM_STATUS`) but bounded only by the VM's RAM size and the free-frame check at
fork time.

## ADR-028: CPU state isolation contract (review findings B1/B2/B3/B15/I1, 2026-11-10)
**Context:** CPU state that is neither in the VMCS nor in `CpuState` leaks between the vCPUs that
share a pCPU. Upper vector state (B2), CR2 (B3) and DR0-3/DR6 (B15) were such state, and the
guest's `XSETBV` was executed in root mode with a value the CPU could reject (B1, host #GP).
**Decision** (amends ADR-024's `CpuState` and the XSAVE line of docs/04-architecture.md §4)
- *Contract:* `docs/08-isolation.md` lists every piece of guest-reachable CPU state, how it is
  isolated (VMCS / `CpuState` per slice / unreachable) and the test that would catch a leak. New
  guest-visible state needs a row and a test in the same change.
- *XSAVE with the full host mask:* `CpuState` saves and restores with every user component the
  host supports (XCR0 temporarily = that mask), then installs the guest's XCR0. Components outside
  the guest's XCR0 come back as the guest left them or in init state, never as the previous vCPU
  left them; this also covers PKRU (a guest can set CR4.PKE although CPUID hides PKU) and MPX.
  Standard-format XSAVE, area sized by `CPUID.0DH:ECX`.
- *CR2 per slice, DR0-3/DR6 lazily:* the CPU holds the debug-register reset values between slices;
  `save` restores them only when the guest changed them, `load` writes them only when the guest's
  are not the reset values. DR7 and DEBUGCTL stay in the VMCS: the debug controls are now
  requested explicitly (the TRUE capability MSRs may make them optional).
- *XCR0 validation:* `fv_vmx::xcr0::valid` (pure, host-tested) checks every rule of `XSETBV`
  before the host executes it; anything else is #GP(0) in the guest.
- *GPRs:* the exit stub zeroes the guest values it would otherwise leave in RDX and R8-R11.
- *Tests:* `hostile_cpu_state` (a writer fills CR2, DR0-3, DR6, DR7, YMM, ZMM/k1, PKRU with a
  pattern; readers on the same pCPU check their own values across many preemptions) and
  `hostile_xsetbv`. Both crashed the host before the change.
**Consequences:** one wider XSAVE/XRSTOR and five DR reads plus a CR2 write per slice (slices are
5-50 ms); no change for guests that never touch the new state. MOV-DR exiting stays off.

## ADR-029: Guest CPU model as allow-lists (review findings I4/B16/B17/B18, 2026-11-10)
**Context:** the CPUID policy passed host leaves through and masked a deny-list, CR4 was host-owned
only for VMXE, XSETBV accepted every host component, and RDPMC/MONITOR/MWAIT/WBINVD ran natively.
On a newer host a guest saw (and could partly switch on) features nobody virtualized; a CR4.VMXE
write killed the VM through an unhandled exit.
**Decision** (amends docs/04-architecture.md §6 and ADR-025)
- *CPUID allow-list* (`fv_vmx::cpuid`): per leaf and register, host ∩ allow; everything unlisted is
  0; max leaves 0xD / 0x80000008; leaf 0xD limited to x87/SSE/AVX(/AVX-512) with the matching size;
  48-bit linear addresses. Host facts are read once per boot (`hv/src/virt/vm/cpu_model.rs`).
- *CR4 allow-list* (`fv_vmx::cr4`): the guest owns VME..OSXMMEXCPT, UMIP, FSGSBASE, PCIDE, OSXSAVE,
  SMEP, SMAP; every other bit is host-owned and a MOV that sets one raises #GP(0).
- *XCR0* is validated against the guest's components, not the host's.
- *Instructions*: RDPMC exits → #GP (no PMU offered), MONITOR/MWAIT exit → #UD, WBINVD exits → no-op
  unless the VM has a passthrough device (non-coherent DMA possible; WBINVD stays native there).
- *Speculation controls* (amends ADR-025): CPUID now shows IBRS/IBPB, STIBP, L1D_FLUSH, SSBD and
  ARCH_CAPABILITIES when the host has them, matching the existing SPEC_CTRL/PRED_CMD/FLUSH_CMD
  emulation, so guests enable their own mitigations. IA32_ARCH_CAPABILITIES is filtered to
  vulnerability/behaviour bits (`guest_arch_caps`); control bits for MSRs we do not emulate are
  dropped.
- *Event injection*: an emulated instruction ends blocking by STI/MOV SS (B17); re-injected events
  keep only valid/type/vector/error-code bits (B18).
**Consequences:** guests see a smaller, explicit CPU model (still host-dependent: no fixed model
across machines yet). A guest SPEC_CTRL write is an exit (rare on these CPUs). New guest-visible
features need an allow-list entry, a row in docs/08-isolation.md and a check in `hostile_cpu_model`.

## ADR-030: Instruction emulation in every paging mode; exits that must not kill a VM (review finding B24, 2026-11-10)
**Context:** MMIO accesses are emulated by decoding the instruction at RIP. The fetch needed 16
mapped bytes and the page walk assumed 4-level paging with linear = RIP; 64-bit loads kept the old
upper register half; the decoded access was not checked against the exit. VMX instructions and
INVD, which exit unconditionally, killed the VM.
**Decision** (amends ADR-029's exit list)
- *Fetch* reads CS.base + RIP page by page until the first page that does not translate; the
  decoder (`fv_vmx::mmio::decode_mode`) accepts any complete instruction in what was read and
  knows the code mode (REX only in 64-bit mode, 16-bit default operand size for CS.D = 0).
- *Page walk* (`fv_vmx::mmio::translate`) for paging off, 32-bit (PSE, PSE-36), PAE (PDPTEs from
  the VMCS) and 4-level paging; 5-level is refused (not offered).
- *Consistency*: the decoded access direction must match the EPT qualification, and an instruction
  fetch from MMIO is refused; a mismatch (another vCPU rewrote the code) stops only this VM. No
  effective-address computation: the GPA comes from the exit.
- *Results*: 32-bit loads zero-extend, 64-bit loads replace the register; RIP advance ends the
  STI/MOV-SS shadow like every emulated instruction.
- *Exits*: VMX instructions raise #UD; INVD is a no-op like WBINVD. String I/O is deliberately not
  emulated (no device needs it): `VmFault::Unsupported("string I/O")` stops only that VM.
**Consequences:** guests that never leave long mode see no change except the fixes; MMIO from
32-bit/PAE/real-mode code is supported but only covered by host tests and fuzzing, no scenario.

## ADR-031: Management API exposure (review finding B5, 2026-11-10)
**Context:** `fvctl daemon` listened on 0.0.0.0:8080 without authentication and the management VM
had no `input` filter: every worker with a NIC (via 10.200.0.1) and every host on the uplink could
create, destroy and fork VMs, read consoles and reset the machine.
**Decision** (amends ADR-023)
- *Workers never reach the API*: nftables `input` chain in table `ip fv` accepts from vmnet0 only
  established flows and ICMP echo and rejects the rest; the daemon additionally refuses peers in
  10.200.0.0/16 with 403 (`FV-FVCTL-API-DENIED`), so a failed `nft` load does not open it.
  Workers have no use for the API today; reopening any part of it needs a new decision.
- *Uplink allow-list*: hypervisor boot argument `mgmt_admin=CIDR[,CIDR]` (strict IPv4 CIDRs, max 8,
  repeatable) → `fvadmin=` on the management VM's command line → `fvctl daemon --admin`; nft and
  the daemon enforce it. Loopback (the local CLI) is always allowed. Policy code in
  `fvctl::access` (pure, host-tested).
- *Default closed*: without `mgmt_admin` the uplink is closed (`fvadmin=closed`, log
  `FV-MGMT-API: uplink closed`); only the local CLI reaches the API. The lab controller appends the
  list from an operator file and refuses to publish without it; the QEMU harness adds user-net's
  host address for scenarios with `hostfwd` that set no list of their own. (Open-with-warning was
  the transition default until the controller was redeployed, 2026-11-10.)
**Consequences:** the worker-side DoS of the single-threaded daemon (I7) is gone. Not solved yet:
authentication (token or mTLS) on the uplink, plaintext HTTP, and I6 (privileged hypercalls from any
process in the management VM).

## ADR-032: VM lifecycle state machine (review findings B11, N1, N3, 2026-11-11)
**Context:** `VM_DESTROY` read a `started` flag and then freed the VM while a concurrent `VM_START`
could still load into its RAM (B11); a `VM_START` whose loader failed left `live` at the vCPU
count, so the VM could never be destroyed (N1); a snapshot of a VM with unforkable devices saved
the CPU state before it failed, leaving the guest with XCR0 = 1 for the rest of the slice (N3).
**Decision**
- `Vm::life`: `Created → (Loading → Created)* → Starting → Running`, `Starting → Failed` on a
  loader error, and `Created | Running | Failed → Dead` at destroy. Every change is a
  compare-exchange; `VM_LOAD` holds `Loading` and `VM_START` holds `Starting` for the whole
  operation, so `VM_DESTROY` answers `-EBUSY` until they are done.
- `live` counts started vCPUs only (0 before `Vm::start`), and `Vm::destroy` refuses while it is
  non-zero; `vmm::destroy_vm` returns whether it destroyed. A failed start returns its staged images
  to the pool and records `Fault(Internal("VM_START failed"))`.
- `Vm::start` is valid once (from `Created` or `Starting`).
- Snapshot: devices are checked before the CPU state is touched; `VM_SNAPSHOT` refuses a VM whose
  devices cannot be forked (`-EPERM`).
**Consequences:** the management VM may run lifecycle hypercalls on several vCPUs; test
`hostile_lifecycle`. The race of B11 itself has no deterministic reproduction; it is closed by
construction (no destroy while Loading/Starting/live).

## ADR-033: Worker network isolation at L3 and the address plan (review findings B7, B8, N2, N8, 2026-11-11)
**Context:** the vswitch checked only the source MAC, so a worker could send with another worker's
IP and inherit its egress rule; the management VM's `forward` chain accepted everything (workers
could reach each other through it); egress rules were deny rules that silently failed open when
nft rejected them; worker addresses were derived from the VM id and overflowed after 65,536 ids.
**Decision** (amends ADR-010 and ADR-023)
- *Addresses from the management VM*: `fvctl` owns a pool (10.200.0.2 .. 10.200.255.254) and puts
  IPv4 and MAC into the VM spec (bytes 20..24, formerly reserved). `VM_CREATE` with the network
  flag validates the pair (`fv_net::worker_addr_ok`) and binds the port (`add_port_bound`,
  duplicates `-EBUSY`). VM ids are opaque handles again.
- *L3 anti-spoofing in the hypervisor*: a bound port forwards only IPv4 with its own source and
  ARP naming its MAC and address (`fv_net::l3_allowed`); other ethertypes are filtered.
- *Default drop in the management VM*: `forward` policy drop plus established/related; one accept
  rule per worker (`ip saddr` = bound address, `ip daddr` = allow-list). Deny-all is no rule. A
  rule that cannot be installed destroys the worker; without the table no networked worker is
  created. Egress entries are parsed as IPv4/CIDR before they reach rule text.
- *Hub slot*: workers never take slot 0; `add_hub` re-creates the hub there (N8).
**Consequences:** IPv6 inside the worker network is dropped (workers are IPv4-only). Tests:
`hostile_net_spoof`, `mgmt_worker_nat` (allow-list with a denied probe), host tests in `fv-net`
and `fvctl`. Rule text cannot be checked with `nft -c` on the dev box (needs privileges).
**Amendment (ADR-060):** established connections pass only for the VM that owns them.

## ADR-034: Time bounds for exit handling and kick preemption (review findings B10, B21, 2026-11-11)
**Context:** exit handlers run with interrupts off. One virtio notify drained the whole queue
(virtio-console read every byte of every chain, even what it then dropped; virtio-blk processed
all requests of any size), so a guest could hold its pCPU for hundreds of milliseconds and trip
the software watchdog. A vCPU queued on a pCPU whose single vCPU was busy waited for the end of
that vCPU's 50 ms slice, because the kick IPI did not end the slice.
**Decision**
- *Budget per notify* (`fv_devices::virtio`): at most `NOTIFY_BUDGET_CHAINS` (32) chains, and
  for virtio-blk at most `NOTIFY_BUDGET_BYTES` (1 MiB) of data (at least one request). The
  console reads only what fits into its 64 KiB buffer and counts the rest as dropped. virtio-blk
  advertises `SIZE_MAX` (16 KiB per segment) and refuses requests above `SEG_MAX * SIZE_MAX`.
- *Continuation*: `VirtioMmio::has_work`; the vCPU remembers queues with work left and runs one
  more batch before each entry (`virtio_resume`); a vCPU with work left does not block on HLT.
- *Kick preemption*: a kick IPI that arrives while the guest runs ends the slice.
- *Measurement*: `ExitStats::max_exit_tsc` (longest exit-to-entry time per VM).
**Consequences:** a large guest I/O takes several entries instead of one exit; guest-visible
behaviour is unchanged. Not bounded yet: a single polled NVMe command can still wait up to its
5 s timeout (B23). Tests: `hostile_long_exit` (bound 20 ms nested), `hostile_kick_latency` (start
on a busy pCPU no slower than on an idle one + 5 ms), host tests in `fv-devices`.

## ADR-035: Arithmetic on guest-controlled values (review findings B9, N4, 2026-11-11)
**Context:** debug builds (all QEMU tests, `cargo xtask run`) check integer overflow and panic;
release builds (hardware) wrap. Guest-chosen ring addresses (B9), RIP at the top of the address
space and hypercall buffer addresses (N4) overflowed: a host panic in debug, a silent wrap in
release. The fuzzers ran as release builds and could not see it.
**Decision**
- *Fix the class where guest values meet addresses*: `checked_add` (overflow = out-of-range access /
  `-EFAULT`) for ring and buffer addresses, `wrapping_add` where wrapping is the architectural
  behaviour (RIP), saturating arithmetic for counters and image sizes.
- *Tool*: `clippy::arithmetic_side_effects` is enabled where guest-controlled addresses are
  computed: `fv_devices::virtq`, `fv_mm::guest`, the `fv_vmx::mmio` page walk and
  `hv/src/services/hypercall.rs` (`cargo xtask clippy` uses `-D warnings`). Not crate-wide: there
  it flags about 1,200 sites, mostly counters and slice indices that cannot overflow.
- *Builds*: release keeps wrapping arithmetic (a missed site then wraps into a bounds-checked guest
  access instead of stopping the host); debug and the new `profile.fuzz` (release optimization with
  `overflow-checks` and `debug-assertions`, used by `cargo xtask fuzz`) keep the checks, so tests
  and fuzzing find the misses.
**Consequences:** the overflow-checking fuzzers found three more sites at once (`fv_boot::linux`
`align_up` and kernel placement, `Errno::from_ret`), all fixed with regression tests. Tests:
`hostile_arith` (LOG_READ into a buffer at 2^64-8, CPUID at RIP 2^64-2), host test
`rings_at_the_top_of_the_address_space_are_errors`. Open: a release-build subset of the QEMU
scenarios in CI (second review, section 7).

## ADR-036: NMIs, machine checks and CR0 cache controls (review findings B13, N6, 2026-11-11)
**Context:** every host exception below vector 32 except #BP was fatal, so a host NMI stopped the
machine; a #MC in guest mode was delivered to the guest (exception bitmap 0), which also owned
CR4.MCE; CR0 was fully guest-owned, so a guest could run its pCPU with caching disabled.
**Decision** (amends ADR-029's CR4 allow-list)
- *NMI*: in root mode the handler counts it (`traps::NMIS`) and returns; an NMI exit from guest
  mode is counted the same way (it was a WARN line per NMI). No NMI watchdog exists, so no NMI is
  expected; it must not stop the host.
- *#MC*: exception bitmap bit 18. A machine check stops the host (`fatal_stop`, kind `machine-check`), also when it arrives in
  guest mode. The first version stopped only that VM; amended 2026-12-28: the error is uncorrected, Intel processors signal it to every
  CPU (one in root mode stopped the host anyway), and the memory it reports would have gone back to the pool for the next VM. The error
  banks are logged first (`FV-MCE:`, `fv_arch::mce`).
- *CR4.MCE*: host-owned but emulated (`fv_vmx::cr4::EMULATED`): the guest sets and clears it in the
  read shadow, the real bit stays set (with MCE = 0 a machine check is a shutdown).
- *CR0.CD/NW*: host-owned (`fv_vmx::cr0`). A MOV to CR0 that changes them exits; the guest sees its
  value in the read shadow, the real CR0 keeps caching on (KVM does the same without non-coherent
  DMA); NW without CD and PG without PE raise #GP; a PG change switches IA-32e mode.
**Consequences:** tests `hostile_nmi` (40 NMIs to an idle AP and to an AP running a guest) and
`hostile_cr0_cd`; host tests for `cr0`/`cr4`. The machine-check path: `crash_mce` (injected through QEMU's monitor while a
guest runs), host tests `fv_arch::mce`.

## ADR-037: Hypercalls from CPL 0 only, through a guest kernel device (review finding I6, 2026-11-11)
**Context:** `VMCALL` was accepted from any CPL. In the management VM every local process could
issue privileged hypercalls; `fvctl` staged data in a `memmap=` window through `/dev/mem`.
**Decision** (amends ADR-023)
- The hypervisor answers `-EPERM` to a hypercall from CPL != 0 (SS.DPL).
- A small built-in Linux driver, `guest/kernel/fvhv/fvhv.c` (`CONFIG_FVHV`, copied into
  `drivers/misc` by `cargo xtask guest-kernel`), provides `/dev/fvhv` (mode 0600) in the worker and
  management kernels: one ioctl per hypercall (`struct fvhv_call`, mirrored in
  `fv_hypercall::dev`); the buffer argument is copied through the `memmap=` window
  (`fvhv.window_base/size`, management VM, VM images up to 64 MiB) or a kmalloc buffer (64 KiB);
  calls are serialized.
- `fvctl` and the test init use the device; the management kernel has no `/dev/mem` any more
  (`# CONFIG_DEVMEM is not set`). The worker kernel keeps it for `devfuzz` (it only reaches the
  guest's own devices).
**Consequences:** only the guest kernel (and root processes allowed to open the device) can call
the hypervisor; user space in a worker cannot. Kernel C code is part of the guest kernel build
(no new dependency). Test: the worker probe `FV-WORKER-RING3-HC` in `mgmt_creates_worker` (a
direct ring-3 VMCALL gets -1, through the device it works); all fvctl and fork scenarios run
through the device.

## ADR-038: SMT siblings parked by default; microcode floor (review findings I5, I10, 2026-11-11)
**Context:** sibling hyper-threads share L1D and the fill/store buffers of their core. The
L1TF/MDS mitigations on VM entry (L1D flush, VERW) do not protect a VM against code running at
the same moment on the sibling thread. The mitigations also depend on microcode features that old
BIOSes do not ship, and nothing warned about that.
**Decision**
- SMT: `start_aps` starts only the first thread of each core (x2APIC id bits below the CPUID
  leaf 0BH SMT shift are 0); siblings are sent INIT and stay in wait-for-SIPI. `smt=on` starts
  them anyway, with a warning. No core scheduling: parking is the simple, safe policy and costs
  only the extra threads (the lab box has none; a second test box loses half its logical CPUs).
- Microcode: at boot `fv_arch::mitigations::gaps` compares what the CPU is affected by
  (IA32_ARCH_CAPABILITIES) with the features the mitigations need (L1D_FLUSH for L1TF, MD_CLEAR
  for MDS/TAA, IBPB, SSBD) and logs `FV-UCODE` warnings for each gap. The operator can set a
  revision floor `ucode_min=0x..`; `ucode=strict` refuses to run if a gap exists or the
  revision is below the floor. No per-model revision table: the repository has no trustworthy
  source for one and the features are what the mitigations actually use. No early microcode
  loading (BIOS updates remain the way to get newer microcode).
**Consequences:** fewer CPUs on SMT machines unless `smt=on`. Tests: `smp_smt_parked`
(2 cores x 2 threads -> 2 CPUs), `smp_smt_on`, `ucode_floor` (strict refuses below the floor),
host tests for the topology and gap logic.

## ADR-039: Speculation hardening of the hypervisor binary (review finding I12, 2026-11-11)
**Context:** guests can train branch predictors and pick values that the hypervisor uses after a
bounds check. Nothing had audited the binary for Spectre v1/v2 into the hypervisor itself.
**Decision** (details and the site list: `docs/09-speculation.md`)
- Spectre v2: the hypervisor runs with IA32_SPEC_CTRL.IBRS (+ BHI_DIS_S where enumerated): once
  per CPU with enhanced IBRS, rewritten after every exit with legacy IBRS. The guest's value is
  installed on entry only if it differs. No retpolines: stable Rust has no supported switch for
  them (`-Ctarget-feature=+retpoline-*` is being phased out, `-Zretpoline` is nightly).
- Jump tables are disabled for the hypervisor target (`-min-jump-table-entries`); `cargo xtask
  spec-audit` (part of `cargo xtask test`) fails if they come back.
- Spectre v1: `fv_arch::nospec` (CMP/SBB mask) after the bounds check of guest-chosen indices:
  centrally in guest memory access, plus virtio queue select, virtio window, IOAPIC, LAPIC.
  `fv-devices` depends on `fv-arch` for it (layer 1 -> 0); device models stay unsafe-free.
**Consequences:** one WRMSR per exit on CPUs without enhanced IBRS (measured on the lab box: `hw_linux` first console to init 67.7 ms before the
hardening, 68.4 ms with it); match statements compile to compare chains.

## ADR-040: Production boot configuration, NIC-less start, pre-boot key prompt (boot path step 3, 2026-11-12)
**Context:** the production image (no `scenario=`) must come up on a machine nobody is sitting at. A missing NIC or a typo
in `fv.cfg` must not stop it, and the operator needs to learn *why* something fell back. There is no local CLI a person can
use: the hypervisor has no keyboard/USB driver, never reads host serial, and the management VM runs no shell.
`fvadmin=closed` only closes the uplink API; `fvctl` inside the VM is reachable by nobody.
**Decision**
- *Keys* (`crates/fv-boot/src/args.rs`, validated by `fv_boot::config::resolve`): `mgmt_mem=` MiB (even, 448..=3072; the 128 MiB
  staging window at 256 MiB plus kernel and initramfs need 448, RAM must end below 0xD000_0000 = 3328 MiB),
  `mgmt_vcpus=` 1|2, `mgmt_nic=first|none|bus:dev.fn`, `heap=` MiB (64..=1024), `on_panic=reset|halt` (parsed and logged;
  acted on since ADR-041), `boot_wait=` seconds (default 2, 0 = no prompt, max 600). An invalid or out-of-range value falls
  back to its default and leaves a `FV-BOOT-CONFIG: note:` warning; the effective values are one `FV-BOOT-CONFIG:` line.
  Unrecognised keys are listed by name.
- *heap=* (ADR-027, N14): the first 64 MiB are claimed before the arguments are read; the rest is a second span claimed
  right after parsing, so admission (`mem::heap_stats().total`) sees the full size.
- *NIC-less start:* `mgmt::plan_nic` decides before the VM exists (`fv_boot::nicplan`, host-tested) and logs `FV-NIC:` lines:
  one per Ethernet controller with its verdict (RMRR, BAR overlap), then either `passing <bdf>` or
  `management VM starts WITHOUT NIC: <reason>` plus `FV-NIC: hint: <what to change>`. Reasons: `mgmt_nic=none`, `vtd=off`, no
  DMAR unit, VT-d init failed, no MCFG, no Ethernet controller, requested `bus:dev.fn` absent, nothing assignable. The VM gets
  `fvnonic=<code>` on its command line (`FV-MGMT-NONET: no uplink0 (<code>)`), a yellow banner is shown on the framebuffer, and
  all lines are in the log ring. If the assignment fails after the VM was created, the VM is destroyed and relaunched
  without NIC; a `create_vm` failure with a non-default `mgmt_mem` is retried with 512.
- *Pre-boot key prompt* (`hv/src/prompt.rs`, `fv_boot::lineedit`): before ExitBootServices, `boot_wait` seconds of "press any
  key", using the firmware's console input (USB keyboards included, no driver in the hypervisor). Menu: Enter = boot,
  `e` = edit extra boot arguments (highest priority, this boot only), `n` = `mgmt_nic=none`, `h` = halt. It does not exist
  with `scenario=`, and without a console input device `fv.cfg` remains the way to reconfigure.
**Consequence:** a NIC-less management VM can only idle; its value is diagnostics and an identical scheduler/watchdog path.
The earlier wording "reachable from the local CLI only" (in the plan for this step) does not apply.

## ADR-041: Failure policy of the host: fatal_stop, crash record, boot-loop guard (boot path step 4, 2026-11-12)
**Context:** until now a panic, an unexpected exception, the software watchdog or a refused start all ended in `exit_qemu(false)`:
a write to the QEMU debug-exit port and a halt. On a real, remote box that is a dead machine nobody can see into.
**Decision**
- *`fatal::fatal_stop(kind, rip, reason)`* (`hv/src/arch/fatal.rs`) is the one exit for fatal host errors: panic handler,
  unexpected exception, software watchdog, `ucode=strict` refusal, page-table/x2APIC init failure, management VM failure.
  It is **armed** by `fatal::arm(on_panic)`, which `main` calls for the production path (no `scenario=`) after the boot menu.
  Unarmed (scenarios, failures before the arguments are read) it is exactly the old `exit_qemu(false)`.
- Armed: set `STOPPING`, send an NMI to all other CPUs (they park in the root-mode NMI handler or in the NMI VM-exit path:
  `fatal::park_if_stopping`), wait at most 100 ms for them, force-unlock the ring lock, write the record
  `FV-CRASH: kind=<panic|exception|watchdog|init> cpu=N lastvm=V rip=.. parked=P/N <reason>` (plus the dump and backtrace lines
  that were already there), count the crash in the ring header, put a red banner on the framebuffer, then
  `on_panic=reset` (default: `FV-CRASH-ACTION: resetting`, 1 s, `reset::system_reset`) or `on_panic=halt` (`FV-CRASH-ACTION: halted`).
  `lastvm` is the VM whose vCPU ran last on the crashing CPU. A second fatal error while stopping parks silently.
- *Crash counter* (`fv-logring` header bytes 40..48, outside the checksum like `written`): consecutive crashed boots and a
  "ended in fatal_stop" flag. A new boot carries the count over only if the previous boot ended in `fatal_stop`; a cold power-up
  finds no ring and starts at 0. Reading the previous ring is unchanged (`fvctl hvlog prev`).
- *Boot-loop guard* (`fv_boot::crashguard::decide`, `production::guard`): `FV-PREV-CRASH: boot #S was the N. host crash in a row ...:
  <record>` at every boot after a crash. `N >= crash_limit` (default 3, 0 = guard off) is **safe mode**: the management VM is not
  started (no other CPU is brought up either), `FV-SAFE-MODE:` on every output including a red framebuffer banner, then the CPU
  parks. Leaving it: power cycle, a different `crash_limit=` in `fv.cfg`, or `c` in the boot menu (needs `boot_wait>0`; the line
  is shown only after a crash). A manual reset keeps the count, so the box stays in safe mode until the operator acts.
- A boot is **healthy** after `healthy_s` seconds (default 60) of management VM uptime: the counter is cleared
  (`FV-BOOT: boot healthy ...`). So a deterministic crash 10 s after start is counted, a crash after hours is not a loop.
**Consequences:** `exit_qemu` is scenario-only in practice. A CPU inside an NMI handler or SMM cannot be stopped; the bounded wait
then resets anyway. Failures before `fatal::arm` (earlier than the boot menu) still end in `exit_qemu`.

## ADR-042: Supervision of the management VM, owner blob, ABI 3.0 (boot path step 5, 2026-11-12)
**Context:** the management VM was a single point of failure: when it stopped, the uplink and the API stayed dead and the workers lost
their NAT and egress rules with it. The daemon's table (names, egress policies, address pool) lived only in the daemon.
**Decision**
- *Supervisor* (`hv/src/services/supervisor.rs`, policy in `fv_boot::supervise`, host-tested): the boot CPU's scheduler hook polls it.
  A stopped management VM is logged (`FV-MGMT-STOP: .. reason .. (planned=yes|no)`, console tail as `FV-MGMT-TAIL:`), destroyed
  (`Vm::destroy` releases the NIC: device reset, IOMMU domain, interrupt remapping entries) and relaunched with the same settings and
  the NIC fallback of the first boot. `fvrestart=<n>` goes to the guest command line. Back-off 0, 1, 2, 4 ... max 60 s; **five unexpected
  stops within ten minutes: a pause of ten minutes** (`FV-MGMT-GIVEUP`, red banner), then it starts over (amended 2026-12-28; it gave up for good before,
  and a switch that was off for a while cost a visit to the machine); the workers keep running. Frames of workers to the missing hub are dropped
  and counted by the vswitch (existing per-port counters); the log says how many. The hub port is re-created in slot 0 (`vsw::new_hub_port`, N8).
- *Planned vs unexpected without console parsing:* the management VM asks for a restart with the privileged hypercall **`HV_RESTART_MGMT`**; the
  hypervisor stops the caller with `StopReason::RestartRequested`. Every other stop (kernel panic and plain reboot are both a guest reset,
  triple fault, halt) is unexpected. A planned restart does not count towards the five, unless the previous start was less than 5 s ago.
- *Leak check:* after each destroy the supervisor compares free host frames, used pool pages, VT-d domains, live heap accounts and VM count with
  the previous destroy; a difference is a `WARN` (`leak after destroy`), which fails every scenario.
- *Owner blob:* every VM carries an opaque 256-byte blob set at `VM_CREATE` (inside `VmSpec`, so there is no window without it) or `VM_FORK`
  and returned by `VM_STATUS` and the new `VM_LIST`. It lives inside the `Vm` allocation, charged to the VM's own heap account
  (`heap_limit` counts it). `fvctl` stores `FV1|name|egress|ip` in it (limits: name 64 printable ASCII characters, egress list must fit,
  else 400). After a restart `fvctl` rebuilds its table, address pool and nft rules from `VM_LIST`; a worker without a readable blob is adopted
  as `orphan-<id>` with egress denied (fail closed). `POST /restart` (`fvctl restart`) asks for a planned restart; `{"mode":"reboot"}` reboots the
  guest kernel (a test aid for the unplanned path).
- *Hang detection (amended 2026-11-18):* a management VM that runs but no longer works was invisible: the supervisor only saw stops, and the
  per-VM watchdog only catches a vCPU with interrupts off and no exits. Seen in CI: a guest kernel looping in virtio-net's tx cleanup during
  `reboot` (Linux 6.12.115) kept the API down for 800 s until the scenario's timeout. Now `fvctl daemon` calls the privileged hypercall
  **`HV_HEARTBEAT`** (0x24, ABI 5.1) every 5 s, through the API lock, so a deadlocked API stops it too. The supervisor arms the check at the
  first heartbeat (a management VM without the daemon, or an older one, is never stopped for it); after 60 s without one it logs
  `FV-MGMT-HANG` with the console tail (time the management VM spends inside its own hypercalls does not count: the hypervisor
  moves the last heartbeat forward by each call's duration; a 62 s `VM_CREATE` on a loaded CI runner had restarted a healthy one) and stops the VM with fault `no heartbeat`; the normal path follows (`FV-MGMT-STOP`, planned=no,
  back-off, counts towards the give-up). Before the first heartbeat a boot deadline applies instead (`mgmt_boot_timeout=`, default 300 s, 0 = off; added
  2026-11-18): a kernel, init or daemon start that hangs, or a daemon that dies before its first heartbeat, ends the same way. Test aid `{"mode":"hang"}`: the daemon
  holds its API lock forever (API and heartbeat stop, the kernel keeps running). A `SCHED_FIFO` busy loop that starves user space was
  the first try; it cannot work since Linux 6.12, whose fair server gives normal tasks 50 ms of every second regardless.
- *ABI 3.0* (`ABI_VERSION = 0x0003_0000`): `VmSpec` v2 and `VmStatus` v3 carry the owner blob, `VM_FORK` takes one, new calls `VM_LIST`
  (0x19) and `HV_RESTART_MGMT` (0x23), new `STOP_*` constants. **No compatibility is kept** before the first release (decoders match the
  version exactly); the lab idle image and `fvctl` must be built from the same tree. After the release a major/minor rule applies.
- The management VM is not "VM 1" any more: a relaunched one has a higher id (the scenario `mgmt_restart` shows vm3, vm4); only the `privileged`
  flag matters.
**Consequences:** the state store is the hypervisor (lost with a host reset, which also ends the workers). A restart takes about as long as a
boot of the management VM (~15 s in QEMU); the uplink and the API are down meanwhile.

## ADR-043: Release pipeline and the lab's idle image (boot path step 6, 2026-11-13)
**Context:** the production image existed (ADR-040..042), but CI ran everything on every push (> 15 min and growing), hostile scenarios only
ran on the debug build, nothing tested the production image on hardware, and the lab box idled in a scenarios build (`scenario=hw_mgmt`).
**Decision**
- *Tiers:* scenarios have `tier = "push"` (default) or `"nightly"`. The per-push CI job runs `cargo xtask test --tier push`; the nightly
  and manual runs run everything. A scenario moves to the nightly tier when it is slow and another push scenario covers the same ground
  (`mgmt_restart_giveup`, `soak`, `hw_soak`, `mgmt_worker_nat`). The harness prints where the time went and starts the longest scenarios
  first (durations of the last run). Push-job budget: it must not grow; new slow scenarios go to the nightly tier.
- *Release pipeline* (nightly and manual, job `release`): build the production image (`xtask build --production`: size budget 24 MiB and
  the speculation audit run inside the build, so they also gate every push that builds it), upload `hv.efi` + sha256 + git sha as artifact
  `production-image`, run a hostile subset on the optimized scenarios build (`xtask test --release`).
- *`hw_prod`:* the production image on the lab box, driven from the controller through the management API by the test driver `prodtest.py`: networked
  worker, NAT, planned restart, unplanned restart (the guest kernel reboots), checks after each (worker listed with name and address,
  counter and NAT never stopped, worker never rebooted, supervisor log without leak). The same script runs against QEMU as the harness
  `driver` of the descriptor `hw_prod`. The job serves the image as a one-shot without `scenario=`; the controller ends it with a reset.
- *Idle image = production image:* labd serves an `image` per state (default `ferrovisor.efi`, the scenarios build used by one-shots);
  the idle state is `ferrovisor-prod.efi` with `display=fb serial=none pci=quiesce wdt=30 log=info boot_wait=0` and the operator's
  `mgmt_admin`. the lab controller's `idle-install` command installs it (and checks the box came up as a production boot, else restores the previous one);
  after every green `hw_prod` the tested image replaces it. Until `idle-install` was used the legacy idle image (`scenario=hw_mgmt`) stays,
  so the controller can be updated first. `idle-off` recognises either.
**Consequences:** the lab controller must be redeployed; scenarios that crash on purpose leave crash counts
in the log ring and the production idle image reports `FV-PREV-CRASH` (three in a row: safe mode, then the controller's `recover` command; `healthy_s`
clears the counter after 60 s of management VM uptime). Two management VM restarts on the real NIC were not run on hardware before this
step: the first `hw_prod` run is interactive (the lab reserved, one manual run of `hw_prod`).


## ADR-044: Guest memory: pool from the machine, copy-on-write from the pool, promises (fork v2 step 1, 2026-11-14)
**Context:** the production image gave all guests together at most 1 GiB (the pool was created lazily with `init_pool(1024)`), whatever the
machine had. Worker limits were constants. Copy-on-write frames of forks came from the frame allocator
that also backs EPT and page tables, admitted by "64 MiB free now", so forks could starve other VMs of table frames.
**Decision**
- *Pool size:* `production::run` creates the pool before the management VM: all free memory except `max(128 MiB, free/16)` for the
  hypervisor's own frames (page tables, EPT tables), or exactly `pool=MiB` (512..=4194304; `pool=auto` is the default). Scenarios keep the lazy
  `init_pool(1024)` (their QEMU memory is tuned to it).
- *Several blocks:* the pool is a list of extents taken from the frame allocator (largest run first, then halves; blocks below 16 MiB are left
  alone, at most 16). A VM's RAM is one contiguous run inside one extent, so the largest VM is bounded by the machine's memory map, not by the
  pool total. Allocation takes the extent with the fewest zeroings and, on a tie, the smallest one that fits (big runs stay whole). *Superseded by ADR-045:* a VM's RAM may be up to 64 runs.
- *Copy-on-write from the pool:* a fork's private 4 KiB frames come from *chunks*, 2 MiB pool pages split into 512 frames (`fv_mm::cow::CowArena`).
  A chunk returns to the pool when its last frame is freed. The frame allocator is no longer touched by copying (only by the fork's EPT tables).
- *Promises (P7):* a fork is admitted with a promise: `fork_cow=`% (default 25) of the template's RAM in frames, plus the worst case of EPT table
  frames. The pool (free pages plus free frames in held chunks) must cover every open promise (`CowArena::fits`); cold VMs are admitted
  against the same figure. A fork never takes more than it promised: beyond it the copy fails and only that fork stops with `OutOfMemory`.
  Everything returns at destroy. The scenarios with many forks of a template that touch few pages set a small `fork_cow=`
  (`fork_100` 3, `fork_many`/`soak`/`mgmt_fork` 5).
- *Limits:* the worker RAM limit is the layout limit (RAM ends below the virtio window: 3072 MiB), shared with `mgmt_mem`; a full pool answers
  `VM_CREATE` with ENOMEM, logged at INFO with the reason (not a WARN).
- *ABI 3.1:* `VmStatus` v4 (`mem.cow_cap`), `HvStats` v3 (`pool_committed`, `cow_pool`, `cow_used`, `pool_extents`); `/vms/<id>` and `/stats` show them.
**Consequences:** the memory of a machine is usable for workers (a 6 GiB machine: 5.6 GiB pool); a 25 % default promise is conservative (100 forks
of a 128 MiB template promise 3.2 GiB), operators of fork-heavy hosts set `fork_cow=`. A fork that writes more than its share stops, so the
share must match the workload; the next steps (step 2/3 of the plan) add per-fork specs. The pool does not coalesce blocks: workers larger than
the largest free run are refused (`prod_pool_full`).

## ADR-045: Guest RAM map: several host runs, RAM above the MMIO hole (2026-11-14)
**Context:** after ADR-044 a VM's RAM was still one contiguous run of pool pages and one GPA block from 0 that had to end below the
virtio window (3072 MiB). The largest VM was bounded by the largest free run (fragmentation by other VMs and by the 2 MiB
copy-on-write chunks), and no guest could have more than 3 GiB.
**Decision**
- *RAM map:* a VM's RAM is a `fv_mm::ramlayout::GuestRamMap`: segments `(gpa, hpa, len)`, 2 MiB aligned, sorted by GPA, built by laying
  the host runs onto the guest regions in order (a run that crosses the hole is split; runs that continue each other in both spaces merge).
  The runs are a `RamBlocks` (`Arc`, shared by the VM, its snapshot and the forks; the last owner returns them to the pool; this replaces
  `SharedRam` and the "shared or not" case in `Vm::destroy`).
- *Several runs:* `GuestPool::alloc_runs` takes one run if one fits (as before), otherwise the largest free runs first, at most
  `MAX_SEGMENTS` = 64 per VM; a refusal changes nothing. Small requests (CoW chunks, staging) take the smallest hole that fits inside an
  extent too (best fit), so the large runs stay whole. The EPT does not grow with the number of runs (2 MiB leaves: one table frame per
  GiB either way); what grows is the translation table that device models and hypercalls search (binary search) and the number of
  IOMMU map calls.
- *Regions:* low `[0, low)` with `low = min(RAM, guest_low)`, the rest from 4 GiB (`0x1_0000_0000`), as on a PC; the 32-bit hole keeps the
  virtio window, IOAPIC, LAPIC and identity-mapped passthrough BARs. `guest_low=MiB` (256..=3072, even, default 3072, shown in
  `FV-BOOT-CONFIG`) is the split point for every VM; the management VM's low region is at least 448 MiB (staging window). Lower values are
  for tests (small guests with high RAM in CI) and for machines whose 32-bit PCI windows sit low. Forks inherit the template's map.
- *Users of the map:* `HostGuestMem` reads and writes per segment (holes are `OutOfRange`; segment index and offset are masked against
  Spectre v1), `GuestMemory::size()` is the span end and `regions()` the RAM list; `CowMem` translates and recognises shared frames
  through the map; the EPT and the IOMMU domain of a passed-through device map every segment at its GPA; `PassDev::check_layout` checks BARs
  against every region; the Linux loader puts kernel, initrd and boot data into the low region and lists further regions in e820.
- *Limits:* `GUEST_MEM_MAX` (workers and `mgmt_mem`) is 56 GiB, a cap and no longer a layout limit: the guest-physical span (4 GiB + RAM above
  the split) stays below 2^36, the smallest host physical address width the guest is shown (CPUID 0x8000_0008 passes the host's). MTRRs are
  reported as default write-back, so Linux trims nothing.
- *Test knob:* `guest_seg_max=MiB` (scenario builds only) caps each run and lays the runs out in reverse host order, so every VM of a
  scenario has a multi-run map without fragmenting the pool first.
**Consequences:** fragmentation no longer refuses a VM while enough memory is free (unless it would need more than 64 runs); guests larger
than 3 GiB boot. No ABI change. A 64-bit host BAR inside a large management VM's high region is refused by the layout check (that NIC
cannot be passed through with that `mgmt_mem`); `guest_low=` cannot help there, only a smaller `mgmt_mem`.


## ADR-046: Configuration blob, guest agent, fork hygiene (fork v2 step 2, 2026-11-14)
**Context:** a fork continues the template's memory byte for byte: the same state of the kernel's random-number generator,
the same host name, a CMOS clock that stood still since the snapshot, and nothing tells the guest who it is. Its control-register read
shadows were rebuilt from the real registers (T8).
**Decision**
- *Configuration blob:* every VM has a `fv_hypercall::Config` (400 bytes, versioned, strict decoder): flags (`F_FORK`), VM id, host wall clock
  (Unix seconds), 32 bytes of entropy, reserved network fields (address, MAC, gateway: zero until forks get a NIC, step 3), and the
  client's `ConfigIn` (host name up to 63 characters of `[A-Za-z0-9.-]`, 256 bytes of opaque user data). Wall clock and entropy are drawn
  when the VM is created or forked and stored with the VM: never inherited from a snapshot, stable over repeated reads.
- *Entropy:* `fv_arch::rand`: RDSEED, then RDRAND (10 tries each) per 8-byte word; every word also carries a TSC/salt mix, so a stuck
  source still differs per VM. Without both instructions the result is only that mix (`FV-ENTROPY` WARN once). The host's RDSEED/RDRAND
  are not hidden from the hypervisor; guests see RDRAND but not RDSEED (unchanged).
- *Hypercalls (ABI 4.0, unprivileged):* `FV_CONFIG_READ(gpa, len)` writes the caller's own blob (`TooBig` if `len < Config::SIZE`, `Fault`
  for a bad buffer); `FV_STATE(READY)` sets `VmStatus::FLAG_READY` (unknown states: `EINVAL`). `VmSpec` v3 carries a `ConfigIn`;
  `VM_FORK` takes a `ForkSpec { owner, config }` instead of the bare owner blob (step 3 adds network and disks to it); `VmStatus` v5.
  `/dev/fvhv` needs no change (generic passthrough). fvctl: `hostname` and `user_data` in `POST /vms` and `POST /vms/<id>/fork`
  (`fvctl vm fork ID --hostname H --data TEXT`), `"ready"` in `/vms/<id>`.
- *Guest agent:* crate `fv-agent` (layer 1, `no_std`, effects behind a `Sys` trait, host-tested). After `FV_READY` returns a non-zero id:
  read and check the blob (VM id and `F_FORK` must match), `RNDADDENTROPY` (credited) and `RNDRESEEDCRNG` (this also makes the kernel
  discard the vDSO `getrandom` state), `sethostname`, the post-fork command (`cmd=` line of the user data: program and arguments split at
  spaces, no shell), print `FV-AGENT: ready id=N skew_s=S` (S: guest clock minus the host clock in the blob), `FV_STATE(READY)`. A failing
  step is a WARN line and the agent goes on. `verbose=1` in the user data prints the blob and a sample of the new random bytes (tests only).
  the test guest program `guest-init` implements `Sys` with raw syscalls; it is not the production `/init` yet.
- *Clock (amends ADR-034's "guest TSC = host TSC"):* the first design (TSC keeps running, a freeze is elapsed time) failed
  `fork_old_template`: after a 600 s freeze the guest's soft-lockup watchdog reported `CPU#0 stuck for 559s`. A fork therefore **continues
  its template's TSC**: the VMCS TSC offset (always enabled, 0 for cold VMs) is set at the fork to `snapshot guest TSC - host TSC`, so
  the guest's TSC, kvmclock (`Vm::kvm_epoch_tsc` carries over), LAPIC timer deadlines (guest TSC, converted for the scheduler's wake-up)
  and watchdogs see no gap. Realtime is then as old as the template's freeze; the agent steps `CLOCK_REALTIME` to the host's wall clock of
  the blob when it is off by more than a second (`FV-AGENT: clock stepped by N s`). The fork's CMOS RTC starts at host time.
  A snapshot stores the guest TSC and the kvmclock epoch (`VcpuSnap`).
- *T8:* `CR0_READ_SHADOW` and `CR4_READ_SHADOW` are snapshot fields (`GUEST_FIELDS`); `apply_snapshot` restores them verbatim.
- *Guest kernel:* `CONFIG_SOFTLOCKUP_DETECTOR` (with `DEBUG_KERNEL`) in the worker kernel, so a time jump after a fork is reported by the guest
  itself and `fork_old_template` can forbid it.
**Consequences:** forks are distinguishable and have fresh randomness; the post-fork command is the hook for pilot workloads (a database
that needs its own seed starts after the fork). Programs with their own user-space generator must be started after the fork or reseed in
the command. The blob is 400 bytes in each `Vm` (charged to its account). Network fields and per-fork addresses come with step 3.

## ADR-047: Forks with a NIC (fork v2 step 3, 2026-11-14)
**Context:** a template with a NIC could not be snapshotted (`VirtioNet` had no `fork`, `VM_SNAPSHOT` returned `EPERM`), a fork never had a
switch port, and the blob's network fields were zero. The guest keeps its address and MAC in kernel memory, so after a fork it still *is*
the template on the wire.
**Decision**
- *Copy the device, do not hot-attach (P1):* `VirtioNet::fork` returns a copy with the same MAC and a loopback placeholder; the queue
  indices are in the transport (`VirtioMmio::try_fork` clones them) and the rings are in the shared RAM, so the fork resumes exactly where the
  template stopped. No device state is in flight at `FV_READY`: a received frame that still waits for a buffer (`pending`) refuses the copy
  (the template then goes on running, N3). The vCPU's `virtio_more` (queues with budgeted work left) is part of the snapshot, so the fork
  continues it.
- *The template gives up its port at the freeze:* `Vm::net_port` is an atomic that `take_snapshot` empties (`close_net_port`, idempotent). Its
  address and MAC are free for the switch from then on, and frames queued for it are dropped. The old design (immutable `Option`, remove at
  destroy) would have let a template's destroy remove the slot a fork had reused.
- *The fork brings its own port:* `ForkSpec` v2 (ABI 4.1) adds `flags` (`F_NET`), `ipv4` and `mac`. With `F_NET` `VM_FORK` requires a NIC in the
  template (`EINVAL` otherwise), checks the address like `VM_CREATE` (`worker_addr_ok`: locally administered unicast MAC, 10.200/16 without
  network, gateway and broadcast), binds a port to MAC and address (`EBUSY` on a duplicate) and attaches it to the fork's copy of the NIC
  before the fork runs; any failure removes the port again. The heap limit of a NIC fork includes the receive queue like any NIC VM.
  Until the agent has run, the fork still sends with the template's address and MAC: the switch drops those frames (source MAC and L3 binding).
- *The agent applies the identity:* the blob carries `ipv4`, `mac` and `gateway` (10.200.0.1) of a fork with a NIC. `fv-agent` brings the link
  up, sets MAC, address, a /16 mask and the default route (`Sys::set_net`, before the post-fork command) and prints `FV-AGENT: net ip=…`.
  `guest-init` does it with `SIOCSIFHWADDR/ADDR/NETMASK` and `SIOCADDRT` on `eth0`.
- *fvctl:* `POST /vms/<id>/fork` accepts `net`, `egress`, `name`, `ttl_s` besides `hostname` and `user_data`. A fork with `net` takes the
  lowest free pool address, its owner record carries name, egress and address (rebuild after a daemon restart works), and its nft rule is
  installed with the id the fork got (**after** `VM_FORK`: until then the filter's default drop keeps it off the uplink). **Egress defaults to
  deny for forks** (for new calls; `POST /vms` is unchanged for now). A failed fork or rule returns address and rule.
  `ttl_s` destroys the fork with its address and rule; the daemon has no timer, so expiry is checked with each request. A template's
  address goes back to the pool when its snapshot exists (`FLAG_SNAPSHOT`), its rule is removed, and a rebuild does not reserve it again.
**Consequences:** forks can reach the gateway and, with an allow-list, the uplink, each with its own address; template and forks can coexist
on the switch. The agent is the only place that changes the guest's address: a guest without it keeps filtered traffic. Egress rules still
need the fork's id, so the first frames of a fork race the rule (default drop makes that safe, not fast). Disks come with step 4.

## ADR-048: Image objects instead of `VM_LOAD` and the staging window (fork v2 step 6a, 2026-11-15, ABI 5.0)
**Context:** a client named kernel and initramfs as *paths inside the management VM* (review finding N5), fvctl read them whole and `VM_LOAD`
copied them in one call through a 128 MiB window that was carved out of the management VM's RAM (`memmap=128M$256M`, `FVHV_WINDOW`; at most 64 MiB per
image, 448 MiB minimum for the management VM). There was no way for a remote client to bring its own image, and the window was memory nobody could use.
**Decision**
- *Image objects (P5):* the hypervisor holds images: `IMG_CREATE(size, name)` (name 1..64 printable ASCII characters without space and without `| / \\ % ? #`; unique; size at most
  1 GiB), `IMG_WRITE(img, offset, gpa, len)` (at most 1 MiB per call, appended front to back: the offset must equal the bytes written so far, so no map of holes is
  needed), `IMG_SEAL` (complete and immutable), `IMG_DELETE` (unlink; the pages return to the pool with the last reference), `IMG_LIST(after_id)` (paged
  like `VM_LIST`). All privileged. An image is one run of guest-pool pages (`Arc<Image>`, `Drop` frees them: the pattern of `RamBlocks`); a fragmented pool
  can refuse an image that would fit in total (the same limit as before for `VM_LOAD`).
- *Budget:* all images together may hold a quarter of the pool (`NoMem` beyond it; `pool_alloc` still protects the promises of forks). Images are charged to
  no VM and no heap account; the table is the hypervisor's. RAM images are gone at a host reset: the client uploads again (persistence comes with NVMe).
- *`VM_CREATE` names the images:* `VmSpec` v4 has `kernel_img` and `initramfs_img` (0 = none, the VM cannot start). Both must exist and be sealed (`ENOENT`,
  `EBUSY`). The VM holds the `Arc`s until `VM_START` copied them into guest RAM; deleting an image meanwhile is harmless. `VM_LOAD` and `Life::Loading` are removed.
- *The window is gone:* the driver takes 64 KiB per call (`FVHV_SMALL`; the module parameters are removed), `FVHV_WINDOW` and the 448 MiB minimum disappear:
  `MGMT_MEM_MIN` and `MGMT_LOW_MIN` are 256 MiB, Linux in the management VM gets its 128 MiB back.
- *fvctl:* `PUT /images/<name>` streams the body in 64 KiB pieces (a failed or short upload deletes the half-written image), `GET /images`, `DELETE /images/<name>`;
  `POST /vms` takes image names for `kernel` and `initramfs`, resolved through `IMG_LIST` each time (nothing to rebuild after a restart); the path interface is gone.
  CLI: `fvctl image put FILE NAME | list | rm NAME`. `mgmt-run.sh` uploads the guest images embedded in the management initramfs (`/images/*`) once per
  host boot (name = file name, skipped if present).
**Consequences:** N5 is closed, remote clients can bring images, the management VM needs less memory. Cost: every host boot holds the embedded images (about 20 MiB
in 2 MiB pages) in the pool. A single image run can fail on a fragmented pool. Authentication (6b) must come before the upload is exposed beyond the admin allow-list.

## ADR-049: API authentication and concurrent connections (fork v2 step 6b, 2026-11-15)
**Context:** the API on the uplink was protected by an address allow-list only (ADR-031), served one connection at a time (a slow client or a long upload blocked
everybody, review finding I7) and buffered whole bodies.
**Decision**
- *Bearer token, hash in a boot argument:* `mgmt_token=<64 lowercase hex digits>` (SHA-256 of the token) is a hypervisor boot argument next to `mgmt_admin=` (`BootArgs`, kept
  for every relaunch of the management VM, passed on as `fvtoken=`; `mgmt-run.sh` hands it to `fvctl daemon --token-hash`). The hash, not the token, is in the boot
  configuration. A request from any peer except loopback needs `Authorization: Bearer <token>`; the daemon hashes what it gets and compares in constant time
  (`fvctl::auth`, own SHA-256 with the NIST vectors as host tests: no crate needed). The check comes right after the header block: a refused request (401) is answered
  before a single body byte is read. Loopback needs no token: whoever is root in the management VM owns it anyway (the CLI there keeps working). Without `mgmt_token=` the
  allow-list is all there is (the hypervisor logs it, the daemon prints it). `fvctl` as a remote client sends `FVCTL_TOKEN`. TLS stays open: the token crosses the network in
  the clear until it comes, so the allow-list stays and the token is no replacement for it.
- *One thread per connection (I7):* `fvctl::serve::Server`: the API state is behind a lock held only inside `handle` and per upload piece, never across socket I/O. At most 16
  connections at a time (the 17th gets 503), a deadline of 30 s for a normal request and 600 s for an upload (each read still 10 s idle), a refused request is drained for up to 1 MiB
  so the answer is not lost to a connection reset. `PUT /images` reads the socket without the lock and writes each 64 KiB piece to the hypervisor under it; a failed or cut upload
  deletes its image. A reaper thread destroys forks whose `ttl_s` is over (no longer only with the next request). The hypervisor-side lock order is unchanged.
**Consequences:** an uplink client without the token cannot make the daemon do anything or read anything; a stalled client costs one of 16 threads for at most the deadline. Limits:
`destroy` still retries `EBUSY` for up to 2 s under the API lock; a flood of 16 connections that each stall can still starve honest clients for the deadline (the allow-list limits who
can do that); the lab controller must provision `mgmt_token=` (operator task, like `mgmt_admin=`).

## ADR-050: Templates, wait=ready, persistent time to live, published ports, egress default deny (fork v2 step 6c, 2026-11-15)
**Context:** with images (ADR-048) and authentication (ADR-049) a client can reach the API, but cannot reach what it started: forks have no address a test can connect to,
the time to live of a fork was lost when the daemon restarted, "wait until the fork is up" meant polling, and a new worker without an `egress` field could reach the
whole uplink.
**Decision**
- *Templates:* a view over snapshot VMs, no new state. `POST /templates` (a `POST /vms` body, with the snapshot forced) returns when the snapshot exists (201 with `"snapshot":true`, or 202 after
  `timeout_s`, default 120, the VM stays); `GET /templates`; `POST /templates/<id>/fork`; `DELETE /templates/<id>`. `fvctl template create|list|rm`.
- *`wait=ready`:* `POST .../fork?wait=ready[&timeout_s=N]` returns when the fork's agent reported `FV_STATE(READY)` (201 with `"ready":true`, else 202 after N seconds, default 30).
  The wait polls the hypervisor without the API lock (ADR-049).
- *Published ports (P8):* a fork with `net` can name `publish: [guest ports]` (at most 4) and `allow: [client addresses or CIDRs]` (required). The daemon gives each the lowest free public port in
  20000-29999 (never 8080) and installs, per port, a DNAT in a new `prerouting` chain and an accept in `forward`, both limited to the clients and tagged `fv-vm-<id>`; the reply names
  `host` (the management VM's uplink address), `port` and `guest_port`. A client outside the list gets no DNAT and therefore a reset from the management VM itself. `fvctl vm fork --publish --allow`.
  Removing a VM removes both kinds of rules.
- *Time to live that survives:* the owner record has a second form `FV2|name|egress|ip|expiry|pubs|allow` (expiry = Unix seconds, pubs = `public>guest,...`, allow = `cidr;cidr`); `FV1` is still
  written when there is nothing extra and both are read. A restarted daemon restores the deadline (from the management VM's wall clock, which starts at the host's), the public ports and their rules,
  and destroys what expired meanwhile. An owner record that does not fit in 256 bytes is refused, never truncated.
- *Egress default deny (T3):* `egress` missing means deny for `POST /vms` too (it already did for forks). `allow` still meant everything the management VM can reach, including private ranges
  behind the uplink; since ADR-060 it is public addresses only.
**Consequences:** pilot 3's test client can say "fork this template, publish 5432 to my address, wait until it is ready, give it ten minutes" in one request and get host and port back.
Limits: published ports are TCP only; the public port range is shared by all forks (10,000 at most); the uplink address is read when the fork is made (a DHCP change afterwards is not
followed); a template is an ordinary snapshot VM, so deleting one while its forks run is allowed (the forks keep their own memory).
**Amendment (2026-11-20):** `POST /vms` takes `publish` and `allow` as well, with the same checks and the same rules, ports, owner record and clean-up as a fork; the reply
carries `published`. Not together with `snapshot` (a template gives up its address when it is frozen). `fvctl vm create --publish PORT,PORT --allow CIDR,CIDR`; this is how a first guest is reached.

## ADR-051: The pilot-3 database template and the split into three repositories (fork v2 step 7a, 2026-11-15)
**Context:** pilot 3 needs a template with a real database: fixtures loaded, a snapshot before `FV_READY`, forks that a test reaches over the network. The project will later be split into
three repositories (production: `hv`, `crates`, `fvctl`; test: scenarios and guest test programs; infrastructure: the lab), so the pilot must not put test code into the production tools.
**Decision**
- *Where things live:* `fvclient.py` (a Python client of the HTTP API with no knowledge of what runs in a VM; first in the production repository, since 2026-11-17 a test helper in the tests repository: no Python client is shipped, the supported client will be the Rust library); the pilot sources (test repository: PostgreSQL build
  recipe, the template's `/init` `db-init`, fixtures, the `pgwire.py` client, drivers); the launcher `pilotdb.py` for the hardware job ( the lab controller runs the copy the operator deploys). There is no `fvctl db`: fvctl stays generic.
  The only interfaces between the three are the HTTP API, the built artefacts (images, EFI) and the harness contract (`[driver]` argv, `FV-*` markers, `FV-GATE:` lines).
- *`fv-agent-linux`:* the agent's effects on a Linux guest (ioctls, `sethostname`, the NIC) moved out of `guest-init` into a crate both guest programs use; `LinuxSys::with_builtin` lets a guest
  implement the agent's `cmd=` itself (the database template's `pg-after`). Layer 2; `guest-init` and `db-init` are layer 3.
- *PostgreSQL:* 18.7 from ftp.postgresql.org, pinned with its sha256 in the pilot's `version.toml` (the checksum is the `.sha256` file published next to the tarball), built by the pilot's `build.sh` with
  `musl-gcc`, without readline, zlib, ICU, OpenSSL and NLS. **Dynamic against musl, not static:** the server loads `plpgsql` and the encoding conversions with `dlopen`; the musl loader (`libc.so` of
  `musl-tools`) is part of the image with `/etc/ld-musl-x86_64.path`. `musl-gcc` has no kernel headers, so a few tools we do not ship (`pg_combinebackup`) do not compile and are skipped (`make -k`; the build
  checks what the image needs). The image is 19 MB unpacked.
- *The template:* `db-init` mounts tmpfs for the data directory (all data lives in guest RAM), runs `initdb` and the server as uid 70 (PostgreSQL refuses root), loads `fixtures.sql` (2,000 customers,
  20,000 items), checkpoints, and takes the snapshot. Durability is off (`fsync`, `synchronous_commit`, `full_page_writes`), `shared_buffers` 16 MB, 20 connections, memory by mmap (no `/dev/shm`).
  `pg_hba` is `trust`: a fork is reached only through a published port limited to the client allow-list (ADR-050), and lives for one test. Per-fork credentials need a secrets channel (later).
- *Kernel:* a separate variant `pilot-db` (`worker.config` + `pilot-db.config`, which is in the tests repository since ADR-055: `MULTIUSER`, `SYSVIPC`, `UNIX`, `FUTEX`, `EPOLL`, `SIGNALFD`, `EVENTFD`, ...). The worker kernel and its boot-time gates are not touched.
- *After the fork:* the agent runs `cmd=pg-after` (built into `db-init`), which checks that the server that came back from the snapshot answers.
**Consequences:** `cargo xtask pilot-build` builds PostgreSQL, the kernel variant and `out/db-initramfs.cpio` (needs `musl-tools`, as before); `pg_template` (nightly) uploads both through the API.
Limits: trust authentication; the image is uploaded for each run (images are RAM objects); a first build of PostgreSQL takes a few minutes.

## ADR-052: Scenarios outside the hypervisor crate (repository split step 2, 2026-11-16)
*Amended by ADR-055: `fv-scenarios` and `hv-test` are now in the tests repository, in its own workspace.*
**Context:** the repository will be split into a public hypervisor repository and a private tests repository
(step 2 of the split plan). The scenarios were a module tree inside `hv` behind the cargo feature
`scenarios` and used hypervisor internals through `crate::`; a private repository cannot add modules to a public crate.
**Decision**
- `hv` is a library (`hv/src/lib.rs`, `publish = false`) with the entry `hv::boot(hooks: Hooks) -> !`. `Hooks` has one
  field, `scenario: Option<fn(&str, &BootArgs) -> !>`, called with the name and the boot arguments when `scenario=<name>`
  is given. Without it the boot logs "this build has no test scenarios" and ends with `exit_qemu(false)`, as before.
- The production binary `hv/src/main.rs` (`hv.efi`) is the UEFI entry calling `hv::boot(Hooks::NONE)`.
- `fv-scenarios` (library, `no_std`, in the tests repository) holds the scenario bodies, moved with `git mv`; `crate::` became `hv::`.
  `hv-test` (UEFI binary, `hv-test.efi`) calls `hv::boot` with `fv_scenarios::run`. Both were workspace members of the
  monorepo, not default members, `publish = false`, layers 3 and 4.
- The feature `scenarios` is gone. The test knobs `guest_seg_max=` and `pci=noquirks` are compiled only with the new
  feature `test-hooks` of `hv`, which only the two test crates enable.
- Items the scenarios use are `pub` through `#[doc(hidden)]` re-exports in `hv/src/lib.rs`, which lists them. `hv` has
  no API promise.
- `xtask`: `build`, `run`, `test` and `hw-stick` build `-p hv-test`; `build --production`, `check-production` and
  `spec-audit` build `-p hv` (`spec-audit` now audits the production build: same command and payloads as
  `build --production`, so the two share the cargo cache). The two images have different file names in the cargo
  output directory. `check-production` builds `hv` alone and fails if the image contains the marker `FV-SCENARIO: `,
  which only the scenario dispatcher logs; `build --production` runs the same check.
**Consequences:** moving the scenarios to the tests repository later is moving `fv-scenarios` and `hv-test`.
The production image did not grow (14,621,184 → 14,614,528 bytes). Clippy now applies library lints to the exported
items (two `result_unit_err` allows in `mm/mem.rs`). The panic location of the scenarios is now
a path inside `fv-scenarios` (`panic_dump` expects it).

## ADR-053: `xtask` as a library plus two binaries (repository split step 3, 2026-11-16)
*Amended by ADR-055: `fv-xtask` is in the tests repository; the library takes two roots (`Roots`) and the public binary has `test`.*
**Context:** one `xtask` binary knew every part of the repository: the test image, the scenarios, the pilot, the test
payloads. A public repository cannot contain it (step 3 of the split plan).
**Decision**
- `xtask/` is a library plus the binary `xtask` and names no path or crate of the test side. Commands: `build
  --production`, `guest-kernel` (worker and management kernels, management initramfs), `fuzz`, `layering`, `spec-audit`,
  `unsafe-audit`, `fmt-check`, `check-production`, `clippy`. Its library also exports what the tests side reuses: `root()`,
  `sh()`, the kernel build and its cache, the management initramfs, the production build, the QEMU machine
  (`qemu::command`, `Machine`, `nvme_args`), the audits.
- What a checkout has beyond the public tree is passed in one struct, `xtask::Extras` (crates left out of clippy and
  host tests, layer table and directories, directories and descriptions for the unsafe audit, files for the management
  VM's image store, the source file of the scenario marker). The public binary passes `Extras::NONE`.
- the test-side `xtask` (package `fv-xtask`, binary, `publish = false`, in the tests repository) depends on the library and adds `build`, `run`, `test`,
  `hw-stick`, `check-warn`, `pilot-build`, the scenario descriptors, the scenario runner, the test payloads (test
  initramfs from `guest-init`, test disks, pilot template) and `monorepo::EXTRAS`. It also offers every public command
  (the shared ones are one clap enum, `xtask::Shared`), so `cargo xtask` still does everything: the alias in
  `.cargo/config.toml` runs `fv-xtask`.
- Production image: the management VM's image store holds the worker kernels and, in this checkout, the test
  initramfs (`Extras::mgmt_images`). The public binary builds the same image without the test initramfs; the byte size
  of `hv.efi` here is unchanged.
**Consequences:** the public binary works in a tree without the test, pilot, lab and infrastructure directories (checked in a scratch
copy). `docs/unsafe-audit.md` lists the test guest program on its own line. Moving the test-side `xtask`
to the tests repository later is a directory move plus `xtask::root()`, which still assumes the public root.

## ADR-054: One manifest says which path goes to which repository (repository split step 5, 2026-11-16)
*Superseded by ADR-055: the split is done; the manifest, `split-check` and `split-list` were removed with it.*
**Context:** the split into a public, a tests and a lab repository (ADR-051) needs one answer to "where does this file go",
and a guard that the public paths do not depend on the private ones before anything is moved.
**Decision**
- The manifest `split.toml` (in the tests repository until the split was done) was the single statement: every tracked file has exactly one class (`public`, `tests`, `lab`, `shared`);
  entries are directories, files or prefixes, the longest wins. The `git filter-repo` runs that create the repositories take
  their path lists from this file; nothing else lists them.
- `cargo xtask split-check` (in `fv-xtask`, because the manifest names private paths) fails on an unassigned file, a stale
  entry, and a reference from a public file to a `tests` or `lab` path (Cargo paths, `include*!`, `#[path]`, path strings in
  code, scripts and recipes). It runs in CI. `--docs` also lists references in Markdown and comments; those are rewritten in
  the cleaning pass (step 6), not by this check. Known exceptions are `[[exception]]` entries with a reason.
- `shared` files (workspace `Cargo.toml`, `CLAUDE.md`, `README.md`, CI, ...) are written by hand per repository in step 7 and
  are not scanned.
**Consequences:** a new file needs an entry in the same commit (or falls under an existing prefix). The scan is textual: it
finds paths written in full or relative as the syntax allows, not paths built from pieces at run time.


## ADR-055: The split is done: this repository is the public tree (repository split steps 7 to 9, 2026-11-16)
**Context:** ADR-051 to ADR-054 prepared the split into a public repository (this one), a private tests repository
(`ferrovisor-tests`) and a private lab repository (`ferrovisor-lab`). This step removes everything else from this tree and
wires the tests repository to it.
**Decision**
- *What is here:* the hypervisor (`hv`), the crates, `mgmt/fvctl`, the guest kernel configuration and the `fvhv` driver,
  the management initramfs recipe (`guest/mgmt`), the Python client, `fuzz/`, `xtask/`, the architecture documents, the
  boot arguments (`docs/06-boot-arguments.md`) and the real-hardware guide (`docs/07-real-hardware.md`), the host unit
  tests and the fuzz targets.
- *What is in the tests repository:* the scenario bodies (`fv-scenarios`), the test image (`hv-test`), the scenario
  descriptors and drivers, the test guest `/init` (`guest-init`), the test tool `fv-xtask`, the pilots with their kernel
  variant `pilot-db.config`, the descriptor format and scenario list, the hardware smoke guide, the progress log, the
  phase guides and the review reports. The lab controller and the infrastructure are in the lab repository.
- *How the tests repository uses this one:* as a git submodule at `ferrovisor/` (the submodule commit is the version
  under test), with its own cargo workspace that has path dependencies into it (`exclude = ["ferrovisor"]`) and the same
  `[workspace.package]`, profiles, UEFI rustflags and toolchain file as this tree. Its tool `fv-xtask` uses the `xtask`
  library:
  - `xtask::Roots { public, work }`, set once with `xtask::set_roots`: `public` is this tree (sources of `hv`, the
    crates, the kernel configuration, the initramfs recipe), `work` the calling workspace (where `sh` runs cargo, where
    `target/` with the guest cache and the images is, and what `Extras` paths are relative to). Without a call both are
    the root of this tree. Neither tool derives the other's layout: the library knows its own directory, the test tool
    its own.
  - Builds of this tree's packages (`hv` for the production image, `check-production`, `spec-audit` and `clippy`;
    `fvctl` for the management initramfs; `fv-fuzz`) run as `cargo --manifest-path <public>/Cargo.toml` from the work
    root with `CARGO_TARGET_DIR=<work>/target` and `FV_GUEST_DIR=<work>/target/guest/out` (`xtask::build::cargo_public`).
    So the production image tested by the scenarios is built from this tree's `Cargo.lock` and profiles, with source
    paths as in this tree; only its payloads differ (below). The test image `hv-test` is built in the tests workspace.
  - `Extras` gained `mgmt_files`: files added to the management initramfs. `guest/mgmt/mgmt-run.sh` sources
    `/etc/mgmt-run.d/*.sh` once the daemon is up; the production image of this tree has none. The tests repository
    installs its `fvmgmt=` demos (create a worker, fork a template, publish ports: what used to be the end of
    `mgmt-run.sh`) there, and the test initramfs as an image (`mgmt_images`), so its production image differs from this
    tree's by those payloads only.
  - `xtask::guest::build_kernel` takes configuration fragments as paths (`guest::kernel_config` names one of this
    tree), so the tests repository builds `pilot-db` from `worker.config` here plus its own fragment. The cache key is
    the content of the files, as before.
- *The public `xtask`:* `build --production`, `guest-kernel`, `test` (host unit tests of this workspace, no QEMU), `fuzz`,
  `layering`, `spec-audit`, `unsafe-audit` (`--write` only here: the document lists this tree), `fmt-check`,
  `check-production`, `clippy`. `cargo xtask` runs it.
- *CI:* this repository runs format, lints, host unit tests, layering, unsafe audit, `check-production`, the production
  build with its size budget and speculation audit, and the nightly fuzz job. A pull request also runs the tests
  repository's push tier against its head commit (secret `TESTS_REPO_TOKEN`; the tests branch is `main` or the one named
  by a line `tests-branch: <name>` in the pull request description). The QEMU tiers and the hardware jobs run in the tests
  repository against its submodule commit.
- The split manifest and `split-check` were removed with the split (ADR-054): this tree has nothing private left to
  guard, and the tests repository is private.
**Consequences:** a change that needs both repositories is two pull requests: this one first (its description names the
tests branch), then the tests one that moves the submodule. The tests repository can only be cloned with its submodule
once the recorded commit of this repository is on the server. The production image is 14,562,304 bytes (14,614,528
before): the management VM's image store no longer holds the test initramfs. Host unit tests here: 363 (383 in the
monorepo before, of which 22 were the test tool's; 2 new for the roots).

**Amended 2026-11-17 (revision in the image):** `hv/build.rs` no longer watches `.git/HEAD` (it missed new commits on
the same branch and never fired in a submodule). `xtask` passes the revision of this tree as `FV_GIT_SHA` to every cargo
it starts (short commit id, `-dirty` when tracked files differ), and cargo rebuilds `hv` when the value changes. A plain
`cargo build` asks git once and can keep an old value; a tree without a git directory uses the tracked file `REVISION`,
which the export of a release writes; otherwise the banner says `unknown`.

## ADR-056: One definition of the API in the crate `ferrovisor`; API version 1 (crates steps 2 and 3, 2026-11-17)
**Context:** the management API's JSON was written with `json!` in `mgmt/fvctl/src/api.rs` and parsed by hand; the only
clients were `fvctl`'s own small HTTP client and a Python helper. A client library for others needs the shapes in one
place, a version that says when they change incompatibly, and a home that can be published on crates.io, where a crate
may only depend on crates that are there too.
**Decision**
- *Three packages.* `ferrovisor` (new, `ferrovisor/`): library with the API's records and the client, later also the
  installation tool's binary; published on crates.io. `fvctl` (`mgmt/fvctl/`): today still the daemon and the command
  line in one package, depending on `ferrovisor` by path. Next step: `fvctl` becomes the published command-line client
  and the daemon moves to `fvctl-daemon` (`mgmt/fvctl-daemon/`, `publish = false`, with `fv-hypercall`), whose binary is
  the `fvctl` of the management initramfs. `hv`, `fv-*`, `xtask`, `fuzz` are never published.
- *One definition.* `ferrovisor::api` has a `serde` type for every request body and reply (`CreateVm`, `Fork`,
  `Restart`; `Version`, `Stats`, `Vm`, `Created`, `Forked`, `Console`, `Image`, `ErrorReply`, ...). The daemon builds
  its replies from them and parses request bodies into them; the client uses the same types. Replies are encoded
  through `serde_json::Value`, so their keys stay in the sorted order they always had: the bytes on the wire did not
  change except for the new field below. `mgmt/fvctl/tests/data/wire.txt` records every reply of every route and error
  path against the fake hypervisor; a test fails on any changed byte, and another decodes every reply with its record
  type and compares the re-encoding with the original (a field the types do not know fails it).
- *Acceptance rules stay.* Request records deserialize the way the daemon always accepted bodies: unknown fields are
  ignored; a field of the wrong JSON type counts as absent (`"mem_mib": "64"` is the default 128, numbers keep their low
  32 bits as before); a body that is valid JSON but not an object counts as `{}` (except `POST /templates`, which wants
  an object); the strictly checked fields (`egress`, `ttl_s`, `publish`, `allow`, `mode`) fail inside the decoder with
  the daemon's messages, which carry no position because the daemon decodes from a `Value`. Range and policy checks
  (name, host name, TTL range, port 0 and the port count, `publish` without `net`) stay in the daemon. One difference:
  the decoder checks the strict fields before the daemon's other checks, so a body with several errors may be refused
  with the message of another one of them than before (same status 400; no single-error body changed).
- *API version.* `GET /version` reports `"api": 1` next to `abi`. The number changes only with an incompatible change
  (a field removed, renamed or changed in meaning, a route removed); added fields and routes keep it, and reply records
  accept unknown fields so that an older client keeps working with a newer daemon. `ferrovisor::Client` asks for the
  version before its first call and refuses another number, or a daemon that reports none, with a message that names
  both. A release of the hypervisor names the API version it serves; `ferrovisor/README.md` has the table of crate and
  API versions.
- *Transport.* `Client` is blocking, on `std::net`, HTTP/1.1 with one request per connection (`Connection: close`),
  `Content-Length` request bodies (image uploads streamed from a `Read`), replies framed by `Content-Length`, chunked
  encoding or the end of the stream. The stream comes from an internal `Connector` trait: TLS (`rustls`, an optional
  feature) is another connector later, without a change of the public API. No async runtime, no HTTP crate:
  dependencies are `serde` and `serde_json` only. Calls are not retried (the Python helper did not retry either); a
  `wait=ready` or template wait that runs out (202) is `Error::NotReady` with the VM's id. The bearer token comes from
  `with_token` or `FVCTL_TOKEN` and never appears in `Debug` output or errors.
- *Layering.* `ferrovisor` is in layer 0 and listed as published: `cargo xtask layering` refuses any path dependency of
  it (dev-dependencies included). Its end-to-end tests against the daemon's `Server` therefore live in `fvctl`
  (`mgmt/fvctl/tests/client.rs`); the crate's own tests use a fake connector.
- The `fvctl` command line still uses its own client (`mgmt/fvctl/src/http.rs`) and prints the server's bytes; it moves
  to `ferrovisor::Client` with the split, where its output must stay the same.
**Consequences:** a change of the API is a change of a published crate's types and shows in the wire transcript. The
Python helper in the tests repository is no longer the reference client. (the stripped `fvctl` grows by the `serde` code of the records).

## ADR-057: `fvctl` split into the published command line and the unpublished daemon (crates step 4, 2026-11-17)
**Context:** `mgmt/fvctl` was one package: the daemon (`access`, `api`, `auth`, `owner`, `serve`, `hv`, the nftables
code) and the command line, with its own small HTTP client. It depends on `fv-hypercall`, which is never published, so
the command-line client could not go to crates.io as it was.
**Decision**
- *Three packages.* `ferrovisor` (`ferrovisor/`, published, ADR-056): records and client. `fvctl` (`fvctl/`, published,
  layer 1): the library `fvctl::cli` with the whole command line except `daemon`, and the binary `fvctl`; it depends on
  `ferrovisor` (path plus version) and `serde_json`, nothing else. `fvctl-daemon` (`mgmt/fvctl-daemon/`,
  `publish = false`, layer 2): the daemon's modules, the nftables code, `fv-hypercall`, and the binary of the
  management VM. `cargo xtask layering` lets a published crate have path dependencies only on published crates, each
  with a `version`.
- *Extension.* `fvctl::cli::run(args, &[Extension])` returns the exit status. An `Extension` is a command word, its
  usage line and a function `&[String] -> Result<i32, Usage>`; `Err(Usage)` prints the usage (with the extensions'
  lines) and exits with 2. The daemon's `main` passes one extension, `daemon`, so the management VM's `fvctl` has every
  command plus `daemon` with the same arguments and usage text as before. The published crate knows nothing of the
  daemon except the word: `fvctl daemon` without an extension prints that the daemon is not part of this build and
  exits with 1.
- *Binary name.* Two packages with a binary `fvctl` in one workspace make cargo warn ("output filename collision ...
  may become a hard error"): both land on `target/<triple>/<profile>/fvctl`. The daemon package's binary is therefore
  named `fvctl-daemon`; `xtask` builds it with `-p fvctl-daemon --bin fvctl-daemon` and the management initramfs
  installs it as `/bin/fvctl`. Inside the management VM nothing changed.
- *Output.* The client commands use `ferrovisor::Client`. They print the server's reply as it came, through
  `Client::request` / `Client::request_stream` (new, ADR-056's client: status and body bytes, no error for an error
  status), so stdout, stderr and exit status stay as they were. `mgmt/fvctl-daemon/tests/data/cli.txt` records every
  subcommand against the daemon's `Server` with a fake hypervisor; it was written before the switch. Two lines changed,
  both on purpose: an argument with white space or control characters in the request path (`vm status "2 x"`) is
  refused locally instead of being cut off by the daemon's request-line parser, and an `FVCTL_TOKEN` that is not
  printable ASCII without spaces is refused locally (`fvctl: FVCTL_TOKEN must be printable ASCII without spaces`)
  instead of being sent (and refused with 401) or, with a line break, silently dropped.
- *Version check.* Before its request every command asks `GET /version` once. A server of another API version, or one
  without `api`, stops the command with `Error::Version`'s message (exit 1). A failed connection stops it with the
  connection error, which reads as before (`fvctl: connect HOST:PORT: ...`). Any other answer (401, 403, 503, a reply
  that is not the API's) lets the command go on, so its own request prints what the server says, as before. `fvctl
  version` makes one request, prints the reply and then checks it. Cost: one more request per command, and a refused
  token counts twice in the daemon's denied counter.
- *Console.* The daemon no longer prints its `FV-FVCTL-API:` line for a successful `GET /version`. With the check, the
  startup of `mgmt-run.sh` printed seven more of them, and the 30-line console tail that the hypervisor logs when the
  management VM fails (`FV-MGMT-TAIL:`) lost the line that explains it (`mgmt_net_dead` failed on that). Every other
  request, and a refused version request, still gets its line.
- *Timeouts* stay those of the old client: 60 s per request, 600 s for an upload. `template create` waits for the
  snapshot on the daemon's side for up to 120 s without `timeout_s`, so a template slower than 60 s still ends in a
  read timeout on the command line, as before.
**Consequences:** `cargo install fvctl` will give the client commands without the hypervisor's crates. A change of the
command line's output shows in `cli.txt`. Sizes: the stripped management `fvctl` grows from 1,033,088 to 1,102,720 bytes
(the typed client and records), the production image from 14,595,584 to 14,610,944 bytes; the published `fvctl` binary
stripped (musl) is 668,536 bytes.

## ADR-058: The installation tool `ferrovisor` and the packaging of the two crates (crates steps 5 and 6, 2026-11-17)
**Decision:** The crate `ferrovisor` (ADR-056) gets a binary `ferrovisor`, the installation tool: the way from "nothing"
to "a machine that boots Ferrovisor". The code is the module `ferrovisor::install`, behind the cargo feature `cli`
(on by default, so `cargo install ferrovisor` gets the tool; `default-features = false` gives the library with its two
dependencies `serde` and `serde_json` only). The tool itself has **no dependency beyond `std`**: SHA-256 is 60 lines
(NIST vectors tested; the management daemon calls this function, so the hash the tool prints is the hash the daemon
compares), random bytes are read from `/dev/urandom`, arguments are parsed by hand. Releases are source only: there is
no `verify` command and no image download.
- *Commands.* `ferrovisor token [--hash]`: a token `fvt_` + 64 hex digits (256 bits) on the first line of standard
  output, the matching `mgmt_token=<sha256>` line on the second; `--hash` reads a token from standard input and prints
  only the line, and refuses fewer than 32 characters, fewer than 10 different characters, or anything but printable
  ASCII without spaces. `config check <file>` and `config new [--mgmt-token-hash HEX] [key=value ...]`. `write <image>
  <dir> [--config FILE] [--force]`. `check [--root DIR]`. `build --tag T [--repo URL] [--dir D] [--run]`.
  Exit status 0 ok, 1 a problem, 2 wrong usage.
- *Limits.* `write` never partitions, formats or mounts and refuses a block device (it says to mount first). It
  validates the configuration and checks the image (`MZ`, `PE\0\0`, machine 0x8664, PE32+, subsystem 10 = EFI
  application) before it writes anything, writes through a temporary file and a rename, and replaces a different
  existing file only with `--force`. It writes `EFI/BOOT/BOOTX64.EFI` and `fv.cfg` at the root of the file system,
  where `hv/src/lib.rs` reads `\fv.cfg`. `check` only reads `/proc` and `/sys` (no MSR access, no root; what needs
  root is reported as SKIP). `build` is a dry run: it prints `git clone --depth 1 --branch TAG -- REPO DIR` and
  `cargo xtask build --production` and runs them only with `--run`; the repository URL has no default.
- *`check` and the microcode floor.* The hypervisor's floor (ADR-038) is not a table of revisions: it looks at what the
  microcode enumerates (`L1D_FLUSH`, `MD_CLEAR`, `IBPB`, `SSBD`, given `IA32_ARCH_CAPABILITIES`). The tool therefore
  prints the revision without a verdict and reports the same features from the `flags` of `/proc/cpuinfo` as a hint.
  It cannot check the VMX capability MSRs (EPT walk, memory type, control bits), the VT-d registers or
  `IA32_ARCH_CAPABILITIES`; the hypervisor checks them itself and logs `FV-` lines. Invariant TSC is approximated by
  Linux's `constant_tsc` and `nonstop_tsc`. FAIL means a hard requirement (ADR-003) is missing: not Intel, no `vmx`,
  `ept`, `vpid`, `unrestricted_guest`, `x2apic`, `tsc_deadline_timer`, invariant TSC, no DMAR table, under 1 GiB RAM.
- *The grammar of `fv.cfg`: a copy and a test (option b of the report).* The module `ferrovisor::install::bootcfg`
  carries its own table of the keys, their value rules, ranges and defaults. `ferrovisor` must not depend on
  `fv-boot` (not published). The comparison lives in `crates/fv-boot/tests/installer_grammar.rs`, which has
  `ferrovisor` as a **dev-dependency** of `fv-boot` (layer 1 on layer 0, which the layering rule allows; the rule
  forbids only a *published* crate to depend on an unpublished one, so the direction fits and no cycle exists; the
  hypervisor image does not build dev-dependencies). The test (1) extracts the key arms of `BootArgs::parse` from the
  source text and compares them with the table, so a new key on one side fails; (2) runs the tool and
  `BootArgs::parse` + `config::resolve` on `key=value` for every key and about 270 values (every range boundary of
  `fv_boot::config` and its neighbours, number and hex forms, NICs, networks, tokens) and requires the same verdict;
  (3) compares ranges and defaults with the constants; (4) compares the error count on whole files (comments, CRLF,
  duplicates, `mgmt_admin` accumulating up to 8, `#` inside a token); (5) checks that the keys of
  `docs/06-boot-arguments.md` are in the table and every production key is documented, and that the document's
  example and the argument sets of the `prod_*` scenarios validate. The tool is deliberately stricter in three
  places: `log=` takes the six level words (the hypervisor falls back to `info` for any other word), empty string
  values, and a token without `=`; an unknown key, an invalid value and an out-of-range number are errors for the tool
  where the hypervisor ignores them or uses the default, because a machine without a screen shows no note. A key given
  twice is a warning (the later valid value wins; `mgmt_admin` accumulates; `vtd=` and `pci=` words are separate flags).
  A file that is not UTF-8 is an error: the hypervisor drops it whole. Test-image keys (`scenario=`, ...) are
  warnings in `check` and refused by `new`.
- *Packaging.* Both crates carry `description`, `license = "AGPL-3.0-only"`, `readme`, five `keywords`, `categories`,
  `rust-version` (the pinned toolchain) and an `include` list (`src/**/*.rs`, `Cargo.toml`, `README.md`, `LICENSE`).
  The licence text is a copy of the repository's `LICENSE` in each crate directory (not `license-file`: the licence
  is an SPDX expression, and a path outside the package directory does not survive `cargo package`);
  `package-check` fails if a copy differs. `repository`, `homepage` and `documentation` are left out until the public
  repository exists. `fvctl` depends on `ferrovisor` with `path` and `version`, without default features (it does not
  need the tool). Every other package has `publish = false`; `cargo xtask layering` fails for a publishable package
  other than `ferrovisor` and `fvctl`. `cargo xtask package-check` runs `cargo package --list --offline --allow-dirty`
  for both, fails for a listed file outside `include`, a missing README or licence, or a manifest field crates.io
  wants, and (if cargo cannot list a package, for example `fvctl` while `ferrovisor` is not on crates.io) prints
  cargo's message and checks the files the `include` patterns select instead. It runs in the `checks` job of CI.
**Consequences:** `ferrovisor config check` is the supported way to validate `fv.cfg` before a boot on a machine without
a console. A change of `args.rs` or `config.rs` that the table does not follow fails `cargo test -p fv-boot`. The
tests repository's crates `guest-init` and `db-init` need `publish = false` for the layering check to pass there.

## ADR-059: The public repository is an export of this one (`release-export`, 2026-11-17)
**Context:** This repository is developed on a private server with its full history, which contains details that must
not be published. The public repository must not receive that history.
**Decision:** The public repository is an export. A checkout of it receives the tracked files of one commit of this
repository, without history, and gets one commit per export. `cargo xtask release-export <public checkout>` does it:
- *Checks, each with its own error message:* the source has no uncommitted changes and no untracked files that are not
  ignored; `HEAD` is on `main` (`--allow-branch` names another branch, for tests) and is the branch head; the public
  checkout exists, is the top of a git work tree, is not this repository or inside it, has no uncommitted or untracked
  files, and has `user.name` and `user.email` in its own local configuration (the identity of export commits is chosen
  there on purpose and never taken from the global configuration); `CHANGELOG.md` has a section for the version; no
  file `REVISION` is tracked in the source.
- *Deny check:* it runs the script and list given with `--denycheck` and `--denylist` on the tracked file list and
  stops on a hit. Without them the command refuses to run, unless `--no-denycheck` is given (tests; it prints a
  warning). The list itself stays outside this repository.
- *Export:* every tracked file of the public checkout is removed, then `git archive HEAD` is extracted into it (files
  that are gone from the source are gone from the public tree; `.git` is not touched). Then it writes `REVISION`
  with the short commit id of the source. `hv/build.rs` and `xtask` read it as the revision of the boot banner when
  there is no git directory. `REVISION` is in `.gitignore` here, so it is never tracked in this repository, and is
  added with `git add -f` in the public one.
- *Left out:* the workflows of the development server (`.forgejo/`). The public tree has its own in `.github/workflows`, which that server ignores.
- *Commit:* `git add -A`, then a commit whose message is `Ferrovisor X.Y.Z`, the text of the section of `CHANGELOG.md`
  and a last line `Source-Revision: <short commit id>`. If nothing changed there is no commit. The command never
  pushes; the user does, after looking at the commit.
- `--dry-run` runs all checks, prints the files that would be added, changed and removed and the message, and changes
  nothing.
- `CHANGELOG.md` is the public change record: `## [X.Y.Z] - YYYY-MM-DD` sections, newest first, optionally
  `## [Unreleased]`. Without `--version` the first versioned section is exported.
- Contributions from outside: bug reports and ideas as issues, no code (decided 2026-12-29, `CONTRIBUTING.md`). Ferrovisor may also be offered under a
  commercial licence, which needs the rights to all of the code; outside code would first need an agreement with its author.
**Consequences:** The public history only has export commits; a public version is matched with this history through
`Source-Revision`. The code is `xtask/src/export.rs`; its unit tests run it against temporary repositories.

## ADR-060: A connection belongs to one VM; `egress: "allow"` is the internet (2026-12-28)
**Context:** the management VM's packet filter accepted every packet of an established connection, whoever owned the worker's address by then. The
kernel's connection table outlives a VM, and addresses and public ports are reused at once: what a client still sent to a destroyed fork was
translated and delivered to the next VM on that address, and replies to an outbound flow of the old VM arrived there too. Separately, `egress: "allow"`
(ADR-050) meant everything the management VM can reach, so a worker that needed the internet was in the operator's LAN as well.
**Decision** (amends ADR-033 and ADR-050)
- *Owner mark:* the rules that accept a worker's **new** connections (egress and published ports) set the conntrack mark to the VM's id. Established and
  related packets pass only if the set `live` (`ipv4_addr . mark`) has the worker's address together with the mark of the connection. A worker enters
  `live` in the same nft transaction as its egress rule and leaves it first when it is removed. VM ids are not reused before the host resets, and a
  restart of the management VM starts with an empty connection table.
- *Why not delete the entries instead:* the next VM on the address could then send into the middle of a connection of its predecessor; the kernel picks such
  a flow up as new, with the same source port, and the peer still has the connection. With the mark the old entry stays and blocks it.
- *A peer that still talks to a VM that is gone* gets a TCP reset, so clients do not wait for a timeout.
- *`allow` is the internet:* it excludes `access::NOT_INTERNET` (this network, private, CGNAT, loopback, link-local, benchmark, multicast, reserved).
  A worker that needs a private address, such as a DNS server in the LAN, names it in a list; `["0.0.0.0/0"]` is everything.
- The management kernel gets `CONFIG_NF_CONNTRACK_MARK`.
**Consequences:** address and public port reuse stays lowest-first. A client that opens a *new* connection to a public port after its VM is gone
can reach the next VM published there if that VM's `allow` list has the client: services need their own authentication. A LAN with public addresses is not
excluded by `allow`. Tests: `hostile_net_stale`, `mgmt_egress_internet` (tests repository), host tests in `fvctl_daemon::access`.

## ADR-061: Sandboxes: run commands in a guest through the API, `fvctl sandbox`, MCP server (2026-12-28)
**Status:** accepted 2026-12-28. Implemented.
**Context:** the first public release shows one use case end to end: an AI agent runs untrusted code in a VM of its own. Templates, forks, time to
live, default-deny egress and container images as guests exist. Missing is a way to run a command in a guest and get its output, exit status and files.
**Decision**
- *Transport: TCP from the management VM to the guest.* The guest agent listens on port 1023 of the worker network; the daemon opens one connection
  per operation. Only the management VM can reach the port: the switch is a star, and `publish` refuses guest port 1023. The agent accepts the peer
  10.200.0.1 only. A sandbox without network access is a VM with a NIC and egress deny. The protocol does not depend on TCP, so vsock can replace
  it later. Not chosen now: *vsock* (a new device model in the hypervisor, with its snapshot state, before the first command runs), *ssh* (keys per
  fork, a server in every image), *the console* (one shared byte stream, no exit status).
- *Protocol: crate `fv-exec`* (layer 0, `no_std`, used by the agent and the daemon). Frames: type (1 byte), length (4 bytes, at most 64 KiB), payload.
  The agent greets with protocol version and VM id. Daemon to agent: `Exec` (argv, environment, directory, timeout), `Put`, `Get`,
  `Data` (standard input or a file), `DataEnd`. Agent to daemon: `Stdout`, `Stderr`, `Data`, `Exit` (code or signal, timed out), `Done` (a file), `Error`. No shell is involved. The decoder is strict and gets a fuzz target.
- *What the guest sends is hostile.* The code under test is root in its VM and can replace the agent. It can lie about its own results and nothing
  else: the daemon caps sizes and times itself, never uses guest text in a path, a rule or a command, and logs only VM id, status and duration
  (command lines and output may hold secrets).
- *The right VM.* The daemon looks up the address, connects without the API lock, then takes the lock and checks that the VM is still in its table before
  it sends the first byte. VM ids are not reused, so the address belonged to that VM during the connect. The connection is registered with the VM;
  destroying the VM closes its connections before the address is free. That alone is not enough: the kernel repeats unacknowledged data after the close.
  The daemon's connections to port 1023 therefore carry the owner mark of ADR-060 as well (map `owner`, chain `output`): what is left of
  an old one is dropped.
- *Guest program: `guest/fv-guest-agent`*, one static binary that is `/init` of a sandbox image: mounts, reaps processes, does what `fv-agent` does after a fork,
  and serves the protocol. `cargo xtask oci-image --agent` puts it into the image with the image's environment and directory instead of starting
  Entrypoint and Cmd. It binds the port before `FV_READY`, so a fork is reachable when it reports ready. Commands run as root in their own process group;
  a timeout or a closed connection kills the group. A process that a finished command left in the background goes on (a server for the next command),
  until the VM is destroyed. PID 1 only reaps; the server is its child and is not started again when the code under test kills it.
- *API (additions, the API version stays 1):*
  - `POST /vms/<id>/exec` `{"argv":[...],"env":{},"cwd":"","stdin_b64":"","timeout_s":60}`. The reply has `exit_code` or `signal`, `timed_out`,
    `stdout_b64`, `stderr_b64` and a `truncated` flag for each (1 MiB each). `timeout_s` is 1 to 3600.
  - `?stream=1`: one JSON object per line as output arrives, the last one with the exit status. A stream without that line is a failure.
    Failures of the sandbox: 422 (cannot start, bad request to the agent), 409 (VM gone or not a sandbox), 502 and 504 (the agent broke the protocol, or time).
  - `&destroy=1`: the server destroys the VM when the command has ended or the client is gone.
  - `PUT` and `GET /vms/<id>/files?path=/abs/path[&mode=octal]`: one regular file, raw body, at most 64 MiB. A `GET` is sent in chunks; one without
    the end mark is incomplete. Directories go through `tar` in the sandbox.
- *Own limits:* an exec does not use one of the 16 API connections: after authentication it moves to a pool of 64, at most 8 per VM. Requests that wait
  for `ready` or a snapshot move there too, so waiting clients no longer block the operator. No operation holds the API lock while it waits.
- *`fvctl sandbox run TEMPLATE [--egress ...] [--timeout S] -- COMMAND`:* forks the template with a NIC, waits for ready, streams the
  output and exits with the command's status (124 when the time was over, 125 for failures of its own). The server destroys the fork (`destroy=1`), so this
  also works for a client that was killed; a time to live covers the moment before the command starts.
- *`fvctl mcp`: an MCP server on standard input and output* with the tools `sandbox_create`, `sandbox_exec`, `sandbox_write_file`, `sandbox_read_file`,
  `sandbox_destroy`. Template, egress, number of sandboxes and time to live are command-line options set by the person who starts it; no tool can
  change them. It touches only sandboxes it made (found by id and a random name, because ids start over when
  the machine resets), destroys them when its input ends, and never shows the API token. It speaks revision 2026-07-28 (no handshake) and those with
  `initialize` from 2024-11-05 to 2025-11-25. It adds no dependency beyond `serde_json`.
**Consequences**
- Isolation is that of the hypervisor (`docs/08-isolation.md`); the project calls it experimental. The management VM's TCP stack now reads replies from
  workers on connections it opened; so far it only forwarded their traffic.
- Every API client is an administrator: whoever runs `fvctl mcp` holds a token that can do everything. Command lines, files and the token cross the network
  unencrypted until the API has TLS: use loopback or an ssh tunnel.
- Not part of this: terminals and interactive input, users other than root, egress by domain name, more than one vCPU per sandbox, CPU accounting.
**Steps**, each with its tests:
1. Done: `fv-exec` with host tests and a fuzz target; `guest/fv-guest-agent` with tests over a socket; `oci-image --agent`.
2. Done: daemon: exec, files, the pool, closing at destroy. Scenario `sandbox_exec`: output, exit status, signal, timeout, large output, files, client gone.
3. Done: scenario `hostile_exec`: an agent that sends bad frames, endless output, nothing, or a foreign VM id; destroy during an exec, and the next VM on the address
   receives nothing of it. The API answers and the heartbeat goes on throughout.
4. Done: `fvctl sandbox run` and `fvctl mcp`, tested against the real server and agent and in the scenario `sandbox_cli`; guide `docs/12-sandbox.md`.
5. Done: measured on a desktop PC (Intel, 6 cores), through the API in the management VM, busybox image, 100 rounds, median / 99th percentile: fork to
   ready 4.7 / 6.3 ms, fork to the first output of a command 7.6 / 9.3 ms, a further command 2.6 / 3.1 ms, destroy 17.5 / 42 ms.

## ADR-062: The connection table of the management VM is no shared bottleneck (2026-12-29)
**Context:** the packet filter tracks connections in one table for all VMs. Linux gives a machine of 512 MiB 4,096 entries, and a closed connection keeps its
entry for two minutes. When the table is full, new connections are dropped, also those to the API. A soak test got there with 500 sandboxes in 13 seconds
(measured: 3,870 of 4,096 entries when the API no longer accepted connections); a VM with network access could get there on purpose.
**Decision**
- *The API is not tracked:* connections to its port on the uplink, and everything on loopback, bypass the table (`notrack`). Their rules need no state.
- *Room:* 65,536 entries (about 20 MiB when full). Closed connections are kept for 30 s, silent ones for three hours instead of five days, which is longer
  than the keepalive of TCP: what remains of a VM that is gone goes away.
- *Limits per VM and direction* (opened by it, to its published ports): 2,048 connections at a time and 200 new ones per second after a burst of 1,000; more
  are dropped, and TCP tries again. The first limit alone is not enough: it does not count closed connections, and its cost grows with their number. The
  management kernel gets `CONFIG_NFT_CONNLIMIT` and `CONFIG_NFT_LIMIT`.
- *A packet that opens a TCP connection belongs to the VM that has the address now* (rules of ADR-060 and ADR-061). They relied on `ct state new`. When a source
  port came again while the table still had the closed connection of an earlier VM on the same address, the new connection counted as part of the old one
  and was dropped: one command in about 100,000 failed after 5 s with "no agent answers" (found by the soak test after 53,000 sandboxes).
**Consequences:** one VM can hold about 9,000 entries per direction, so several hostile VMs together can still fill the table; commands in sandboxes, egress
and published ports then fail, the API goes on and can destroy them. A connection that was silent for more than three hours is dropped. Tests:
`hw_net_flood`, `hw_soak_sandbox`, host tests in `fvctl_daemon::access`.

## ADR-063: The programs in the image are built from pinned sources (2026-12-30)
**Context:** `busybox`, `nft` and ten shared libraries of the management VM were copied from the build machine. What an image contained depended on that
machine, and a published image needs the matching source code of its GPL and LGPL parts.
**Decision**
- `guest/thirdparty.toml` names version, address, checksum and licence of busybox, nftables, libnftnl and libmnl; `xtask/src/thirdparty.rs` downloads,
  verifies and builds them, static against musl, with the headers of the pinned kernel. Guests made by `guest-image` and `oci-image` get the same busybox.
- `nft` is built without its interactive mode, JSON, xtables and GMP (it has a small replacement for GMP). Nothing in the image is a shared library any more.
- The programs contain no build time and no path of the build machine; a second build gives the same bytes with the same compiler.
- musl itself is the build machine's `musl-tools` (MIT licence).
**Consequences:** `busybox-static` and `nftables` are not needed any more to build. The first build downloads four more archives (5 MB) from busybox.net and
netfilter.org. A security problem in one of the programs is ours to notice: bump the version in `thirdparty.toml`.

## ADR-064: Files to try a release without building it (2026-12-30)
**Context:** until 0.1.0 everybody had to build two kernels before the first look.
**Decision**
- `cargo xtask release-bundle` makes three files and their checksums: an archive (image, `ferrovisor` and `fvctl` static against musl, the guest image of the
  first template, `fv.cfg`, licence texts), the same image as a USB stick, and the sources: Linux, busybox, nftables and its two libraries unchanged, and this
  repository, which has the configurations and the program that builds everything.
- `ferrovisor try` is the only step after unpacking, in QEMU (API on 127.0.0.1 only) or with `--addr` for a machine started from the stick. It does not
  download anything: that would need TLS in the crate, and hides where the files come from.
- The stick's `fv.cfg` is `ferrovisor config new --open`: the API is open without a token to private addresses, so that the stick works without editing. The file, the
  guide and a bar on the machine's screen say so.
- The stick has a master boot record and an ordinary FAT32 partition. Firmware starts removable media from that as well, and Windows gives it a drive letter,
  so `fv.cfg` can be edited everywhere; an EFI system partition gets none (tried with the first image). Images for disks (`cargo xtask qemu --image`) keep GPT.
**Consequences:** a security problem in Linux, busybox or nftables needs a new release, not only a new commit. The files are not signed yet; `SHA256SUMS` protects
against a broken download, not against somebody who can change the release page. Secure Boot has to be off as before.
