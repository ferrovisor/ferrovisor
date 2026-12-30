# CPU state isolation contract

Several vCPUs of different VMs share one pCPU. Every piece of CPU state a guest can read or write
without a VM exit must therefore be either switched by the VMCS on entry/exit, switched by the
hypervisor once per scheduling slice (`CpuState`, `hv/src/arch/xstate.rs`), or made unreachable.
Otherwise one VM reads what the previous one left there, or changes it. Review findings B2 (vector
state), B3 (CR2) and B15 (debug registers) were three rows missing from this table (I1, ADR-028).

**Rule:** when the hypervisor exposes new CPU state to guests (a CPUID bit, a CR4 bit, an MSR in
the pass-through bitmap, a new XSAVE component), the same change adds a row here and a test that
fails if the state leaks: preferably a check in `hostile_cpu_state` (the writer fills the state
with a pattern, the readers on the same pCPU check their own values), or a new `hostile_*`
scenario (in the tests repository).

"Slice" means `CpuState::load` right before the first VM entry of a scheduling slice and
`CpuState::save` after its last exit (`Vcpu::run_slice`). The hypervisor itself does not use vector
registers (soft-float target), does not page-fault and never arms debug registers, so switching
per slice instead of per exit is enough.

| State | How it is isolated | Test |
|---|---|---|
| GPRs (RAX-R15) | `GuestRegs`, saved/loaded by the entry/exit stub (`hv/src/virt/vmx.rs`); after the exit the stub zeroes RDX and R8-R11, the only guest values it would otherwise leave in registers | every scenario (any mismatch breaks guests); clearing: code review |
| RIP, RSP, RFLAGS, segments, GDTR/IDTR, LDTR, TR, activity/interruptibility state | VMCS guest-state area | `vmx_hello`, `many_vms`, `fork_many` |
| CR0/CR4 read shadows (what the guest reads back) | snapshot fields: a fork reads what the template wrote (T8) | `fork_identity` (fields present in the snapshot) |
| Random-number state of a fork (kernel generator, vDSO `getrandom` state) | the template's state is shared memory: the guest agent reseeds from the fork's own blob (fresh RDSEED/RDRAND words per VM, ADR-046) | `fork_identity` (different kernel bytes and vDSO bytes in two forks), host tests `fv-agent`, `fv_arch::rand` |
| Configuration blob (`FV_CONFIG_READ`) | per VM, written only by the hypervisor into the caller's own buffer; client data is length- and character-checked at the API and at the hypercall | host tests `Config`, fuzz `hypercall`, `fork_identity` (refusals) |
| Network identity of a fork (MAC, IPv4) | the fork's switch port is bound to its own MAC and address at `VM_FORK`; until the agent applies them the guest still sends with the template's, and the switch drops those frames (source MAC and L3 binding). The template's port is closed at the freeze, so its address cannot be used by a fork behind its back. Duplicate or malformed addresses are refused (ADR-047) | `fork_net` (pre-agent ping with the template's address is dropped, spoofed counter), `hostile_fork_spec` (refusals, ports back at baseline), `hostile_net_spoof` |
| CR0.CD/NW (cache control) | host-owned: a guest write is kept in the read shadow, the real CR0 keeps caching on (N6, ADR-036) | `hostile_cr0_cd`, host test `cr0::*` |
| Machine checks, NMIs | #MC in guest mode exits and stops the host (uncorrected error, broadcast to every CPU; ADR-036 as amended); real CR4.MCE stays set; host NMIs are counted, not fatal (B13, ADR-036) | `hostile_nmi`, `crash_mce` |
| CR0, CR3, CR4 | VMCS. CR4: the guest owns only the bits of its CPU model (`fv_vmx::cr4::GUEST_OWNED`); setting any other bit (VMXE, SMXE, LA57, PKE, CET, PKS, UINTR, KL, ...) raises #GP(0) | `hostile_cpu_model`, host test `cr4::*`, `linux_boot` |
| CR2 | `CpuState.cr2`, every slice (B3) | `hostile_cpu_state` (CR2) |
| DR0-DR3, DR6 | `CpuState.dr`, lazily: `save` reads them and resets the CPU if they are not at their reset values, `load` writes them only if the guest's are not (B15) | `hostile_cpu_state` (DR0-3, DR6) |
| DR7, IA32_DEBUGCTL | VMCS: "load debug controls" (entry) and "save debug controls" (exit) are requested explicitly; the TRUE capability MSRs may report them as optional. Guest DEBUGCTL writes are ignored, so LBR/BTF stay off | `hostile_cpu_state` (DR7); host test `debug_controls_survive_true_msrs` |
| x87, SSE (XMM, MXCSR), AVX (YMM upper), AVX-512 (opmask, ZMM), AMX tiles | XSAVE/XRSTOR with **every host-supported user component** (`full_mask()`), not just the guest's XCR0: components missing from the guest's image go to their init state (B2) | `cpu_state` (XMM), `hostile_cpu_state` (YMM, ZMM16/k1 when the host has AVX-512) |
| PKRU | unreachable: PKU hidden in CPUID, CR4.PKE host-owned, XCR0 bit 9 refused. Still in the XSAVE image (component 9) as defense in depth | `hostile_cpu_model` (CR4.PKE), `hostile_cpu_state` (PKRU, when the host has PKU) |
| MPX BNDREGS/BNDCSR | same XSAVE image (components 3, 4); IA32_BNDCFGS is intercepted | `hostile_xsetbv` (XCR0 rules); state: XSAVE full mask |
| XCR0 | `CpuState.xcr0`, set by `load`; guest `XSETBV` exits and is validated by `fv_vmx::xcr0::valid` against the guest's components (x87/SSE/AVX[/AVX-512], no MPX/PKRU/AMX) and every rule the CPU checks (B1) | `hostile_xsetbv`, `hostile_cpu_model`, host tests `xcr0::*`, `cpu_state` |
| IA32_XSS, supervisor XSAVE state (CET, PT, ...) | unreachable: "enable XSAVES" is off, CPUID.0DH.1 hides XSAVES, IA32_XSS is intercepted | `hostile_msr_sweep` (intercepted MSRs fault in the guest) |
| EFER, PAT | VMCS load/save controls | `vmx_hello`, `linux_boot` |
| SYSENTER_CS/ESP/EIP, FS.base, GS.base | VMCS guest-state area (pass-through in the MSR bitmap) | `linux_boot` |
| STAR, LSTAR, CSTAR, SFMASK, KERNEL_GS_BASE, TSC_AUX | `CpuState.msrs` (`SWITCHED_MSRS`), every slice | `cpu_state` |
| IA32_SPEC_CTRL | guest value in `Vcpu.spec_ctrl`, written around entry/exit by `mitigations::on_entry/on_exit`; PRED_CMD/FLUSH_CMD are commands | `mitigations_report` |
| Performance counters (PMCs, fixed counters, PERF_GLOBAL_*) | MSRs intercepted, CPUID.0AH = 0, RDPMC exits and raises #GP (B16) | `hostile_cpu_model` |
| LBR/BTS/PEBS | DEBUGCTL writes ignored, MSRs intercepted | `hostile_msr_sweep` |
| CET (U_CET, S_CET, SSP MSRs) | hidden in CPUID, CR4.CET host-owned, MSRs intercepted, supervisor state unreachable (XSAVES off) | `hostile_cpu_model` (CR4.CET) |
| MONITOR/MWAIT, C-states | hidden in CPUID; MONITOR/MWAIT exit and raise #UD (B16); WAITPKG (UMWAIT/TPAUSE) hidden and not enabled in the VMCS | `hostile_cpu_model` |
| Caches (WBINVD, INVD) | both exit and are a no-op, so a guest cannot flush (or drop) the pCPU's caches; WBINVD is native in VMs with a passthrough device (non-coherent DMA) | `hostile_cpu_model`, `hostile_mmio_edge` |
| VMX instructions (VMXON ... VMXOFF, INVEPT, INVVPID, VMFUNC) | exit unconditionally; #UD (VMX is not offered) | `hostile_mmio_edge` |
| Worker network (L2/L3) | vswitch: star topology (worker → hub only), source MAC and bound IPv4 checked per port, non-IPv4/ARP filtered; mgmt `forward` chain default drop, one accept rule per worker from its bound address (ADR-033); a connection carries the id of its VM, so the next VM on a reused address gets nothing of it, and `egress: "allow"` excludes private ranges (ADR-060); per VM and direction at most 2,048 open and 200 new connections per second, and the API does not depend on the connection table (ADR-062) | `hostile_net_spoof`, `vswitch_spoof`, `mgmt_worker_nat` (egress deny), `hostile_net_stale`, `hw_net_flood`, `mgmt_egress_internet`, host tests `fv-net`, `fvctl::access` |
| Hypercalls (VMCALL) | CPL 0 only (`-EPERM` otherwise); user space uses the guest kernel's `/dev/fvhv` (0600); privileged calls only from the management VM (ADR-037) | `mgmt_creates_worker` (ring-3 probe), `hypercall_denied` |
| DMA and interrupts of the passed-through NIC | its own IOMMU domain (VM memory only); behind a PCI bridge that replaces the requester id (conventional bridge, PCIe-to-PCI bridge: Linux `pci_for_each_dma_alias` rules) the bridge's id is mapped into the same domain and the interrupt remapping entry checks that id. Functions behind the same bridge share the id and so the domain: a NIC whose requester id another domain (e.g. the hypervisor's NVMe) already owns is not passed through (`FV-NIC:` says so) | host tests `pci::tests::aliases_*`, QEMU with the NIC behind `pci-bridge` (`FV-VTD-FAULT` must stay silent) |
| Commands in a sandbox (`fv-guest-agent`, port 1023) | only the management VM reaches the port (star topology; `publish` refuses it; the agent checks the peer). The daemon treats every byte from the guest as hostile: strict decoder, size and time limits, guest text only as data. Its connections belong to one VM (ADR-060, ADR-061): the next VM on the address receives nothing of them | `sandbox_exec`, `hostile_exec`, fuzz `exec`, host tests `fvctl_daemon::sandbox` |
| Management API (fvctl, port 8080) | workers (vmnet0, 10.200.0.0/16): never — nft `input` chain rejects, the daemon itself answers 403; uplink: only `mgmt_admin=` sources (closed without the argument, ADR-031); loopback: the local CLI | `mgmt_creates_worker`, `mgmt_worker_nat`, `mgmt_api_allowlist`, `mgmt_passthrough` (closed), host tests `access::*` |
| Emulated MMIO accesses | decoded from CS:RIP in the guest's paging and code mode; the decoded access must match the EPT exit, otherwise only this VM stops; string I/O is not emulated (`VmFault::Unsupported`, only this VM stops) | `hostile_mmio_edge`, host tests `mmio::*`, fuzz `mmio_decode` |
| CPUID itself | allow-list (`fv_vmx::cpuid`, ADR-029); IA32_ARCH_CAPABILITIES filtered to vulnerability bits | `hostile_cpu_model`, host tests `cpuid::*` |
| Interrupt shadow (STI / MOV SS blocking) | VMCS interruptibility state; ended by every emulated instruction (`advance_rip`, B17) | `hostile_sti_shadow` |
| UINTR, XFD, UMWAIT_CONTROL, TSX_CTRL and every other MSR | intercepted (`setup_msr_bitmap` passes only the MSRs listed above) | `hostile_msr_sweep` |
| Sibling hyper-threads (shared L1D, fill/store buffers) | siblings parked unless `smt=on` (ADR-038); microcode gaps for the L1TF/MDS/IBPB/SSBD mitigations logged as `FV-UCODE`, `ucode=strict` refuses to run | `smp_smt_parked`, `smp_smt_on`, `ucode_floor` |
| Guest kernel address layout | not randomised: the kernels are built without `CONFIG_RANDOMIZE_BASE` (the fast boot path loads an uncompressed kernel at a fixed address), and every fork has the layout of its template anyway | none (known limitation) |
| TSC | RDTSC/RDTSCP do not exit; guest TSC = host TSC + the VMCS TSC offset (0 for cold VMs; a fork continues its template's TSC, ADR-046). A timing source, not secret state; the offset is part of the VM's vCPU state | `fork_old_template` (no stall after a freeze), `fork_identity` |
| LAPIC, IOAPIC, PIC, timers, pending interrupts | emulated per vCPU/VM (`fv_devices`), VMCS event-injection fields | `linux_smp`, `linux_boot` |
