# 09 — Speculation audit of the hypervisor binary (ADR-039)

What a guest can do to the **hypervisor's own** speculative execution, and how each path is
closed. Guest-to-guest isolation (L1TF, MDS, SSB, IBPB between VMs, SMT) is in
`docs/08-isolation.md` and ADR-038.

## Spectre v2 (branch target injection) into the hypervisor
| Measure | Where | Test |
|---|---|---|
| The hypervisor runs with `IA32_SPEC_CTRL.IBRS` (and `BHI_DIS_S` where CPUID.(7,2):EDX[4] enumerates it). With enhanced IBRS (`IBRS_ALL`) it is set once per CPU; with legacy IBRS it is rewritten after every VM exit (the write is the barrier) | `fv_arch::mitigations::plan` (`host_spec_ctrl`, `ibrs_rewrite_on_exit`), `hv::mitigations::{apply_host_spec_ctrl, on_exit}` | `mitigations_report` (host value read back after the guests; one rewrite per exit on legacy IBRS), host test `host_runs_with_ibrs` |
| Return stack buffer refilled after every exit | `stuff_rsb` | `mitigations_report` |
| No jump tables: a guest-chosen value (exit reason, MSR number, port, register offset) never indexes a table of branch targets | `.cargo/config.toml`: `llvm-args=-min-jump-table-entries=1000000` for `x86_64-unknown-uefi` | `cargo xtask spec-audit` (also in `cargo xtask test`): release image has 6 register-indirect jumps (hand-written asm, tail calls), 122 without the setting; limit 16 |
| Retpolines | **not used**: `-Ctarget-feature=+retpoline-*` is being removed from stable Rust and `-Zretpoline` needs nightly. IBRS covers the remaining indirect calls (about 300 vtable calls: `dyn` device models, `log`, `BlockBackend`) | — |

## Spectre v1 (bounds check bypass) on guest-chosen indices
`fv_arch::nospec` masks a value after its bounds check with CMP/SBB (no branch), like Linux's
`array_index_nospec`.

| Guest-chosen value | Used for | Status |
|---|---|---|
| GPA + length of every guest memory access (virtqueue descriptors and rings, hypercall buffers, boot params, MMIO decode) | segment of the VM's RAM map (binary search) and the offset in it: host pointer into one of the VM's runs | segment index and offset masked in `guestmem::host_addr` (speculative path sees segment 0, offset 0); forks' shared-page lookups go through the same function |
| virtio `QueueSel` | `queues[sel]` | masked (`nospec::get`) |
| virtio-mmio window from the faulting GPA | `virtio[n]` | masked (`exits.rs`) |
| IOAPIC `IOREGSEL` | `redir[pin]` | masked |
| LAPIC ISR/TMR/IRR register offset | `isr/tmr/irr[i]` | masked |
| LAPIC LVT, other LAPIC/PIC/PIT/CMOS/UART registers | `match` on the register: constant indices | no table index (and no jump tables) |
| MSR and CPUID leaf numbers, I/O ports, exit reasons, hypercall numbers | `match` | compare chains since jump tables are off |
| Virtqueue indices (`avail.idx`, descriptor `next`) | GPA arithmetic, reduced modulo the queue size | reach memory only through `HostGuestMem` (masked) |
| vswitch: MAC/IPv4 learned from guest frames | `BTreeMap` lookups, port index from the switch's own table | no guest-chosen array index |

## Not covered (known)
- Retpoline / LVI-style hardening of every load; `lfence` after every bounds check (masking is
  used instead, at the sites above).
- Speculative execution in UEFI firmware code after `ExitBootServices` is not reachable from
  guests and not audited.
- New guest-indexed arrays must use `fv_arch::nospec` and get a row here (CLAUDE.md, code rules).
