# Scaling review: locks, atomics and shared state on hot paths (2026-11-10)

Status: findings from code reading during the B4 work (branch `b4-bounded-vm-memory`). Nothing here is measured:
contention numbers are still missing (see "Measurement" below). To be tackled in a later step.

## Summary

The hypervisor has several global locks on paths that every CPU hits frequently: the heap allocator, the frame
allocator/EPT lock `MM`, the vswitch, the software-watchdog CPU list and the logger. Per VM, a single device lock
`vm.dev` serializes all device emulation of all vCPUs; this will matter as soon as B14 spreads a VM's vCPUs over
several pCPUs. Per-CPU structures (run queues) are fine.

## 1. Global state on hot or frequent paths (limits scaling with pCPU count)

| # | What | Where | Hit by | Problem | Fix direction |
|---|---|---|---|---|---|
| G1 | Heap allocator: one `TalcLock<spin::Mutex>` | `hv/src/mm/mem.rs` (`ALLOC`), wrapper `hv/src/mm/account.rs` | every allocation on every CPU; still on per-exit/per-frame paths: virtio-net per-frame `Vec`, vswitch copies, virtio-console `take_output`, `wdt::tick`, log formatting | all CPUs serialize on one spinlock; since B4 also one atomic `fetch_add` per alloc/free on the account (account 0 = shared cache line) | remove hot-path allocations (CLAUDE.md rule, next B4 follow-up); later per-CPU allocation caches |
| G2 | `MM` (frame allocator + EPT updates) | `hv/src/mm/mem.rs`, `CowMem::make_private` (`hv/src/mm/guestmem.rs`), `Vm::mem_usage`, `Vm::destroy` | every CoW fault of every fork (+ `CowMem::lock` + an `INVEPT`), `VM_STATUS`, destroy | the main serialization point for many write-heavy forks on many CPUs | per-CPU frame caches or per-VM pre-reserved frame batches for CoW; take EPT walks for statistics off the global lock |
| G3 | `SWITCH` (vswitch) | `hv/src/services/vsw.rs` | every frame of every VM; per-destination copies are made while the lock is held | all worker <-> management traffic is serialized | per-port queues with own locks, lock-free route/MAC lookup; copy outside the lock (together with the network data-path work, report section 4) |
| G4 | `wdt::tick` clones the global CPU list | `hv/src/arch/wdt.rs`, called from `sched::run` on every scheduler pass | every pCPU, every pass | global `CPUS` lock + heap allocation per pass (report B25) | iterate under the lock without cloning, or a fixed array; trivial |
| G5 | Logger sinks behind one spinlock | `crates/fv-log/src/lib.rs` (`Logger::log`) | every log line; serial output is slow under the lock | all CPUs serialize on logging; guest-triggered lines are rate-limited since B4, hypervisor lines are not | buffered/per-CPU staging with an asynchronous drain to slow sinks |

## 2. Per-VM state (matters for multi-vCPU VMs, i.e. after B14)

| # | What | Where | Problem | Fix direction |
|---|---|---|---|---|
| V1 | `vm.dev`: one mutex for all devices (UART, PIC, CMOS, IOAPIC, all virtio devices) | `hv/src/virt/vm/mod.rs` (`Devices`), all PIO/MMIO exit handlers | every PIO/MMIO exit of every vCPU takes it; `EptViolation` takes it twice (B25); virtio-blk notify does synchronous NVMe I/O while holding it (B10). A 4-vCPU VM has effectively one device thread | per-device locks; IOAPIC/interrupt routing separate from the virtio models; asynchronous block I/O |
| V2 | `CowMem::lock` | `hv/src/mm/guestmem.rs` | taken on every `frame_of`, i.e. every hypervisor access to fork RAM (device models, hypercalls, instruction fetch) | per VM only; becomes relevant with multi-vCPU forks; could become a read-mostly/seqlock lookup |
| V3 | small per-VM locks: `notes`, `stats` (only at finish), `staged`, `log_limit` (spinlock, only for log lines) | `hv/src/virt/vm/mod.rs` | rare or cold paths | none needed now |

## 3. Fine as is

- `PerCpu::runq`: per pCPU; only cross-CPU enqueue/kick touches another CPU's lock.
- `POOL` (guest RAM pool): VM create/destroy and the idle-time scrubber, not per exit.
- `VMS` table: hypercalls only (`vmm::find` is a linear scan, report B25; a correctness/latency item, not contention).
- Global atomics `hypercall::CALLS`, `fv_log::LINES`, the VPID counter: cache-line bouncing only, no locks; relevant
  only at very high hypercall/log rates.
- `passthrough::ROUTES.try_lock()`: does not block, but drops interrupts (report B22: correctness bug, not scaling).

## 4. Related design limits (not locks)

- No vCPU migration and no load balancing (`sched.rs`: "no migration in Phase 1, so a VMCS is only ever touched by
  one CPU"). Migration needs a VMCLEAR/VMPTRLD handoff, host-state rewrite, VPID/EPT invalidation and VMLAUNCH on the
  new CPU: about 1-3 us of instructions plus cache/TLB warm-up on bare metal. Mostly an engineering/correctness cost.
- B14: API-created VMs get a one-element CPU slice, so all vCPUs of a worker share one pCPU; placement is
  `id % (ncpus - 1)` and ignores load. Agreed as the next step for our goals: distinct, least-loaded pCPUs at start,
  no migration.

## 5. Suggested order

1. G4 `wdt::tick` (trivial).
2. G1: remove hot-path heap allocations (virtio-net, vswitch, virtio-console, log formatting).
3. V1: per-device locks, together with B14 (multi-vCPU VMs on distinct pCPUs).
4. G2: CoW frame batching to take `MM` off the fork-fault path.
5. G3: vswitch redesign, together with the network data-path work (report section 4).
6. G5: logger staging, if measurements show it matters.

## 6. Measurement (do this first)

- Add lock-hold time and contention counters (spin iterations, acquisitions) for `ALLOC`, `MM`, `SWITCH`, `CPUS`, the
  logger and `vm.dev` to `HV_STATS` (debug/scenario builds at least).
- Run `fork_100`, `many_vms` and a networked multi-worker scenario with several pCPUs in QEMU, then on the lab box,
  and rank the locks by measured contention before redesigning anything.
- Record the results and the chosen fixes; a design change (e.g. per-device locks) gets an ADR.
