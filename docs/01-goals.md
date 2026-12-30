# 01 — Goals

## Vision
A small, understandable, Rust-native type-1 hypervisor that starts Linux micro-VMs in
**milliseconds**, isolates them with hardware virtualization, and is controlled by a
Linux management VM. Opinionated instead of configurable: one CPU vendor, one way to
boot, one device model, few supported host devices.

## Goals
1. **Bare-metal x86-64 hypervisor** in Rust, booted as a UEFI application.
2. **Linux guests** with console, network and disk.
3. **Fast start:** target < 50 ms from "create VM" to the guest's `/init` (cold boot),
   < 10 ms via snapshot/fork.
4. **High density** of small VMs (64–512 MiB, 1–2 vCPUs) on modest hardware.
5. **Small trusted computing base:** the hypervisor contains no TCP/IP stack, no
   filesystem, no config parser beyond a few boot arguments.
6. **Development-friendly:** every feature is testable automatically in QEMU; real
   hardware is deployed by netboot from CI.
7. **Learning & ownership:** the codebase stays readable; design decisions are
   documented (`02-decisions.md`).

## Non-goals (explicitly out of scope)
- AMD SVM, ARM, RISC-V.
- Non-Linux guests (Windows, BSD), guest firmware (BIOS/UEFI in the guest).
- Live migration, memory overcommit/swapping, nested virtualization for guests.
- GPU or generic PCI passthrough to worker VMs (only NIC passthrough to the
  management VM; SR-IOV VFs maybe later).
- Network storage on the host (Ceph, iSCSI, NFS). Persistence and HA are an
  application/orchestrator concern.
- Supporting a wide range of host hardware. Supported hardware is a short list.
- Being a Proxmox replacement for long-running pet VMs.

## Success criteria
| Phase | Criterion |
|---|---|
| Phase 1 (QEMU) | Management VM boots, owns a passed-through NIC, starts worker VMs via API; workers have console, virtio-blk on NVMe, network via the management VM; cold boot to `/init` < 100 ms in nested QEMU; all of it covered by `cargo xtask test`. |
| Phase 2 (real HW) | Same on the lab mini PC, deployed by netboot from CI; cold boot < 50 ms; 100 concurrent micro-VMs; 24 h soak test without hypervisor crash. |
| Phase 3 (outlook) | One real use case in production in the homelab (ephemeral CI runners or AI-agent sandboxes). |

## Target use cases (priority order)
1. **Ephemeral CI runners** — one fresh VM per Forgejo Actions job.
   Needs: snapshot/fork, CoW disks, egress networking, automatic cleanup.
2. **Sandboxes for AI agents / untrusted code** — Needs: vsock exec/file API,
   per-VM egress filtering, CPU/time limits, pause/resume.
3. **Serverless functions / single-binary services** — Needs: snapshot restore,
   scale-to-zero, request routing in the management VM.
4. **Kernel testing / fuzzing** — Needs: fast reset to snapshot, crash capture.
5. **Kubernetes pod isolation** (Virtual Kubelet provider) — the most integration
   work; Phase 3+.

## Guiding principles
- **One way to do things.** Every option we add doubles test effort.
- **Spec-driven:** virtio, NVMe, Intel SDM, Linux boot protocol are the references.
- **Fail closed:** a misbehaving guest kills its own VM, never the hypervisor.
- **Measure:** boot time, exit counts and latencies are logged from the start.
