# Fork with NIC / block devices — design notes (not decided, to revisit)

**Update 2026-11-15:** the NIC part is decided and implemented, differently from the ideas below: the device state is
copied at the fork and the fork gets its own switch port (ADR-047); the guest agent applies the new identity (ADR-046).
The "Today" paragraph and the empty-slot attach are history. Still open: disks for forks (step 4 of the fork v2
plan).

Status when written: **ideas only**. Today (ADR-024) a fork shares the template's RAM copy-on-write and clones
only the 16550/PIC/CMOS/IOAPIC/LAPIC and the virtio **console**. `VirtioDevice::fork` returns `None`
for virtio-net and virtio-blk, so such templates cannot be snapshotted yet (Q17).

## Why devices are the hard part
- **Backend identity**: a NIC needs its own vswitch port + MAC; a disk needs its own write target.
- **Guest-cached identity**: the driver read the MAC at probe time, the guest already holds an IP,
  ARP/neighbour entries, open connections.
- **In-flight requests**: descriptors may be mid-flight at snapshot time; ring state lives in guest
  RAM (so it is consistent only if the device is idle).

## Approach A (preferred for now): declared-but-empty slots, attached at fork time
1. The template cmdline declares extra `virtio_mmio.device=` slots; the hypervisor leaves them
   **empty** (DeviceID 0 = "no device"; the Linux virtio-mmio driver skips it at probe — *to be
   verified against 6.12 source / by test*).
2. Template boots, warms up, calls `FV_READY`. No NIC/disk state exists, nothing is in flight; the
   snapshot is as simple as today's.
3. `VM_FORK` carries an **attach spec**: e.g. `net: {policy}`, `blk: {base, overlay}`. The hypervisor
   fills the slots: new vswitch port + MAC for the NIC, new `BlockBackend` for the disk.
4. The guest agent (already told its VM id by the `FV_READY` return value) binds the slot
   (`echo virtio-mmio.N > /sys/bus/platform/drivers/virtio-mmio/bind`), waits for `eth0`, applies
   IP/route (the kernel `ip=` option only runs at boot).
Cost: the driver probe is ~100+ MMIO exits (≈ 20 ms nested) → fork-to-ready with NIC+disk estimated
at 90–100 ms nested vs 67 ms without.

## Approach B: transparent device copy
`VirtioNet::fork(new_port, new_mac)` / `VirtioBlk::fork(overlay)`; only valid when the device is
idle (avail idx == used idx on every queue; refuse the snapshot otherwise). The agent still has to
change MAC/IP; a config-change interrupt can tell it. Only needed if the **root disk is on
virtio-blk** (Approach A cannot detach the root device).

## Block devices
- Read-only shared **base** (toolchain, dataset; `SliceDisk` or FVVOL extent) + per-fork **COW
  overlay** (sector map in memory first, later a volume extent). Base is shared like RAM.
- Overlay on a volume extent when scratch data must survive a crash or be inspected afterwards.
- Writes never touch the base; flush semantics must be defined for the overlay.

## Real-use-case thinking
Typical users: CI runners, per-request sandboxes, agent workloads → one **template** (booted and
warmed once), many short-lived **forks** that each need identity, network path, scratch disk.
- Treat the template as an **image, not a running machine**: no per-instance state in it — no NIC
  identity, no writable disk contents, no secrets, no open connections.
- **Fork spec should be extensible**, not "net yes/no": `{net: policy, disk: base+overlay,
  cmdline/env, entropy seed, clock}`. The management VM owns the address plan (MAC, IP, gateway,
  egress policy); the guest agent applies a small config blob instead of deriving everything from
  the VM id (the id-derived scheme is a lab convention).
- Things that stop being true after a fork:
  - **entropy**: all forks start with identical RNG state → inject a fresh seed per fork (virtio-rng
    or the agent) — arguably more important than the network;
  - **wall clock**: step the guest clock after resume;
  - **connections / tokens**: must not exist in the template.
- **Security boundary**: a fork can read the whole template memory → no secrets baked in; per-tenant
  data arrives after the fork. The attach step is where egress policy and rate limits are enforced.
- **Cost model**: memory sharing is almost free (0.4 % copied in the P1.10 measurement); the real
  cost is the driver rebind. For the last milliseconds: pre-attach a fixed device set and recycle
  forks from a pool.

## If we implement Approach A (rough plan, 1–2 h + scenario)
1. "Declared but absent" slot state in `Devices::virtio` (DeviceID-0 transport that can be swapped).
2. Attach spec in `VM_FORK` and `fvctl vm fork --net --blk base`.
3. COW overlay `BlockBackend` with unit tests.
4. `guest-init` agent: bind slot, configure IP from the config blob.
5. Scenario `fork_net_blk`: three forks each get a NIC and a disk, ping the management VM, write to
   their own overlay; base image unchanged.
Main unknown: whether Linux 6.12 leaves an empty slot rebindable without a kernel patch.

## Related open items
Q17 (fork identity and block devices, see ADR-024).
