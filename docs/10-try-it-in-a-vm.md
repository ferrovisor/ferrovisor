# Try Ferrovisor in a virtual machine

Ferrovisor is a type-1 hypervisor: it needs the machine. For an evaluation you can run it inside a virtual machine
that has nested virtualization. This page covers QEMU/KVM (one command) and Proxmox VE (checked). Everything else
that offers the three things in "Requirements" should work the same way; nobody has tried it.

## Requirements

- An **Intel** host CPU with VT-x. AMD hosts cannot run Ferrovisor, also not nested.
- **Nested virtualization**: the VM must see VT-x with EPT, VPID and "unrestricted guest" (`ferrovisor check` on a
  Linux system inside the VM reports it; the hypervisor's own error says "is nested EPT exposed by the outer
  hypervisor?"). On a Linux/KVM host: `cat /sys/module/kvm_intel/parameters/nested` must print `Y` or `1`.
- A **vIOMMU (Intel VT-d, a DMAR table)**. The management VM gets the network card passed through, and the hypervisor
  does that only with VT-d. Without it (`vtd=off`, or no DMAR table) the machine runs without a network card and so
  without the management API.
- The network card must be an **Intel e1000e** (igb, igc and r8169 also work). The management VM's kernel has no
  virtio-pci, so a virtio-net card cannot be its uplink. The card may sit behind a PCI bridge, as it does in Proxmox.
- UEFI firmware (OVMF) with **Secure Boot off** (the image is not signed), at least 4 GiB of RAM and 4 vCPUs
  (the hypervisor wants 512 MiB for the management VM and a guest page pool of at least 512 MiB).

## QEMU/KVM: `cargo xtask qemu`

On a Linux host with `qemu-system-x86`, `ovmf` and KVM access (group `kvm`), from a checkout of this repository:

```sh
cargo xtask qemu            # builds the production image, boots it, hypervisor log on this terminal
```

The command checks the host first and says what is missing (KVM, nested virtualization, OVMF, a free port). It starts QEMU
with the machine the test suite uses: `q35` with KVM, `-cpu host`, `intel-iommu` (interrupt remapping), OVMF, an e1000e
on QEMU's user network, and the management API forwarded to `127.0.0.1:8080` **only** (not to your LAN). After the log shows
`FV-NIC: ... passing ... to the management VM`, `FV-MGMT-API: uplink allow-list 10.0.2.2/32` and finally `FV-MGMT-READY`
(about 20 to 60 seconds; nested virtualization is slow), from a second terminal:

```sh
cargo run -p fvctl -- version       # or an installed `fvctl`; its default address is 127.0.0.1:8080
cargo run -p fvctl -- vm list       # []
```

Quit with Ctrl-C. Options:

| Option | Meaning |
|---|---|
| `--no-build` | use `target/prod/hv.efi` as it is |
| `--smp N`, `--mem SIZE` | vCPUs (default 4) and RAM of the QEMU machine (default 4G) |
| `--port P` | host port of the API (then `fvctl --addr 127.0.0.1:P`) |
| `--publish-ports FIRST-LAST` | host ports (default `20000-20015`, on 127.0.0.1 only) that QEMU forwards to the same ports of the management VM, where guest ports published with `fvctl vm create --publish` appear; `0` for none. The management VM hands out public ports from 20000, so the first published port is `127.0.0.1:20000`. Use `--allow 10.0.2.2/32` there: that is the address QEMU's network shows to the management VM |
| `--args k=v` | a hypervisor boot argument, repeatable ([06-boot-arguments.md](06-boot-arguments.md)); replaces the default with the same key. Defaults: `boot_wait=0`, `mgmt_admin=10.0.2.2/32` (QEMU's user network shows your host as 10.0.2.2) |
| `--print` | build everything, print the QEMU command line, start nothing (for scripts or other tools) |
| `--image FILE` | write a disk image instead (below) |

There is no token by default: only your machine can reach the forwarded port. To add one, make it with `ferrovisor token`,
pass `--args mgmt_token=<hash>` and give the plain token to `fvctl` in `FVCTL_TOKEN`.

## Proxmox VE

The image goes in as a small disk. Build it on a Linux machine with `gdisk`, `dosfstools` and `mtools` installed
(no root needed) and put your network in `mgmt_admin` (the API is closed without it), for example:

```sh
cargo xtask qemu --image esp.img --args mgmt_admin=192.0.2.0/24
```

`esp.img` is a 64 MiB GPT disk with one EFI system partition that holds `EFI/BOOT/BOOTX64.EFI` and `fv.cfg`. Outside a
trusted network, also set `mgmt_token=` (see above): the API can create and destroy virtual machines.

On the Proxmox node (VM id 9100 is an example; adjust storage and bridge):

```sh
qm create 9100 --name ferrovisor --ostype l26 --machine q35,viommu=intel --bios ovmf --cpu host \
   --cores 4 --memory 4096 --balloon 0 --net0 e1000e,bridge=vmbr0 --serial0 socket --vga std \
   --efidisk0 local-lvm:1,efitype=4m,pre-enrolled-keys=0
scp esp.img root@<node>:/var/tmp/
qm importdisk 9100 /var/tmp/esp.img local-lvm
qm set 9100 --sata0 local-lvm:vm-9100-disk-1 --boot order=sata0       # the name `qm config 9100` shows as unused
qm start 9100
```

- `pre-enrolled-keys=0` is Secure Boot off. In the GUI: EFI disk, "Pre-Enroll keys" unchecked.
- `viommu=intel` is "Hardware > Machine > vIOMMU: Intel" in the GUI. Check with `qm showcmd 9100 --pretty` that the command has
  an `intel-iommu` device with interrupt remapping and `kernel-irqchip=split`.
- The node needs nested virtualization too (`/sys/module/kvm_intel/parameters/nested`).
- The log is on the VM's serial port (`qm terminal 9100`, leave with Ctrl-O); to see it on the VM's console too, add
  `--args display=fb` when you build the image. The management VM gets its address by DHCP on the bridge; look for the
  `FV-MGMT-DHCP` line. Then `fvctl --addr <address>:8080 vm list` (with `FVCTL_TOKEN` if you set `mgmt_token=`).

Checked on Proxmox VE 9.2 (pve-manager 9.2.21, kernel 7.0.14-25-pve) with the `qm create` command above: the image boots as a GPT disk, as an MBR disk and as a bare FAT32 disk; the management VM's e1000e sits
behind a PCI bridge, gets a DHCP lease on two different networks, and the API answers.

Next: run a guest and ssh into it, [11-first-guest.md](11-first-guest.md).

## If something does not work

- `FV-NIC:` lines say why the card was or was not passed through; `vtd=off` and "no DMAR table" mean the vIOMMU is missing.
- `FV-VTD-FAULT` warnings after `passing ... to the management VM` mean the IOMMU blocks the card's DMA or interrupts.
- No `FV-MGMT-DHCP`/`FV-MGMT-NET-OK`: the card has no link or no DHCP server answers; `FV-MGMT-NET-FAIL` names the failure.
- The first boot with nested virtualization is slow; the management VM has 300 s (`mgmt_boot_timeout=`) to start its daemon.
- `vtd: init failed: Unsupported("4-level second-level tables")`: the virtual IOMMU only offers 39-bit addressing (QEMU's default `aw-bits=39`, seen with QEMU 6.2). `cargo xtask qemu` sets `aw-bits=48`; with your own QEMU command add `aw-bits=48` to `-device intel-iommu`.
- Other virtualizers (VMware, Hyper-V, VirtualBox): the same three requirements apply; untested here.
