# The production image on a real machine (USB stick or ESP)

The production image is one UEFI application: the hypervisor with the management VM's kernel and initramfs
embedded (`cargo xtask build --production` → `target/prod/hv.efi`, about 14 MiB). It does not install anything and
does not touch the machine's disks.

In a virtual machine (QEMU, Proxmox): [10-try-it-in-a-vm.md](10-try-it-in-a-vm.md).

## Requirements

- x86-64 Intel CPU with VT-x, EPT and unrestricted guest; VT-d (DMA remapping) for passing the NIC to the
  management VM.
- Firmware in UEFI mode (not CSM/legacy), Secure Boot **off** (the image is not signed), VT-x on, VT-d on.
- For the management API: an Ethernet controller the management VM has a driver for (e1000e, igb for I210/I211,
  igc for I225/I226, r8169 for Realtek RTL8111/8168) and DHCP on that network. The NIC is reset before it is passed
  through (FLR if it has one, else a secondary bus reset of its sole-device bridge); a NIC that cannot be reset
  safely is not passed through (`FV-NIC:` lines say why) and the machine runs without network. A NIC behind a PCI
  bridge (older boards, or an emulated NIC in a virtual machine) is handled: its DMA and interrupts reach the IOMMU
  under the bridge's requester id, which is mapped into the NIC's domain (`passthrough: ... is behind PCI bridge(s)`
  in the log); it is refused only if that id already belongs to another domain.

## Check the machine

Boot the target machine into Linux (any live system) and run `ferrovisor check` (crate `ferrovisor`, `cargo install
ferrovisor`, ADR-058). It reads `/proc` and `/sys` as an ordinary user and says, for VT-x, EPT, VPID, unrestricted
guest, x2APIC, invariant TSC, VT-d (DMAR table), UEFI boot, Secure Boot, memory and the Ethernet controllers, OK, WARN
or FAIL; it exits with status 1 if a hard requirement is missing. What needs root or MSR access is reported as SKIP
or left to the hypervisor's own checks at boot.

## Put it on a stick or an ESP

1. `cargo xtask build --production`; `target/esp-prod/` holds the image as `EFI/BOOT/BOOTX64.EFI` and an empty
   `fv.cfg`.
2. Format a USB stick as **FAT32** (MBR or GPT; it will be erased) and copy the contents of `target/esp-prod/` to
   its root: `EFI/BOOT/BOOTX64.EFI` and `fv.cfg`. On a machine with an EFI system partition you can instead copy
   the image to a directory of its own on the ESP and add a firmware boot entry for it (`efibootmgr`). The image
   reads `\fv.cfg` from the root of the file system it was loaded from, so on a shared ESP either put `fv.cfg` at
   its root or give the arguments as the boot entry's load options (they win over `fv.cfg` key by key).
   `ferrovisor write target/prod/hv.efi /mnt/stick --config fv.cfg` does the copy for a file system that is already
   mounted (it never formats or mounts; it checks the image and the configuration first).
3. Put the boot arguments into `fv.cfg` (all keys: [06-boot-arguments.md](06-boot-arguments.md)); `ferrovisor config
   new` writes a commented one, `ferrovisor config check fv.cfg` reports every key or value the hypervisor would
   ignore, and `ferrovisor token` makes the API token and the `mgmt_token=` line. Without a serial
   port, `display=fb` shows the log on the monitor. Without `mgmt_admin=` the API is closed on the network.

## What to expect

Boot the machine from the stick (one-time boot menu of the firmware, usually F12/F11/Esc, the *UEFI: <stick>*
entry). With `display=fb` the log appears on the monitor (white on dark blue, small text). In order:

- the boot menu wait (`boot_wait=`, default 2 s; any key opens the menu, see 06-boot-arguments.md),
- `FV-BOOT-CONFIG:` with the effective settings, `FV-NIC:` with the NIC choice, `FV-BOOT: N CPU(s) online`,
- the management VM's start; `FV-MGMT-API:` says whether the API is open on the uplink (the allow-list) or closed.

With `display=fb` a bar at the bottom of the screen shows the address of the API once the network works: yellow if it is open without a token or closed, green
if it asks for a token. The API answers on port 8080 of the address the management VM got by DHCP, for the addresses in `mgmt_admin=`;
with `mgmt_token=` clients send `Authorization: Bearer <token>`. Check it from another machine with
`curl http://<ip>:8080/vms` (expect `[]`), then use `fvctl`.

After a fatal hypervisor error the machine resets (`on_panic=reset`) and the next boot reports the previous
crash; after `crash_limit=` crashes in a row it boots in safe mode without the management VM. The screen is cleared
and restarted at the top when full (no scrolling).

## If nothing shows up on the monitor

- No `display: framebuffer console` line, only firmware text: GOP was unavailable or has an unsupported pixel
  format (message `display=fb requested but unavailable`).
- Black screen after the firmware logo: check that the firmware lists the stick as a UEFI boot entry and that
  Secure Boot is off.
- If the screen stops during VT-d initialisation, boot once with `vtd=trace` (every step is announced and held on
  screen) to see which step; `vtd=off` boots without VT-d, and then without the NIC passed through.
- For more detail change `log=info` to `log=debug` in `fv.cfg`.
