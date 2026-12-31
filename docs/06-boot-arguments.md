# Boot arguments of the production image (`fv.cfg`)

The production image (`cargo xtask build --production`, `target/prod/hv.efi`) reads its boot arguments from
`fv.cfg` next to `EFI/BOOT/BOOTX64.EFI` on the ESP, or from the UEFI load options (for example an iPXE `chain`
line; a leading token without `=` is taken as the image name and ignored). Load options win over `fv.cfg` key by key.
The format is `key=value` tokens separated by spaces or newlines; `#` starts a comment; there is no quoting.
The installation tool `ferrovisor` (crate `ferrovisor`, ADR-058) writes and checks the file: `ferrovisor config new`
makes a commented one, `ferrovisor config check fv.cfg` reads it with the hypervisor's rules and reports every unknown
key, malformed value and out-of-range number (the hypervisor itself ignores them and only logs a note), and
`ferrovisor token` makes the API token and the `mgmt_token=` line.
`cargo xtask build --production` also writes `target/esp-prod/` with the image and an empty `fv.cfg`.

## Production settings (ADR-040)

| Key | Default | Meaning |
|---|---|---|
| `mgmt_mem=MiB` | 512 | Management VM RAM, even, 256..=57344 |
| `mgmt_vcpus=N` | 1 | 1 or 2 |
| `mgmt_nic=` | `first` | `first` Ethernet controller, `none`, or `bus:dev.fn` (hex) |
| `mgmt_admin=CIDR[,..]` | closed | Who may use the API on the uplink (ADR-031) |
| `mgmt_token=HEX` | none | SHA-256 (64 lower-case hex digits) of the bearer token that clients on the uplink must send (ADR-049) |
| `heap=MiB` | 64 | Hypervisor heap, 64..=1024 |
| `pool=MiB` | auto | Guest page pool, 512..=4194304; `auto` = all free memory but `max(128 MiB, free/16)` (ADR-044) |
| `guest_low=MiB` | 3072 | Guest RAM above this size is placed above the 4 GiB MMIO hole, even, 256..=3072 (ADR-045) |
| `fork_cow=PCT` | 25 | Share of a template's RAM each fork may copy (copy-on-write promise), 1..=100 |
| `on_panic=` | `reset` | `reset` or `halt` after a fatal host error (ADR-041) |
| `crash_limit=N` | 3 | Consecutive host crashes after which the next boot is safe mode (no management VM); 0 = off, max 20 |
| `healthy_s=S` | 60 | Seconds of management VM uptime after which the crash counter is cleared, 1..=3600 |
| `boot_wait=S` | 2 | Seconds of "press any key" before boot; 0 = none, max 600 |
| `wdt=S` | off | Software watchdog: a CPU that makes no scheduler progress for S seconds makes another CPU log it and reset the machine |
| `mgmt_boot_timeout=S` | 300 | The management daemon must send its first heartbeat within S seconds of the management VM's launch, else the VM counts as hung (`FV-MGMT-HANG`) and is relaunched; 0 = no deadline. After the first heartbeat the fixed 60 s heartbeat timeout applies |
| `mgmtnet=reset` | off | Reset the machine when the management VM has no uplink 90 s after its launch (`FV-MGMT-NET`), so the next boot serves this boot's log from the RAM ring |

Invalid values fall back to the default (`FV-BOOT-CONFIG: note:`); `FV-BOOT-CONFIG:` shows the effective values;
`FV-NIC:` lines explain the NIC choice or why there is none.

During the `boot_wait` any key opens the boot menu: Enter boots, `e` edits the arguments (prefilled with the current
ones), `n` boots without NIC, `h` halts, `c` clears the crash counter.

## Console, diagnosis and platform

| Key | Meaning |
|---|---|
| `log=LEVEL` | Log level (`error`, `warn`, `info`, `debug`, `trace`) |
| `serial=none` or `serial=0xPORT` | No serial log, or the I/O port of the UART (default `0x3f8`) |
| `display=fb` | Mirror the log on the GOP framebuffer, also after ExitBootServices (`display=none`: off) |
| `vtd=off` / `trace` / `flush` | Skip VT-d; announce and pause before every VT-d step (bring-up); write every VT-d table update back with CLFLUSH even if the unit reports coherent table walks |
| `pci=census` / `quiesce` | Log every PCI function at boot; `quiesce` also switches off MSI/MSI-X that firmware left enabled |
| `pci=noaspm` | Switch off ASPM and the L1 substates on a passed-through NIC and on every bridge above it, before the device is reset and assigned |
| `ring=off` / `default` / `0xADDR` | The RAM log ring that survives a reset (its address) |
| `smt=on` | Also start the sibling hyper-threads (default off, ADR-038) |
| `ucode_min=0xREV`, `ucode=strict` | Microcode floor (warning below it); refuse to run when the floor or a mitigation is missing |

The test image of the tests repository understands more keys (`scenario=`, `gate=`, `hold=`, `soak=`, `reset=`,
`expect_cpus=`, `nvme_serial=`, and with the `test-hooks` feature `guest_seg_max=`, `pool_scrub=on|off` (idle CPUs zero free
guest memory, default on), `vm_create_stall_s=S` (every `VM_CREATE` first holds the management VM's vCPU S seconds),
`mgmt_pause_s=S` (pause after five failures of the management VM instead of 600 s) and
`pci=noquirks`). The production image accepts
`scenario=`, logs "scenario `<name>` requested, but this build has no test scenarios" and stops as failed.

## Example

```
display=fb                  # log on the screen (no serial port); the boot menu itself runs on the firmware console
mgmt_admin=192.0.2.0/24     # who may use the API (closed by default)
mgmt_token=2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881   # sha256 of the API token (`ferrovisor token`)
boot_wait=3                 # seconds of "press any key"
```

The API listens on the management NIC's address, port 8080 (`fvctl`, `curl`).

### For a quick try

`ferrovisor config new --open > fv.cfg` writes a file with the log on the screen and the API open, without a token, to all private addresses (10.x, 172.16-31.x,
192.168.x). **Everyone in the same network can then start, use and delete virtual machines on this machine**, so use it only in a network you trust. The bar at the
bottom of the screen says so too. To close the API, add the `mgmt_token=` line that `ferrovisor token` prints.
