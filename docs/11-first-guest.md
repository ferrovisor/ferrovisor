# Your first guest: hello world and ssh

You have Ferrovisor running ([10-try-it-in-a-vm.md](10-try-it-in-a-vm.md)). This page starts a first guest on it and logs in over ssh.
A guest is a Linux kernel plus an initramfs; there is no disk, no firmware and no installer. The worker kernel is built by
`cargo xtask guest-kernel` (part of every build, cached) and is already stored in the hypervisor as the image `worker-bzImage`.
What you add is the initramfs.

## 1. Build the guest image

```sh
cargo xtask guest-image --ssh-key ~/.ssh/id_ed25519.pub
```

This makes `target/guest/out/hello.cpio` (about 2.5 MB): busybox, the SSH server [dropbear](https://matt.ucc.asn.au/dropbear/)
(downloaded once, checksum-checked, built static against musl) and a small `/init` that prints a greeting and starts it.
Host tools needed: those of a build of Ferrovisor ([README](../README.md#build-and-check)). busybox is built from source as well, once.

- **Login:** only as `root`. With `--ssh-key FILE` (a *public* key file that you name; nothing is read from `~/.ssh` unless you
  point at it) that key may log in and there is no password. Without the option the command warns, generates a random
  password, prints it once and stores its hash in the image, so do not share that image file.
- This is an example, not a hardened setup: the host key is generated at each boot of the guest, so use
  `-o UserKnownHostsFile=/dev/null` (or remove the old line from `known_hosts`) when you start a guest again.

## 2. Start it

Terminal 1: `cargo xtask qemu`. When `FV-MGMT-READY` has appeared, in terminal 2:

```sh
fvctl image put target/guest/out/hello.cpio hello
fvctl vm create --kernel worker-bzImage --initramfs hello --net --publish 22 --allow 10.0.2.2/32 --name hello
# {"id":2,"ip":"10.200.0.2","published":[{"guest_port":22,"host":"10.0.2.15","port":20000}]}
fvctl vm console 2            # the guest's console: FV-GUEST-HELLO ... FV-GUEST-SSH ... FV-GUEST-READY
```

(`fvctl` is `cargo run -p fvctl --` in a checkout.) `--net` gives the guest a network card and an address (the guest cannot
talk to anything outside unless you add `--egress`: `allow` is the internet without private addresses such as your LAN, a list names
exactly what it may reach); `--publish 22` asks the management VM to make guest port 22 reachable
from outside, at a *public port* it chooses, from 20000 on; `--allow` lists who may connect. Under QEMU the management VM sees the
host as `10.0.2.2`, hence that address. `cargo xtask qemu` forwards the public ports 20000-20015 to `127.0.0.1` (option
`--publish-ports`), so:

```sh
ssh -p 20000 -i ~/.ssh/id_ed25519 root@127.0.0.1
```

If the reply of `vm create` says another public port, use that one. Stop the guest with `fvctl vm destroy 2`; its public port
and its rules are removed with it.

## Run a container image

A container image can be the guest's whole userspace. Save it on any machine that has the image (Ferrovisor needs no registry
access and no container runtime) and convert it:

```sh
docker save alpine:3.20 -o alpine.tar            # or an OCI layout directory
cargo xtask oci-image alpine.tar                 # target/guest/out/alpine.cpio
cargo xtask oci-image alpine.tar -- /bin/echo hi # replace the image's Cmd (--entrypoint X replaces its Entrypoint)
fvctl image put target/guest/out/alpine.cpio alpine
fvctl vm create --kernel worker-bzImage --initramfs alpine --net --mem 256   # --mem as the converter says
fvctl vm console 2
```

The converter unpacks the layers in order (whiteouts applied; gzip and zstd layers need the host `gzip`/`zstd`), adds a static
busybox as `/.fv/busybox` and writes `/init`. That mounts `/proc`, `/sys`, `/dev`, `/tmp` and `/run`, sets the image's `Env` and
`WorkingDir`, runs `Entrypoint` + `Cmd` and prints `FV-GUEST-EXIT: status N` when the command ends. The VM then stays up so you can
read the console; `fvctl vm destroy` it. Add `--publish`/`--allow` as above to reach a service in it.

What differs from a container:
- The kernel is Ferrovisor's lean worker kernel: no modules, no overlay or cgroup support, one virtio-net NIC `eth0` (with the address `--net` gives it).
- Everything runs as root (the image's `User` is reported and ignored). File owners become root and modes are reduced to 0755/0644:
  setuid and the sticky bit are lost, `/tmp` is a fresh tmpfs. Device nodes and extended attributes are dropped.
- The image must be `amd64`. The whole initramfs must stay under 1 GiB and lives in the guest's RAM, and the kernel holds it twice
  while unpacking: use at least the `--mem` the converter prints (a 62 MiB nginx image needs 320). With too little memory the symptoms are
  odd, for example `nginx: not found` for a binary that exists.
- An image that expects its own init system (systemd) is not a fit. Using a distribution kernel instead of the worker kernel is untested.

## On Proxmox or real hardware

The same commands work against the management VM's address (`fvctl --addr 192.0.2.10:8080 ...`, with `FVCTL_TOKEN`, see
[10-try-it-in-a-vm.md](10-try-it-in-a-vm.md)). Put your LAN or your workstation's address into `--allow` (not `10.0.2.2`) and connect
to the `host` and `port` of the reply: `ssh -p 20000 root@192.0.2.10`. Not verified on Proxmox yet; the mechanism (a DNAT rule in the
management VM) is the one the tests use.

## If something does not work

- `fvctl vm console ID` shows what the guest said. No `FV-GUEST-SSH` line: the VM was created without `--net`.
- `Connection refused` or `reset` right after `vm create`: the guest needs a few seconds to boot (more under nested virtualization).
- `Permission denied (publickey)`: the key in the image is not the one ssh offers; add `-i KEY` and `-o IdentitiesOnly=yes`.
- `400` from `vm create`: `--publish` needs `--net` and `--allow`, at most 4 ports, and not together with `--snapshot`.
- A public port that never answers from the host in QEMU: `--allow` must contain `10.0.2.2/32`.
