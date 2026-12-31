# Quick start: on a PC of its own, from a USB stick

The PC starts Ferrovisor from the stick and runs nothing else. Its disks are not touched: take the stick out, restart, and it is the old PC again.

> **Warning:** with this stick **everyone in the same network can start, use and delete virtual machines on that PC**, without a password. Use it only in a network
> you trust. [Step 5](#5-close-it) closes it.

**You need**

- a PC with an Intel processor (with VT-x and VT-d), at least 4 GB of memory, a **network cable** (Intel or Realtek network card; no WLAN) and a screen,
- a USB stick; **everything on it will be deleted**,
- a second computer with Linux in the same network, for the commands.

## 1. Can the PC run it?

If the PC has Linux (a live system is enough), unpack `ferrovisor-VERSION-x86_64.tar.gz` there and run:

```sh
./ferrovisor check
```

## 2. Write the stick

From the [newest release](https://github.com/ferrovisor/ferrovisor/releases/latest) take `ferrovisor-VERSION-usb.img.gz` and write it to the stick with
[balenaEtcher](https://etcher.balena.io) (Windows, macOS, Linux; it reads the file as it is).

## 3. Start the PC from the stick

1. Connect the network cable and the stick, switch the PC on and open its boot menu (often F12, F11, F8 or Esc).
2. Choose the stick (the entry with *UEFI*).
3. Wait until the yellow bar at the bottom of the screen shows an address, for example `API http://192.168.1.23:8080 OPEN, NO TOKEN`.

The stick does not start? Switch **Secure Boot** off, and **VT-x** and **VT-d** on, in the PC's firmware setup.

## 4. Your first sandbox

On the second computer, in the unpacked archive, with the address on the screen:

```sh
./ferrovisor try --addr 192.168.1.23
./fvctl --addr 192.168.1.23 sandbox run hello -- echo "hello from a VM"
```

That was a new virtual machine: made, used and thrown away.

## 5. Close it

To use it for more than a quick try, let the API ask for a token:

1. `./ferrovisor token` prints a token and a line `mgmt_token=...`. Keep the token.
2. Plug the stick into any computer. It shows up as a drive named `FERROVISOR`. Open `fv.cfg` there with a text editor, add that line and save.
3. Start the PC again. The bar is green now and says *token needed*.
4. On the second computer: `export FVCTL_TOKEN=` followed by the token, then the same commands as before.

The connection is not encrypted, so the token helps only against people who cannot listen to your network.

## What next?

- **Python or your own container image** as a sandbox, and **sandboxes for an AI agent**: [12-sandbox.md](12-sandbox.md)
- All settings: [06-boot-arguments.md](06-boot-arguments.md). More about real machines, and what to do if the screen stays black:
  [07-real-hardware.md](07-real-hardware.md)
