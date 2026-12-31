# Quick start: on your Linux PC, in QEMU

From the download to a first command in its own virtual machine. Nothing is installed except QEMU, and nothing on your PC is changed.

**You need** a Linux PC with an Intel processor and about 4 GB of free memory.

## 1. Install QEMU

```sh
sudo apt install qemu-system-x86 ovmf        # Debian, Ubuntu
```

Fedora: `sudo dnf install qemu-system-x86-core edk2-ovmf`.

## 2. Download and unpack

From the [newest release](https://github.com/ferrovisor/ferrovisor/releases/latest) take `ferrovisor-VERSION-x86_64.tar.gz` and `SHA256SUMS`, then:

```sh
sha256sum -c --ignore-missing SHA256SUMS     # has to say OK
tar xf ferrovisor-*-x86_64.tar.gz
cd ferrovisor-*/
```

## 3. Start it

```sh
./ferrovisor try
```

It checks your PC first. If something is missing, it says what to do. After about half a minute it says *Ready*. Leave it running.

## 4. Your first sandbox

In a second terminal, in the same directory:

```sh
./fvctl sandbox run hello -- echo "hello from a VM"
```

That was a new virtual machine: made, used and thrown away. Try to break one, the next one is new again:

```sh
./fvctl sandbox run hello -- sh -c 'rm -rf /bin; ls /bin'
./fvctl sandbox run hello -- ls /bin
```

## 5. Give it to your AI agent

`fvctl` is also a [Model Context Protocol](https://modelcontextprotocol.io) server: the agent runs its commands in virtual machines instead of on your PC.
For Claude Code, in the same directory:

```sh
claude mcp add sandbox -- "$PWD/fvctl" mcp --template hello
```

Then ask it, for example: *"Use the sandbox to find out which Linux kernel runs in it."* For other clients see [12-sandbox.md](12-sandbox.md#3-give-an-ai-agent-sandboxes). The
`hello` template has only a shell and the usual small tools; the same page shows how to make one with Python. The sandboxes have no network unless you allow it.

**To stop,** press Ctrl-C in the first terminal. All virtual machines are gone then.

## What next?

- **Python or your own container image** as a sandbox: [12-sandbox.md](12-sandbox.md)
- **On a real PC**, where it is much faster: [quick-start-usb.md](quick-start-usb.md)

## If it does not work

| `ferrovisor try` says | |
|---|---|
| you may not use /dev/kvm | run the command it shows, then log out and in again |
| nested virtualization is off | run the command it shows, then restart the PC |
| AMD processor | Ferrovisor needs an Intel processor |
| port 8080 is in use | `./ferrovisor try --port 8090`, and use the command it prints |
| did not come up | the end of the log file it names has the reason; [report it](https://github.com/ferrovisor/ferrovisor/issues) with that log |
