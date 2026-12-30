# Sandboxes: run code you do not trust

A sandbox is a virtual machine for one task: forked from a template in a fraction of a second, used, and thrown away. This page goes from a
container image to a command in a sandbox, and to an AI agent that uses sandboxes as tools. You need Ferrovisor running
([10-try-it-in-a-vm.md](10-try-it-in-a-vm.md) or [07-real-hardware.md](07-real-hardware.md)). How it works and why: ADR-061 in
[02-decisions.md](02-decisions.md).

**Experimental.** The boundary is the virtual machine ([08-isolation.md](08-isolation.md)). Do not rely on it alone against a determined attacker yet.

## 1. A template from a container image

On any machine with the image:

```sh
docker save python:3-slim -o python.tar
```

In a checkout of this repository, with `fvctl` pointed at the management API (`--addr`, `FVCTL_TOKEN`):

```sh
cargo xtask oci-image --agent python.tar          # target/guest/out/python-sandbox.cpio; prints the memory it needs
fvctl image put target/guest/out/python-sandbox.cpio python-sandbox
fvctl template create --kernel worker-bzImage --initramfs python-sandbox --net --mem 512 --name python
```

`--agent` makes a small program the guest's `/init`: it runs commands on request instead of the image's own. The template needs `--net`: commands
reach the agent over the VM's network card, also in a sandbox that may not connect anywhere. Take at least the `--mem` that
`oci-image` prints. Images and templates are lost when the machine resets.

## 2. Run a command

```sh
fvctl sandbox run python -- python3 -c 'print("hello from a VM")'
echo 'print(1+1)' | fvctl sandbox run python -i -- python3 -
```

This forks the template, passes the output on as it comes, exits with the command's status and destroys the VM, also when you interrupt it. Options:

| Option | |
|---|---|
| `--egress` | where the sandbox may connect: `deny` (default), `allow` (the internet, not your LAN) or a list of addresses |
| `--timeout SECONDS` | kill the command after this time (default 60, at most 3600) |
| `--env NAME=VALUE`, `--cwd DIR` | environment and directory of the command |
| `-i` | pass standard input on (read to its end first, at most 700 KiB) |

Exit status 124: the time was over. 125: the command did not run, or its end is unknown. 128 + N: killed by signal N.

## 3. Give an AI agent sandboxes

`fvctl mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server on standard input and output. For Claude Code:

```sh
claude mcp add sandbox -- fvctl --addr 192.0.2.10:8080 mcp --template python
```

Other clients take the same in their configuration file:

```json
{"mcpServers": {"sandbox": {"command": "fvctl",
  "args": ["--addr", "192.0.2.10:8080", "mcp", "--template", "python"], "env": {"FVCTL_TOKEN": "..."}}}}
```

The agent gets five tools: `sandbox_create`, `sandbox_exec`, `sandbox_write_file`, `sandbox_read_file`, `sandbox_destroy`. What they may do is set
by you, on the command line, and no tool can change it:

| Option | |
|---|---|
| `--egress` | as above; default `deny` |
| `--max N` | sandboxes at once (default 4) |
| `--ttl SECONDS` | a sandbox is destroyed after this time at the latest (default 1800) |
| `--timeout SECONDS` | longest time for one command (default 300) |

The server touches only sandboxes it made and destroys them when the client ends. **Two things stay yours to judge:** with `--egress allow`
code in the sandbox can send away whatever the agent put into it; and output of a sandbox is untrusted text that may try to instruct the agent.

## Limits

- The API token can do everything the API can, and the API has no TLS: use it on the machine itself or through an ssh tunnel
  (`ssh -L 8080:127.0.0.1:8080 ...` from a host that may reach it).
- Commands run as root in the sandbox, without a terminal. One vCPU per sandbox. The file system is in memory.
- The sandbox has the clock, address and random numbers of its own VM, but no DNS server is configured: with `--egress`, write
  `/etc/resolv.conf` first, and name a DNS server in your LAN in the list if you want that one.
- An image that starts a service manager is not a fit; start servers as background commands.

## If something does not work

- `no agent answers in this VM`: the image was made without `--agent`, or the VM has no `--net`.
- `cannot start` or `No such file`: the command does not exist in the image; `sandbox_exec` needs `sh` in it.
- The template is never ready: `fvctl vm console ID` shows why; too little `--mem` is the usual reason.
