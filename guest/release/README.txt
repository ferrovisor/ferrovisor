Ferrovisor @VERSION@
====================

A small bare-metal hypervisor that forks virtual machines. Experimental: do not use it for anything important.

Try it on this Linux PC (Intel processor, QEMU)
-----------------------------------------------
    ./ferrovisor try

It says what is missing, or starts Ferrovisor and prints the command for your first sandbox:

    ./fvctl sandbox run hello -- echo "hello from a VM"

On a PC of its own, from a USB stick
------------------------------------
Write ferrovisor-@VERSION@-usb.img.gz to a stick, start the PC from it, and use the address on its screen:

    ./ferrovisor try --addr ADDRESS
    ./fvctl --addr ADDRESS sandbox run hello -- echo "hello from a VM"

WARNING: on the stick the API is open to everyone in the same network. fv.cfg says how to close it.

Files
-----
ferrovisor           starts it, checks a PC, makes tokens and fv.cfg
fvctl                command line for the running hypervisor; `fvctl mcp` gives sandboxes to AI agents
hv.efi               Ferrovisor itself (a UEFI program)
hello-sandbox.cpio   the first guest: busybox and the agent that runs commands
fv.cfg               the settings of the USB stick
licenses/            what is in here, and under which licences

Step by step: https://github.com/ferrovisor/ferrovisor/tree/main/docs
Sources of everything: ferrovisor-@VERSION@-sources.tar at https://github.com/ferrovisor/ferrovisor/releases
