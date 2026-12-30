#!/bin/busybox sh
# First guest (docs/11-first-guest.md): say hello on the console, start an SSH server (dropbear) on port 22.
# The kernel has already set the address (`ip=` from the hypervisor); `vm create --net` is what gives the guest a NIC.
/bin/busybox --install -s /bin
export PATH=/bin:/sbin:/usr/bin:/usr/sbin HOME=/root
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null
mkdir -p /dev/pts /tmp /run
mount -t devpts devpts /dev/pts
mount -t tmpfs tmpfs /tmp
ip link set lo up
echo
echo "FV-GUEST-HELLO: hello from a Ferrovisor guest (kernel $(uname -r))"
ip -4 addr show eth0 2>/dev/null | grep inet
if [ -d /sys/class/net/eth0 ]; then
    # shellcheck disable=SC2046
    dropbear $(cat /etc/dropbear.args) -p 22 && echo "FV-GUEST-SSH: dropbear listens on port 22"
else
    echo "FV-GUEST-SSH: no network (create the VM with --net); no SSH server"
fi
echo "FV-GUEST-READY"
while true; do sleep 3600; done
