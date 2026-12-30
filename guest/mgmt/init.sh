#!/bin/busybox sh
# Management VM init (ADR-022). Busybox applets are installed at runtime.
/bin/busybox --install -s /bin
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null
echo "FV-MGMT-INIT: management VM up (kernel $(uname -r))"
echo "FV-MGMT-CMDLINE: $(cat /proc/cmdline)"

# PCI devices the hypervisor presented to us
for d in /sys/bus/pci/devices/*; do
    [ -e "$d/vendor" ] || continue
    echo "FV-MGMT-PCI: $(basename $d) vendor=$(cat $d/vendor) device=$(cat $d/device) class=$(cat $d/class)"
done

# Name the interfaces by driver: the passthrough NIC is uplink0, the hypervisor's virtio-net
# hub port (towards the workers) is vmnet0.
i=0
while [ ! -d /sys/class/net/eth0 ] && [ $i -lt 50 ]; do usleep 100000; i=$((i+1)); done
for n in $(ls /sys/class/net); do
    drv=$(basename $(readlink /sys/class/net/$n/device/driver) 2>/dev/null)
    case "$drv" in
    e1000e|igb|igc|r8169) ip link set dev $n name uplink0 ;;
    virtio_net) ip link set dev $n name vmnet0 ;;
    esac
done
ip link set lo up
if [ ! -d /sys/class/net/uplink0 ]; then
    # fvnonic=<code>: why the hypervisor passed no NIC through (hypervisor log: FV-NIC lines)
    why=$(sed -n 's/.*fvnonic=\([a-z-]*\).*/\1/p' /proc/cmdline)
    echo "FV-MGMT-NONET: no uplink0 (${why:-no NIC found by the guest})"
    ip link
else
    ip link set uplink0 up
    echo "FV-MGMT-NIC: $(cat /sys/class/net/uplink0/address)"
    grep -E 'uplink0|IO-APIC|PCI-MSI|e1000|r8169' /proc/interrupts
    if udhcpc -i uplink0 -n -q -t 5 -T 2 -s /etc/udhcpc.script; then
        echo "FV-MGMT-DHCP: $(ip -4 addr show uplink0 | grep inet)"
        # QEMU's user network answers on 10.0.2.2; on a real LAN ping the DHCP router
        gw=$(ip route | sed -n 's/^default via \([0-9.]*\).*/\1/p' | head -n 1)
        if ping -c 3 -W 2 "${gw:-10.0.2.2}" >/dev/null; then
            echo "FV-MGMT-NET-OK"
        elif grep -q fvmgmt=noping /proc/cmdline; then
            # lab VLAN: the gateway firewall drops ICMP; a DHCP lease is proof enough
            echo "FV-MGMT-PING: gateway ${gw} does not answer ICMP (ignored: fvmgmt=noping)"
            echo "FV-MGMT-NET-OK"
        else
            echo "FV-MGMT-NET-FAIL: ping failed"
        fi
    else
        echo "FV-MGMT-NET-FAIL: no DHCP lease"
        # keep trying in the background: the link may come up later (a switch port settling after the NIC's
        # reset, a cable plugged in); until then the API is unreachable, afterwards the box recovers by itself
        udhcpc -i uplink0 -t 3 -T 2 -A 10 -b -s /etc/udhcpc.script >/dev/null 2>&1 &
        (
            while ! ip -4 addr show uplink0 | grep -q inet; do sleep 5; done
            echo "FV-MGMT-DHCP-LATE: $(ip -4 addr show uplink0 | grep inet)"
            gw=$(ip route | sed -n 's/^default via \([0-9.]*\).*/\1/p' | head -n 1)
            if ping -c 3 -W 2 "${gw:-10.0.2.2}" >/dev/null || grep -q fvmgmt=noping /proc/cmdline; then
                echo "FV-MGMT-NET-OK"
            fi
        ) &
    fi
    grep -E 'uplink0|PCI-MSI|e1000' /proc/interrupts
fi
# run extra setup if present (P1.9: fvctl), then stay alive
[ -x /etc/mgmt-run ] && /etc/mgmt-run
echo "FV-MGMT-READY"
while true; do sleep 3600; done
