#!/bin/sh
# Management environment (P1.9): start the fvctl daemon, store the embedded images, run the extension scripts.
# who may use the API from the uplink: fvadmin= from the hypervisor's mgmt_admin= (ADR-031);
# workers (vmnet0) never may. Without a list the uplink is closed (only the local CLI).
admin=$(sed -n 's/.*fvadmin=\([a-z0-9.\/,]*\).*/\1/p' /proc/cmdline)
# fvtoken= (hypervisor argument mgmt_token=): SHA-256 of the bearer token the uplink clients must send (ADR-049)
tokhash=$(sed -n 's/.*fvtoken=\([0-9a-f]\{64\}\).*/\1/p' /proc/cmdline)
fvctl daemon --listen 0.0.0.0:8080 --admin "${admin:-closed}" ${tokhash:+--token-hash $tokhash} &
i=0
while [ $i -lt 50 ]; do
    fvctl version >/dev/null 2>&1 && break
    usleep 100000; i=$((i+1))
done
# The guest images embedded in this initramfs are uploaded into the hypervisor once per boot of the machine
# (images are RAM objects of the hypervisor: they survive a restart of this VM, not a reset of the host).
for f in /images/*; do
    [ -f "$f" ] || continue
    n=$(basename $f)
    fvctl image list | grep -q "\"name\":\"$n\"" || fvctl image put $f $n >/dev/null || echo "FV-FVCTL: WARN image $n not stored"
done
echo "FV-FVCTL: daemon up: $(fvctl version)"
fvctl stats
# Extension point: an image may carry scripts /etc/mgmt-run.d/*.sh (the build tool adds them from
# `Extras::mgmt_files`, xtask/src/lib.rs). Each is sourced here, in name order, once the daemon is up and the
# embedded images are stored. The production image built from this repository has none.
for f in /etc/mgmt-run.d/*.sh; do
    [ -f "$f" ] && . "$f"
done
usleep 500000
fvctl vm list
