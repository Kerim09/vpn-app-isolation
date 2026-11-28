#!/bin/sh
# Keep the kernel-only revocation available even during a partial package
# upgrade when the Python helper cannot import. Never remove the guard.
if /usr/sbin/nft list set inet vai_guard physical >/dev/null 2>&1; then
    /usr/sbin/nft flush set inet vai_guard physical
fi
# Structural validation/quarantine is the fixed installed helper's job.
if [ -x /usr/bin/vai-maintenance ]; then
    exec /usr/bin/vai-maintenance block
fi
