#!/bin/sh
# Fixed installed helper validates guard structure and quarantines an owned
# veth if damage prevents normal revocation. No caller-selected root command.
if [ -x /usr/bin/vai-maintenance ]; then
    exec /usr/bin/vai-maintenance block
fi
# Source-only private lab / early installation fallback.
if /usr/sbin/nft list set inet vai_guard physical >/dev/null 2>&1; then
    /usr/sbin/nft flush set inet vai_guard physical
fi
