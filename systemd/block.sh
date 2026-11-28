#!/bin/sh
# Do not remove guard on stop, crash, package update or GUI exit.
if /usr/sbin/nft list set inet vai_guard physical >/dev/null 2>&1; then
    /usr/sbin/nft flush set inet vai_guard physical
fi
