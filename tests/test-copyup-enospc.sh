#!/bin/bash
# A copy-up that runs out of space must have no effect.  A plain filesystem and
# the upper filesystem both start with 1 MiB free, and are compared after the
# failed changes.  Needs root to mount tmpfs.

set -euo pipefail

if [ "$(id -u)" != 0 ]; then
    echo "skipped: needs root"
    exit 0
fi

SRC=$(cd "$(dirname "$0")" && pwd)
TESTDIR=$(mktemp -d /tmp/test-copyup-enospc.XXXXXX)

cleanup() {
    cd /

    for mount in merged small plain; do
        local path="$TESTDIR/$mount"

        for ((i = 0; i < 20; i++)); do
            mountpoint -q "$path" || break
            umount "$path" 2>/dev/null && break
            sleep 0.1
        done

        if mountpoint -q "$path"; then
            echo "Warning: failed to unmount $path" >&2
            return 1
        fi
    done

    rm -rf "$TESTDIR"
}
trap cleanup EXIT

cd "$TESTDIR"
export PYTHONDONTWRITEBYTECODE=1
. "$SRC/steps.sh"
python3 "$SRC/compare.py" legend

setup_header
setup "mkdir mount points and lower/" \
    "mkdir plain" "mkdir lower small merged"
# 5M holds the 4M file and leaves the same 1M that the upper filesystem has
setup "mount new tmpfs (RAM; no block file or mkfs): std 5M on plain/, overlay 1M on small/" \
    "mount -t tmpfs -o size=5m none plain" "mount -t tmpfs -o size=1m none small"
setup "mkdir upper/ workdir/ on the 1M filesystem" "" \
    "mkdir small/upper small/workdir"
setup "write+close f = 4M of 'a' (std: plain/f, overlay: lower/f, not on the 1M fs)" \
    'python3 "$SRC/copyup_enospc_cases.py" seed plain' \
    'python3 "$SRC/copyup_enospc_cases.py" seed lower'
setup "mount fuse-overlayfs on merged/ (lower/ + small/upper)" "" \
    "fuse-overlayfs -o lowerdir=lower,upperdir=small/upper,workdir=small/workdir merged"
python3 "$SRC/copyup_enospc_cases.py" run plain merged
