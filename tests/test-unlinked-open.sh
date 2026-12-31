#!/bin/bash
# An open fd must keep working after its name is removed.  Every step is
# compared with the same step on a plain directory.

set -euo pipefail

SRC=$(cd "$(dirname "$0")" && pwd)
TESTDIR=$(mktemp -d /tmp/test-unlinked-open.XXXXXX)
cleanup() {
    cd /
    umount "$TESTDIR/merged" 2>/dev/null || true
    rm -rf "$TESTDIR"
}
trap cleanup EXIT
cd "$TESTDIR"
export PYTHONDONTWRITEBYTECODE=1
. "$SRC/steps.sh"
python3 "$SRC/compare.py" legend

for opts in writeback=0 writeback=1; do
    echo "=== $opts ==="
    rm -rf plain lower upper workdir merged
    setup_header
    setup "mkdir: std uses plain/; overlay uses lower/ upper/ workdir/ merged/" \
        "mkdir plain" "mkdir lower upper workdir merged"
    setup "write+close the starting files, each 'aaaa' (std: plain/, overlay: lower/)" \
        'python3 "$SRC/unlinked_open_cases.py" seed plain' \
        'python3 "$SRC/unlinked_open_cases.py" seed lower'
    # passthrough would turn the writeback cache off
    setup "mount fuse-overlayfs on merged/, timeout=0,$opts, no passthrough" "" \
        'FUSE_OVERLAYFS_NO_PASSTHROUGH=1 fuse-overlayfs -o "lowerdir=lower,upperdir=upper,workdir=workdir,timeout=0,$opts" merged'
    python3 "$SRC/unlinked_open_cases.py" run plain merged
    umount merged
    # hidden copies are dropped once the kernel forgets the inodes
    test -z "$(find workdir -type f)"
done
