#!/bin/sh

set -ex

test $(id -u) -gt 0

rm -rf unpriv-test
mkdir unpriv-test

cd unpriv-test

mkdir lower upper workdir merged

touch lower/a lower/b
chmod 444 lower/a lower/b

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir merged

rm -f merged/a
chmod 406 merged/b

test \! -e merged/a
test $(stat --printf=%a merged/b) -eq 406
test $(stat --printf=%a upper/b) -eq 406
if [ ${FUSE_OVERLAYFS_DISABLE_OVL_WHITEOUT:-0} -eq 1 ]; then
    test -e upper/.wh.a
else
    test -c upper/a
fi

fusermount -u merged || [ $? -eq "${EXPECT_UMOUNT_STATUS:-0}" ]

# Copy-up of a read-only directory, without CAP_FOWNER and CAP_DAC_OVERRIDE.
rm -rf lower upper workdir merged
mkdir lower upper workdir merged

mkdir lower/rodir
touch lower/rodir/f
chmod 0555 lower/rodir

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir merged

chmod 0500 merged/rodir
test $(stat --printf=%a merged/rodir) -eq 500
test $(stat --printf=%a upper/rodir) -eq 500

fusermount -u merged || [ $? -eq "${EXPECT_UMOUNT_STATUS:-0}" ]
chmod 0755 lower/rodir upper/rodir

# xattr_permissions=2
rm -rf lower upper workdir merged
mkdir lower upper workdir merged

touch upper/file
unshare -r setcap cap_net_admin+ep upper/file

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir,xattr_permissions=2 merged

# Ensure the security xattr namespace is isolated.
test "$(unshare -r getcap merged/file)" = ''
unshare -r setcap cap_net_admin+ep merged/file
test "$(unshare -r getcap merged/file)" = 'merged/file cap_net_admin=ep'

# Ensure UID is preserved with chgrp.
podman unshare chgrp 1 merged/file
test $(podman unshare stat -c %u:%g merged/file) = 0:1

# Ensure UID and GID are preserved with chmod.
chmod 600 merged/file
test $(podman unshare stat -c %u:%g merged/file) = 0:1

fusermount -u merged || [ $? -eq "${EXPECT_UMOUNT_STATUS:-0}" ]

# O_NOATIME must not fail when uid mapping presents the lower file as ours.
mkdir -p noatime-merged
fuse-overlayfs -o "lowerdir=/etc,uidmapping=0:$(id -u):1,gidmapping=0:$(id -g):1" noatime-merged
trap 'fusermount -u noatime-merged >/dev/null 2>&1 || true' EXIT
python3 - <<'PY'
import os

path = "noatime-merged/passwd"
assert os.stat(path).st_uid == os.getuid()
fd = os.open(path, os.O_RDONLY | os.O_NOATIME)
os.close(fd)
PY
fusermount -u noatime-merged
trap - EXIT
rmdir noatime-merged
