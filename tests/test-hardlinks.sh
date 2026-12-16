#!/bin/bash
# Test hard link operations: creation, nlink counting, data sharing,
# cross-layer links, link after delete.

set -xeuo pipefail

cleanup() {
    exec 7<&- 8<&- 9<&-
    cd /
    umount "$MERGED" 2>/dev/null || true
    rm -rf "$TESTDIR"
}

TESTDIR=$(mktemp -d /tmp/test-hardlinks.XXXXXX)
trap cleanup EXIT
cd "$TESTDIR"

MERGED="$TESTDIR/merged"

# ========================================
# Test 1: Basic hard link creation
# ========================================
echo "=== Test 1: Basic hard link ==="
mkdir -p lower upper workdir merged

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir merged

echo "hello" > merged/original
ln merged/original merged/link1
test -f merged/link1
grep hello merged/link1

# Both should have nlink=2
test "$(stat -c %h merged/original)" -ge 2
test "$(stat -c %h merged/link1)" -ge 2

umount merged
rm -rf lower upper workdir merged

# ========================================
# Test 2: Data shared between hard links
# ========================================
echo "=== Test 2: Hard link data sharing ==="
mkdir -p lower upper workdir merged

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir merged

echo "shared_data" > merged/src
ln merged/src merged/dst

# Write through one link, read through other
echo "appended" >> merged/src
grep shared_data merged/dst
grep appended merged/dst

umount merged
rm -rf lower upper workdir merged

# ========================================
# Test 3: Remove one link, other survives
# ========================================
echo "=== Test 3: Remove one hard link ==="
mkdir -p lower upper workdir merged

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir merged

echo "persistent" > merged/link_a
ln merged/link_a merged/link_b
rm merged/link_a
test ! -e merged/link_a
grep persistent merged/link_b

umount merged
rm -rf lower upper workdir merged

# ========================================
# Test 4: Hard link to lower-layer file
# ========================================
echo "=== Test 4: Link to lower-layer file ==="
mkdir -p lower upper workdir merged

echo "lower_data" > lower/lower_file

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir merged

ln merged/lower_file merged/lower_link
test -f merged/lower_link
grep lower_data merged/lower_link

# Both should be accessible
test -f merged/lower_file
test -f merged/lower_link

umount merged
rm -rf lower upper workdir merged

# ========================================
# Test 5: Multiple hard links
# ========================================
echo "=== Test 5: Multiple hard links ==="
mkdir -p lower upper workdir merged

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir merged

echo "multi" > merged/multi_src
ln merged/multi_src merged/multi_1
ln merged/multi_src merged/multi_2
ln merged/multi_src merged/multi_3

# All should have nlink >= 4
for f in multi_src multi_1 multi_2 multi_3; do
    test "$(stat -c %h merged/$f)" -ge 4
    grep multi merged/$f
done

umount merged
rm -rf lower upper workdir merged

# ========================================
# Test 6: Hard link and rename interaction
# ========================================
echo "=== Test 6: Hard link + rename ==="
mkdir -p lower upper workdir merged

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir merged

echo "link_rename" > merged/lr_src
ln merged/lr_src merged/lr_link
mv merged/lr_src merged/lr_moved

# Link should still work
grep link_rename merged/lr_link
# Moved file should still work
grep link_rename merged/lr_moved

umount merged
rm -rf lower upper workdir merged

# ========================================
# Test 7: Hard link in subdirectory
# ========================================
echo "=== Test 7: Hard link cross-directory ==="
mkdir -p lower upper workdir merged

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir merged

mkdir merged/dir_a merged/dir_b
echo "cross_dir" > merged/dir_a/file
ln merged/dir_a/file merged/dir_b/link

grep cross_dir merged/dir_b/link
test "$(stat -c %h merged/dir_a/file)" -ge 2

umount merged
rm -rf lower upper workdir merged

# ========================================
# Test 8: Re-link after delete
# ========================================
echo "=== Test 8: Re-link after delete ==="
mkdir -p lower upper workdir merged

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir merged

echo "relink" > merged/rl_file
ln merged/rl_file merged/rl_link
rm merged/rl_file
test ! -e merged/rl_file

# Re-create link from surviving link
ln merged/rl_link merged/rl_file
grep relink merged/rl_file

umount merged
rm -rf lower upper workdir merged

# ========================================
# Test 9: Lower-layer hardlinks survive chown+unlink+link cycle
# (simulates containers/storage ID-mapped copy for rootless containers)
# ========================================
echo "=== Test 9: Lower-layer hardlinks chown+unlink+link ==="
mkdir -p lower/usr/bin upper workdir merged

# Create hardlinked files in the lower layer (like perl/perl5.36.0 in Debian)
echo "binary_content" > lower/usr/bin/perl5.36.0
ln lower/usr/bin/perl5.36.0 lower/usr/bin/perl

# Verify they share the same inode in the lower layer
test "$(stat -c %i lower/usr/bin/perl)" = "$(stat -c %i lower/usr/bin/perl5.36.0)"

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir merged

# Verify both are visible and share the same inode through the overlay
test -f merged/usr/bin/perl
test -f merged/usr/bin/perl5.36.0
test "$(stat -c %i merged/usr/bin/perl)" = "$(stat -c %i merged/usr/bin/perl5.36.0)"

# Simulate containers/storage ID-mapped copy walk:
# 1. chown the first hardlink encountered
chown "$(id -u):$(id -g)" merged/usr/bin/perl5.36.0

# 2. Remove the second hardlink
rm merged/usr/bin/perl

# 3. Re-create the second hardlink pointing to the first
ln merged/usr/bin/perl5.36.0 merged/usr/bin/perl

# Verify both files exist and have the same content
test -f merged/usr/bin/perl
test -f merged/usr/bin/perl5.36.0
grep binary_content merged/usr/bin/perl
grep binary_content merged/usr/bin/perl5.36.0

# Also test the reverse order (perl first, then perl5.36.0)
rm merged/usr/bin/perl5.36.0
ln merged/usr/bin/perl merged/usr/bin/perl5.36.0
test -f merged/usr/bin/perl5.36.0
grep binary_content merged/usr/bin/perl5.36.0

umount merged
rm -rf lower upper workdir merged

# ========================================
# Test 10: chmod on hardlinked lower-layer file (same dir, 2 links)
# ========================================
echo "=== Test 10: chmod on hardlinked lower file (2 links, same dir) ==="
mkdir -p lower/d upper workdir merged

echo x > lower/d/a
ln lower/d/a lower/d/b
chmod 664 lower/d/a

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir merged

# Force directory load so both hardlink nodes are registered
ls merged/d/ > /dev/null
chmod go-w merged/d/a
test "$(stat -c %a merged/d/a)" = "644"

# Verify the correct file was copied up (not d/b)
umount merged
test -f upper/d/a
test "$(stat -c %a upper/d/a)" = "644"
rm -rf lower upper workdir merged

# ========================================
# Test 11: chmod on hardlinked lower-layer file (cross-dir, 3 links)
# ========================================
echo "=== Test 11: chmod on hardlinked lower file (3 links, cross-dir) ==="
mkdir -p lower/o lower/usr/lib lower/usr/share/x upper workdir merged

echo x > lower/o/orig
ln lower/o/orig lower/usr/lib/link
ln lower/o/orig lower/usr/share/x/l3
chmod 664 lower/o/orig

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir merged

# Force all dirs loaded so all three hardlink nodes are registered
ls merged/o/ merged/usr/lib/ merged/usr/share/x/ > /dev/null
chmod go-w merged/usr/lib/link
test "$(stat -c %a merged/usr/lib/link)" = "644"

# Verify the correct file was copied up (not o/orig or usr/share/x/l3)
umount merged
test -f upper/usr/lib/link
test "$(stat -c %a upper/usr/lib/link)" = "644"
rm -rf lower upper workdir merged

# ========================================
# Test 12: chmod with multi-layer hardlinks
# ========================================
echo "=== Test 12: chmod with hardlinks across overlay layers ==="
mkdir -p l2/d l1/d upper workdir merged

echo x > l1/d/a
ln l1/d/a l1/d/b
chmod 664 l1/d/a

# l2 has a copy of d/a with new mode (simulating a previous copy-up)
cp l1/d/a l2/d/a
chmod 644 l2/d/a

fuse-overlayfs -o lowerdir=l2:l1,upperdir=upper,workdir=workdir merged

# d/a should show mode from higher-priority layer l2 (644), not l1 (664)
test "$(stat -c %a merged/d/a)" = "644"

# Access both links to force inode registration of both, then re-check
stat merged/d/b > /dev/null
test "$(stat -c %a merged/d/a)" = "644"

umount merged
rm -rf l1 l2 upper workdir merged

# ========================================
# Test 13: simulate podman layer commit with hardlinks
# ========================================
echo "=== Test 13: podman-style layer commit with hardlinks ==="
mkdir -p l1/d upper1 workdir1 merged1

echo x > l1/d/a
ln l1/d/a l1/d/b
chmod 664 l1/d/a

fuse-overlayfs -o lowerdir=l1,upperdir=upper1,workdir=workdir1 merged1

# Simulate podman: readdir then chmod
ls merged1/d/ > /dev/null
chmod go-w merged1/d/a
umount merged1

# Verify correct file was copied up to the layer
test -f upper1/d/a
test "$(stat -c %a upper1/d/a)" = "644"

# Now mount L2 over L1 (simulates running the built image)
mkdir -p upper2 workdir2 merged2
fuse-overlayfs -o lowerdir=upper1:l1,upperdir=upper2,workdir=workdir2 merged2

# Both before and after readdir, d/a must show 644
test "$(stat -c %a merged2/d/a)" = "644"
ls merged2/d/ > /dev/null
test "$(stat -c %a merged2/d/a)" = "644"

umount merged2
rm -rf l1 upper1 upper2 workdir1 workdir2 merged1 merged2

# ========================================
# Test 14: nlink of an open, unlinked file
# ========================================
echo "=== Test 14: nlink of an open, unlinked file ==="
mkdir -p lower upper workdir merged

echo lower > lower/lowerfile
echo lower > lower/lowerfile2
mkdir -p upper/d1 upper/d2
echo z > upper/d1/f
ln upper/d1/f upper/d2/f
mkdir -p upper/d3 upper/e upper/g upper/x/y/z
echo w > upper/d3/a
echo v > upper/e/a
ln upper/e/a upper/g/b
ln upper/e/a upper/x/y/z/c
ln upper/d3/a upper/d3/b
ln upper/d3/a upper/d3/c

# timeout=0: newer kernels drop nlink locally on unlink and would answer
# stat from their attribute cache without asking us
fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir,timeout=0 merged

echo x > merged/single
exec 9<merged/single
rm merged/single
test "$(stat -L -c %h /proc/self/fd/9)" = "0"
exec 9<&-

exec 9<merged/lowerfile
rm merged/lowerfile
test "$(stat -L -c %h /proc/self/fd/9)" = "0"
exec 9<&-

echo y > merged/multi_a
ln merged/multi_a merged/multi_b
exec 9<merged/multi_a
rm merged/multi_a
test "$(stat -L -c %h /proc/self/fd/9)" = "1"
test "$(stat -c %h merged/multi_b)" = "1"
exec 9<&-

# The remaining link d2/f was only looked up after the unlink
exec 9<merged/d1/f
rm merged/d1/f
test "$(stat -L -c %h /proc/self/fd/9)" = "1"
test "$(stat -c %h merged/d2/f)" = "1"
exec 8<merged/d2/f
rm merged/d2/f
test "$(stat -L -c %h /proc/self/fd/9)" = "0"
test "$(stat -L -c %h /proc/self/fd/8)" = "0"
exec 8<&- 9<&-

# Links in directories that were never loaded count too
test "$(stat -c %h merged/e/a)" = "3"
exec 9<merged/e/a
rm merged/e/a
test "$(stat -L -c %h /proc/self/fd/9)" = "2"
test "$(stat -c %h merged/g/b)" = "2"
exec 9<&-

# A link made after a copy-up is another name of the same file
ln merged/lowerfile2 merged/lowerlink
exec 9<merged/lowerfile2
rm merged/lowerfile2
test "$(stat -c %h merged/lowerlink)" = "1"
test "$(stat -L -c %h /proc/self/fd/9)" = "1"
exec 8<merged/lowerlink
rm merged/lowerlink
test "$(stat -L -c %h /proc/self/fd/9)" = "0"
test "$(stat -L -c %h /proc/self/fd/8)" = "0"
exec 8<&- 9<&-

# An open directory stream must not keep extra links around
stat merged/d3/a merged/d3/b merged/d3/c > /dev/null
exec 9<merged/d3/a
exec 7<merged/d3
# Read the entries through fd 7, so the stream holds them
python3 -c 'import os; os.listdir(7)'
rm merged/d3/a merged/d3/b merged/d3/c
test "$(stat -L -c %h /proc/self/fd/9)" = "0"
exec 7<&- 9<&-

umount merged
rm -rf lower upper workdir merged

# ========================================
# Test 15: stat override of an open, unlinked file
# ========================================
echo "=== Test 15: stat override of an open, unlinked file ==="
mkdir -p lower upper workdir merged

echo x > upper/ovr
setfattr -n user.containers.override_stat -v 1234:5678:640 upper/ovr

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir,xattr_permissions=2,timeout=0 merged

test "$(stat -c %u:%g:%a merged/ovr)" = "1234:5678:640"
exec 9<merged/ovr
rm merged/ovr
test "$(stat -L -c %u:%g:%a /proc/self/fd/9)" = "1234:5678:640"
exec 9<&-

umount merged
rm -rf lower upper workdir merged

# ========================================
# Test 16: no hidden files left after deleting listed files
# ========================================
echo "=== Test 16: no hidden files left after rm of listed files ==="
mkdir -p lower upper/d workdir merged

# Enough entries to fill several readdirplus replies. Upper files avoid
# copy-ups, and a fresh mount means readdirplus does the first lookups.
for i in $(seq 2000); do
    echo "$i" > "upper/d/file-with-a-long-name-$i"
done

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir merged

ls -l merged/d > /dev/null
rm -f merged/d/*
# FORGET requests are sent asynchronously
for _ in $(seq 50); do
    test -z "$(ls -A workdir)" && break
    sleep 0.1
done
test -z "$(ls -A workdir)"

umount merged
rm -rf lower upper workdir merged

# ========================================
# Test 17: st_ino of an open file does not change on unlink
# ========================================
echo "=== Test 17: st_ino of an open, unlinked file, with and without xino ==="
mkdir -p lower upper workdir merged

for xino in xino=auto xino=off; do
    echo x > upper/f
    echo x > lower/g
    fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir,$xino,timeout=0 merged

    # An upper file, and a lower file that is copied up by the unlink
    for f in f g; do
        exec 9<merged/$f
        ino=$(stat -L -c %i /proc/self/fd/9)
        rm merged/$f
        test "$(stat -L -c %i /proc/self/fd/9)" = "$ino"
        exec 9<&-
    done

    umount merged
    # Also drops whiteouts, which upper/* would miss
    rm -rf upper workdir
    mkdir upper workdir
done
rm -rf lower upper workdir merged

# ========================================
# Test 18: copied-up lower hardlinks after a remount
# ========================================
echo "=== Test 18: copied-up lower hardlinks after a remount ==="
mkdir -p lower/h upper workdir merged

echo x > lower/h/a
ln lower/h/a lower/h/b

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir,timeout=0 merged
chmod 600 merged/h/a
chmod 600 merged/h/b
umount merged

# a and b are now separate upper files with the same origin. static_nlink
# keeps h unloaded, so b is only looked up after the unlink.
fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir,timeout=0,static_nlink merged
exec 9<merged/h/a
rm merged/h/a
test "$(stat -L -c %h /proc/self/fd/9)" = "0"
test "$(stat -c %h merged/h/b)" = "1"
test "$(stat -L -c %h /proc/self/fd/9)" = "0"
exec 9<&-

umount merged
rm -rf lower upper workdir merged

# ========================================
# Test 19: link to a lower hardlink while the other one is open
# ========================================
echo "=== Test 19: link to a lower hardlink while the other one is open ==="
mkdir -p lower upper workdir merged

echo x > lower/a
ln lower/a lower/b

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir,timeout=0,static_nlink merged

exec 8<merged/a
exec 9<merged/b
ln merged/b merged/c
rm merged/a merged/b
test "$(stat -c %h merged/c)" = "1"
test "$(stat -L -c %h /proc/self/fd/9)" = "1"
test "$(stat -L -c %h /proc/self/fd/8)" = "0"
exec 8<&- 9<&-

umount merged
rm -rf lower upper workdir merged

# ========================================
# Test 20: copied-up lower hardlinks and a link to one, after a remount
# ========================================
echo "=== Test 20: copied-up lower hardlinks and a link to one, after a remount ==="
mkdir -p lower/h upper workdir merged

echo x > lower/h/a
ln lower/h/a lower/h/b

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir merged
chmod 600 merged/h/a
chmod 600 merged/h/b
ln merged/h/b merged/h/c
umount merged

# static_nlink keeps h unloaded, so a, b and c are looked up one by one
fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir,timeout=0,static_nlink merged
test "$(stat -c %h merged/h/a)" = "1"
test "$(stat -c %h merged/h/b)" = "2"
test "$(stat -c %h merged/h/c)" = "2"
# flock only conflicts on the same inode: b and c are one, a is another
flock -n merged/h/a -c 'flock -n merged/h/b true'
if flock -n merged/h/b -c 'flock -n merged/h/c true'; then false; fi

umount merged
rm -rf lower upper workdir merged

# ========================================
# Test 21: nlink in the reply to link while a removed name is open
# ========================================
echo "=== Test 21: nlink in the reply to link while a removed name is open ==="
mkdir -p lower upper/d1 upper/d2 workdir merged

echo x > upper/d1/a
ln upper/d1/a upper/d2/b

# A long timeout, so stat is answered from the attributes of the reply
fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir,timeout=10 merged
exec 9<merged/d1/a
rm merged/d1/a
ln merged/d2/b merged/d2/c
test "$(stat -c %h merged/d2/c)" = "2"
exec 9<&-

umount merged
rm -rf lower upper workdir merged

# ========================================
# Test 22: readdir from a handle opened before an open file was removed
# ========================================
echo "=== Test 22: readdir from a handle opened before an open file was removed ==="
mkdir -p lower upper/d workdir merged

echo x > upper/d/a

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir,timeout=0 merged
exec 7<merged/d
exec 9<merged/d/a
rm merged/d/a
# Read the directory through the handle opened before the unlink
python3 -c 'import os; os.listdir(7)'
setfattr -n user.probe -v 1 /proc/self/fd/9 2>/dev/null || true
test "$(stat -L -c %h /proc/self/fd/9)" = "0"
exec 7<&- 9<&-
umount merged
# The removed file must not resolve to the root of the upper layer
test -z "$(getfattr --absolute-names --only-values -n user.probe upper 2>/dev/null)"
rm -rf lower upper workdir merged

# Both names of a file removed after opendir, while the file is open: the
# node of the first one is dropped, the last one is kept hidden
mkdir -p lower upper/d workdir merged

echo x > upper/d/a
ln upper/d/a upper/d/b

# A long timeout, so a name listed again would be cached by the kernel
fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir,timeout=10 merged
stat merged/d/a merged/d/b > /dev/null
exec 7<merged/d
exec 9<merged/d/a
rm merged/d/a merged/d/b
python3 -c 'import os; os.listdir(7)'
test ! -e merged/d/a
test ! -e merged/d/b
# A lookup the listing gave the kernel would be forgotten here, and must
# not release the open file
sync
echo 2 > /proc/sys/vm/drop_caches
test "$(stat -L -c %h /proc/self/fd/9)" = "0"
test "$(cat <&9)" = "x"
exec 7<&- 9<&-
umount merged
test -z "$(find workdir -type f)"
rm -rf lower upper workdir merged

# ========================================
# Test 23: rename between copied-up lower hardlinks after a remount
# ========================================
echo "=== Test 23: rename between copied-up lower hardlinks after a remount ==="
mkdir -p lower/h upper workdir merged

echo x > lower/h/a
ln lower/h/a lower/h/b

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir merged
chmod 600 merged/h/a
echo y > merged/h/b
umount merged

# a and b are now separate upper files with the same origin
fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir,timeout=0,static_nlink merged
# Not mv: both report the st_ino of the origin, so it refuses on its own
python3 -c "import os; os.rename('merged/h/a', 'merged/h/b')"
test ! -e merged/h/a
test "$(cat merged/h/b)" = "x"

umount merged
rm -rf lower upper workdir merged

# A new link to b is still another file than a
mkdir -p lower/h upper workdir merged

echo x > lower/h/a
ln lower/h/a lower/h/b

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir merged
chmod 600 merged/h/a
echo y > merged/h/b
umount merged

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir,timeout=0,static_nlink merged
ln merged/h/b merged/h/c
python3 -c "import os; os.rename('merged/h/a', 'merged/h/c')"
test ! -e merged/h/a
test "$(cat merged/h/c)" = "x"
test "$(cat merged/h/b)" = "y"

umount merged
rm -rf lower upper workdir merged

# ========================================
# Test 24: link an open, removed file whose other name was never looked up
# ========================================
echo "=== Test 24: link an open, removed file whose other name was never looked up ==="
mkdir -p lower upper/d1 upper/d2 workdir merged

echo x > upper/d1/a
ln upper/d1/a upper/d2/b

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir,timeout=0 merged
exec 9<merged/d1/a
rm merged/d1/a
# linkat with AT_SYMLINK_FOLLOW on the fd, ln -L would resolve the link text
python3 -c "import os; os.link('/proc/self/fd/9', 'merged/d1/c', follow_symlinks=True)"
test "$(cat merged/d1/c)" = "x"
test "$(stat -c %h merged/d1/c)" = "2"
test "$(stat -L -c %h /proc/self/fd/9)" = "2"
test "$(stat -c %h upper/d1/c)" = "3"
exec 9<&-

umount merged
# Only the two visible names are left once the file is closed
test "$(stat -c %h upper/d1/c)" = "2"
test -z "$(find workdir -type f)"
rm -rf lower upper workdir merged

# ========================================
# Test 25: link an open, removed file to the name of its workdir copy
# ========================================
echo "=== Test 25: link an open, removed file to the name of its workdir copy ==="
mkdir -p lower upper/d1 upper/d2 workdir merged

# The other name keeps a link count the kernel lets linkat use
echo x > upper/d1/a
ln upper/d1/a upper/d2/b

fuse-overlayfs -o lowerdir=lower,upperdir=upper,workdir=workdir,timeout=0 merged
exec 9<merged/d1/a
rm merged/d1/a
# The removed file is kept in the workdir, under a numeric name
n=$(find workdir -type f -printf '%f\n')
test "$(echo "$n" | wc -l)" = "1"
python3 -c "import os, sys; os.link('/proc/self/fd/9', 'merged/' + sys.argv[1], follow_symlinks=True)" "$n"
ls merged | grep -qx "$n"
test "$(stat -L -c %h /proc/self/fd/9)" = "2"
rm "merged/$n"
test ! -e "upper/$n"
test "$(stat -L -c %h /proc/self/fd/9)" = "1"
exec 9<&-

umount merged
rm -rf lower upper workdir merged

echo "All hard link tests passed!"
