import os

from compare import main

SIZE = 4 << 20
ORIGINAL = f"{SIZE}b 644 n1 a×{SIZE}"


def seed(directory):
    with open(os.path.join(directory, "f"), "wb") as f:
        f.write(b"a" * SIZE)


def free_kib(path):
    st = os.statvfs(path)
    return f"{st.f_bavail * st.f_frsize // 1024}K"


def modify(path):
    fd = os.open(path, os.O_WRONLY)
    try:
        os.pwrite(fd, b"x", 0)
        os.fsync(fd)
    finally:
        os.close(fd)


def create_small(path):
    with open(path, "wb") as out:
        out.write(b"s" * (512 << 10))


def allocate_4m(path):
    """What a copy-up needs, done directly on a filesystem."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    try:
        os.posix_fallocate(fd, 0, SIZE)
    finally:
        os.close(fd)
        os.unlink(path)


def failed_copy_up_looks_like_nothing_happened(run):
    f = run.path("f")

    def free(what):
        run.step(what, lambda: free_kib(run.root), "1024K", str)

    free("df: free on writable fs (std: holds f; overlay: upper, empty)")
    run.in_upper("f", "no")

    # A plain chmod or 1-byte write needs no space, so the standard side
    # allocates the 4M itself to hit the same limit.
    tmp = run.path("tmp")
    run.either("need 4M. std: allocate tmp, rm it. overlay: chmod(f,600) copies up",
               lambda: allocate_4m(tmp), lambda: os.chmod(f, 0o600),
               "ERROR ENOSPC")
    run.either("need 4M. std: allocate tmp, rm it. overlay: open+write 1b to f",
               lambda: allocate_4m(tmp), lambda: modify(f), "ERROR ENOSPC")
    run.state("stat+read f", f, ORIGINAL)
    run.step("ls", lambda: " ".join(sorted(os.listdir(run.root))), "f", str)
    free("free space after the failures")
    run.step("create small, 512K", lambda: create_small(run.path("small")))


CASES = {"failed copy-up": failed_copy_up_looks_like_nothing_happened}

if __name__ == "__main__":
    main(seed, CASES)
