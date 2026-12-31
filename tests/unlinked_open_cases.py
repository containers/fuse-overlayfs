import os

from compare import main

ORIGINS = ("lower", "upper")


def write(path, data):
    with open(path, "wb") as f:
        f.write(data)


def seed(directory):
    for name in SEEDED:
        write(os.path.join(directory, name), b"aaaa")


def unlink(run, path):
    run.step("unlink(f)", lambda: os.unlink(path))


def replace(run, path):
    run.step("create new 'other'", lambda: write(run.path("new"), b"other"))
    run.step("rename(new, f)", lambda: os.rename(run.path("new"), path))


def replaced_while_read_only(run):
    path = run.path("lower-readonly")
    fd = run.step("r=open(f,RDONLY), f in lower",
                  lambda: os.open(path, os.O_RDONLY))
    replace(run, path)
    run.state("stat+read r (old ino)", fd, "4b 644 n0 a×4")
    run.step("close(r)", lambda: os.close(fd))


def open_then_remove(remove, origin):
    def case(run):
        path = run.path(f"{origin}-{remove.__name__}")
        if origin == "upper":
            run.step("create f 'aaaa' (in up)", lambda: write(path, b"aaaa"))
        fd = run.step(f"fd=open(f,RDWR), f in {origin}",
                      lambda: os.open(path, os.O_RDWR))
        remove(run, path)
        run.state("stat+read fd (name gone)", fd, "4b 644 n0 a×4")
        run.step("pwrite(fd,'b',@0)", lambda: os.pwrite(fd, b"b", 0), "1", str)
        run.step("fsync(fd)", lambda: os.fsync(fd))
        run.step("ftruncate(fd,3)", lambda: os.ftruncate(fd, 3))
        run.step("fchmod(fd,600)", lambda: os.fchmod(fd, 0o600))
        run.step("futimens(fd,1)", lambda: os.utime(fd, (1, 1)))
        run.step("mtime(fd)", lambda: os.fstat(fd).st_mtime, "1",
                 lambda t: str(int(t)))
        run.state("stat+read fd", fd, "3b 600 n0 baa")
        if remove is unlink:
            run.step("create f 'other' (name reused)",
                     lambda: write(path, b"other"))
        run.step("ftruncate(fd,1)", lambda: os.ftruncate(fd, 1))
        run.step("fchmod(fd,400)", lambda: os.fchmod(fd, 0o400))
        run.state("stat+read f (other ino, untouched)", path, "5b 644 n1 other")
        run.state("stat+read fd (old ino)", fd, "1b 400 n0 b")
        run.step("close(fd)", lambda: os.close(fd))

    return case


def recreate(flags, names):
    def case(run):
        path = run.path(f"recreate-{flags}")
        run.step("unlink(f), f in lower -> whiteout", lambda: os.unlink(path))
        fd = run.step(f"fd=open(f,{names}), mode 644",
                      lambda: os.open(path, flags | os.O_CREAT, 0o644))
        run.step("write(fd,'new')", lambda: os.write(fd, b"new"), "3", str)
        run.step("close(fd)", lambda: os.close(fd))
        run.state("stat+read f", path, "3b 644 n1 new")

    return case


CASES = {
    f"open, {remove.__name__}, use fd ({origin})": open_then_remove(remove, origin)
    for remove in (unlink, replace)
    for origin in ORIGINS
}
RECREATE = {
    os.O_WRONLY: "WRONLY|CREAT",
    os.O_RDWR: "RDWR|CREAT",
    os.O_WRONLY | os.O_EXCL: "WRONLY|CREAT|EXCL",
}
CASES.update(
    {f"create over a whiteout, {n}": recreate(f, n) for f, n in RECREATE.items()}
)
CASES["read-only lower file replaced by rename"] = replaced_while_read_only
SEEDED = ["lower-unlink", "lower-replace", "lower-readonly"]
SEEDED += [f"recreate-{f}" for f in RECREATE]


def known(name, flags):
    # never copied up, so there is no upper file to keep
    return name == "read-only lower file replaced by rename"


if __name__ == "__main__":
    main(seed, CASES, known)
