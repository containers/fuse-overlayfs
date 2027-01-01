"""Run filesystem scenarios on a plain directory and on an overlay mount, and
print every step with its expected, plain and overlay results.

usage: <cases>.py seed DIR...          create the starting files
       <cases>.py run PLAIN MERGED [FLAG...]

Each step states its expected result.  A plain result that differs from it is
an error in the test; an overlay result that differs from it is a bug.
"""

import errno
import itertools
import os
import stat
import sys
import textwrap

WIDTHS = (4, 36, 24, 24, 24)
HEADINGS = ("#", "action", "expected", "standard FS", "overlay FS")
LEGEND = """\
notation: fd/w/r = open handles; ino = inode; up = upper layer
          '8192b 644 n1 a×8192' = size, mode, link count, content
          ok = success; ERROR ENOENT etc. = the call failed with that errno
          - = not applicable; S rows set up the state, numbered rows test it
          ! after the step number marks a row that differs from expected"""


def content(data):
    """Run-length notation: b'aXYaaaaa' -> aXYa×5."""
    parts = []
    for byte, group in itertools.groupby(data):
        count = len(list(group))
        parts.append(f"{chr(byte)}×{count}" if count > 3 else chr(byte) * count)
    return "".join(parts) or "empty"


class Run:
    def __init__(self, root, upper, flags):
        self.root = root
        self.upper = upper  # None on the plain directory
        self.flags = flags
        self.steps = []  # (description, expected, result)

    def path(self, name):
        return os.path.join(self.root, name)

    def step(self, what, action, want="ok", show=None):
        """Do one operation and record its result or errno."""
        value = None
        try:
            value = action()
            result = show(value) if show else "ok"
        except OSError as e:
            result = f"ERROR {errno.errorcode[e.errno]}"
        except TypeError:  # an earlier step failed to give us a handle
            result = "-"
        self.steps.append((what, want, result))
        return value

    def overlay_step(self, what, action, want):
        """An operation or check with no plain filesystem equivalent."""
        if self.upper is None:
            self.steps.append((what, want, "-"))
        else:
            self.step(what, action, want, show=lambda v: v or "ok")

    def either(self, what, standard, overlay, want):
        """One step that each side has to perform in its own way."""
        self.step(what, standard if self.upper is None else overlay, want)

    def in_upper(self, name, want):
        self.overlay_step(
            f"{name} in up?",
            lambda: "yes" if os.path.lexists(os.path.join(self.upper, name)) else "no",
            want,
        )

    def state(self, what, target, want):
        """Record size, mode, link count and content of a path or fd."""

        def observe():
            st = os.stat(target)
            if isinstance(target, int):
                # drop cached pages, so that the file is really read back
                os.posix_fadvise(target, 0, 0, os.POSIX_FADV_DONTNEED)
                data = os.pread(target, 1 << 16, 0)
            else:
                with open(target, "rb") as f:
                    data = f.read()
            mode = stat.S_IMODE(st.st_mode)
            return f"{st.st_size}b {mode:o} n{st.st_nlink} {content(data)}"

        self.step(what, observe, want, show=str)


def row(cells):
    wrapped = [textwrap.wrap(str(c), w) or [""] for c, w in zip(cells, WIDTHS)]
    for line in itertools.zip_longest(*wrapped, fillvalue=""):
        print(" | ".join(t.ljust(w) for t, w in zip(line, WIDTHS)).rstrip())


def rule():
    print("-+-".join("-" * w for w in WIDTHS))


def header(title):
    print(f"\n{title}:")
    row(HEADINGS)
    rule()


def table(plain, overlay):
    """Print the steps side by side; return (test errors, overlay bugs)."""
    errors = bugs = 0
    header("test")
    missing = ("(not reached)", "-", "-")
    pairs = itertools.zip_longest(plain.steps, overlay.steps, fillvalue=missing)
    for number, (a, b) in enumerate(pairs, 1):
        what, want, standard = a if a is not missing else b
        result = b[2]
        error = standard not in (want, "-")
        bug = result != want
        errors += error
        bugs += bug
        row((f"{number}{'!' if error or bug else ''}", what, want, standard, result))
    return errors, bugs


def tree(root):
    """Every name below root with its type, mode and content."""
    found = {}
    for top, dirs, files in os.walk(root):
        for name in dirs + files:
            path = os.path.join(top, name)
            mode = os.lstat(path).st_mode
            data = b""
            if stat.S_ISREG(mode):
                with open(path, "rb") as f:
                    data = f.read()
            found[os.path.relpath(path, root)] = f"{mode:o} {content(data)}"
    return found


def main(seed, cases, known=lambda name, flags: False):
    """known(name, flags) marks a scenario as a documented, unfixed bug."""
    command, *args = sys.argv[1:]
    if command == "seed":
        for directory in args:
            seed(directory)
        return
    plain_root, merged_root, *flags = args
    upper = os.path.join(os.path.dirname(merged_root), "upper")
    failed = 0
    for name, case in cases.items():
        runs = Run(plain_root, None, flags), Run(merged_root, upper, flags)
        for run in runs:
            try:
                case(run)
            except Exception as e:  # keep going, so every scenario reports
                run.steps.append(("scenario aborted", "ok", type(e).__name__))
        expected = known(name, flags)
        print(f"\n## {name}" + ("  [KNOWN BUG]" if expected else ""))
        errors, bugs = table(*runs)
        if errors:
            failed += 1
            print(f"FAIL {name}: the standard FS differs from expected")
        elif bool(bugs) != expected:
            failed += 1
            print(f"FAIL {name}" + (": known bug no longer reproduces" if expected else ""))
    a, b = tree(plain_root), tree(merged_root)
    for path in sorted(a.keys() | b.keys()):
        if a.get(path) != b.get(path):
            failed += 1
            print(f"FAIL final tree {path}: standard={a.get(path)} overlay={b.get(path)}")
    print(f"\n{len(cases)} scenarios compared, {failed} unexpected differences")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    # used by steps.sh
    command, *cells = sys.argv[1:]
    if command == "legend":
        print(LEGEND)
    elif command == "header":
        header(*cells)
    else:
        row(cells)
