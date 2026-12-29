#!/opt/tool/bin/python
"""Linear-time ``strings`` for the cve-bin-tool image, which ships none.

cve-bin-tool runs ``strings -n 3 <file>`` when the command exists and otherwise extracts strings in
a Python loop whose cost grows with the square of the file size. This runs inside the scanner
container as a standalone script; the application never imports it.
"""
import mmap
import re
import sys


def main() -> None:
    with open(sys.argv[-1], "rb") as source:
        if not source.seek(0, 2):
            return
        with mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as data:
            for match in re.finditer(rb"[\t\x20-\x7f]{3,}", data):
                sys.stdout.buffer.write(match.group() + b"\n")


if __name__ == "__main__":
    main()
