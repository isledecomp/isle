#!/usr/bin/env python3
"""Check that the built files are byte for byte the retail ones.

Usage:  python3 tools/check_exact.py RETAIL_DIRECTORY BUILD_DIRECTORY

The linker and the resource compiler write the time of the build into the file.
Those time stamps are the only thing the source can't reproduce, so they are
taken from the retail file before the comparison. Build the files with
tools/build_retail.cmd.
"""

import argparse
import struct
import sys
from pathlib import Path

FILES = ("CONFIG.EXE", "ISLE.EXE", "LEGO1.DLL")

DIRECTORY_EXPORT = 0
DIRECTORY_RESOURCE = 2
SUBDIRECTORY = 0x80000000


def u16(data, offset):
    return struct.unpack_from("<H", data, offset)[0]


def u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


class Image:
    """The parts of a 32-bit PE file that the comparison needs."""

    def __init__(self, data):
        self.data = data
        self.pe = u32(data, 0x3C)
        if data[self.pe : self.pe + 4] != b"PE\0\0":
            raise ValueError("not a PE file")
        self.optional = self.pe + 24
        table = self.optional + u16(data, self.pe + 20)
        self.sections = []
        for i in range(u16(data, self.pe + 6)):
            header = table + 40 * i
            name = data[header : header + 8].rstrip(b"\0").decode("latin1")
            size, address, raw_size, raw = struct.unpack_from("<4I", data, header + 8)
            self.sections.append((name, address, size, raw, raw_size))

    def directory(self, index):
        """File offset of a data directory, None if the program has none."""
        address = u32(self.data, self.optional + 96 + 8 * index)
        for _, start, _, raw, raw_size in self.sections:
            if address and start <= address < start + raw_size:
                return raw + address - start
        return None

    def time_stamps(self):
        """File offsets of all time stamps, in a fixed order."""
        result = [self.pe + 8]
        export = self.directory(DIRECTORY_EXPORT)
        if export is not None:
            result.append(export + 4)
        root = self.directory(DIRECTORY_RESOURCE)
        pending = [] if root is None else [root]
        while pending:
            node = pending.pop()
            result.append(node + 4)
            entries = u16(self.data, node + 12) + u16(self.data, node + 14)
            for i in range(entries):
                target = u32(self.data, node + 16 + 8 * i + 4)
                if target & SUBDIRECTORY:
                    pending.append(root + (target & ~SUBDIRECTORY))
        return result


def with_time_stamps(rebuilt, retail):
    """The rebuilt file with the time stamps of the retail one."""
    ours, theirs = Image(rebuilt).time_stamps(), Image(retail).time_stamps()
    result = bytearray(rebuilt)
    # Another number of time stamps means other resources: the comparison shows it.
    for offset, source in zip(ours, theirs):
        result[offset : offset + 4] = retail[source : source + 4]
    return bytes(result)


def differences(retail, rebuilt):
    """One line for each part of the file that differs."""
    a, b = Image(retail), Image(rebuilt)
    if len(retail) != len(rebuilt):
        yield f"file size: retail {len(retail)}, rebuilt {len(rebuilt)}"
    if [s[0] for s in a.sections] != [s[0] for s in b.sections]:
        yield "the files have different sections"
        return
    start = min((s[3] for s in a.sections if s[4]), default=0)
    if retail[:start] != rebuilt[:start]:
        yield "headers differ"
    for (name, address, size, raw, raw_size), other in zip(a.sections, b.sections):
        x = retail[raw : raw + raw_size]
        y = rebuilt[other[3] : other[3] + other[4]]
        different = [i for i, (p, q) in enumerate(zip(x, y)) if p != q]
        if size != other[2]:
            yield f"{name}: size {size:#x} in retail, {other[2]:#x} rebuilt"
        if different:
            base = u32(retail, a.optional + 28) + address
            yield f"{name}: {len(different)} bytes differ, the first at {base + different[0]:#x}"


def check(retail_path, rebuilt_path):
    retail = retail_path.read_bytes()
    rebuilt = with_time_stamps(rebuilt_path.read_bytes(), retail)
    if rebuilt == retail:
        print(f"{rebuilt_path.name}: identical to retail")
        return True
    print(f"{rebuilt_path.name}: NOT identical to retail")
    for line in differences(retail, rebuilt):
        print(f"  {line}")
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("retail", type=Path)
    parser.add_argument("rebuilt", type=Path)
    args = parser.parse_args()

    results = [check(args.retail / name, args.rebuilt / name) for name in FILES]
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
