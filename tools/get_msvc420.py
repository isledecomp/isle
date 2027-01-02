#!/usr/bin/env python3
"""Fetch Microsoft Visual C++ 4.2, the compiler of the retail game.

Usage:  python3 tools/get_msvc420.py DIRECTORY

Checks out fixed revisions, so everybody gets the same files. Two runtime
libraries that the tools need come from Visual C++ 5.0. C2.EXE is patched to not
print warning C4786 (a name is too long for the debug information), which can't
be turned off and doesn't change the generated code.

On Linux and macOS it also fetches the Windows versions of CMake and jom, an
NMAKE that runs several commands at once. tools/build_retail.sh needs them.
"""

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

MSVC420 = (
    "https://github.com/archaic-msvc/msvc420.git",
    "b42c244f0a83ba15ba2ffb62b0dc240d7b2dea50",
)
MSVC500 = (
    "https://github.com/archaic-msvc/msvc500.git",
    "8abf95ce980161ad87b0b02402269cce76988953",
)

C2_ORIGINAL = "674fb9e410481378c6980c3f21914e513128c85001e8337aca73b587b6273ae9"
C2_PATCHED = "2aa1fcace0779531b3ec80b730663acd98f181aed3cdff51366440c602b724b5"
# File offsets of the two calls that print the warning
C2_CALLS = (0x52F07, 0x74832)
CALL_SIZE = 5
NOP = b"\x90"

CMAKE = (
    "https://github.com/Kitware/CMake/releases/download/v3.15.7/cmake-3.15.7-win32-x86.zip",
    "9616ad2a72ac1ad76cd25ba8f5c73be8bf881be85af44e442cab9a1700800008",
)
JOM = (
    "https://download.qt.io/official_releases/jom/jom_1_1_7.zip",
    "4c8af345586a9a08fbfd2f613fcac748226d91a75627aa3581b297dd513046fe",
)


def checkout(source, directory, paths):
    url, revision = source

    def git(*args):
        subprocess.run(["git", "-C", str(directory), *args], check=True)

    git("init", "--quiet")
    git("config", "core.autocrlf", "false")
    git("sparse-checkout", "set", *paths)
    git("fetch", "--quiet", "--depth=1", url, revision)
    git("-c", "advice.detachedHead=false", "checkout", "--quiet", "FETCH_HEAD")


def patch_c2(path):
    data = bytearray(path.read_bytes())
    if hashlib.sha256(data).hexdigest() != C2_ORIGINAL:
        raise ValueError(f"{path} is not the expected file")
    for offset in C2_CALLS:
        data[offset : offset + CALL_SIZE] = NOP * CALL_SIZE
    if hashlib.sha256(data).hexdigest() != C2_PATCHED:
        raise ValueError(f"{path} is not right after the patch")
    path.write_bytes(data)


def unpack(source, directory):
    url, checksum = source
    with tempfile.TemporaryDirectory() as temporary:
        archive = Path(temporary, "archive.zip")
        subprocess.run(["curl", "-fsSL", "-o", str(archive), url], check=True)
        if hashlib.sha256(archive.read_bytes()).hexdigest() != checksum:
            raise ValueError(f"{url} is not the expected file")
        with zipfile.ZipFile(archive) as content:
            content.extractall(directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()

    if args.directory.exists():
        parser.error(f"{args.directory} exists already")
    args.directory.mkdir(parents=True)
    checkout(MSVC420, args.directory, ["bin", "include", "lib", "mfc"])
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as redist:
        checkout(MSVC500, Path(redist), ["redist"])
        for name in ("msvcrt40.dll", "msvcrt20.dll"):
            for old in (args.directory / "bin").iterdir():
                if old.name.lower() == name:
                    old.unlink()
            shutil.copyfile(
                Path(redist, "redist", name), args.directory / "bin" / name
            )
    patch_c2(args.directory / "bin" / "C2.EXE")
    if os.name != "nt":
        unpack(CMAKE, args.directory)
        (args.directory / "cmake-3.15.7-win32-x86").rename(args.directory / "cmake")
        unpack(JOM, args.directory / "jom")
    print(f"Visual C++ 4.2 is in {args.directory}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
