#!/bin/sh
# Builds CONFIG.EXE, ISLE.EXE and LEGO1.DLL on Linux and macOS so that they are
# identical to the retail files. Check the result with tools/check_exact.py.
#
# Usage:  tools/build_retail.sh MSVC420_DIRECTORY [debug]
#
# This runs tools/build_retail.cmd in Wine, see there for what "debug" does.
# tools/get_msvc420.py fetches the compiler, and the CMake and jom for Wine.

set -eu

if [ $# -lt 1 ]; then
  echo "Usage: tools/build_retail.sh MSVC420_DIRECTORY [debug]" >&2
  exit 1
fi
for file in bin/CL.EXE cmake/bin/cmake.exe jom/jom.exe; do
  if [ ! -f "$1/$file" ]; then
    echo "$1 has no $file. Fetch the compiler with tools/get_msvc420.py" >&2
    exit 1
  fi
done
if ! command -v wine > /dev/null; then
  echo "Wine is not installed" >&2
  exit 1
fi
source=$(cd "$(dirname "$0")/.." && pwd)
msvc420=$(cd "$1" && pwd)

export WINEPREFIX="$source/build/wine"
export WINEDEBUG=-all
export WINEPATH='M:\cmake\bin;M:\jom'
# The linker sorts with the original runtime libraries. Wine's own leave equal
# entries in another order. Without the other two, Wine doesn't offer to install
# anything.
export WINEDLLOVERRIDES="msvcrt20,msvcrt40=n;mscoree,mshtml="

if [ ! -d "$WINEPREFIX/dosdevices" ]; then
  mkdir -p "$WINEPREFIX"
  wine wineboot --init
fi
# Wine has no working subst, but a drive is only a link there.
ln -sfn "$source" "$WINEPREFIX/dosdevices/l:"
ln -sfn "$msvc420" "$WINEPREFIX/dosdevices/m:"

exec wine cmd /c 'L:\tools\build_retail.cmd' 'M:\' "${2:-}"
