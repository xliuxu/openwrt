#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu

package_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
test_tmp=$(mktemp -d)
cleanup() { rm -f "$test_tmp/host-smoke"; rmdir "$test_tmp"; }
trap cleanup EXIT HUP INT TERM
compiler=${CC:-cc}

cd "$package_dir"
"$compiler" -std=gnu11 -O0 -Wall -Wextra -Werror \
  -Wno-unused-function -Wno-unused-parameter -Wno-format-zero-length \
  -ffunction-sections -fdata-sections -Isrc-c \
  tests/host-smoke.c src-c/runtime.c \
  -Wl,--gc-sections -lmbedcrypto -pthread -o "$test_tmp/host-smoke"
"$test_tmp/host-smoke"
