#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$SCRIPT_DIR"

CC=${CC:-clang-21}
LD=${LD:-ld.lld-21}
ALLOW_UNSUPPORTED_LLVM=${ALLOW_UNSUPPORTED_LLVM:-0}
COMMON_FLAGS="-O1 -g -ffreestanding -fno-stack-protector -fno-builtin -fno-pic -ffile-prefix-map=$SCRIPT_DIR=/fixture-src -fdebug-prefix-map=$SCRIPT_DIR=/fixture-src -fmacro-prefix-map=$SCRIPT_DIR=/fixture-src"

cc_version=$($CC --version | { IFS= read -r line; printf '%s\n' "$line"; })

case "$cc_version" in
    *"clang version 21."*) ;;
    *)
        if [ "$ALLOW_UNSUPPORTED_LLVM" != 1 ]; then
            printf '%s\n' "error: LLVM Clang 21 is required (found: $cc_version)" >&2
            printf '%s\n' "set ALLOW_UNSUPPORTED_LLVM=1 to build with an unvalidated toolchain" >&2
            exit 1
        fi
        ;;
esac

STAGING=$(mktemp -d "$SCRIPT_DIR/.cfg-build.XXXXXX")
trap 'rm -rf "$STAGING"' EXIT HUP INT TERM

$CC $COMMON_FLAGS --target=i686-unknown-linux-elf -c -o "$STAGING/cfg_reachability.o" cfg_reachability.c
$LD -m elf_i386 --entry=0 -o "$STAGING/cfg_reachability" "$STAGING/cfg_reachability.o"
cp "$STAGING/cfg_reachability" cfg_reachability_x86_32
printf '%s\n' "built cfg_reachability_x86_32"
