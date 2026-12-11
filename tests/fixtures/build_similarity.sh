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

STAGING=$(mktemp -d "$SCRIPT_DIR/.similarity-build.XXXXXX")
trap 'rm -rf "$STAGING"' EXIT HUP INT TERM

for src in similarity_a similarity_b; do
    $CC $COMMON_FLAGS --target=i686-unknown-linux-elf -c -o "$STAGING/${src}.o" "${src}.c"
    $LD -m elf_i386 --entry=0 -o "$STAGING/${src}" "$STAGING/${src}.o"
    cp "$STAGING/${src}" "${src}_x86_32"
    printf '%s\n' "built ${src}_x86_32"
done

printf '%s\n' "done: similarity_a_x86_32 similarity_b_x86_32"
