#!/bin/bash
# glibc-matrix.sh [IMAGE...]: the heap walker on other versions of glibc.
#
# For each container image (by default Ubuntu 20.04, 22.04 and 24.04,
# Debian 13 and Fedora 43: glibc 2.31, 2.35, 2.39, 2.41 and 2.42; the
# images use apt or dnf), builds the C++ testbed
# inside it with that distribution's compiler and C library, runs the
# testbed's first phase there, and walks its heap from this machine, as
# root, with the heapwalk example, which checks every block the program
# says it holds: it must be a chunk in use with the usable size
# malloc_usable_size gave. Then the same for mapped_blocks.c, whose blocks
# are mapped on their own, aligned ones among them. Exits with a failure
# if one image fails.
#
# Needs podman (the containers run as this user), sudo, network access for
# the compiler, and the example built first:
#   cargo build --release -p mv-proc --example heapwalk
set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
walker=$root/target/release/examples/heapwalk
[ -x "$walker" ] || { echo "build the walker first: cargo build --release -p mv-proc --example heapwalk"; exit 2; }
images=("$@")
[ ${#images[@]} -eq 0 ] && images=(
    docker.io/library/ubuntu:20.04
    docker.io/library/ubuntu:22.04
    docker.io/library/ubuntu:24.04
    docker.io/library/debian:13
    registry.fedoraproject.org/fedora:43
)
# On disk, not in /tmp, which may be memory.
work=$(mktemp -d -p "${MATRIX_DIR:-$HOME}" mv-glibc-matrix.XXXXXX)
status=0
for image in "${images[@]}"; do
    name=mv-glibc-$$
    out=$work/$(echo "$image" | tr '/:' '__')
    mkdir -p "$out"
    podman run -d --rm --name "$name" \
        -v "$root/crates/mv-testbed/cpp:/src:ro" -v "$root/include:/include:ro" -v "$out:/out" "$image" \
        sh -c '
            export DEBIAN_FRONTEND=noninteractive
            if command -v apt-get >/dev/null; then
                (apt-get update -qq && apt-get install -y -qq --no-install-recommends g++ libc6-dev) >/out/build.log 2>&1 || exit 1
            else
                dnf -q -y install gcc-c++ procps-ng >/out/build.log 2>&1 || exit 1
            fi
            g++ -O2 -std=c++17 -pthread -fno-omit-frame-pointer -I/include /src/heap_workers.cpp -o /out/heap-workers \
                >>/out/build.log 2>&1 || exit 1
            gcc -O2 /src/mapped_blocks.c -o /out/mapped-blocks >>/out/build.log 2>&1 || exit 1
            ldd --version | head -1 >/out/glibc
            sleep 600 | /out/mapped-blocks >/out/mapped.log &
            (echo go; sleep 600) | MV_HEAP_BLOCKS=1 /out/heap-workers >/out/run.log' >/dev/null
    # The first quiet point: the program then waits for the next line.
    for _ in $(seq 1 600); do
        grep -q '^quiet 1' "$out/run.log" 2>/dev/null && break
        podman container exists "$name" || break
        sleep 1
    done
    if ! grep -q '^quiet 1' "$out/run.log" 2>/dev/null; then
        echo "== $image: the testbed did not run (see $out/build.log)"
        status=1
        podman stop -t 1 "$name" >/dev/null 2>&1
        continue
    fi
    pid=$(pgrep -nx heap-workers)
    echo "== $image: $(cat "$out/glibc"), pid $pid"
    sudo "$walker" "$pid" 1 --blocks "$out/run.log" || status=1
    for _ in $(seq 1 30); do
        grep -q '^ready' "$out/mapped.log" 2>/dev/null && break
        sleep 1
    done
    mpid=$(pgrep -nx mapped-blocks)
    if sudo "$walker" "$mpid" 1 --blocks "$out/mapped.log" >"$out/mapped.walk" 2>&1; then
        echo "   mapped on their own: $(tail -1 "$out/mapped.walk")"
    else
        echo "   mapped on their own, failed:"
        tail -12 "$out/mapped.walk"
        status=1
    fi
    podman stop -t 1 "$name" >/dev/null 2>&1
done
# The logs stay where an image failed.
if [ $status -eq 0 ]; then rm -rf "$work"; else echo "logs in $work"; fi
exit $status
