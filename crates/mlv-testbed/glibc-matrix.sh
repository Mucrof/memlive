#!/bin/bash
# glibc-matrix.sh [IMAGE...]: the heap walker on other versions of glibc.
#
# For each container image (by default Ubuntu 20.04, 22.04 and 24.04,
# Debian 13, Fedora 43 and openSUSE Tumbleweed: glibc 2.31, 2.35, 2.39, 2.41,
# 2.42 and the newest one; the images use apt, dnf or zypper), builds the C++ testbed
# inside it with that distribution's compiler and C library, runs the
# testbed's first phase there, and walks its heap from this machine, as
# root, with the heapwalk example, which checks every block the program
# says it holds: it must be a chunk in use with the usable size
# malloc_usable_size gave. Then the same for mapped_blocks.c, whose blocks
# are mapped on their own, aligned ones among them, and for heap_cases.c: with a
# main arena that is not contiguous, and linked statically, where the walker
# finds the layout by trying the ones it knows, also with a main arena that is
# not contiguous; and, linked both ways, what the walk says malloc_trim(0) would
# give back against what the program's own call gives back. Exits with a failure
# if one image fails.
#
# Needs podman (the containers run as this user), sudo, network access for
# the compiler, and the example built first:
#   cargo build --release -p mlv-proc --example heapwalk
set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
walker=$root/target/release/examples/heapwalk
[ -x "$walker" ] || { echo "build the walker first: cargo build --release -p mlv-proc --example heapwalk"; exit 2; }
images=("$@")
[ ${#images[@]} -eq 0 ] && images=(
    docker.io/library/ubuntu:20.04
    docker.io/library/ubuntu:22.04
    docker.io/library/ubuntu:24.04
    docker.io/library/debian:13
    registry.fedoraproject.org/fedora:43
    registry.opensuse.org/opensuse/tumbleweed:latest
)
# On disk, not in /tmp, which may be memory.
work=$(mktemp -d -p "${MATRIX_DIR:-$HOME}" mlv-glibc-matrix.XXXXXX)
status=0
n=0
for image in "${images[@]}"; do
    # A name of its own per image: a container stopped a moment ago may
    # still hold the last one.
    n=$((n + 1))
    name=mlv-glibc-$$-$n
    out=$work/$(echo "$image" | tr '/:' '__')
    mkdir -p "$out"
    podman run -d --rm --name "$name" \
        -v "$root/crates/mlv-testbed/cpp:/src:ro" -v "$root/include:/include:ro" -v "$out:/out" "$image" \
        sh -c '
            export DEBIAN_FRONTEND=noninteractive
            if command -v apt-get >/dev/null; then
                (apt-get update -qq && apt-get install -y -qq --no-install-recommends g++ libc6-dev) >/out/build.log 2>&1 || exit 1
            elif command -v zypper >/dev/null; then
                zypper -nq install --no-recommends gcc gcc-c++ glibc-devel-static >/out/build.log 2>&1 || exit 1
            else
                dnf -q -y install gcc-c++ procps-ng glibc-static >/out/build.log 2>&1 || exit 1
            fi
            g++ -O2 -std=c++17 -pthread -fno-omit-frame-pointer -I/include /src/heap_workers.cpp -o /out/heap-workers \
                >>/out/build.log 2>&1 || exit 1
            gcc -O2 /src/mapped_blocks.c -o /out/mapped-blocks >>/out/build.log 2>&1 || exit 1
            gcc -O2 -pthread /src/heap_cases.c -o /out/heap-cases >>/out/build.log 2>&1 || exit 1
            gcc -O2 -pthread -static /src/heap_cases.c -o /out/heap-cases-static >>/out/build.log 2>&1 || exit 1
            ldd --version | head -1 >/out/glibc
            sleep 600 | /out/mapped-blocks >/out/mapped.log &
            sleep 600 | /out/heap-cases scattered threads >/out/case-scattered.log &
            sleep 600 | /out/heap-cases-static threads >/out/case-static.log &
            sleep 600 | /out/heap-cases-static scattered threads >/out/case-static-scattered.log &
            mkfifo /out/trim.in /out/trim-static.in
            /out/heap-cases threads trim </out/trim.in >/out/case-trim.log &
            /out/heap-cases-static threads trim </out/trim-static.in >/out/case-trim-static.log &
            (echo go; sleep 600) | MLV_HEAP_BLOCKS=1 /out/heap-workers >/out/run.log' >/dev/null
    # The first quiet point: the program then waits for the next line.
    for _ in $(seq 1 600); do
        grep -q '^quiet 1' "$out/run.log" 2>/dev/null && break
        podman container exists "$name" || break
        sleep 1
    done
    if ! grep -q '^quiet 1' "$out/run.log" 2>/dev/null; then
        echo "== $image: the testbed did not run (see $out/build.log)"
        status=1
        podman rm -f -t 1 "$name" >/dev/null 2>&1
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
    for case in "scattered:heap-cases scattered threads" "static:heap-cases-static threads" \
        "static-scattered:heap-cases-static scattered threads"; do
        label=${case%%:*}
        cmd=${case#*:}
        for _ in $(seq 1 30); do
            grep -q '^ready' "$out/case-$label.log" 2>/dev/null && break
            sleep 1
        done
        cpid=$(pgrep -nf "^/out/$cmd\$")
        if [ -n "$cpid" ] && sudo "$walker" "$cpid" 1 --blocks "$out/case-$label.log" >"$out/case-$label.walk" 2>&1 \
            && ! grep -q 'skipped:\|owner unknown' "$out/case-$label.walk"; then
            echo "   $cmd: $(tail -1 "$out/case-$label.walk")"
        else
            echo "   $cmd, failed:"
            tail -16 "$out/case-$label.walk"
            status=1
        fi
    done
    # The trim estimate: the program starts once its input is opened here,
    # and calls malloc_trim(0) when it reads "trim".
    for case in "trim:heap-cases threads trim" "trim-static:heap-cases-static threads trim"; do
        label=${case%%:*}
        cmd=${case#*:}
        exec 7>"$out/$label.in"
        for _ in $(seq 1 30); do
            grep -q '^ready' "$out/case-$label.log" 2>/dev/null && break
            sleep 1
        done
        cpid=$(pgrep -nf "^/out/$cmd\$")
        estimate=$(sudo "$walker" "$cpid" 1 2>&1 | grep -o 'give back [0-9]* bytes' | awk '{ s += $3 } END { print s + 0 }')
        echo trim >&7
        for _ in $(seq 1 30); do
            grep -q '^trim' "$out/case-$label.log" 2>/dev/null && break
            sleep 0.2
        done
        exec 7>&-
        released=$(awk '/^trim/ { print $2 - $3 }' "$out/case-$label.log")
        if [ -n "$released" ] && [ "$estimate" -gt 0 ] && [ "$estimate" = "$released" ]; then
            echo "   $cmd: malloc_trim(0) gave back $released bytes, as the walk said"
        else
            echo "   $cmd, failed: the walk said $estimate bytes, malloc_trim(0) gave back ${released:-nothing}"
            status=1
        fi
    done
    podman rm -f -t 1 "$name" >/dev/null 2>&1
done
# The logs stay where an image failed.
if [ $status -eq 0 ]; then rm -rf "$work"; else echo "logs in $work"; fi
exit $status
