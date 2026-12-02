#!/bin/bash
# container-check.sh [IMAGE...]: mviewer attached as root, by its pid on
# this machine, to a program in a container.
#
# For each base image (by default Ubuntu 24.04, whose libraries sit at the
# same paths as on an Ubuntu host but are other files: glibc 2.39), builds
# an image holding the C++ testbed, compiled there as build.rs compiles it
# here, and runs the root heap test with MV_HEAP_CONTAINER set: the testbed runs
# in a rootless podman container, the test attaches to it from outside, through
# eBPF and uprobes on the container's own C library, and checks the live heap
# per site and per thread against the program's own accounting at three quiet
# points. Exits with a failure if one image fails. Images use apt or dnf. Fedora
# (registry.fedoraproject.org/fedora:43: glibc 2.42, libraries under /usr/lib64,
# symbol tables partly xz-compressed) fails on one site, make_string, until the
# agent walks stacks with call frame information: its C++ library keeps no frame
# pointers, and std::string's constructor is out of line there.
#
# Needs podman (the containers run as this user), sudo, network access for
# the compiler when an image is first built, and the test built first:
#   cargo test --release -p mv-testbed --test heap --no-run
set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
test=$(ls -t "$root"/target/release/build/mv-testbed/*/out/heap-* "$root"/target/release/deps/heap-* 2>/dev/null \
    | grep -E '/heap-[0-9a-f]{16}$' | head -1)
[ -n "$test" ] || { echo "build the test first: cargo test --release -p mv-testbed --test heap --no-run"; exit 2; }
images=("$@")
[ ${#images[@]} -eq 0 ] && images=(docker.io/library/ubuntu:24.04)
# On disk, not in /tmp, which may be memory.
ctx=$(mktemp -d -p "${MATRIX_DIR:-$HOME}" mv-container-check.XXXXXX)
trap 'rm -rf "$ctx"' EXIT
cp "$here/cpp/heap_workers.cpp" "$ctx/" && cp -r "$root/include" "$ctx/include"
status=0
for image in "${images[@]}"; do
    tag=localhost/mv-testbed-$(echo "${image##*/}" | tr ':' '-')
    cat >"$ctx/Containerfile" <<EOF
FROM $image
RUN if command -v apt-get >/dev/null; then \\
        apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends g++ libc6-dev; \\
    else dnf -q -y install gcc-c++; fi
COPY heap_workers.cpp /src/
COPY include /include
RUN g++ -O2 -g -std=c++17 -pthread -fno-omit-frame-pointer -fno-optimize-sibling-calls -I/include \\
        /src/heap_workers.cpp -o /usr/local/bin/heap-workers
EOF
    echo "== $image"
    if ! podman build -q -t "$tag" "$ctx" >"$ctx/build.log" 2>&1; then
        echo "   building the image failed:"
        tail -5 "$ctx/build.log"
        status=1
        continue
    fi
    sudo MV_HEAP_CONTAINER="$tag" "$test" --test-threads=1 --nocapture 2>&1 \
        | grep -E 'container|^phase|test result|panicked|left:|right:|^ +[0-9]+ '
    [ "${PIPESTATUS[0]}" -eq 0 ] || status=1
done
exit $status
