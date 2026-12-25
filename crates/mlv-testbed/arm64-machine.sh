#!/bin/bash
# arm64-machine.sh setup | user | root | run COMMAND: memlive's tests in an
# emulated 64-bit ARM machine, for a machine that has no ARM processor.
#
# setup makes the machine in $ARM64_DIR (default ~/arm64): the arm64 build
# of this machine's Ubuntu kernel, from ports.ubuntu.com, its plain Image
# taken out of the EFI wrappers it comes in, and a root file system of
# Ubuntu's base system of this release, with what the tests need installed
# by apt through qemu-user's binfmt, as an ext4 image. Needs sudo,
# qemu-system-arm, qemu-user-binfmt, zstd, python3 and network access; it
# takes about 1 GB.
#
# user, root and run boot it (QEMU's virt machine without KVM, 4
# processors, 2 GB) with a second disk that holds the arm64 build of the
# tests at the path they were built for, made first with
#
#   MLV_TESTBED_SYSROOT=$ARM64_DIR/root cargo test --release \
#       --target aarch64-unknown-linux-gnu --workspace --no-run
#   cargo build --release --target aarch64-unknown-linux-gnu
#
# user runs every test binary as uid 1000, as `cargo test --workspace`
# would; root runs mlv-testbed's root tests as root, from crates/mlv-testbed;
# run runs COMMAND as root in the build's directory. Each prints the
# results and the tests that skipped, by need (run-tests.sh), and fails if a
# test failed; MLV_TEST_EXPECT reaches the tests, so that a test that skips
# for a need it names fails instead. CPU sets QEMU's processor (default
# "max,pauth-impdef=on": pointer authentication and BTI on, as on recent ARM
# servers; "max,pauth=off" has none), TESTS limits the root tests.
set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
dir=${ARM64_DIR:-$HOME/arm64}
build=target/aarch64-unknown-linux-gnu/release

setup() {
    set -e
    mkdir -p "$dir"
    cd "$dir"
    . /etc/os-release
    local release kernel ports=http://ports.ubuntu.com/ubuntu-ports
    release=$(uname -r)
    # The kernel: the package of this machine's version, from whichever
    # pocket has it.
    kernel=""
    for pocket in "$VERSION_CODENAME-updates" "$VERSION_CODENAME-security" "$VERSION_CODENAME"; do
        kernel=$(curl -sf "$ports/dists/$pocket/main/binary-arm64/Packages.xz" | xz -dc |
            awk -v p="linux-image-$release" '$1 == "Package:" { found = ($2 == p) } found && $1 == "Filename:" { print $2; exit }')
        [ -n "$kernel" ] && break
    done
    [ -n "$kernel" ] || { echo "no arm64 kernel $release on $ports"; exit 1; }
    curl -sf -o kernel.deb "$ports/$kernel"
    rm -rf k && mkdir k && dpkg-deb -x kernel.deb k && rm kernel.deb
    # Ubuntu wraps the kernel in an EFI program (with device trees), whose
    # .linux section is an EFI zboot image, whose payload is the Image,
    # compressed: QEMU boots the Image.
    python3 - "k/boot/vmlinuz-$release" <<'PY'
import struct, subprocess, sys
d = open(sys.argv[1], 'rb').read()
pe = struct.unpack_from('<I', d, 0x3c)[0]
sections, optional = struct.unpack_from('<H', d, pe + 6)[0], struct.unpack_from('<H', d, pe + 20)[0]
for i in range(sections):
    at = pe + 24 + optional + 40 * i
    if d[at:at + 8].rstrip(b'\0') == b'.linux':
        size, start = struct.unpack_from('<I', d, at + 16)[0], struct.unpack_from('<I', d, at + 20)[0]
        d = d[start:start + size]
        break
assert d[4:8] == b'zimg', 'not an EFI zboot image'
offset, size = struct.unpack_from('<II', d, 8)
method = d[24:32].rstrip(b'\0').decode()
tool = {'zstd': ['zstd', '-dc'], 'gzip': ['gzip', '-dc'], 'lzma': ['xz', '-dc'], 'xzkern': ['xz', '-dc']}[method]
image = subprocess.run(tool, input=d[offset:offset + size], capture_output=True, check=True).stdout
open('Image', 'wb').write(image)
PY
    # The root file system: Ubuntu's base system for this release.
    local base
    base=$(curl -sf "https://cdimage.ubuntu.com/ubuntu-base/releases/$VERSION_ID/release/" |
        grep -oE "ubuntu-base-$VERSION_ID(\.[0-9]+)?-base-arm64\.tar\.gz" | sort -uV | tail -1)
    curl -sf -o base.tar.gz "https://cdimage.ubuntu.com/ubuntu-base/releases/$VERSION_ID/release/$base"
    sudo rm -rf root && sudo mkdir root && sudo tar -xzf base.tar.gz -C root && rm base.tar.gz
    sudo cp /etc/resolv.conf root/etc/resolv.conf
    # What the tests use: python3 (fork tests), procps, gdb (core files), curl
    # (debug files), and to build the testbed against this system
    # (MLV_TESTBED_SYSROOT), glibc's development files, libstdc++'s of the cross
    # compiler's version, and the other allocators.
    local gxx
    gxx=$(aarch64-linux-gnu-g++ -dumpversion | cut -d. -f1)
    sudo chroot root /bin/sh -c "apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q \
        --no-install-recommends python3 procps gdb curl libc6-dev libstdc++-$gxx-dev libjemalloc-dev \
        libmimalloc-dev libgoogle-perftools-dev && apt-get clean && rm -rf /var/lib/apt/lists/*"
    # The first process: mounts what memlive uses and the disk of tests,
    # runs the disk's mlv-run.sh, which puts the disk at the path the tests
    # were built for, and powers off.
    sudo tee root/mlv-init >/dev/null <<'INIT'
#!/bin/sh
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mkdir -p /dev/pts /dev/shm
mount -t devpts devpts /dev/pts
mount -t tmpfs tmp /tmp
mount -t tmpfs run /run
mount -t debugfs debugfs /sys/kernel/debug 2>/dev/null
mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null
mount -t bpf bpf /sys/fs/bpf 2>/dev/null
mount -t cgroup2 cgroup2 /sys/fs/cgroup 2>/dev/null
hostname mlv-arm64
mkdir -p /mnt/tests
mount /dev/vdb /mnt/tests
echo "== mlv-arm64 up: $(uname -r) $(uname -m)"
[ -x /mnt/tests/mlv-run.sh ] && /mnt/tests/mlv-run.sh
sync
echo "== mlv-arm64 down"
echo o > /proc/sysrq-trigger
sleep 5
INIT
    sudo chmod 755 root/mlv-init
    rm -f root.img
    sudo mkfs.ext4 -q -F -L mlvroot -d root root.img 1100M
    sudo chown "$(id -u):$(id -g)" root.img
    echo "the machine is ready in $dir"
}

# The second disk: the arm64 build's test binaries and programs (hard
# links), at the path they were built for, with the frame snapshots and the
# golden recordings the tests read, and mlv-run.sh for $1.
stage() {
    set -e
    local stage=$dir/stage tests
    rm -rf "$stage" && mkdir -p "$stage/$build"
    cd "$root"
    ln "$build/memlive" "$build/mlv-testbed" "$stage/$build/"
    find "$build/build" -path "*/out/*" -type f \( -perm -u+x -o -name "*.dwo" \) ! -name "libmlv_agent.so" ! -name "*.d" \
        ! -path "*-target/*" |
        while read -r f; do mkdir -p "$stage/$(dirname "$f")" && ln "$f" "$stage/$f"; done
    mkdir -p "$stage/crates/mlv-tui/tests" "$stage/crates/mlv-format/tests" "$stage/crates/mlv-testbed"
    cp -r crates/mlv-tui/tests/snapshots "$stage/crates/mlv-tui/tests/"
    cp -r crates/mlv-format/tests/fixtures "$stage/crates/mlv-format/tests/"
    # The newest binary of each test of each crate: earlier builds leave
    # theirs in the build directory.
    tests=$(cd "$stage" && find "$build/build" -type f -regextype egrep -regex ".*/out/[a-z_-]+-[0-9a-f]{16}" \
        -printf '%T@ %p\n' | sort -rn |
        awk '{ split($2, p, "/"); n = p[5] "/" p[length(p)]; sub(/-[0-9a-f]+$/, "", n); if (!seen[n]++) print $2 }' | sort)
    {
        echo '#!/bin/sh'
        # The tests were built in this checkout and name its paths.
        echo "mkdir -p '$root' && mount --bind /mnt/tests '$root' && cd '$root'"
        # The loopback interface, for the tests that serve a file: it is down
        # in a machine just started, which has no ip command.
        echo "python3 -c 'import fcntl, socket, struct
fcntl.ioctl(socket.socket(), 0x8914, struct.pack(\"16sH22x\", b\"lo\", 1))  # SIOCSIFFLAGS, IFF_UP'"
        # The machine has no clock. Without this one, each file would be newer than
        # every program that has it mapped, and memlive would tell no names from it.
        echo "date -s @$(date +%s) >/dev/null"
        # A link that udev makes elsewhere. bash reads through it what a
        # command in `<(...)` says.
        echo 'ln -sfn /proc/self/fd /dev/fd'
        # Snapshot tests find their files without cargo; limits made for a
        # real processor get the emulated one's time, and storms run six
        # times as long. The default reorder window does, despite the
        # emulated processors' stalls.
        echo "export INSTA_WORKSPACE_ROOT='$root' MLV_WALK_LIMIT_MS=60000 MLV_STORM_SCALE=6"
        echo 'mkdir -p /tmp/user && chown 1000:1000 /tmp/user'
        # Where the tests, as root or as uid 1000, say what they skipped.
        echo ': >/tmp/skips; chmod 666 /tmp/skips; export MLV_TEST_SKIPS=/tmp/skips'
        if [ -n "${MLV_TEST_EXPECT:-}" ]; then
            echo "export MLV_TEST_EXPECT='$MLV_TEST_EXPECT'"
        fi
        case $1 in
        user)
            for b in $tests; do
                echo "timeout 1800 setpriv --reuid=1000 --regid=1000 --clear-groups env HOME=/tmp/user $b \
--test-threads=2 >/tmp/out 2>&1 </dev/null"
                echo "echo \"$(basename "$b" | sed 's/-[0-9a-f]*$//'): \$(grep -E '^test result' /tmp/out | tail -1)\""
                echo "grep -E '^test .* FAILED' /tmp/out | head -8; grep -A1 'panicked at' /tmp/out | grep -vE '^(--|note: )' | head -8 | cut -c1-400"
            done
            ;;
        root)
            echo 'cd crates/mlv-testbed'
            for t in ${TESTS:-access allocators annotations drift exceptions forks heap inject launch mappings pointers sharing threads unwind wakeups walk}; do
                b=$(echo "$tests" | grep -E "/$t-[0-9a-f]{16}$" | head -1)
                [ -n "$b" ] || continue
                echo "timeout 1800 '$root/$b' --test-threads=1 >/tmp/out 2>&1 </dev/null"
                echo "echo \"$t: \$(grep -E '^test result' /tmp/out | tail -1)\""
                echo "grep -E '^test .* FAILED' /tmp/out | head -8; grep -A1 'panicked at' /tmp/out | grep -vE '^(--|note: )' | head -8 | cut -c1-400"
            done
            ;;
        run) echo "$2" ;;
        esac
        echo 'cat /tmp/skips'
        echo 'echo "== tests done"'
    } >"$stage/mlv-run.sh"
    chmod +x "$stage/mlv-run.sh"
    rm -f "$dir/tests.img"
    mkfs.ext4 -q -F -L mlvtests -d "$stage" "$dir/tests.img" 1G
}

boot() {
    local log=$dir/console.log
    timeout "${TIMEOUT:-5400}" qemu-system-aarch64 -M virt -cpu "${CPU:-max,pauth-impdef=on}" -smp 4 -m 2048 \
        -nographic -no-reboot -kernel "$dir/Image" \
        -append "console=ttyAMA0 root=/dev/vda rw init=/mlv-init panic=-1 quiet" \
        -drive "file=$dir/root.img,format=raw,if=virtio" -drive "file=$dir/tests.img,format=raw,if=virtio" \
        </dev/null >"$log" 2>&1
    tr -d '\r' <"$log" | sed -n '/^== mlv-arm64 up/,/^== tests done/p' | grep -v '^skipped '
    tr -d '\r' <"$log" | grep '^skipped ' >"$dir/skips"
    "$here/run-tests.sh" skipped "$dir/skips"
    if ! grep -q '^== tests done' "$log"; then
        echo "the machine did not finish (see $log)"
        return 1
    fi
    ! tr -d '\r' <"$log" | grep -qE ': test result: FAILED|: $|^test .* FAILED|panicked at'
}

case ${1:-} in
setup) setup ;;
user | root) (stage "$1") && boot ;;
run) [ $# -ge 2 ] || { echo "usage: $0 run COMMAND"; exit 2; }
    (stage run "$2") && boot ;;
*) echo "usage: $0 setup | user | root | run COMMAND"; exit 2 ;;
esac
