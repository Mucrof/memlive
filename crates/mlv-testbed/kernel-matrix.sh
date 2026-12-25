#!/bin/bash
# kernel-matrix.sh [KERNEL...]: the root tests on other kernels, in virtual
# machines.
#
# For each kernel (by default this machine's own, then 6.12 and 6.6, two
# long-term ones, downloaded by virtme-ng from Ubuntu's mainline builds;
# "host" names this machine's), boots it with virtme-ng over this machine's
# own files and runs the root test binaries of mlv-testbed in it, as root,
# one after the other. 6.6 has neither PAGEMAP_SCAN nor PROCMAP_QUERY, so
# it also checks what memlive does without them. Prints each test's
# result, the end of what a failed one printed, and the tests that skipped,
# by need (run-tests.sh), and exits with a failure if one fails.
# MLV_TEST_EXPECT reaches the tests, so that a test that skips for a need it
# names fails instead (see run-tests.sh).
#
# Needs virtme-ng (qemu with KVM), sudo, network access for the kernels,
# and the tests built first: cargo test -p mlv-testbed --release --no-run
# TESTS="drift walk" limits the tests run; MEMORY sets the machine's memory
# (default 1500M: the host has little).
set -u
here=$(cd "$(dirname "$0")" && pwd)
kernels=("$@")
[ ${#kernels[@]} -eq 0 ] && kernels=(host v6.12 v6.6)
tests=${TESTS:-"access allocators annotations callers drift exceptions forks heap inject launch mappings pointers sharing
threads unwind walk"}
binaries=""
for t in $tests; do
    b=$(ls -t "$here"/../../target/release/build/mlv-testbed/*/out/"$t"-[0-9a-f]* 2>/dev/null | grep -v '\.d$' |
        while read -r f; do [ -x "$f" ] && echo "$f"; done | head -1)
    [ -n "$b" ] || { echo "no test binary for $t: cargo test -p mlv-testbed --release --no-run"; exit 2; }
    binaries="$binaries $(readlink -f "$b")"
done
# The commands run in the machine, in a file it sees at the same path: a
# long command given to vng goes through the kernel's command line, which
# cuts it short.
runner=$(mktemp -p "${MATRIX_DIR:-$HOME}" mlv-kernel-matrix.XXXXXX)
trap 'rm -f "$runner" "$runner.skips"' EXIT
{
    echo 'uname -r'
    # Starting eBPF tracing takes seconds in a machine, whose traps cost a
    # nested exit each: the walk test's limit on attaching is set for the
    # machine memlive is developed on.
    echo 'export MLV_WALK_LIMIT_MS=10000'
    echo ': >/tmp/mlv-skips; export MLV_TEST_SKIPS=/tmp/mlv-skips'
    if [ -n "${MLV_TEST_EXPECT:-}" ]; then
        echo "export MLV_TEST_EXPECT='$MLV_TEST_EXPECT'"
    fi
    for b in $binaries; do
        n=$(basename "$b")
        # A test that hangs (none should) is stopped after ten minutes and
        # counted as failed.
        # The output goes to a file, not a pipe: a child a test left running
        # would keep a pipe open.
        echo "timeout 600 $b --test-threads=1 >/tmp/mlv-test.out 2>&1 </dev/null"
        echo "r=\$(grep -E '^test result' /tmp/mlv-test.out); echo \"${n%-*}: \${r:-no result}\""
        # The reason is gone with the machine, and a rare failure may not
        # come again.
        echo "case \$r in 'test result: ok'*) ;; *) tail -n 60 /tmp/mlv-test.out | sed 's/^/  | /' ;; esac"
    done
    echo 'cat /tmp/mlv-skips'
} >"$runner"
status=0
for k in "${kernels[@]}"; do
    run=(-r)
    [ "$k" != host ] && run=(-r "$k")
    echo "== kernel $k"
    # vng wants a terminal, which a job in the background has not: script
    # gives it one.
    out=$(timeout 3600 script -qec "sudo vng ${run[*]} --memory ${MEMORY:-1500M} -p 2 --cwd $here --exec 'sh $runner'" \
        /dev/null </dev/null 2>&1 | tr -d '\r')
    echo "$out" | grep -E '^  \| |[0-9]+\.[0-9]+\.[0-9]+-|: test result|: no result'
    echo "$out" | grep '^skipped ' >"$runner.skips"
    "$here/run-tests.sh" skipped "$runner.skips"
    if ! echo "$out" | grep -q ': test result' || echo "$out" | grep -qE ': no result|test result: FAILED'; then
        status=1
    fi
done
exit $status
