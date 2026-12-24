#!/bin/bash
# run-tests.sh user | root [TEST...] | skipped FILE: memlive's tests on this
# machine, with the tests that skipped listed by name and by what they
# lacked.
#
# user runs every test that needs no root, `cargo test --workspace
# --release`, as the user who runs the script. root builds the tests that
# need root, then runs each test binary under sudo, from its package's
# directory, one test at a time (they share the machine's eBPF and tracing).
# TEST names the binaries root runs, as listed below (default: all).
#
# A test that cannot run here passes, since libtest has no other result,
# and writes a line saying why to the file MLV_TEST_SKIPS names
# (mlv-testkit). This script names that file, lists its lines by need at the
# end, and fails if a test failed. `skipped FILE` lists such a file alone,
# for the scripts that run the tests elsewhere.
#
# MLV_TEST_EXPECT, a comma-separated list of needs or "all", makes a test
# that skips for one of them fail instead: on a machine that should run
# everything, `MLV_TEST_EXPECT=all run-tests.sh root` fails when a test was
# left out for want of something the machine should have. "all" leaves out
# root, a user, sudo and the platform, which no machine installs.
#
# The other MLV_ variables of the caller's environment reach the tests under
# sudo too (MLV_WALK_LIMIT_MS, MLV_STORM_SCALE, ...). Each binary run as root
# may take TEST_TIMEOUT (default 15m). Needs python3 and, for root, sudo.
set -u
here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../.." && pwd)

# The tests that need root, or whose behaviour differs as root, by binary:
# mlv-testbed's, the root package's, the unit tests of mlv-proc and mlv-trace,
# and mlv-proc's tests of a live process.
root_tests="access allocators annotations computer contents doctor drift exceptions forks heap inject launch leaks mappings
names pointers sharing threads unwind untrusted wakeups walk again attach attach_name capabilities demo environment
exit_report exits faults find_serve foreground leak_scan loader messages ordinary pages printable python record run_as
serve signals stalled_terminal view mlv_proc mlv_trace live_process residency"

# Lists the skip lines of FILE, by need, with their counts.
skipped() {
    [ -s "$1" ] || { echo "== skipped: none"; return; }
    sort -u "$1" | awk '
        {
            # skipped BINARY::TEST[, in part] [NEED]: WHY
            at = index($0, " ["); to = index($0, "]: ")
            if (!at || to < at) { other[++o] = $0; next }
            need = substr($0, at + 2, to - at - 2)
            test = substr($0, 9, at - 9)
            if (test ~ /, in part$/) parts++; else tests++
            if (!(need in n)) needs[++k] = need
            n[need]++
            lines[need] = lines[need] "  " test ": " substr($0, to + 3) "\n"
        }
        END {
            printf "== skipped: %d tests, and %d parts of tests\n", tests, parts
            # By need, in the order of their names.
            for (i = 2; i <= k; i++)
                for (j = i; j > 1 && needs[j - 1] > needs[j]; j--) {
                    t = needs[j]; needs[j] = needs[j - 1]; needs[j - 1] = t
                }
            for (i = 1; i <= k; i++) printf "%s (%d):\n%s", needs[i], n[needs[i]], lines[needs[i]]
            for (i = 1; i <= o; i++) print "  " other[i]
        }'
}

case ${1:-} in
user | root) mode=$1; shift ;;
skipped)
    [ $# -eq 2 ] || { echo "usage: $0 skipped FILE"; exit 2; }
    skipped "$2"
    exit 0
    ;;
*) echo "usage: $0 user | root [TEST...] | skipped FILE"; exit 2 ;;
esac

work=$(mktemp -d -t memlive-tests.XXXXXX)
skips=$work/skips
: >"$skips"
chmod 666 "$skips"
cd "$top" || exit 2
status=0

if [ "$mode" = user ]; then
    [ $# -eq 0 ] || { echo "user runs every test: no TEST"; exit 2; }
    log=$work/user.log
    # Every binary, past the first that fails.
    MLV_TEST_SKIPS=$skips cargo test --workspace --release --no-fail-fast >"$log" 2>&1 || status=1
    grep -E '^error|^test .* FAILED|panicked at|^test result: FAILED' "$log" | head -40
    awk '/^test result/ { p += $4; f += $6 } END { printf "== %d passed, %d failed\n", p, f }' "$log"
    grep -q '^test result' "$log" || { echo "no test ran (see $log)"; status=1; }
else
    names=${*:-$root_tests}
    # The test binaries cargo builds, by name, with the directory of their
    # package, from its messages: each test's name (heap), and a library's
    # unit tests by the library's (mlv_proc).
    list=$(cargo test -p mlv-testbed -p memlive -p mlv-proc -p mlv-trace --release --no-run --message-format=json |
        python3 -I -c '
import json, os, sys
for line in sys.stdin:
    try:
        m = json.loads(line)
    except ValueError:
        continue
    if m.get("reason") != "compiler-artifact" or not m.get("executable"):
        continue
    kind = m["target"]["kind"]
    if "test" in kind or ("lib" in kind and m["profile"]["test"]):
        print(m["target"]["name"], m["executable"], os.path.dirname(m["manifest_path"]))
')
    [ -n "$list" ] || { echo "the tests could not be built"; exit 1; }
    # What the tests read from the environment, through sudo, which drops it.
    vars=("MLV_TEST_SKIPS=$skips" "MLV_TEST_EXPECT=${MLV_TEST_EXPECT:-}")
    for name in $(compgen -e | grep '^MLV_' | grep -vE '^MLV_TEST_(SKIPS|EXPECT)$'); do
        vars+=("$name=${!name}")
    done
    for t in $names; do
        bin="" dir=""
        read -r bin dir < <(echo "$list" | awk -v t="$t" '$1 == t { print $2, $3; exit }')
        if [ -z "${bin:-}" ]; then
            echo "== $t: no such test binary"
            status=1
            continue
        fi
        log=$work/$t.log
        start=$(date +%s)
        (cd "$dir" && sudo env "${vars[@]}" timeout --kill-after=30s "${TEST_TIMEOUT:-15m}" "$bin" \
            --test-threads=1 </dev/null >"$log" 2>&1) || status=1
        result=$(grep -E '^test result' "$log" | tail -1)
        echo "== $t: ${result:-no result} ($(($(date +%s) - start)) s)"
        [ -n "$result" ] || status=1
        grep -E '^test .* FAILED|panicked at' "$log" | head -8 | cut -c1-300
    done
fi

skipped "$skips"
echo "(output of each binary in $work)"
exit $status
