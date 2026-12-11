#!/usr/bin/env bash
# Always run inside of the VM!
# Usage: sudo /work/run.sh -n 5 /work/tests/shared_map/shared_map.suite.o
set -euo pipefail
umask 077
root=$(cd -- "$(dirname -- "$0")" && pwd -P)
echo 'Please run ./build-test.sh tests/<suite> on Patterson before running the suite.' >&2

usage() { echo "Usage in the VM: sudo /work/run.sh [-n repetitions] /work/tests/<suite>/<suite>.suite.o" >&2; exit 2; }
runs=1
while getopts ':n:' opt; do
    case "$opt" in n) runs=$OPTARG ;; *) usage ;; esac
done
shift "$((OPTIND - 1))"
[[ $# -eq 1 && $runs =~ ^[1-9][0-9]*$ && $(printf '%d' "$runs" 2>/dev/null) == "$runs" ]] || usage

obj=$(realpath -e -- "$1") || usage
suite_dir=${obj%/*}
suite=${suite_dir##*/}
bundle=$suite.suite.o
[[ -f $obj && $1 == *.o && $obj == "$root/tests/$suite/$bundle" ]] || usage
state=$root/.build/$suite
[[ -x "$state/harness" ]] || usage
[[ $(systemd-detect-virt) == kvm ]] || { echo 'Run run.sh inside the BPF VM.' >&2; exit 1; }
if [[ -r /proc/config.gz ]]; then
    zgrep -qx 'CONFIG_INIT_STACK_ALL_ZERO=y' /proc/config.gz
else
    grep -qx 'CONFIG_INIT_STACK_ALL_ZERO=y' "/boot/config-$(uname -r)"
fi || { echo 'The running kernel must use CONFIG_INIT_STACK_ALL_ZERO=y.' >&2; exit 1; }

# Reserve the lowest free ID across completed and in-progress batches.
results=$root/results
mkdir -p "$results" "$state/locks"
for ((id=1; ; id++)); do
    exec 9>>"$state/locks/$id"
    flock -xn 9 || continue
    prefix=$results/${suite}_${id}_
    for batch in "$prefix"*; do
        if [[ -d $batch && ${batch#"$prefix"} =~ ^[1-9][0-9]*$ ]]; then continue 2; fi
    done
    break
done
dest=$results/${suite}_${id}_$runs

work=$(mktemp -d "$state/.run.XXXXXXXX")
trace=/sys/kernel/tracing/instances/bpf-${work##*.}
reader=
cleanup() {
    if [[ -n $reader ]]; then kill "$reader" 2>/dev/null || :; wait "$reader" 2>/dev/null || :; fi
    rm -rf -- "$work"
    if [[ -d $trace ]]; then rmdir "$trace"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cd -- "$work"
mkdir batch "$trace"
# The builder publishes the harness last. Keep its matching object for this batch.
ln -- "$state/harness" harness
cp -- "$obj" "$bundle"
if [[ ! harness -ef "$state/harness" ]]; then
    echo "The suite was rebuilt during startup. Please retry after build-test.sh finishes." >&2
    exit 1
fi
for option in noraw nohex nobin markers; do echo "$option" > "$trace/trace_options"; done
echo mono_raw > "$trace/trace_clock"
echo 1 > "$trace/events/bpf_interpreter/enable"
echo 1 > "$trace/tracing_on"

for ((r=0; r<runs; r++)); do
    run=batch/run$((r + 1))
    mkdir "$run"
    awk '/BPF_HARNESS_BEGIN$/ {active=1; next}
         /BPF_HARNESS_DONE$/ {exit}
         active && /\[LOST [0-9]+ EVENTS?\]/ {exit 1}
         active {print}' \
        "$trace/trace_pipe" > events 9>&- &
    reader=$!
    env -u OMP_PLACES OMP_DYNAMIC=false OMP_PROC_BIND=close GOMP_CPU_AFFINITY=0-7 \
        ./harness "$run/.dump" "$run/.raw" "$bundle" > final 3>"$trace/trace_marker" 9>&-
    wait "$reader"
    reader=

    python3 "$root/format-log.py" final events "$run" > "$run/.log"
done

mv -T -- batch "$dest"
echo "Capture saved to results/${dest##*/}"
