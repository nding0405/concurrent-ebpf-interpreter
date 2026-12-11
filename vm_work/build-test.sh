#!/usr/bin/env bash

# Usage: run `./build-test.sh tests/<suite_name>` from vm_work.
# 1. It first compiles each C files into individual objects, the shared maps or gvars
#    are compiled as extern symbols.
# 2. The invokes the libbpf linker to link the objects into a single object (along with
#    the disasm for references), such that the loader can later understand that the maps
#    and gvars are shared across different programs.
set -euo pipefail
cd -- "$(dirname -- "$0")"
usage() { echo "Usage on Patterson: ./build-test.sh tests/<suite>" >&2; exit 2; }
[[ $# == 1 ]] || usage
suite=$1
[[ -d "tests/$suite" ]] && suite=tests/$suite
suite=$(realpath -e -- "$suite") || usage
[[ -d "$suite" && ${suite%/*} == "$PWD/tests" ]] || usage
name=${suite##*/}
state=$PWD/.build/$name
for header in context.h invocation.h; do
    [[ -f "$suite/$header" ]] || { echo "Missing $suite/$header" >&2; exit 1; }
done
shopt -s nullglob
sources=("$suite"/*.c)
(( ${#sources[@]} )) || { echo "No C programs in $suite" >&2; exit 1; }

kernel=$(realpath ..)
mkdir -p "$state"
stage=$(mktemp -d "$state/.stage.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
out=$stage/files
mkdir -p "$out" "$stage/include/linux"
ln -s "$kernel/include/uapi/linux/bpf.h" "$stage/include/linux/bpf.h"
for source in "${sources[@]}"; do
    file=${source##*/}
    object=${file%.c}.o
    # Clang compiles this BPF C source into its own .o file.
    clang -O2 -g -target bpfel -I "/usr/include/$(cc -print-multiarch)" \
        -I "$kernel/tools/testing/selftests/bpf/progs" -c "$source" -o "$out/$object"
    (cd "$out" && llvm-objdump -Sdr --no-show-raw-insn "$object" > "${file%.c}.disasm")
done
bundle=$name.suite.o
[[ ! -e "$out/$bundle" ]] || { echo "Reserved suite object name: $bundle" >&2; exit 1; }
# bpftool invokes the libbpf linker to combine the .o files into one suite object.
bpftool gen object "$stage/$bundle" "$out"/*.o
mv -- "$stage/$bundle" "$out/"
cc -O2 -Wall -Wextra -DVBPF_VM_CAPTURE -I"$stage/include" -I"$suite" \
    -fopenmp harness/harness.c -lbpf -o "$out/harness"

# Publish only after every program, its disassembly, and the harness have built.
(cd "$out" && printf '%s\0' *.{o,disasm}) > "$stage/outputs"
exec 9<"$state"
flock -x 9
# Remove the old runner from its published path before replacing its objects.
if [[ -f "$state/harness" ]]; then mv -- "$state/harness" "$stage/previous-harness"; fi
if [[ -f "$state/outputs" && -f "$stage/previous-harness" ]]; then
    while IFS= read -r -d '' leaf; do
        file=$suite/$leaf
        if [[ ! -e "$out/$leaf" && -f $file && ! $file -nt "$stage/previous-harness" ]]; then
            rm -- "$file"
        fi
    done < "$state/outputs"
fi
mv -f -- "$out"/*.{o,disasm} "$suite/"
mv -f -- "$stage/outputs" "$state/outputs"
mv -f -- "$out/harness" "$state/harness"
printf 'Built %s. In the VM, run: sudo /work/run.sh /work/tests/%q/%q\n' "$name" "$name" "$bundle"
