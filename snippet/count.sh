#!/bin/bash
# How often does each version print HERE1? Usage: count.sh [runs]
cd "$(dirname "$0")" || exit 1
runs=${1:-2000}; dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
go build -o "$dir/original" . && go build -o "$dir/fixed" ./fixed || exit 1
for v in original fixed; do
	n=0; for ((i = 0; i < runs; i++)); do [[ $("$dir/$v") == *HERE1* ]] && ((n++)); done
	echo "$v: HERE1 printed in $n of $runs runs"
done
