#!/bin/bash
# What the video shows: every command is printed, then really run. Needs root and nc.
cd "$(dirname "$0")" || exit 1
say() { printf '\n\033[1;36m# %s\033[0m\n' "$*"; sleep 1.5; }
run() { printf '\033[1;32m$\033[0m %s\n' "$*"; sleep 0.8; eval "$*"; sleep 1.2; }
trap 'kill $(jobs -p) 2>/dev/null; rm -f myprocess newport' EXIT

say "AccuKnox assignment: drop packets with eBPF and Go"
run "uname -r"
run "go build -o bin/ ./cmd/..."
say "Two servers to connect to, on ports 4040 and 8080"
run "nc -lk 127.0.0.1 4040 >/dev/null & nc -lk 127.0.0.1 8080 >/dev/null &"
run "nc -zv 127.0.0.1 4040"
run "nc -zv 127.0.0.1 8080"

say "Problem 1: drop TCP packets to port 4040"
run "mkfifo newport; ./bin/portdrop -iface lo -port 4040 <>newport &"; one=$!
run "nc -zv -w3 127.0.0.1 4040"
run "nc -zv -w3 127.0.0.1 8080"
say "Change the port from user space while it runs"
run "echo 8080 >newport"
run "nc -zv -w3 127.0.0.1 4040"
run "nc -zv -w3 127.0.0.1 8080"
run "kill -INT $one"
run "nc -zv -w3 127.0.0.1 8080"

say "Problem 2: a process called myprocess may use port 4040 only"
run "cp \$(readlink -f \$(which nc)) myprocess"
run "./bin/procport -name myprocess -port 4040 &"; two=$!
run "./myprocess -zv -w3 127.0.0.1 4040"
run "./myprocess -zv -w3 127.0.0.1 8080"
say "The same connection from another process still works"
run "nc -zv -w3 127.0.0.1 8080"
run "kill -INT $two"
run "./myprocess -zv -w3 127.0.0.1 8080"

say "Problem 3: why HERE1 is (almost) never printed"
run "go build -o bin/snippet ./snippet && ./bin/snippet; ./bin/snippet; ./bin/snippet"
run "./snippet/count.sh 500"
say "Done. The explanations are in README.md and ANSWERS.md"
sleep 2
