#!/bin/bash
# End-to-end test on the loopback interface with real connections. Needs root and nc (netcat-openbsd).
cd "$(dirname "$0")" || exit 1
[ "$(id -u)" = 0 ] || { echo "run it with sudo"; exit 1; }
tmp=$(mktemp -d); bad=0; pids=()
cp "$(readlink -f "$(command -v nc)")" "$tmp/myprocess" # the same program under the name we filter
trap 'kill "${pids[@]}" 2>/dev/null; rm -rf "$tmp"' EXIT

serve() { "$@" >/dev/null 2>&1 & pids+=($!); }
check() { # check <yes|no> <what> <command...>: does the connection work?
	local want=$1 what=$2 got=no; shift 2
	timeout 3 "$@" >/dev/null 2>&1 </dev/null && got=yes
	if [ $got = "$want" ]; then echo "ok    $what: $got"; else echo "WRONG $what: $got, expected $want"; bad=1; fi
}
for p in 4040 8080; do serve nc -lk 127.0.0.1 $p; serve nc -lk ::1 $p; done
sleep 0.5

echo "--- problem 1: drop one port"
check yes "4040 before the start" nc -z 127.0.0.1 4040
check yes "4040 over IPv6 before the start" nc -z ::1 4040
mkfifo "$tmp/in"; ./bin/portdrop <"$tmp/in" 2>"$tmp/log" & main=$!; pids+=($main); exec 3>"$tmp/in"; sleep 1
check no  "4040" nc -z 127.0.0.1 4040
check no  "4040 over IPv6" nc -z ::1 4040
check yes "8080" nc -z 127.0.0.1 8080
echo 8080 >&3; sleep 0.3
check yes "4040 after changing the port to 8080" nc -z 127.0.0.1 4040
check no  "8080 after changing the port to 8080" nc -z 127.0.0.1 8080
kill -INT $main; wait $main 2>/dev/null; exec 3>&-
check yes "8080 after the stop" nc -z 127.0.0.1 8080

echo "--- problem 2: one port for one process name"
./bin/procport 2>>"$tmp/log" & main=$!; pids+=($main); sleep 1
check yes "myprocess to 4040" "$tmp/myprocess" -z 127.0.0.1 4040
check yes "myprocess to 4040 over IPv6" "$tmp/myprocess" -z ::1 4040
check no  "myprocess to 8080" "$tmp/myprocess" -z 127.0.0.1 8080
check no  "myprocess to 8080 over IPv6" "$tmp/myprocess" -z ::1 8080
check yes "another process to 8080" nc -z 127.0.0.1 8080
check yes "another process to 8080 over IPv6" nc -z ::1 8080
serve bash -c "nc -ul 127.0.0.1 9999 >$tmp/udp"; sleep 0.3
echo from-myprocess | timeout 1 "$tmp/myprocess" -u 127.0.0.1 9999 2>/dev/null
check no  "UDP from myprocess arrives" grep -q from-myprocess "$tmp/udp"
echo from-nc | timeout 1 nc -u 127.0.0.1 9999
check yes "UDP from another process arrives" grep -q from-nc "$tmp/udp"
kill "${pids[0]}"; sleep 0.2
serve "$tmp/myprocess" -lk 127.0.0.1 4040; serve "$tmp/myprocess" -lk 127.0.0.1 7070; sleep 0.4
check yes "myprocess as a server on 4040" nc -z 127.0.0.1 4040
check no  "myprocess as a server on 7070" nc -z 127.0.0.1 7070
kill -INT $main; wait $main 2>/dev/null
check yes "myprocess to 8080 after the stop" "$tmp/myprocess" -z 127.0.0.1 8080

echo "--- what the programs said"; cat "$tmp/log"
[ $bad = 0 ] && echo "ALL OK"; exit $bad
