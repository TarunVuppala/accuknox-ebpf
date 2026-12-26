# AccuKnox Golang Developer Trainee: eBPF assignment

eBPF programs in C, loaded by small Go programs with [cilium/ebpf](https://github.com/cilium/ebpf).

| Problem | Program | How |
|---|---|---|
| 1. Drop TCP packets on a port (4040, can be changed while it runs) | [`bpf/portdrop.bpf.c`](bpf/portdrop.bpf.c), [`cmd/portdrop`](cmd/portdrop/main.go) | XDP, the port is in a map |
| 2. `myprocess` may use TCP port 4040 only | [`bpf/procport.bpf.c`](bpf/procport.bpf.c), [`cmd/procport`](cmd/procport/main.go) | sockets are labelled when they are created, packets are filtered by the label |
| 3. Explain the code snippet | [`ANSWERS.md`](ANSWERS.md), [`snippet/`](snippet) | |

## Run it

Needs Linux (tested on kernel 6.18, Ubuntu 24.04 in WSL2), Go and root. clang is only needed to change the C code (`make generate`).

```sh
make build
sudo ./bin/portdrop -iface lo -port 4040     # type another port and Enter to change it
sudo ./bin/procport -name myprocess -port 4040
```

To try it by hand, start two servers with `nc -lk 127.0.0.1 4040` and `nc -lk 127.0.0.1 8080`, and connect with
`nc -zv -w2 127.0.0.1 4040`. For problem 2, copy `nc` to a file called `myprocess`: the kernel then knows it under that name.

`sudo make test` checks everything: made-up packets against the XDP program (`BPF_PROG_TEST_RUN`), then real connections (`test.sh`).

## Problem 1: why XDP and a map

XDP runs as soon as a packet arrives, before the kernel builds its own packet structure, so a dropped packet costs very little.
The program checks each header against the end of the packet, handles IPv4 (with IP options) and IPv6, compares the
destination port with the one in the `blocked_port` map, and counts the drops. The Go program writes the map. A new port
works from the next packet on, nothing is loaded again.

## Problem 2: how a packet finds its process

A packet carries no process name, and an XDP or tc program often runs in an interrupt where the "current process" is some
other one. Reading the name there would give wrong answers. The socket is the link between the two:

1. `cgroup/sock_create` runs inside the process that calls `socket()`. If the name matches, the socket gets a label (socket storage).
2. `cgroup_skb/egress` and `cgroup_skb/ingress` see every packet with its socket. No label: let it through. With a label: only TCP
   with port 4040 passes, everything else is dropped and counted.
3. A server's accepted connections get the label from the listening socket (`BPF_F_CLONE`).

So this works for clients and servers, IPv4 and IPv6, and UDP is dropped as well.

## Limits

- XDP sees incoming packets only. To stop outgoing ones too, a tc egress program would be needed.
- IPv6 extension headers are not followed.
- Problem 2 labels sockets when they are created: those opened before the start, or passed on by a process with another name, are not
  covered. A thread that gives itself another name is seen under that name.
- UDP is dropped, so `myprocess` cannot look up host names. The task asks for this ("all other ports"); a real policy would allow DNS.
- A name is easy to change, so it is no security boundary. A real product would check the path of the program or its hash.
- `myprocess` can use 4040 as its own port and connect from there to another one. That counts as traffic at 4040 here.
