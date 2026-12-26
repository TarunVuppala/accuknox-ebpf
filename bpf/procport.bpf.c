// Problem 2: a process with a given name may use one TCP port only. All its other packets are dropped.
//
// A packet does not know which process it belongs to. A socket does: it is created by the process itself. So
//   1. when a socket is created, the process name is checked and the socket gets a label;
//   2. for every packet, the label of its socket decides.
#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

#define COMM_LEN 16 // the kernel keeps at most 15 letters of a process name

struct config {
	char comm[COMM_LEN];
	__u16 port;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct config);
} settings SEC(".maps");

// The label, stored on the socket. BPF_F_CLONE: a connection accepted by a labelled listener gets the label too.
struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_CLONE);
	__type(key, int);
	__type(value, __u8);
} labelled SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} dropped SEC(".maps");

// Runs inside the process that calls socket(), so its name can be trusted here.
SEC("cgroup/sock_create")
int label_socket(struct bpf_sock *sk)
{
	__u32 key = 0;
	struct config *cfg = bpf_map_lookup_elem(&settings, &key);
	char comm[COMM_LEN] = {};

	if (!cfg || bpf_get_current_comm(comm, sizeof(comm)))
		return 1;
	for (int i = 0; i < COMM_LEN; i++) {
		if (comm[i] != cfg->comm[i])
			return 1;
		if (!comm[i])
			break;
	}
	__u8 yes = 1;
	bpf_sk_storage_get(&labelled, sk, &yes, BPF_SK_STORAGE_GET_F_CREATE);
	return 1; // the socket itself is always allowed
}

// 1 = let it through, 0 = drop. skb->data starts at the IP header here.
static __always_inline int decide(struct __sk_buff *skb, int outgoing)
{
	struct bpf_sock *sk = skb->sk;
	__u32 key = 0;

	if (!sk || !(sk = bpf_sk_fullsock(sk)) || !bpf_sk_storage_get(&labelled, sk, 0, 0))
		return 1; // not our process
	struct config *cfg = bpf_map_lookup_elem(&settings, &key);
	if (!cfg)
		return 1;

	__u8 proto = 0;
	__u32 offset = 0;
	struct tcphdr tcp;

	if (skb->protocol == bpf_htons(0x0800)) {
		struct iphdr ip;
		if (!bpf_skb_load_bytes(skb, 0, &ip, sizeof(ip))) {
			proto = ip.protocol;
			offset = ip.ihl * 4;
		}
	} else if (skb->protocol == bpf_htons(0x86DD)) {
		struct ipv6hdr ip6;
		if (!bpf_skb_load_bytes(skb, 0, &ip6, sizeof(ip6))) {
			proto = ip6.nexthdr;
			offset = sizeof(ip6);
		}
	}
	if (proto == IPPROTO_TCP && !bpf_skb_load_bytes(skb, offset, &tcp, sizeof(tcp))) {
		__be16 allowed = bpf_htons(cfg->port);
		// As a client the other side has the port, as a server our own side has it.
		__be16 remote = outgoing ? tcp.dest : tcp.source;
		__be16 local = outgoing ? tcp.source : tcp.dest;
		if (remote == allowed || local == allowed)
			return 1;
	}
	__u64 *count = bpf_map_lookup_elem(&dropped, &key);
	if (count)
		(*count)++;
	return 0;
}

SEC("cgroup_skb/egress")
int filter_out(struct __sk_buff *skb)
{
	return decide(skb, 1);
}

SEC("cgroup_skb/ingress")
int filter_in(struct __sk_buff *skb)
{
	return decide(skb, 0);
}
