// Problem 1: drop TCP packets sent to one port. The port is read from a map, so user space can change it at any time.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

// One slot: the port to block, in host byte order.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u16);
} blocked_port SEC(".maps");

// How many packets were dropped. One counter per CPU, so no locking is needed.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} dropped SEC(".maps");

SEC("xdp")
int drop_port(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	struct tcphdr *tcp;

	// The verifier only accepts a read after a check that it stays inside the packet.
	if ((void *)(eth + 1) > end)
		return XDP_PASS;

	if (eth->h_proto == bpf_htons(ETH_P_IP)) {
		struct iphdr *ip = (void *)(eth + 1);

		if ((void *)(ip + 1) > end || ip->protocol != IPPROTO_TCP || ip->ihl < 5)
			return XDP_PASS;
		// Only the first fragment carries the TCP header.
		if (ip->frag_off & bpf_htons(0x1fff))
			return XDP_PASS;
		// ihl counts 4-byte words, so this also works when the IP header has options.
		tcp = (void *)ip + ip->ihl * 4;
	} else if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip6 = (void *)(eth + 1);

		if ((void *)(ip6 + 1) > end || ip6->nexthdr != IPPROTO_TCP)
			return XDP_PASS;
		tcp = (void *)(ip6 + 1);
	} else {
		return XDP_PASS;
	}
	if ((void *)(tcp + 1) > end)
		return XDP_PASS;

	__u32 key = 0;
	__u16 *port = bpf_map_lookup_elem(&blocked_port, &key);
	if (!port || tcp->dest != bpf_htons(*port))
		return XDP_PASS;

	__u64 *count = bpf_map_lookup_elem(&dropped, &key);
	if (count)
		(*count)++;
	return XDP_DROP;
}
