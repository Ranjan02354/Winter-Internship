#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

SEC("xdp")
int monitor_packets(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;

    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    // Only process IPv4 packets
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);

    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    // Extract source IP
    unsigned char *src = (unsigned char *)&ip->saddr;

    // Get timestamp
    unsigned long long timestamp = bpf_ktime_get_ns();

    // Extract protocol
    unsigned int protocol = ip->protocol;

    // Print packet information to kernel trace
    bpf_printk("SRC IP octet1=%d", src[0]);
    bpf_printk("SRC IP octet2=%d", src[1]);
    bpf_printk("SRC IP octet3=%d", src[2]);
    bpf_printk("SRC IP octet4=%d", src[3]);

    bpf_printk("PROTO=%d TIME_NS=%llu", protocol, timestamp);

    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
