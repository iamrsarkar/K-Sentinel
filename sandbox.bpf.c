/*
 * sandbox_final.bpf.c — COMBINED XDP (Network) + LSM (Files)
 * Blocks unwanted directories AND unwanted websites.
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "GPL";

// =====================================================
// CONFIGURATION
// =====================================================
#define TARGET_UID 1000     // User 'rsarkar'
#define MAX_PATH_SIZE 256

#define ETH_P_IP    0x0800
#define ETH_P_IPV6  0x86DD
#define ETH_P_ARP   0x0806
#define IPPROTO_UDP 17

// =====================================================
// MAPS (Network Whitelists)
// =====================================================
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);     // IPv4 addr
    __type(value, __u32);   // dummy
} allowed_v4 SEC(".maps");

struct ipv6_key {
    __u8 addr[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct ipv6_key);
    __type(value, __u32);
} allowed_v6 SEC(".maps");

// =====================================================
// HELPER: String Prefix Check
// =====================================================
static __always_inline int str_has_prefix(const char *str, const char *prefix) {
    for (int i = 0; i < MAX_PATH_SIZE; i++) {
        char p = prefix[i];
        if (p == '\0') return 1; 
        if (str[i] != p) return 0; 
    }
    return 0;
}

// =====================================================
// PROGRAM 1: LSM (Directory Blocking)
// =====================================================
SEC("lsm/file_open")
int BPF_PROG(restrict_dirs, struct file *file) {
    __u32 uid;
    char path[MAX_PATH_SIZE];

    // 1. Check UID
    uid = bpf_get_current_uid_gid();
    if (uid != TARGET_UID) return 0; // Let root/others pass

    // 2. Get Path
    int ret = bpf_d_path(&file->f_path, path, sizeof(path));
    if (ret < 0) return 0; // Fail safe

    // 3. SYSTEM ALLOW LIST (Crucial for OS stability)
    if (str_has_prefix(path, "/usr") || 
        str_has_prefix(path, "/bin") || 
        str_has_prefix(path, "/lib") ||
        str_has_prefix(path, "/etc") ||
        str_has_prefix(path, "/dev") || 
        str_has_prefix(path, "/sys") || 
        str_has_prefix(path, "/proc") ||
        str_has_prefix(path, "/run") ||
        str_has_prefix(path, "/tmp") ||
        str_has_prefix(path, "/var")) { 
        return 0; 
    }

    // 4. USER SPECIFIC ALLOW LIST
    // Allow Documents
    if (str_has_prefix(path, "/home/rsarkar/Documents")) return 0; 
    // Allow the sandbox folder itself (so you can run this code!)
    if (str_has_prefix(path, "/home/rsarkar/mysandbox")) return 0; 
    // Allow standard hidden config files in home (optional, prevents GUI crashes)
    if (str_has_prefix(path, "/home/rsarkar/.")) return 0;

    // 5. DENY EVERYTHING ELSE
    bpf_printk("BLOCK FILE: %s\n", path);
    return -13; // Permission Denied
}

// =====================================================
// PROGRAM 2: XDP (Network Firewall)
// =====================================================
SEC("xdp")
int firewall(struct xdp_md *ctx)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;

    if ((void*)eth + sizeof(*eth) > data_end) return XDP_PASS;

    // Allow ARP (Critical for connectivity)
    if (eth->h_proto == bpf_htons(ETH_P_ARP)) return XDP_PASS;

    // IPv4 Logic
    if (eth->h_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = (void*)eth + sizeof(*eth);
        if ((void*)ip + sizeof(*ip) > data_end) return XDP_PASS;

        // Allow DNS (UDP port 53) so you can resolve "google.com"
        if (ip->protocol == IPPROTO_UDP) {
            struct udphdr *udp = (void*)ip + sizeof(*ip);
            if ((void*)udp + sizeof(*udp) <= data_end) {
                if (udp->source == bpf_htons(53) || udp->dest == bpf_htons(53))
                    return XDP_PASS;
            }
        }

        __u32 dst = ip->daddr;
        __u32 src = ip->saddr;

        // Check Allow Lists
        if (bpf_map_lookup_elem(&allowed_v4, &dst)) return XDP_PASS;
        if (bpf_map_lookup_elem(&allowed_v4, &src)) return XDP_PASS;

        return XDP_DROP;
    }

    // IPv6 Logic
    if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6 = (void*)eth + sizeof(*eth);
        if ((void*)ip6 + sizeof(*ip6) > data_end) return XDP_PASS;

        struct ipv6_key key = {};
        __builtin_memcpy(key.addr, &ip6->daddr, 16);
        if (bpf_map_lookup_elem(&allowed_v6, &key)) return XDP_PASS;

        __builtin_memcpy(key.addr, &ip6->saddr, 16);
        if (bpf_map_lookup_elem(&allowed_v6, &key)) return XDP_PASS;

        return XDP_DROP;
    }

    return XDP_DROP;
}
