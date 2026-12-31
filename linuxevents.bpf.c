/* Observe outbound targets. No packet data, arguments, paths or policy hooks. */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_core_read.h>
#include "linuxevents.h"

/* Minimal CO-RE views. The running kernel supplies actual field offsets. */
struct net { struct { __u32 inum; } ns; };
struct nsproxy { struct net *net_ns; };
struct inode { unsigned long i_ino; };
struct dentry { struct { const unsigned char *name; } d_name; };
struct file { struct inode *f_inode; struct { struct dentry *dentry; } f_path; };
struct mm_struct { struct file *exe_file; };
typedef struct { __u32 val; } kuid_t;
struct cred { kuid_t uid, suid, euid, fsuid; };
struct task_struct {
    struct mm_struct *mm;
    struct task_struct *group_leader;
    struct nsproxy *nsproxy;
    const struct cred *cred;
    __u64 start_boottime;
};
struct in6_addr { __u8 bytes[16]; };
struct sock {
    struct {
        __u16 skc_family, skc_num, skc_dport;
        __u32 skc_daddr;
        struct in6_addr skc_v6_daddr;
        struct { struct net *net; } skc_net;
    } __sk_common;
};
struct sk_buff { struct sock *sk; };
union flowi_uli { struct { __u16 sport, dport; } ports; };
struct flowi4 { union flowi_uli uli; __u32 daddr; };
struct flowi6 { union flowi_uli uli; struct in6_addr daddr; };

#define ARRAY(type_name, id) struct { \
    __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); \
    __type(key, __u32); __type(value, struct type_name); \
} id SEC(".maps")
ARRAY(scope, config);
ARRAY(losses, lost);
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} targets SEC(".maps");

static __always_inline int family(const char *s)
{
#define MATCH(name) (__builtin_memcmp(s, name, sizeof(name)) == 0)
    if (MATCH("claude")) return 1;
    if (MATCH("codex")) return 2;
    if (MATCH("amp")) return 3;
    if (MATCH("agy") || MATCH("antigravity")) return 4;
    if (MATCH("opencode")) return 5;
    return 0;
}

static __always_inline int observe(struct sock *sk, void *flow, int udp_version)
{
    __u32 zero = 0;
    struct scope *scope = bpf_map_lookup_elem(&config, &zero);
    if (!scope || !scope->uid || (__u32)bpf_get_current_uid_gid() != scope->uid)
        return 0;

    struct task_struct *task = bpf_get_current_task_btf();
    const struct cred *cred = BPF_CORE_READ(task, cred);
    if (BPF_CORE_READ(cred, uid.val) != scope->uid ||
        BPF_CORE_READ(cred, euid.val) != scope->uid ||
        BPF_CORE_READ(cred, suid.val) != scope->uid ||
        BPF_CORE_READ(cred, fsuid.val) != scope->uid ||
        BPF_CORE_READ(task, nsproxy, net_ns, ns.inum) != scope->netns ||
        BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum) != scope->netns)
        return 0;

    struct file *exe = BPF_CORE_READ(task, mm, exe_file);
    const unsigned char *base = BPF_CORE_READ(exe, f_path.dentry, d_name.name);
    char name[16] = {};
    if (bpf_probe_read_kernel_str(name, sizeof(name), base) <= 0)
        return 0;
    int app = family(name);
    if (!app) return 0;

    struct losses *loss = bpf_map_lookup_elem(&lost, &zero);
    if (!loss) return 0;
    struct target t = {};
    t.app = app;
    t.time = bpf_ktime_get_ns();
    t.pid = bpf_get_current_pid_tgid() >> 32;
    t.start = BPF_CORE_READ(task, group_leader, start_boottime);
    t.inode = BPF_CORE_READ(exe, f_inode, i_ino);
    int err;
    if (!udp_version) {
        t.protocol = 6;
        int af = BPF_CORE_READ(sk, __sk_common.skc_family);
        t.local = BPF_CORE_READ(sk, __sk_common.skc_num);
        t.remote = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
        if (af == 2) {
            t.version = 4;
            err = bpf_core_read(t.address, 4, &sk->__sk_common.skc_daddr);
        } else if (af == 10) {
            t.version = 6;
            err = bpf_core_read(t.address, 16, &sk->__sk_common.skc_v6_daddr);
        } else goto unresolved;
    } else {
        t.protocol = 17;
        t.version = udp_version;
        if (udp_version == 4) {
            struct flowi4 *v4 = flow;
            t.local = bpf_ntohs(BPF_CORE_READ(v4, uli.ports.sport));
            t.remote = bpf_ntohs(BPF_CORE_READ(v4, uli.ports.dport));
            err = bpf_core_read(t.address, 4, &v4->daddr);
        } else {
            struct flowi6 *v6 = flow;
            t.local = bpf_ntohs(BPF_CORE_READ(v6, uli.ports.sport));
            t.remote = bpf_ntohs(BPF_CORE_READ(v6, uli.ports.dport));
            err = bpf_core_read(t.address, 16, &v6->daddr);
        }
    }
    if (err || !t.local || !t.remote || !t.start || !t.inode || !t.pid)
        goto unresolved;
    if (bpf_ringbuf_output(&targets, &t, sizeof(t), 0))
        __sync_fetch_and_add(&loss->dropped, 1);
    return 0;
unresolved:
    __sync_fetch_and_add(&loss->unresolved, 1);
    return 0;
}

SEC("fentry/tcp_connect")
int tcp_target(__u64 *ctx)
{
    return observe((void *)ctx[0], 0, 0);
}

SEC("fentry/udp_send_skb")
int udp4_target(__u64 *ctx)
{
    struct sk_buff *skb = (void *)ctx[0];
    return observe(BPF_CORE_READ(skb, sk), (void *)ctx[1], 4);
}

SEC("fentry/udp_v6_send_skb")
int udp6_target(__u64 *ctx)
{
    struct sk_buff *skb = (void *)ctx[0];
    return observe(BPF_CORE_READ(skb, sk), (void *)ctx[1], 6);
}

char hw_license[] SEC("license") = "GPL";
