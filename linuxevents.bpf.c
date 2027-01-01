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
struct dentry { struct dentry *d_parent; struct { const unsigned char *name; } d_name; };
struct file { struct inode *f_inode; struct { struct dentry *dentry; } f_path; };
struct mm_struct { struct file *exe_file; };
typedef struct { __u32 val; } kuid_t;
struct cred { kuid_t uid, suid, euid, fsuid; };
struct task_struct {
    struct mm_struct *mm;
    struct task_struct *group_leader;
    struct nsproxy *nsproxy;
    const struct cred *cred;
    __u64 start_boottime, self_exec_id;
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
struct sk_buff {
    struct sock *sk;
    __u32 len;
    __u16 transport_header;
    unsigned char *head, *data;
};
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

/* Store only a temporary join key on matched outbound TCP sockets.
   The task executing a later state transition can be unrelated. */
struct attempt { __u64 time; __u32 thread; };
struct {
    __uint(type, BPF_MAP_TYPE_SK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct attempt);
} connects SEC(".maps");

static __always_inline int family(const char *s)
{
#define MATCH(name) (__builtin_memcmp(s, name, sizeof(name)) == 0)
    if (MATCH("claude")) return 1;
    if (MATCH("codex")) return 2;
    if (MATCH("amp")) return 3;
    if (MATCH("agy") || MATCH("antigravity")) return 4;
    if (MATCH("opencode")) return 5;
    if (MATCH("cursor") || MATCH("cursor-agent")) return 6;
    if (MATCH("grok")) return 7;
    return 0;
}

static __always_inline struct dentry *parent_name(struct dentry *child, char *name, int len)
{
    struct dentry *parent = BPF_CORE_READ(child, d_parent);
    const unsigned char *base = BPF_CORE_READ(parent, d_name.name);
    if (bpf_probe_read_kernel_str(name, len, base) <= 0) return 0;
    return parent;
}

/* n includes the terminating NUL or separator after the version. */
static __always_inline int numeric_release(const char *s, int n)
{
    if (n < 6 || n >= 16 || s[0] < '0' || s[0] > '9') return 0;
    int dots = 0, digit = 0;
#pragma clang loop unroll(disable)
    for (int i = 0; i < 15; i++) {
        if (i >= n - 1) break;
        if (s[i] >= '0' && s[i] <= '9') {
            digit = 1;
        } else if (s[i] == '.' && digit && dots < 2) {
            dots++;
            digit = 0;
        } else return 0;
    }
    return digit && dots == 2;
}

/* Parent names are checked in-kernel only and never leave the observer. */
static __always_inline int claude_release(struct dentry *entry, const char *s, int n)
{
    if (!numeric_release(s, n)) return 0;
    char part[12] = {};
    entry = parent_name(entry, part, sizeof(part));
    if (!entry || __builtin_memcmp(part, "versions", 9)) return 0;
    entry = parent_name(entry, part, sizeof(part));
    if (!entry || __builtin_memcmp(part, "claude", 7)) return 0;
    entry = parent_name(entry, part, sizeof(part));
    if (!entry || __builtin_memcmp(part, "share", 6)) return 0;
    entry = parent_name(entry, part, sizeof(part));
    return entry && !__builtin_memcmp(part, ".local", 7);
}

static __always_inline int cursor_runtime(struct dentry *entry)
{
    char part[20] = {};
    entry = parent_name(entry, part, sizeof(part));
    /* Only the bundled versions/YYYY.MM.DD-xxxxxxx/node, never bare node. */
    if (!entry || part[18] || part[4] != '.' || part[7] != '.' || part[10] != '-') return 0;
#pragma clang loop unroll(full)
    for (int i = 0; i < 18; i++) {
        if (i == 4 || i == 7 || i == 10) continue;
        if (part[i] >= '0' && part[i] <= '9') continue;
        if (i < 11 || part[i] < 'a' || part[i] > 'f') return 0;
    }
    entry = parent_name(entry, part, sizeof(part));
    if (!entry || __builtin_memcmp(part, "versions", 9)) return 0;
    entry = parent_name(entry, part, sizeof(part));
    if (!entry || __builtin_memcmp(part, "cursor-agent", 13)) return 0;
    entry = parent_name(entry, part, sizeof(part));
    if (!entry || __builtin_memcmp(part, "share", 6)) return 0;
    entry = parent_name(entry, part, sizeof(part));
    return entry && !__builtin_memcmp(part, ".local", 7);
}

static __always_inline int grok_download(struct dentry *entry, const char *s, int n)
{
    if (!MATCH("grok-linux-x86_64") && !MATCH("grok-linux-aarch64")) {
        /* Bound the actual stack index in one unsigned comparison. A check
         * on n alone can lose the verifier's range after a 32-bit cast. */
        __u64 extra = n - 30; /* agent-host-1.2.3-linux-x86_64 and NUL */
        barrier_var(extra);
        if (extra > 10 || __builtin_memcmp(s, "agent-host-", 11)) return 0;
        __u64 end = 16 + extra;
        if (__builtin_memcmp(s + end, "-linux-x86_64", 14)) {
            end--;
            if (__builtin_memcmp(s + end, "-linux-aarch64", 15)) return 0;
        }
        if (!numeric_release(s + 11, end - 11 + 1)) return 0;
    }
    char part[12] = {};
    entry = parent_name(entry, part, sizeof(part));
    if (!entry || __builtin_memcmp(part, "downloads", 10)) return 0;
    entry = parent_name(entry, part, sizeof(part));
    return entry && !__builtin_memcmp(part, ".grok", 6);
}

static __always_inline int observe(struct sock *sk, void *flow, int udp_version,
                                   struct sk_buff *skb, char op, int amount)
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
    struct dentry *entry = BPF_CORE_READ(exe, f_path.dentry);
    const unsigned char *base = BPF_CORE_READ(entry, d_name.name);
    char name[41] = {};
    int len = bpf_probe_read_kernel_str(name, sizeof(name), base);
    if (len <= 0 || len >= sizeof(name)) return 0;
    int app = family(name);
    if (!app && !__builtin_memcmp(name, "node", 5) && cursor_runtime(entry)) app = 6;
    if (!app && grok_download(entry, name, len)) app = 7;
    if (!app && !claude_release(entry, name, len)) return 0;

    struct losses *loss = bpf_map_lookup_elem(&lost, &zero);
    if (!loss) return 0;
    struct target t = {};
    t.app = app ? app : 1;
    if (!app) __builtin_memcpy(t.release, name, sizeof(t.release));
    t.operation = op == 'T' ? 'E' : op;
    t.amount = amount;
    t.time = bpf_ktime_get_ns();
    t.pid = bpf_get_current_pid_tgid() >> 32;
    t.start = BPF_CORE_READ(task, group_leader, start_boottime);
    t.inode = BPF_CORE_READ(exe, f_inode, i_ino);
    /* An exec of the very same file can retain PID, start time and inode.
       Use the group leader so sibling threads share an execution identity. */
    if (BPF_CORE_READ_INTO(&t.exec_id, task, group_leader, self_exec_id))
        goto unresolved;
    t.cgroup = bpf_get_current_cgroup_id();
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
        /* skb_transport_offset in offset-based x86-64 kernels. Only read
           pointer values for layout arithmetic, never the pointed-to data. */
        __u64 head = (__u64)BPF_CORE_READ(skb, head);
        __u64 data = (__u64)BPF_CORE_READ(skb, data);
        __u16 off;
        __u32 len;
        if (head && data >= head && !BPF_CORE_READ_INTO(&off, skb, transport_header) &&
            !BPF_CORE_READ_INTO(&len, skb, len) && data - head <= off) {
            __u32 headers = off - (data - head) + 8;
            if (len >= headers && len <= 0x7fffffff)
                t.amount = len - headers;
        }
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
    if (op == 'T') {
        struct attempt *a = bpf_sk_storage_get(&connects, sk, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
        if (a) {
            t.thread = (__u32)bpf_get_current_pid_tgid();
            a->time = t.time;
            a->thread = t.thread;
        } else {
            /* The attempt remains observable without lifecycle support. */
            __sync_fetch_and_add(&loss->unresolved, 1);
        }
    }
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
    return observe((void *)ctx[0], 0, 0, 0, 'E', -1);
}

SEC("fentry/tcp_connect")
int tcp_tracked(__u64 *ctx)
{
    return observe((void *)ctx[0], 0, 0, 0, 'T', -1);
}

SEC("fentry/tcp_set_state")
int tcp_state(__u64 *ctx)
{
    int state = ctx[1];
    if (state != 1 && state != 7) return 0; /* TCP_ESTABLISHED or TCP_CLOSE */
    struct attempt *a = bpf_sk_storage_get(&connects, (void *)ctx[0], 0, 0);
    if (!a || !a->time) return 0;
    struct target t = {};
    t.operation = state == 1 ? 'A' : 'C';
    t.time = bpf_ktime_get_ns();
    t.start = a->time;
    t.thread = a->thread;
    if (state == 7) a->time = 0;
    if (bpf_ringbuf_output(&targets, &t, sizeof(t), 0)) {
        __u32 zero = 0;
        struct losses *loss = bpf_map_lookup_elem(&lost, &zero);
        if (loss) __sync_fetch_and_add(&loss->dropped, 1);
    }
    return 0;
}

SEC("fentry/udp_send_skb")
int udp4_target(__u64 *ctx)
{
    struct sk_buff *skb = (void *)ctx[0];
    return observe(BPF_CORE_READ(skb, sk), (void *)ctx[1], 4, skb, 'U', -1);
}

SEC("fentry/udp_v6_send_skb")
int udp6_target(__u64 *ctx)
{
    struct sk_buff *skb = (void *)ctx[0];
    return observe(BPF_CORE_READ(skb, sk), (void *)ctx[1], 6, skb, 'U', -1);
}

/* Only positive returns count. Neither entry buffer nor message is read.
   The loader checks function signatures before enabling these programs. */
SEC("fexit/tcp_sendmsg")
int tcp_write(__u64 *ctx)
{
    int written = ctx[3];
    if (written <= 0) return 0;
    return observe((void *)ctx[0], 0, 0, 0, 'W', written);
}

SEC("fexit/tcp_recvmsg")
int tcp_read(__u64 *ctx)
{
    int flags = ctx[3], received = ctx[5];
    /* Exclude MSG_PEEK, MSG_TRUNC and MSG_ERRQUEUE. */
    if (received <= 0 || (flags & (0x2 | 0x20 | 0x2000))) return 0;
    return observe((void *)ctx[0], 0, 0, 0, 'D', received);
}

char hw_license[] SEC("license") = "GPL";
