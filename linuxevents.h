/* Fixed metadata shared by the embedded tracing programs and their reader. */
struct scope { __u32 uid, netns; };
struct losses { __u64 dropped, unresolved; };
struct target {
    __u64 time, start, inode, exec_id, cgroup;
    __u32 pid, app, thread;
    __s32 amount;
    __u8 operation;
    __u16 local, remote;
    __u8 version, protocol, address[16];
    char release[16];
};
