/* One launch, one TCP endpoint. No pins, shared rules or existing task moves.
 * gcc -O2 -Wall -Wextra -Werror linuxguard.c -o harnesswatch-linuxguard
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/bpf.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <linux/sched.h>
#include <pwd.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>

static unsigned number(const char *s, unsigned max)
{
    if (!s || !*s || s[strspn(s, "0123456789")]) return 0;
    errno = 0;
    unsigned long v = strtoul(s, NULL, 10);
    return errno || v > max ? 0 : (unsigned)v;
}

/* Only use a root-controlled parent on the unified hierarchy. */
static int parent_group(void)
{
    char path[4096] = "/sys/fs/cgroup";
    char line[4096];
    FILE *f = fopen("/proc/self/cgroup", "re");
    if (!f) return -1;
    int valid = fgets(line, sizeof(line), f) && !strncmp(line, "0::/", 4) &&
        strchr(line, '\n') && fgetc(f) == EOF && !ferror(f);
    fclose(f);
    if (!valid || strstr(line, "/..") || strlen(line + 3) + strlen(path) >= sizeof(path)) {
        errno = EINVAL;
        return -1;
    }
    line[strlen(line) - 1] = 0;
    strcat(path, line + 3);
    int fd = open(path, O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    struct statfs fs;
    struct stat dir, procs;
    if (fstatfs(fd, &fs) || fs.f_type != CGROUP2_SUPER_MAGIC || fstat(fd, &dir) ||
        fstatat(fd, "cgroup.procs", &procs, AT_SYMLINK_NOFOLLOW) ||
        dir.st_uid || procs.st_uid || ((dir.st_mode | procs.st_mode) & 022)) {
        close(fd);
        errno = EPERM;
        return -1;
    }
    return fd;
}

static int attach(int group, const struct in6_addr *ip, unsigned port, int v4)
{
    unsigned hook = v4 ? BPF_CGROUP_INET4_CONNECT : BPF_CGROUP_INET6_CONNECT;
    /* Never shadow an inherited override program, or rely on a particular
     * ordering with a destination-rewriting program. */
    union bpf_attr query = { .query = { .target_fd = group, .attach_type = hook,
                                         .query_flags = BPF_F_QUERY_EFFECTIVE } };
    if (syscall(SYS_bpf, BPF_PROG_QUERY, &query, sizeof(query))) return -1;
    if (query.query.prog_cnt) {
        errno = EBUSY;
        return -1;
    }

    /* r1 = struct bpf_sock_addr *. Compare network-order words with JMP32
     * (including words with the high bit set). Any mismatch returns 1. */
    struct { unsigned field, value; } checks[6] = {
        { offsetof(struct bpf_sock_addr, protocol), IPPROTO_TCP },
        { offsetof(struct bpf_sock_addr, user_port), htons(port) },
    };
    unsigned offset = v4 ? offsetof(struct bpf_sock_addr, user_ip4) :
                           offsetof(struct bpf_sock_addr, user_ip6);
    int count = v4 ? 3 : 6;
    for (int i = 2; i < count; i++) {
        checks[i].field = offset + 4 * (i - 2);
        memcpy(&checks[i].value, ip->s6_addr + 16 - 4 * (count - i), 4);
    }
    struct bpf_insn insns[2 * 6 + 3];
    int n = 0;
    insns[n++] = (struct bpf_insn){ .code = BPF_ALU | BPF_MOV | BPF_K, .imm = 1 };
    for (int i = 0; i < count; i++) {
        insns[n++] = (struct bpf_insn){ .code = BPF_LDX | BPF_MEM | BPF_W,
            .dst_reg = BPF_REG_2, .src_reg = BPF_REG_1, .off = checks[i].field };
        insns[n++] = (struct bpf_insn){ .code = BPF_JMP32 | BPF_JNE | BPF_K,
            .dst_reg = BPF_REG_2, .off = 2 * (count - i) - 1, .imm = checks[i].value };
    }
    insns[n++] = (struct bpf_insn){ .code = BPF_ALU | BPF_MOV | BPF_K, .imm = 0 };
    insns[n++] = (struct bpf_insn){ .code = BPF_JMP | BPF_EXIT };
    union bpf_attr load = { .prog_type = BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
        .expected_attach_type = hook, .insns = (uintptr_t)insns, .insn_cnt = n,
        .license = (uintptr_t)"GPL" };
    int prog = syscall(SYS_bpf, BPF_PROG_LOAD, &load, sizeof(load));
    if (prog < 0) return -1;
    /* Group lifetime, not supervisor fd lifetime: even a supervisor crash
     * must not silently unfilter surviving tasks. rmdir releases both hooks. */
    union bpf_attr bind = { .target_fd = group, .attach_bpf_fd = prog, .attach_type = hook };
    int result = syscall(SYS_bpf, BPF_PROG_ATTACH, &bind, sizeof(bind));
    close(prog);
    return result;
}

static void launch(uid_t uid, gid_t gid, pid_t parent, const sigset_t *mask, char **args)
{
    struct __user_cap_header_struct header = { .version = _LINUX_CAPABILITY_VERSION_3 };
    struct __user_cap_data_struct empty[2] = {};
    if (syscall(SYS_close_range, 3, ~0U, 0) || setgroups(0, NULL) ||
        setresgid(gid, gid, gid) || setresuid(uid, uid, uid) ||
        syscall(SYS_capset, &header, empty) || prctl(PR_SET_PDEATHSIG, SIGKILL) ||
        getppid() != parent || sigprocmask(SIG_SETMASK, mask, NULL)) {
        perror("linuxguard: child setup");
        _exit(125);
    }
    /* sudo normally supplies root's home, which would hide the caller's config. */
    struct passwd *user = getpwuid(uid);
    if (!user || setenv("HOME", user->pw_dir, 1) || setenv("USER", user->pw_name, 1) ||
        setenv("LOGNAME", user->pw_name, 1)) {
        fputs("linuxguard: cannot restore user environment\n", stderr);
        _exit(125);
    }
    execvp(args[0], args);
    perror("linuxguard: exec");
    _exit(126);
}

static int supervise(pid_t child, int killfd, const sigset_t *signals)
{
    int result = 125, status;
    for (;;) {
        pid_t pid = waitpid(-1, &status, __WALL | WNOHANG);
        if (pid == child) {
            result = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
            break;
        }
        if (pid < 0) {
            perror("linuxguard: waitpid");
            break;
        }
        if (pid > 0) continue;
        int sig;
        if (sigwait(signals, &sig)) break;
        if (sig != SIGCHLD) {
            result = 128 + sig;
            break;
        }
    }
    /* Includes double forks, new sessions and tasks racing with exit. */
    if (write(killfd, "1", 1) != 1) {
        perror("linuxguard: cgroup.kill");
        return 125;
    }
    while (waitpid(-1, NULL, __WALL) > 0) {}
    return errno == ECHILD ? result : 125;
}

int main(int argc, char **argv)
{
    unsigned port = argc >= 3 ? number(argv[2], 65535) : 0;
    struct in6_addr ip = { .s6_addr = { [10] = 255, [11] = 255 } };
    if (argc < 5 || !port || strcmp(argv[3], "--") || !*argv[4] ||
        (inet_pton(AF_INET, argv[1], ip.s6_addr + 12) != 1 &&
         inet_pton(AF_INET6, argv[1], &ip) != 1)) {
        fputs("usage: harnesswatch-linuxguard IP PORT -- EXECUTABLE [args...]\n", stderr);
        return 125;
    }
    uid_t uid = number(getenv("SUDO_UID"), UINT32_MAX - 1);
    gid_t gid = number(getenv("SUDO_GID"), UINT32_MAX - 1);
    struct stat st;
    if (getuid() || geteuid() || !uid || !gid || stat("/proc/self/exe", &st) ||
        (st.st_mode & (S_ISUID | S_ISGID))) {
        fputs("linuxguard: run via sudo from a non-root user, never setuid\n", stderr);
        return 125;
    }

    int watched[] = { SIGCHLD, SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGPIPE };
    sigset_t signals, old;
    sigemptyset(&signals);
    for (unsigned i = 0; i < sizeof(watched) / sizeof(*watched); i++) {
        sigaddset(&signals, watched[i]);
        if (signal(watched[i], SIG_DFL) == SIG_ERR) return 125;
    }
    if (sigprocmask(SIG_BLOCK, &signals, &old) || prctl(PR_SET_CHILD_SUBREAPER, 1) ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || fcntl(0, F_GETFD) < 0 ||
        fcntl(1, F_GETFD) < 0 || fcntl(2, F_GETFD) < 0) {
        perror("linuxguard: supervisor setup");
        return 125;
    }
    pid_t parent = getpid();
    char name[64];
    snprintf(name, sizeof(name), "harnesswatch-%d", parent);
    int base = parent_group();
    if (base < 0 || mkdirat(base, name, 0700)) {
        perror("linuxguard: create private cgroup v2");
        return 125;
    }
    int result = 125;
    int group = openat(base, name, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int killfd = group < 0 ? -1 : openat(group, "cgroup.kill", O_WRONLY | O_CLOEXEC);
    if (killfd < 0) {
        perror("linuxguard: open private cgroup and cgroup.kill");
    } else if ((IN6_IS_ADDR_V4MAPPED(&ip) && attach(group, &ip, port, 1)) ||
               attach(group, &ip, port, 0)) {
        perror("linuxguard: install cgroup TCP connect filter");
    } else {
        /* No window running outside the filter, even before dropping uid. */
        struct clone_args args = { .flags = CLONE_INTO_CGROUP, .cgroup = group,
                                   .exit_signal = SIGCHLD };
        pid_t pid = syscall(SYS_clone3, &args, sizeof(args));
        if (pid < 0) perror("linuxguard: clone3 into private cgroup");
        else if (!pid) launch(uid, gid, parent, &old, argv + 4);
        else result = supervise(pid, killfd, &signals);
    }
    if (killfd >= 0) close(killfd);
    if (group >= 0) close(group);
    if (unlinkat(base, name, AT_REMOVEDIR)) {
        fprintf(stderr, "linuxguard: could not remove %s: %s\n", name, strerror(errno));
        result = 125;
    }
    close(base);
    return result;
}
