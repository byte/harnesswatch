/* Standalone observer for one ordinary user. No external object or config inputs. */
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/capability.h>
#include <poll.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include "linuxevents.h"
#include "embedded.h"

static int emit(void *unused, void *data, size_t size)
{
    (void)unused;
    struct target *t = data;
    char addr[INET6_ADDRSTRLEN];
    if (size != sizeof(*t) ||
        !inet_ntop(t->version == 4 ? AF_INET : AF_INET6, t->address, addr, sizeof(addr)))
        return -1;
    return printf("E %u %u %llu %llu %llu %u %u %u %u %s\n",
                  t->app, t->pid, t->start, t->inode, t->time, t->version,
                  t->protocol, t->local, t->remote, addr) < 0 ? -1 : 0;
}

static int drop_caps(void)
{
    struct __user_cap_header_struct h = { .version = _LINUX_CAPABILITY_VERSION_3 };
    struct __user_cap_data_struct d[2] = {};
    return syscall(SYS_capset, &h, d);
}

static int pulse(int fd)
{
    unsigned int zero = 0;
    struct losses count;
    if (bpf_map_lookup_elem(fd, &zero, &count))
        return -1;
    return printf("P %llu %llu\n", count.dropped, count.unresolved) < 0 ? -1 : 0;
}

int main(int argc, char **argv)
{
    (void)argv;
    struct stat ns, user;
    uid_t uid = getuid();
    if (argc != 1 || !uid || uid != geteuid() || getgid() != getegid() ||
        prctl(PR_SET_DUMPABLE, 0) || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
        stat("/proc/self/ns/user", &user) || user.st_ino != 4026531837UL ||
        stat("/proc/self/ns/net", &ns) || !ns.st_ino)
        return 2;
    int result = 1;
    struct bpf_link *links[3] = {};
    struct ring_buffer *ring = NULL;
    struct bpf_object *obj = bpf_object__open_mem(program, sizeof(program), NULL);
    if (!obj || bpf_object__load(obj)) goto done;
    int cfg = bpf_object__find_map_fd_by_name(obj, "config");
    int loss = bpf_object__find_map_fd_by_name(obj, "lost");
    int events = bpf_object__find_map_fd_by_name(obj, "targets");
    ring = ring_buffer__new(events, emit, NULL, NULL);
    if (!ring || cfg < 0 || loss < 0) goto done;
    int n = 0;
    struct bpf_program *prog;
    bpf_object__for_each_program(prog, obj) {
        if (n >= 3 || !(links[n] = bpf_program__attach_trace(prog))) goto done;
        n++;
    }
    struct scope scope = { uid, ns.st_ino };
    unsigned int zero = 0;
    if (n != 3 || bpf_map_update_elem(cfg, &zero, &scope, BPF_ANY) || drop_caps())
        goto done;

    setvbuf(stdout, NULL, _IOLBF, 0);
    if (puts("R") < 0) goto done;
    struct pollfd stop = { .fd = STDIN_FILENO, .events = POLLIN };
    time_t last = 0;
    for (;;) {
        int ready = poll(&stop, 1, 0);
        if (ready < 0) goto done;
        if (ready) break;
        if (ring_buffer__poll(ring, 100) < 0) goto done;
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now)) goto done;
        if (now.tv_sec != last && pulse(loss)) goto done;
        last = now.tv_sec;
    }
    for (int i = 0; i < n; i++) {
        if (bpf_link__destroy(links[i])) {
            links[i] = NULL;
            goto done;
        }
        links[i] = NULL;
    }
    if (ring_buffer__consume(ring) >= 0 && !pulse(loss) && puts("END") >= 0)
        result = 0;
done:
    for (int i = 0; i < 3; i++) bpf_link__destroy(links[i]);
    ring_buffer__free(ring);
    bpf_object__close(obj);
    return result;
}
