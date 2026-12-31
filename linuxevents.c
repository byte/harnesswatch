/* Standalone observer for one ordinary user. No external object or config inputs. */
#include <arpa/inet.h>
#include <errno.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <string.h>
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
    if (size != sizeof(*t)) return -1;
    if (t->operation == 'A' || t->operation == 'C')
        return printf("%c %llu %u %llu\n", t->operation, t->start, t->thread,
                      t->time) < 0 ? -1 : 0;
    if (!inet_ntop(t->version == 4 ? AF_INET : AF_INET6, t->address, addr, sizeof(addr)))
        return -1;
    char join[16] = {};
    if (t->thread) snprintf(join, sizeof(join), " @%u", t->thread);
    return printf("%c %u %u %llu %llu %llu %u %u %u %u %s %d%s%.15s%s !%llu:%llu\n", t->operation,
                  t->app, t->pid, t->start, t->inode, t->time, t->version,
                  t->protocol, t->local, t->remote, addr, t->amount,
                  t->release[0] ? " " : "", t->release, join, t->exec_id, t->cgroup) < 0 ? -1 : 0;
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

static int signature(const struct btf *btf, const char *name, int argc)
{
    int id = btf__find_by_name_kind(btf, name, BTF_KIND_FUNC);
    if (id <= 0) return 0;
    const struct btf_type *fn = btf__type_by_id(btf, id);
    const struct btf_type *proto = btf__type_by_id(btf, fn->type);
    if (!proto || !btf_is_func_proto(proto) || btf_vlen(proto) != argc) return 0;
    const struct btf_param *params = btf_params(proto);
    const struct btf_type *result = btf__type_by_id(btf, proto->type);
    return result && btf_is_int(result) && result->size == 4 &&
        !strcmp(btf__name_by_offset(btf, params[0].name_off), "sk") &&
        (argc != 5 || !strcmp(btf__name_by_offset(btf, params[3].name_off), "flags"));
}

static int can_measure_tcp(void)
{
    struct btf *btf = btf__load_vmlinux_btf();
    int ok = btf && signature(btf, "tcp_sendmsg", 3) && signature(btf, "tcp_recvmsg", 5);
    btf__free(btf);
    return ok;
}

static int watch(struct scope scope, int tcp_io, int lifecycle)
{
    int result = 1;
    struct bpf_link *links[6] = {};
    struct ring_buffer *ring = NULL;
    struct bpf_object *obj = bpf_object__open_mem(program, sizeof(program), NULL);
    struct bpf_program *prog;
    if (!obj) return 1;
    if (!lifecycle) {
        struct bpf_map *map = bpf_object__find_map_by_name(obj, "connects");
        if (!map || bpf_map__set_autocreate(map, false)) goto done;
    }
    bpf_object__for_each_program(prog, obj) {
        const char *name = bpf_program__name(prog);
        int omit = lifecycle ? !strcmp(name, "tcp_target") :
            (!strcmp(name, "tcp_tracked") || !strcmp(name, "tcp_state"));
        if (!tcp_io && !strncmp(bpf_program__section_name(prog), "fexit/", 6))
            omit = 1;
        if (omit && bpf_program__set_autoload(prog, false)) goto done;
    }
    if (bpf_object__load(obj)) goto done;
    int cfg = bpf_object__find_map_fd_by_name(obj, "config");
    int loss = bpf_object__find_map_fd_by_name(obj, "lost");
    int events = bpf_object__find_map_fd_by_name(obj, "targets");
    ring = ring_buffer__new(events, emit, NULL, NULL);
    if (!ring || cfg < 0 || loss < 0) goto done;
    int n = 0;
    bpf_object__for_each_program(prog, obj) {
        if (!bpf_program__autoload(prog)) continue;
        if (n >= 6 || !(links[n] = bpf_program__attach_trace(prog))) goto done;
        n++;
    }
    unsigned int zero = 0;
    if (n != (tcp_io ? 5 : 3) + lifecycle || bpf_map_update_elem(cfg, &zero, &scope, BPF_ANY))
        goto done;
    /* After enabling this instance, never retry an interrupted watch. */
    result = 2;
    if (drop_caps()) goto done;
    setvbuf(stdout, NULL, _IOLBF, 0);
    const char *version = lifecycle ? (tcp_io ? "R5ST" : "R5S") : (tcp_io ? "R5T" : "R5");
    if (puts(version) < 0) goto done;
    struct pollfd stop = { .fd = STDIN_FILENO, .events = POLLIN };
    time_t last = 0;
    for (;;) {
        int ready = poll(&stop, 1, 0);
        if (ready < 0 && errno == EINTR) continue;
        if (ready < 0) goto done;
        if (ready) break;
        /* Linux can interrupt epoll_wait on stop and resume. Keep
           the same attachments and drain pending targets on retry. */
        int nread = ring_buffer__poll(ring, 100);
        if (nread == -EINTR) continue;
        if (nread < 0) goto done;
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
    for (int i = 0; i < 6; i++) bpf_link__destroy(links[i]);
    ring_buffer__free(ring);
    bpf_object__close(obj);
    return result;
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
    struct scope scope = { uid, ns.st_ino };
    int io = can_measure_tcp();
    int result = watch(scope, io, 1);
    if (result == 1 && io) result = watch(scope, 1, 0);
    if (result == 1 && io) result = watch(scope, 0, 1);
    if (result == 1) result = watch(scope, 0, 0);
    return result;
}
