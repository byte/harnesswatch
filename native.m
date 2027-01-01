// Local-only event helper for Apple's private NetworkStatistics framework.
// Resolve at runtime so incompatible OS versions fail in a separate process.
#include <mach/mach_time.h>
#include <errno.h>
#include <time.h>
#include <sys/event.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <sys/proc.h>
#include <sys/ioctl.h>
#include <sys/sysctl.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <unistd.h>
#include <libproc.h>
#include <arpa/inet.h>
typedef void *Ref;
static Ref (*create)(CFAllocatorRef, dispatch_queue_t, void (^)(Ref));
static void (*unsubscribe)(Ref);
static void (*tcp)(Ref), (*udp)(Ref), (*describe)(Ref);
static void (*onDesc)(Ref, void (^)(NSDictionary *));
static void (*onCount)(Ref, void (^)(NSDictionary *));
static void (*onEnd)(Ref, void (^)(Ref));
static void (*update)(Ref, dispatch_block_t);

static int loadAPI(void) {
    void *lib = dlopen("/System/Library/PrivateFrameworks/NetworkStatistics.framework/NetworkStatistics", RTLD_NOW);
    if (!lib) return 0;
#define LOAD(fn, name) if (!(fn = dlsym(lib, "NStat" #name))) return 0
    LOAD(create, ManagerCreate);
    // Optional. Missing support only costs extra refresh work.
    unsubscribe = dlsym(lib, "NStatSourceRemove");
    LOAD(tcp, ManagerAddAllTCP);
    LOAD(udp, ManagerAddAllUDP);
    LOAD(describe, SourceQueryDescription);
    LOAD(onDesc, SourceSetDescriptionBlock);
    LOAD(onCount, SourceSetCountsBlock);
    LOAD(onEnd, SourceSetRemovedBlock);
    LOAD(update, ManagerQueryAllSourcesUpdate);
    return 1;
}

// Fixed-size Darwin proc_pidinfo flavor 17 (xnu proc_info_private.h).
typedef struct {
    uuid_t image;
    uint64_t unique, parent, reserved[3];
} Identity;
// Darwin PROC_PIDT_BSDINFOWITHUNIQID combines credentials and lifetime in
// one lookup. Argument 1 also permits a not-yet-reaped process.
typedef struct {
    struct proc_bsdinfo bsd;
    Identity idn;
} ProcessSnapshot;
static pid_t testPID;
static uint64_t nextFlow, sequence, dropped;
static BOOL initial = YES;
static uint64_t noDescription;
static mach_timebase_info_data_t timebase;

// The framework creates its own kernel control socket. Only tune that socket
// in this short-lived helper, never the system default or another listener.
// The launcher closes inherited descriptors. Fail open on an unfamiliar ABI.
static int receiveBuffer(void) {
    for (int fd = 3; fd < 64; fd++) {
        struct sockaddr_ctl addr = {0};
        socklen_t len = sizeof(addr);
        if (getsockname(fd, (struct sockaddr *)&addr, &len)) {
            len = sizeof(addr);
            if (getpeername(fd, (struct sockaddr *)&addr, &len)) continue;
        }
        if (len != sizeof(addr) || addr.sc_family != AF_SYSTEM ||
            addr.ss_sysaddr != AF_SYS_CONTROL || !addr.sc_unit) continue;
        struct ctl_info info = {.ctl_name="com.apple.network.statistics"};
        if (ioctl(fd, CTLIOCGINFO, &info) || info.ctl_id != addr.sc_id) continue;
        int size = 0;
        len = sizeof(size);
        if (getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, &len)) continue;
        for (int target = 4 * 1024 * 1024; target > size; target /= 2) {
            if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &target, sizeof(target))) continue;
            if (getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, &len)) return 0;
            break;
        }
        return size;
    }
    return 0;
}

// Host-wide, not attributable to a particular listener, user or application.
// Validate the private XNU 10063 nstat_stats layout and send deltas only.
static id deliveryFailures(void) {
    static uint32_t previous[16];
    static BOOL valid;
    uint32_t current[16];
    size_t size = sizeof(current);
    if (sysctlbyname("net.stats.stats", current, &size, NULL, 0) ||
        size != sizeof(current)) {
        valid = NO;
        return [NSNull null];
    }
    NSMutableDictionary *changes = [NSMutableDictionary dictionary];
    if (valid) {
        // Count distinct enqueue stages separately. Several counters can
        // reflect a single failure. Never sum these as missed connections.
        NSDictionary *stages = @{@6:@"add", @3:@"update", @4:@"description",
                                 @5:@"remove", @12:@"flush", @0:@"completion"};
        for (NSNumber *index in stages) {
            int i = index.intValue;
            uint32_t count = current[i] - previous[i];
            if (count) changes[stages[index]] = @(count);
        }
    }
    memcpy(previous, current, size);
    valid = YES;
    return changes;
}

// Only the serial writer may wait for the reader. Bound outstanding frames
// (including the one in write) so a blocked CLI cannot grow memory forever.
static dispatch_queue_t writer;
static dispatch_semaphore_t slots;
static void emit(NSDictionary *row) {
    NSMutableDictionary *msg = [row mutableCopy];
    msg[@"seq"] = @(++sequence);
    // Compare clocks on the producer, even when earlier events are queued.
    uint64_t start = clock_gettime_nsec_np(CLOCK_MONOTONIC);
    double uptimeMs = mach_absolute_time() * (double)timebase.numer / timebase.denom / 1e6;
    msg[@"at"] = @([[NSDate date] timeIntervalSince1970]);
    uint64_t end = clock_gettime_nsec_np(CLOCK_MONOTONIC);
    msg[@"callbackNs"] = @(end);
    msg[@"uptimeMs"] = @(uptimeMs);
    msg[@"spanMs"] = @((end - start) / 1e6);
    NSData *data = [NSJSONSerialization dataWithJSONObject:msg options:0 error:NULL];
    if (!data || data.length >= 4096) { dropped++; return; }
    NSMutableData *line = [data mutableCopy];
    [line appendBytes:"\n" length:1];
    if (dispatch_semaphore_wait(slots, DISPATCH_TIME_NOW)) { dropped++; return; }
    dispatch_async(writer, ^{
        const uint8_t *bytes = line.bytes;
        size_t remaining = line.length;
        while (remaining) {
            ssize_t n = write(STDOUT_FILENO, bytes, remaining);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) _exit(4);
            bytes += n;
            remaining -= n;
        }
        dispatch_semaphore_signal(slots);
    });
}

static NSString *endpoint(NSData *data, int *port, BOOL needAddress) {
    if (![data isKindOfClass:[NSData class]] || data.length < sizeof(struct sockaddr)) return nil;
    const struct sockaddr *sa = data.bytes;
    char buf[INET6_ADDRSTRLEN];
    const void *ip;
    if (sa->sa_family == AF_INET && data.length >= sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *v4 = data.bytes;
        *port = ntohs(v4->sin_port);
        ip = &v4->sin_addr;
    } else if (sa->sa_family == AF_INET6 && data.length >= sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *v6 = data.bytes;
        *port = ntohs(v6->sin6_port);
        ip = &v6->sin6_addr;
    } else return nil;
    if (!needAddress || !inet_ntop(sa->sa_family, ip, buf, sizeof(buf))) return nil;
    return @(buf);
}

static BOOL versionName(NSString *name) {
    if (name.length < 5 || name.length > 31) return NO;
    NSArray *parts = [name componentsSeparatedByString:@"."];
    if (parts.count != 3) return NO;
    for (NSString *part in parts) {
        if (!part.length || [part rangeOfCharacterFromSet:
            [[NSCharacterSet characterSetWithCharactersInString:@"0123456789"] invertedSet]].location != NSNotFound)
            return NO;
    }
    return YES;
}

static BOOL claudeVersion(NSString *exe) {
    return [exe.stringByDeletingLastPathComponent hasSuffix:@"/.local/share/claude/versions"] &&
        versionName(exe.lastPathComponent);
}

static NSString *bundleFunction(NSString *path, NSRange range);

// The `agent` command is shared. Match its resolved installation, not
// the link name, and never infer a harness from a standalone Node runtime.
static NSString *installedCLI(NSString *exe) {
    NSString *name = exe.lastPathComponent;
    if ([name isEqual:@"node"] && [exe rangeOfString:
        @"/\\.local/share/cursor-agent/versions/[0-9]{4}\\.[0-9]{2}\\.[0-9]{2}-[0-9a-f]{7}/node\\z"
        options:NSRegularExpressionSearch].length) return @"Cursor";
    if ([exe.stringByDeletingLastPathComponent hasSuffix:@"/.grok/downloads"] &&
        [name rangeOfString:@"\\A(?:grok|agent-host-[0-9]+\\.[0-9]+\\.[0-9]+)-macos-(?:x86_64|aarch64)\\z"
                    options:NSRegularExpressionSearch].length) return @"Grok";
    return nil;
}

static NSString *family(NSString *exe) {
    NSString *name = exe.lastPathComponent;
    if ([exe containsString:@"/Claude.app/Contents/"] ||
        claudeVersion(exe) ||
        [name isEqual:@"claude"]) return @"Claude";
    if ([exe containsString:@"/ChatGPT.app/Contents/"] ||
        [exe containsString:@"/Codex Computer Use.app/Contents/"] ||
        [exe containsString:@"/Codex.app/Contents/"] || [name isEqual:@"codex"]) return @"Codex";
    if ([name isEqual:@"amp"]) return @"Amp";
    if ([name isEqual:@"opencode"]) return @"OpenCode";
    if ([exe containsString:@"/Antigravity.app/Contents/"] ||
        [exe containsString:@"/Antigravity IDE.app/Contents/"] ||
        [name isEqual:@"agy"] || [exe hasSuffix:@"/.gemini/antigravity/language_server"] ||
        [exe hasSuffix:@"/.gemini/antigravity/bin/language_server"]) return @"Antigravity";
    if ([name isEqual:@"cursor"] || [name isEqual:@"cursor-agent"]) return @"Cursor";
    if ([name isEqual:@"grok"]) return @"Grok";
    NSRange bundle = [exe rangeOfString:@".app/Contents/"];
    if (bundle.length && [[exe substringToIndex:bundle.location] hasSuffix:@"/Cursor"] &&
        bundleFunction(exe, bundle).length) return @"Cursor";
    return installedCLI(exe);
}

// Keep only previously checked, same-user harness identities. A dead PID
// alone cannot recover an owner. Require the lifetime and socket image too.
// A socket can outlive the executable that created it. The descriptor's UUID
// may still describe the old image after exec. Share one bounded, local
// kqueue per observed lifetime so a fast exec followed by exit is visible.
static unsigned openWatches;
static uint64_t watchFailures;

@interface HWImageWatch : NSObject {
    int fd;
    pid_t pid;
    uint64_t unique;
    uuid_t image;
    BOOL changed, exited;
}
- (instancetype)initWithPID:(pid_t)process identity:(Identity)identity;
- (instancetype)initExited;
- (BOOL)unchanged;
@end

@implementation HWImageWatch
- (void)closeQueue {
    if (fd >= 0) {
        close(fd);
        fd = -1;
        openWatches--;
    }
}

- (instancetype)initWithPID:(pid_t)process identity:(Identity)identity {
    if (!(self = [super init])) return nil;
    pid = process;
    unique = identity.unique;
    uuid_copy(image, identity.image);
    fd = openWatches < 64 ? kqueue() : -1;
    if (fd >= 0) {
        openWatches++;
        struct kevent event;
        EV_SET(&event, pid, EVFILT_PROC, EV_ADD | EV_CLEAR, NOTE_EXEC | NOTE_EXIT, 0, NULL);
        if (kevent(fd, &event, 1, NULL, 0, NULL) < 0) [self closeQueue];
    }
    if (fd < 0) watchFailures++;
    return self;
}

- (instancetype)initExited {
    if (!(self = [super init])) return nil;
    fd = -1;
    exited = YES;
    return self;
}

- (BOOL)unchanged {
    if (changed || exited) return !changed;
    if (fd >= 0) {
        struct kevent event;
        struct timespec now = {0};
        int n = kevent(fd, NULL, 0, &event, 1, &now);
        if (n < 0 || (n && (event.flags & EV_ERROR))) {
            watchFailures++;
            [self closeQueue];
        } else if (n) {
            changed = (event.fflags & NOTE_EXEC) != 0;
            exited = (event.fflags & NOTE_EXIT) != 0;
            if (changed || exited) {
                [self closeQueue];
                return !changed;
            }
        }
    }
    // Also cover the gap between path verification and registration, and
    // live image or credential changes when process notifications are denied.
    Identity check = {0};
    struct proc_bsdinfo bsd = {0};
    if (proc_pidinfo(pid, 17, 0, &check, sizeof(check)) != sizeof(check)) {
        exited = errno == ESRCH;
        changed = !exited;
    } else {
        changed = check.unique != unique || uuid_compare(check.image, image) != 0;
        if (!changed) {
            if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, sizeof(bsd)) != sizeof(bsd)) {
                exited = errno == ESRCH;
                changed = !exited;
            } else {
                changed = bsd.pbi_uid != getuid() || bsd.pbi_ruid != getuid();
            }
        }
    }
    if (changed || exited) [self closeQueue];
    return !changed;
}

- (void)dealloc {
    [self closeQueue];
}
@end

static NSMutableDictionary *recent;
static double secondsNow(void) {
    return mach_continuous_time() * (double)timebase.numer / timebase.denom / 1e9;
}

static void expireOwners(void) {
    double now = secondsNow();
    for (NSNumber *key in recent.allKeys) {
        if ([recent[key][@"until"] doubleValue] <= now) [recent removeObjectForKey:key];
    }
}

static NSDictionary *retiredOwner(pid_t pid, uint64_t key, NSString *image) {
    if (!key || !image) return nil;
    NSDictionary *entry = recent[@(key)];
    if (![entry[@"watch"] unchanged] || [entry[@"until"] doubleValue] <= secondsNow() ||
        [entry[@"pid"] intValue] != pid ||
        ![image isEqual:entry[@"owner"][@"image"]]) return nil;
    NSMutableDictionary *match = [entry[@"owner"] mutableCopy];
    match[@"retired"] = @YES;
    return match;
}

// A process that exited before its first callback has no live path. A
// different launch may corroborate the CLI image only. Never reuse another
// process's lifetime, lineage, path, version, or credential evidence.
static BOOL cliName(NSString *name) {
    return [name isKindOfClass:[NSString class]] &&
        ( [name isEqual:@"amp"] || [name isEqual:@"codex"] ||
          [name isEqual:@"claude"] || [name isEqual:@"agy"] || [name isEqual:@"opencode"] ||
          [name isEqual:@"cursor"] || [name isEqual:@"cursor-agent"] || [name isEqual:@"grok"] );
}

// Emit a fixed label only. This is an inferred function inside an existing
// family match, never signing evidence or a replacement for shared-host scope.
static NSString *bundleFunction(NSString *path, NSRange range) {
    if (range.location == NSNotFound) return @"";
    NSString *bundle = [path substringToIndex:range.location].lastPathComponent;
    NSString *relative = [path substringFromIndex:NSMaxRange(range)];
    if ([bundle isEqual:@"Codex Computer Use"] && [relative isEqual:@"MacOS/SkyComputerUseService"])
        return @"Computer use helper";
    if ([bundle isEqual:@"ChatGPT"]) {
        if ([relative isEqual:@"Frameworks/Sparkle.framework/Versions/B/Updater.app/Contents/MacOS/Updater"])
            return @"Updater";
        if ([relative isEqual:@"Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"])
            return @"Bundled CLI";
        NSString *prefix = @"Frameworks/Codex Framework.framework/Versions/";
        if (![relative hasPrefix:prefix]) return @"";
        NSArray *parts = [[relative substringFromIndex:prefix.length] pathComponents];
        if (parts.count != 6 || ![parts[1] isEqual:@"Helpers"] ||
            ![parts[3] isEqual:@"Contents"] || ![parts[4] isEqual:@"MacOS"] ||
            ![parts[2] isEqual:[parts[5] stringByAppendingString:@".app"]]) return @"";
        if ([parts[5] isEqual:@"Codex (Aperitif)"] || [parts[5] isEqual:@"Codex (Aperitif Renderer)"])
            return @"Bundled helper";
        return @"";
    }
    if (![@[@"Claude", @"Codex", @"Antigravity", @"Antigravity IDE", @"Cursor"] containsObject:bundle]) return @"";
    if ([bundle isEqual:@"Cursor"] && [relative isEqual:@"MacOS/Electron"]) return @"Desktop";
    if ([bundle isEqual:@"Antigravity"] && [relative isEqual:@"Resources/bin/language_server"])
        return @"Language server";
    NSString *main = [bundle isEqual:@"Antigravity IDE"] ? @"Electron" : bundle;
    if ([relative isEqual:[@"MacOS/" stringByAppendingString:main]]) return @"Desktop";
    if (![relative hasPrefix:@"Frameworks/"]) return @"";
    for (NSString *suffix in @[@"", @" (Renderer)", @" (GPU)", @" (Plugin)"]) {
        NSString *name = [NSString stringWithFormat:@"%@ Helper%@", bundle, suffix];
        if ([relative isEqual:[NSString stringWithFormat:@"Frameworks/%@.app/Contents/MacOS/%@", name, name]])
            return @"Bundled helper";
    }
    return @"";
}

static BOOL exiting(ProcessSnapshot snapshot) {
    return snapshot.bsd.pbi_status == SZOMB || (snapshot.bsd.pbi_flags & PROC_FLAG_INEXIT);
}

static NSDictionary *exitOwner(pid_t pid, uint64_t key, NSString *image, NSString *name,
                               ProcessSnapshot snapshot, BOOL early, BOOL *eligible) {
    if (!key || !image || !cliName(name) || !exiting(snapshot)) return nil;
    struct proc_bsdinfo b = snapshot.bsd;
    Identity idn = snapshot.idn;
    if ((b.pbi_flags & PROC_FLAG_PSUGID) ||
        b.pbi_pid != (uint32_t)pid || b.pbi_uid != getuid() ||
        b.pbi_ruid != getuid() || !b.pbi_start_tvsec || idn.unique != key ||
        uuid_is_null(idn.image) ||
        ![image isEqual:[[[NSUUID alloc] initWithUUIDBytes:idn.image] UUIDString]] ||
        strncmp(b.pbi_name, name.UTF8String, sizeof(b.pbi_name)) != 0) return nil;
    *eligible = YES;
    NSString *app = family(name);
    double now = secondsNow();
    for (NSDictionary *entry in recent.objectEnumerator) {
        if ([entry[@"until"] doubleValue] <= now || ![entry[@"cli"] isEqual:name] ||
            ![entry[@"owner"][@"app"] isEqual:app] ||
            ![entry[@"owner"][@"image"] isEqual:image]) continue;
        return @{@"app":app, @"component":@"cli", @"image":image, @"version":@"unknown",
                 @"process":@(key), @"parent":@(idn.parent), @"uid":@(b.pbi_uid),
                 @"birth":@(b.pbi_start_tvsec + b.pbi_start_tvusec / 1e6),
                 @"exit_snapshot":@YES, @"early_snapshot":@(early)};
    }
    return nil;
}

// Optional dedicated tool map. Parent processes need not have sockets. Validate
// each live same-user edge twice and leave all paths inside the helper.
static NSDictionary *tools;

static BOOL liveTask(pid_t pid, uint64_t key, ProcessSnapshot *out) {
    if (pid <= 1 || !key || proc_pidinfo(pid, 18, 0, out, sizeof(*out)) != sizeof(*out)) return NO;
    struct proc_bsdinfo b = out->bsd;
    return b.pbi_pid == (uint32_t)pid && b.pbi_uid == getuid() && b.pbi_ruid == getuid() &&
        b.pbi_start_tvsec && !(b.pbi_flags & PROC_FLAG_PSUGID) && !exiting(*out) &&
        out->idn.unique == key && !uuid_is_null(out->idn.image);
}

static BOOL sameTask(pid_t pid, ProcessSnapshot prior, NSString *path) {
    ProcessSnapshot after = {0};
    char buf[PROC_PIDPATHINFO_MAXSIZE];
    return proc_pidpath(pid,buf,sizeof(buf)) > 0 && [path isEqual:@(buf)] &&
        liveTask(pid, prior.idn.unique, &after) && after.idn.parent == prior.idn.parent &&
        after.bsd.pbi_ppid == prior.bsd.pbi_ppid && !uuid_compare(prior.idn.image, after.idn.image);
}

static NSString *lineage(ProcessSnapshot child, NSString *app, BOOL allowRunner) {
    pid_t pid = child.bsd.pbi_ppid;
    ProcessSnapshot parent = {0};
    char buf[PROC_PIDPATHINFO_MAXSIZE];
    if (!liveTask(pid, child.idn.parent, &parent) || proc_pidpath(pid,buf,sizeof(buf)) <= 0) return nil;
    NSString *path = @(buf);
    NSString *root = family(path);
    NSString *via = nil;
    if ([root isEqual:app]) {
        NSString *hint = bundleFunction(path, [path rangeOfString:@".app/Contents/"]);
        if ([hint isEqual:@"Bundled CLI"] || [hint isEqual:@"Desktop"] ||
            (![path containsString:@"/ChatGPT.app/Contents/"] &&
             (claudeVersion(path) || [installedCLI(path) isEqual:app] ||
              [family(path.lastPathComponent) isEqual:app]))) via = @"";
    } else if (!root && allowRunner) {
        NSDictionary *entry = tools[path.lastPathComponent];
        NSString *image = [[[NSUUID alloc] initWithUUIDBytes:parent.idn.image] UUIDString];
        if ([entry[@"kind"] isEqual:@"tool"] && [entry[@"app"] isEqual:app] &&
            [entry[@"image"] isEqual:image] && lineage(parent, app, NO)) via = entry[@"alias"];
    }
    return via && sameTask(pid, parent, path) ? via : nil;
}

static NSDictionary *toolOwner(pid_t pid, uint64_t key, NSString *socketImage,
                               NSString *path, HWImageWatch **watch) {
    NSDictionary *entry = tools[path.lastPathComponent];
    if (!entry || ![entry[@"image"] isEqual:socketImage]) return nil;
    ProcessSnapshot child = {0};
    if (!liveTask(pid, key, &child) ||
        ![socketImage isEqual:[[[NSUUID alloc] initWithUUIDBytes:child.idn.image] UUIDString]]) return nil;
    NSString *via = lineage(child, entry[@"app"], [entry[@"kind"] isEqual:@"mcp"]);
    if (!via || !sameTask(pid, child, path)) return nil;
    *watch = [[HWImageWatch alloc] initWithPID:pid identity:child.idn];
    return @{@"app":entry[@"app"], @"component":@"tool", @"tool":entry[@"kind"],
             @"alias":entry[@"alias"], @"via":via, @"image":socketImage, @"process":@(key),
             @"parent":@(child.idn.parent), @"uid":@(child.bsd.pbi_uid),
             @"birth":@(child.bsd.pbi_start_tvsec + child.bsd.pbi_start_tvusec / 1e6)};
}

// Never forward command lines, executable paths or unselected applications.
// The callback queue also delivers short-lived connections. Avoid parsing the
// same bundle for every socket. Keep only file identity and a numeric label.
static NSArray *versionKey(struct stat st) {
    return @[@(st.st_dev), @(st.st_ino), @(st.st_gen), @(st.st_size),
             @(st.st_mtimespec.tv_sec), @(st.st_mtimespec.tv_nsec),
             @(st.st_ctimespec.tv_sec), @(st.st_ctimespec.tv_nsec)];
}

static NSString *readBundleVersion(int fd) {
    struct stat before, after;
    if (fstat(fd, &before) || !S_ISREG(before.st_mode) || before.st_nlink != 1 ||
        before.st_size <= 0 || before.st_size > 256 * 1024 ||
        (before.st_flags & SF_DATALESS)) return nil;

    static NSMutableDictionary *versions;
    if (!versions) versions = [NSMutableDictionary dictionary];
    NSArray *key = versionKey(before);
    NSString *cached = versions[key];
    if (cached) return cached;

    NSMutableData *data = [NSMutableData dataWithLength:(NSUInteger)before.st_size];
    if (read(fd, data.mutableBytes, data.length) != before.st_size || fstat(fd, &after) ||
        after.st_nlink != 1 || ![key isEqual:versionKey(after)]) return nil;
    id plist = [NSPropertyListSerialization propertyListWithData:data
                 options:NSPropertyListImmutable format:NULL error:NULL];
    id value = [plist isKindOfClass:[NSDictionary class]] ? plist[@"CFBundleShortVersionString"] : nil;
    NSString *result = @"unknown";
    if ([value isKindOfClass:[NSString class]] && [value length] && [value length] < 32 &&
        [value rangeOfString:@"\\A[0-9]+(?:[.-][0-9]+){0,7}\\z" options:NSRegularExpressionSearch].location != NSNotFound) {
        // Do not keep a substring backed by the original plist.
        result = [NSString stringWithUTF8String:[value UTF8String]];
    }
    if (versions.count >= 32) [versions removeAllObjects];
    versions[key] = result;
    return result;
}

static NSString *bundleVersion(NSString *path) {
    const char *file = path.fileSystemRepresentation;
    struct stat entry;
    if (!file || fstatat(AT_FDCWD, file, &entry, AT_SYMLINK_NOFOLLOW_ANY) ||
        !S_ISREG(entry.st_mode) || (entry.st_flags & SF_DATALESS)) return @"unknown";
    int fd = open(file, O_RDONLY | O_CLOEXEC | O_NOFOLLOW_ANY | O_NOCTTY | O_NONBLOCK);
    if (fd < 0) return @"unknown";
    @try {
        return readBundleVersion(fd) ?: @"unknown";
    } @catch (NSException *exception) {
        return @"unknown";
    } @finally {
        close(fd);
    }
}

static NSDictionary *subject(NSDictionary *d, BOOL *excluded, HWImageWatch **watch) {
    pid_t pid = [d[@"processID"] intValue];
    if (pid <= 0) return nil;
    if (testPID && pid != testPID) {
        *excluded = YES;
        return nil;
    }
    NSString *socketImage = [d[@"uuid"] isKindOfClass:[NSString class]] ?
        [d[@"uuid"] uppercaseString] : nil;
    uint64_t key = [d[@"uniqueProcessID"] unsignedLongLongValue];
    // The parent may reap the task while proc_pidpath is running. Take
    // one combined credentials/lifetime snapshot first for CLI candidates.
    // The name only selects this lookup. It cannot establish attribution.
    NSString *name = d[@"processName"];
    BOOL candidate = !testPID && key && socketImage && cliName(name);
    ProcessSnapshot early = {0};
    BOOL captured = candidate && proc_pidinfo(pid, 18, 1, &early, sizeof(early)) == sizeof(early);
    BOOL live = captured && !exiting(early);
    char buf[PROC_PIDPATHINFO_MAXSIZE];
    errno = 0;
    NSString *path = proc_pidpath(pid,buf,sizeof(buf)) > 0 ? @(buf) : nil;
    BOOL disappeared = !path && errno == ESRCH;
    NSString *app = testPID ? @"Loopback" : family(path);
    if (path && !app) {
        if (tools) {
            NSDictionary *tool = toolOwner(pid, key, socketImage, path, watch);
            if (tool) return tool;
        }
        *excluded = YES;
        return nil;
    }
    Identity idn = early.idn;
    struct proc_bsdinfo bsd = early.bsd;
    Identity confirmed = {0};
    errno = 0;
    if (!app || !key || (!live && proc_pidinfo(pid,17,0,&idn,sizeof(idn)) != sizeof(idn)) ||
        key != idn.unique || (!live && proc_pidinfo(pid,PROC_PIDTBSDINFO,0,&bsd,sizeof(bsd)) != sizeof(bsd)) ||
        proc_pidpath(pid,buf,sizeof(buf)) <= 0 || ![path isEqual:@(buf)] ||
        proc_pidinfo(pid,17,0,&confirmed,sizeof(confirmed)) != sizeof(confirmed) ||
        confirmed.unique != key || uuid_compare(confirmed.image, idn.image) != 0 ||
        (socketImage && ![socketImage isEqual:[[[NSUUID alloc] initWithUUIDBytes:idn.image] UUIDString]])) {
        // The task may also have exited between any two identity reads.
        BOOL midExit = path && app && errno == ESRCH;
        // A permission error, missing UUID or changed live task is no match.
        if (key && recent[@(key)] &&
            proc_pidinfo(pid, 17, 0, &confirmed, sizeof(confirmed)) == 0 && errno == ESRCH) {
            NSDictionary *retired = retiredOwner(pid, key, socketImage);
            if (retired) {
                *watch = recent[@(key)][@"watch"];
                return retired;
            }
        }
        NSString *gap = !key ? @"no-lifetime" : !socketImage ? @"no-image" :
            (disappeared || midExit) ? @"no-live-owner" : @"lookup";
        if (candidate && (disappeared || (midExit && [path.lastPathComponent isEqual:name]))) {
            // Still require ESRCH and an exiting snapshot. A live record
            // taken before an exec or credential change cannot stand in.
            BOOL wasExiting = captured && exiting(early);
            ProcessSnapshot snapshot = early;
            BOOL available = wasExiting ||
                proc_pidinfo(pid, 18, 1, &snapshot, sizeof(snapshot)) == sizeof(snapshot);
            BOOL eligible = NO;
            NSDictionary *ended = available ?
                exitOwner(pid, key, socketImage, name, snapshot, wasExiting, &eligible) : nil;
            // Fixed categories only. A missing snapshot does not establish
            // when or why it became unavailable.
            gap = !available ? (captured ? @"lost-exit" : @"no-snapshot") :
                eligible ? @"uncorroborated" : @"exit-check";
            if (ended) {
                *watch = [[HWImageWatch alloc] initExited];
                return ended;
            }
        }
        NSDictionary *aliases = @{@"Claude":@"Claude", @"Claude Helper":@"Claude",
            @"Codex":@"Codex", @"Codex (Aperitif":@"Codex", @"ChatGPT":@"Codex",
            @"Cursor":@"Cursor", @"Cursor Helper":@"Cursor", @"Cursor Helper (Renderer)":@"Cursor",
            @"Cursor Helper (GPU)":@"Cursor", @"Cursor Helper (Plugin)":@"Cursor",
            @"Antigravity":@"Antigravity", @"Antigravity Hel":@"Antigravity",
            @"SkyComputerUseS":@"Codex", @"SkyComputerUseService":@"Codex",
            @"language_server":@"unknown"};
        NSString *hint = family(name) ?: (name ? aliases[name] : nil);
        if (!path && !hint && versionName(name)) hint = @"unknown";
        if (app || hint) return @{@"app":@"unresolved", @"hint":hint ?: @"unknown", @"gap":gap};
        return nil;
    }
    if (bsd.pbi_pid != (uint32_t)pid) return nil;
    if (bsd.pbi_uid != getuid() || bsd.pbi_ruid != getuid()) {
        *excluded = YES;
        return nil;
    }
    NSString *component = [path.lastPathComponent isEqual:@"language_server"] ?
        @"language server candidate" : @"cli";
    NSString *version = claudeVersion(path) ? path.lastPathComponent : @"unknown";
    NSRange range = [path rangeOfString:@".app/Contents/"];
    if (range.location != NSNotFound) {
        // A parent directory or an unrelated component can contain "codex".
        // Treat unrecognized ChatGPT executables as shared hosts.
        NSArray *codex = @[@"codex", @"Codex", @"codex-code-mode-host",
                           @"Codex (Aperitif)", @"Codex (Aperitif Renderer)"];
        component = [path containsString:@"/ChatGPT.app/Contents/"] &&
            ![codex containsObject:path.lastPathComponent] ? @"shared-host" : @"bundle";
        NSString *plist = [[path substringToIndex:NSMaxRange(range)] stringByAppendingString:@"Info.plist"];
        version = bundleVersion(plist);
    }
    NSString *image = [[[NSUUID alloc] initWithUUIDBytes:idn.image] UUIDString];
    NSDictionary *owner = @{@"app":app, @"component":component, @"image":image, @"version":version,
             @"function":bundleFunction(path, range),
             @"process":@(key), @"parent":@(idn.parent), @"uid":@(bsd.pbi_uid),
             @"birth":@(bsd.pbi_start_tvsec + bsd.pbi_start_tvusec / 1e6)};
    NSDictionary *cached = recent[@(key)];
    if ([cached[@"owner"][@"image"] isEqual:image] && [cached[@"watch"] unchanged]) {
        *watch = cached[@"watch"];
    } else {
        *watch = [[HWImageWatch alloc] initWithPID:pid identity:idn];
    }
    if (!uuid_is_null(idn.image) && (recent.count < 4096 || cached)) {
        NSString *cli = [component isEqual:@"cli"] &&
            cliName(path.lastPathComponent)
            ? path.lastPathComponent : @"";
        recent[@(key)] = @{@"owner":owner, @"cli":cli, @"until":@(secondsNow() + 15),
                           @"pid":@(pid), @"watch":*watch};
    }
    return owner;
}

static void watch(Ref src) {
    uint64_t token = ++nextFlow;
    __block NSDictionary *owner, *last;
    __block HWImageWatch *identity;
    __block NSNumber *age;
    __block BOOL checked = NO, described = NO;
    void (^record)(NSDictionary *) = ^(NSDictionary *d) {
        @autoreleasepool {
            if (!checked) {
                // Some count notifications precede the process description.
                if (![d[@"processID"] intValue]) return;
                described = YES;
                BOOL excluded = NO;
                owner = subject(d, &excluded, &identity);
                checked = owner || excluded;
                // Remove only this observer's subscription to the source.
                // Keep unknown identities eligible for a later description.
                if (excluded && unsubscribe) unsubscribe(src);
            }
            if (!owner) return;
            int port=0, local=0;
            NSString *ip = endpoint(d[@"remoteAddress"], &port, YES);
            endpoint(d[@"localAddress"], &local, NO);
            BOOL unknown = !ip || !port;
            if (unknown && (![d[@"provider"] isEqual:@"UDP"] ||
                ![d[@"txBytes"] unsignedLongLongValue])) return;
            if ([owner[@"app"] isEqual:@"unresolved"]) {
                // A dead task's user and executable can no longer be checked.
                // Do not expose its destination or count it as a trusted peer.
                emit(@{@"kind":@"unverified", @"hint":owner[@"hint"], @"gap":owner[@"gap"],
                       @"id":@(token), @"proto":d[@"provider"] ?: @"unknown"});
                owner = nil;
                return;
            }
            NSString *proto = d[@"provider"];
            if (![proto isEqual:@"TCP"] && ![proto isEqual:@"UDP"]) return;
            uint64_t key = [d[@"uniqueProcessID"] unsignedLongLongValue];
            BOOL changed = key && key != [owner[@"process"] unsignedLongLongValue];
            NSString *state = d[@"TCPState"] ?: @"";
            id rx = d[@"rxBytes"] ?: [NSNull null], tx = d[@"txBytes"] ?: [NSNull null];
            NSNumber *attempts = d[@"connectAttempts"] ?: @0;
            NSNumber *established = d[@"connectSuccesses"] ?: @0;
            ip = ip ?: @"";
            if (!age) {
                uint64_t birth = [d[@"startAbsoluteTime"] unsignedLongLongValue];
                uint64_t current = mach_continuous_time();
                if (birth && birth <= current && timebase.denom) {
                    double ms = (current - birth) * (double)timebase.numer / timebase.denom / 1e6;
                    age = @(ms);
                }
            }
            id reportedAge = age ?: [NSNull null];
            // The one-second refresh repeats most sockets. Compare every
            // variable field before allocating a new event dictionary.
            if (last && !changed && last[@"ageMs"] == reportedAge && [last[@"initial"] boolValue] == initial &&
                [last[@"rx"] isEqual:rx] && [last[@"tx"] isEqual:tx] &&
                [last[@"state"] isEqual:state] && [last[@"proto"] isEqual:proto] &&
                [last[@"attempts"] isEqual:attempts] && [last[@"established"] isEqual:established] &&
                [last[@"port"] intValue] == port && [last[@"local"] intValue] == local &&
                [last[@"ip"] isEqual:ip]) return;
            NSDictionary *row = @{@"kind":@"flow", @"id":@(token), @"owner":owner,
                @"ageMs":reportedAge,
                @"ip":ip, @"port":@(port), @"local":@(local), @"proto":proto,
                @"state":state, @"rx":rx, @"tx":tx, @"attempts":attempts,
                @"established":established, @"initial":@(initial)};
            if (changed || ![identity unchanged]) {
                // The next bytes may span two images. Never carry them
                // forward or reassign this socket using its original UUID.
                emit(@{@"kind":@"owner_changed", @"id":@(token),
                       @"process":owner[@"process"], @"image":owner[@"image"]});
                last = owner = nil;
                identity = nil;
                return;
            }
            emit(row);
            last = row;
        }
    };
    onDesc(src, record);
    onCount(src, record);
    onEnd(src, ^(Ref ignored) {
        (void)ignored;
        if (!described) noDescription++;
        if (last) emit(@{@"kind":@"end", @"id":@(token)});
        last = nil;
    });
    describe(src);
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc == 2 && !strcmp(argv[1],"--loopback-test")) testPID = getppid();
        else if (argc == 2 && !strcmp(argv[1],"--tools")) {
            NSData *data = [[NSFileHandle fileHandleWithStandardInput] readDataToEndOfFile];
            tools = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            if (![tools isKindOfClass:[NSDictionary class]] || !tools.count || tools.count > 32) return 64;
        } else if (argc != 1) return 64;
        if (!loadAPI()) return 2;
        writer = dispatch_queue_create("harnesswatch.pipe",
            dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL,
                                                    QOS_CLASS_USER_INITIATED, 0));
        slots = dispatch_semaphore_create(4096);
        initial = YES;
        mach_timebase_info(&timebase);
        recent = [NSMutableDictionary dictionary];
        // Keep callback work serialized at the priority of a foreground watch.
        dispatch_queue_t queue = dispatch_queue_create("harnesswatch.events",
            dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL,
                                                    QOS_CLASS_USER_INITIATED, 0));
        deliveryFailures();
        Ref mgr = create(NULL, queue, ^(Ref src) { watch(src); });
        if (!mgr) return 3;
        __block int buffer = 0;
        dispatch_async(queue, ^{
            buffer = receiveBuffer();
            tcp(mgr);
            udp(mgr);
        });
        static dispatch_source_t timer;
        timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, queue);
        dispatch_source_set_timer(timer,dispatch_time(DISPATCH_TIME_NOW,100*NSEC_PER_MSEC),
                                  NSEC_PER_SEC,50*NSEC_PER_MSEC);
        dispatch_source_set_event_handler(timer, ^{
            uint64_t began = clock_gettime_nsec_np(CLOCK_MONOTONIC);
            update(mgr, ^{
                initial = NO;
                expireOwners();
                if (!buffer) buffer = receiveBuffer();
                emit(@{@"kind":@"pulse", @"sources":@(nextFlow), @"dropped":@(dropped),
                       @"refreshBeganNs":@(began), @"buffer":@(buffer),
                       @"hostFailures":deliveryFailures(),
                       @"watchFailures":@(watchFailures), @"undescribed":@(noDescription)});
            });
        });
        dispatch_resume(timer);
        dispatch_main();
    }
}
