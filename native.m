// Local-only event helper for Apple's private NetworkStatistics framework.
// Resolve at runtime so incompatible OS versions fail in a separate process.
#include <mach/mach_time.h>
#include <fcntl.h>
#include <errno.h>
#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <unistd.h>
#include <libproc.h>
#include <arpa/inet.h>
typedef void *Ref;
static Ref (*create)(CFAllocatorRef, dispatch_queue_t, void (^)(Ref));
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
static pid_t testPID;
static uint64_t nextFlow, sequence, dropped;
static BOOL initial = YES;
static uint64_t noDescription;
static mach_timebase_info_data_t timebase;

static void emit(NSDictionary *row) {
    NSMutableDictionary *msg = [row mutableCopy];
    msg[@"seq"] = @(++sequence);
    msg[@"at"] = @([[NSDate date] timeIntervalSince1970]);
    NSData *data = [NSJSONSerialization dataWithJSONObject:msg options:0 error:NULL];
    if (!data || data.length >= 4096) { dropped++; return; }
    NSMutableData *line = [data mutableCopy];
    [line appendBytes:"\n" length:1];
    ssize_t n = write(STDOUT_FILENO, line.bytes, line.length);
    if (n == -1 && errno == EAGAIN) { dropped++; return; }
    if (n != line.length) _exit(4);
}

static NSString *endpoint(NSData *data, int *port) {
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
    if (!inet_ntop(sa->sa_family, ip, buf, sizeof(buf))) return nil;
    return @(buf);
}

static NSString *family(NSString *exe) {
    NSString *name = exe.lastPathComponent;
    if ([exe containsString:@"/Claude.app/Contents/"] ||
        [exe containsString:@"/.local/share/claude/versions/"] ||
        [name isEqual:@"claude"]) return @"Claude";
    if ([exe containsString:@"/ChatGPT.app/Contents/"] ||
        [exe containsString:@"/Codex.app/Contents/"] || [name isEqual:@"codex"]) return @"Codex";
    if ([name isEqual:@"amp"]) return @"Amp";
    if ([exe containsString:@"/Antigravity.app/Contents/"] ||
        [exe containsString:@"/Antigravity IDE.app/Contents/"] ||
        [name isEqual:@"agy"] || ([name isEqual:@"language_server"] &&
        [exe containsString:@"/.gemini/antigravity"])) return @"Antigravity";
    return nil;
}

// Never forward command lines, executable paths or unselected applications.
static NSDictionary *subject(NSDictionary *d) {
    pid_t pid = [d[@"processID"] intValue];
    if (pid <= 0 || (testPID && pid != testPID)) return nil;
    char buf[PROC_PIDPATHINFO_MAXSIZE];
    NSString *path = proc_pidpath(pid,buf,sizeof(buf)) > 0 ? @(buf) : nil;
    NSString *app = testPID ? @"Loopback" : family(path);
    if (path && !app) return nil;
    Identity idn = {0};
    struct proc_bsdinfo bsd = {0};
    uint64_t key = [d[@"uniqueProcessID"] unsignedLongLongValue];
    if (!app || !key || proc_pidinfo(pid,17,0,&idn,sizeof(idn)) != sizeof(idn) ||
        key != idn.unique || proc_pidinfo(pid,PROC_PIDTBSDINFO,0,&bsd,sizeof(bsd)) != sizeof(bsd) ||
        proc_pidpath(pid,buf,sizeof(buf)) <= 0 || ![path isEqual:@(buf)]) {
        NSString *name = d[@"processName"];
        NSDictionary *aliases = @{@"Claude":@"Claude", @"Claude Helper":@"Claude",
            @"Codex":@"Codex", @"Codex (Aperitif":@"Codex", @"ChatGPT":@"Codex",
            @"Antigravity":@"Antigravity", @"Antigravity Hel":@"Antigravity",
            @"language_server":@"unknown"};
        NSString *hint = family(name) ?: (name ? aliases[name] : nil);
        if (app || hint) return @{@"app":@"unresolved", @"hint":hint ?: @"unknown"};
        return nil;
    }
    if (bsd.pbi_uid != getuid()) return nil;
    NSString *component = @"cli";
    NSString *version = @"unknown";
    NSRange range = [path rangeOfString:@".app/Contents/"];
    if (range.location != NSNotFound) {
        component = [path containsString:@"/ChatGPT.app/Contents/"] &&
            ![path.lowercaseString containsString:@"codex"] ? @"shared-host" : @"bundle";
        NSString *plist = [[path substringToIndex:NSMaxRange(range)] stringByAppendingString:@"Info.plist"];
        id value = [NSDictionary dictionaryWithContentsOfFile:plist][@"CFBundleShortVersionString"];
        if ([value isKindOfClass:[NSString class]] && [value length] < 32 &&
            [value rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:
                @"0123456789.-"] invertedSet]].location == NSNotFound) version=value;
    }
    NSString *image = [[[NSUUID alloc] initWithUUIDBytes:idn.image] UUIDString];
    return @{@"app":app, @"component":component, @"image":image, @"version":version,
             @"process":@(key), @"parent":@(idn.parent), @"uid":@(bsd.pbi_uid),
             @"birth":@(bsd.pbi_start_tvsec + bsd.pbi_start_tvusec / 1e6)};
}

static void watch(Ref src) {
    uint64_t token = ++nextFlow;
    __block NSDictionary *owner, *last;
    __block NSNumber *age;
    __block BOOL checked = NO;
    void (^record)(NSDictionary *) = ^(NSDictionary *d) {
        @autoreleasepool {
            if (!checked) {
                owner = subject(d);
                checked = YES;
            }
            if (!owner) return;
            int port=0, local=0;
            NSString *ip = endpoint(d[@"remoteAddress"], &port);
            endpoint(d[@"localAddress"], &local);
            BOOL unknown = !ip || !port;
            if (unknown && (![d[@"provider"] isEqual:@"UDP"] ||
                ![d[@"txBytes"] unsignedLongLongValue])) return;
            if ([owner[@"app"] isEqual:@"unresolved"]) {
                // A dead task's user and executable can no longer be checked.
                // Do not expose its destination or count it as a trusted peer.
                emit(@{@"kind":@"unverified", @"hint":owner[@"hint"],
                       @"id":@(token), @"proto":d[@"provider"] ?: @"unknown"});
                owner = nil;
                return;
            }
            NSString *proto = d[@"provider"];
            if (![@[@"TCP",@"UDP"] containsObject:proto]) return;
            if (!age) {
                uint64_t birth = [d[@"startAbsoluteTime"] unsignedLongLongValue];
                uint64_t current = mach_continuous_time();
                if (birth && birth <= current && timebase.denom) {
                    double ms = (current - birth) * (double)timebase.numer / timebase.denom / 1e6;
                    age = @(ms);
                }
            }
            NSDictionary *row = @{@"kind":@"flow", @"id":@(token), @"owner":owner,
                @"ageMs":age ?: [NSNull null],
                @"ip":ip ?: @"", @"port":@(port), @"local":@(local), @"proto":proto,
                @"state":d[@"TCPState"] ?: @"", @"rx":d[@"rxBytes"] ?: [NSNull null],
                @"tx":d[@"txBytes"] ?: [NSNull null], @"attempts":d[@"connectAttempts"] ?: @0,
                @"established":d[@"connectSuccesses"] ?: @0,
                @"initial":@(initial)};
            if (![row isEqual:last]) {
                emit(row);
                last = row;
            }
        }
    };
    onDesc(src, record);
    onCount(src, record);
    onEnd(src, ^(Ref ignored) {
        if (!checked) noDescription++;
        if (last) emit(@{@"kind":@"end", @"id":@(token)});
        last = nil;
    });
    describe(src);
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc == 2 && !strcmp(argv[1],"--loopback-test")) testPID = getppid();
        else if (argc != 1) return 64;
        if (!loadAPI()) return 2;
        if (fcntl(STDOUT_FILENO, F_SETFL, O_NONBLOCK) < 0) return 3;
        initial = YES;
        mach_timebase_info(&timebase);
        // Keep callback work serialized at the priority of a foreground watch.
        dispatch_queue_t queue = dispatch_queue_create("harnesswatch.events",
            dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL,
                                                    QOS_CLASS_USER_INITIATED, 0));
        Ref mgr = create(NULL, queue, ^(Ref src) { watch(src); });
        if (!mgr) return 3;
        dispatch_async(queue, ^{
            tcp(mgr);
            udp(mgr);
        });
        static dispatch_source_t timer;
        timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, queue);
        dispatch_source_set_timer(timer,dispatch_time(DISPATCH_TIME_NOW,100*NSEC_PER_MSEC),
                                  NSEC_PER_SEC,50*NSEC_PER_MSEC);
        dispatch_source_set_event_handler(timer, ^{
            update(mgr, ^{
                initial = NO;
                emit(@{@"kind":@"pulse", @"sources":@(nextFlow), @"dropped":@(dropped),
                       @"undescribed":@(noDescription)});
            });
        });
        dispatch_resume(timer);
        dispatch_main();
    }
}
