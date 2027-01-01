#import "Rule.h"

#define HW_HOST @"org.harnesswatch.Companion"
#define HW_EXTENSION HW_HOST @".Filter"
#define HW_SERVICE HW_TEAM @"." HW_HOST @".control"
#define HW_LEASE (60ull * NSEC_PER_SEC)

static inline NSString *peerRequirement(NSString *identifier) {
    return [NSString stringWithFormat:@"anchor apple generic and certificate leaf[subject.OU] = \"%@\" and identifier \"%@\"", HW_TEAM, identifier];
}

// Generation is an opaque compare-and-swap token, independent of draft version.
@protocol HWControl
- (void)status:(void (^)(NSString *generation, NSString *scope, uint64_t deadline,
                         BOOL blocking, uint64_t matches, uint64_t gaps))reply;
- (void)apply:(NSData *)draft team:(NSString *)team identifier:(NSString *)identifier
        block:(BOOL)block replacing:(NSString *)generation reply:(void (^)(BOOL))reply;
- (void)disarm:(NSString *)generation reply:(void (^)(BOOL))reply;
@end

typedef void (^HWInstall)(NEFilterSettings *, void (^)(NSError *));
@interface HWSession : NSObject <NSXPCListenerDelegate, HWControl>
- (instancetype)initWithOwner:(uid_t)owner listener:(NSXPCListener *)listener install:(HWInstall)install;
- (void)stop;
- (NEFilterNewFlowVerdict *)handleNewFlow:(NEFilterFlow *)flow;
@end
