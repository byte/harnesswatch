// macOS 15+ feasibility probe, not an installable extension. No preferences,
// traffic or live callbacks. The only enrolled executable is this test process.
#import <NetworkExtension/NetworkExtension.h>
#import <Security/Security.h>
#include <arpa/inet.h>
#include <bsm/libbsm.h>
#include <mach/mach.h>
#include <unistd.h>

// Route just the destination to the provider. A drop here would affect every
// user's clients before the provider could check the actual socket owner.
static NEFilterSettings *settings(nw_endpoint_t target) {
    const struct sockaddr *addr = nw_endpoint_get_address(target);
    if (!addr || (addr->sa_family != AF_INET && addr->sa_family != AF_INET6)) return nil;
    NENetworkRule *network = [[NENetworkRule alloc]
        initWithRemoteNetworkEndpoint:target remotePrefix:addr->sa_family == AF_INET ? 32 : 128
        localNetworkEndpoint:nil localPrefix:0 protocol:NENetworkRuleProtocolTCP
        direction:NETrafficDirectionOutbound];
    NEFilterRule *rule = [[NEFilterRule alloc] initWithNetworkRule:network action:NEFilterActionFilterData];
    return [[NEFilterSettings alloc] initWithRules:@[rule] defaultAction:NEFilterActionAllow];
}

static BOOL samePeer(nw_endpoint_t target, nw_endpoint_t remote) {
    if (!target || !remote) return NO;
    const struct sockaddr *a = nw_endpoint_get_address(target), *b = nw_endpoint_get_address(remote);
    if (!a || !b || a->sa_family != b->sa_family) return NO;
    if (a->sa_family == AF_INET) {
        const struct sockaddr_in *x = (const void *)a, *y = (const void *)b;
        return x->sin_port && x->sin_port == y->sin_port && x->sin_addr.s_addr == y->sin_addr.s_addr;
    }
    if (a->sa_family != AF_INET6) return NO;
    const struct sockaddr_in6 *x = (const void *)a, *y = (const void *)b;
    return x->sin6_port && x->sin6_port == y->sin6_port && !x->sin6_scope_id && !y->sin6_scope_id &&
           !IN6_IS_ADDR_V4MAPPED(&x->sin6_addr) && IN6_ARE_ADDR_EQUAL(&x->sin6_addr, &y->sin6_addr);
}

static BOOL directOwner(NSData *app, NSData *process, uid_t uid, SecRequirementRef requirement) {
    audit_token_t token;
    if (!requirement || process.length != sizeof(token) || ![process isEqualToData:app]) return NO;
    [process getBytes:&token length:sizeof(token)];
    if (audit_token_to_euid(token) != uid || audit_token_to_ruid(token) != uid) return NO;
    NSDictionary *attributes = @{(__bridge NSString *)kSecGuestAttributeAudit: process};
    SecCodeRef code = NULL;
    if (SecCodeCopyGuestWithAttributes(NULL, (__bridge CFDictionaryRef)attributes, 0, &code)) return NO;
    OSStatus result = SecCodeCheckValidity(code, 0, requirement);
    CFRelease(code);
    return result == errSecSuccess;
}

// Compile the real callback against the SDK. The verifier calls its decision
// function with explicit inputs, never fabricating an OS-owned NEFilterFlow.
@interface ProbeFilter : NEFilterDataProvider
@end

static nw_endpoint_t target;
static SecRequirementRef enrolled;
static uid_t owner;

static BOOL shouldDrop(NETrafficDirection direction, int proto, nw_endpoint_t remote,
                       NSData *app, NSData *process) {
    return direction == NETrafficDirectionOutbound && proto == IPPROTO_TCP &&
           samePeer(target, remote) && directOwner(app, process, owner, enrolled);
}

@implementation ProbeFilter
- (NEFilterNewFlowVerdict *)handleNewFlow:(NEFilterFlow *)flow {
    if ([flow isKindOfClass:NEFilterSocketFlow.class]) {
        NEFilterSocketFlow *socket = (NEFilterSocketFlow *)flow;
        if (shouldDrop(flow.direction, socket.socketProtocol, socket.remoteFlowEndpoint,
                       flow.sourceAppAuditToken, flow.sourceProcessAuditToken))
            return [NEFilterNewFlowVerdict dropVerdict];
    }
    return [NEFilterNewFlowVerdict allowVerdict];
}
@end

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "Failed: %s\n", #expr); return 1; } } while (0)

int main(void) {
    @autoreleasepool {
        audit_token_t token;
        mach_msg_type_number_t count = TASK_AUDIT_TOKEN_COUNT;
        CHECK(task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&token, &count) == KERN_SUCCESS);
        NSData *me = [NSData dataWithBytes:&token length:sizeof(token)];
        owner = getuid();
        SecCodeRef code = NULL;
        CHECK(SecCodeCopySelf(0, &code) == errSecSuccess);
        CHECK(SecCodeCopyDesignatedRequirement(code, 0, &enrolled) == errSecSuccess);
        CFRelease(code);
        SecRequirementRef other = NULL;
        CHECK(SecRequirementCreateWithString(CFSTR("identifier \"invalid.other\""), 0, &other) == errSecSuccess);
        CHECK(directOwner(me, me, owner, enrolled));
        CHECK(!directOwner(me, me, owner, other));
        CHECK(!directOwner(me, me, owner + 1, enrolled));
        CHECK(!directOwner(me, nil, owner, enrolled));
        CHECK(!directOwner([NSMutableData dataWithLength:sizeof(token)], me, owner, enrolled));
        CFRelease(other);
        CHECK([NEFilterNewFlowVerdict dropVerdict] && [NEFilterNewFlowVerdict allowVerdict]);
        for (NSString *host in @[@"127.0.0.1", @"::1"]) {
            target = nw_endpoint_create_host(host.UTF8String, "8443");
            NEFilterSettings *config = settings(target);
            CHECK(config && config.defaultAction == NEFilterActionAllow && config.rules.count == 1);
            CHECK(config.rules.firstObject.action == NEFilterActionFilterData);
            NENetworkRule *network = config.rules.firstObject.networkRule;
            CHECK(network.matchDirection == NETrafficDirectionOutbound);
            CHECK(network.matchProtocol == NENetworkRuleProtocolTCP);
            CHECK(network.matchRemotePrefix == ([host isEqualToString:@"::1"] ? 128 : 32));
            CHECK(samePeer(network.matchRemoteHostOrNetworkEndpoint, target));
            nw_endpoint_t peer = nw_endpoint_create_host(host.UTF8String, "8443");
            CHECK(shouldDrop(NETrafficDirectionOutbound, IPPROTO_TCP, peer, me, me));
            CHECK(!shouldDrop(NETrafficDirectionInbound, IPPROTO_TCP, peer, me, me));
            CHECK(!shouldDrop(NETrafficDirectionOutbound, IPPROTO_UDP, peer, me, me));
            CHECK(!shouldDrop(NETrafficDirectionOutbound, IPPROTO_TCP, peer, nil, me));
            CHECK(!shouldDrop(NETrafficDirectionOutbound, IPPROTO_TCP, nil, me, me));
            CHECK(!samePeer(target, nw_endpoint_create_host(host.UTF8String, "8444")));
            CHECK(!samePeer(target, nw_endpoint_create_host("127.0.0.2", "8443")));
            CHECK(!samePeer(target, nw_endpoint_create_host("::2", "8443")));
            CHECK(!samePeer(target, nw_endpoint_create_host("localhost", "8443")));
        }
        CFRelease(enrolled);
        puts("Passed: TCP v4/v6 settings, audit token, signing requirement and decision controls.");
        puts("Offline only: no extension activated, no traffic filtered.");
    }
    return 0;
}
