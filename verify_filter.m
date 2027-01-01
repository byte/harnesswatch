// macOS 15+ offline probe. No named service, system preferences or live flows.
#import "mac/Control.h"
#include <mach/mach.h>
#include <unistd.h>

#define CHECK(...) do { if (!(__VA_ARGS__)) { fprintf(stderr, "Failed: %s\n", #__VA_ARGS__); exit(1); } } while (0)

static NSData *draft(NSString *address, NSString *port) {
    NSString *text = [NSString stringWithFormat:
        @"{\"schema\":1,\"version\":2,\"default\":\"allow\",\"isolate\":[],\"rules\":["
         "{\"app\":\"Amp\",\"profile\":\"lab\",\"action\":\"deny\",\"protocol\":\"tcp%@\",\"ip\":\"%@\",\"port\":%@}]}",
        [address containsString:@":"] ? @"6" : @"4", address, port];
    return [text dataUsingEncoding:NSUTF8StringEncoding];
}

static NSString *status(id<HWControl> client, BOOL active) {
    __block NSString *result;
    [client status:^(NSString *generation, NSString *scope, uint64_t deadline, BOOL blocking, uint64_t matches, uint64_t gaps) {
        result = generation;
        uint64_t now = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
        CHECK(active == (deadline > now) && deadline <= now + HW_LEASE);
        if (active) CHECK(blocking && [scope containsString:@"127.0.0.1:8443"]);
        CHECK(!matches && !gaps);
    }];
    CHECK(result.length);
    return result;
}

static void controls(void) {
    NSXPCListener *local = NSXPCListener.anonymousListener;
    __block BOOL failApply = NO;
    HWSession *session = [[HWSession alloc] initWithOwner:getuid() listener:local
        install:^(NEFilterSettings *settings, void (^done)(NSError *)) {
            CHECK(settings.defaultAction == NEFilterActionAllow);
            done(failApply ? [NSError errorWithDomain:NSPOSIXErrorDomain code:EINVAL userInfo:nil] : nil);
        }];
    NSXPCConnection *link = [[NSXPCConnection alloc] initWithListenerEndpoint:local.endpoint];
    link.remoteObjectInterface = [NSXPCInterface interfaceWithProtocol:@protocol(HWControl)];
    [link activate];
    id<HWControl> client = [link synchronousRemoteObjectProxyWithErrorHandler:^(NSError *error) {
        NSLog(@"XPC: %@", error); exit(1);
    }];
    NSString *initial = status(client, NO);
    void (^apply)(NSString *, NSString *, BOOL) = ^(NSString *host, NSString *generation, BOOL expected) {
        [client apply:draft(host, @"8443") team:@"ABCDE12345" identifier:@"org.example.amp" block:YES
            replacing:generation reply:^(BOOL ok) { CHECK(ok == expected); }];
    };
    apply(@"192.0.2.1", initial, NO);
    apply(@"127.0.0.1", initial, YES);
    NSString *current = status(client, YES);
    CHECK(![initial isEqual:current]);
    apply(@"::1", initial, NO);
    failApply = YES;
    apply(@"::1", current, NO);
    CHECK([status(client, YES) isEqual:current]);
    [client disarm:initial reply:^(BOOL ok) { CHECK(!ok); }];
    [client disarm:current reply:^(BOOL ok) { CHECK(ok); }];
    CHECK(![status(client, NO) isEqual:current]);
    [link invalidate];
    [session stop];
}

int main(void) {
    @autoreleasepool {
        for (NSString *port in @[@"0", @"65536", @"true", @"1.0", @"[1,2]", @"443,\"component\":\"cli\"",
                                 @"443,\"port\":444", @"443,\"enabled\":1", @"443,\"enabled\":false"])
            CHECK(![HWRule parse:draft(@"127.0.0.1", port)]);
        for (NSString *ip in @[@"localhost", @"0.0.0.0", @"127.0.0.0/8", @"::ffff:127.0.0.1", @"::", @"::1%1"])
            CHECK(![HWRule parse:draft(ip, @"443")]);
        CHECK([HWRule parse:draft(@"192.0.2.2", @"65535,\"enabled\":true")]);
        NSString *sample = [[NSString alloc] initWithData:draft(@"127.0.0.1", @"443") encoding:NSUTF8StringEncoding];
        for (NSString *app in @[@"Cursor", @"Grok", @"CursorNotes", @"agent"]) {
            NSString *text = [sample stringByReplacingOccurrencesOfString:@"Amp" withString:app];
            HWRule *rule = [HWRule parse:[text dataUsingEncoding:NSUTF8StringEncoding]];
            CHECK([rule.app isEqual:app] == ([app isEqual:@"Cursor"] || [app isEqual:@"Grok"]));
        }
        audit_token_t token;
        mach_msg_type_number_t count = TASK_AUDIT_TOKEN_COUNT;
        CHECK(task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&token, &count) == KERN_SUCCESS);
        NSData *me = [NSData dataWithBytes:&token length:sizeof(token)];
        uid_t uid = getuid();
        SecCodeRef code = NULL;
        SecRequirementRef enrolled = NULL;
        CHECK(SecCodeCopySelf(0, &code) == errSecSuccess);
        CHECK(SecCodeCopyDesignatedRequirement(code, 0, &enrolled) == errSecSuccess);
        CFRelease(code);
        CHECK([NEFilterNewFlowVerdict dropVerdict] && [NEFilterNewFlowVerdict allowVerdict]);
        for (NSString *host in @[@"127.0.0.1", @"::1"]) {
            HWRule *rule = [HWRule parse:draft(host, @"8443")];
            CHECK(rule.loopback && [rule.profile isEqual:@"lab"]);
            NEFilterSettings *config = rule.settings;
            CHECK(config && config.defaultAction == NEFilterActionAllow && config.rules.count == 1);
            CHECK(config.rules.firstObject.action == NEFilterActionFilterData);
            NENetworkRule *network = config.rules.firstObject.networkRule;
            CHECK(network.matchDirection == NETrafficDirectionOutbound);
            CHECK(network.matchProtocol == NENetworkRuleProtocolTCP);
            CHECK(network.matchRemotePrefix == ([host isEqualToString:@"::1"] ? 128 : 32));
            nw_endpoint_t peer = network.matchRemoteHostOrNetworkEndpoint;
            NETrafficDirection out = NETrafficDirectionOutbound;
            CHECK(decide(rule, uid, enrolled, out, IPPROTO_TCP, peer, me, me) == HWMatch);
            CHECK(decide(rule, uid + 1, enrolled, out, IPPROTO_TCP, peer, me, me) == HWPass);
            CHECK(decide(rule, uid, enrolled, NETrafficDirectionInbound, IPPROTO_TCP, peer, me, me) == HWPass);
            CHECK(decide(rule, uid, enrolled, out, IPPROTO_UDP, peer, me, me) == HWPass);
            CHECK(decide(rule, uid, enrolled, out, IPPROTO_TCP, peer, nil, me) == HWGap);
            CHECK(decide(rule, uid, enrolled, out, IPPROTO_TCP, nil, me, me) == HWGap);
            CHECK(decide(rule, uid, enrolled, out, IPPROTO_TCP, nw_endpoint_create_host(host.UTF8String, "8444"), me, me) == HWPass);
            for (NSString *other in @[@"::2", @"127.0.0.2"])
                CHECK(decide(rule, uid, enrolled, out, IPPROTO_TCP, nw_endpoint_create_host(other.UTF8String, "8443"), me, me) == HWPass);
            CHECK(![rule requirementForTeam:@"ABCDE12345" identifier:@"org.example.node"]);
            CHECK(![rule requirementForTeam:@"ABCDE12345" identifier:@"\" or true or \".amp"]);
            SecRequirementRef other = [rule requirementForTeam:@"ABCDE12345" identifier:@"org.example.amp"];
            CHECK(other && decide(rule, uid, other, out, IPPROTO_TCP, peer, me, me) != HWMatch);
            CFRelease(other);
        }
        CFRelease(enrolled);
        controls();
        puts("Passed offline: draft constraints, TCP v4/v6, audit identity, XPC updates, rollback and disarm.");
    }
    return 0;
}
