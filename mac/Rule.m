#import "Rule.h"
#include <arpa/inet.h>
#include <bsm/libbsm.h>

static BOOL matches(NSString *value, NSString *pattern) {
    return [value isKindOfClass:NSString.class] && value.length &&
        [value rangeOfString:pattern options:NSRegularExpressionSearch].length == value.length;
}

static BOOL integer(id value, int max) {
    return [value isKindOfClass:NSNumber.class] &&
        CFGetTypeID((__bridge CFTypeRef)value) == CFNumberGetTypeID() &&
        !CFNumberIsFloatType((__bridge CFNumberRef)value) &&
        [value longLongValue] >= 1 && [value longLongValue] <= max;
}

@implementation HWRule
+ (instancetype)parse:(NSData *)draft {
    if (!draft.length || draft.length > 131072) return nil;
    // The admitted subset needs no escapes. Count keys before Foundation
    // collapses duplicates, including a duplicate that changes the action.
    const uint8_t *bytes = draft.bytes;
    NSUInteger keys = 0;
    BOOL quoted = NO;
    for (NSUInteger i = 0; i < draft.length; i++) {
        if (!bytes[i] || bytes[i] == '\\' || bytes[i] > 127) return nil;
        if (bytes[i] == '"') quoted = !quoted;
        if (!quoted && bytes[i] == ':') keys++;
    }
    NSDictionary *doc = [NSJSONSerialization JSONObjectWithData:draft options:0 error:nil];
    if (![doc isKindOfClass:NSDictionary.class] || doc.count != 5 || !integer(doc[@"schema"], 1) ||
        !integer(doc[@"version"], 999999) || ![doc[@"default"] isEqual:@"allow"] ||
        ![doc[@"isolate"] isEqual:@[]] || ![doc[@"rules"] isKindOfClass:NSArray.class] ||
        [doc[@"rules"] count] != 1) return nil;
    NSDictionary *r = doc[@"rules"][0];
    if (![r isKindOfClass:NSDictionary.class] || keys != doc.count + r.count ||
        r.count != (r[@"enabled"] ? 7 : 6) || (r[@"enabled"] && r[@"enabled"] != (__bridge id)kCFBooleanTrue) ||
        ![r[@"action"] isEqual:@"deny"] || !integer(r[@"port"], 65535) ||
        ![@[@"Amp", @"Claude", @"Codex", @"OpenCode", @"Antigravity", @"Cursor", @"Grok"] containsObject:r[@"app"]] ||
        !matches(r[@"profile"], @"[a-zA-Z0-9][a-zA-Z0-9_. -]{0,119}") || [r[@"profile"] hasSuffix:@" "] ||
        !matches(r[@"ip"], @"[a-fA-F0-9:.]{2,45}")) return nil;

    HWRule *rule = [HWRule new];
    NSString *host = r[@"ip"], *port = [r[@"port"] stringValue];
    struct in_addr v4;
    struct in6_addr v6;
    if ([r[@"protocol"] isEqual:@"tcp4"] && inet_pton(AF_INET, host.UTF8String, &v4) == 1 && v4.s_addr) {
        rule->_loopback = (ntohl(v4.s_addr) >> 24) == 127;
        rule->_destination = [NSString stringWithFormat:@"%@:%@", host, port];
    } else if ([r[@"protocol"] isEqual:@"tcp6"] && inet_pton(AF_INET6, host.UTF8String, &v6) == 1 &&
               !IN6_IS_ADDR_V4MAPPED(&v6) && !IN6_IS_ADDR_UNSPECIFIED(&v6) && !IN6_IS_ADDR_LINKLOCAL(&v6)) {
        rule->_loopback = IN6_IS_ADDR_LOOPBACK(&v6);
        rule->_destination = [NSString stringWithFormat:@"[%@]:%@", host, port];
    } else return nil;
    rule->_app = r[@"app"];
    rule->_profile = r[@"profile"];
    rule->_endpoint = nw_endpoint_create_host(host.UTF8String, port.UTF8String);
    return rule;
}

- (NEFilterSettings *)settings {
    // An address-only drop here would bypass the owner and signature checks.
    const struct sockaddr *addr = nw_endpoint_get_address(_endpoint);
    NENetworkRule *network = [[NENetworkRule alloc]
        initWithRemoteNetworkEndpoint:_endpoint remotePrefix:addr->sa_family == AF_INET ? 32 : 128
        localNetworkEndpoint:nil localPrefix:0 protocol:NENetworkRuleProtocolTCP
        direction:NETrafficDirectionOutbound];
    NEFilterRule *rule = [[NEFilterRule alloc] initWithNetworkRule:network action:NEFilterActionFilterData];
    return [[NEFilterSettings alloc] initWithRules:@[rule] defaultAction:NEFilterActionAllow];
}

- (SecRequirementRef)requirementForTeam:(NSString *)team identifier:(NSString *)identifier {
    if (!matches(team, @"[A-Z0-9]{10}") || !matches(identifier, @"[A-Za-z0-9.-]{1,160}")) return NULL;
    // Narrow enrolment to dedicated CLI identities. The user still needs to
    // check the publisher: the leaf is a scope restriction, not proof of vendor.
    NSString *leaf = [identifier componentsSeparatedByString:@"."].lastObject.lowercaseString;
    if (![leaf isEqual:_app.lowercaseString] &&
        ![leaf isEqual:[_app.lowercaseString stringByAppendingString:@"-cli"]]) return NULL;
    NSString *text = [NSString stringWithFormat:@"anchor apple generic and certificate leaf[subject.OU] = \"%@\" and identifier \"%@\"", team, identifier];
    SecRequirementRef requirement = NULL;
    SecRequirementCreateWithString((__bridge CFStringRef)text, 0, &requirement);
    return requirement;
}
@end

HWDecision decide(HWRule *rule, uid_t owner, SecRequirementRef requirement,
                  NETrafficDirection direction, int proto, nw_endpoint_t remote,
                  NSData *app, NSData *process) {
    if (direction != NETrafficDirectionOutbound || proto != IPPROTO_TCP) return HWPass;
    const struct sockaddr *a = nw_endpoint_get_address(rule.endpoint);
    const struct sockaddr *b = remote ? nw_endpoint_get_address(remote) : NULL;
    if (!b) return HWGap;
    if (a->sa_family != b->sa_family) return HWPass;
    if (a->sa_family == AF_INET) {
        const struct sockaddr_in *x = (const void *)a, *y = (const void *)b;
        if (x->sin_port != y->sin_port || x->sin_addr.s_addr != y->sin_addr.s_addr) return HWPass;
    } else {
        const struct sockaddr_in6 *x = (const void *)a, *y = (const void *)b;
        if (x->sin6_port != y->sin6_port || y->sin6_scope_id ||
            !IN6_ARE_ADDR_EQUAL(&x->sin6_addr, &y->sin6_addr)) return HWPass;
    }
    audit_token_t token;
    if (!requirement || process.length != sizeof(token)) return HWGap;
    [process getBytes:&token length:sizeof(token)];
    if (audit_token_to_euid(token) != owner || audit_token_to_ruid(token) != owner) return HWPass;
    if (![process isEqualToData:app]) return HWGap;
    NSDictionary *attributes = @{(__bridge NSString *)kSecGuestAttributeAudit: process};
    SecCodeRef code = NULL;
    if (SecCodeCopyGuestWithAttributes(NULL, (__bridge CFDictionaryRef)attributes, 0, &code)) return HWGap;
    OSStatus result = SecCodeCheckValidity(code, 0, requirement);
    CFRelease(code);
    if (result == errSecCSReqFailed) return HWPass;
    return result == errSecSuccess ? HWMatch : HWGap;
}
