#import "Control.h"

@interface HWFilter : NEFilterDataProvider
@property (atomic, strong) HWSession *session;
@end

@implementation HWFilter
- (void)startFilterWithCompletionHandler:(void (^)(NSError *))completion {
    NSNumber *user = self.filterConfiguration.vendorConfiguration[@"uid"];
    if (![user isKindOfClass:NSNumber.class] || user.longLongValue <= 0 || user.longLongValue >= UINT32_MAX) {
        completion([NSError errorWithDomain:NSPOSIXErrorDomain code:EINVAL userInfo:nil]);
        return;
    }
    NEFilterSettings *pass = [[NEFilterSettings alloc] initWithRules:@[] defaultAction:NEFilterActionAllow];
    [self applySettings:pass completionHandler:^(NSError *error) {
        if (!error) {
            NSXPCListener *listener = [[NSXPCListener alloc] initWithMachServiceName:HW_SERVICE];
            [listener setConnectionCodeSigningRequirement:peerRequirement(HW_HOST)];
            __weak HWFilter *provider = self;
            self.session = [[HWSession alloc] initWithOwner:user.unsignedIntValue listener:listener
                install:^(NEFilterSettings *settings, void (^done)(NSError *)) {
                    [provider applySettings:settings completionHandler:done];
                }];
        }
        completion(error);
    }];
}

- (void)stopFilterWithReason:(NEProviderStopReason)reason completionHandler:(void (^)(void))completion {
    [self.session stop];
    self.session = nil;
    completion();
}

- (NEFilterNewFlowVerdict *)handleNewFlow:(NEFilterFlow *)flow {
    return [self.session handleNewFlow:flow] ?: [NEFilterNewFlowVerdict allowVerdict];
}
@end

@implementation HWSession {
    NSXPCListener *_listener;
    HWInstall _install;
    NSString *_generation, *_scope;
    uid_t _owner;
    HWRule *_rule;
    id _requirement;
    uint64_t _deadline, _matches, _gaps;
    BOOL _blocking;
    NSString *_pending;
}

- (instancetype)initWithOwner:(uid_t)owner listener:(NSXPCListener *)listener install:(HWInstall)install {
    if ((self = [super init])) {
        _owner = owner;
        _generation = NSUUID.UUID.UUIDString;
        _install = [install copy];
        _listener = listener;
        _listener.delegate = self;
        [_listener activate];
    }
    return self;
}

- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)connection {
    @synchronized (self) {
        if (!_generation || listener != _listener || connection.effectiveUserIdentifier != _owner) return NO;
        connection.exportedInterface = [NSXPCInterface interfaceWithProtocol:@protocol(HWControl)];
        connection.exportedObject = self;
        [connection activate];
        return YES;
    }
}

- (void)stop {
    @synchronized (self) {
        [_listener invalidate];
        _listener = nil;
        _generation = _scope = nil;
        _rule = _requirement = nil;
        _deadline = _matches = _gaps = 0;
        _pending = nil;
        _blocking = NO;
    }
}

- (void)status:(void (^)(NSString *, NSString *, uint64_t, BOOL, uint64_t, uint64_t))reply {
    @synchronized (self) {
        if (NSXPCConnection.currentConnection.effectiveUserIdentifier != _owner) {
            reply(nil, nil, 0, NO, 0, 0);
            return;
        }
        reply(_generation, _scope, _deadline, _blocking, _matches, _gaps);
    }
}

- (void)apply:(NSData *)draft team:(NSString *)team identifier:(NSString *)identifier
        block:(BOOL)block replacing:(NSString *)generation reply:(void (^)(BOOL))reply {
    HWRule *rule = [HWRule parse:draft];
    id requirement = CFBridgingRelease([rule requirementForTeam:team identifier:identifier]);
    uint64_t deadline = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) + HW_LEASE;
    @synchronized (self) {
        if (!rule.loopback || !requirement || _pending || ![_generation isEqual:generation] ||
            NSXPCConnection.currentConnection.effectiveUserIdentifier != _owner) {
            reply(NO);
            return;
        }
        _pending = generation;
    }
    _install(rule.settings, ^(NSError *error) {
        @synchronized (self) {
            // Stop or disarm wins even when the OS completes a request late.
            if ([self->_pending isEqual:generation]) self->_pending = nil;
            if (error || ![self->_generation isEqual:generation]) { reply(NO); return; }
            self->_rule = rule;
            self->_requirement = requirement;
            self->_scope = [NSString stringWithFormat:@"%@ · %@ · %@ · %@ / %@", rule.app,
                            rule.profile, rule.destination, team, identifier];
            self->_deadline = deadline;
            self->_matches = self->_gaps = 0;
            self->_blocking = block;
            self->_generation = NSUUID.UUID.UUIDString;
            reply(YES);
        }
    });
}

- (void)disarm:(NSString *)generation reply:(void (^)(BOOL))reply {
    @synchronized (self) {
        if (![_generation isEqual:generation] || NSXPCConnection.currentConnection.effectiveUserIdentifier != _owner) {
            reply(NO);
            return;
        }
        _generation = NSUUID.UUID.UUIDString;
        _deadline = 0;
        _rule = _requirement = nil;
        reply(YES);
    }
}

- (NEFilterNewFlowVerdict *)handleNewFlow:(NEFilterFlow *)flow {
    HWRule *rule;
    id requirement;
    uid_t owner;
    @synchronized (self) {
        if (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) >= _deadline)
            return [NEFilterNewFlowVerdict allowVerdict];
        rule = _rule;
        requirement = _requirement;
        owner = _owner;
    }
    HWDecision decision = HWGap;
    if ([flow isKindOfClass:NEFilterSocketFlow.class]) {
        NEFilterSocketFlow *socket = (NEFilterSocketFlow *)flow;
        decision = decide(rule, owner, (__bridge SecRequirementRef)requirement, flow.direction,
                          socket.socketProtocol, socket.remoteFlowEndpoint,
                          flow.sourceAppAuditToken, flow.sourceProcessAuditToken);
    }
    @synchronized (self) {
        if (_rule == rule && clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) < _deadline) {
            if (decision == HWGap) _gaps++;
            if (decision == HWMatch) {
                _matches++;
                if (_blocking) return [NEFilterNewFlowVerdict dropVerdict];
            }
        }
    }
    return [NEFilterNewFlowVerdict allowVerdict];
}
@end
