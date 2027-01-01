#import <Cocoa/Cocoa.h>
#import <SystemExtensions/SystemExtensions.h>
#import "Control.h"

@interface Companion : NSObject <NSApplicationDelegate, OSSystemExtensionRequestDelegate>
@end

@implementation Companion {
    NSWindow *_window;
    NSTextField *_status, *_details, *_scope, *_identity, *_message;
    NSButton *_install, *_remove, *_choose, *_observe, *_block, *_disarm;
    NSData *_draft;
    HWRule *_rule;
    NSString *_team, *_identifier, *_generation;
    NSXPCConnection *_link;
    uint64_t _sent;
    BOOL _enabled, _busy, _removing, _active;
}

- (NSTextField *)label:(NSString *)text y:(CGFloat)y height:(CGFloat)height size:(CGFloat)size {
    NSTextField *field = [NSTextField wrappingLabelWithString:text];
    field.frame = NSMakeRect(28, y, 554, height);
    field.font = [NSFont systemFontOfSize:size weight:size >= 14 ? NSFontWeightSemibold : NSFontWeightRegular];
    if (size < 14) field.textColor = NSColor.secondaryLabelColor;
    field.lineBreakMode = NSLineBreakByWordWrapping;
    [_window.contentView addSubview:field];
    return field;
}

- (NSButton *)button:(NSString *)title action:(SEL)action x:(CGFloat)x y:(CGFloat)y {
    NSButton *button = [NSButton buttonWithTitle:title target:self action:action];
    [button sizeToFit];
    [button setFrameOrigin:NSMakePoint(x, y)];
    [_window.contentView addSubview:button];
    return button;
}

- (void)applicationDidFinishLaunching:(NSNotification *)note {
    NSMenu *menu = [NSMenu new];
    NSMenuItem *app = [menu addItemWithTitle:@"" action:nil keyEquivalent:@""];
    app.submenu = [NSMenu new];
    [app.submenu addItemWithTitle:@"Quit HarnessWatch Companion" action:@selector(terminate:) keyEquivalent:@"q"];
    NSMenuItem *edit = [menu addItemWithTitle:@"Edit" action:nil keyEquivalent:@""];
    edit.submenu = [[NSMenu alloc] initWithTitle:@"Edit"];
    [edit.submenu addItemWithTitle:@"Copy" action:@selector(copy:) keyEquivalent:@"c"];
    [edit.submenu addItemWithTitle:@"Paste" action:@selector(paste:) keyEquivalent:@"v"];
    [edit.submenu addItemWithTitle:@"Select All" action:@selector(selectAll:) keyEquivalent:@"a"];
    NSApp.mainMenu = menu;
    _window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 610, 504)
        styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable
        backing:NSBackingStoreBuffered defer:NO];
    _window.title = @"HarnessWatch Companion";
    _window.releasedWhenClosed = NO;
    _status = [self label:HW_LIVE ? @"Checking filter…" : @"Preview only" y:448 height:32 size:23];
    _status.textColor = NSColor.controlAccentColor;
    _details = [self label:HW_LIVE ? @"Waiting for macOS." :
        @"This build can review drafts and signatures. It can’t install a filter or block traffic."
        y:403 height:42 size:13];
    _install = [self button:@"Enable filter…" action:@selector(enable) x:24 y:369];
    _remove = [self button:@"Remove filter…" action:@selector(remove) x:NSMaxX(_install.frame)+6 y:369];
    for (int y = 352; y >= 140; y -= 212) {
        NSBox *line = [[NSBox alloc] initWithFrame:NSMakeRect(28, y, 554, 1)];
        line.boxType = NSBoxSeparator;
        [_window.contentView addSubview:line];
    }
    [self label:@"Rule preview" y:301 height:25 size:17];
    NSButton *example = [self button:@"Try example" action:@selector(example) x:0 y:300];
    NSButton *load = [self button:@"Open draft…" action:@selector(openDraft) x:0 y:300];
    [load setFrameOrigin:NSMakePoint(586 - NSWidth(load.frame), 300)];
    [example setFrameOrigin:NSMakePoint(NSMinX(load.frame) - NSWidth(example.frame) - 6, 300)];
    _scope = [self label:@"Open a JSON draft with one deny rule for an exact TCP address and port."
                       y:239 height:51 size:13];
    _choose = [self button:@"Choose signed CLI…" action:@selector(choose) x:24 y:207];
    _identity = [self label:@"No executable selected." y:153 height:42 size:13];
    [self label:@"Loopback trial" y:100 height:23 size:16];
    _message = [self label:@"Each trial lasts up to 60 seconds. Closing this window won’t end it early."
                         y:58 height:39 size:13];
    _observe = [self button:@"Count matches…" action:@selector(trial:) x:24 y:22];
    _block = [self button:@"Block for 60 s…" action:@selector(trial:) x:NSMaxX(_observe.frame)+6 y:22];
    _disarm = [self button:@"End trial" action:@selector(endTrial) x:0 y:22];
    [_disarm setFrameOrigin:NSMakePoint(586 - NSWidth(_disarm.frame), 22)];
    [self refresh];
    [_window center];
    [_window makeKeyAndOrderFront:nil];
    [NSApp activate];
    if (HW_LIVE) {
        [self preferences:NO];
        NSTimer *timer = [NSTimer timerWithTimeInterval:1 target:self selector:@selector(heartbeat:) userInfo:nil repeats:YES];
        [NSRunLoop.mainRunLoop addTimer:timer forMode:NSRunLoopCommonModes];
    }
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender { return YES; }

- (void)refresh {
    _install.enabled = HW_LIVE && !_busy && !_enabled;
    _remove.enabled = HW_LIVE && !_busy;
    _choose.enabled = _rule != nil;
    BOOL ready = HW_LIVE && !_busy && _generation != nil;
    _disarm.enabled = ready && _active;
    _observe.enabled = _block.enabled = ready && _rule.loopback && _identifier != nil;
}

- (void)readDraft:(NSURL *)url {
    NSNumber *regular = nil;
    [url getResourceValue:&regular forKey:NSURLIsRegularFileKey error:nil];
    NSFileHandle *file = regular.boolValue ? [NSFileHandle fileHandleForReadingFromURL:url error:nil] : nil;
    _draft = [file readDataUpToLength:131073 error:nil];
    [file closeAndReturnError:nil];
    _rule = [HWRule parse:_draft];
    _identifier = _team = nil;
    _identity.stringValue = @"No executable selected.";
    _identity.toolTip = nil;
    _identity.textColor = NSColor.secondaryLabelColor;
    _scope.stringValue = _rule ? [NSString stringWithFormat:@"%@  ·  %@  ·  Deny TCP to %@\n%@",
        _rule.app, _rule.profile, _rule.destination, _rule.loopback ? @"Loopback address. All other destinations remain allowed." :
        @"Preview only. Trials require a loopback address."] :
        @"Unsupported draft. The trial needs one exact TCP deny, a named profile and default allow. It can’t enforce extra conditions, ranges or isolation.";
    _scope.toolTip = _scope.stringValue;
    _scope.textColor = _rule ? NSColor.labelColor : NSColor.systemRedColor;
    [self refresh];
}

- (void)example { [self readDraft:[NSBundle.mainBundle URLForResource:@"loopback" withExtension:@"json"]]; }
- (void)openDraft {
    NSOpenPanel *panel = NSOpenPanel.openPanel;
    panel.message = @"Choose a HarnessWatch JSON draft to preview.";
    if ([panel runModal] == NSModalResponseOK) [self readDraft:panel.URL];
}

- (void)choose {
    NSOpenPanel *panel = NSOpenPanel.openPanel;
    panel.message = @"Choose the signed executable that opens the connection directly.";
    if ([panel runModal] != NSModalResponseOK) return;
    _identifier = _team = nil;
    _identity.stringValue = @"No matching signature. Choose a dedicated signed CLI for this harness, not a script, app bundle or shared runtime.";
    NSNumber *regular = nil;
    [panel.URL getResourceValue:&regular forKey:NSURLIsRegularFileKey error:nil];
    SecStaticCodeRef code = NULL;
    if (regular.boolValue && [NSFileManager.defaultManager isExecutableFileAtPath:panel.URL.path] &&
        !SecStaticCodeCreateWithPath((__bridge CFURLRef)panel.URL, 0, &code)) {
        CFDictionaryRef info = NULL;
        if (!SecCodeCopySigningInformation(code, kSecCSSigningInformation, &info)) {
            NSDictionary *fields = CFBridgingRelease(info);
            NSString *team = fields[(__bridge NSString *)kSecCodeInfoTeamIdentifier];
            NSString *identifier = fields[(__bridge NSString *)kSecCodeInfoIdentifier];
            SecRequirementRef req = [_rule requirementForTeam:team identifier:identifier];
            if (req && !SecStaticCodeCheckValidity(code, kSecCSStrictValidate | kSecCSCheckAllArchitectures, req)) {
                _team = team;
                _identifier = identifier;
                _identity.stringValue = [NSString stringWithFormat:@"Team %@  ·  %@", team, identifier];
            }
            if (req) CFRelease(req);
        }
        CFRelease(code);
    }
    _identity.textColor = _identifier ? NSColor.labelColor : NSColor.systemRedColor;
    _identity.toolTip = _identity.stringValue;
    [self refresh];
}

- (BOOL)confirm:(NSString *)title text:(NSString *)text action:(NSString *)action {
    NSAlert *alert = [NSAlert new];
    alert.messageText = title;
    alert.informativeText = text;
    [alert addButtonWithTitle:@"Cancel"];
    [alert addButtonWithTitle:action];
    return [alert runModal] == NSAlertSecondButtonReturn;
}

- (void)finish:(NSString *)message {
    _busy = NO;
    _message.stringValue = message;
    _message.toolTip = message;
    [self refresh];
}

- (void)enable {
    if (!HW_LIVE || _busy || ![self confirm:@"Enable the HarnessWatch filter?"
        text:@"macOS will request permission to install a system extension and filter sockets. No rule starts automatically."
        action:@"Enable"]) return;
    _removing = NO;
    [self requestExtension];
}

- (void)remove {
    if (!HW_LIVE || _busy || ![self confirm:@"Remove the HarnessWatch filter?"
        text:@"Remove this filter configuration and ask macOS to deactivate the extension." action:@"Remove"]) return;
    _removing = YES;
    [self preferences:YES];
}

- (void)requestExtension {
    _busy = YES;
    [self refresh];
    OSSystemExtensionRequest *request = _removing ?
        [OSSystemExtensionRequest deactivationRequestForExtension:HW_EXTENSION queue:dispatch_get_main_queue()] :
        [OSSystemExtensionRequest activationRequestForExtension:HW_EXTENSION queue:dispatch_get_main_queue()];
    request.delegate = self;
    [OSSystemExtensionManager.sharedManager submitRequest:request];
}

- (void)requestNeedsUserApproval:(OSSystemExtensionRequest *)request {
    _message.stringValue = @"Waiting for approval in System Settings.";
}
- (OSSystemExtensionReplacementAction)request:(OSSystemExtensionRequest *)request
    actionForReplacingExtension:(OSSystemExtensionProperties *)existing withExtension:(OSSystemExtensionProperties *)ext {
    return OSSystemExtensionReplacementActionCancel;
}
- (void)request:(OSSystemExtensionRequest *)request didFailWithError:(NSError *)error {
    [self finish:error.localizedDescription];
}
- (void)request:(OSSystemExtensionRequest *)request didFinishWithResult:(OSSystemExtensionRequestResult)result {
    if (result == OSSystemExtensionRequestWillCompleteAfterReboot) [self finish:@"Restart required. Check the filter again after restart."];
    else if (_removing) [self finish:@"System extension deactivated."];
    else [self preferences:YES];
}

- (void)preferences:(BOOL)change {
    _busy = YES;
    [self refresh];
    NEFilterManager *manager = NEFilterManager.sharedManager;
    [manager loadFromPreferencesWithCompletionHandler:^(NSError *error) {
        if (error) {
            self->_status.stringValue = @"Filter health unknown";
            [self finish:error.localizedDescription];
            return;
        }
        NEFilterProviderConfiguration *config = manager.providerConfiguration;
        if (config && (![config.filterDataProviderBundleIdentifier isEqual:HW_EXTENSION] ||
                       ![config.vendorConfiguration[@"uid"] isEqual:@(getuid())])) {
            self->_status.stringValue = @"Filter unavailable";
            [self finish:@"Different owner or provider. This configuration cannot be changed here."];
            return;
        }
        if (!change) {
            self->_enabled = manager.enabled;
            [self disconnect];
            [self finish:@"Each trial lasts up to 60 seconds. Closing this window won’t end it early."];
        } else if (self->_removing) {
            if (!config) { [self requestExtension]; return; }
            [manager removeFromPreferencesWithCompletionHandler:^(NSError *failure) {
                if (failure) { [self finish:failure.localizedDescription]; return; }
                self->_enabled = NO;
                [self disconnect];
                [self requestExtension];
            }];
        } else {
            config = [NEFilterProviderConfiguration new];
            config.filterSockets = YES;
            config.filterDataProviderBundleIdentifier = HW_EXTENSION;
            config.vendorConfiguration = @{@"uid": @(getuid())};
            manager.providerConfiguration = config;
            manager.localizedDescription = @"HarnessWatch loopback trial";
            manager.enabled = YES;
            [manager saveToPreferencesWithCompletionHandler:^(NSError *failure) {
                if (failure) [self finish:failure.localizedDescription];
                else [self preferences:NO];
            }];
        }
    }];
}

- (void)disconnect {
    [_link invalidate];
    _link = nil;
    _sent = 0;
    _generation = nil;
    _details.toolTip = nil;
    _status.stringValue = _enabled ? @"Filter health unknown" : @"Filter off";
    _details.stringValue = _enabled ? @"Waiting for a verified response. A previous trial may still be running." : @"No enabled HarnessWatch configuration.";
    [self refresh];
}

- (id<HWControl>)remote {
    NSXPCConnection *link = _link;
    return [link remoteObjectProxyWithErrorHandler:^(__unused NSError *error) {
        dispatch_async(dispatch_get_main_queue(), ^{ if (self->_link == link) [self disconnect]; });
    }];
}

- (void)heartbeat:(NSTimer *)timer {
    if (!_enabled) return;
    uint64_t now = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
    if (_sent && now - _sent >= 3ull * NSEC_PER_SEC) [self disconnect];
    if (_sent) return;
    if (!_link) {
        _link = [[NSXPCConnection alloc] initWithMachServiceName:HW_SERVICE options:NSXPCConnectionPrivileged];
        [_link setCodeSigningRequirement:peerRequirement(HW_EXTENSION)];
        _link.remoteObjectInterface = [NSXPCInterface interfaceWithProtocol:@protocol(HWControl)];
        [_link activate];
    }
    _sent = now;
    [[self remote] status:^(NSString *generation, NSString *scope, uint64_t deadline, BOOL blocking, uint64_t matches, uint64_t gaps) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (self->_sent != now) return;
            uint64_t received = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
            if (!generation || received - now >= 3ull * NSEC_PER_SEC) { [self disconnect]; return; }
            self->_sent = 0;
            self->_generation = generation;
            self->_active = deadline > received;
            self->_status.stringValue = deadline > received ? [NSString stringWithFormat:@"%@  ·  %llu s left",
                blocking ? @"Blocking active" : @"Counting only", (deadline - received + NSEC_PER_SEC - 1) / NSEC_PER_SEC] : @"Filter ready · No active trial";
            self->_details.stringValue = scope ? [NSString stringWithFormat:@"%llu %@  ·  %llu coverage gaps\n%@",
                matches, blocking ? @"drop verdicts" : @"matches", gaps, scope] : @"Waiting for a confirmed loopback rule.";
            self->_details.toolTip = self->_details.stringValue;
            [self refresh];
        });
    }];
}

- (void)trial:(NSButton *)sender {
    if (!HW_LIVE || !_generation || !_identifier || !_rule.loopback) return;
    BOOL block = sender == _block;
    NSString *generation = _generation;
    NSString *text = [NSString stringWithFormat:@"%@ · %@ · TCP %@\nTeam %@ · %@\n\nCheck the publisher. This replaces the previous trial for up to 60 seconds, even if you quit. The profile is a label: all projects using this identity under your account share the rule. %@",
        _rule.app, _rule.profile, _rule.destination, _team, _identifier,
        block ? @"Blocking affects every service on this endpoint." : @"Matches are counted and allowed."];
    if (![self confirm:block ? @"Block new connections?" : @"Count new connections?" text:text action:block ? @"Block" : @"Count"]) return;
    if (![_generation isEqual:generation]) {
        [self finish:@"The filter changed during confirmation. Review the current status and try again."];
        return;
    }
    [[self remote] apply:_draft team:_team identifier:_identifier block:block replacing:generation reply:^(BOOL ok) {
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_message.stringValue = ok ? @"Rule accepted. Check the filter status above." : @"Update rejected. Check the current trial before retrying.";
        });
    }];
}

- (void)endTrial {
    if (!HW_LIVE || !_generation) return;
    [[self remote] disarm:_generation reply:^(BOOL ok) {
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_message.stringValue = ok ? @"Trial ended. The filter stays installed." : @"Trial changed. Check the current status and try again.";
        });
    }];
}
@end

int main(void) {
    @autoreleasepool {
        NSApplication *app = NSApplication.sharedApplication;
        __attribute__((objc_precise_lifetime)) Companion *delegate = [Companion new];
        app.delegate = delegate;
        [app run];
    }
    return 0;
}
