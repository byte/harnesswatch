// Aqua Tk owns the main thread. The button only queues a request to show status.
#import <AppKit/AppKit.h>

static NSStatusItem *item;
static BOOL clicked;

@interface HWTrayTarget : NSObject
@end
@implementation HWTrayTarget
- (void)openPanel:(id)sender {
    clicked = YES;
}
@end
static HWTrayTarget *target;

void HWTrayClose(void) {
    @autoreleasepool {
        if (item) {
            item.button.target = nil;
            [[NSStatusBar systemStatusBar] removeStatusItem:item];
            item = nil;
        }
        target = nil;
        clicked = NO;
    }
}

int HWTrayOpen(void) {
    @autoreleasepool {
        if (!NSApp || ![NSThread isMainThread] || item) return 0;
        item = [[NSStatusBar systemStatusBar] statusItemWithLength:NSVariableStatusItemLength];
        if (!item.button) {
            HWTrayClose();
            return 0;
        }
        target = [HWTrayTarget new];
        item.button.title = @"HW";
        item.button.target = target;
        item.button.action = @selector(openPanel:);
        item.button.accessibilityLabel = @"HarnessWatch status and controls";
        return 1;
    }
}

int HWTrayPoll(const char *state) {
    @autoreleasepool {
        if (!item || !item.visible || !item.button) return -1;
        NSString *health = [NSString stringWithUTF8String:state];
        if (!health) return -1;
        NSString *title = [@"HW " stringByAppendingString:health];
        if (![item.button.title isEqualToString:title]) {
            item.button.title = title;
            item.button.toolTip = [@"HarnessWatch · " stringByAppendingString:health];
            item.button.accessibilityValue = health;
        }
        BOOL open = clicked;
        clicked = NO;
        if (open) [NSApp activateIgnoringOtherApps:YES];
        return open;
    }
}

// Exercise this process's actual button target without synthetic system input.
int HWTrayPress(void) {
    @autoreleasepool {
        if (!item.visible || !item.button.window) return 0;
        [item.button performClick:nil];
        return clicked;
    }
}
