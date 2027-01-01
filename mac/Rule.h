#import <NetworkExtension/NetworkExtension.h>
#import <Security/Security.h>

// Only these fields survive the import. Unsupported conditions invalidate the
// entire draft, including conditions that appear to narrow the selected app.
@interface HWRule : NSObject
+ (instancetype)parse:(NSData *)draft;
@property (readonly) NSString *app, *profile, *destination;
@property (readonly) nw_endpoint_t endpoint;
@property (readonly) BOOL loopback;
- (NEFilterSettings *)settings;
- (SecRequirementRef)requirementForTeam:(NSString *)team identifier:(NSString *)identifier CF_RETURNS_RETAINED;
@end

typedef NS_ENUM(NSInteger, HWDecision) { HWPass, HWGap, HWMatch };
HWDecision decide(HWRule *rule, uid_t owner, SecRequirementRef requirement,
                  NETrafficDirection direction, int proto, nw_endpoint_t remote,
                  NSData *app, NSData *process);
