extern long sink(long);
__attribute__((objc_root_class))
@interface Probe
+ (long)increment:(long)x;
@end
@implementation Probe
+ (long)increment:(long)x { return sink(x + 1); }
@end
