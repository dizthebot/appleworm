// WKProbeLoader.m — minimal WKWebView host for WebCodecs probes
// Usage: ./WKProbeLoader <url> <timeout_seconds>
#import <WebKit/WebKit.h>
#import <Foundation/Foundation.h>

@interface Delegate : NSObject <WKScriptMessageHandler, WKNavigationDelegate>
@property (nonatomic, assign) int timeout;
@property (nonatomic, assign) BOOL done;
@end

@implementation Delegate
- (void)userContentController:(WKUserContentController *)ucc didReceiveScriptMessage:(WKScriptMessage *)msg {
    NSString *body = [NSString stringWithFormat:@"PAGE_MESSAGE=%@", msg.body];
    printf("%s\n", body.UTF8String);
    fflush(stdout);
    if ([body containsString:@"COMPLETE:"]) {
        self.done = YES;
    }
}
- (void)webView:(WKWebView *)webView didFinishNavigation:(WKNavigation *)navigation {
    printf("PRODUCER_BOOTSTRAP_READY=1\n");
    fflush(stdout);
}
- (void)webView:(WKWebView *)webView didFailNavigation:(WKNavigation *)navigation withError:(NSError *)error {
    printf("NAV_ERROR=%s\n", error.localizedDescription.UTF8String);
    self.done = YES;
}
@end

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <url> <timeout_seconds>\n", argv[0]);
        return 2;
    }
    @autoreleasepool {
        NSString *url = [NSString stringWithUTF8String:argv[1]];
        int timeout = atoi(argv[2]);

        WKWebViewConfiguration *cfg = [[WKWebViewConfiguration alloc] init];
        [cfg.userContentController addScriptMessageHandler:[[Delegate alloc] init] name:@"appleworm"];
        cfg.preferences.javaScriptEnabled = YES;

        WKWebView *wv = [[WKWebView alloc] initWithFrame:CGRectMake(0, 0, 640, 480) configuration:cfg];
        wv.navigationDelegate = (id<WKNavigationDelegate>)cfg.userContentController;

        NSURL *nsurl = [NSURL URLWithString:url];
        [wv loadRequest:[NSURLRequest requestWithURL:nsurl]];

        NSDate *start = [NSDate date];
        while ([[NSDate date] timeIntervalSinceDate:start] < timeout) {
            [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.1]];
        }
        printf("TIMEOUT\n");
    }
    return 0;
}
