#import <LocalAuthentication/LocalAuthentication.h>
#import <UIKit/UIKit.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

typedef void (*FirmicaReply)(uint64_t, int, const char *, const uint8_t *, size_t);
enum { Success, Cancelled, Unavailable, TooLarge };

void *firmica_ios_authorization(bool spanish) {
    LAContext *context = [LAContext new];
    context.localizedReason = spanish ? @"Autoriza la firma que has revisado."
                                      : @"Authorize the signature you reviewed.";
    context.touchIDAuthenticationAllowableReuseDuration = 0;
    return (__bridge_retained void *)context;
}

bool firmica_ios_authorize(void *handle) {
    LAContext *context = (__bridge LAContext *)handle;
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    // The reply runs on a private queue. Read its result only after a successful wait.
    __block BOOL approved = NO;
    [context evaluatePolicy:LAPolicyDeviceOwnerAuthentication
            localizedReason:context.localizedReason
                      reply:^(BOOL success, NSError *error) {
        (void)error;
        approved = success;
        dispatch_semaphore_signal(done);
    }];
    if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 90 * NSEC_PER_SEC)) != 0) {
        [context invalidate];
        return false;
    }
    return approved;
}

void firmica_ios_invalidate(void *handle) {
    [(__bridge LAContext *)handle invalidate];
}

void firmica_ios_release(void *handle) {
    LAContext *context = (__bridge_transfer LAContext *)handle;
    [context invalidate];
}

// Shared by the export picker and the simulator's native signing test.
char *firmica_ios_stage(const uint8_t *bytes, size_t length, const char *filename) {
    @autoreleasepool {
        NSURL *directory = [NSURL fileURLWithPath:
            [NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString]
                                    isDirectory:YES];
        NSFileManager *manager = NSFileManager.defaultManager;
        NSError *error = nil;
        if (![manager createDirectoryAtURL:directory
                withIntermediateDirectories:NO
                                 attributes:@{NSFilePosixPermissions: @0700}
                                      error:&error]) return NULL;
        NSURL *file = [directory URLByAppendingPathComponent:@(filename) isDirectory:NO];
        NSData *data = [NSData dataWithBytesNoCopy:(void *)bytes length:length freeWhenDone:NO];
        if (![data writeToURL:file options:NSDataWritingAtomic | NSDataWritingFileProtectionComplete error:&error]) {
            [manager removeItemAtURL:directory error:NULL];
            return NULL;
        }
        return strdup(file.fileSystemRepresentation);
    }
}

static NSData *readDocument(NSURL *url, size_t limit, int *status) {
    *status = Unavailable;
    BOOL scoped = [url startAccessingSecurityScopedResource];
    NSFileCoordinator *coordinator = [[NSFileCoordinator alloc] initWithFilePresenter:nil];
    __block NSData *result = nil;
    @try {
        [coordinator coordinateReadingItemAtURL:url options:0 error:NULL byAccessor:^(NSURL *file) {
            NSNumber *regular = nil;
            if (![file getResourceValue:&regular forKey:NSURLIsRegularFileKey error:NULL] || !regular.boolValue) return;
            NSFileHandle *reader = [NSFileHandle fileHandleForReadingFromURL:file error:NULL];
            if (!reader) return;
            NSMutableData *data = [NSMutableData data];
            while (data.length <= limit) {
                NSData *chunk = [reader readDataUpToLength:MIN(65536, limit + 1 - data.length) error:NULL];
                if (!chunk) break;
                if (chunk.length == 0) {
                    result = data;
                    *status = Success;
                    break;
                }
                [data appendData:chunk];
            }
            if (data.length > limit) *status = TooLarge;
            [reader closeAndReturnError:NULL];
        }];
    } @finally {
        if (scoped) [url stopAccessingSecurityScopedResource];
    }
    return result;
}

@interface FirmicaPicker : NSObject <UIDocumentPickerDelegate, UIAdaptivePresentationControllerDelegate>
@property(nonatomic) uint64_t token;
@property(nonatomic) size_t limit;
@property(nonatomic) FirmicaReply reply;
@property(nonatomic, strong) NSURL *stagingDirectory;
@property(nonatomic, weak) UIDocumentPickerViewController *controller;
@property(nonatomic) BOOL reading;
-(void)finish:(int)status name:(NSString *)name data:(NSData *)data;
@end

// Picking and completion are serialized on the main queue. The delegate ignores a reply
// from a dismissed controller after the user starts a new request.
static FirmicaPicker *currentPicker;

static void removeStagingDirectory(NSURL *directory) {
    if (directory) {
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            [NSFileManager.defaultManager removeItemAtURL:directory error:NULL];
        });
    }
}

@implementation FirmicaPicker
-(void)finish:(int)status name:(NSString *)name data:(NSData *)data {
    if (currentPicker != self) return;
    NSURL *directory = self.stagingDirectory;
    FirmicaReply reply = self.reply;
    uint64_t token = self.token;
    currentPicker = nil;
    removeStagingDirectory(directory);
    reply(token, status, name.UTF8String, data.bytes, data.length);
}
-(void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller {
    [self finish:Cancelled name:nil data:nil];
}
-(void)presentationControllerDidDismiss:(UIPresentationController *)controller {
    if (!self.reading) [self finish:Cancelled name:nil data:nil];
}
-(void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    if (self.stagingDirectory) {
        [self finish:urls.count == 1 ? Success : Cancelled name:nil data:nil];
        return;
    }
    if (urls.count != 1 || self.reading) {
        [self finish:Unavailable name:nil data:nil];
        return;
    }
    self.reading = YES;
    NSURL *url = urls.firstObject;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        int status;
        NSData *data = readDocument(url, self.limit, &status);
        dispatch_async(dispatch_get_main_queue(), ^{
            [self finish:status name:url.lastPathComponent data:data];
        });
    });
}
@end

static UIViewController *activePresenter(void) {
    UIViewController *presenter = nil;
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (scene.activationState != UISceneActivationStateForegroundActive ||
            ![scene isKindOfClass:UIWindowScene.class]) continue;
        for (UIWindow *window in ((UIWindowScene *)scene).windows) {
            if (window.isKeyWindow) presenter = window.rootViewController;
        }
        if (presenter) break;
    }
    // Tao still uses an application delegate and creates its window without a scene.
    if (!presenter && UIApplication.sharedApplication.applicationState == UIApplicationStateActive) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        for (UIWindow *window in UIApplication.sharedApplication.windows) {
            if (window.isKeyWindow) presenter = window.rootViewController;
        }
#pragma clang diagnostic pop
    }
    return presenter;
}

static void presentPicker(FirmicaPicker *request, NSURL *url, NSTimeInterval deadline) {
    if (currentPicker != request) return;
    UIViewController *presenter = activePresenter();
    if (!presenter.view.window || presenter.presentedViewController) {
        // LocalAuthentication may return success while its system sheet still
        // makes the app inactive. Keep this request cancellable during dismissal.
        if (url && UIApplication.sharedApplication.applicationState != UIApplicationStateBackground &&
            NSProcessInfo.processInfo.systemUptime < deadline) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 100 * NSEC_PER_MSEC),
                           dispatch_get_main_queue(), ^{
                presentPicker(request, url, deadline);
            });
        } else {
            [request finish:Unavailable name:nil data:nil];
        }
        return;
    }
    UIDocumentPickerViewController *picker = url
        ? [[UIDocumentPickerViewController alloc] initForExportingURLs:@[url] asCopy:YES]
        : [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:@[UTTypeData] asCopy:NO];
    picker.allowsMultipleSelection = NO;
    picker.delegate = request;
    picker.presentationController.delegate = request;
    request.controller = picker;
    [presenter presentViewController:picker animated:YES completion:nil];
}

void firmica_ios_pick(uint64_t token, size_t limit, const char *path, FirmicaReply reply) {
    NSString *file = path ? @(path) : nil;
    dispatch_async(dispatch_get_main_queue(), ^{
        NSURL *url = file ? [NSURL fileURLWithPath:file] : nil;
        NSURL *directory = url.URLByDeletingLastPathComponent;
        if (currentPicker) {
            removeStagingDirectory(directory);
            reply(token, Unavailable, NULL, NULL, 0);
            return;
        }
        FirmicaPicker *request = [FirmicaPicker new];
        request.token = token;
        request.limit = limit;
        request.reply = reply;
        request.stagingDirectory = directory;
        currentPicker = request;
        presentPicker(request, url, NSProcessInfo.processInfo.systemUptime + 5.0);
    });
}

void firmica_ios_cancel_picker(uint64_t token) {
    dispatch_async(dispatch_get_main_queue(), ^{
        FirmicaPicker *picker = currentPicker;
        if (!picker || picker.token != token) return;
        [picker.controller dismissViewControllerAnimated:YES completion:nil];
        [picker finish:Cancelled name:nil data:nil];
    });
}

@interface FirmicaDocumentPreview : NSObject <UIDocumentInteractionControllerDelegate>
@property(nonatomic, strong) UIDocumentInteractionController *controller;
@property(nonatomic, strong) NSURL *file;
@property(nonatomic, weak) UIViewController *presenter;
@end

static FirmicaDocumentPreview *activePreview;

@implementation FirmicaDocumentPreview
-(UIViewController *)documentInteractionControllerViewControllerForPreview:(UIDocumentInteractionController *)controller {
    return self.presenter;
}
-(void)documentInteractionControllerDidEndPreview:(UIDocumentInteractionController *)controller {
    removeStagingDirectory(self.file.URLByDeletingLastPathComponent);
    if (activePreview == self) activePreview = nil;
}
@end

void firmica_ios_show_export(const char *path, bool share) {
    NSString *file = @(path);
    dispatch_async(dispatch_get_main_queue(), ^{
        NSURL *url = [NSURL fileURLWithPath:file];
        NSURL *directory = url.URLByDeletingLastPathComponent;
        UIViewController *presenter = activePresenter();
        if (!presenter.view.window || presenter.presentedViewController || activePreview) {
            removeStagingDirectory(directory);
            return;
        }
        if (share) {
            UIActivityViewController *controller = [[UIActivityViewController alloc] initWithActivityItems:@[url]
                                                                                      applicationActivities:nil];
            controller.popoverPresentationController.sourceView = presenter.view;
            controller.popoverPresentationController.sourceRect = CGRectMake(
                CGRectGetMidX(presenter.view.bounds), CGRectGetMidY(presenter.view.bounds), 1, 1);
            controller.completionWithItemsHandler = ^(UIActivityType type, BOOL completed, NSArray *items, NSError *error) {
                removeStagingDirectory(directory);
            };
            [presenter presentViewController:controller animated:YES completion:nil];
            return;
        }
        FirmicaDocumentPreview *preview = [FirmicaDocumentPreview new];
        preview.file = url;
        preview.presenter = presenter;
        preview.controller = [UIDocumentInteractionController interactionControllerWithURL:url];
        preview.controller.delegate = preview;
        activePreview = preview;
        if (![preview.controller presentPreviewAnimated:YES]) {
            activePreview = nil;
            removeStagingDirectory(directory);
        }
    });
}
