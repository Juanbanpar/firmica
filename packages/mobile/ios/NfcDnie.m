#import <Foundation/Foundation.h>
#import <TargetConditionals.h>
#if !TARGET_OS_SIMULATOR
#import <CoreNFC/CoreNFC.h>
#endif

// Status codes returned to Rust (`packages/mobile/src/ios/nfc.rs`).
enum {
    FirmicaNfcOk = 0,
    FirmicaNfcUnavailable = 1,
    FirmicaNfcCancelled = 2,
    FirmicaNfcTagLost = 3,
    FirmicaNfcError = 4,
};

bool firmica_ios_nfc_available(void) {
#if TARGET_OS_SIMULATOR
    return false;
#else
    if (@available(iOS 13.0, *)) {
        return [NFCTagReaderSession readingAvailable];
    }
    return false;
#endif
}

#if TARGET_OS_SIMULATOR

void *firmica_ios_nfc_begin(const char *prompt, int *out_status) {
    (void)prompt;
    if (out_status) *out_status = FirmicaNfcUnavailable;
    return NULL;
}

int firmica_ios_nfc_transceive(
    void *handle,
    const uint8_t *apdu,
    size_t apdu_len,
    uint8_t *resp_buf,
    size_t resp_cap,
    size_t *out_len
) {
    (void)handle; (void)apdu; (void)apdu_len; (void)resp_buf; (void)resp_cap; (void)out_len;
    return FirmicaNfcUnavailable;
}

void firmica_ios_nfc_set_message(void *handle, const char *message) {
    (void)handle; (void)message;
}

void firmica_ios_nfc_finish(void *handle, const char *error_message) {
    (void)handle; (void)error_message;
}

#else

@interface FirmicaNfcBridge : NSObject <NFCTagReaderSessionDelegate>
@property(nonatomic, strong) NFCTagReaderSession *session;
@property(nonatomic, strong) id<NFCISO7816Tag> tag;
@property(nonatomic, strong) dispatch_semaphore_t connectedSem;
@property(nonatomic) int connectStatus;
@end

@implementation FirmicaNfcBridge

- (void)tagReaderSessionDidBecomeActive:(NFCTagReaderSession *)session {
    (void)session;
}

- (void)tagReaderSession:(NFCTagReaderSession *)session didInvalidateWithError:(NSError *)error {
    if (!self.tag) {
        if (error && error.code == NFCReaderSessionInvalidationErrorUserCanceled) {
            self.connectStatus = FirmicaNfcCancelled;
        } else {
            self.connectStatus = FirmicaNfcTagLost;
        }
        dispatch_semaphore_signal(self.connectedSem);
    }
}

- (void)tagReaderSession:(NFCTagReaderSession *)session didDetectTags:(NSArray<__kindof id<NFCTag>> *)tags {
    id<NFCTag> first = tags.firstObject;
    if (!first || first.type != NFCTagTypeISO7816Compatible) {
        [session restartPolling];
        return;
    }
    id<NFCISO7816Tag> isoTag = [first asNFCISO7816Tag];
    [session connectToTag:first completionHandler:^(NSError *error) {
        if (error) {
            self.connectStatus = FirmicaNfcTagLost;
        } else {
            self.tag = isoTag;
            self.connectStatus = FirmicaNfcOk;
        }
        dispatch_semaphore_signal(self.connectedSem);
    }];
}

@end

void *firmica_ios_nfc_begin(const char *prompt, int *out_status) {
    if (!firmica_ios_nfc_available()) {
        if (out_status) *out_status = FirmicaNfcUnavailable;
        return NULL;
    }
    @autoreleasepool {
        FirmicaNfcBridge *bridge = [FirmicaNfcBridge new];
        bridge.connectedSem = dispatch_semaphore_create(0);
        bridge.connectStatus = FirmicaNfcTagLost;
        dispatch_queue_t q = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0);
        NFCTagReaderSession *session = [[NFCTagReaderSession alloc]
            initWithPollingOption:NFCPollingISO14443
                         delegate:bridge
                            queue:q];
        if (!session) {
            if (out_status) *out_status = FirmicaNfcUnavailable;
            return NULL;
        }
        session.alertMessage = prompt ? @(prompt) : @"Hold your DNIe near the top of your iPhone.";
        bridge.session = session;
        [session beginSession];

        if (dispatch_semaphore_wait(bridge.connectedSem,
                                    dispatch_time(DISPATCH_TIME_NOW, 60 * NSEC_PER_SEC)) != 0) {
            [session invalidateSessionWithErrorMessage:@"NFC timeout"];
            if (out_status) *out_status = FirmicaNfcCancelled;
            return NULL;
        }
        if (bridge.connectStatus != FirmicaNfcOk || !bridge.tag) {
            if (out_status) *out_status = bridge.connectStatus;
            return NULL;
        }
        if (out_status) *out_status = FirmicaNfcOk;
        return (__bridge_retained void *)bridge;
    }
}

int firmica_ios_nfc_transceive(
    void *handle,
    const uint8_t *apdu,
    size_t apdu_len,
    uint8_t *resp_buf,
    size_t resp_cap,
    size_t *out_len
) {
    if (!handle || !apdu || apdu_len < 4 || !resp_buf || !out_len) {
        return FirmicaNfcError;
    }
    @autoreleasepool {
        FirmicaNfcBridge *bridge = (__bridge FirmicaNfcBridge *)handle;
        id<NFCISO7816Tag> tag = bridge.tag;
        if (!tag) return FirmicaNfcTagLost;
        NSData *raw = [NSData dataWithBytes:apdu length:apdu_len];
        NFCISO7816APDU *cmd = [[NFCISO7816APDU alloc] initWithData:raw];
        if (!cmd) return FirmicaNfcError;

        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block NSData *replyData = nil;
        __block uint8_t rsw1 = 0;
        __block uint8_t rsw2 = 0;
        __block NSError *replyErr = nil;

        [tag sendCommandAPDU:cmd completionHandler:^(NSData *data, uint8_t sw1, uint8_t sw2, NSError *error) {
            replyData = data;
            rsw1 = sw1;
            rsw2 = sw2;
            replyErr = error;
            dispatch_semaphore_signal(sem);
        }];

        if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 15 * NSEC_PER_SEC)) != 0) {
            return FirmicaNfcTagLost;
        }
        if (replyErr) {
            return FirmicaNfcTagLost;
        }
        size_t total = replyData.length + 2;
        if (total > resp_cap) {
            return FirmicaNfcError;
        }
        if (replyData.length > 0) {
            memcpy(resp_buf, replyData.bytes, replyData.length);
        }
        resp_buf[replyData.length] = rsw1;
        resp_buf[replyData.length + 1] = rsw2;
        *out_len = total;
        return FirmicaNfcOk;
    }
}

void firmica_ios_nfc_set_message(void *handle, const char *message) {
    if (!handle || !message) return;
    @autoreleasepool {
        FirmicaNfcBridge *bridge = (__bridge FirmicaNfcBridge *)handle;
        bridge.session.alertMessage = @(message);
    }
}

void firmica_ios_nfc_finish(void *handle, const char *error_message) {
    if (!handle) return;
    @autoreleasepool {
        FirmicaNfcBridge *bridge = (__bridge_transfer FirmicaNfcBridge *)handle;
        if (error_message) {
            [bridge.session invalidateSessionWithErrorMessage:@(error_message)];
        } else {
            [bridge.session invalidateSession];
        }
    }
}

#endif
