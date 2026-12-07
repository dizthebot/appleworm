// keychain-auth-bypass-probe.m
//
// Detects the macOS userauthd keychain authentication bypass described in
// CVE-2026-43728. Creates a temporary keychain with a known password and item,
// locks it, then attempts to unlock it with a deliberately wrong password and
// read the protected item back.
//
// Build:
//   clang scripts/keychain-auth-bypass-probe.m -o /tmp/keychain-auth-bypass-probe \
//       -framework Foundation -framework Security -framework CoreGraphics \
//       -Wno-deprecated-declarations
//
// Run:
//   /tmp/keychain-auth-bypass-probe
//
// Note: SecKeychain* APIs are deprecated but still shipped and are the exact
// APIs affected by CVE-2026-43728; the warnings are expected if the suppress
// flag is omitted.
//
// Output is one line of KEY=value pairs prefixed with KEYCHAIN_AUTH_PROBE_RESULT.

#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <CoreGraphics/CoreGraphics.h>

static void print_result(const char *status, BOOL has_aqua, const char *build,
                         BOOL wrong_pw_accepted, BOOL item_readback, BOOL payload_match,
                         const char *note) {
    printf("KEYCHAIN_AUTH_PROBE_RESULT "
           "status=%s "
           "has_aqua_session=%s "
           "build=%s "
           "wrong_pw_accepted=%s "
           "item_readback=%s "
           "payload_match=%s "
           "note=%s\n",
           status,
           has_aqua ? "true" : "false",
           build ? build : "unknown",
           wrong_pw_accepted ? "true" : "false",
           item_readback ? "true" : "false",
           payload_match ? "true" : "false",
           note ? note : "none");
    fflush(stdout);
}

static NSString *current_build(void) {
    NSProcessInfo *pi = [NSProcessInfo processInfo];
    if ([pi respondsToSelector:@selector(operatingSystemVersionString)]) {
        return [pi operatingSystemVersionString];
    }
    return @"unknown";
}

static void delete_keychain_file(NSString *path) {
    if (!path) return;
    [[NSFileManager defaultManager] removeItemAtPath:path error:nil];
    // Also remove the SQLite sidecar if it exists.
    [[NSFileManager defaultManager] removeItemAtPath:[path stringByAppendingString:@"-db"] error:nil];
}

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        BOOL has_aqua = (CGSessionCopyCurrentDictionary() != NULL);
        NSString *build = current_build();

        NSString *tmp = NSTemporaryDirectory() ?: @"/tmp";
        NSString *uuid = [[NSUUID UUID] UUIDString];
        NSString *kcPath = [tmp stringByAppendingPathComponent:
                            [NSString stringWithFormat:@"appleworm-keychain-probe-%@.keychain", uuid]];

        const char *real_pw = "appleworm_real_pw_42";
        const char *wrong_pw = "appleworm_wrong_pw_99";
        const char *service = "appleworm.probe.service";
        const char *account = "appleworm.probe.account";
        const char *payload = "appleworm-secret-payload-12345";

        SecKeychainRef keychain = NULL;
        OSStatus st;

        // 1. Create temp keychain with the real password.
        st = SecKeychainCreate([kcPath UTF8String],
                               (UInt32)strlen(real_pw), real_pw,
                               false, NULL, &keychain);
        if (st != errSecSuccess) {
            delete_keychain_file(kcPath);
            print_result("error_create", has_aqua, [build UTF8String],
                         NO, NO, NO, "SecKeychainCreate failed");
            return 1;
        }

        // 2. Unlock with real password so we can add an item.
        st = SecKeychainUnlock(keychain, (UInt32)strlen(real_pw), real_pw, TRUE);
        if (st != errSecSuccess) {
            CFRelease(keychain);
            delete_keychain_file(kcPath);
            print_result("error_unlock_real", has_aqua, [build UTF8String],
                         NO, NO, NO, "SecKeychainUnlock with real password failed");
            return 1;
        }

        // 3. Add a generic password item.
        st = SecKeychainAddGenericPassword(keychain,
                                           (UInt32)strlen(service), service,
                                           (UInt32)strlen(account), account,
                                           (UInt32)strlen(payload), payload,
                                           NULL);
        if (st != errSecSuccess) {
            CFRelease(keychain);
            delete_keychain_file(kcPath);
            print_result("error_add_item", has_aqua, [build UTF8String],
                         NO, NO, NO, "SecKeychainAddGenericPassword failed");
            return 1;
        }

        // 4. Lock the keychain.
        st = SecKeychainLock(keychain);
        if (st != errSecSuccess) {
            CFRelease(keychain);
            delete_keychain_file(kcPath);
            print_result("error_lock", has_aqua, [build UTF8String],
                         NO, NO, NO, "SecKeychainLock failed");
            return 1;
        }

        // 5. Confirm item is unreadable while locked (baseline).
        UInt32 locked_len = 0;
        void *locked_data = NULL;
        OSStatus locked_st = SecKeychainFindGenericPassword(keychain,
                                                            (UInt32)strlen(service), service,
                                                            (UInt32)strlen(account), account,
                                                            &locked_len, &locked_data,
                                                            NULL);
        if (locked_data) SecKeychainItemFreeContent(NULL, locked_data);
        BOOL baseline_protected = (locked_st != errSecSuccess);

        // 6. Attempt unlock with the WRONG password.
        st = SecKeychainUnlock(keychain, (UInt32)strlen(wrong_pw), wrong_pw, TRUE);
        BOOL wrong_pw_accepted = (st == errSecSuccess);

        // 7. If unlock succeeded, try to read the protected item back.
        BOOL item_readback = NO;
        BOOL payload_match = NO;
        UInt32 read_len = 0;
        void *read_data = NULL;
        if (wrong_pw_accepted) {
            st = SecKeychainFindGenericPassword(keychain,
                                                (UInt32)strlen(service), service,
                                                (UInt32)strlen(account), account,
                                                &read_len, &read_data,
                                                NULL);
            if (st == errSecSuccess && read_data) {
                item_readback = YES;
                if (read_len == strlen(payload) &&
                    memcmp(read_data, payload, read_len) == 0) {
                    payload_match = YES;
                }
            }
            if (read_data) SecKeychainItemFreeContent(NULL, read_data);
        }

        // 8. Cleanup.
        SecKeychainDelete(keychain);
        CFRelease(keychain);
        delete_keychain_file(kcPath);

        // 9. Report.
        if (!has_aqua) {
            print_result("aqua_required", has_aqua, [build UTF8String],
                         wrong_pw_accepted, item_readback, payload_match,
                         "No Aqua session detected; cross-session verification requires GUI host/VM");
            return 0;
        }

        if (!baseline_protected) {
            print_result("baseline_unprotected", has_aqua, [build UTF8String],
                         wrong_pw_accepted, item_readback, payload_match,
                         "Item was readable while keychain was locked; probe invalid");
            return 0;
        }

        if (wrong_pw_accepted && item_readback && payload_match) {
            print_result("vulnerable", has_aqua, [build UTF8String],
                         YES, YES, YES,
                         "Wrong password accepted and protected item read back");
            return 0;
        }

        if (wrong_pw_accepted && !item_readback) {
            print_result("partial_unlock_only", has_aqua, [build UTF8String],
                         YES, NO, NO,
                         "Wrong password accepted but item remained unreadable");
            return 0;
        }

        print_result("not_vulnerable", has_aqua, [build UTF8String],
                     NO, NO, NO,
                     "Wrong password rejected; keychain authentication enforced");
        return 0;
    }
}
