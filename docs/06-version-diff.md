# 06. Version differences

## 17.2.1 → 26.0.1 (live on both)

| Area | 17.2.1 | 26.0.1 |
|---|---|---|
| Implementation | C / Objective-C: `AppAttest*` C functions, ObjC CBOR classes, `AppAttestKeychainCleanupController` | Swift: `AppAttestHandler`, `DeviceAttestHandler`, `AttestationManager`, `AssertionDataManager`, `KeyDataManager`, `AppUUIDDataManager`, `IdentityManager`, `EligibilityManager`, `AuthenticationManager`, `KeychainController`, `SecurityController`, `BundleRecordController`, `AppAttestCDHash`; ObjC CBOR classes kept |
| C API | 11 functions | + team-identifier variants, `Sign`, `GetKey`, eligibility variants, audit-token device attestation |
| HTTP stack | `NSURLSession dataTaskWithRequest:completionHandler:` | Swift async `URLSession` |
| User-Agent | `AppAttest (AppAttest-77) - devicecheckd` | `AppAttest (appattestation-1.0) - <app> v<build>` |
| Extra header | — | `x-apple-client-appid` |
| JSON | 7 keys | + `DEBUG_notracking` |
| `RKProperties` | `FWImage4Manifest` | + `Image4Manifest` |
| `RKCertification` | 1482 B | 1232 B |
| Leaf validity | ~11 months | 3 days |
| `8.7` | 8 fields | + `[1418]`, `[1419]`, `[1026] = iphoneos` |
| Keychain layout, signatures, CBOR objects | | unchanged |

## 26.0.1 → 27.3 beta 2 (24C5049f), static

- New Swift types: `AttestationCBORManager`, `AssertionCBORManager`, `SecurityController.BundleVersionCache`; contexts `AppAttestationCBORContext`, `AppAssertionObjectContext`, `AttestationStatementValidationContext`, `AttestationCertificateValidationContext`.
- Authenticator-data extensions with bundle version, CDHash and validation category ([05](05-objects.md#273-static)).
- `clientSDKVersionToken` passed from the client: `DCDeviceMetadataProtocol` assert/attest methods gain a `clientSDKVersionToken:(unsigned long long)` parameter.
- Automatic Assessment Configuration: `com.apple.developer.automatic-assessment-configuration`, `com.apple.app-attest.aac-entitled`, log lines `Client with AAC entitlement is attempting attestation.`
- Named first-party clients in strings: `com.apple.assistivetouchd`, `com.apple.financed`, `com.apple.gtbench.explored`, `com.apple.identity-document-services.document-provider-ui`.
- User-Agent format string `AppAttest (%@-162.3) - %@` (26.0.1: `-127`).
- Error reporting for network failures, ineligible clients, key access and CBOR generation reworked.
- `FeatureFlagsManager` flags: DeviceCheck key rotation, App Attest modernisation, App Attest extension support.

## 27.3 beta 2 → beta 3 (24C5058a), static

No functional change in `AppAttestInternal`, `DeviceCheck` or `DeviceCheckInternal`: same classes, same exported C API, same protocol and method signatures, same strings except Swift mangling noise.
