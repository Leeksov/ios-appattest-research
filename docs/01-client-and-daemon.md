# 01. Client and daemon

```mermaid
flowchart TB
    subgraph APP["App process"]
        S["DCAppAttestService<br/>(public, type 0)"] --> C["DCAppAttestController"]
        P["DCAppAttestServicePriv<br/>(type 1)"] --> C
        C <-->|"appUUID<br/>suite com.apple.AppAttest.client"| UD[("NSUserDefaults")]
    end
    C -->|"NSXPC com.apple.devicecheckd<br/>appAttestationCreateKey / AttestKey / Assert"| H
    subgraph DAEMON["devicecheckd"]
        H["DCClientHandler<br/>audit token of the connection"] --> API["AppAttest_AppAttestation_*"]
        subgraph AAI["AppAttestInternal"]
            API --> K1["SPI + entitlement checks"] --> K2["IsEligibleApplication"] --> K3["environment from signing"] --> K4["app ID from entitlements / bundle record"] --> OP["operation"]
        end
    end
    OP --> CTK["ctkd → SEP"]
    OP --> KC[("keychain<br/>com.apple.appattest.identities")]
    OP --> NET["register.appattest.apple.com"]
```


## In the app process: `DeviceCheck.framework`

`DCAppAttestService` is a thin wrapper. Each public method forwards to `DCAppAttestController` with `teamIdentifier = nil`:

| Public API | Controller | XPC selector (public service, type 0) |
|---|---|---|
| `generateKey` | `generateKeyWithTeamIdentifier:completion:` | `appAttestationCreateKey:completion:` |
| `attestKey:clientDataHash:` | `attestKey:teamIdentifier:clientDataHash:completionHandler:` | `appAttestationAttestKey:keyId:clientDataHash:completion:` |
| `generateAssertion:clientDataHash:` | `generateAssertion:teamIdentifier:clientDataHash:completionHandler:` | `appAttestationAssert:keyId:clientDataHash:completion:` |
| `isSupported` | `isSupportedWithError:` | `appAttestationIsSupportedWithCompletion:` (synchronous proxy) |

`DCAppAttestServicePriv` (type 1) uses the `…WithTeamIdentifier:appUUID:` variants plus `appAttestationSign:appUUID:keyId:teamId:` and `getKeyProxyEndpoint:keyId:teamIdentifier:`. `DCAppAttestDeviceService` and `DCAppAttestWebAuthService` are separate services gated by their own entitlements.

### appUUID

The controller keeps an app-instance identifier in the app's own defaults:

- suite `com.apple.AppAttest.client`, key `com.apple.DC.AppAttestAppUUID`;
- migrated from `standardUserDefaults` if present there;
- `saveAppUUID:` is called with the value returned by the daemon after key generation.

The appUUID is sent with every request and is part of the keychain labels ([02](02-keys-and-storage.md)). Deleting the app's data therefore orphans its keys; the daemon has a cleanup job (`com.apple.devicecheck.appattest.cleanup`, `AppAttestKeychainCleanupController`) that removes keychain items of apps that are no longer installed.

Each call also reports to analytics (`com.apple.devicecheck.appattest.generateKey`, `.attestKey`, …) with `appUUIDLoaded`, `clientDataHashValid`, `attestedKey` and `serviceType`.

## In `devicecheckd`

`DCClientHandler` dispatches each request to a queue and calls the C API in `AppAttestInternal` with the **audit token** of the XPC connection. The daemon does not compute an app ID for App Attest (unlike `DCDevice` tokens):

```c
AppAttest_AppAttestation_CreateKey(audit_token_t, NSString *appUUID, completion);
AppAttest_AppAttestation_AttestKey(audit_token_t, NSString *appUUID, NSString *keyId, NSData *clientDataHash, completion);
AppAttest_AppAttestation_Assert   (audit_token_t, NSString *appUUID, NSString *keyId, NSData *clientDataHash, completion);
```

Exported C API:

| 17.2.1 | added in 26.0.1 |
|---|---|
| `AppAttest_AppAttestation_{CreateKey, AttestKey, Assert, IsEligibleApplication, IsSupported}` | `…CreateKeyWithTeamIdentifier`, `…AttestKeyWithTeamIdentifier`, `…AssertWithTeamIdentifier`, `…Sign`, `…SignWithTeamIdentifier`, `…GetKey`, `…IsEligibleApplicationPriv`, `…IsSupportedAndEligibleApplication` |
| `AppAttest_Common_{AttestKey, AttestKeyRequest}` | |
| `AppAttest_DeviceAttestation_{AttestKey, IsSupported}` | `…WithAuditToken` variants |
| `AppAttest_WebAuthentication_{AttestKey, IsSupported}` | |

27.3 beta 2 and beta 3 export the same set as 26.0.1.

## Inside `AppAttestInternal` (17.2.1)

Every entry point runs the same checks before doing work:

1. `isSupportedSPIClient` and `AppAttest_Common_ValidateEntitlements`: SPI-caller and entitlement checks (strings `com.apple.appattest.spi`, `com.apple.appattest.daemoncheck`, `com.apple.security.attestation.access`, `com.apple.mobileactivationd.eda`; exact semantics not traced);
2. `AppAttest_AppAttestation_IsEligibleApplication(auditToken)`;
3. `generateEnvironmentByAppSigning`: `development` or `production`, from the app's `com.apple.developer.devicecheck.appattest-environment` entitlement; without it, decided from the LaunchServices bundle record (`isProfileValidated`, `isUPPValidated`, `isBeta`);
4. `extractApplicationIdentifiers`: `application-identifier` entitlement and bundle record → app ID `TEAMID.bundle.id`.

Defaults in domain `com.apple.DeviceCheck` used by this code: `AAAOverrideURL`, `AAADisablePinning`, `AAADisableTracking`, `AAACleanupInterval`, `EnableExtendedBinaryLogs`.

The live call trees for each operation are in [02](02-keys-and-storage.md) and [03](03-attestation-request.md).

## Note on capture

`devicecheckd` exits when idle and is relaunched by launchd on the next XPC request, so each app launch talks to a new process. Frida spawn gating does not see these launches; the tooling attaches as soon as the process appears and the test app delays App Attest by a few seconds ([07](07-method.md)).
