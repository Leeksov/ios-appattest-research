# iOS App Attest internals

How `DCAppAttestService` works on the device: from the call in the app, through `devicecheckd` and `AppAttestInternal.framework`, the Secure Enclave and the keychain, to the request sent to Apple and the objects returned to the app.

Covered versions: iOS 17.2.1 (21C66) and 26.0.1 (23A355), traced live on jailbroken devices; iOS 27.3 beta 2 (24C5049f) and beta 3 (24C5058a), static only.

Companion to [ios-devicecheck-research](https://github.com/Leeksov/ios-devicecheck-research), which covers `DCDevice` tokens, the BAA device identity and the AppleKeyStore/SEP protocol that App Attest also relies on.

## Key results

- **Path.** `DCAppAttestService` → `DCAppAttestController` in the app process → XPC `com.apple.devicecheckd` → C API `AppAttest_AppAttestation_*` in `AppAttestInternal`. The daemon passes the client's **audit token**; `AppAttestInternal` derives the app identity itself. [01](docs/01-client-and-daemon.md)
- **Key.** A P-256 reference key generated in the SEP via `ctkd`. `keyId = SHA-256(public key)`. Key blob, appUUID and assertion counter are stored in keychain group `com.apple.appattest.identities` under hashed labels; the presence of the counter item means "already attested". [02](docs/02-keys-and-storage.md)
- **Attestation request.** `POST register[-development].appattest.apple.com/v1/attest`, JSON signed by the app key. It carries the authenticator data, chip ID/ECID, app ID, environment, client data hash and `attUIKtoBIK`: an SEP attestation of the app key by the device's UIK plus signed device properties (serial number, firmware manifests). Same construction as the BAA request in DeviceCheck. [03](docs/03-attestation-request.md)
- **Response.** Leaf certificate (`OU=AAA Certification`) with Apple extensions for the nonce, SEP key properties and OS versions, plus a CMS receipt signed by "Application Attestation Fraud Receipt Signing". [04](docs/04-attestation-response.md)
- **Objects.** Attestation and assertion CBOR layouts as produced on the device, and what each signature covers. [05](docs/05-objects.md)
- **Versions.** 26.0.1 rewrites the implementation in Swift and adds an app-identifying User-Agent, `x-apple-client-appid`, the boot `Image4Manifest`, and a 3-day leaf validity (17.2.1: ~11 months). 27.3 adds authenticator-data extensions with bundle version, CDHash and validation category, a client SDK version token and AAC handling; beta 2 and beta 3 are identical. [06](docs/06-version-diff.md)

## Flow

```mermaid
sequenceDiagram
    autonumber
    participant App
    participant DC as DeviceCheck.framework (in app)
    participant D as devicecheckd
    participant AAI as AppAttestInternal
    participant CTK as ctkd / SEP
    participant KC as keychain
    participant A as register.appattest.apple.com

    App->>DC: generateKey
    DC->>D: appAttestationCreateKey:(appUUID)
    D->>AAI: AppAttest_AppAttestation_CreateKey(auditToken, appUUID)
    AAI->>CTK: create P-256 ref key (oc)
    AAI->>KC: store aa:…:rk, au:… (appUUID)
    AAI-->>App: keyId = SHA256(pubkey), appUUID
    App->>DC: attestKey(keyId, clientDataHash)
    DC->>D: appAttestationAttestKey:keyId:clientDataHash:
    D->>AAI: AppAttest_AppAttestation_AttestKey
    AAI->>CTK: attest app key with UIK (oska), sign properties and body (osgn)
    AAI->>A: POST /v1/attest (JSON, header signature)
    A-->>AAI: leaf + CA + receipt
    AAI->>KC: create counter aa:…:ct
    AAI-->>App: CBOR {fmt, attStmt{x5c, receipt}, authData}
    App->>DC: generateAssertion(keyId, clientDataHash)
    D->>AAI: AppAttest_AppAttestation_Assert
    AAI->>KC: counter + 1
    AAI->>CTK: sign SHA256(authData ‖ clientDataHash)
    AAI-->>App: CBOR {authenticatorData, signature}
```

## Documents

| # | Topic |
|---|---|
| 01 | [Client and daemon](docs/01-client-and-daemon.md) |
| 02 | [Keys and storage](docs/02-keys-and-storage.md) |
| 03 | [Attestation request](docs/03-attestation-request.md) |
| 04 | [Attestation response, certificate extensions, receipt](docs/04-attestation-response.md) |
| 05 | [Attestation and assertion objects](docs/05-objects.md) |
| 06 | [Version differences 17.2.1 → 26.0.1 → 27.3](docs/06-version-diff.md) |
| 07 | [Method and tooling](docs/07-method.md) |

## Method and limits

Static analysis in IDA of `AppAttestInternal`, `DeviceCheck` and `devicecheckd` from IPSWs and devices. Dynamic capture with Frida on an iPhone 15 Pro Max (17.2.1) and iPhone 11 Pro Max (26.0.1), both jailbroken, using a development-signed test app that runs the full key → attest → assert cycle and decodes the results on the device ([DCProbe](https://github.com/Leeksov/ios-devicecheck-research/tree/main/poc/DCProbe)). All captures used our own developer team and the development environment. 27.3 findings come from binaries only and are marked as such. Device identifiers are redacted throughout.

## License

MIT
