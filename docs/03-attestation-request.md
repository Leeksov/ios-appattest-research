# 03. Attestation request

## Call tree (17.2.1, live)

```
AppAttest_AppAttestation_AttestKey
├─ checks, environment, app identifiers, appUUID
├─ loadCredentialKeychain                 aa:…:rk
├─ loadAssertionCounterKeychain           must be absent
├─ createAppAttestationAuthenticatorDataFull
│   └─ generateBikPublicKeyDataCOSE       COSE key {1:2, 3:-7, -1:1, -2:x, -3:y}
└─ AppAttest_Common_AttestKey
    ├─ createAnonymousAttestationRequest
    │   ├─ getChipIDECID
    │   ├─ SecKeyCreateAttestation         UIK attests the app key in the SEP (oska)
    │   └─ SecKeyCreateSignature           app key signs RKProperties
    └─ AppAttest_Common_AttestKeyRequest
        ├─ SecKeyCreateSignature           app key signs the JSON body
        ├─ sendServerRequestWithError      POST, certificate pinning
        ├─ lockcrypto_decode_pems
        ├─ saveAssertionCounterKeychain    aa:…:ct created
        └─ generateAttestationObject       CBOR
```

## HTTP

```
POST https://register-development.appattest.apple.com/v1/attest      (production: register.appattest.apple.com)
Content-Type: application/json
signature: <base64 DER ECDSA-SHA256 over the body, app key>
User-Agent: AppAttest (AppAttest-77) - devicecheckd                                   17.2.1
User-Agent: AppAttest (appattestation-1.0) - <app name> v<CFBundleVersion>            26.0.1
x-apple-client-appid: TEAMID.bundle.id                                                26.0.1
```

The connection uses certificate pinning (`PinnedUrlDelegate`, `AttestationManager.URLDelegate`), switchable with defaults `AAADisablePinning`.

```mermaid
flowchart TB
    subgraph BODY["JSON body (signed: header 'signature', app key)"]
        AD["authenticatorData<br/>rpIdHash · flags · counter 0 · AAGUID · credId · COSE key"]
        CDH["clientDataHash"]
        META["appID · environment · requestOrigin · chipIDECID"]
        subgraph ATT["attUIKtoBIK (XML plist)"]
            RKC["RKCertification<br/>SEP: UIK attests app key<br/>encrypted to Apple"]
            subgraph PROPS["RKProperties (signed: RKPropertiesSignature, app key)"]
                P1["AppID · RKCertificationPub = app key"]
                P2["UniqueChipID · ChipID · BoardId · SerialNumber"]
                P3["SIKPub · UIKPub"]
                P4["FWImage4Manifest · Image4Manifest (26.x)"]
                P5["OIDSToInclude 8.5 / 8.7 / 8.2 · Validity"]
            end
        end
    end
```

## JSON body

| Key | Content |
|---|---|
| `authenticatorData` | base64, 164 bytes: rpIdHash = SHA-256(app ID), flags `0x40`, counter 0, AAGUID, credential ID (= keyId bytes), COSE public key |
| `clientDataHash` | base64, from the app |
| `appID` | `TEAMID.bundle.id` |
| `environment` | `development` / `production` |
| `requestOrigin` | `appattestation` |
| `chipIDECID` | base64 string built from the chip ID and ECID (`getChipIDECID`) |
| `attUIKtoBIK` | base64 XML property list, below |
| `DEBUG_notracking` | `false` (26.0.1 only; defaults `AAADisableTracking`) |

Body size: ~35 KB on 17.2.1, ~52 KB on 26.0.1.

## `attUIKtoBIK`

The same three-part structure DeviceCheck uses to request a BAA certificate from `humb.apple.com`, here applied to the App Attest key:

| Key | Content |
|---|---|
| `RKCertification` | SEP attestation of the app key by the device's UIK (`SecKeyCreateAttestation`); DER envelope encrypted to an Apple key with the constant recipient id `fe02deca…` (1482 B on 17.2.1, 1232 B on 26.0.1) |
| `RKProperties` | XML property list, below |
| `RKPropertiesSignature` | ECDSA-SHA256 over `RKProperties` with the app key |

`RKProperties`:

| Key | Value |
|---|---|
| `AppID` | `TEAMID.bundle.id` |
| `RKCertificationPub` | the app key's public key (65 B) |
| `SIKPub` | P-384 system identity key (97 B) |
| `UIKPub` | P-256 user identity key (65 B) |
| `UniqueChipID`, `ChipID`, `BoardId`, `SecurityDomain` | hardware identifiers |
| `SerialNumber` | device serial |
| `OsBuildVersion` | e.g. `21C66` |
| `FWImage4Manifest` | personalised firmware IM4M (~11.6 KB) |
| `Image4Manifest` | boot IM4M (~9 KB), 26.0.1 only |
| `OIDSToInclude` | `1.2.840.113635.100.8.5`, `.8.7`, `.8.2` |
| `Validity` | 1440 |
| `CertType` | 0 |
| `CACert` | 0 |
| `scrtAttestation` | 0 |

All three signatures (header, `RKPropertiesSignature`, and the body) verify against the app key's public key. The device therefore proves to Apple that the key was generated in this SEP (UIK attestation), on this hardware and firmware (signed properties and manifests), for this app.
