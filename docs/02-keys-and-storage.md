# 02. Keys and storage

```mermaid
stateDiagram-v2
    [*] --> Created: generateKey<br/>SEP ref key, aa:…:rk, au:…
    Created --> Attested: attestKey accepted by Apple<br/>aa:…:ct = 0
    Created --> Created: generateAssertion<br/>"Key not yet attested"
    Attested --> Attested: generateAssertion<br/>counter + 1
    Attested --> Attested: attestKey<br/>"Key already used, cannot be reattested"
    Created --> [*]: app removed<br/>cleanup job
    Attested --> [*]: app removed<br/>cleanup job
```


## Key generation (17.2.1, live)

```
AppAttest_AppAttestation_CreateKey
├─ isSupportedSPIClient, ValidateEntitlements, IsEligibleApplication
├─ generateEnvironmentByAppSigning
├─ extractApplicationIdentifiers → buildAppAttestApplicationIdentifier
├─ resolveAppUUIDKeychain          SecItemCopyMatching  au:…
├─ createReferenceKeyBlob          SEP ref key via ctkd (oc)
├─ generateCredentialIdString      keyId = base64(SHA-256(uncompressed public key))
├─ saveCredentialKeychain          SecItemDelete/Add    aa:…:rk   (class keys)
└─ saveAppUUIDKeychain             SecItemDelete/Add    au:…      (genp)
```

The private key exists only inside the SEP. What is stored is the reference-key blob (wrapped key, public key, MAC) described in [ios-devicecheck-research/06-sep](https://github.com/Leeksov/ios-devicecheck-research/blob/main/docs/06-sep.md). SEP operations for App Attest keys are executed by `ctkd` (CryptoTokenKit), not by `devicecheckd`.

## Keychain layout

Access group `com.apple.appattest.identities`. All hashes are base64 SHA-256 of UTF-8 strings.

```mermaid
flowchart LR
    U["appUUID"] -->|SHA-256| HU["H(appUUID)"]
    E["env: d"] --> L
    A["TEAMID.bundle.id"] -->|SHA-256| HA["H(appID)"]
    K["keyId (base64)"] -->|SHA-256| HK["H(keyId)"]
    HU --> L["aa:H(appUUID)d:H(appID):H(keyId)"]
    HA --> L
    HK --> L
    L --> RK[":rk → ref-key blob"]
    L --> CT[":ct → counter"]
    HA --> AU["au:H(appID) → appUUID"]
```


| Label | Class | Content |
|---|---|---|
| `au:<H(appID)>` | generic password | appUUID for this app |
| `aa:<H(appUUID)><env>:<H(appID)>:<H(keyId)>:rk` | key | reference-key blob |
| `aa:<H(appUUID)><env>:<H(appID)>:<H(keyId)>:ct` | generic password | assertion counter |

- `appID` is `TEAMID.bundle.id`; `keyId` is the base64 string returned to the app.
- `<env>` is a single character appended to the appUUID hash; `d` was observed for development.
- The same layout was observed on 17.2.1 and 26.0.1.

Example (development):

```
au:<H(appID)>
aa:<H(appUUID)>d:<H(appID)>:<H(keyId)>:rk
aa:<H(appUUID)>d:<H(appID)>:<H(keyId)>:ct
```

## The counter as attestation state

- After `CreateKey` there is no `:ct` item.
- `AttestKey` refuses a key whose counter exists (`Key already used, cannot be reattested.`) and creates the counter only after the server accepted the attestation.
- `Assert` refuses a key without a counter (`Key not yet attested`), increments it and stores it before signing.

The counter value in each assertion's authenticator data is the stored value after increment: 1, 2, … for successive assertions.

## Assertion (17.2.1, live)

```
AppAttest_AppAttestation_Assert
├─ checks as above
├─ resolveAppUUIDKeychain, loadCredentialKeychain, loadAssertionCounterKeychain
├─ saveAssertionCounterKeychain       counter + 1
├─ createAppAttestationAuthenticatorDataShort
└─ generateAssertionObject
     SecKeyCreateSignature(ECDSA-SHA256-X962, data = SHA256(authenticatorData ‖ clientDataHash))
```

The 32-byte nonce is what `SecKeyCreateSignature` receives, so the signature is ECDSA over SHA-256(nonce). Verifiers use the nonce as the message.
