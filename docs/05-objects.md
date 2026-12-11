# 05. Attestation and assertion objects

Built on the device with `AppAttestInternal`'s own CBOR encoder (`CBORMap`, `CBORArray`, …) on 17.2.1 and its Swift successors on 26.x. Observed byte for byte on 17.2.1 and 26.0.1.

## Attestation object

```
{
  "fmt":      "apple-appattest",
  "attStmt":  { "x5c": [leaf DER, "Apple App Attestation CA 1" DER],
                "receipt": CMS (~3.8 KB) },
  "authData": 164 bytes
}
```

Total ~5.5 KB.

### authenticatorData (attestation)

| Offset | Size | Field |
|---:|---:|---|
| 0 | 32 | rpIdHash = SHA-256(`TEAMID.bundle.id`) |
| 32 | 1 | flags `0x40` (AT) |
| 33 | 4 | counter, big-endian, 0 |
| 37 | 16 | AAGUID: `appattestdevelop` or `appattest` + 7 × `0x00` |
| 53 | 2 | credential ID length (32) |
| 55 | 32 | credential ID = SHA-256(public key) = keyId bytes |
| 87 | 77 | COSE key `{1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}` |

### Checks that hold on the device

- leaf `1.2.840.113635.100.8.2` contains SHA-256(authData ‖ clientDataHash);
- keyId = SHA-256(uncompressed leaf public key);
- rpIdHash = SHA-256(app ID).

## Assertion object

```
{
  "authenticatorData": 37 bytes,
  "signature":         DER ECDSA
}
```

| Offset | Size | Field |
|---:|---:|---|
| 0 | 32 | rpIdHash |
| 32 | 1 | flags (`0x40` observed on 26.0.1) |
| 33 | 4 | counter, big-endian, 1, 2, … |

`signature` = ECDSA-SHA256 over `nonce = SHA256(authenticatorData ‖ clientDataHash)` with the app key. Verifying with `SecKeyVerifySignature(…MessageX962SHA256, nonce, signature)` succeeds; verifying over `authenticatorData ‖ clientDataHash` directly does not.

## 27.3 (static)

`AppAttestInternal` 27.3 adds an extensions map appended to the authenticator data (`Appended extensions CBOR data.`). It is built in one function from:

| Key | Included when |
|---|---|
| `apple_validation_category_01` | always |
| `apple_bundle_version_01` | the bundle version is available (cached in `SecurityController.BundleVersionCache`) |
| `apple_cd_hash_type_01`, `apple_cd_hash_hash_01` | the app's code-directory hash is available (`Should fetch CD hash. { source=entitlement }`) |

On 26.0.1 the attestation and assertion objects carry no extensions (flags `0x40`, 164 / 37 bytes). Whether 27.3 emits them for every app or only behind its "App Attest Modernization" feature flag was not verified on a device.
