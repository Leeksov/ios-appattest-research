# 04. Attestation response

## HTTP (17.2.1, live)

```
200
Server: Apple
Content-Type: application/json
x-b3-traceid, x-b3-spanid, x-b3-sampled
Strict-Transport-Security, x-content-type-options, x-frame-options, x-xss-protection

{ "certs": base64(PEM leaf ‖ PEM "Apple App Attestation CA 1"),
  "attestationDataReceipt": base64(CMS) }
```

On 26.0.1 the request goes through Swift async `URLSession` and the response is consumed internally; its content was recovered from the attestation object returned to the app (same certificates and receipt).

```mermaid
flowchart TB
    subgraph X5C["attStmt.x5c"]
        LEAF["leaf: OU=AAA Certification<br/>key = app key<br/>8.2 nonce · 8.5 key props · 8.7 OS props"] --> CA1["Apple App Attestation CA 1"] --> ROOT["Apple App Attestation Root CA<br/>(not included)"]
    end
    subgraph REC["attStmt.receipt (CMS)"]
        PAY["payload: appID · leaf · clientHash · token · ATTEST · environment · dates"]
        SIG["Application Attestation Fraud Receipt Signing"] --> I5["Apple Application Integration CA 5 - G1"] --> G3["Apple Root CA - G3"]
        SIG -. signs .-> PAY
    end
    PAY -. "field 3" .-> LEAF
```

## Leaf certificate

| | 17.2.1 | 26.0.1 |
|---|---|---|
| Subject | `OU=AAA Certification, CN=<hex>` | same |
| Issuer | `Apple App Attestation CA 1` (2020-03-18 → 2030-03-13) | same |
| Public key | the app key | same |
| notBefore | server time − 24 h | same |
| Validity | ~11 months | **3 days** |

Extensions besides basic constraints, key usage and EKU:

### `1.2.840.113635.100.8.2`: nonce

```
SEQUENCE { [1] OCTET STRING SHA256(authenticatorData ‖ clientDataHash) }
```

### `1.2.840.113635.100.8.5`: SEP key properties

Context-tagged fields, identical on 17.2.1 and 26.0.1:

| Tag | Value | Reading |
|---|---|---|
| `[4]` | 10 | key class (matches the AKS class of the ref key) |
| `[1200]` | 1 | |
| `[1201]` | 0 | |
| `[1202]` | 1 | |
| `[1203]` | 1 | |
| `[1204]` | `TEAMID.bundle.id` | app ID bound into the key |
| `[5]` | `'sks '` | key origin: SEP keystore |
| `[1206]` | 5 | |
| `[1207]`, `[1209]`, `[1210]`, `[1211]`, `[10]` | 0 | |
| `[1212]` | `0x736b7320` (`'sks '`) | |

### `1.2.840.113635.100.8.7`: OS properties

| Tag | 17.2.1 | 26.0.1 |
|---|---|---|
| `[1400]` | `17.2.1` | `26.0.1` |
| `[1104]` | `0xFFFFFFFE` | 0 |
| `[1401]` | `1.0.272` | `1.0.272` |
| `[1403]` | `21C66` | `23A355` |
| `[1404]` | empty | `26.0.1` |
| `[1405]` | `17.2.1` | `26.0.1` |
| `[1406]` | 0 | 0 |
| `[1418]` | — | `23.1.355.0.0,0` |
| `[1419]` | — | `23.1.355.0.0,0` |
| `[1420]` | `21.3.66.0.0,0` | `23.1.355.0.0,0` |
| `[1026]` | — | `iphoneos` |

## Receipt

CMS SignedData, verifiable. Signer chain: `Application Attestation Fraud Receipt Signing` ← `Apple Application Integration CA 5 - G1` ← `Apple Root CA - G3`.

Payload is a `SET` of `SEQUENCE { INTEGER type, INTEGER version, OCTET STRING value }`:

| Type | Field | Observed |
|---:|---|---|
| 2 | app ID | `TEAMID.bundle.id` |
| 3 | attested key certificate | the leaf (DER) |
| 4 | client hash | 32 bytes |
| 5 | token | opaque, base64 |
| 6 | receipt type | `ATTEST` |
| 7 | environment | `sandbox` (development) |
| 12 | creation time | ISO 8601 |
| 21 | expiration time | creation + 90 days |
