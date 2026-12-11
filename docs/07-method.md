# 07. Method and tooling

## Binaries

- `AppAttestInternal`, `DeviceCheck`, `DeviceCheckInternal` extracted from the dyld shared caches of 21C66, 23A355, 24C5049f and 24C5058a with `ipsw dyld extract` / `ipsw class-dump`.
- `devicecheckd` pulled from the devices.
- Decompiled in IDA 9.5. Local symbols are available for the 17.2.1 C implementation, which made it the reference for naming.

## Test app

[DCProbe](https://github.com/Leeksov/ios-devicecheck-research/tree/main/poc/DCProbe) runs `generateKey` → `attestKey` → two `generateAssertion` calls, decodes the CBOR, verifies the nonce in the leaf, `keyId == SHA256(pubkey)` and the assertion signatures on the device, and logs everything. It starts App Attest 8 s after launch so a debugger can attach to the freshly relaunched `devicecheckd`.

## Frida (17.31.1)

| File | Target | What it records |
|---|---|---|
| `tools/frida/agent_aa17.js` | devicecheckd, 17.2.1 | entry/exit markers on 37 internal `AppAttestInternal` functions (offsets from IDA, rebased at runtime); `SecItem*`, `SecKeyCreateSignature`, `SecKeyCreateAttestation`, `-[CBORMap setKey:value:]`, `NSURLSession` request/response |
| `tools/frida/agent_aa26.js` | devicecheckd, 26.x | same typed hooks; markers on exported `AppAttest_*`; HTTP via `-[NSURLSessionTask resume]` |
| `tools/frida/agent_certs.js` | the app | every certificate passed to `SecCertificateCreateWithData` |
| `tools/frida/agent_attobj.js` | the app | CBOR objects passing through `-[NSData base64EncodedStringWithOptions:]` |
| `tools/frida/attach_when_up.py` | — | attaches to every new instance of the named processes |

Notes:

- Only typed hooks read arguments. Interpreting unknown arguments as Objective-C objects crashes `devicecheckd` (heap buffers such as the ref-key struct are not objects; `SecKeyCreateAttestation`'s third argument is `CFErrorRef *`).
- `devicecheckd` is relaunched per client connection; spawn gating did not observe launchd's spawns on these jailbreaks.

## Python

| File | Purpose |
|---|---|
| `tools/python/decode_attest.py` | splits a captured request/response, decodes `attUIKtoBIK`, `RKProperties`, the leaf extensions and the receipt, verifies all signatures |
| `tools/python/asn1walk.py` | minimal DER walker used for the Apple extensions |
