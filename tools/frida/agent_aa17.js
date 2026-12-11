const OFF17 = {"AppAttest_AppAttestation_Assert": "0xca3c", "AppAttest_AppAttestation_AttestKey": "0xc048", "AppAttest_AppAttestation_CreateKey": "0xbacc", "AppAttest_AppAttestation_IsEligibleApplication": "0xba00", "AppAttest_Common_AttestKey": "0x25d0", "AppAttest_Common_AttestKeyRequest": "0x2ee0", "AppAttest_Common_ValidateBikParameters": "0x2394", "AppAttest_Common_ValidateEntitlements": "0x395c", "AppAttest_DeviceAttestation_AttestKey": "0xa904", "AppAttest_WebAuthentication_AttestKey": "0x621c", "buildAppAttestApplicationIdentifier": "0x7e48", "buildApplicationIdentifierKeychainLabel": "0x6a70", "buildKeychainLabel": "0x8a98", "createAnonymousAttestationRequest": "0x2748", "createAppAttestationAuthenticatorDataFull": "0x7a14", "createAppAttestationAuthenticatorDataShort": "0x78f4", "createDeviceAttestationRequest": "0x3640", "createGenericAuthenticatorDataFull": "0xb798", "createGenericAuthenticatorDataShort": "0xb610", "createReferenceKeyBlob": "0x49c0", "extractApplicationIdentifiers": "0x8160", "generateAssertionObject": "0x8778", "generateAttestationObject": "0x8440", "generateBikPublicKeyDataCOSE": "0x73fc", "generateCredentialId": "0x3bc4", "generateCredentialIdString": "0x3ce4", "generateEnvironmentByAppSigning": "0x7bc4", "getChipIDECID": "0x34b4", "isSupportedSPIClient": "0xbf18", "loadAssertionCounterKeychain": "0x900c", "loadCredentialKeychain": "0x8c48", "lockcrypto_decode_pems": "0x4d00", "resolveAppUUIDKeychain": "0x6b1c", "saveAppUUIDKeychain": "0x717c", "saveAssertionCounterKeychain": "0x8ef4", "saveCredentialKeychain": "0x89d4", "sendServerRequestWithError": "0x1bec"};

import ObjC from "frida-objc-bridge";
const hex = (p, n) => Array.from(new Uint8Array(p.readByteArray(Math.min(n, 262144)))).map(b => b.toString(16).padStart(2, '0')).join('');
const od = p => { if (p.isNull()) return null; const o = new ObjC.Object(p);
  if (o.isKindOfClass_(ObjC.classes.NSData)) return {cls: o.$className, len: o.length(), hex: hex(o.bytes(), o.length())};
  return {cls: o.$className, v: o.toString().slice(0, 4000)}; };
const tid = () => Process.getCurrentThreadId();
const m = Process.findModuleByName('AppAttestInternal');
if (m && globalThis.MARKERS !== false) for (const [name, off] of Object.entries(OFF17)) {
  Interceptor.attach(m.base.add(parseInt(off)), { onEnter() { send({ev: 'enter', name, tid: tid()}); }, onLeave(r) { send({ev: 'leave', name, tid: tid()}); } });
}
for (const s of ['SecItemAdd', 'SecItemCopyMatching', 'SecItemDelete', 'SecItemUpdate']) Interceptor.attach(Module.getGlobalExportByName(s), {
  onEnter(a) { this.s = s; this.q = od(a[0]); this.u = s === 'SecItemUpdate' ? od(a[1]) : null; this.res = s === 'SecItemCopyMatching' ? a[1] : NULL; },
  onLeave(r) { let res = null; try { if (!this.res.isNull() && r.toInt32() === 0) res = od(this.res.readPointer()); } catch (e) {}
    send({ev: 'keychain', op: this.s, query: this.q, update: this.u, status: r.toInt32(), result: res}); } });
Interceptor.attach(Module.getGlobalExportByName('SecKeyCreateSignature'), {
  onEnter(a) { this.alg = new ObjC.Object(a[1]).toString(); this.data = od(a[2]); },
  onLeave(r) { send({ev: 'SecKeyCreateSignature', alg: this.alg, data: this.data, sig: od(r)}); } });
const att = Module.findGlobalExportByName('SecKeyCreateAttestation');
if (att) Interceptor.attach(att, { onLeave(r) { send({ev: 'SecKeyCreateAttestation', out: r.isNull() ? null : od(r)}); } });
const C = ObjC.classes;
if (C.CBORMap) Interceptor.attach(C.CBORMap['- setKey:value:'].implementation, { onEnter(a) {
  const k = new ObjC.Object(a[2]), v = new ObjC.Object(a[3]);
  send({ev: 'cbor.set', key: k.$className + ':' + (k.respondsToSelector_(ObjC.selector('getLabel')) ? k.getLabel().toString() : k.toString()), val: v.$className}); } });
if (C.CBORValue) Interceptor.attach(C.CBORValue['- write:'].implementation, { onEnter(a) { this.self = new ObjC.Object(a[0]); this.out = a[2]; },
  onLeave() { if (['CBORMap'].includes(this.self.$className)) { try { send({ev: 'cbor.write', cls: this.self.$className, out: od(this.out)}); } catch (e) {} } } });
const sess = C.NSURLSession['- dataTaskWithRequest:completionHandler:'];
Interceptor.attach(sess.implementation, { onEnter(a) {
  const r = new ObjC.Object(a[2]); const b = r.HTTPBody();
  send({ev: 'http.request', url: r.URL().absoluteString().toString(), method: r.HTTPMethod().toString(), headers: r.allHTTPHeaderFields().toString(), body: b ? hex(b.bytes(), b.length()) : null});
  const inv = a[3].add(16).readPointer().strip();
  Interceptor.attach(inv, { onEnter(x) { const o = {ev: 'http.response'};
    if (!x[2].isNull()) { const resp = new ObjC.Object(x[2]); o.status = resp.statusCode(); o.headers = resp.allHeaderFields().toString(); }
    if (!x[1].isNull()) { const d = new ObjC.Object(x[1]); o.body = hex(d.bytes(), d.length()); }
    if (!x[3].isNull()) o.err = new ObjC.Object(x[3]).toString(); send(o); } });
} });
send({ev: 'aa.ready', aai: m ? m.base.toString() : null});
