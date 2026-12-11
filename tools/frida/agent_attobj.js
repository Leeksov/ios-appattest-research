import ObjC from "frida-objc-bridge";
const hex = (p, n) => Array.from(new Uint8Array(p.readByteArray(n))).map(b => b.toString(16).padStart(2, '0')).join('');
Interceptor.attach(ObjC.classes.NSData['- base64EncodedStringWithOptions:'].implementation, { onEnter(a) {
  const d = new ObjC.Object(a[0]); const n = d.length();
  if (n > 100 && n < 20000) { const b = d.bytes(); const f = b.readU8(); if (f === 0xa3 || f === 0xa2) send({ev: 'cbor', len: n, hex: hex(b, n)}); } } });
send({ev: 'ready'});
