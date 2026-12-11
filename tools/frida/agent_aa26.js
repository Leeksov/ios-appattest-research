import ObjC from "frida-objc-bridge";
const hex = (p, n) => Array.from(new Uint8Array(p.readByteArray(Math.min(n, 262144)))).map(b => b.toString(16).padStart(2, '0')).join('');
const od = p => { if (p.isNull()) return null; const o = new ObjC.Object(p);
  if (o.isKindOfClass_(ObjC.classes.NSData)) return {cls: o.$className, len: o.length(), hex: hex(o.bytes(), o.length())};
  return {cls: o.$className, v: o.toString().slice(0, 4000)}; };
const tid = () => Process.getCurrentThreadId();
const m = Process.findModuleByName('AppAttestInternal');
if (m) for (const e of m.enumerateExports().filter(e => e.type === 'function' && e.name.startsWith('AppAttest_'))) {
  const name = e.name;
  Interceptor.attach(e.address, { onEnter() { send({ev: 'enter', name, tid: tid()}); }, onLeave(r) { send({ev: 'leave', name, tid: tid()}); } });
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

const bodies = {};
Interceptor.attach(C.NSURLSessionTask['- resume'].implementation, { onEnter(a) {
  try { const t = new ObjC.Object(a[0]); const r = t.originalRequest(); if (!r) return;
    const url = r.URL().absoluteString().toString(); if (!url.includes('apple.com')) return;
    const b = r.HTTPBody(); send({ev: 'http.request', via: 'resume', url, method: r.HTTPMethod().toString(), headers: r.allHTTPHeaderFields().toString(), body: b ? hex(b.bytes(), b.length()) : null}); } catch (e) {} } });
for (const cn of Object.keys(C).filter(n => n.includes('URLDelegate') || n.includes('PinnedUrlDelegate'))) {
  const k = C[cn];
  const md = k['- URLSession:dataTask:didReceiveData:']; if (md) Interceptor.attach(md.implementation, { onEnter(a) {
    const t = new ObjC.Object(a[3]).taskIdentifier(); const d = new ObjC.Object(a[4]); bodies[t] = (bodies[t] || '') + hex(d.bytes(), d.length()); } });
  const mc = k['- URLSession:task:didCompleteWithError:']; if (mc) Interceptor.attach(mc.implementation, { onEnter(a) {
    const t = new ObjC.Object(a[3]); const resp = t.response(); const o = {ev: 'http.response', via: cn, body: bodies[t.taskIdentifier()] || null};
    if (resp) { o.status = resp.statusCode(); o.headers = resp.allHeaderFields().toString(); }
    if (!a[4].isNull()) o.err = new ObjC.Object(a[4]).toString(); send(o); } });
  send({ev: 'delegate.hooked', cls: cn, data: !!md, complete: !!mc});
}

send({ev: 'aa.ready', aai: m ? m.base.toString() : null});
