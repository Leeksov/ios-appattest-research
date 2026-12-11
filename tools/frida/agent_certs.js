const hex = (p, n) => Array.from(new Uint8Array(p.readByteArray(n))).map(b => b.toString(16).padStart(2, '0')).join('');
const CFDataGetLength = new NativeFunction(Module.getGlobalExportByName('CFDataGetLength'), 'long', ['pointer']);
const CFDataGetBytePtr = new NativeFunction(Module.getGlobalExportByName('CFDataGetBytePtr'), 'pointer', ['pointer']);
Interceptor.attach(Module.getGlobalExportByName('SecCertificateCreateWithData'), { onEnter(a) {
  const n = Number(CFDataGetLength(a[1])); if (n > 0 && n < 20000) send({ev: 'cert', der: hex(CFDataGetBytePtr(a[1]), n)}); } });
send({ev: 'certs.ready'});
