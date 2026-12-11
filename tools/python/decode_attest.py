#!/usr/bin/env python3
"""Decode a captured App Attest exchange.
usage: decode_attest.py <request.json> [response.json] [request_headers.txt]
Prints the request fields, attUIKtoBIK / RKProperties, verifies the app-key signatures,
then decodes the leaf certificate extensions and the receipt payload."""
import sys, json, base64, plistlib, hashlib, re, subprocess, tempfile, os
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from asn1walk import walk, tlv

body = open(sys.argv[1], 'rb').read(); j = json.loads(body)
print('request keys:', list(j))
for k in ('appID', 'environment', 'requestOrigin', 'DEBUG_notracking'):
    if k in j: print(f'  {k} = {j[k]}')
ad = base64.b64decode(j['authenticatorData']); cdh = base64.b64decode(j['clientDataHash'])
print(f'  authenticatorData {len(ad)} B, rpIdHash==SHA256(appID): {ad[:32] == hashlib.sha256(j["appID"].encode()).digest()}, flags {ad[32]:#x}, counter {int.from_bytes(ad[33:37], "big")}, aaguid {ad[37:53]!r}')
att = plistlib.loads(base64.b64decode(j['attUIKtoBIK'])); props = plistlib.loads(att['RKProperties'])
print('attUIKtoBIK:', {k: len(v) for k, v in att.items()})
print('RKProperties:', {k: (v if isinstance(v, (int, str, list)) and k not in ('SerialNumber', 'UniqueChipID') else f'<{type(v).__name__} {len(v) if hasattr(v, "__len__") else ""}>') for k, v in props.items()})
app = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), props['RKCertificationPub'])
def ok(sig, data):
    try: app.verify(sig, data, ec.ECDSA(hashes.SHA256())); return True
    except Exception: return False
print('RKPropertiesSignature valid (app key):', ok(att['RKPropertiesSignature'], att['RKProperties']))
if len(sys.argv) > 3:
    m = re.search(r'signature = (?:<CFString[^"]*")?([A-Za-z0-9+/=]{40,})', open(sys.argv[3]).read())
    if m: print('header signature over body valid (app key):', ok(base64.b64decode(m.group(1)), body))
if len(sys.argv) > 2:
    r = json.load(open(sys.argv[2]))
    certs = x509.load_pem_x509_certificates(base64.b64decode(r['certs']))
    leaf = certs[0]
    print('leaf:', leaf.subject.rfc4514_string()[:60], leaf.not_valid_before_utc, '->', leaf.not_valid_after_utc)
    print('  public key == app key:', leaf.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint) == props['RKCertificationPub'])
    print('  8.2 contains SHA256(authData||clientDataHash):', hashlib.sha256(ad + cdh).digest() in leaf.extensions.get_extension_for_oid(x509.ObjectIdentifier('1.2.840.113635.100.8.2')).value.value)
    for oid in ('1.2.840.113635.100.8.5', '1.2.840.113635.100.8.7'):
        print('  ==', oid); print('\n'.join('    ' + l for l in walk(leaf.extensions.get_extension_for_oid(x509.ObjectIdentifier(oid)).value.value)))
    rc = base64.b64decode(r['attestationDataReceipt'])
    with tempfile.NamedTemporaryFile(suffix='.p7') as f:
        f.write(rc); f.flush()
        payload = subprocess.run(['openssl', 'cms', '-verify', '-noverify', '-inform', 'DER', '-in', f.name, '-binary'], capture_output=True).stdout
    names = {2: 'appID', 3: 'certificate', 4: 'clientHash', 5: 'token', 6: 'type', 7: 'environment', 12: 'created', 21: 'expires'}
    _, _, _, s, _ = tlv(payload, 0); i = 0
    print('receipt:')
    while i < len(s):
        _, _, _, seq, i = tlv(s, i); _, _, _, t, k = tlv(seq, 0); _, _, _, _, k = tlv(seq, k); _, _, _, v, _ = tlv(seq, k)
        t = int.from_bytes(t, 'big'); txt = v.decode() if all(32 <= c < 127 for c in v) and len(v) < 100 else f'{len(v)} bytes'
        print(f'  {t:>2} {names.get(t, "?"):12} {txt}')
