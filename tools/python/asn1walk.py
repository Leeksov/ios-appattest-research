def tlv(b, i):
    t0 = b[i]; i += 1; cls = t0 >> 6; cons = (t0 >> 5) & 1; tag = t0 & 0x1f
    if tag == 0x1f:
        tag = 0
        while True:
            c = b[i]; i += 1; tag = (tag << 7) | (c & 0x7f)
            if not c & 0x80: break
    l = b[i]; i += 1
    if l == 0x80: return cls, cons, tag, None, i
    if l & 0x80: n = l & 0x7f; l = int.from_bytes(b[i:i+n], 'big'); i += n
    return cls, cons, tag, b[i:i+l], i + l
def walk(b, ind=0, out=None, maxd=6):
    i = 0; out = out if out is not None else []
    while i < len(b):
        try: cls, cons, tag, v, i = tlv(b, i)
        except Exception: out.append(' '*ind + 'RAW ' + b[i:i+40].hex()); break
        if v is None: out.append(' '*ind + 'INDEF'); break
        name = {0:'U',1:'A',2:'C',3:'P'}[cls] + str(tag)
        if cons and ind < maxd*2: out.append(' '*ind + f'[{name}] ({len(v)})'); walk(v, ind+2, out, maxd)
        else:
            if cls == 0 and tag == 2: s = str(int.from_bytes(v, 'big', signed=True))
            elif all(32 <= c < 127 for c in v) and len(v) > 0: s = repr(v.decode())
            else: s = v[:40].hex() + ('…' if len(v) > 40 else '')
            out.append(' '*ind + f'{name} = {s}')
    return out
