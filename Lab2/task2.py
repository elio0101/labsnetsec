import hashlib, struct, sys

d = open(sys.argv[1], 'rb').read()
e = '<' if d[:1] == b'\xd4' else '>'
grease = lambda v: v >> 8 == v & 255 and v & 15 == 10
hx = lambda xs: ','.join('%04x' % x for x in xs)
sha = lambda s: hashlib.sha256(s.encode()).hexdigest()[:12]
u16 = lambda b, p: int.from_bytes(b[p:p+2], 'big')

def ja4(b):
    p = 44 + b[43]
    n = u16(b, p)
    ciph = sorted(x for x in (u16(b, i) for i in range(p+2, p+2+n, 2)) if not grease(x))
    p += 2 + n; p += 1 + b[p]
    end, p, ext = p + 2 + u16(b, p), p + 2, {}
    while p < end:
        ext[u16(b, p)] = b[p+4:p+4+u16(b, p+2)]; p += 4 + u16(b, p+2)
    ids = sorted(x for x in ext if not grease(x))
    sig = [u16(ext[13], i) for i in range(2, 2 + u16(ext[13], 0), 2)]
    alpn = ext[16][3:3+ext[16][2]] if 16 in ext else b'0'
    ver = '13' if 43 in ext and b'\x03\x04' in ext[43] else '12'
    a = 't%s%s%02d%02d%s' % (ver, 'd' if 0 in ext else 'i', len(ciph), len(ids), (alpn[:1] + alpn[-1:]).decode())
    sni = ext[0][5:].decode() if 0 in ext else ''
    return '%s_%s_%s' % (a, sha(hx(ciph)), sha(hx([x for x in ids if x not in (0, 16)]) + '_' + hx(sig))), sni

hello, o = [], 24
while o < len(d):
    n = struct.unpack(e + 'I', d[o+8:o+12])[0]
    ip = d[o+30:o+16+n]; o += 16 + n
    t = ip[(ip[0] & 15) * 4:]
    off = (t[12] >> 4) * 4
    if t[2:4] == b'\x01\xbb' and t[off:off+1] == b'\x16' and t[off+5:off+6] == b'\x01':
        hello.append(ja4(t[off:]))

target = next(j for j, s in hello if 'syncbridge' in s)
print('malware JA4:', target)
print('netsec{' + ''.join(s.split('.')[0] for j, s in hello if j == target) + '}')
