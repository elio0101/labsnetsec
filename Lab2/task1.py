import re, struct, sys

d = open(sys.argv[1], 'rb').read()
e = '<' if d[:1] == b'\xd4' else '>'
sig, trace, admin, o = {}, {}, None, 24

def signature(ttl, win, opt):
    kinds, mss, ws, i = [], 0, 0, 0
    while i < len(opt):
        k = opt[i]; kinds.append(k)
        if k == 0: break
        if k == 1: i += 1; continue
        if k == 2: mss = opt[i+2] << 8 | opt[i+3]
        if k == 3: ws = opt[i+2]
        i += opt[i+1]
    return ttl, win, mss, ws, tuple(kinds)

while o < len(d):
    n = struct.unpack(e + 'I', d[o+8:o+12])[0]
    ip = d[o+30:o+16+n]; o += 16 + n
    t = ip[(ip[0] & 15) * 4:]
    sport, dport = struct.unpack('>HH', t[:4])
    win = struct.unpack('>H', t[14:16])[0]
    if dport != 80: continue
    off = (t[12] >> 4) * 4
    if t[13] & 0x12 == 2: sig[sport] = signature(ip[8], win, t[20:off])
    if b'POST /admin/login' in t[off:]: admin = sport
    for nn, h in re.findall(rb'X-Trace: (\d)-([0-9a-f]{6})', t[off:]):
        trace.setdefault(sport, []).append((int(nn), h.decode()))

print('admin signature:', sig[admin])
pieces = dict(p for porta, ps in trace.items() if sig[porta] == sig[admin] for p in ps)
print('netsec{' + ''.join(pieces[n] for n in sorted(pieces)) + '}')
