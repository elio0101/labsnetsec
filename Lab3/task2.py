import re, struct, sys

def frames(path):
    d = open(path, 'rb').read()
    e = '<' if d[:4] == b'\xd4\xc3\xb2\xa1' else '>'
    o, out = 24, []
    while o + 16 <= len(d):
        n = struct.unpack(e + 'I', d[o+8:o+12])[0]
        p = d[o+16:o+16+n]; o += 16 + n
        if len(p) >= 4:
            out.append(p[struct.unpack('<H', p[2:4])[0]:])
    return out

def hdrlen(f):
    fl = f[1]; h = 30 if (fl & 1 and (fl >> 1) & 1) else 24
    return h + 2 if (f[0] >> 4) & 0xf & 8 else h

fs = frames(sys.argv[1])
form = open(sys.argv[2], 'rb').read()

eapol, prot = [], {}
for i, f in enumerate(fs):
    if len(f) < 24 or (f[0] >> 2) & 3 != 2: continue
    b = f[hdrlen(f):]
    tods = f[1] & 1
    sta = bytes(f[10:16] if tods else f[4:10])
    if b[:8] == b'\xaa\xaa\x03\x00\x00\x00\x88\x8e' and b[9] == 3:
        pl = b[8:]
        ki = struct.unpack('>H', pl[5:7])[0]
        if ki & 0x40:
            eapol.append((i, sta, pl[9:17]))
    elif (f[1] >> 6) & 1:
        h = hdrlen(f); cc = f[h:h+8]
        pn = (cc[7] << 40) | (cc[6] << 32) | (cc[5] << 24) | (cc[4] << 16) | (cc[1] << 8) | cc[0]
        prot.setdefault(sta, {}).setdefault((tods, pn), []).append((i, f[h+8:-8]))

by_sta = {}
for i, sta, rc in eapol:
    by_sta.setdefault(sta, []).append(i)

victim, msg3s = next((s, v) for s, v in by_sta.items() if len(v) > 1)
reset_pkt = msg3s[1]
groups = prot[victim]

flag = None
for (tods, pn), items in groups.items():
    pre = [c for i, c in items if i < reset_pkt]
    post = [c for i, c in items if i > reset_pkt]
    for c1 in pre:
        for c2 in post:
            L = min(len(c1), len(c2))
            x = bytes(a ^ b for a, b in zip(c1[:L], c2[:L]))
            for shift in range(-L + 1, len(form)):
                cand = bytes(x[k] ^ form[k + shift] if 0 <= k + shift < len(form) else 0 for k in range(L))
                m = re.search(rb'netsec\{[ -~]{0,80}\}', cand)
                if m: flag = m.group().decode()
print('victim:', ':'.join('%02x' % b for b in victim))
print('flag:', flag)
