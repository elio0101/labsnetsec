import struct, sys

ADV_AA = 0x8E89BED6
LOG_UUID = bytes.fromhex('6e400001b5a3f393e0a9e50e24dc4179')[::-1]
TARGET = b'ENV-MeetingRoom'

d = open(sys.argv[1], 'rb').read()
e = '<' if d[:1] == b'\xd4' else '>'
pkts, o = [], 24
while o < len(d):
    n = struct.unpack(e + 'I', d[o+8:o+12])[0]
    p = d[o+16:o+16+n]; o += 16 + n
    aa = struct.unpack('<I', p[10:14])[0]
    pkts.append((aa, p[14:-3]))

def name(ad):
    i = 0
    while i < len(ad) and ad[i]:
        l, t = ad[i], ad[i+1]
        if t in (8, 9): return ad[i+2:i+1+l]
        i += 1 + l

adva = next(pdu[2:8] for aa, pdu in pkts if aa == ADV_AA and pdu[0] & 15 == 0 and name(pdu[8:]) == TARGET)
conn = next(struct.unpack('<I', pdu[14:18])[0] for aa, pdu in pkts if aa == ADV_AA and pdu[0] & 15 == 5 and pdu[8:14] == adva)

att = []
for aa, pdu in pkts:
    if aa != conn or pdu[0] & 3 != 2 or pdu[1] < 5: continue
    l2 = pdu[2:2+pdu[1]]
    if struct.unpack('<H', l2[2:4])[0] == 4: att.append(l2[4:])

handle = None
for a in att:
    if a[0] == 0x09 and a[1] == 21:
        for i in range(2, len(a), 21):
            if a[i+5:i+21] == LOG_UUID: handle = struct.unpack('<H', a[i+3:i+5])[0]

pieces = {}
for a in att:
    if a[0] == 0x1b and struct.unpack('<H', a[1:3])[0] == handle:
        pieces.setdefault(struct.unpack('<H', a[3:5])[0], a[5:])

log = b''.join(pieces[k] for k in sorted(pieces)).decode()
print('AdvA', adva[::-1].hex(':'), 'AA', hex(conn), 'handle', hex(handle), 'pieces', len(pieces), 'seq', min(pieces), '-', max(pieces))
print(log)
