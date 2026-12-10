import socket, struct, zlib, threading, itertools

KEY = bytes([0x84, 0x33, 0xdc, 0x89, 0xc2, 0x16, 0x79, 0xe9, 0xd9, 0xb5, 0x32])
OP_UNLOCK = 0x01
CMD_HANDLE = 0x0025
HOST, PORT = "0.0.0.0", 9101

counter_seq = itertools.count(0x1000)
lock = threading.Lock()


def build_frame(counter, challenge):
    body = bytes([OP_UNLOCK]) + struct.pack("<H", counter) + challenge
    plain = body + struct.pack("<I", zlib.crc32(body) & 0xffffffff)
    return bytes(plain[i] ^ KEY[i] for i in range(11))


def handle(c):
    f = c.makefile("rwb", buffering=0)
    line = f.readline().decode().split()
    challenge = bytes.fromhex(line[2])
    with lock:
        ctr = next(counter_seq)
    frame = build_frame(ctr, challenge)
    f.write(("WRITE 0x%04x %s\n" % (CMD_HANDLE, frame.hex())).encode())
    status = f.readline()
    if status:
        print(status.decode().strip())
    c.close()


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen(5)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
