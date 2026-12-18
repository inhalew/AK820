import fcntl
import os
import struct
import sys
import time

def findhid(vid, pid, needif1=False):
    base = "/sys/class/hidraw"
    tag = f"0000{vid:04X}:0000{pid:04X}"
    for name in sorted(os.listdir(base)):
        if not name.startswith("hidraw"):
            continue
        uev = os.path.join(base, name, "device", "uevent")
        if not os.path.isfile(uev):
            continue
        text = open(uev, "r", errors="ignore").read()
        if tag not in text:
            continue
        if needif1:
            real = os.path.realpath(os.path.join(base, name, "device"))
            if ":1.1/" not in real:
                continue
        return f"/dev/{name}"
    return None

def sendpkt(fd, data):
    buf = bytes(data).ljust(64, b"\x00")
    fcntl.ioctl(fd, 0xC0414806, bytearray(b"\x00" + buf))

def getpkt(fd):
    buf = bytearray(65)
    fcntl.ioctl(fd, 0xC0414807, buf, True)
    return bytes(buf[1:65])

def sendcmd(fd, pkt, expect, timeout=3.0):
    sendpkt(fd, pkt)
    deadline = time.time() + timeout
    last = 0
    while time.time() < deadline:
        time.sleep(0.05)
        rep = getpkt(fd)
        status = struct.unpack(">I", rep[4:8])[0]
        last = status
        if status == expect:
            return
    raise RuntimeError(f"bad status {last:08X} expected {expect:08X}")

def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "info"
    app = findhid(0x320F, 0x505B, True)
    upd = findhid(0x0C45, 0x7687, True)

    if cmd == "info":
        print(f"app={app} upd={upd}")
        return

    if cmd == "enter":
        if not app:
            raise SystemExit("app not found")
        fd = os.open(app, os.O_RDWR)
        try:
            pkt = bytes([0x04, 0xEE, 0xEE, 0x00]).ljust(64, b"\x00")
            os.write(fd, pkt)
        finally:
            os.close(fd)
        print("sent enter")
        return

    if cmd == "write":
        path = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "ak820.bin")
        if not upd:
            raise SystemExit("updater 0C45:7687 not found")
        data = open(path, "rb").read()
        if len(data) != 65536:
            raise SystemExit("bad firmware size")
        blob = data[0x2800:0xF000]
        pages = len(blob) // 64
        sum32 = sum(blob) & 0xFFFFFFFF

        fd = os.open(upd, os.O_RDWR)
        try:
            sendcmd(fd, b"\x01\xAA\x55", 0xFAFAFAFA)
            sendcmd(fd, b"\x02\xAA\x55", 0xFAFAFAFA, 15.0)
            hdr = b"\x03\xAA\x55\x00" + struct.pack("<H", 0x2800) + b"\x00\x00" + struct.pack("<H", pages)
            sendcmd(fd, hdr, 0xFAFAFAFA)
            for i in range(pages):
                chunk = blob[i * 64:(i + 1) * 64]
                sendpkt(fd, chunk)
                time.sleep(0.004)
            ver = b"\x04\xAA\x55\x00\x00\x00\x00\x00" + struct.pack("<I", sum32)
            sendcmd(fd, ver, 0xFAFAFAFA, 10.0)
            sendpkt(fd, b"\x05\xAA\x55")
        finally:
            os.close(fd)
        print(f"flashed pages={pages} sum={sum32:08X}")
        return

    raise SystemExit("usage: flash.py info|enter|write [file.bin]")

if __name__ == "__main__":
    main()
