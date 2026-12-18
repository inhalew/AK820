import os
import sys

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
from asm8051 import assemble_file

stockpath = os.path.join(here, "..", "AK820StockDump.bin") # Change this to your stock dump name if its different
custompath = os.path.join(here, "custom.asm") # Ur custom code
outbin = os.path.join(here, "ak820.bin") # Output name
outhex = os.path.join(here, "ak820.hex") # Output hex

def writehex(data, path):
    with open(path, "w", newline="\n") as f:
        for addr in range(0, len(data), 16):
            chunk = data[addr:addr + 16]
            rec = bytes([len(chunk), (addr >> 8) & 0xFF, addr & 0xFF, 0]) + chunk
            csum = (-sum(rec)) & 0xFF
            f.write(f":{rec.hex().upper()}{csum:02X}\n")
        f.write(":00000001FF\n")

stock = open(stockpath, "rb").read()
if len(stock) != 65536:
    raise SystemExit("bad stock size")

image = bytearray(stock)
segs, syms = assemble_file(custompath)
for addr, buf in segs:
    end = addr + len(buf)
    if end > 65536:
        raise SystemExit("overflow")
    if end > 0xF400 and addr < 0x10000:
        raise SystemExit("bootloader touched")
    image[addr:end] = buf

if image[0xF400:0x10000] != stock[0xF400:0x10000]:
    raise SystemExit("bootloader modified")

with open(outbin, "wb") as f:
    f.write(image)
writehex(bytes(image), outhex)

changed = [i for i in range(65536) if image[i] != stock[i]]
print(f"ok bytes={len(changed)} out={outbin}")
