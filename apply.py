#!/usr/bin/env python3
import sys, os, hashlib
import pefile

RVA = 0xAFDDDA
ORIG_BYTES = bytes([0x75, 0x27])
NEW_BYTES = bytes([0xEB, 0x27])
ORIG_SHA256 = "33A88CE6E6E2ABD8F0229CBED45FAC2CA5322117C82FC37424BDACB2FBCF846A"

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().upper()

def main():
    if len(sys.argv) != 2:
        print("usage: apply.py <clean FLEngine_x64.dll>")
        return 2
    path = os.path.abspath(sys.argv[1])
    if not os.path.isfile(path):
        print("ERROR: file not found:", path)
        return 2
    base = os.path.basename(path).lower()
    if base == "fl64.exe":
        print("ERROR: target must be FLEngine_x64.dll; RVA 0xAFDDDA does not exist in FL64.exe")
        return 2
    if not base.startswith("flengine"):
        print("WARNING: expected FLEngine_x64.dll, got", os.path.basename(path))
    data = bytearray(open(path, "rb").read())
    pe = pefile.PE(data=bytes(data))
    off = pe.get_offset_from_rva(RVA)
    before_sha = sha256(path)
    before = bytes(data[off:off + 2])
    print(f"file: {path}")
    print(f"size: {len(data)}")
    print(f"SHA256 before: {before_sha}")
    print(f"RVA {RVA:#x} -> file offset {off:#x}; bytes before: {before.hex()}")
    if before == NEW_BYTES:
        print("REFUSED: already patched (bytes are EB 27)")
        return 1
    if before != ORIG_BYTES:
        print(f"REFUSED: unexpected bytes {before.hex()} (expected 7527)")
        return 1
    if before_sha != ORIG_SHA256:
        print("NOTE: SHA256 differs from recorded original 26.2.2.5885; bytes at RVA match, proceeding")
    data[off] = 0xEB
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)
    data2 = open(path, "rb").read()
    after = data2[off:off + 2]
    after_sha = sha256(path)
    print(f"bytes after: {after.hex()}")
    print(f"SHA256 after:  {after_sha}")
    if after != NEW_BYTES:
        print("ERROR: post-write verification failed")
        return 1
    print("PATCHED OK: 75 27 -> EB 27 at RVA 0xAFDDDA")
    return 0

if __name__ == "__main__":
    sys.exit(main())
