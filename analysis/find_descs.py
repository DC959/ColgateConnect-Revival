#!/usr/bin/env python3
"""Find Swift type descriptors by searching for pointers to mangled-name strings."""
import struct, sys

path = "extracted/decrypted-2.20.0/Payload/Colgate.app/Colgate"
data = open(path, "rb").read()

# --- parse Mach-O 64 ---
magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from("<IiiIIIII", data, 0)
assert magic == 0xFEEDFACF, hex(magic)
off = 32
segments = []   # (segname, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, flags)
sections = []   # (segname, sectname, addr, size, offset, align, reloff, nreloc, flags, reserved1, reserved2, reserved3)
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from("<II", data, off)
    if cmd == 0x19:  # LC_SEGMENT_64
        segname = data[off+8:off+24].rstrip(b"\0").decode()
        vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, segflags = struct.unpack_from("<QQQQiiII", data, off+24)
        segments.append((segname, vmaddr, vmsize, fileoff, filesize))
        soff = off + 72
        for _s in range(nsects):
            sname = data[soff:soff+16].rstrip(b"\0").decode()
            sseg = data[soff+16:soff+32].rstrip(b"\0").decode()
            saddr, ssize, soffset = struct.unpack_from("<QQI", data, soff+32)
            sections.append((sseg, sname, saddr, ssize, soffset))
            soff += 80
    off += cmdsize

def fileoff_to_vaddr(foff):
    for segname, vmaddr, vmsize, fileoff, filesize in segments:
        if fileoff <= foff < fileoff + filesize:
            return vmaddr + (foff - fileoff)
    return None

def vaddr_to_section(va):
    for sseg, sname, saddr, ssize, soffset in sections:
        if saddr <= va < saddr + ssize:
            return f"{sseg},{sname}"
    return "?"

# type-name strings: (label, file offset from `strings -t x`)
targets = {
    "AppCoordinator": 0x55a9b0,
    "DeeplinkAuthenticateService": 0x55d050,
    "LogInCheckEmailStatusRequest": 0x55eb40,
    "LogInEmailViewModel": 0x55ebe0,
    "LogInMagicLinkRequest": 0x55ec10,
    "MagicLinkCodeAuthenticator": 0x55ee00,
    "MagicLinkDeeplinkHandler": 0x55ee30,
    "MagicLinkHandler": 0x55ee60,
    "MagicLinkSentViewController": 0x55eeb0,
    "MagicLinkSentViewModel": 0x55eee0,
    "SendMagicLinkRequest": 0x561500,
    "UniversalLoginLinkHandler": 0x5638b0,
}

print("=== segments ===")
for s in segments:
    print(f"  {s[0]:12s} vmaddr={s[1]:#x} fileoff={s[3]:#x} filesize={s[4]:#x}")

print("\n=== pointer search (8-byte LE refs to each name string) ===")
results = {}
for label, foff in targets.items():
    va = fileoff_to_vaddr(foff)
    # verify the string is really there
    s = data[foff:foff+64].split(b"\0")[0].decode(errors="replace")
    pat = struct.pack("<Q", va)
    hits = []
    start = 0
    while True:
        i = data.find(pat, start)
        if i < 0: break
        hits.append((i, fileoff_to_vaddr(i), vaddr_to_section(fileoff_to_vaddr(i))))
        start = i + 1
    results[label] = (va, hits)
    print(f"{label}: namestr_va={va:#x} str={s[:40]!r} ptr_hits={len(hits)}")
    for h in hits[:6]:
        print(f"    ptr@fileoff={h[0]:#x} va={h[1]:#x} sect={h[2]}")

print("\n=== done ===")