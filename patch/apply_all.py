#!/usr/bin/env python3
"""
apply_all.py — one-shot patcher for the Colgate Connect offline revival.

Applies ALL patch phases to a decrypted Colgate Connect 2.20.0 IPA (or an
already-extracted payload directory), verifies every step, and emits a
ready-to-sign IPA. Pure Python: no clang, no radare2, no external tools.

Usage:
    python3 patch/apply_all.py <decrypted-2.20.0.ipa> [-o output.ipa]
    python3 patch/apply_all.py <payload-dir-containing-Payload> [-o output.ipa]
    python3 patch/apply_all.py --check <decrypted-2.20.0.ipa>

Phases (full details: OFFLINE_REVIVAL_GUIDE.md):
  Phase 1   KLFoundation   kill the decommission flow (4 patches)
  Phase 2   KLWebServices  488-byte ARM64 code cave + 4 patches
                           (fabricates a persistent offline account)
  Phase 2b  KLWebServices  neutralize the logout chokepoints (2 patches)

Safety:
  * Every patch site is verified against the pristine 2.20.0 instruction
    word BEFORE writing; a mismatch aborts (the script refuses to guess).
  * The cave region must be all zeros before the cave is written.
  * __TEXT is verified to have vmaddr=0/fileoff=0 (offset==vaddr invariant).
  * Idempotent: already-applied patches are detected and skipped.

Offsets are for version 2.20.0 only. For other versions see guide §11.
"""
import argparse
import hashlib
import os
import struct
import sys
import zipfile

# ---------------------------------------------------------------- constants

CAVE_OFFSET = 0x1DB0          # cave placement (file offset == vaddr)
CAVE_END    = 0x1F98          # exclusive end of cave code
CAVE_HEX    = "fd7bbea9f65701a9fd030091f60300aa5e490094800000b4f65741a9fd7bc2a8c0035fd6ff8303d1801200b000e043f902b794d29f640694e00300f9801200b000e043f9224d8fd29a640694e00700f9801200b000e043f9220080d275640694e00b00f9601100f000601b91e00f00f9601100f000601991e01300f96011009000e00591e01b00f96011009000601791e01f00f9601100d000602091e02300f9601100d000e01191e02700f9601100d000601291e02b00f9801200b000b843f9e2030091e3c30091a4008052715b0694e03300f9e03340f9e03700f9801200b0008843f9e2a3019123008052f9550694e03b00f9e00740f9e03f00f9601100b000e01191e04300f9e04700f9e04b00f9e00340f9e04f00f9e03b40f9e05300f96011009000e00591e05700f96011009000e00991e05b00f96011009000600b91e05f00f96011009000e00d91e06300f96011009000e00691e06700f96011009000601591e06b00f9801200b000b843f9e2e30191e3a30291c4008052455b0694e06f00f9e00316aae26f40f9030080d29f390094e00316aa2e590694ff830391f65741a9fd7bc2a8c0035fd6fd7bbfa9e00315aa621100b042e0119195700694e00319aafd7bc1a8c0035fd6fd7bbfa9080b40f9e00318aae10314aa00013fd6fd7bc1a8f8390014"  # injected: 488 device-verified bytes

KLFOUNDATION = "Payload/Colgate.app/Frameworks/KLFoundation.framework/KLFoundation"
KLWEBSERVICES = "Payload/Colgate.app/Frameworks/KLWebServices.framework/KLWebServices"

# Known 2.20.0 sizes (informational; the instruction-word checks are the
# authoritative guard — a size mismatch only produces a warning).
KNOWN_SIZES = {KLFOUNDATION: 514832, KLWEBSERVICES: 3532016}

# Patch tables: (offset, expected_pristine_words, replacement_words, description)
# Words are uint32 LE; multi-word entries are written contiguously.
MOV_W0_0_RET = [0x52800000, 0xD65F03C0]   # mov w0, #0 ; ret
RET          = [0xD65F03C0]               # ret

PHASE1_KLFOUNDATION = [
    (0x24668, [0xA9BB67FA], MOV_W0_0_RET, "isDecommissioned -> false"),
    (0x23F4C, [0xA9BD57F6], MOV_W0_0_RET, "isLatched -> false"),
    (0x24848, [0xA9BD57F6], MOV_W0_0_RET, "latch -> no-op"),
    (0x21E00, [0xA9BA6FFC], RET,          "wipe -> no-op"),
]

PHASE2_KLWEBSERVICES = [
    (0x13A88, [0x940622D6], [0x97FFB8CA], "commonInit: retrieve -> cave_main (0x1db0)"),
    (0x107BC, [0xAA1903E0], [0x97FFC5E8], "finalizeLogin: creation path -> cave_setkey (0x1f5c)"),
    (0x10764, [0xF9400B08], [0xB4000098], "finalizeLogin: completion nil-guard (cbz x24)"),
    (0x10768, [0xAA1803E0], [0x17FFC605], "finalizeLogin: completion -> cave_callcompletion (0x1f7c)"),
]

PHASE2B_KLWEBSERVICES = [
    (0x1481C, [0xA9BE4FF4], RET, "clearCurrentUser -> no-op (logout chokepoint)"),
    (0x146CC, [0xD10183FF], RET, "logoutWithUnexpectedDisconnection: -> no-op"),
]

CAVE_BLOB = bytes.fromhex(CAVE_HEX)


class PatchError(Exception):
    pass


# ---------------------------------------------------------------- helpers

def words(data, off, n):
    """Read n uint32 LE words; bounds-checked."""
    if off < 0 or off + 4 * n > len(data):
        raise PatchError(f"offset 0x{off:x} out of range (file is {len(data)} bytes)")
    return list(struct.unpack_from(f"<{n}I", data, off))


def pack_words(ws):
    return b"".join(struct.pack("<I", w) for w in ws)


def check_text_segment(data, path):
    """Verify Mach-O 64-bit with __TEXT vmaddr=0/fileoff=0 (offset==vaddr)."""
    if struct.unpack_from("<I", data, 0)[0] != 0xFEEDFACF:
        raise PatchError(f"{path}: not a 64-bit Mach-O (cryptid may not be 0?)")
    ncmds, sizeofcmds = struct.unpack_from("<II", data, 16)
    off = 32
    end = 32 + sizeofcmds
    while off < end and off < len(data):
        cmd, size = struct.unpack_from("<II", data, off)
        if size == 0:
            break
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = data[off + 8:off + 24].rstrip(b"\x00").decode(errors="replace")
            vmaddr, vmsize, fileoff = struct.unpack_from("<QQQ", data, off + 24)
            if segname == "__TEXT":
                if vmaddr != 0 or fileoff != 0:
                    raise PatchError(
                        f"{path}: __TEXT vmaddr=0x{vmaddr:x} fileoff=0x{fileoff:x} "
                        "(expected 0/0 — this build's layout differs from 2.20.0; "
                        "see OFFLINE_REVIVAL_GUIDE.md §11)")
                return
        off += size
    raise PatchError(f"{path}: no __TEXT segment found")


def apply_patches(data, patches, phase_name, report):
    """Apply word patches in-place on bytearray `data`. Idempotent."""
    for off, expected, replacement, desc in patches:
        # already applied? (compare at replacement width — may differ from expected)
        if words(data, off, len(replacement)) == replacement:
            report.append((phase_name, off, desc, "already applied"))
            continue
        cur = words(data, off, len(expected))
        if cur != expected:
            raise PatchError(
                f"{phase_name} @0x{off:x} ({desc}): found "
                f"{[hex(w) for w in cur]}, expected {[hex(w) for w in expected]}. "
                "Binary does not match pristine 2.20.0 — aborting.")
        data[off:off + 4 * len(replacement)] = pack_words(replacement)
        report.append((phase_name, off, desc, "patched"))


def apply_cave(data, report):
    """Write the code cave (idempotent; requires zeros beforehand)."""
    region = bytes(data[CAVE_OFFSET:CAVE_END])
    if region == CAVE_BLOB:
        report.append(("Phase 2", CAVE_OFFSET, "code cave (488 bytes)", "already applied"))
        return
    if any(b != 0 for b in region):
        raise PatchError(
            f"cave region 0x{CAVE_OFFSET:x}..0x{CAVE_END:x} is not zero — "
            "refusing to overwrite (unknown state)")
    data[CAVE_OFFSET:CAVE_END] = CAVE_BLOB
    report.append(("Phase 2", CAVE_OFFSET, "code cave (488 bytes)", "written"))


def patch_framework(data, path, patches, with_cave, report):
    """Full patch pipeline for one framework binary."""
    check_text_segment(data, path)
    known = KNOWN_SIZES.get(path)
    if known and len(data) != known:
        print(f"  warning: {path} is {len(data)} bytes "
              f"(2.20.0 shipped {known}) — instruction checks are the real guard")
    if with_cave:
        apply_cave(data, report)
        apply_patches(data, patches[0], "Phase 2", report)
        apply_patches(data, patches[1], "Phase 2b", report)
    else:
        apply_patches(data, patches[0], "Phase 1", report)


def summarize_diff(orig, new, report):
    diffs = [i for i in range(min(len(orig), len(new))) if orig[i] != new[i]]
    print("\npatch report:")
    for phase, off, desc, status in report:
        print(f"  [{phase:>8}] 0x{off:06x}  {desc:<52} {status}")
    print(f"\nbyte diff vs pristine: {len(diffs)} bytes")
    return len(diffs)


# ---------------------------------------------------------------- modes

def process_ipa(in_path, out_path, check_only):
    """Patch the two framework entries inside the IPA, copy everything else."""
    with zipfile.ZipFile(in_path) as zin:
        names = zin.namelist()
        for req in (KLFOUNDATION, KLWEBSERVICES):
            if req not in names:
                raise PatchError(f"{in_path}: missing {req}")
        report = []
        originals, patched = {}, {}
        for entry in (KLFOUNDATION, KLWEBSERVICES):
            data = bytearray(zin.read(entry))
            originals[entry] = bytes(data)
            if entry == KLFOUNDATION:
                patch_framework(data, entry, (PHASE1_KLFOUNDATION,), False, report)
            else:
                patch_framework(data, entry,
                                (PHASE2_KLWEBSERVICES, PHASE2B_KLWEBSERVICES),
                                True, report)
            patched[entry] = bytes(data)

        n_diff = sum(sum(a != b for a, b in zip(originals[e], patched[e]))
                     for e in patched)
        print(f"input : {in_path}")
        for e in patched:
            print(f"  {e.split('/')[-1]}: {len(patched[e])} bytes  "
                  f"sha256={hashlib.sha256(patched[e]).hexdigest()[:16]}…")
        print(f"\nbyte diff vs pristine: {n_diff} bytes total")
        print("\npatch report:")
        for phase, off, desc, status in report:
            print(f"  [{phase:>8}] 0x{off:06x}  {desc:<52} {status}")

        if check_only:
            print("\n--check mode: nothing written.")
            return

        with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zout:
            for info in zin.infolist():
                if info.filename in patched:
                    zout.writestr(info, patched[info.filename])
                elif info.is_dir():
                    zout.writestr(info, b"")
                else:
                    zout.writestr(info, zin.read(info.filename))
        print(f"\noutput: {out_path} "
              f"({os.path.getsize(out_path)} bytes, "
              f"sha256={hashlib.sha256(open(out_path,'rb').read()).hexdigest()[:16]}…)")
        print("ready to re-sign & install (your sideloading tool re-signs nested code).")


def process_dir(payload_dir, out_path, check_only):
    """Patch framework files inside an extracted payload directory (in place)."""
    # Locate the Payload root: accept <dir>/Payload, or the dir *is* Payload's parent
    root = payload_dir
    if os.path.basename(root) == "Payload":
        pass
    elif os.path.isdir(os.path.join(root, "Payload")):
        root = os.path.join(root, "Payload")
    else:
        raise PatchError(f"{payload_dir}: no Payload/ directory found here")

    # root may or may not already be the Payload dir; strip the prefix accordingly
    prefix = KLFOUNDATION[:len("Payload/")]
    klf = os.path.join(root, KLFOUNDATION[len(prefix):])
    kws = os.path.join(root, KLWEBSERVICES[len(prefix):])
    for p in (klf, kws):
        if not os.path.isfile(p):
            raise PatchError(f"missing {p}")

    report = []
    for path, patches, with_cave in (
            (klf, (PHASE1_KLFOUNDATION,), False),
            (kws, (PHASE2_KLWEBSERVICES, PHASE2B_KLWEBSERVICES), True)):
        orig = open(path, "rb").read()
        data = bytearray(orig)
        patch_framework(data, path, patches, with_cave, report)
        if not check_only:
            open(path, "wb").write(bytes(data))
        n = sum(a != b for a, b in zip(orig, data))
        print(f"  {os.path.relpath(path, root)}: {n} bytes changed"
              f"  sha256={hashlib.sha256(bytes(data)).hexdigest()[:16]}…")

    print("\npatch report:")
    for phase, off, desc, status in report:
        print(f"  [{phase:>8}] 0x{off:06x}  {desc:<52} {status}")
    if check_only:
        print("\n--check mode: nothing written.")
        return
    if out_path:
        make_zip(payload_dir if os.path.basename(payload_dir) != "Payload"
                 else os.path.dirname(payload_dir), out_path)
        print(f"output: {out_path}")


def make_zip(payload_parent, out_path):
    """Zip <payload_parent>/Payload into an IPA (files only; dirs implied)."""
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as z:
        for dirpath, dirnames, filenames in os.walk(
                os.path.join(payload_parent, "Payload")):
            for fn in sorted(filenames):
                full = os.path.join(dirpath, fn)
                arc = os.path.relpath(full, payload_parent)
                z.write(full, arc)
    print(f"  ({out_path}: {os.path.getsize(out_path)} bytes)")


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(
        description="One-shot patcher: Colgate Connect 2.20.0 -> fully offline build.")
    ap.add_argument("input", help="decrypted 2.20.0 IPA, or payload dir containing Payload/")
    ap.add_argument("-o", "--output", help="output IPA path "
                        "(default: <input-stem>-offline.ipa next to the input)")
    ap.add_argument("--check", action="store_true",
                    help="verify only; write nothing")
    args = ap.parse_args()

    try:
        if os.path.isdir(args.input):
            out = args.output
            process_dir(args.input, out, args.check)
        elif zipfile.is_zipfile(args.input):
            out = args.output
            if not out:
                stem, _ = os.path.splitext(os.path.abspath(args.input))
                out = stem + "-offline.ipa"
            process_ipa(args.input, out, args.check)
        else:
            raise PatchError(f"{args.input}: not a zip/IPA and not a directory")
    except PatchError as e:
        print(f"\nERROR: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
