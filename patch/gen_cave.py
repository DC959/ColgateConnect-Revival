#!/usr/bin/env python3
"""
Phase 2 code-cave generator for Colgate Connect 2.20.0 (KLWebServices).

Fabricates a persistent local account so the app works fully offline.

Patch sites (file offset == vaddr in KLWebServices):
  1. 0x13a88  commonInit:  bl retrieveLastLoggedInUser  -> bl cave_main
     cave_main: calls original retrieveLastLoggedInUser; if nil, builds a
     fabricated login-response dict and calls finalizeLoginWithResponseDict:
     (direct, x0=manager x2=dict x3=nil completion), then returns
     [manager currentUser] so commonInit's existing setCurrentUser: works.
  2. 0x107bc  finalizeLogin creation path: mov x0,x25 -> bl cave_setkey
     cave_setkey: [account setKey:@"offline"] (x21=account) then restores
     the skipped mov x0,x25 and returns.  This gives the Realm primary key
     a non-nil value so currentUser/currentUserKey chain works.
  3. 0x10764/0x10768  finalizeLogin existing path completion call:
     ldr x8,[x24,0x10] -> cbz x24, 0x10774   (nil-completion safe)
     mov x0,x24         -> b cave_callcompletion (guarded call in cave)
"""
import struct, subprocess, sys, os, shutil

KWS = "extracted/decrypted-2.20.0/Payload/Colgate.app/Frameworks/KLWebServices.framework/KLWebServices"
CLANG = "/Library/Developer/CommandLineTools/usr/bin/clang"
R2 = "tools/r2-prefix/bin/r2"

CAVE = 0x1db0          # aligned cave start (zeros confirmed 0x1daf..0x4000)

# ---- binary targets ----
RETRIEVE      = 0x14338   # -[KLAccountManager retrieveLastLoggedInUser] body
FINALIZE      = 0x105bc   # -[KLAccountManager finalizeLoginWithResponseDict:completion:] body
STUB_CURRUSER = 0x198400  # _objc_msgSend$currentUser
STUB_NLL      = 0x19b060  # _objc_msgSend$numberWithLongLong:
STUB_NB       = 0x19afe0  # _objc_msgSend$numberWithBool:
STUB_DICT     = 0x198c40  # _objc_msgSend$dictionaryWithObjects:forKeys:count:
STUB_ARR      = 0x197680  # _objc_msgSend$arrayWithObjects:count:
STUB_SETKEY   = 0x19e1c0  # _objc_msgSend$setKey:

# class fixup slots (loaded via adrp 0x252000 + ldr)
SLOT_NSNUMBER = 0x7c0     # NSNumber class
SLOT_NSDICT   = 0x770     # NSDictionary class
SLOT_NSARRAY  = 0x710     # NSArray class

# CFStrings (struct addresses)
CF_OFFLINE = 0x22e478   # "offline"          -> account key + token values
CF_HUM     = 0x2306d8   # "hum"              -> first_name
CF_CGC     = 0x230658   # "colgateconnect"   -> last_name
CF_ID      = 0x22d178   # "id"
CF_AT      = 0x22d278   # "access_token"
CF_RT      = 0x22d2d8   # "refresh_token"
CF_TE      = 0x22d378   # "token_expires"
CF_OPI     = 0x22d1b8   # "owner_profile_id"
CF_PROFILES= 0x22d558   # "profiles"
CF_ACCT    = 0x22d5d8   # "account"
CF_IOP     = 0x22f818   # "is_owner_profile"
CF_FN      = 0x22f478   # "first_name"
CF_LN      = 0x22f498   # "last_name"

AID = 31337   # fabricated account remote id
PID = 42424   # fabricated owner profile id

# patch sites
SITE_A   = 0x13a88   # commonInit bl retrieveLastLoggedInUser
SITE_B   = 0x107bc   # finalizeLogin creation: mov x0, x25
SITE_C1  = 0x10764   # finalizeLogin existing: ldr x8, [x24, 0x10]
SITE_C2  = 0x10768   # finalizeLogin existing: mov x0, x24
SITE_C3  = 0x10774   # resume point after completion call

# ---------------------------------------------------------------- helpers
class Asm:
    """Two-pass assembler-source emitter.
    Branch operands (bl/b/cbz) = target - PC (bytes).
    adrp operands = (target_page - PC_page)."""
    def __init__(self):
        self.lines = []      # (addr, text)
        self.addr = None
        self.labels = {}     # name -> addr
        self.pending = []    # (idx, kind, name)

    def emit(self, text, branch=None, adrp=None):
        """text: source line template with '{B}' placeholder for operand.
        branch: label name for bl/b/cbz target (operand = T - P).
        adrp: absolute target address (operand = Tpage - PCpage)."""
        assert self.addr is not None
        self.lines.append((self.addr, text, branch, adrp))
        self.addr += 4

    def label(self, name):
        self.labels[name] = self.addr

# ---------------------------------------------------------------- build cave_main
m = Asm()
m.addr = CAVE
# prologue
m.emit("stp x29, x30, [sp, #-0x20]!")
m.emit("stp x22, x21, [sp, #0x10]")
m.emit("mov x29, sp")
m.emit("mov x22, x0")                 # manager
m.emit("bl {B}", branch="RETRIEVE")
m.emit("cbz x0, {B}", branch="FAB")
m.label("RET")
m.emit("ldp x22, x21, [sp, #0x10]")
m.emit("ldp x29, x30, [sp], #0x20")
m.emit("ret")
m.label("FAB")
m.emit("sub sp, sp, #0xe0")

# --- profile values ---
m.emit("adrp x0, {B}", adrp=0x252000); m.emit("ldr x0, [x0, #0x7c0]")   # NSNumber
m.emit("mov x2, #%d" % PID)
m.emit("bl {B}", branch="NLL"); m.emit("str x0, [sp, #0x00]")           # PID num
m.emit("adrp x0, {B}", adrp=0x252000); m.emit("ldr x0, [x0, #0x7c0]")
m.emit("mov x2, #%d" % AID)
m.emit("bl {B}", branch="NLL"); m.emit("str x0, [sp, #0x08]")           # AID num
m.emit("adrp x0, {B}", adrp=0x252000); m.emit("ldr x0, [x0, #0x7c0]")
m.emit("mov x2, #1")
m.emit("bl {B}", branch="NB");  m.emit("str x0, [sp, #0x10]")           # YES
m.emit("adrp x0, {B}", adrp=CF_HUM);  m.emit("add x0, x0, #0x6d8")
m.emit("str x0, [sp, #0x18]")                                         # first
m.emit("adrp x0, {B}", adrp=CF_CGC);  m.emit("add x0, x0, #0x658")
m.emit("str x0, [sp, #0x20]")                                         # last

# --- profile keys ---
m.emit("adrp x0, {B}", adrp=CF_ID);   m.emit("add x0, x0, #0x178"); m.emit("str x0, [sp, #0x30]")
m.emit("adrp x0, {B}", adrp=CF_ACCT); m.emit("add x0, x0, #0x5d8"); m.emit("str x0, [sp, #0x38]")
m.emit("adrp x0, {B}", adrp=CF_IOP);  m.emit("add x0, x0, #0x818"); m.emit("str x0, [sp, #0x40]")
m.emit("adrp x0, {B}", adrp=CF_FN);   m.emit("add x0, x0, #0x478"); m.emit("str x0, [sp, #0x48]")
m.emit("adrp x0, {B}", adrp=CF_LN);   m.emit("add x0, x0, #0x498"); m.emit("str x0, [sp, #0x50]")

# --- profileDict = [NSDictionary dictionaryWithObjects:keys:count:5] ---
m.emit("adrp x0, {B}", adrp=0x252000); m.emit("ldr x0, [x0, #0x770]")
m.emit("add x2, sp, #0x00")            # objects
m.emit("add x3, sp, #0x30")            # keys
m.emit("mov w4, #5")
m.emit("bl {B}", branch="DICT"); m.emit("str x0, [sp, #0x60]")

# --- profileArray = [NSArray arrayWithObjects:&dict count:1] ---
m.emit("ldr x0, [sp, #0x60]")
m.emit("str x0, [sp, #0x68]")
m.emit("adrp x0, {B}", adrp=0x252000); m.emit("ldr x0, [x0, #0x710]")
m.emit("add x2, sp, #0x68")
m.emit("mov w3, #1")
m.emit("bl {B}", branch="ARR"); m.emit("str x0, [sp, #0x70]")

# --- account values ---
m.emit("ldr x0, [sp, #0x08]")          # AID num
m.emit("str x0, [sp, #0x78]")
m.emit("adrp x0, {B}", adrp=CF_OFFLINE); m.emit("add x0, x0, #0x478")
m.emit("str x0, [sp, #0x80]")          # access_token
m.emit("str x0, [sp, #0x88]")          # refresh_token
m.emit("str x0, [sp, #0x90]")          # token_expires
m.emit("ldr x0, [sp, #0x00]")          # PID num
m.emit("str x0, [sp, #0x98]")          # owner_profile_id
m.emit("ldr x0, [sp, #0x70]")          # profileArray
m.emit("str x0, [sp, #0xa0]")          # profiles

# --- account keys ---
m.emit("adrp x0, {B}", adrp=CF_ID);   m.emit("add x0, x0, #0x178"); m.emit("str x0, [sp, #0xa8]")
m.emit("adrp x0, {B}", adrp=CF_AT);   m.emit("add x0, x0, #0x278"); m.emit("str x0, [sp, #0xb0]")
m.emit("adrp x0, {B}", adrp=CF_RT);   m.emit("add x0, x0, #0x2d8"); m.emit("str x0, [sp, #0xb8]")
m.emit("adrp x0, {B}", adrp=CF_TE);   m.emit("add x0, x0, #0x378"); m.emit("str x0, [sp, #0xc0]")
m.emit("adrp x0, {B}", adrp=CF_OPI);  m.emit("add x0, x0, #0x1b8"); m.emit("str x0, [sp, #0xc8]")
m.emit("adrp x0, {B}", adrp=CF_PROFILES); m.emit("add x0, x0, #0x558"); m.emit("str x0, [sp, #0xd0]")

# --- accountDict ---
m.emit("adrp x0, {B}", adrp=0x252000); m.emit("ldr x0, [x0, #0x770]")
m.emit("add x2, sp, #0x78")            # objects
m.emit("add x3, sp, #0xa8")            # keys
m.emit("mov w4, #6")
m.emit("bl {B}", branch="DICT"); m.emit("str x0, [sp, #0xd8]")

# --- [manager finalizeLoginWithResponseDict:accountDict completion:nil] ---
# NOTE: method body expects x0=self, x2=dict, x3=completion (x1=selector ignored)
m.emit("mov x0, x22")
m.emit("ldr x2, [sp, #0xd8]")
m.emit("mov x3, #0")
m.emit("bl {B}", branch="FINALIZE")

# --- account = [manager currentUser] ---
m.emit("mov x0, x22")
m.emit("bl {B}", branch="CURRUSER")

# epilogue
m.emit("add sp, sp, #0xe0")
m.emit("ldp x22, x21, [sp, #0x10]")
m.emit("ldp x29, x30, [sp], #0x20")
m.emit("ret")
cave_main_end = m.addr

# ---------------------------------------------------------------- cave_setkey
# called via bl from 0x107bc; entry x21=account, x25=manager;
# skipped original instruction: mov x0, x25
# NOTE: routines are packed contiguously in the .s (no alignment gaps)
s = Asm()
s.addr = cave_main_end
s.emit("stp x29, x30, [sp, #-0x10]!")
s.emit("mov x0, x21")                    # account
s.emit("adrp x2, {B}", adrp=CF_OFFLINE)
s.emit("add x2, x2, #0x478")            # @"offline"
s.emit("bl {B}", branch="SETKEY")       # [account setKey:@"offline"]
s.emit("mov x0, x25")                   # restore skipped instruction
s.emit("ldp x29, x30, [sp], #0x10")
s.emit("ret")
cave_setkey_end = s.addr

# ---------------------------------------------------------------- cave_callcompletion
# reached via b from 0x10768; x24=completion block, x20=account; resumes at 0x10774
c = Asm()
c.addr = cave_setkey_end   # s.addr already advanced past cave_setkey
cave_callcompletion_start = c.addr
c.emit("stp x29, x30, [sp, #-0x10]!")
c.emit("ldr x8, [x24, #0x10]")          # block invoke ptr
c.emit("mov x0, x24")                   # block
c.emit("mov x1, x20")                   # account
c.emit("blr x8")
c.emit("ldp x29, x30, [sp], #0x10")
c.emit("b {B}", branch="RESUME_C3")
cave_callcompletion_end = c.addr

# external target table (names used by branch=)
EXT = {
    "RETRIEVE": RETRIEVE,
    "FINALIZE": FINALIZE,
    "CURRUSER": STUB_CURRUSER,
    "NLL": STUB_NLL,
    "NB": STUB_NB,
    "DICT": STUB_DICT,
    "ARR": STUB_ARR,
    "SETKEY": STUB_SETKEY,
    "RESUME_C3": SITE_C3,
}

# resolve all Asm instances
def resolve(asm):
    out = []
    for addr, text, branch, adrp in asm.lines:
        if branch is not None:
            T = m.labels.get(branch) or s.labels.get(branch) or c.labels.get(branch) or EXT.get(branch)
            assert T is not None, branch
            out.append((addr, text.replace("{B}", "0x%x" % (T - addr))))
        elif adrp is not None:
            operand = (adrp & ~0xfff) - (addr & ~0xfff)
            out.append((addr, text.replace("{B}", "0x%x" % operand)))
        else:
            out.append((addr, text))
    return out

all_lines = resolve(m) + resolve(s) + resolve(c)

# emit .s
os.makedirs("patch/build", exist_ok=True)
with open("patch/build/cave.s", "w") as f:
    f.write(".text\n")
    f.write(".zero 0x%x\n" % CAVE)
    for addr, text in all_lines:
        f.write("%s\n" % text)

# assemble
subprocess.run([CLANG, "-arch", "arm64", "-c", "patch/build/cave.s", "-o", "patch/build/cave.o"], check=True)

# extract __text bytes from cave.o
def extract_text(objpath):
    d = open(objpath, "rb").read()
    magic = struct.unpack_from("<I", d, 0)[0]
    assert magic == 0xFEEDFACF, hex(magic)
    ncmds, sizeofcmds = struct.unpack_from("<II", d, 16)
    off = 32
    sections = []
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", d, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = d[off+8:off+24].rstrip(b"\x00").decode()
            nsect, = struct.unpack_from("<I", d, off+64)
            so = off + 72
            for i in range(nsect):
                sectname = d[so:so+16].rstrip(b"\x00").decode()
                seg = d[so+16:so+32].rstrip(b"\x00").decode()
                addr, = struct.unpack_from("<Q", d, so+32)
                ssize, = struct.unpack_from("<Q", d, so+40)
                fileoff, = struct.unpack_from("<I", d, so+48)
                sections.append((seg, sectname, addr, ssize, fileoff))
                so += 80
        off += size
    for seg, sectname, addr, ssize, fileoff in sections:
        if sectname == "__text":
            return d[fileoff:fileoff+ssize], addr
    raise RuntimeError("no __text")

text, sect_addr = extract_text("patch/build/cave.o")
print(f"cave.o __text: addr=0x{sect_addr:x} size=0x{len(text):x}")
assert sect_addr == 0, "expected section at 0"

# cave bytes = from CAVE onward (rest is .zero padding)
cave_bytes = text[CAVE:]
assert len(cave_bytes) == cave_callcompletion_end - CAVE, (len(cave_bytes), cave_callcompletion_end - CAVE)
assert all(b == 0 for b in text[:CAVE]), "padding not zero"
print(f"cave bytes: {len(cave_bytes)} (0x{len(cave_bytes):x}), placed at 0x{CAVE:x}")

# verify disassembly of cave bytes via r2 on the .o
r2out = subprocess.run([R2, "-q", "-e", "scr.color=0", "-c",
    f"s 0x{CAVE:x}; pd {len(cave_bytes)//4} @ 0x{CAVE:x}", "patch/build/cave.o"],
    capture_output=True, text=True).stdout
open("patch/build/cave_disasm.txt", "w").write(r2out)
print("--- cave disasm (first 20 lines) ---")
print("\n".join(r2out.splitlines()[:20]))

# ---------------------------------------------------------------- patch the binary
data = bytearray(open(KWS, "rb").read())

def enc_bl(target, pc):
    imm = (target - pc) // 4
    assert -(1 << 25) <= imm < (1 << 25)
    return 0x94000000 | (imm & 0x03FFFFFF)

def enc_b(target, pc):
    imm = (target - pc) // 4
    assert -(1 << 25) <= imm < (1 << 25)
    return 0x14000000 | (imm & 0x03FFFFFF)

def enc_cbz(rt, target, pc):
    imm = (target - pc) // 4
    assert -(1 << 18) <= imm < (1 << 18)
    return 0xB4000000 | ((imm & 0x7FFFF) << 5) | rt

# sanity: check original instructions at patch sites
orig_a = struct.unpack_from("<I", data, SITE_A)[0]
orig_b = struct.unpack_from("<I", data, SITE_B)[0]
orig_c1 = struct.unpack_from("<I", data, SITE_C1)[0]
orig_c2 = struct.unpack_from("<I", data, SITE_C2)[0]
print(f"site A 0x{SITE_A:x}: 0x{orig_a:08x} (expect bl -> 0x19c5e0 stub)")
print(f"site B 0x{SITE_B:x}: 0x{orig_b:08x} (expect mov x0,x25 = 0xaa1903e0)")
print(f"site C1 0x{SITE_C1:x}: 0x{orig_c1:08x} (expect ldr x8,[x24,#0x10])")
print(f"site C2 0x{SITE_C2:x}: 0x{orig_c2:08x} (expect mov x0,x24 = 0xaa1803e0)")

# verify site A is a bl to the retrieve stub 0x19c5e0
imm_a = orig_a & 0x03FFFFFF
if imm_a & 0x02000000: imm_a -= 0x04000000
tgt_a = SITE_A + imm_a * 4
assert (orig_a >> 26) == 0x25, f"site A not bl: {hex(orig_a)}"
assert tgt_a == 0x19c5e0, f"site A target {hex(tgt_a)} != retrieve stub"
# verify site B == mov x0, x25
assert orig_b == 0xAA1903E0, f"site B unexpected: {hex(orig_b)}"
# verify cave region is zeros
cave_region = bytes(data[CAVE:0x4000])
nz = [i for i, b in enumerate(cave_region) if b != 0]
assert not nz, f"cave not zero at +{nz[:5]}"
# verify sites C1/C2 encodings (verified against live binary):
# C1 = ldr x8, [x24, #0x10] = 0xF9400000 | (0x10>>3)<<10 | 24<<5 | 8 = 0xF9400B08
assert orig_c1 == 0xF9400B08, f"C1 unexpected: {hex(orig_c1)}"
# C2 = mov x0, x24 = 0xAA1803E0
assert orig_c2 == 0xAA1803E0, f"C2 unexpected: {hex(orig_c2)}"

# apply cave
data[CAVE:CAVE+len(cave_bytes)] = cave_bytes

# apply patches
struct.pack_into("<I", data, SITE_A, enc_bl(CAVE, SITE_A))
struct.pack_into("<I", data, SITE_B, enc_bl(cave_setkey_addr := cave_main_end, SITE_B))
struct.pack_into("<I", data, SITE_C1, enc_cbz(24, SITE_C3, SITE_C1))
struct.pack_into("<I", data, SITE_C2, enc_b(cave_callcompletion_start, SITE_C2))

print(f"cave_main     @ 0x{CAVE:x}")
print(f"cave_setkey   @ 0x{cave_setkey_addr:x}")
print(f"cave_callcomp @ 0x{cave_callcompletion_start:x}")
print(f"site A -> bl 0x{CAVE:x}")
print(f"site B -> bl 0x{cave_setkey_addr:x}")
print(f"site C1 -> cbz x24, 0x{SITE_C3:x}")
print(f"site C2 -> b 0x{cave_callcompletion_start:x}")

out = "patch/build/KLWebServices.phase2"
open(out, "wb").write(bytes(data))
print(f"patched binary written: {out} ({len(data)} bytes)")