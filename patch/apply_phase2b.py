#!/usr/bin/env python3
"""
Phase 2b: break the logout loop in Colgate Connect 2.20.0 (KLWebServices).

The app gets kicked to the login screen because every logout path funnels
through -[KLAccountManager clearCurrentUser] (which also tail-calls
removeLastLoggedInUser, deleting the persisted session). The fabricated
offline account (Phase 2) is therefore destroyed on:
  - token refresh failure  -> handleTokenRefreshError: -> triggerLogout
                              -> logoutWithUnexpectedDisconnection:
  - unexpected-logout detection -> logoutWithUnexpectedDisconnection:
  - any logoutWithCompletion: call

Patches (file offset == vaddr in KLWebServices, __TEXT vmaddr 0):
  1. 0x1481c  -[KLAccountManager clearCurrentUser]              -> ret
  2. 0x146cc  -[KLAccountManager logoutWithUnexpectedDisconnection:] -> ret

Both become no-ops: currentUser can never be cleared, the persisted
UserDefaults session id is never removed, and no logout notification is
posted from the unexpected-disconnection path. The Rx gate in the main
binary observes KLAccountManager.currentAccount, which stays non-nil, so
the login screen never re-appears.

Applies on top of the Phase 2 build (cave + 4 patches already present).
"""
import struct, sys, shutil, os, hashlib

KWS = "extracted/decrypted-2.20.0/Payload/Colgate.app/Frameworks/KLWebServices.framework/KLWebServices"
BAK = "analysis/KLWebServices.phase2.bak"
OUT = "patch/build/KLWebServices.phase2b"

RET = 0xD65F03C0  # ret

PATCHES = [
    # (addr, expected_original_word, description)
    (0x1481C, 0xA9BE4FF4, "-[KLAccountManager clearCurrentUser]"),
    (0x146CC, 0xD10183FF, "-[KLAccountManager logoutWithUnexpectedDisconnection:]"),
]

def main():
    data = bytearray(open(KWS, "rb").read())
    print(f"binary: {KWS} ({len(data)} bytes)")

    # sanity: Phase 2 cave hooks must be present
    def bl_target(off):
        w = struct.unpack_from("<I", data, off)[0]
        if (w & 0xFC000000) != 0x94000000:
            return None
        imm = w & 0x3FFFFFF
        if imm & 0x2000000:
            imm -= 0x4000000
        return off + imm * 4
    assert bl_target(0x13A88) == 0x1DB0, "Phase 2 hook A missing"
    assert bl_target(0x107BC) == 0x1F5C, "Phase 2 hook B missing"
    print("Phase 2 hooks verified (0x13a88->0x1db0, 0x107bc->0x1f5c)")

    # verify originals, then patch
    for addr, expect, desc in PATCHES:
        cur = struct.unpack_from("<I", data, addr)[0]
        if cur == RET:
            print(f"  0x{addr:x} {desc}: already patched (ret)")
            continue
        assert cur == expect, f"0x{addr:x} {desc}: unexpected word 0x{cur:08x} (want 0x{expect:08x})"
        struct.pack_into("<I", data, addr, RET)
        print(f"  0x{addr:x} {desc}: 0x{expect:08x} -> ret")

    # backup original (phase 2 state) once
    if not os.path.exists(BAK):
        shutil.copy2(KWS, BAK)
        print(f"backup written: {BAK}")

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    open(OUT, "wb").write(bytes(data))
    open(KWS, "wb").write(bytes(data))
    print(f"written: {KWS} and {OUT}")

    # verify diff vs backup
    old = open(BAK, "rb").read()
    assert len(old) == len(data)
    diffs = [i for i in range(len(data)) if old[i] != data[i]]
    print(f"byte diff vs phase2 backup: {len(diffs)} bytes at {[hex(d) for d in diffs]}")
    assert diffs == [0x146CC, 0x146CD, 0x146CE, 0x146CF, 0x1481C, 0x1481D, 0x1481E, 0x1481F], \
        "unexpected diff layout"
    print("diff verified: exactly the 2 patched instructions")
    print(f"sha256: {hashlib.sha256(bytes(data)).hexdigest()}")

if __name__ == "__main__":
    main()
