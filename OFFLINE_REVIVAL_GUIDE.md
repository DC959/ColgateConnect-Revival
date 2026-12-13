# Colgate Connect — Offline Revival Guide (Agent Reproduction Manual)

> **Goal:** Make the Colgate Pulse Series 2 smart toothbrush usable after Colgate
> discontinued the "Colgate Connect" companion app (backend `prd.ch-backend.colpal.cloud`
> being shut down; app sunset date **December 11, 2026**). Run the app **fully offline,
> backend-independent**, on a **non-jailbroken** iPhone.
>
> **Audience:** another coding agent that has a **decrypted 2.20.0 IPA** and needs to
> recreate the patches from scratch. All addresses below are for **version 2.20.0** and
> were verified byte-exact against the shipped binaries. Section 12 explains how to
> re-derive them for a different version.
>
> **Division of labor:** the agent patches + packages the IPA. The **user** re-signs
> (their own sideload tool, which re-signs nested code) and installs/tests on device,
> then iterates. The agent does **not** need an iOS SDK or a code-signing identity.

---

## 0. TL;DR — quick reproduction recipe

Given a decrypted `Payload/Colgate.app` tree (cryptid 0), apply these byte patches, then
zip the `Payload` dir into an IPA. Everything is little-endian, at **file offset == virtual
address** for the two frameworks (their `__TEXT` has `vmaddr=0, fileoff=0`).

**A. `Frameworks/KLFoundation.framework/KLFoundation`** (4 patches — kill the decommission screen):

| Offset | Original word | Patched word(s) | Effect |
|-------:|--------------|-----------------|--------|
| `0x24668` | `0xa9bb67fa` | `0x52800000 0xd65f03c0` | `isDecommissioned` → `mov w0,#0; ret` (always NO) |
| `0x23f4c` | `0xa9bd57f6` | `0x52800000 0xd65f03c0` | `isLatched` → `mov w0,#0; ret` |
| `0x24848` | `0xa9bd57f6` | `0x52800000 0xd65f03c0` | `latch` → `mov w0,#0; ret` (no-op) |
| `0x21e00` | `0xa9ba6ffc` | `0xd65f03c0` | `wipe` → `ret` (no-op) |

**B. `Frameworks/KLWebServices.framework/KLWebServices`** — Phase 2 (account fabrication) + Phase 2b (logout fix):

| Offset | Original word | Patched word | Meaning |
|-------:|--------------|--------------|---------|
| `0x13a88` | `0x940622d6` (`bl 0x19c5e0`) | `0x97ffb8ca` (`bl 0x1db0`) | commonInit: retrieve → **cave_main** |
| `0x107bc` | `0xaa1903e0` (`mov x0,x25`) | `0x97ffc5e8` (`bl 0x1f5c`) | finalizeLogin creation: → **cave_setkey** |
| `0x10764` | `0xf9400b08` (`ldr x8,[x24,#0x10]`) | `0xb4000098` (`cbz x24, 0x10774`) | completion nil-guard |
| `0x10768` | `0xaa1803e0` (`mov x0,x24`) | `0x17ffc605` (`b 0x1f7c`) | → **cave_callcompletion** (guarded call) |
| `0x1481c` | `0xa9be4ff4` | `0xd65f03c0` (`ret`) | **Phase 2b:** `clearCurrentUser` → no-op |
| `0x146cc` | `0xd10183ff` | `0xd65f03c0` (`ret`) | **Phase 2b:** `logoutWithUnexpectedDisconnection:` → no-op |

**Plus the 488-byte code cave** written at offset `0x1db0` (see §7.4 for the exact hex; the
region `0x1db0..0x4000` is guaranteed all-zero in a pristine 2.20.0 binary — verify before writing).

**C. Package:** `cd <dir-containing-Payload> && zip -r -X -q ColgateConnect-2.20.0-offline.ipa Payload`

That's the whole thing. The rest of this document explains *why*, gives the design, the
dictionary schemas, the address tables, and the verification/testing procedure.

---

## 1. Why this approach (constraints that shaped the design)

- **No jailbreak** (device is iPhone 13 Pro Max / A15). No dylib injection, no `mobilesubstrate`,
  no file-provider hooks. Only **byte-patching the app binary** survives re-signing.
- **No iOS SDK on the build Mac** (Intel, macOS, only macOS SDKs) → **compiling a dylib is
  impossible**. Therefore the offline logic must live in an **ARM64 code cave** assembled from
  raw instructions and embedded by byte-patching (guaranteed to load with any re-sign flow).
- **Backend is dead/dying.** The app is *designed* to work offline (sync fails gracefully,
  guided brushing is on-device), but two things block offline use:
  1. **Login gate** — the app forces a backend login; the magic-link deep link can't return to
     a sideloaded app (re-sign team ID ≠ the App Store team `DS8KQU2F5K`), so the only login
     path is broken.
  2. **Logout loop** — even with a session, token refresh fails against the dead backend, which
     triggers a logout that clears the session and dumps the user to the login screen every launch.
  3. **Decommission/sunset** — the app shows a "no longer supported" screen and (post sunset)
     may refuse to run.
- **Magic-link deep links are structurally broken on sideload** — this is *precisely* what the
  fabricated-account mock replaces. (Custom URL scheme `colgatehum` works on sideload but is
  irrelevant once login is bypassed.)

**Strategy:** fabricate a persistent local account through the app's *own* login-finalization
code path, so the app creates a real Realm account + profile and sets `currentUser` — the same
state a successful backend login would produce. Then neutralize every logout path. Then kill the
decommission screen.

---

## 2. Prerequisites

| Tool | Purpose | Notes |
|------|---------|-------|
| Decrypted 2.20.0 IPA (`cryptid 0`) | source | e.g. `com.colgate.hum-2.20.0-Decrypted.ipa`; must be **decrypted** (FairPlay stripped) or patches won't survive |
| `python3` | parsing/patching | used for Mach-O walking, byte patches, zip |
| `radare2` (optional) | disassembly/verification | `tools/r2-prefix/bin/r2` in this repo; any arm64 disassembler works |
| `otool` / `nm` (optional) | cross-checks | only on macOS |
| `clang` (integrated assembler) | *only if regenerating the cave* | `/Library/Developer/CommandLineTools/usr/bin/clang`; see §11 quirks |
| `zip` | packaging | |
| User's re-sign tool | signing/install | **user-side**, not the agent |

> **r2 gotcha:** r2's embedded Python (`-i` with a `#!py` shebang) does **not** expose `core`.
> Use `-c "cmd1; cmd2"` command chains, or drive analysis from external Python.
>
> **Swift demangling** (if needed): `export PATH="/Library/Developer/CommandLineTools/usr/bin:$PATH"`.

---

## 3. App architecture map (reverse-engineered)

Bundle layout: `Payload/Colgate.app/` contains the main Swift/ObjC binary `Colgate` plus
private frameworks under `Frameworks/`: **KLFoundation**, **KLWebServices**, **KLCore**, etc.
The auth/session logic lives in **KLWebServices**; the device-decommission logic in **KLFoundation**;
the UI/Rx gate in the main **Colgate** binary.

### 3.1 Address mapping convention (critical)

- **KLWebServices / KLCore / KLFoundation dylibs:** `__TEXT` segment has `vmaddr=0, fileoff=0`,
  so **r2/otool/nm addresses == file offsets**. (Their `__text` section starts at `0x4000`.)
- **Main `Colgate` binary:** PIE with `__TEXT` `vmaddr=0x100000000`; **vaddr = fileoff + 0x100000000**.
- **Chained fixups:** modern binaries store `__DATA` pointers as *encoded* fixup directives that
  dyld resolves at load. Static scans for absolute pointers in `__DATA` will **miss** them.
  Use r2's relocation decoding (`bin.relocs.apply=true`) or trace via `__TEXT` `adrp+add` refs.

### 3.2 Auth / session (KLWebServices, class `KLAccountManager`)

| Symbol | Offset | Role |
|--------|-------:|------|
| `commonInit` | body `0x13a48`; hook site `0x13a88` | init; calls `retrieveLastLoggedInUser` then `setCurrentUser:` |
| `retrieveLastLoggedInUser` | `0x14338` | reads persisted user id from UserDefaults |
| `saveLastLoggedInAccount:` | `0x142b4` | persists user id |
| `removeLastLoggedInUser` | `0x143f4` | deletes persisted user id |
| UserDefaults key | string `@0x22d778` | `com.kolibree.userdefaults.lastloggedinuserid` |
| `finalizeLoginWithResponseDict:completion:` | `0x105bc` | **creates Realm account+profile from a login-response dict**; existing-path `@0x1069c`, creation-path `@0x10798` |
| `currentUser` (getter) | `0x13e74` | returns nil when `currentUserKey` ivar `@[self+0x30]` is nil |
| `setCurrentUser:` | `0x13bf0` | stores account key into ivar `+0x30`; sets access token; persists |
| `clearCurrentUser` | `0x1481c` | `setCurrentUser:nil` + `setSelectedProfile:nil` + `setAccessToken:nil` + tail-calls `removeLastLoggedInUser` |
| `logoutWithCompletion:` | `0x145b8` | sync-aware; calls `clearCurrentUser` then the completion |
| `logoutWithUnexpectedDisconnection:` | `0x146cc` | calls `clearCurrentUser`; posts logout notification |
| `handleTokenRefreshError:` | `0xa490` | on token-refresh error → `triggerLogout` |
| `triggerLogout` | `0xa5f8` | dispatch_main → `logoutWithUnexpectedDisconnection:YES` |
| `accessTokenManagerDidDetectUnexpectedLogout:` | `0x13b8c` | → same logout path |

**Realm facts:**
- `KLAccount.key` is an `NSString` property (`T@"NSString",&,N,V_key`, property list `@0x24e690`).
  It is **never set by any code path** → must be injected (see cave_setkey). A string PK like
  `@"offline"` is type-correct.
- `KLAccount` ivars: `key @+0x30`, `remoteObjectId @+0x60`.
- `KLAccountManager.currentUserKey` ivar `@+0x30`.
- Profile `key` may stay **nil** — production ships nil-key profiles and this Realm build
  tolerates a nil PK on insert.

**The Rx gate (main binary):** the login screen is shown when the observable
`KLAccountManager.currentAccount` (RxSwift reactive wrapper over `currentUser`) emits **nil**.
Callers include `func.10004b6cc`, `func.1001c6778`, `func.10038e1e0`. If `currentUser` never
becomes nil, the gate never shows the login screen.

### 3.3 Logout chain (why the loop happened)

```
token refresh fails (dead backend)
  → handleTokenRefreshError:  (internalErrorCode ∈ {4,5} or ==0x46/70 or ==0x18/24)
  → triggerLogout  →  dispatch_main
  → -[KLAccountManager logoutWithUnexpectedDisconnection:YES]
       (if syncInProgress: retry via dispatch_after 1s, block @0x1480c)
       else → clearCurrentUser
  → clearCurrentUser: setCurrentUser:nil + removeLastLoggedInUser  (session destroyed)
  → posts logout notification → Rx gate observes currentAccount == nil → LOGIN SCREEN
```

**Every** logout path funnels through `clearCurrentUser`. That's the single chokepoint Phase 2b kills.

### 3.4 Decommission / sunset (Phase 1 + the popup)

- **KLFoundation `AppDecommissioning`** (Swift enum): `isDecommissioned()`, `date`, `latch()`,
  `isLatched`, plus `AppDecommissionLocalDataWiper.wipe`. UserDefaults latch key:
  `com.kolibree.decommissioning.latched` (`@0x4a240`). **Phase 1** neutralizes `isDecommissioned`,
  `isLatched`, `latch`, `wipe`.
- **Main binary `AppDecommissioningMonitor`** + **`DecommissioningPopupUIQueueJob`**: shows a
  *dismissible* SwiftUI alert ("Thank you for using Colgate Connect! … effective December 11,
  2026 …") presented via `KLUI.KLAlertPresenter`. Driven by UserDefaults keys
  **`DecommissioningPopupDismissedForever.v2`** and **`DecommissioningPopupAppOpenCount.v2`**
  (app-open counter; decision fn at main-binary `0x100144e00`). The popup does **not** itself log
  the user out. A second hardcoded notice string ("The Colgate Connect app is no longer supported…
  standalone toothbrush… FAQ") is built by a SwiftUI view near main-binary `0x100088b18`.
- There is **no local sunset-date constant** (searched for the Dec 11 2026 epoch as i64/f64 across
  all binaries) — the sunset signal is **backend-driven** (`ForceUpdateCoordinator` version check).
  Once the backend is gone, these checks simply fail closed, so they are not a blocker offline.

> **Phase 2b scope note:** the deprecation popup is a *dismissible alert*, not a logout trigger.
> Phase 2b only needs to stop the *logout loop*. If the popup proves annoying/blocking in practice,
> see §10 for the exact suppression points (Phase 2c).

---

## 4. Phase 1 — decommission screen removal (KLFoundation)

Patch the four `AppDecommissioning` entry points so the device-decommission flow never fires.
Details in the table in §0A. Rationale:
- `isDecommissioned` → always `false` (return `0` in `w0`).
- `isLatched` → always `false`.
- `latch` → no-op (never persist a latch).
- `wipe` → no-op (never wipe local data).

`mov w0, #0` = `0x52800000`; `ret` = `0xd65f03c0`. For the bool-returning functions write both
words; for `wipe` (void) write only `ret`.

**Verified original prologues** (sanity-check before patching): `0x24668=0xa9bb67fa`,
`0x23f4c=0xa9bd57f6`, `0x24848=0xa9bd57f6`, `0x21e00=0xa9ba6ffc`.

---

## 5. Phase 2 — offline account fabrication (the code cave)

### 5.1 Design

The cave fabricates a login-response dictionary and feeds it to the app's **own**
`-[KLAccountManager finalizeLoginWithResponseDict:completion:]` (`@0x105bc`). That method creates
a persistent Realm account + profile, saves the session, and sets `currentUser` — the Rx gate then
passes. The cave is injected at **`commonInit`** so it runs on every launch *before* the gate
evaluates: if a user is already persisted, use it; otherwise fabricate one.

Three cave routines (contiguous, in `__TEXT`):

| Routine | Address | Role |
|---------|--------:|------|
| `cave_main` | `0x1db0` | called in place of `retrieveLastLoggedInUser` from commonInit |
| `cave_setkey` | `0x1f5c` | sets the Realm primary key `@"offline"` on the new account |
| `cave_callcompletion` | `0x1f7c` | nil-safe guarded call of the finalize completion block |

**`cave_main` logic:**
1. Save `x0` (manager) to `x22`; call original `retrieveLastLoggedInUser` (`0x14338`).
2. If it returns non-nil → restore & return it (normal path; commonInit's existing
   `setCurrentUser:` consumes the return value).
3. If nil → **fabricate**: build the account dict (§5.2) on the stack, call
   `finalizeLoginWithResponseDict:accountDict completion:nil` (direct `bl 0x105bc`, `x3=nil`),
   then return `[manager currentUser]` (`0x198400`).

**Why a cave and not a dylib:** no iOS SDK → can't compile a dylib; byte-patching a code cave into
the already-loaded `__TEXT` (mapped `r-x`) always survives re-signing.

**Slide-independence:** all CFString key addresses are computed at runtime with `adrp`+`add`
(page + immediate), and the cave **reuses existing CFString objects** already present in
`__TEXT,__cstring`. **Never hand-craft CFStrings in the cave** — that requires building the
isa/flags/length/payload by hand and is fragile across layouts.

### 5.2 The fabricated dictionary schemas

`finalizeLoginWithResponseDict:` expects a top-level dict with an `account` key (the account dict)
and reads `profiles` inside it. Both dicts are **nil-safe** (every field optional). Values:

**Account dict** (6 entries) — built via `+[NSDictionary dictionaryWithObjects:forKeys:count:]`:

| Key (CFString) | Value |
|----------------|-------|
| `id` | `@(31337)` (NSNumber long long) |
| `access_token` | `@"offline"` |
| `refresh_token` | `@"offline"` |
| `token_expires` | `@"offline"` |
| `owner_profile_id` | `@(42424)` |
| `profiles` | `[ profileDict ]` (NSArray, 1 element) |

**Profile dict** (5 entries):

| Key (CFString) | Value |
|----------------|-------|
| `id` | `@(42424)` |
| `account` | `@(31337)` |
| `is_owner_profile` | `@(YES)` (NSNumber bool) |
| `first_name` | `@"hum"` |
| `last_name` | `@"colgateconnect"` |

> Fake/expired `token_expires` and the literal `@"offline"` tokens are fine: the app is designed
> for offline use (sync fails gracefully; guided brushing runs on-device).

### 5.3 Address table (KLWebServices, file offset == vaddr)

**CFString objects (struct addresses) to reuse:**

| Name | Offset | | Name | Offset |
|------|-------:|---|------|-------:|
| `@"offline"` | `0x22e478` | | `@"id"` | `0x22d178` |
| `@"hum"` | `0x2306d8` | | `@"access_token"` | `0x22d278` |
| `@"colgateconnect"` | `0x230658` | | `@"refresh_token"` | `0x22d2d8` |
| `@"is_owner_profile"` | `0x22f818` | | `@"token_expires"` | `0x22d378` |
| `@"first_name"` | `0x22f478` | | `@"owner_profile_id"` | `0x22d1b8` |
| `@"last_name"` | `0x22f498` | | `@"profiles"` | `0x22d558` |
| | | | `@"account"` | `0x22d5d8` |

**Class fixup slots** (load via `adrp x0, 0x252000` then `ldr x0,[x0,#off]`):

| Class | Slot |
|-------|-----:|
| `NSNumber` | `[x0, #0x7c0]` |
| `NSDictionary` | `[x0, #0x770]` |
| `NSArray` | `[x0, #0x710]` |

**objc_msgSend stubs** (`bl` directly):

| Stub | Offset |
|------|-------:|
| `numberWithLongLong:` | `0x19b060` |
| `numberWithBool:` | `0x19afe0` |
| `dictionaryWithObjects:forKeys:count:` | `0x198c40` |
| `arrayWithObjects:count:` | `0x197680` |
| `currentUser` | `0x198400` |
| `setKey:` | `0x19e1c0` |

**Bodies / targets:**

| Symbol | Offset |
|--------|-------:|
| `retrieveLastLoggedInUser` | `0x14338` |
| `finalizeLoginWithResponseDict:completion:` | `0x105bc` |
| retrieve stub originally called at `0x13a88` | `0x19c5e0` |
| resume point after completion call (SITE_C3) | `0x10774` |

### 5.4 The four Phase 2 byte patches

| Site | Offset | Original | Patched | Why |
|------|-------:|----------|---------|-----|
| A | `0x13a88` | `0x940622d6` (`bl 0x19c5e0` retrieve stub) | `0x97ffb8ca` (`bl 0x1db0`) | redirect commonInit's retrieve to `cave_main` |
| B | `0x107bc` | `0xaa1903e0` (`mov x0,x25`) | `0x97ffc5e8` (`bl 0x1f5c`) | hook the account-creation path to set the Realm PK |
| C1 | `0x10764` | `0xf9400b08` (`ldr x8,[x24,#0x10]`) | `0xb4000098` (`cbz x24, 0x10774`) | skip completion load if block is nil |
| C2 | `0x10768` | `0xaa1803e0` (`mov x0,x24`) | `0x17ffc605` (`b 0x1f7c`) | route completion through nil-safe cave |

- **Site B / `cave_setkey`:** at `0x107bc` the creation path does `mov x0,x25` (x25=manager) on the
  way to storing the account. We replace it with `bl cave_setkey`, which does
  `[x21 setKey:@"offline"]` (x21=account), then **restores the skipped `mov x0,x25`** and returns —
  so the original flow continues seamlessly. This gives `KLAccount.key` a non-nil string PK.
- **Sites C1/C2:** the cave calls `finalizeLogin` with a **nil completion**. The existing-path
  completion call (`ldr x8,[x24,#0x10]; mov x0,x24; … blr x8`) would crash on a nil block. C1 makes
  it skip when `x24` (the block) is nil; C2 routes the non-nil case through `cave_callcompletion`
  (`@0x1f7c`), which loads the invoke ptr, sets up `x0=block, x1=account`, `blr x8`, then `b 0x10774`
  to resume.

### 5.5 Cave machine code (488 bytes @ `0x1db0`) — primary repro artifact

Write these exact bytes at file offset `0x1db0` (they are the assembled `cave_main` + `cave_setkey`
+ `cave_callcompletion`, contiguous, ending at `0x1f98`). **Precondition: verify `0x1db0..0x4000`
is all zeros first** (it is in pristine 2.20.0).

```
fd7bbea9f65701a9fd030091f60300aa5e490094800000b4f65741a9fd7bc2a8
c0035fd6ff8303d1801200b000e043f902b794d29f640694e00300f9801200b0
00e043f9224d8fd29a640694e00700f9801200b000e043f9220080d275640694
e00b00f9601100f000601b91e00f00f9601100f000601991e01300f960110090
00e00591e01b00f96011009000601791e01f00f9601100d000602091e02300f9
601100d000e01191e02700f9601100d000601291e02b00f9801200b000b843f9
e2030091e3c30091a4008052715b0694e03300f9e03340f9e03700f9801200b0
008843f9e2a3019123008052f9550694e03b00f9e00740f9e03f00f9601100b0
00e01191e04300f9e04700f9e04b00f9e00340f9e04f00f9e03b40f9e05300f9
6011009000e00591e05700f96011009000e00991e05b00f96011009000600b91
e05f00f96011009000e00d91e06300f96011009000e00691e06700f960110090
00601591e06b00f9801200b000b843f9e2e30191e3a30291c4008052455b0694
e06f00f9e00316aae26f40f9030080d29f390094e00316aa2e590694ff830391
f65741a9fd7bc2a8c0035fd6fd7bbfa9e00315aa621100b042e0119195700694
e00319aafd7bc1a8c0035fd6fd7bbfa9080b40f9e00318aae10314aa00013fd6
fd7bc1a8f8390014
```

(Concatenate the lines — it's one 976-hex-char / 488-byte blob. Verified: every `bl`/`b`/`cbz`
inside resolves to the exact stubs/bodies in §5.3, and writing these bytes reproduces the shipped
`patch/build/KLWebServices.phase2b`.)

> **If you must regenerate** (different layout/version): use the assembly source + generator
> conventions in §11. The generator (`patch/gen_cave.py` in this repo) emits a `.s`, assembles with
> clang, extracts `__text`, and places the bytes. The assembled `.s` carries **pre-resolved relative
> branch operands** — see §11 for the operand conventions.

---

## 6. Phase 2b — break the logout loop (KLWebServices)

Two `ret` patches (details in §0B). This makes `clearCurrentUser` and
`logoutWithUnexpectedDisconnection:` no-ops, so:
- `currentUser` can never be cleared → the Rx gate (`currentAccount`) never sees nil → **the login
  screen never re-appears**.
- The persisted UserDefaults session id is never removed (`removeLastLoggedInUser` is only reached
  via `clearCurrentUser`).
- No logout notification is posted from the unexpected-disconnection path; the sync-in-progress
  retry block becomes harmless (it re-calls a no-op).

**Coverage proof (all callers, via msgSend stubs):**
- `clearCurrentUser` stub `0x197de0` ← `0x14694` (logoutWithCompletion:), `0x14784` (logoutWithUnexpectedDisconnection:)
- `logoutWithUnexpectedDisconnection:` stub `0x19ab60` ← `0xa6dc` (triggerLogout), `0x16d64` (defaultManager handler)
- `setCurrentUser:` stub `0x19d6e0` ← login flows only (`0xe580,0xe7ec,0x10730,0x10864,0x13aa0`) + `0x14830` (clearCurrentUser, now no-op). **No nil-argument caller remains.**
- The main binary never references `setCurrentUser:`/`clearCurrentUser` selectors at all; it logs
  out only via the KLAccountManager logout methods above.

> **Why not also no-op `logoutWithCompletion:`?** It reduces to `clearCurrentUser` (no-op) + the
> caller's completion. Leaving it intact keeps a "manual logout" affordance functional; if the user
> ever logs out manually, the next launch's `cave_main` re-fabricates the account. Not needed for
> the fix, so it's intentionally left alone.

---

## 7. Verification checklist (run before packaging)

1. **Cave region zero-check:** `KLWebServices[0x1db0:0x4000]` is all `0x00` in the pristine binary.
2. **Original-word check:** each patch site's current word matches the "Original" column (§0).
   If a site already reads the patched word, the patch is idempotent — skip.
3. **Byte-diff:** after patching, the diff vs the pre-patch backup is **exactly** the intended
   bytes (Phase 1: 8+8+8+4 = 28 bytes in KLFoundation; Phase 2: 4×4 = 16 bytes in KLWebServices;
   Phase 2b: 2×4 = 8 bytes). Anything else = mistake.
4. **Disassembly check (r2):**
   - `pd 1 @ 0x1481c` and `pd 1 @ 0x146cc` → `ret`.
   - `pd` at the cave (`0x1db0`, 122 instrs) → all `bl`/`b`/`cbz` resolve to §5.3 targets.
   - KLFoundation `0x24668/0x23f4c/0x24848` → `mov w0,#0; ret`; `0x21e00` → `ret`.
5. **IPA integrity:** `sha256` of each patched binary **inside the zip** matches the on-disk patched
   binary; file count matches the original (1129 files for 2.20.0).
6. **Phase hooks present:** `0x13a88 → 0x1db0`, `0x107bc → 0x1f5c`.

Reference helper scripts in this repo: `patch/apply_phase2b.py` (idempotent, verifies + backs up +
byte-diffs), `patch/gen_cave.py` (cave generator).

---

## 8. Packaging

```bash
cd <dir-containing-Payload>          # the decrypted payload root
zip -r -X -q ColgateConnect-2.20.0-offline.ipa Payload
```
- `-X` excludes extra file attributes; keep the `Payload/` dir at the zip root (no wrapping folder).
- Expect ~181.5 MB, 1129 files for 2.20.0.
- Hand the IPA to the **user** to re-sign (their tool re-signs nested frameworks) and install.
  Modified binaries invalidate the original code signature — that's expected and fine.

---

## 9. Device testing procedure (user-side, iterate)

1. Re-sign + install the IPA (fresh install is cleanest; replaces any prior build).
2. **Launch #1:** may crash once (see §10), but the Realm transaction commits *before* the crash —
   the account persists. **Launch #2:** should land on the **main UI with no login screen**.
3. **Deprecation popup** (if shown): dismiss it (tap close / "don't show again" if offered). The app
   stays usable; the popup does not log you out.
4. **BLE pairing:** pair the toothbrush (first-time setup needs a profile — the fabricated owner
   profile provides it).
5. **Offline proof:** enable **airplane mode**, relaunch → app should still open to the main UI.
6. If the login screen ever reappears, capture: which action preceded it, and any crash log
   (Settings → Privacy & Security → Analytics Data).

---

## 10. Known remaining issues & Phase 2c suppression points

- **First-launch crash** (unexplained): account persists despite it; likely post-login async work.
  If it recurs and blocks, get a crash log from Settings → Privacy & Security → Analytics Data.
- **Deprecation popup** may reappear per launch (open-count logic). To suppress it (Phase 2c), patch
  the main binary:
  - Decision fn `Kolibree.DecommissioningPopupUIQueueJob` at **`0x100144e00`** (vaddr) — force the
    "don't show" path, **or**
  - Pre-set UserDefaults `DecommissioningPopupDismissedForever.v2` = true / zero
    `DecommissioningPopupAppOpenCount.v2`. (Note: these keys live in the **main** binary, so the
    KLWebServices cave can't easily write them without hand-crafting CFStrings — prefer patching the
    decision fn, or set the keys from a one-off on-device step.)
  - The popup is presented via `KLUI.KLAlertPresenter` (dismissible alert) — it is **not** a blocker.
- **Magic-link login** remains structurally broken on sideload (applinks `hum.colgate.com` /
  `humcolgate.page.link` never route back because re-sign team ≠ `DS8KQU2F5K`). Irrelevant — the
  mock replaces login entirely.
- **Backend shutdown:** once `prd.ch-backend.colpal.cloud` is gone, all network calls fail closed;
  the app runs on-device (guided brushing, BLE). This is the intended end state.

---

## 11. Re-deriving for a different app version

The offsets above are **2.20.0-specific**. For another version, re-derive as follows:

1. **Locate the frameworks:** `Payload/Colgate.app/Frameworks/*.framework/<name>`.
2. **Address mapping:** parse each Mach-O's `__TEXT` segment — if `vmaddr==0 && fileoff==0`, then
   addresses == file offsets (the common case for these dylibs). For the main binary, `vaddr =
   fileoff + __TEXT.vmaddr` (usually `0x100000000`).
3. **Find functions by symbol/string, not hardcoded offset:**
   - `nm -arch arm64` or r2 `is~` for ObjC methods (`-[KLAccountManager clearCurrentUser]`, etc.).
   - For Swift, search `__TEXT,__cstring`/`__objc_methname` for distinctive strings (e.g.
     `DecommissioningPopupDismissedForever.v2`, `com.kolibree.userdefaults.lastloggedinuserid`,
     the deprecation copy) and trace `adrp+add` xrefs.
   - Remember **chained fixups** hide `__DATA` pointers — trace from `__TEXT` code refs.
4. **Re-locate the CFStrings & stubs** the cave needs (same names; new offsets). The cave reuses
   *existing* CFStrings — find the same literals (`offline`, `id`, `access_token`, …) in the new
   binary; if any are missing, you must build them (avoid — prefer versions where they exist).
5. **Re-find the cave gap:** locate a zero-filled region inside the `r-x` `__TEXT` segment **before**
   the `__text` section start (2.20.0 used `0x1db0..0x4000`). Verify it's all zeros. If the gap is
   too small or occupied, you can place the cave anywhere in `__TEXT` that is zero and `r-x`.
6. **Regenerate the cave** with the generator (§11.2 conventions), then re-verify every branch target
   resolves to the newly-located stubs/bodies.
7. **Re-verify the logout chokepoint** still is `clearCurrentUser` (it's been stable across versions,
   but confirm the callers funnel through it).

### 11.1 Mach-O parsing gotchas
- `LC_SYMTAB`: the field after `symoff` is **`nsyms` (a COUNT, not bytes)**. Symbol table byte size
  = `nsyms * 16`. (Easy to get wrong — scanning only `nsyms/16` symbols misses most.)
- `LC_SEGMENT_64` (`0x19`): section headers start at `off+72`; each is 80 bytes:
  `sectname@0, segname@16, addr@32, size@40, offset@48(u32)`.
- `class_ro_t`: `name@+0x18, baseMethods@+0x20, baseProtocols@+0x28, ivars@+0x30,
  weakIvarLayout@+0x38, baseProperties@+0x40`.
- objc class: `isa@0, super@8, cache@0x10, vtable@0x18, data(ro)@0x20`.

### 11.2 Assembler conventions (clang integrated assembler — verified empirically)
- **Branch operands** (`bl`/`b`/`cbz`) = **target − PC in bytes** (NOT absolute). E.g. a `bl` at
  `0x1dc0` to `0x14338` is written `bl 0x12578`.
- **`adrp` operand** = **page delta** = `target_page − PC_page`. E.g. targeting `0x252000` from a
  `0x1000`-page PC is written `adrp x0, 0x251000`.
- `.zero N` padding places subsequent code at the final vaddr.
- Extract the assembled `__text` from the `.o` and place it at the cave offset.
- **ObjC ABI (arm64):** `x0=self, x1=_cmd, x2+=first args`. Callee-saved `x19–x29` survive ObjC
  calls (so `x21`=account, `x25`=manager persist across the `cave_setkey` call).

---

## 12. Appendix — key offsets quick reference

### KLWebServices (`Frameworks/KLWebServices.framework/KLWebServices`)
```
0x105bc  -[KLAccountManager finalizeLoginWithResponseDict:completion:]
0x13a48  -[KLAccountManager commonInit]  (hook site 0x13a88)
0x13bf0  -[KLAccountManager setCurrentUser:]
0x13e74  -[KLAccountManager currentUser]
0x142b4  -[KLAccountManager saveLastLoggedInAccount:]
0x14338  -[KLAccountManager retrieveLastLoggedInUser]
0x143f4  -[KLAccountManager removeLastLoggedInUser]
0x145b8  -[KLAccountManager logoutWithCompletion:]
0x146cc  -[KLAccountManager logoutWithUnexpectedDisconnection:]   [P2b -> ret]
0x1481c  -[KLAccountManager clearCurrentUser]                     [P2b -> ret]
0x16d64  (defaultManager handler -> logoutWithUnexpectedDisconnection:)
0xa490   -[KL... handleTokenRefreshError:]
0xa5f8   -[KL... triggerLogout]
0x13b8c  -[... accessTokenManagerDidDetectUnexpectedLogout:]
0x1db0   cave_main            (Phase 2 cave, 488 bytes total .. 0x1f98)
0x1f5c   cave_setkey
0x1f7c   cave_callcompletion
0x19c5e0 retrieveLastLoggedInUser msgSend stub (original target at 0x13a88)
```
CFStrings: `offline@0x22e478` `hum@0x2306d8` `colgateconnect@0x230658` `id@0x22d178`
`access_token@0x22d278` `refresh_token@0x22d2d8` `token_expires@0x22d378`
`owner_profile_id@0x22d1b8` `profiles@0x22d558` `account@0x22d5d8`
`is_owner_profile@0x22f818` `first_name@0x22f478` `last_name@0x22f498`
Class slots (adrp 0x252000): `NSNumber@+0x7c0` `NSDictionary@+0x770` `NSArray@+0x710`
Stubs: `numberWithLongLong:@0x19b060` `numberWithBool:@0x19afe0`
`dictionaryWithObjects:forKeys:count:@0x198c40` `arrayWithObjects:count:@0x197680`
`currentUser@0x198400` `setKey:@0x19e1c0`
UserDefaults key string: `com.kolibree.userdefaults.lastloggedinuserid@0x22d778`
Realm: `KLAccount.key` prop-list `@0x24e690`; ivars `key@+0x30` `remoteObjectId@+0x60`;
`KLAccountManager.currentUserKey@+0x30`

### KLFoundation (`Frameworks/KLFoundation.framework/KLFoundation`)
```
0x24668  AppDecommissioning.isDecommissioned   [P1 -> mov w0,#0; ret]
0x23f4c  AppDecommissioning.isLatched          [P1 -> mov w0,#0; ret]
0x24848  AppDecommissioning.latch              [P1 -> mov w0,#0; ret]
0x21e00  AppDecommissionLocalDataWiper.wipe    [P1 -> ret]
0x4a240  "com.kolibree.decommissioning.latched"
```

### Main binary (`Colgate`) — reference only (not patched in Phases 1/2/2b)
```
vaddr = fileoff + 0x100000000
0x100144e00  DecommissioningPopupUIQueueJob decision fn   [Phase 2c target]
0x100088b18  SwiftUI notice view (str1 "no longer supported")
0x100145018  DecommissioningPopupUIQueueJob builds str2 ("...December 11, 2026...")
UserDefaults keys: "DecommissioningPopupDismissedForever.v2", "DecommissioningPopupAppOpenCount.v2"
```

---

## 13. Reference artifacts in this repo

| Path | What |
|------|------|
| `patch/gen_cave.py` | Phase 2 cave generator (builds the 488-byte cave + 4 patches, with verification) |
| `patch/apply_phase2b.py` | Phase 2b patcher (idempotent; verifies, backs up to `analysis/KLWebServices.phase2.bak`, byte-diffs) |
| `patch/build/cave.s` | assembled cave source (pre-resolved relative operands) |
| `patch/build/KLWebServices.phase2b` | the fully patched KLWebServices binary |
| `analysis/KLWebServices.full.asm` | full otool/r2 disassembly with ObjC labels |
| `ColgateConnect-2.20.0-phase2b.ipa` | the shipped, device-verified package |

**End state:** app opens straight to the main UI with a fabricated persistent account, never logs
out, and runs fully offline (airplane-mode safe) on a non-jailbroken iPhone.
