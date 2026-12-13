# Colgate Connect — Offline Revival

**Restore full functionality to your Colgate Pulse Series 2 smart toothbrush after Colgate killed the companion app — 100% offline, no jailbreak.**

![status](https://img.shields.io/badge/status-device--verified-brightgreen)
![offline](https://img.shields.io/badge/offline-100%25-blue)
![jailbreak](https://img.shields.io/badge/jailbreak-not%20required-lightgrey)
![app version](https://img.shields.io/badge/app%20version-2.20.0-orange)
![platform](https://img.shields.io/badge/platform-iOS%20arm64-black)

---

## Why this exists

On **December 11, 2026**, Colgate ended service for the **Colgate Connect** app and began shutting
down its backend (`prd.ch-backend.colpal.cloud`). The app forced a backend login, displayed a "no
longer supported" sunset notice, and actively logged users out — even though the toothbrush itself
works perfectly fine as hardware. The result: thousands of fully functional **Colgate Pulse Series 2**
toothbrushes turned toward e-waste, because guided brushing, coaching, and stats all lived behind a
login wall that can no longer be passed.

This project brings it all back:

- ✅ **No login needed** — a persistent local account is fabricated through the app's *own*
  login-finalization code, so the app state is exactly what a real login would produce
- ✅ **No more logout loop** — the dead backend can no longer kick you back to the login screen
- ✅ **Fully offline** — verified in airplane mode; nothing phone-side ever needs the backend
- ✅ **First-time BLE pairing works** — pair a brand-new, never-synced brush
- ✅ **No jailbreak** — pure binary byte-patching; survives any re-signing tool
- ✅ **Sunset/decommission screens disabled**
- ✅ **Toothbrush firmware untouched** — all changes are in the app binary only

This repo contains **no prebuilt binaries** — just the patch scripts, the full reverse-engineering
documentation, and everything needed to rebuild the modified app yourself from a decrypted IPA.

## Tested on

| | |
|---|---|
| Toothbrush | Colgate Pulse Series 2 |
| App | Colgate Connect **2.20.0** (decrypted, cryptid 0) |
| Phone | iPhone 13 Pro Max (A15) |
| iOS | 27.2.1 |
| Jailbreak | none |
| Status | **device-verified** (main UI persists across launches/reboots) |

Other devices/iOS versions should work (the patches are plain arm64 byte edits) but are untested —
test reports welcome, see [Contributing](#contributing).

## Get started

You need:

1. **A decrypted (FairPlay-stripped) Colgate Connect 2.20.0 IPA.** Decrypted copies are available
   on armconverter, or you can dump one from your own legitimately installed copy with your
   preferred tooling. (This repo does not distribute binaries.)
2. **Any Mac/Linux/Windows with Python 3** — `patch/apply_all.py` is pure Python, no Xcode,
   no radare2, no clang required.
3. **A sideloading tool** for your iPhone (Sideloadly, AltStore, SideStore, …).

Then one command does everything:

```bash
python3 patch/apply_all.py com.colgate.hum-2.20.0-Decrypted.ipa
# → com.colgate.hum-2.20.0-Decrypted-offline.ipa   (ready to re-sign)
```

The script:

- verifies every patch site against the pristine 2.20.0 instruction words **before** writing
  (a mismatch aborts — it refuses to guess),
- writes the 488-byte ARM64 code cave (embedded as verified machine code — no assembler needed),
- applies all Phase 1 / 2 / 2b patches and prints a byte-level report,
- re-packages the IPA with everything else copied through untouched.

Useful variants:

```bash
python3 patch/apply_all.py --check <ipa-or-dir>   # dry run: verify only, write nothing
python3 patch/apply_all.py <payload-dir>          # works on an extracted payload dir too
```

It is idempotent (already-applied patches are detected and skipped) and byte-compares its output
against the device-verified reference build.

### Install

1. Re-sign the output IPA with your sideloading tool of choice. It must re-sign nested
   frameworks — all mainstream tools do. With a free Apple ID, expect the standard 7-day re-sign
   cycle (AltStore/SideStore auto-re-sign on Wi-Fi).
2. Install on your iPhone and launch.
3. You should land **directly on the main screen — no login**.
4. If a *"Thank you for using Colgate Connect! … effective December 11, 2026"* notice appears,
   dismiss it. It's a cosmetic sunset popup — it does **not** log you out and doesn't block anything.
5. Pair your toothbrush over BLE (first-time setup works out of the box).
6. Optional proof: enable **airplane mode**, relaunch → the app still opens to the main screen. 🎉

### Prefer the manual route?

Every step is documented with exact offsets and machine code in
**[`OFFLINE_REVIVAL_GUIDE.md`](OFFLINE_REVIVAL_GUIDE.md)**, and the individual phase scripts
(`patch/gen_cave.py`, `patch/apply_phase2b.py`) are kept for reference. The guide is also written
so another coding agent can rebuild the whole thing from a decrypted IPA with no prior context —
point it at the guide and the payload.

## How it works

```
 app launch
    │
    ▼
 commonInit ──► [Phase 2 code cave] ── no saved user?
    │                                 │
    │                                 ▼
    │              fabricate login-response dict
    │                                 │
    │                                 ▼
    │              app's OWN finalizeLoginWithResponseDict:
    │              → persistent Realm account + profile
    │              → currentUser = fabricated account
    ▼
 Rx auth gate: currentUser ≠ nil ──► main UI (no login screen)
    │
    ▼
 token refresh fails (backend dead) ──► triggerLogout ──► logoutWithUnexpectedDisconnection:
    │
    ▼
 [Phase 2b] clearCurrentUser / logoutWithUnexpectedDisconnection: = no-op
    │
    ▼
 session survives ──► stays logged in, forever offline ✅
```

| Phase | Target | What it does |
|-------|--------|--------------|
| **1** | `KLFoundation` | Disables the app-decommission flow (`isDecommissioned`, `isLatched`, `latch`, `wipe` → no-ops) |
| **2** | `KLWebServices` | A **488-byte ARM64 code cave** in the app's own `__TEXT` fabricates a persistent local account by feeding a synthetic login dict to the app's genuine `finalizeLoginWithResponseDict:` — Realm account, profile, session, and `currentUser` all end up exactly as after a real login |
| **2b** | `KLWebServices` | Two `ret` patches make `clearCurrentUser` and `logoutWithUnexpectedDisconnection:` no-ops — every logout path (token-refresh failure, unexpected-logout detection, explicit logout) funnels through those, so the session can never be destroyed |

**Key techniques**

- **Code cave, not a dylib/tweak** — no jailbreak needed; the cave is raw arm64 machine code
  embedded by byte-patching, so it survives any re-signing flow.
- **Slide-independent** — the cave computes every string address at runtime (`adrp`+`add`) and
  *reuses the binary's own existing CFString objects* (never hand-crafted strings).
- **Uses the app's own code paths** — fabrication goes through the real login-finalization
  routine, so no Realm schema knowledge or hand-built persistence is required; the app's normal
  code creates and stores everything.
- **Verified, not hoped** — every patch is guarded by an expected-instruction check, the cave is
  byte-verified, and the packaged output is compared against the device-verified reference build.

Full technical deep-dive: **[`OFFLINE_REVIVAL_GUIDE.md`](OFFLINE_REVIVAL_GUIDE.md)** — complete
address tables, dict schemas, cave machine code, Mach-O parsing gotchas, and how to re-derive
everything for other app versions.

## Repository layout

```
.
├── README.md                    ← you are here
├── LICENSE                      ← MIT (covers scripts & docs, not the app binaries)
├── .gitignore                   ← keeps IPAs, payloads, and RE tools out of git
├── OFFLINE_REVIVAL_GUIDE.md     ← full technical reproduction manual (agent-ready)
├── patch/
│   ├── apply_all.py             ← one-shot patcher: decrypted IPA → offline IPA
│   ├── gen_cave.py              ← Phase 2 cave assembler (reference / manual route)
│   ├── apply_phase2b.py         ← Phase 2b patcher (reference / manual route)
│   └── build/                   ← generated artifacts (gitignored)
├── analysis/                    ← disassembly notes & helper scripts (large artifacts gitignored)
├── tools/                       ← radare2 etc. (gitignored; download yourself)
├── extracted/                   ← working payload tree (gitignored)
└── ipas/                        ← reference IPAs (gitignored)
```

## Known limitations & quirks

- **Sunset popup** — the hardcoded "…effective December 11, 2026…" notice may appear on launch.
  It's a dismissible alert, not a blocker, and it does not log you out. Suppression points for a
  future "Phase 2c" are documented in the guide (§10).
- **First launch may crash once** — the account is committed to Realm *before* the crash; just
  relaunch and you're in. (Crash log analysis welcome.)
- **Cloud features are gone for good** — sync, leaderboards, magic-link login, and account
  recovery need the dead backend. Everything on-device (BLE pairing, guided brushing, local
  stats) works. This is the intended end state.
- **Manual logout still "works"** — if you log out from settings, the next launch's cave
  re-fabricates the account automatically.
- **Version-specific** — all offsets are for **2.20.0**. Guide §11 explains how to re-derive
  them for other versions. `apply_all.py` will refuse to run on a binary that doesn't match.
- **Sideloading caveats** — free Apple ID = 7-day sign expiry; magic-link deep links can't route
  back to a re-signed app (irrelevant here — login is bypassed entirely).

## FAQ

**Will this keep working after Colgate's servers are fully gone?**
Yes — that's the design goal. The app never needs the backend once patched; token-refresh
failures are neutralized and all brushing features run on-device.

**Is this safe for the toothbrush?**
The patches touch only the app binary — the brush's firmware is never modified, and BLE pairing
uses the app's normal flow. Delete the sideloaded app and everything reverts.

**Why a "code cave" instead of a tweak or dylib?**
Because it needs no jailbreak and no iOS SDK: the logic is raw arm64 machine code embedded in
the app's own executable segment via byte patches, which any re-signing tool preserves.

**Can I get banned?**
The fabricated account exists only on your device (a local Realm DB). Sync attempts with the
fake `@"offline"` tokens fail harmlessly, and the backend is being shut down anyway.

**Does this work on Android?**
This project targets the iOS app (arm64). An Android build would need a separate effort.

## Contributing

- 🧪 **Test reports** — especially other iPhones/iOS versions, or other Colgate Pulse models.
  Open an issue with your device, iOS version, and what happened.
- 📦 **Other app versions** — guide §11 documents how to re-derive offsets; PRs porting the
  patches to 2.19.x/2.21.x are very welcome.
- 🔧 **Tooling** — `apply_all.py` verifies its own work (expected-word guards + byte-diff
  reporting); keep that discipline in any changes. CI-style verification is on the roadmap.
- 🐛 **Bugs** — include the crash log (Settings → Privacy & Security → Analytics Data) if the
  app crashes.

## Acknowledgments

- The app is built on **Kolibree's** `KL*` frameworks (KLFoundation / KLWebServices / KLCore) —
  the entire auth/session/decommission architecture was reverse-engineered statically from them
  with radare2 and raw Mach-O parsing.
- The **sideloading community** (Sideloadly, AltStore, SideStore) for making non-jailbreak
  installation possible.
- Everyone who refused to let a perfectly good toothbrush become e-waste. 🪥

## Disclaimer & license

This project is **not affiliated with, endorsed by, or associated with Colgate-Palmolive or
Kolibree** in any way. It exists for **right-to-repair, hardware preservation, and education**:
a discontinued companion app should not condemn working hardware to the drawer.

Licensed under the **MIT License** — see [LICENSE](LICENSE). That license covers the scripts,
tooling, and documentation in this repository; it grants no rights over the Colgate Connect app
or Kolibree's frameworks, which remain the property of their respective owners. No app binaries
are distributed here — you supply your own decrypted copy and rebuild it yourself. You are
responsible for complying with the laws and terms applicable where you live. Everything is
provided "as is", without warranty.

---

## AI assistance note

This project was built with AI assistance (**Qwen 4**) — reverse engineering, patch development,
scripting, and documentation. All patches, scripts, and claims were human-reviewed, and the final
result was verified on a physical device by the maintainer.