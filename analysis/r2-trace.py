#!py
import re

def run(c):
    return core.cmd(c)

print("### ANALYSIS START")
run("aa")
print("### ANALYSIS DONE")

targets = {
    "CheckEmailStatusReq": "_TtC8Kolibree28LogInCheckEmailStatusRequest",
    "MagicLinkSentVC": "_TtC8Kolibree27MagicLinkSentViewController",
    "MagicLinkSentVM": "_TtC8Kolibree22MagicLinkSentViewModel",
    "AppCoordinator": "_TtC8Kolibree14AppCoordinator",
    "MagicLinkCodeAuth": "_TtC8Kolibree26MagicLinkCodeAuthenticator",
    "DeeplinkAuthSvc": "_TtC8Kolibree27DeeplinkAuthenticateService",
    "LogInCoordinator": "_TtC8Kolibree15LogInCoordinator",
    "LogInEmailVM": "_TtC8Kolibree19LogInEmailViewModel",
}

found_descs = {}
for label, mangled in targets.items():
    out = run("izz~" + mangled)
    vas = re.findall(r"(0x[0-9a-f]+)", out.split(mangled)[0]) if mangled in out else []
    # izz line format: vaddr paddr ... name ; take first hex on the matching line
    line = [l for l in out.splitlines() if mangled in l]
    if not line:
        print("### %s: string NOT FOUND" % label)
        continue
    m = re.search(r"(0x[0-9a-f]+)", line[0])
    if not m:
        print("### %s: no vaddr parsed from: %s" % (label, line[0][:120]))
        continue
    svar = m.group(1)
    print("### %s: name-string @ %s" % (label, svar))
    # find pointers to the name string (type descriptors)
    p = run("/r8 " + svar)
    cand = [a for a in re.findall(r"0x[0-9a-f]+", p) if a != svar]
    # dedupe preserve order
    seen = set(); cands = []
    for a in cand:
        if a not in seen:
            seen.add(a); cands.append(a)
    print("### %s: ptr candidates: %s" % (label, cands[:8]))
    found_descs[label] = (svar, cands[:4])
    for d in cands[:4]:
        x = run("axt " + d)
        if x.strip():
            print("### %s desc %s xrefs:\n%s" % (label, d, x.strip()[:1200]))

print("### SUMMARY")
for label, (svar, cands) in found_descs.items():
    print("%s: str=%s descs=%s" % (label, svar, cands))