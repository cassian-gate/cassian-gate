#!/usr/bin/env python3
"""Script 3 -- the SONiC contrib proof set (phase2 §4.5-g, handover v9-rev3 §15.1, PO-10 to PO-13).

Owns (handover §6.7.2): the contrib proof set for SONiC -- the pair
contrib/topologies/sonic-proof/ (REQ-45G-1, -2, -5), the built-in pack
sonic-bgp-base (REQ-45G-3), the SONiC state profiles' documentation and the
pair's capture recipe (REQ-45G-4), and the `bgp` unit's start limit (REQ-45G-50).

`--lab-free` (every pull request): PO-10's file legs (the contrib validator by
path, both halves valid, one declared fault, the through tests and must-nots
declared, the `to_ip` form and the refusal of the `dst` form), PO-11 (the pack is
built in, its types lie in the pack type set and are declared implemented by the
sonic-vm provider, it expands ahead of the declared tests to the tests
contrib/packs/README.md lists, no `route_not_advertised_to` names a prefix a node
of the pair advertises, the catalogue lists it) and PO-12's names (each documented
SONiC profile is built in and in the pair's recipe).

`--vm-live <lab>` (the §4.5-g VM step, on the passing half's live lab): PO-13,
the guest's `bgp` unit start limit, read through the VM runtime (LD-5).
`--vm-runs <passing lab dir> <failing lab dir>` (the same step, after both halves
ran): PO-10's verdict legs, PO-11's run leg and PO-12's capture leg.

Coverage limits (PBE-P2-8, as PBE-P2-14 reads it): the file legs read the files as
committed; a sentence elsewhere that restates them is not read. PO-11's README leg
reads the bullet lines of contrib/packs/README.md's `## sonic-bgp-base` section only.
The VM legs read one run of each half; that a must-not fails for its declared
reason is read from the controlled difference (the same path observed pass in the
same run) and the observed value, not from packet evidence. PO-13 reads the unit's
configuration (StartLimitBurst, StartLimitIntervalUSec, DropInPaths, FragmentPath):
it runs no reload and reads no start count (DR-2).

Exit 0 when every leg passes; 1 on any failure; 2 on usage.
"""
from __future__ import annotations

import copy
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
sys.path.insert(0, str(SRC))

ARGS = sys.argv[1:]
MODE = next((a for a in ARGS if a in ("--lab-free", "--vm-live", "--vm-runs")), None)
if MODE is None:
    print("usage: contrib_sonic_proof.py --lab-free | --vm-live <lab> | --vm-runs <passing lab dir> <failing lab dir>")
    sys.exit(2)

import yaml  # noqa: E402

import cassian_model as M  # noqa: E402
import cassian_nos_types as T  # noqa: E402

PAIR = REPO / "contrib" / "topologies" / "sonic-proof"
PASSING = PAIR / "passing" / "topology.yaml"
FAILING = PAIR / "failing" / "topology.yaml"
PACKS_README = REPO / "contrib" / "packs" / "README.md"
PROFILES_README = REPO / "contrib" / "state-profiles" / "README.md"
PACK = "sonic-bgp-base"
FAULT_TEST = "s1_learns_r1_network"
THROUGH = {  # name: (kind, expect)
    "ping_through_pass": ("ping", "pass"),
    "tcp_through_pass": ("tcp", "pass"),
    "tcp_through_closed_port": ("tcp", "fail"),
    "ping_through_unanswered": ("ping", "fail"),
}
MUST_NOTS = (("tcp_through_closed_port", "tcp_through_pass"), ("ping_through_unanswered", "ping_through_pass"))

FAILS: list = []
PASSES = 0


def check(name, cond, detail=""):
    global PASSES
    if cond:
        PASSES += 1
        print("PASS  " + name)
    else:
        FAILS.append(name)
        print("FAIL  " + name + (("  -- " + str(detail)[:400]) if detail != "" else ""))


def cli(*argv):
    return subprocess.run([sys.executable, "-B", str(SRC / "cassian.py"), *argv], cwd=str(REPO),
                          capture_output=True, text=True, timeout=300)


def load(p):
    return yaml.safe_load(Path(p).read_text(encoding="utf-8"))


def sonic_profiles():
    import cassian_nos_sonic as S
    return S.SONIC_STATE_PROFILES


def readme_pack_tests():
    text = PACKS_README.read_text(encoding="utf-8")
    m = re.search(r"^## %s\n(.*?)(?=^## |\Z)" % re.escape(PACK), text, flags=re.M | re.S)
    return re.findall(r"^- `([A-Za-z0-9_]+)`", m.group(1), flags=re.M) if m else []


def lab_free():
    r = cli("validate-contrib", "contrib/topologies/sonic-proof")
    check("PO-10 (REQ-45G-5) validate-contrib contrib/topologies/sonic-proof exits 0", r.returncode == 0,
          (r.returncode, r.stdout[-300:], r.stderr[-300:]))
    for half in (PASSING, FAILING):
        r = cli("validate", str(half.relative_to(REPO)))
        check("PO-10 (REQ-45G-1) cassian validate %s/topology.yaml exits 0" % half.parent.name, r.returncode == 0,
              (r.returncode, r.stderr[-300:]))
    p, f = load(PASSING), load(FAILING)
    pp, ff = copy.deepcopy(p), copy.deepcopy(f)
    pp.pop("name", None)
    ff.pop("name", None)
    r1p = [n for n in pp.get("nodes", []) if n.get("name") == "r1"]
    r1f = [n for n in ff.get("nodes", []) if n.get("name") == "r1"]
    fault = bool(r1p and r1f) and r1p[0].get("networks") == ["192.0.2.96/32"] and "networks" not in r1f[0]
    if r1p:
        r1p[0].pop("networks", None)
    check("PO-10 (REQ-45G-1) the halves differ only in the declared fault, r1's networks",
          fault and pp == ff and p.get("name") != f.get("name"), (fault, p.get("name"), f.get("name")))
    tests = {t.get("name"): t for t in p.get("tests", [])}
    for name, (kind, expect) in THROUGH.items():
        t = tests.get(name) or {}
        check("PO-10 (REQ-45G-2) the passing half declares %s: %s from h1, expect %s" % (name, kind, expect),
              t.get("kind") == kind and t.get("src") == "h1" and t.get("expect") == expect, t)
    closed, open_ = tests.get("tcp_through_closed_port") or {}, tests.get("tcp_through_pass") or {}
    check("PO-10 (BR-11) the closed-port must-not starts no listener, on the path tcp_through_pass uses",
          closed.get("listener") is False and closed.get("dst") == open_.get("dst") and closed.get("port") != open_.get("port"),
          (closed, open_))
    pings = [t for half in (p, f) for t in half.get("tests", []) if t.get("kind") == "ping"]
    check("PO-10 (R-11) every ping of the pair is written with to_ip and no dst",
          bool(pings) and all("to_ip" in t and "dst" not in t for t in pings), pings)
    with tempfile.TemporaryDirectory() as td:
        q = copy.deepcopy(p)
        for t in q.get("tests", []):
            if t.get("name") == "ping_through_pass":
                t.pop("to_ip", None)
                t["dst"] = "h2"
        qp = Path(td) / "topology.yaml"
        qp.write_text(yaml.safe_dump(q, sort_keys=False), encoding="utf-8")
        r = cli("validate", str(qp))
        check("PO-10 (R-11) validate refuses ping_through_pass written with dst: h2 (exit 2)", r.returncode == 2,
              (r.returncode, r.stderr[-300:]))

    pack = M.builtin_invariant_packs.get(PACK)
    check("PO-11 (REQ-45G-3; R-6) sonic-bgp-base is a built-in pack", isinstance(pack, dict) and pack.get("pack_id") == PACK)
    inv = list((pack or {}).get("invariants") or [])
    provider = M.NOS_PROVIDERS.get("sonic-vm")
    check("PO-11 (REQ-45G-3) the pack has invariants and the sonic-vm provider is registered", bool(inv) and provider is not None)
    for i in inv:
        ty = i.get("type")
        check("PO-11 (BR-20) %s: type %s lies in the pack type set" % (i.get("name"), ty),
              ty in M.supported_pack_invariant_types)
        d = T.capability_for(provider, ty) if provider is not None else None
        check("PO-11 (BR-20) %s: type %s is declared implemented by the sonic-vm provider" % (i.get("name"), ty),
              d is not None and d.state == T.CAP_IMPL, d)
    listed = readme_pack_tests()
    try:
        resolved = M.resolve_topology(load(PASSING), topo_path=PASSING)
        names = [t.get("name") for t in resolved.get("tests", [])]
    except SystemExit as e:
        names = ["resolve exited %s" % e.code]
    check("PO-11 (REQ-45G-3) the pack expands, ahead of the declared tests, to the tests contrib/packs/README.md lists",
          bool(listed) and listed == [i.get("name") for i in inv] and names[:len(listed)] == listed, (listed, names[:4]))
    advertised = {pfx for n in p.get("nodes", []) for pfx in (n.get("networks") or [])}
    nat = [i for i in inv if i.get("type") == "route_not_advertised_to"]
    check("PO-11 (REQ-45G-3) no route_not_advertised_to in the pack names a prefix a node of the pair advertises",
          bool(nat) and all(i.get("prefix") not in advertised for i in nat), (nat, sorted(advertised)))
    import cassian_catalogue as C
    check("PO-11 (REQ-45G-49) the catalogue lists sonic-bgp-base among its profiles",
          PACK in [x.get("id") for x in C._profiles()])

    prof = sonic_profiles()
    doc = PROFILES_README.read_text(encoding="utf-8")
    documented = re.findall(r"^## (sonic-[a-z-]+)$", doc, flags=re.M)
    check("PO-12 (REQ-45G-4) the SONiC profiles documented in contrib/state-profiles/README.md are the built-in ones",
          bool(documented) and sorted(documented) == sorted(prof), (documented, sorted(prof)))
    recipe = (PAIR / "README.md").read_text(encoding="utf-8")
    flags = re.findall(r"--state-profile (sonic-[a-z-]+)", recipe)
    check("PO-12 (REQ-45G-4; G-LD-2 (a)) the pair's recipe captures with each built-in SONiC profile",
          sorted(flags) == sorted(prof), flags)
    check("PO-12 (G-LD-2 (a)) contrib/state-profiles/README.md points to the pair's recipe",
          "contrib/topologies/sonic-proof/README.md" in doc)


def vm_live():
    i = ARGS.index("--vm-live") + 1
    lab = ARGS[i] if i < len(ARGS) else ""
    check("vm-live usage: --vm-live names a lab", bool(lab))
    if not lab:
        return
    from cassian_runtime_vm import VmRuntime
    p = VmRuntime().exec(lab, "s1", ["systemctl", "show", "bgp", "-p",
                                     "StartLimitBurst,StartLimitIntervalUSec,DropInPaths,FragmentPath"], timeout_s=120)
    kv = dict(line.split("=", 1) for line in (p.stdout or "").splitlines() if "=" in line)
    check("PO-13 (REQ-45G-50; LD-5) the guest's bgp unit allows 3 starts in 20 minutes, from "
          "/lib/systemd/system/bgp.service, with no drop-in",
          p.returncode == 0 and kv.get("StartLimitBurst") == "3" and kv.get("StartLimitIntervalUSec") == "20min"
          and kv.get("DropInPaths") == "" and kv.get("FragmentPath") == "/lib/systemd/system/bgp.service",
          (p.returncode, kv, (p.stderr or "")[-200:]))


def vm_runs():
    i = ARGS.index("--vm-runs") + 1
    dirs = [Path(a) for a in ARGS[i:i + 2]]
    ok = len(dirs) == 2 and all((d / "results.json").is_file() for d in dirs)
    check("vm-runs usage: two lab folders that hold results.json", ok, [str(d) for d in dirs])
    if not ok:
        return
    pr = json.loads((dirs[0] / "results.json").read_text(encoding="utf-8"))
    fr = json.loads((dirs[1] / "results.json").read_text(encoding="utf-8"))
    pt = {t.get("name"): t for t in pr.get("tests", [])}
    ft = {t.get("name"): t for t in fr.get("tests", [])}
    po = pr.get("overall") or {}
    check("PO-10 (REQ-45G-1) the passing half's run passes: exit 0, and every test's verdict is pass",
          po.get("verdict") == "pass" and po.get("exit_code") == 0 and bool(pt)
          and all(t.get("verdict") == "pass" for t in pt.values()),
          (po, {n: t.get("verdict") for n, t in pt.items()}))
    for must, ref in MUST_NOTS:
        m, r = pt.get(must) or {}, pt.get(ref) or {}
        check("PO-10 (REQ-45G-2; BR-11) %s is observed fail while %s, on the same path, is observed pass" % (must, ref),
              m.get("expected") == "fail" and m.get("observed") == "fail" and m.get("verdict") == "pass"
              and r.get("observed") == "pass" and r.get("verdict") == "pass",
              ({k: m.get(k) for k in ("expected", "observed", "verdict")}, {k: r.get(k) for k in ("observed", "verdict")}))
    inv = [x.get("name") for x in (M.builtin_invariant_packs.get(PACK) or {}).get("invariants", [])]
    check("PO-11 (REQ-45G-3) the pack's expanded tests ran on the pair and passed",
          bool(inv) and all((pt.get(n) or {}).get("verdict") == "pass" for n in inv),
          {n: (pt.get(n) or {}).get("verdict") for n in inv})
    failed = sorted(n for n, t in ft.items() if t.get("verdict") != "pass")
    check("PO-10 (REQ-45G-1) the failing half's run fails on its declared test only, exit 1",
          failed == [FAULT_TEST] and (fr.get("overall") or {}).get("exit_code") == 1,
          (failed, (fr.get("overall") or {}).get("exit_code")))
    sp = dirs[1] / "results.summary.txt"
    st = sp.read_text(encoding="utf-8") if sp.is_file() else ""
    check("PO-10 (REQ-45G-1, -24) the failing half's results.summary.txt names its declared test under failed_tests:",
          ('failed_tests: ["%s"]' % FAULT_TEST) in st, st[:300])
    prof = sonic_profiles()
    want = [(name, list(c)) for name, sp_ in prof.items() for c in sp_.commands]
    post = dirs[0] / "artifacts" / "state_capture" / "post" / "s1"
    got = []
    for n in range(1, len(want) + 1):
        mp, op = post / ("cmd-%03d.json" % n), post / ("cmd-%03d.out.txt" % n)
        rec = json.loads(mp.read_text(encoding="utf-8")) if mp.is_file() else {}
        res = rec.get("result") or {}
        got.append((rec.get("profile"), rec.get("argv"), op.is_file() and op.stat().st_size > 0, res.get("exit_code"),
                    res.get("status")))
    post_sc = (pr.get("state_capture") or {}).get("post") or {}
    check("PO-12 (REQ-45G-4) each command of each documented SONiC profile has evidence on s1 of the passing run",
          post_sc.get("ran") == len(want) and post_sc.get("ok") == len(want) and [(g[0], g[1]) for g in got] == want
          and all(g[2] and g[3] == 0 and g[4] == "ok" for g in got),
          (post_sc, got))


try:
    if MODE == "--lab-free":
        lab_free()
    elif MODE == "--vm-live":
        vm_live()
    else:
        vm_runs()
except SystemExit as e:
    check("no leg ends the proof early (SystemExit %s)" % e.code, False)

print("script 3 %s: %d passed, %d failed" % (MODE, PASSES, len(FAILS)))
sys.exit(1 if FAILS else 0)
