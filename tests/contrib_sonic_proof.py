#!/usr/bin/env python3
"""Script 3 -- the SONiC contrib proof set (phase2 §4.5-g, handover v9-rev3 §15.1, PO-10 to PO-14).

Owns (handover §6.7.2): the contrib proof set for SONiC -- the pair
contrib/topologies/sonic-proof/ (REQ-45G-1, -2, -5), the built-in pack
sonic-bgp-base (REQ-45G-3), the SONiC state profiles' documentation and the
pair's capture recipe (REQ-45G-4), the `bgp` unit's start limit (REQ-45G-50) and, from
§4.5-g WI-9 (SA-8), PO-14: the fixtures REQ-45G-33 and -34 correct.

`--lab-free` (every pull request): PO-10's file legs (the contrib validator by
path, both halves valid, one declared fault, the through tests and must-nots
declared, the `to_ip` form and the refusal of the `dst` form), PO-11 (the pack is
built in, its types lie in the pack type set and are declared implemented by the
sonic-vm provider, it expands ahead of the declared tests to the tests
contrib/packs/README.md lists, no `route_not_advertised_to` names a prefix a node
of the pair advertises, the catalogue lists it), PO-12's names (each documented
SONiC profile is built in and in the pair's recipe) and PO-14 (REQ-45G-33, -34;
45G-S7-R1, -R2): topologies/vm-three-nodes-two-hosts-fw-outcomes.yaml validates; the
addresses it declares on fw1, h1 and h2 and fw1's route next-hops agree with its
links, and no address it declares lies in the sonic-vm image's stock ranges; its
four h1-to-h2 must-nots are declared; each scenario probes fw1 to s1 across the link
its fault breaks, passing before the fault, failing while it holds and passing after
it is cleared; the control fixture's header carries T-12's statement and the resolve
gives its link the addresses T-12 names; interface_state_up.yaml's comment names the
FRR provider's default image. PO-18's file legs (§4.5-g WI-12 order (4); LD-3): both halves declare the
three tcp tests from s1 and the wait_for scenario; the closed port is on the path of the passing
one; the unheld address lies inside h2's link and no node of the pair declares it.

`--vm-live <lab>` (the §4.5-g VM step, on the passing half's live lab): PO-13,
the guest's `bgp` unit start limit, read through the VM runtime (LD-5).
`--vm-runs <passing lab dir> <failing lab dir> <scenario results.json>` (the same step,
after both halves ran): PO-10's verdict legs, PO-11's run leg, PO-12's capture leg and
PO-18's VM legs j to m (§4.5-g WI-12 order (4); LD-3; 45G-S11-R1): on the passing run,
tcp from the guest to an open port passes; a must-not to a closed port holds with the
class refused; a must-not to an unheld address holds with the class timed_out or
os_error. Leg m reads the third argument, the results.json of the scenario's own run,
made first on the same live lab and moved aside by the step: its wait_for tcp from the
guest is satisfied, and the two runs are apart. Each reads the evidence's "python3 tcp probe".

Coverage limits (PBE-P2-8, as PBE-P2-14 reads it): the file legs read the files as
committed; a sentence elsewhere that restates them is not read. PO-11's README leg
reads the bullet lines of contrib/packs/README.md's `## sonic-bgp-base` section only.
The VM legs read one run of each half; that a must-not fails for its declared
reason is read from the controlled difference (the same path observed pass in the
same run) and the observed value, not from packet evidence. PO-13 reads the unit's
configuration (StartLimitBurst, StartLimitIntervalUSec, DropInPaths, FragmentPath):
it runs no reload and reads no start count (DR-2). PO-14's legs read the three fixtures as
committed and the control fixture's resolve; they run no lab. That each must-not fails for
its declared reason (it passes with its fault removed), and that the control guest's
addresses after `up` are its stock ones, stand on §4.5-g's lab trial (handover §18
criterion 10), not on a leg. PO-18's VM legs read one passing run and its scenario's run: leg
l's class is one of two (D17, H-3), and that the probe's answer came through the lab is the
engine's egress check, read from the verdict. That nothing the scenario's run wrote is left where
the replay or --vm-runs read stands on the step's moves and on the lab trial (45G-S11-R1).

Exit 0 when every leg passes; 1 on any failure; 2 on usage.
"""
from __future__ import annotations

import copy
import ipaddress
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
    print("usage: contrib_sonic_proof.py --lab-free | --vm-live <lab> | --vm-runs <passing lab dir> <failing lab dir> <scenario results.json>")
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
# PO-18's VM legs (§4.5-g WI-12 order (4); LD-3, LD-8; H-3): tcp from the guest, on the passing half's run.
GUEST = {  # name: (dst, port, expect)
    "tcp_from_s1_pass": ("r1", 179, "pass"),
    "tcp_from_s1_closed_port": ("r1", 8082, "fail"),
    "tcp_from_s1_unheld": ("198.51.100.77", 179, "fail"),
}
GUEST_SCENARIO = "s1_reaches_r1_bgp_port"
GUEST_CMD = "python3 tcp probe"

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


# PO-14 (WI-9; REQ-45G-33, -34; rulings 45G-S7-R1 and -R2): the repaired fixtures.
FW_OUTCOMES = REPO / "topologies" / "vm-three-nodes-two-hosts-fw-outcomes.yaml"
CONTROL = REPO / "topologies" / "sonic-control-unprovisioned.yaml"
IFACE_UP = REPO / "topologies" / "interface_state_up.yaml"
# The sonic-vm image's stock ranges, as tests/sonic_lifecycle_proof.py names them.
STOCK = ("10.0.0.0/26", "10.1.0.0/24")
H1_H2_MUST_NOTS = ("h1_to_h2_ping", "h1_to_h2_ip_literal_ping", "h1_to_h2_to_ip_alias_ping", "h1_to_h2_tcp_443")
SEGMENT_PROBE = "fw1_to_s1_eth1_ping"
SEGMENT = (("fw1", "eth2"), ("s1", "eth1"))  # the link both scenarios break
T12 = ("The link carries no `ipv4`, so the resolve auto-addresses it (`10.0.0.0/31` on `s1`, `10.0.0.1/31` on "
       "`r1`), and provisioning applies `10.0.0.0/31` to `Ethernet0`. That is also the image's stock `Ethernet0` "
       "address, held in the image's own saved config, so the guest's addresses after `up` equal its stock ones.")


def comment_text(p):
    lines = [ln.strip().lstrip("#").strip() for ln in Path(p).read_text(encoding="utf-8").splitlines()
             if ln.strip().startswith("#")]
    return " ".join(" ".join(lines).split())


def segment_fault(f, up):
    """True if fault f takes the SEGMENT link, or one end of it, down (up=False) or up (up=True)."""
    if not isinstance(f, dict) or len(f) != 1:
        return False
    (k, v), = f.items()
    v = v or {}
    if k == ("link_up" if up else "link_down"):
        return {(v.get("a"), v.get("a_if")), (v.get("b"), v.get("b_if"))} == set(SEGMENT)
    if k == ("interface_up" if up else "interface_down"):
        return (v.get("node"), v.get("if")) in SEGMENT
    return False


def fixtures_po14():
    import ipaddress
    r = cli("validate", str(FW_OUTCOMES))
    check("PO-14 (REQ-45G-33) cassian validate topologies/vm-three-nodes-two-hosts-fw-outcomes.yaml exits 0",
          r.returncode == 0, (r.returncode, (r.stdout + r.stderr)[-300:]))
    t = load(FW_OUTCOMES) or {}
    nodes = {n.get("name"): n for n in t.get("nodes") or []}
    held, peer = {}, {}
    for ln in t.get("links") or []:
        eps, ips = list(ln.get("endpoints") or []), list(ln.get("ipv4") or [])
        for k, ep in enumerate(eps):
            if k < len(ips):
                held[tuple(ep.split(":", 1))] = ips[k]
        if len(eps) == 2 and len(ips) == 2:
            for k in (0, 1):
                peer[tuple(eps[k].split(":", 1))] = ips[1 - k].split("/")[0]
    fw = nodes.get("fw1") or {}
    bad = [("fw1", i, a, held.get(("fw1", i))) for i, a in sorted((fw.get("interfaces") or {}).items())
           if held.get(("fw1", i)) != a]
    for h in ("h1", "h2"):
        hn = nodes.get(h) or {}
        if held.get((h, "eth1")) != hn.get("ip"):
            bad.append((h, "ip", hn.get("ip"), held.get((h, "eth1"))))
        if (hn.get("gw") or "") != peer.get((h, "eth1")):
            bad.append((h, "gw", hn.get("gw"), peer.get((h, "eth1"))))
    hops = [str(rt).split(" via ")[-1].strip() for rt in fw.get("routes") or []]
    fw_peers = {a for (n, _i), a in peer.items() if n == "fw1"}
    bad += [("fw1", "route next-hop", x) for x in hops if x not in fw_peers]
    check("PO-14 (REQ-45G-33) every address the fixture declares on fw1, h1 and h2, and every fw1 route next-hop, "
          "agrees with its links", bool(held) and bool(hops) and not bad, bad)
    addrs = sorted({a.split("/")[0] for a in held.values()}
                   | {a.split("/")[0] for a in (fw.get("interfaces") or {}).values()} | set(hops)
                   | {str((nodes.get(h) or {}).get(k) or "").split("/")[0] for h in ("h1", "h2") for k in ("ip", "gw")})
    stock = [ipaddress.ip_network(s) for s in STOCK]
    in_stock = [a for a in addrs if a and any(ipaddress.ip_address(a) in s for s in stock)]
    check("PO-14 (REQ-45G-33; 45G-S7-R2) no address the fixture declares lies in the sonic-vm image's stock ranges "
          "10.0.0.0/26 and 10.1.0.0/24", bool(addrs) and not in_stock, in_stock)
    tests = {x.get("name"): x for x in t.get("tests") or []}
    mn = {n: (tests.get(n) or {}).get("src") == "h1" and (tests.get(n) or {}).get("expect") == "fail"
          for n in H1_H2_MUST_NOTS}
    check("PO-14 (REQ-45G-33; 45G-S7-R2) the four h1-to-h2 must-nots are declared, from h1, expect fail",
          all(mn.values()), mn)
    target = (held.get(SEGMENT[1]) or "").split("/")[0]
    pos = tests.get(SEGMENT_PROBE) or {}
    check("PO-14 (REQ-45G-33; BR-11) %s pings from fw1 to s1's address on the fw1:eth2-s1:eth1 link, expect pass"
          % SEGMENT_PROBE, bool(target) and pos.get("kind") == "ping" and pos.get("src") == "fw1"
          and pos.get("to_ip") == target and pos.get("expect") == "pass", (target, pos))
    scen = t.get("scenarios") or []
    check("PO-14 (REQ-45G-33) the fixture keeps its two scenarios", len(scen) == 2, [s.get("id") for s in scen])
    for s in scen:
        st = s.get("steps") or []
        w = [x.get("wait_for") or {} for x in st if "wait_for" in x]
        f = [x.get("fault") for x in st if "fault" in x]
        shape = ([list(x.keys())[0] for x in st] == ["run", "fault", "wait_for", "fault", "wait_for", "run"]
                 and st[0].get("run") == SEGMENT_PROBE and st[-1].get("run") == SEGMENT_PROBE
                 and segment_fault(f[0], False) and segment_fault(f[1], True)
                 and all(x.get("type") == "ping" and x.get("from") == "fw1" and str(x.get("to")) == target for x in w)
                 and [x.get("expect") for x in w] == ["fail", "pass"])
        check("PO-14 (REQ-45G-33; BR-11) scenario %s: fw1 to s1 across the link its fault breaks passes before the "
              "fault, is a must-not while it holds, and passes after it is cleared" % s.get("id"), shape, st)
    ctl = comment_text(CONTROL)
    check("PO-14 (REQ-45G-34; T-12) the control fixture's header carries T-12's measured statement and no longer "
          "says Cassian applies no address", T12 in ctl and "applies no address" not in ctl, ctl[-400:])
    try:
        rt = M.resolve_topology(load(CONTROL), CONTROL)
        got = [(list(ln.get("endpoints") or []), list(ln.get("ipv4") or [])) for ln in rt.get("links") or []]
    except SystemExit as e:
        got = ["SystemExit %s" % e.code]
    check("PO-14 (REQ-45G-34; T-12) the resolve gives the control's link 10.0.0.0/31 on s1 and 10.0.0.1/31 on r1",
          got == [(["s1:eth1", "r1:eth1"], ["10.0.0.0/31", "10.0.0.1/31"])], got)
    img = (M.nos_default_image("frr") or "").split("@")[0]
    isu = comment_text(IFACE_UP)
    check("PO-14 (REQ-45G-34; BL-P2-4.5c-232 place (2)) interface_state_up.yaml's comment names the FRR provider's "
          "default image (%s) and not frrouting/frr:latest" % img,
          bool(img) and img in isu and "frrouting/frr:latest" not in isu, isu[:400])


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
    guest_runs(pr, ARGS[i + 2] if len(ARGS) > i + 2 else None)


def guest_files():
    """PO-18's file legs (§4.5-g WI-12 order (4); LD-3; BR-11; H-3)."""
    p, f = load(PASSING), load(FAILING)
    for half, doc in (("passing", p), ("failing", f)):
        tests = {t.get("name"): t for t in doc.get("tests", [])}
        for name, (dst, port, expect) in GUEST.items():
            t = tests.get(name) or {}
            check("PO-18 (REQ-45G-42; LD-3) the %s half declares %s: tcp from s1 to %s:%s, listener false, expect %s"
                  % (half, name, dst, port, expect),
                  t.get("kind") == "tcp" and t.get("src") == "s1" and t.get("dst") == dst and t.get("port") == port
                  and t.get("listener") is False and t.get("expect") == expect, t)
        order = [t.get("name") for t in doc.get("tests", [])]
        check("PO-10 (REQ-45G-1) the %s half's declared test %s comes after the three tcp tests from s1, so a run that "
              "stops at its first failure has run them" % (half, FAULT_TEST),
              FAULT_TEST in order and all(n in order and order.index(n) < order.index(FAULT_TEST) for n in GUEST),
              order)
        sc = [s for s in doc.get("scenarios", []) or [] if s.get("id") == GUEST_SCENARIO]
        steps = (sc[0].get("steps") if sc else None) or []
        wf = (steps[0].get("wait_for") if len(steps) == 1 and isinstance(steps[0], dict) else None) or {}
        check("PO-18 m (REQ-45G-45) the %s half declares %s: one wait_for tcp from s1 to r1:179, expect pass"
              % (half, GUEST_SCENARIO),
              len(sc) == 1 and wf.get("type") == "tcp" and wf.get("from") == "s1" and wf.get("to") == "r1"
              and wf.get("port") == 179 and wf.get("expect") == "pass", sc)
    tests = {t.get("name"): t for t in p.get("tests", [])}
    ok_t, cl_t = tests.get("tcp_from_s1_pass") or {}, tests.get("tcp_from_s1_closed_port") or {}
    check("PO-18 k (BR-11) the closed-port must-not starts no listener, on the path tcp_from_s1_pass uses, with another "
          "port", cl_t.get("listener") is False and cl_t.get("src") == ok_t.get("src") and cl_t.get("dst") == ok_t.get("dst")
          and cl_t.get("port") != ok_t.get("port"), (cl_t, ok_t))
    links = p.get("links", []) or []
    held = {str(a).split("/")[0] for ln in links for a in (ln.get("ipv4") or [])}
    h2net = [ipaddress.ip_network(a, strict=False) for ln in links
             for e, a in zip(ln.get("endpoints") or [], ln.get("ipv4") or []) if str(e).startswith("h2:")]
    unheld = str((tests.get("tcp_from_s1_unheld") or {}).get("dst") or "")
    try:
        inside = bool(h2net) and ipaddress.ip_address(unheld) in h2net[0]
    except ValueError:
        inside = False
    check("PO-18 l (H-3; BR-11) tcp_from_s1_unheld's address lies inside h2's link and no node of the pair declares it",
          inside and unheld not in held, (unheld, [str(n) for n in h2net], sorted(held)))


def guest_runs(pr, scpath):
    """PO-18's VM legs j to m (§4.5-g WI-12 order (4); LD-3; H-3; D17; 45G-S11-R1): j to l on the passing half's
    declared run; m on the scenario's own run, made first on the same live lab and moved aside by the step."""
    pt = {t.get("name"): t for t in pr.get("tests", [])}
    jt, kt, lt = (pt.get(n) or {} for n in GUEST)

    def ev(t):
        return t.get("evidence") or {}

    def shown(t):
        return {x: t.get(x) for x in ("expected", "observed", "verdict", "evidence", "error")}

    check("PO-18 j (REQ-45G-42) tcp_from_s1_pass: a tcp test from the guest to an open port passes, by the guest probe",
          jt.get("observed") == "pass" and jt.get("verdict") == "pass" and ev(jt).get("cmd") == GUEST_CMD
          and ev(jt).get("probe_class") == "connected", shown(jt))
    check("PO-18 k (REQ-45G-47; BR-11) tcp_from_s1_closed_port: the must-not holds and its class is refused, while "
          "tcp_from_s1_pass on the same path passes",
          kt.get("expected") == "fail" and kt.get("observed") == "fail" and kt.get("verdict") == "pass"
          and ev(kt).get("cmd") == GUEST_CMD and ev(kt).get("probe_class") == "refused"
          and jt.get("observed") == "pass", shown(kt))
    check("PO-18 l (REQ-45G-47; H-3; D17) tcp_from_s1_unheld: the must-not holds and its class is timed_out or os_error",
          lt.get("expected") == "fail" and lt.get("observed") == "fail" and lt.get("verdict") == "pass"
          and ev(lt).get("cmd") == GUEST_CMD and ev(lt).get("probe_class") in ("timed_out", "os_error"), shown(lt))
    scp = Path(scpath) if scpath else None
    try:
        scr = json.loads(scp.read_text(encoding="utf-8")) if scp is not None and scp.is_file() else {}
    except ValueError:
        scr = {}
    sm, pm = scr.get("summary") or {}, pr.get("summary") or {}
    check("PO-18 m-apart (45G-S11-R1) the scenario's run and the declared run are apart: the scenario's results.json "
          "names %s and holds no test; the declared run's names no scenario and holds none" % GUEST_SCENARIO,
          bool(scr) and sm.get("scenario") == GUEST_SCENARIO and not scr.get("tests")
          and pm.get("scenario") == "" and not pr.get("scenarios"),
          (str(scp), sm.get("scenario"), len(scr.get("tests") or []), pm.get("scenario"), len(pr.get("scenarios") or [])))
    sc = [s for s in scr.get("scenarios", []) or [] if s.get("id") == GUEST_SCENARIO]
    steps = (sc[0].get("steps") if sc else None) or []
    st = steps[0] if len(steps) == 1 and isinstance(steps[0], dict) else {}
    check("PO-18 m (REQ-45G-45) %s: the scenario's wait_for tcp from the guest to r1:179 is satisfied, by the guest "
          "probe, on its own run" % GUEST_SCENARIO,
          len(sc) == 1 and sc[0].get("verdict") == "pass" and (scr.get("overall") or {}).get("exit_code") == 0
          and st.get("type") == "wait_for" and st.get("wait_type") == "tcp" and st.get("verdict") == "pass"
          and ((st.get("meta") or {}).get("evidence") or {}).get("cmd") == GUEST_CMD,
          ([s.get("verdict") for s in sc], {x: st.get(x) for x in ("type", "wait_type", "verdict", "error")},
           (st.get("meta") or {}).get("evidence")))


try:
    if MODE == "--lab-free":
        lab_free()
        guest_files()
        fixtures_po14()
    elif MODE == "--vm-live":
        vm_live()
    else:
        vm_runs()
except SystemExit as e:
    check("no leg ends the proof early (SystemExit %s)" % e.code, False)

print("script 3 %s: %d passed, %d failed" % (MODE, PASSES, len(FAILS)))
sys.exit(1 if FAILS else 0)
