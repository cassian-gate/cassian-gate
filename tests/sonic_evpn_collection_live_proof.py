#!/usr/bin/env python3
"""§4.5-e addendum 01 LIVE proof: the four EVPN kinds on a SONiC vantage, on one LD-1 fabric.

Script name in the handover: LIVE (addendum 01 §6.7.2, §15.1). Doctrine surfaces: DC §8
routing invariants on a SONiC vantage; §13(c) (LOCKED scope Part 1 §I L791). Extension model:
one leg per EVPN kind and per live negative; a new kind appends legs.

Rulings: 45E-S25-R1 to -R3 (session-25 rulings note, cassian-gate-internal 371aea8), 45E-S25-R4
(rulings note 2, 23b6701) and 45E-S25-R5 (rulings note 3, f4a8c4e). One fixture, one boot, one
`up` (tests/fixtures/sonic-4_5e-add01/live-ld1.yaml; REQ-45E-100). Every leg reads the product's
own output -- `cassian test --name` or `--scenario`, a guest read through the product's runtime,
or the product's own evaluation lifted by `ast` -- never a line this file wrote itself (§15.1).

Lab-free legs (always run):
  F   REQ-45E-100's preflight (row 100): the fixture under tests/fixtures/, never topologies/
      or examples/; LD-1's form with the host on the FRR leaf only; the vantage of every live
      session check, the pack's included, second on its link to the checked peer (S2-13); a
      fabric ASN other than the guest's stock 65100 (BR-2) and 65200 (its stock T2 peers);
      data addresses outside SONIC_STOCK_PREFIXES; no ping test, so no probe path (ER-12).
      Row 90: the pack is unedited (its sha256) and names leaf1 (sonic-vm) and leaf2 (frr).
      The declared tests, their expectations and the replay scenario's steps; the fixture
      validates.
  NV  two-directional non-vacuity per predicate this file applies to the product's output:
      a synthetic complete observation satisfies it, and a mutation each way -- too much and
      too little -- is detected. 45E-S25-R3: cmd_test's five nested functions lift and bind.
      45E-S25-R5: the lifted evpn_neighbors_up, fed the guest's captured reads, takes a
      negotiated peer as up and names a not-negotiated one `<ip>:NoNeg`; with B28's block
      removed it takes the not-negotiated peer as up (REQ-45E-83 reverted: the live leg reds).

Live legs, the converged fabric (packet 14; 45E-S25-R1's first group), in this order:
  L1  rows 72, 89: the pack's leaf1_evpn_session_to_spine1_up on the SONiC leaf passes. FIRST:
      if it does not pass, every later leg is NOT ATTEMPTED.
      row 88 (P-15): that run's summary.precheck and timing.precheck record the SONiC leaf's
      session wait (leg sonic-vm, established) and the EVPN route poll over it (accepted).
  L2  rows 72 to 75, 78, 82, 90: each other declared test by name, its record and exit code:
      the pack's leaf2 test on the FRR leaf (a negotiated session's verdict unchanged, row
      82); each kind on the SONiC leaf in both expectations; the absent kind on a MAC no host
      has passes, exit 0, through the text leg (row 78).
  L3  row 60: on the guest, `show vxlan tunnel` maps VNI <vni> to Vlan<id> under `cassvtep`
      from the node's router_id, and `ip -d -o link show type vxlan` lists `cassvtep-<id>`
      with `vxlan id <vni>`; the FRR leaf holds the SONiC leaf's type-3 route.
  L4  row 99 (SA2-P9): the EVPN block of the guest's `show running-config bgpd`, normalised
      (each line stripped, blank lines dropped, `address-family l2vpn evpn` through
      `exit-address-family` inside `router bgp <asn>`), holds the fragment's lines; its
      sha256 is printed as BLOCK-SHA256. Closure compares it across the two green CI runs.
  L5  45E-S25-R2: RECORDS-SHA256, the sha256 of the sorted (name, kind, expected, observed,
      verdict) of the records L1 and L2 collected. Closure compares it across the two runs.
  L6  45E-S25-R4: the scenario converged_replay, through `cassian test --scenario`, passes;
      its results.json and topology.resolved.yaml are copied to labs/_evpn_live_replay_src/
      for the CI step after this one, which replays them with --gate --verify-results.

Live legs, the broken states (packet 15; 45E-S25-R1's second group), in this order, each made
by the proof's own `vtysh` or `ip` through the product's runtime, with no restart of `bgp` and
no second `up`. Leg (i) is the run through `cassian test`; leg (ii) is cmd_test's own
run_invariant_test, lifted by `ast` as SWEEP lifts it, with the product's runtime on the lab
(45E-S25-R3), which bypasses cmd_test's readiness gate and precheck (§15.1's stated limit).
  B1  P-12 (row 73): VNI 10200, which no VLAN declares, by name: expect pass fails with its
      observed state, exit 1; expect fail passes, exit 0.
  B2  P-11 (rows 72, 101): spine1 deactivates the SONiC leaf in the EVPN family. Leg (i): the
      run stops at the precheck: results.json written, the SONiC leaf's wait recorded failed,
      its stop naming the spine `<ip>:NoNeg` (U17). Leg (ii), once the session has left the
      reset's transient states: evpn_bgp_session_up fails with `state` `NoNeg`. Re-activated
      at spine1, then the passing session check before the next leg.
  B3  SA2-P12 (rows 82, 83, 101): the same for the FRR leaf. Leg (i): readiness fails naming
      the FRR leaf, results.json written. Leg (ii): the session check fails with `NoNeg`;
      wait_for_bgp with a short bound does not return (45E-S25-R3); the lifted
      evpn_neighbors_up does not take the spine as up and names `<ip>:NoNeg` (45E-S25-R5).
      Re-activated, then the passing session check.
  B4  P-13, P-14 (rows 74, 75, 78): host2's port on the FRR leaf taken out of its bridge, not
      restored; the four quadrants as the one-step scenarios withdrawn_*: the absent kind
      passes with exit 0 (row 78) and fails with expect fail; the present kind the reverse.
  B5  SA2-P6 (rows 79, 101), last, not restored: the EVPN lines removed on the SONiC guest
      inside the address family. Leg (i): readiness fails naming the FRR route reflector,
      results.json written. Leg (ii): evpn_mac_route_absent with expect pass is a collection
      failure quoting U8 -- while the MAC is absent, so without the second read-back it would
      pass (§19.1 S-2).

usage:
  sonic_evpn_collection_live_proof.py                    lab-free legs; live legs BLOCKED; exit 0 if green
  sonic_evpn_collection_live_proof.py live <topo> <lab>  lab-free legs, then the live legs on a lab already up

Coverage limits, stated in-file (PBE-P2-8):
  - One boot of one fixture: one SONiC leaf, FRR peers. A fabric in which two SONiC nodes are
    EVPN peers of each other is not proven (U9). Forwarding through the SONiC VTEP is not
    asserted (U10).
  - The guest reads of L3 and L4 are made once, after L2, on the converged fabric; they are
    not polled.
  - L4's normalisation is this file's; it keeps every character of each line but its leading
    and trailing white space.
  - `cassian test --name` runs readiness and the BGP precheck before the test; a run that
    stops there writes no record for the test, and the leg fails.
  - Leg (ii) does not pass through cmd_test's readiness gate or precheck (§15.1). Its RED
    conditions for P-11 and SA2-P6 (the handler reading `state` alone; the second read-back
    removed) rest on the values it asserts, which only those fixes produce, and on the
    lab-free proofs (EM, COLL, SWEEP); only REQ-45E-83's revert is shown here, on captures.
  - The re-activations are confirmed by the session check passing within 120 s; the reset's
    transient states are waited out within 90 s; the withdrawal within 60 s. Measured on
    ai-netsim (lab trials 3b and 4, 2026-12-03): 8 to 9 s, 1 to 3 s, and 1 s.

Exit 0 when every check passes (BLOCKED or NOT ATTEMPTED legs are listed); exit 1 otherwise.
"""
import ast
import contextlib
import hashlib
import io
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import yaml

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "src"))

import cassian_engine as E  # noqa: E402
import cassian_nos_sonic as S  # noqa: E402
import cassian_tests as CTm  # noqa: E402

FIXTURE = os.path.join(ROOT, "tests", "fixtures", "sonic-4_5e-add01", "live-ld1.yaml")
PACK = os.path.join(ROOT, "contrib", "packs", "datacenter-bgp-safety.yaml")
PACK_SHA256 = "05458275a1b98e3b57b620234a489408fc10b61879c0ab68c97f7021491b8873"  # REQ-45E-90, §15.2 row 90
STOCK_ASNS = (65100, 65200)  # BR-2 (the guest's DEVICE_METADATA bgp_asn); session-24 lab trial 3 (its T2 peers)
SCENARIO = "converged_replay"
REPLAY_DIR = os.path.join(ROOT, "labs", "_evpn_live_replay_src")
REPLAY_FILES = ("results.json", "topology.resolved.yaml")
FIRST = "leaf1_evpn_session_to_spine1_up"
# The converged fabric's outcome per declared test: (name, type, node, expected, observed). The verdict is pass
# exactly when expected equals observed; the exit code of `cassian test --name` is 0 then, and 1 otherwise.
CONVERGED = (
    (FIRST, "evpn_bgp_session_up", "leaf1", "pass", "pass"),
    ("leaf2_evpn_session_to_spine1_up", "evpn_bgp_session_up", "leaf2", "pass", "pass"),
    ("leaf1_evpn_session_expect_fail", "evpn_bgp_session_up", "leaf1", "fail", "pass"),
    ("leaf1_vni_10100_present", "evpn_vni_route_present", "leaf1", "pass", "pass"),
    ("leaf1_vni_10100_expect_fail", "evpn_vni_route_present", "leaf1", "fail", "pass"),
    ("leaf1_host2_mac_present", "evpn_mac_route_present", "leaf1", "pass", "pass"),
    ("leaf1_host2_mac_present_expect_fail", "evpn_mac_route_present", "leaf1", "fail", "pass"),
    ("leaf1_host2_mac_absent", "evpn_mac_route_absent", "leaf1", "pass", "fail"),
    ("leaf1_host2_mac_absent_expect_fail", "evpn_mac_route_absent", "leaf1", "fail", "fail"),
    ("leaf1_unknown_mac_absent", "evpn_mac_route_absent", "leaf1", "pass", "pass"),
)
ROW = {FIRST: "rows 72, 89", "leaf2_evpn_session_to_spine1_up": "rows 82, 90",
       "leaf1_evpn_session_expect_fail": "row 72", "leaf1_vni_10100_present": "row 73",
       "leaf1_vni_10100_expect_fail": "row 73", "leaf1_host2_mac_present": "row 74",
       "leaf1_host2_mac_present_expect_fail": "row 74", "leaf1_host2_mac_absent": "row 75",
       "leaf1_host2_mac_absent_expect_fail": "row 75", "leaf1_unknown_mac_absent": "rows 75, 78"}
# P-12 (row 73): a VNI no VLAN declares, run by name on the converged fabric: (name, type, node, expected, observed).
WITHHELD_VNI = 10200
WITHHELD = (
    ("leaf1_vni_10200_present", "evpn_vni_route_present", "leaf1", "pass", "fail"),
    ("leaf1_vni_10200_expect_fail", "evpn_vni_route_present", "leaf1", "fail", "fail"),
)
# P-13, P-14 (rows 74, 75, 78): host2's MAC withdrawn at the FRR leaf; one-step scenarios: (scenario, test, type,
# expected, observed). A scenario run skips the BGP precheck, whose MAC poll would stop a `--name` run here.
WITHDRAWN = (
    ("withdrawn_present", "leaf1_host2_mac_present", "evpn_mac_route_present", "pass", "fail"),
    ("withdrawn_present_expect_fail", "leaf1_host2_mac_present_expect_fail", "evpn_mac_route_present", "fail", "fail"),
    ("withdrawn_absent", "leaf1_host2_mac_absent", "evpn_mac_route_absent", "pass", "pass"),
    ("withdrawn_absent_expect_fail", "leaf1_host2_mac_absent_expect_fail", "evpn_mac_route_absent", "fail", "pass"),
)
U8 = ("the EVPN lines are not in the guest's running configuration (a restart of bgp removes them); "
      "run cassian up again")
TRANSIENT = ("Idle", "Connect", "Active", "OpenSent", "OpenConfirm", "")
REACTIVATE_BOUND_S, SETTLE_BOUND_S, WITHDRAW_BOUND_S = 120, 90, 60

checks, blocked = [], []


def check(label, ok, detail=""):
    checks.append((label if not detail else "%s (%s)" % (label, detail), bool(ok)))
    return bool(ok)


def sha(b):
    return hashlib.sha256(b).hexdigest()


# ---- F: the fixture (derived values only) ---------------------------------------------------
def _ep(e):
    return str(e).split(":")[0]


def declared(doc):
    nodes = {n.get("name"): n for n in (doc.get("nodes") or []) if isinstance(n, dict)}
    by = lambda pred: [n for n in nodes.values() if pred(n)]  # noqa: E731
    son = by(lambda n: n.get("type") == "sonic-vm")
    spine = by(lambda n: n.get("type") == "frr" and n.get("role") == "spine")
    fleaf = by(lambda n: n.get("type") == "frr" and n.get("role") == "leaf")
    hosts = by(lambda n: n.get("type") == "host")
    if not (len(son) == len(spine) == len(fleaf) == len(hosts) == 1):
        return None
    links = [l for l in (doc.get("links") or []) if isinstance(l, dict)]
    vlans = {int(k): int((v or {}).get("vni")) for k, v in (doc.get("vlans") or {}).items()}
    return {"nodes": nodes, "son": son[0], "spine": spine[0], "fleaf": fleaf[0], "host": hosts[0],
            "links": links, "vlans": vlans, "asn": int(((doc.get("fabric") or {}).get("evpn") or {}).get("asn")),
            "tests": [t for t in (doc.get("tests") or []) if isinstance(t, dict)],
            "scen": {x.get("id"): x for x in (doc.get("scenarios") or []) if isinstance(x, dict)}}


def link_between(links, a, b):
    hits = [l for l in links if sorted(_ep(e) for e in l.get("endpoints") or []) == sorted([a, b])]
    return hits[0] if len(hits) == 1 else None


def second_on_link(links, vantage, peer):
    """S2-13: the vantage is the second endpoint of its one link to the checked peer."""
    l = link_between(links, vantage, peer)
    return l is not None and [_ep(e) for e in l["endpoints"]] == [peer, vantage]


def peer_ip(links, node, peer):
    """The peer's address on its link to `node`."""
    l = link_between(links, node, peer)
    if l is None or len(l.get("ipv4") or []) != 2:
        return None
    return dict(zip((_ep(e) for e in l["endpoints"]), (str(ip).split("/")[0] for ip in l["ipv4"]))).get(peer)


STOCK_NETS = [ipaddress.ip_network(p) for p in sorted(S.SONIC_STOCK_PREFIXES) if p != "0.0.0.0/0"]


def stock_hit(addr):
    a = ipaddress.ip_address(str(addr).split("/")[0])
    return [str(n) for n in STOCK_NETS if a in n]


DOC = yaml.safe_load(open(FIXTURE, encoding="utf-8").read()) or {}
PACK_BYTES = open(PACK, "rb").read()
PACK_DOC = yaml.safe_load(PACK_BYTES.decode("utf-8")) or {}
D = declared(DOC)
_fx = os.path.realpath(FIXTURE)
check("F row 100: the fixture sits under tests/fixtures/, not under topologies/ or examples/",
      _fx.startswith(os.path.join(ROOT, "tests", "fixtures") + os.sep)
      and not any(_fx.startswith(os.path.join(ROOT, d) + os.sep) for d in ("topologies", "examples")), _fx)
check("F LD-1's form: one sonic-vm leaf, one FRR spine, one FRR leaf, one host", D is not None)
SESSION_TESTS = []
if D is not None:
    s, sp, fl, h = D["son"], D["spine"], D["fleaf"], D["host"]
    check("F the sonic-vm node is a leaf with runtime vm; the FRR spine is the route reflector",
          s.get("role") == "leaf" and s.get("runtime") == "vm" and sp.get("evpn_rr") is True)
    check("F row 100: the host is on the FRR leaf; no host is on the SONiC leaf",
          h.get("attach") == fl["name"] and not any(n.get("attach") == s["name"] for n in D["nodes"].values()))
    check("F row 100 (BR-2): the fabric ASN is neither the guest's stock 65100 nor 65200",
          D["asn"] not in STOCK_ASNS, "asn %s" % D["asn"])
    _addrs = [ip for l in D["links"] for ip in (l.get("ipv4") or [])]
    _addrs += [n.get(k) for n in D["nodes"].values() for k in ("router_id", "ip", "gw") if n.get(k)]
    _hits = {str(a): stock_hit(a) for a in _addrs if stock_hit(a)}
    check("F row 100 (HALT-2): no declared address falls in the guest's stock ranges (SONIC_STOCK_PREFIXES)",
          not _hits and len(_addrs) >= 8, "%d addresses; hits %s" % (len(_addrs), _hits))
    check("F row 100 (ER-12): no ping or tcp test, so no probe path needs a next hop",
          not any(t.get("kind") in ("ping", "tcp") for t in D["tests"]))
    SESSION_TESTS = [t for t in D["tests"] + list(PACK_DOC.get("tests") or []) if t.get("type") == "evpn_bgp_session_up"]
    check("F row 100 (S2-13): every live session check's vantage is the second endpoint of its link to the peer",
          len(SESSION_TESTS) == 3 and all(second_on_link(D["links"], t.get("node"), t.get("peer")) for t in SESSION_TESTS),
          "%s" % [(t.get("name"), t.get("node"), t.get("peer")) for t in SESSION_TESTS])
    check("F row 90: the pack is unedited (sha256 05458275...8873)", sha(PACK_BYTES) == PACK_SHA256, sha(PACK_BYTES))
    _pt = {t.get("node"): t for t in PACK_DOC.get("tests") or []}
    check("F row 90: the fixture names the pack, whose two session tests sit on the SONiC leaf and the FRR leaf "
          "toward the spine",
          DOC.get("packs") == ["datacenter-bgp-safety"] and sorted(_pt) == sorted([s["name"], fl["name"]])
          and all(t.get("peer") == sp["name"] and t.get("expect") == "pass" for t in _pt.values()))
    _decl = {t.get("name"): t for t in D["tests"] + list(PACK_DOC.get("tests") or [])}
    check("F the declared tests, the pack's included, are CONVERGED's and WITHHELD's names, types, nodes and "
          "expectations",
          sorted(_decl) == sorted(c[0] for c in CONVERGED + WITHHELD)
          and all(_decl[n].get("type") == ty and _decl[n].get("node") == nd and _decl[n].get("expect") == ex
                  for n, ty, nd, ex, _ob in CONVERGED + WITHHELD), "%s" % sorted(_decl))
    check("F P-12: the withheld VNI %d is read by both WITHHELD tests and declared by no VLAN" % WITHHELD_VNI,
          WITHHELD_VNI not in D["vlans"].values()
          and all(_decl.get(n, {}).get("vni") == WITHHELD_VNI for n, *_r in WITHHELD), "%s" % D["vlans"])
    check("F P-13, P-14: each withdrawn_* scenario is one step running its own MAC test",
          all([st.get("run") for st in (D["scen"].get(sid) or {}).get("steps") or []] == [n]
              and _decl.get(n, {}).get("type") == ty and _decl.get(n, {}).get("expect") == ex
              for sid, n, ty, ex, _ob in WITHDRAWN))
    _mac, _vni = str(h.get("mac")).lower(), D["vlans"].get(int(h.get("vlan")))
    check("F the MAC kinds read host2's MAC on its VNI, or a MAC no node declares",
          all(str(t.get("mac")).lower() in (_mac, "00:11:22:33:44:99") and t.get("vni") == _vni
              for t in D["tests"] if "mac" in t)
          and "00:11:22:33:44:99" not in [str(n.get("mac")).lower() for n in D["nodes"].values()])
    check("F the replay scenario runs, in CONVERGED's order, exactly the tests that pass on the converged fabric",
          [st.get("run") for st in (D["scen"].get(SCENARIO) or {}).get("steps") or []]
          == [n for n, _t, _n, ex, ob in CONVERGED if ex == ob])
_v = subprocess.run([sys.executable, os.path.join(ROOT, "src", "cassian.py"), "validate", FIXTURE], cwd=ROOT,
                    env=dict(os.environ, PYTHONPATH="src"), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
check("F the fixture validates (a sonic-vm EVPN leaf and the pack's types admitted, REQ-45E-49, -89)",
      _v.returncode == 0, "rc=%d" % _v.returncode)


# ---- predicates applied to the product's output (each has a two-directional NV below) ------
def _m(rec):
    return rec.get("meta") or {}


def quad_ok(rec, itype, node, expected, observed):
    verdict = "pass" if expected == observed else "fail"
    return (rec is not None and rec.get("kind") == "invariant" and _m(rec).get("type") == itype
            and rec.get("from") == node and rec.get("expected") == expected and rec.get("observed") == observed
            and rec.get("verdict") == verdict)


def precheck_ok(res, leaf):
    """Row 88: the wait and the poll in `summary.precheck` and `timing.precheck` (_PrecheckRecord, engine L3654ff;
    the SONiC leg reports no attempts, `attempts_reported` false)."""
    pc = (res.get("summary") or {}).get("precheck") or {}
    tp = (res.get("timing") or {}).get("precheck") or {}
    sw = [w for w in pc.get("session_wait") or [] if w.get("node") == leaf]
    tw = [w for w in tp.get("session_wait") or [] if w.get("node") == leaf]
    st, ts = pc.get("settle") or {}, tp.get("settle") or {}
    _int = lambda v: isinstance(v, int) and not isinstance(v, bool) and v >= 0  # noqa: E731
    return (pc.get("entered") is True and leaf in (pc.get("participants") or []) and len(sw) == 1
            and sw[0].get("leg") == "sonic-vm" and sw[0].get("outcome") == "established"
            and st.get("kind") == "evpn-route-poll" and leaf in (st.get("leaves") or [])
            and st.get("outcome") == "accepted" and pc.get("outcome") == "passed"
            and len(tw) == 1 and _int(tw[0].get("elapsed_ms")) and tw[0].get("attempts_reported") is False
            and _int(ts.get("elapsed_ms")) and _int(ts.get("attempts")) and _int(tp.get("duration_ms")))


def tunnel_ok(text, vni, vlan, src_ip):
    return any(S._CASSIAN_VTEP_NAME in ln.split() and src_ip in ln.split() and "map_%d_Vlan%d" % (vni, vlan) in ln
               and re.search(r"\b%d\s*->\s*Vlan%d\b" % (vni, vlan), ln) for ln in (text or "").splitlines())


def vxlan_dev_ok(text, vni, vlan):
    dev = re.escape("%s-%d" % (S._CASSIAN_VTEP_NAME, vlan))
    return any(re.search(r"^\d+:\s+%s[:@]" % dev, ln) and re.search(r"\bvxlan id %d\b" % vni, ln)
               for ln in (text or "").splitlines())


def type3_ok(text, vtep_ip):
    return ("[3]:[0]:[32]:[%s]" % vtep_ip) in (text or "")


def evpn_block(running, asn):
    """The normalised EVPN block of `router bgp <asn>`: each line stripped, blank lines dropped, from
    `address-family l2vpn evpn` through `exit-address-family`. None when there is none, or more than one."""
    blocks, cur, in_router = [], None, False
    for raw in (running or "").splitlines():
        if not raw.startswith(" "):
            in_router = raw.strip() == "router bgp %d" % asn
            cur = None
            continue
        ln = raw.strip()
        if not in_router or not ln:
            continue
        if ln == "address-family l2vpn evpn":
            cur = [ln]
            blocks.append(cur)
        elif cur is not None:
            cur.append(ln)
            if ln == "exit-address-family":
                cur = None
    return blocks[0] if len(blocks) == 1 and blocks[0][-1] == "exit-address-family" else None


def block_ok(lines, peer):
    return (lines is not None and lines[0] == "address-family l2vpn evpn" and lines[-1] == "exit-address-family"
            and ("neighbor %s activate" % peer) in lines and "advertise-all-vni" in lines)


def records_digest(recs):
    rows = sorted([str(r.get(k)) for k in ("name", "kind", "expected", "observed", "verdict")] for r in recs)
    return sha(json.dumps(rows, separators=(",", ":")).encode("utf-8"))


def find_record(res, name, scenario=None):
    """The one record a run wrote for `name`: `tests` for a declared-test run, `events` (scenario_test_run) for a
    scenario run."""
    if scenario:
        hits = [e for e in res.get("events") or [] if e.get("type") == "scenario_test_run"
                and e.get("scenario_id") == scenario and e.get("name") == name]
    else:
        hits = [t for t in res.get("tests") or [] if t.get("name") == name]
    return hits[0] if len(hits) == 1 else None


# ---- NV: two-directional non-vacuity per predicate (synthetic, device-independent) ---------
def nv(label, pred, complete, too_much, too_little):
    a, b, c = pred(complete), pred(too_much), pred(too_little)
    ok = check("NV %s: complete passes, too-much and too-little are detected" % label, a and not b and not c,
               "complete=%s too-much=%s too-little=%s" % (a, b, c))
    if ok:
        print("  MUTATION-FAIL: too-much (%s)" % label)
        print("  MUTATION-FAIL: too-little (%s)" % label)


def rec(**kw):
    base = {"name": "t", "kind": "invariant", "from": "leaf1", "to": "", "expected": "pass", "observed": "pass",
            "verdict": "pass", "meta": {"type": "evpn_vni_route_present"}}
    base.update(kw)
    return base


nv("quad_ok (expect pass, observed pass)", lambda x: quad_ok(x, "evpn_vni_route_present", "leaf1", "pass", "pass"),
   rec(), rec(**{"from": "leaf2"}), rec(observed="fail", verdict="fail"))
nv("quad_ok (expect fail, observed pass: verdict fail)",
   lambda x: quad_ok(x, "evpn_bgp_session_up", "leaf1", "fail", "pass"),
   rec(expected="fail", verdict="fail", meta={"type": "evpn_bgp_session_up"}),
   rec(expected="fail", verdict="pass", meta={"type": "evpn_bgp_session_up"}),
   rec(expected="fail", verdict="fail", meta={"type": "evpn_mac_route_present"}))
_PC = {"summary": {"precheck": {
    "entered": True, "participants": ["leaf1", "leaf2", "spine1"], "outcome": "passed",
    "session_wait": [{"node": "leaf1", "leg": "sonic-vm", "outcome": "established"},
                     {"node": "leaf2", "leg": "frr", "outcome": "established"}],
    "settle": {"kind": "evpn-route-poll", "leaves": ["leaf1", "leaf2"], "outcome": "accepted"}}},
    "timing": {"precheck": {
        "duration_ms": 41000,
        "session_wait": [{"node": "leaf1", "elapsed_ms": 30000, "attempts": None, "attempts_reported": False},
                         {"node": "leaf2", "elapsed_ms": 1000, "attempts": 2, "attempts_reported": True}],
        "settle": {"elapsed_ms": 9000, "attempts": 9, "final_consecutive": 3}}}}


def _pc(where="summary", **kw):
    d = json.loads(json.dumps(_PC))
    pc = d[where]["precheck"]
    for k, v in kw.items():
        pc[k] = v
    return d


nv("precheck_ok (summary.precheck)", lambda x: precheck_ok(x, "leaf1"), _PC,
   _pc(session_wait=_PC["summary"]["precheck"]["session_wait"] + [{"node": "leaf1", "leg": "frr", "outcome": "established"}]),
   _pc(settle={"kind": "evpn-route-poll", "leaves": ["leaf2"], "outcome": "accepted"}))
nv("precheck_ok (timing.precheck)", lambda x: precheck_ok(x, "leaf1"), _PC,
   _pc("timing", session_wait=_PC["timing"]["precheck"]["session_wait"]
       + [{"node": "leaf1", "elapsed_ms": 1, "attempts": None, "attempts_reported": False}]),
   _pc("timing", settle=None))
_TUN = ("vxlan tunnel name    source ip    destination ip    tunnel map name    tunnel map mapping(vni -> vlan)\n"
        "cassvtep             10.255.0.11                    map_10100_Vlan10   10100 -> Vlan10\n")
nv("tunnel_ok", lambda x: tunnel_ok(x, 10100, 10, "10.255.0.11"), _TUN,
   _TUN.replace("cassvtep    ", "vtep1       "), _TUN.replace("10100 -> Vlan10", "10200 -> Vlan20"))
_DEV = ("31: cassvtep-10@Loopback0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9100 master Bridge state UNKNOWN \\    "
        "link/ether 52:54:00:12:34:56 brd ff:ff:ff:ff:ff:ff promiscuity 1 \\    vxlan id 10100 local 10.255.0.11 "
        "dev Loopback0 srcport 0 0 dstport 4789 nolearning\n")
nv("vxlan_dev_ok", lambda x: vxlan_dev_ok(x, 10100, 10), _DEV, _DEV.replace("cassvtep-10", "vtep1-10"),
   _DEV.replace("vxlan id 10100", "vxlan id 10101"))
_T3 = " *>i [3]:[0]:[32]:[10.255.0.11]\n                    10.255.0.11              100      0 i\n"
nv("type3_ok", lambda x: type3_ok(x, "10.255.0.11"), _T3, _T3.replace("10.255.0.11", "10.255.0.12"), "")
_RUN = ("!\nrouter bgp 65300\n bgp router-id 10.255.0.11\n neighbor 172.16.0.0 remote-as 65300\n !\n"
        " address-family l2vpn evpn\n  neighbor 172.16.0.0 activate\n  advertise-all-vni\n exit-address-family\n"
        "exit\n!\n")
nv("evpn_block + block_ok", lambda x: block_ok(evpn_block(x, 65300), "172.16.0.0"), _RUN,
   _RUN + "router bgp 65300\n address-family l2vpn evpn\n  advertise-all-vni\n exit-address-family\nexit\n",
   _RUN.replace("  advertise-all-vni\n", ""))
nv("evpn_block reads only router bgp <asn>", lambda x: block_ok(evpn_block(x, 65300), "172.16.0.0"), _RUN,
   _RUN.replace("  advertise-all-vni\n", "") + _RUN.replace("65300", "65100"),
   _RUN.replace("router bgp 65300", "router bgp 65100"))
# Row 99 on the guest's own form: the two captures of `show running-config bgpd` this folder already holds
# (addendum 01's captures; the guest's stock router bgp 65100, its T2 neighbours and families included).
_CAPDIR = os.path.dirname(FIXTURE)
_CAP_BLOCK = open(os.path.join(_CAPDIR, "evpn_running_config_block.out"), encoding="utf-8").read()
_CAP_NONE = open(os.path.join(_CAPDIR, "evpn_running_config_no_block.out"), encoding="utf-8").read()
_CAP_LINES = ["address-family l2vpn evpn", "neighbor 198.51.100.60 activate", "advertise-all-vni", "exit-address-family"]
check("NV row 99 on the guest's captured form: evpn_block reads exactly the EVPN block of router bgp 65100 "
      "(evpn_running_config_block.out), and none where the guest has none (evpn_running_config_no_block.out)",
      evpn_block(_CAP_BLOCK, 65100) == _CAP_LINES and block_ok(evpn_block(_CAP_BLOCK, 65100), "198.51.100.60")
      and evpn_block(_CAP_NONE, 65100) is None and evpn_block(_CAP_BLOCK, 65300) is None,
      "%r" % (evpn_block(_CAP_BLOCK, 65100),))
_R = [rec(name="a"), rec(name="b", expected="fail", verdict="fail")]
nv("records_digest changes with any field of any record",
   lambda x: records_digest(x) == records_digest(_R), list(reversed(_R)),
   _R + [rec(name="c")], [_R[0], rec(name="b", expected="fail", verdict="pass")])
_EV = {"type": "scenario_test_run", "scenario_id": SCENARIO, "name": FIRST}
nv("find_record (scenario run)", lambda x: find_record(x, FIRST, SCENARIO) is not None,
   {"tests": [], "events": [_EV]}, {"tests": [], "events": [_EV, dict(_EV)]},
   {"tests": [dict(_EV, type=None)], "events": []})
nv("find_record (declared-test run)", lambda x: find_record(x, FIRST) is not None,
   {"tests": [rec(name=FIRST)], "events": []}, {"tests": [rec(name=FIRST), rec(name=FIRST)], "events": []},
   {"tests": [], "events": [dict(_EV)]})


# ---- 45E-S25-R3, -R5: the product's own evaluation, lifted by ast (as SWEEP lifts it) ------
def _children(path, outer):
    text = open(path, encoding="utf-8").read()
    lines = text.splitlines(keepends=True)
    fn = [n for n in ast.parse(text).body if isinstance(n, ast.FunctionDef) and n.name == outer][0]
    return {n.name: textwrap.dedent("".join(lines[n.lineno - 1:n.end_lineno])) for n in fn.body
            if isinstance(n, ast.FunctionDef)}


CT_CHILD = _children(os.path.join(ROOT, "src", "cassian_engine.py"), "cmd_test")
# run_invariant_test and the nested functions it reaches; they read five of cmd_test's locals: rt, lab, topo,
# _ip_j_capability_cache and results (measured by ast at 3bd4975).
CT_NEED = ("record_test", "_evpn_session_peer_ips", "_interface_state_capability_check",
           "_evaluate_invariant_attempt", "run_invariant_test")
WFB_CHILD = _children(os.path.join(ROOT, "src", "cassian_tests.py"), "wait_for_bgp")


def lift_run_invariant_test(topo, rt, lab):
    """45E-S25-R3: cmd_test's own run_invariant_test, compiled in the engine's namespace with its locals."""
    ns = dict(E.__dict__)
    ns.update(rt=rt, lab=lab, topo=topo, _ip_j_capability_cache={}, results={})
    for nm in [n for n in CT_CHILD if n in CT_NEED]:
        exec(compile(CT_CHILD[nm], "<cmd_test:%s>" % nm, "exec"), ns)
    return ns["run_invariant_test"]


def lift_evpn_neighbors_up(text=None):
    """45E-S25-R5: wait_for_bgp's own evpn_neighbors_up, wrapped with its closure variable: a function
    (rt, lab, node) -> (up, the detail it leaves for wait_for_bgp's timeout)."""
    body = WFB_CHILD["evpn_neighbors_up"] if text is None else text
    wrapped = ("def _lifted(rt, lab, node):\n    import json\n    last_evpn_details = ''\n"
               + textwrap.indent(body, "    ") + "\n    up = evpn_neighbors_up()\n    return up, last_evpn_details\n")
    ns = dict(CTm.__dict__)
    exec(compile(wrapped, "<wait_for_bgp:evpn_neighbors_up>", "exec"), ns)
    return ns["_lifted"]


def b28_reverted():
    """evpn_neighbors_up with B28's block removed (REQ-45E-83 reverted: `state` alone, as at 9663477)."""
    lines = WFB_CHILD["evpn_neighbors_up"].splitlines(keepends=True)
    s0 = [i for i, ln in enumerate(lines) if "Rule B28" in ln]
    s1 = [i for i, ln in enumerate(lines) if ln.strip() == "if bad:"]
    if len(s0) != 1 or len(s1) != 1 or not s0[0] < s1[0]:
        return None
    return "".join(lines[:s0[0]] + lines[s1[0]:])


class _CapRT:
    """The guest's captured reads (tests/fixtures/sonic-4_5e-add01/): the EVPN summary and the neighbour read."""

    def __init__(self, summary, neighbor):
        self.summary, self.neighbor = summary, neighbor

    def exec(self, lab, node, argv, *a, **k):
        out = self.summary if list(argv)[-1] == "show bgp l2vpn evpn summary json" else self.neighbor
        return subprocess.CompletedProcess(argv, 0, out, "")


try:
    _f = lift_run_invariant_test({}, None, "lab")
    _lift_ok = callable(_f) and all(n in CT_CHILD for n in CT_NEED)
except Exception:  # noqa: BLE001 -- a lift that does not bind fails the check below
    _lift_ok = False
check("NV 45E-S25-R3: cmd_test's run_invariant_test and the four nested functions it reaches lift by ast and bind",
      _lift_ok, "%s" % [n for n in CT_NEED if n in CT_CHILD])
_cap = lambda f: open(os.path.join(_CAPDIR, f), encoding="utf-8").read()  # noqa: E731
_NEG = _CapRT(_cap("evpn_summary_negotiated.out"), _cap("evpn_neighbor_negotiated.out"))
_NOT = _CapRT(_cap("evpn_summary_not_negotiated.out"), _cap("evpn_neighbor_not_negotiated.out"))
_enu = lift_evpn_neighbors_up()
_mut = b28_reverted()
_a, _b = _enu(_NEG, "lab", "leaf"), _enu(_NOT, "lab", "leaf")
_c = lift_evpn_neighbors_up(_mut)(_NOT, "lab", "leaf") if _mut else None
ok_r5 = check("NV 45E-S25-R5: the lifted evpn_neighbors_up takes the captured negotiated peer as up, names the "
              "not-negotiated one `198.51.100.60:NoNeg`, and with B28's block removed takes it as up",
              _a == (True, "") and _b == (False, "198.51.100.60:NoNeg") and _c == (True, ""),
              "negotiated=%r not=%r reverted=%r" % (_a, _b, _c))
if ok_r5:
    print("  MUTATION-FAIL: REQ-45E-83 reverted (B28's block removed) -> the not-negotiated peer is taken as up")


# ---- predicates of the broken states (each with a two-directional NV) ---------------------
def rec_state_ok(rec, itype, node, peer, state):
    """Leg (ii) of a session negative: expect pass, observed fail, the observed state's `state`."""
    st = (rec or {}).get("observed_state") or {}
    return (rec is not None and rec.get("kind") == "invariant" and _m(rec).get("type") == itype
            and rec.get("from") == node and rec.get("expected") == "pass" and rec.get("observed") == "fail"
            and rec.get("verdict") == "fail" and st.get("state") == state and st.get("peer") == peer)


def withheld_ok(rec, node, vni, expected):
    """P-12: observed fail on a VNI no VLAN declares; a failed verdict renders its observed state (row 73)."""
    st = (rec or {}).get("observed_state") or {}
    verdict = "pass" if expected == "fail" else "fail"
    return (quad_ok(rec, "evpn_vni_route_present", node, expected, "fail") and rec.get("verdict") == verdict
            and (_m(rec).get("vni") == vni) and (verdict == "pass" or (st.get("vni") == vni
                                                                       and st.get("source_node") == node)))


def precheck_stop_ok(res, out, node, peer_ip):
    """P-11 leg (i): readiness passed, the precheck stopped on the node's failed wait, naming `<peer ip>:NoNeg`."""
    s_ = res.get("summary") or {}
    pc = s_.get("precheck") or {}
    waits = [w for w in pc.get("session_wait") or [] if w.get("node") == node]
    return ((s_.get("readiness") or {}).get("outcome") == "ready" and pc.get("entered") is True
            and pc.get("outcome") == "failed" and pc.get("failure") in ("session-failed", "session-timeout")
            and len(waits) == 1 and waits[0].get("outcome") in ("failed", "timeout")
            and re.search(r"^node: %s$" % re.escape(node), out or "", re.M) is not None
            and ("%s:NoNeg" % peer_ip) in (out or ""))


def readiness_stop_ok(res, out, node):
    """SA2-P12 and SA2-P6 leg (i): readiness failed, the precheck not reached, the stop naming the node."""
    s_ = res.get("summary") or {}
    return ((s_.get("readiness") or {}).get("outcome") == "failed"
            and (s_.get("precheck") or {}).get("entered") is False
            and re.search(r"^ERROR: %s: " % re.escape(node), out or "", re.M) is not None)


def u8_ok(rec, itype, node):
    """SA2-P6 leg (ii): expect pass, a collection failure quoting U8, whatever the route read would say."""
    return (rec is not None and _m(rec).get("type") == itype and rec.get("from") == node
            and rec.get("expected") == "pass" and rec.get("verdict") == "fail"
            and ("%s collection failed on '%s': %s" % (itype, node, U8)) in str(rec.get("error") or ""))


_SR = rec(meta={"type": "evpn_bgp_session_up"}, observed="fail", verdict="fail",
          observed_state={"peer": "spine1", "state": "NoNeg"})
nv("rec_state_ok", lambda x: rec_state_ok(x, "evpn_bgp_session_up", "leaf1", "spine1", "NoNeg"), _SR,
   dict(_SR, observed_state={"peer": "spine1", "state": "Idle"}), dict(_SR, verdict="pass"))
_WR = rec(observed="fail", verdict="fail", meta={"type": "evpn_vni_route_present", "vni": 10200},
          observed_state={"vni": 10200, "source_node": "leaf1"})
nv("withheld_ok", lambda x: withheld_ok(x, "leaf1", 10200, "pass"), _WR,
   dict(_WR, meta={"type": "evpn_vni_route_present", "vni": 10100}), dict(_WR, observed_state=None))
_PR = {"summary": {"readiness": {"outcome": "ready"}, "precheck": {
    "entered": True, "outcome": "failed", "failure": "session-failed",
    "session_wait": [{"node": "spine1", "outcome": "established"}, {"node": "leaf1", "outcome": "failed"}]}}}
_PO = "ERROR: SONiC BGP did not converge\nnode: leaf1\ndetail: per-neighbour state at timeout: 172.16.0.0:NoNeg\n"
nv("precheck_stop_ok", lambda x: precheck_stop_ok(x[0], x[1], "leaf1", "172.16.0.0"), (_PR, _PO),
   (_PR, _PO.replace("node: leaf1", "node: leaf2")), (_PR, _PO.replace(":NoNeg", ":Idle")))
_RR = {"summary": {"readiness": {"outcome": "failed"}, "precheck": {"entered": False}}}
_RO = "ERROR: leaf2: FRR EVPN/BGP not ready within 90s\n"
nv("readiness_stop_ok", lambda x: readiness_stop_ok(x[0], x[1], "leaf2"), (_RR, _RO),
   ({"summary": {"readiness": {"outcome": "failed"}, "precheck": {"entered": True}}}, _RO),
   (_RR, _RO.replace("leaf2", "spine1")))
_UR = rec(meta={"type": "evpn_mac_route_absent"}, observed="fail", verdict="fail",
          error="evpn_mac_route_absent collection failed on 'leaf1': " + U8)
nv("u8_ok", lambda x: u8_ok(x, "evpn_mac_route_absent", "leaf1"), _UR,
   dict(_UR, error="evpn_mac_route_absent collection failed on 'leaf2': " + U8), dict(_UR, verdict="pass"))


# ---- live legs ---------------------------------------------------------------------------
def cassian(*args, timeout=1800):
    r = subprocess.run([sys.executable, os.path.join(ROOT, "src", "cassian.py")] + list(args), cwd=ROOT,
                       env=dict(os.environ, PYTHONPATH="src"), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       timeout=timeout)
    out = r.stdout.decode("utf-8", "replace") if isinstance(r.stdout, bytes) else (r.stdout or "")
    print("---- cassian %s -> rc=%d" % (" ".join(args), r.returncode))
    for ln in out.rstrip("\n").split("\n")[-25:]:
        print("     | " + ln)
    return r.returncode, out


def lab_dir(lab):
    return os.path.join(ROOT, "labs", "clab-%s" % lab)


def run_test(lab, name, scenario=None):
    path = os.path.join(lab_dir(lab), "results.json")
    if os.path.exists(path):
        os.remove(path)  # never read a previous run's record
    rc, _out = cassian("test", lab, "--scenario", scenario) if scenario else cassian("test", lab, "--name", name)
    try:
        res = json.load(open(path, encoding="utf-8"))
    except Exception:  # noqa: BLE001 -- a run that wrote nothing is judged by the caller
        res = {}
    r = find_record(res, name, scenario) if name else None
    print("     record: %s" % (json.dumps(r, sort_keys=True)[:600] if r else "(none)"))
    return rc, r, res


def _text(cp):
    o = cp.stdout
    return o.decode("utf-8", "replace") if isinstance(o, bytes) else (o or "")


def live(topo, lab):
    if os.path.realpath(topo) != os.path.realpath(FIXTURE) or lab != DOC.get("name") or D is None:
        check("LIVE argv names the live fixture and its lab", False, "%s %s" % (topo, lab))
        return
    son, fl, sp = D["son"]["name"], D["fleaf"]["name"], D["spine"]["name"]
    later = ["L2 rows 72 to 75, 78, 82, 90", "L3 row 60", "L4 row 99", "L5 45E-S25-R2", "L6 45E-S25-R4"] + list(BROKEN)
    collected = []

    n, ty, nd, ex, ob = CONVERGED[0]
    rc, r, res = run_test(lab, n)
    if not check("L1 %s (VM) FIRST: %s on %s passes (expect %s, observed %s)" % (ROW[n], n, nd, ex, ob),
                 rc == 0 and quad_ok(r, ty, nd, ex, ob), "rc=%d" % rc):
        for leg in later:
            blocked.append((leg, "NOT ATTEMPTED -- the SONiC leaf's EVPN session check did not pass on this boot"))
        return
    collected.append(r)
    check("L1 row 88 (P-15, VM): summary.precheck and timing.precheck record the SONiC leaf's session wait (sonic-vm, "
          "established) and the EVPN route poll over it (accepted)", precheck_ok(res, son),
          json.dumps({"summary": (res.get("summary") or {}).get("precheck"),
                      "timing": (res.get("timing") or {}).get("precheck")}, sort_keys=True)[:900])

    for n, ty, nd, ex, ob in CONVERGED[1:]:
        want_rc = 0 if ex == ob else 1
        rc, r, _res = run_test(lab, n)
        check("L2 %s (VM): %s on %s, expect %s, observed %s, verdict %s, exit %d" % (
            ROW[n], n, nd, ex, ob, "pass" if ex == ob else "fail", want_rc),
            rc == want_rc and quad_ok(r, ty, nd, ex, ob), "rc=%d" % rc)
        if r is not None:
            collected.append(r)

    import cassian_runtime_vm as RV  # the product's runtime seam, as the other (VM) proofs use it
    rt = RV.build_runtime(DOC)
    vlan, vni = sorted(D["vlans"].items())[0]
    vtep = str(D["son"].get("router_id"))
    tun = _text(rt.exec(lab, son, ["show", "vxlan", "tunnel"], check=False, capture_output=True))
    print("     show vxlan tunnel:\n" + "\n".join("       " + x for x in tun.splitlines()[:12]))
    check("L3 row 60 (VM): the guest maps VNI %d to Vlan%d under %s from %s" % (vni, vlan, S._CASSIAN_VTEP_NAME, vtep),
          tunnel_ok(tun, vni, vlan, vtep))
    dev = _text(rt.exec(lab, son, ["ip", "-d", "-o", "link", "show", "type", "vxlan"], check=False,
                        capture_output=True))
    print("     ip -d -o link show type vxlan:\n" + "\n".join("       " + x[:200] for x in dev.splitlines()[:6]))
    check("L3 row 60 (VM, S2-11): the guest's kernel VXLAN device for Vlan%d is %s-%d, vxlan id %d" % (
        vlan, S._CASSIAN_VTEP_NAME, vlan, vni), vxlan_dev_ok(dev, vni, vlan))
    t3 = _text(rt.exec(lab, fl, ["vtysh", "-c", "show bgp l2vpn evpn route type multicast"], check=False,
                       capture_output=True))
    check("L3 row 60 (VM): the FRR leaf %s holds the SONiC leaf's type-3 route [3]:[0]:[32]:[%s]" % (fl, vtep),
          type3_ok(t3, vtep), "%d bytes read" % len(t3))

    running = _text(rt.exec(lab, son, list(S._EVPN_RUNNING_CONFIG_ARGV), check=False, capture_output=True))
    blk = evpn_block(running, D["asn"])
    sp_ip = peer_ip(D["links"], son, sp)
    check("L4 row 99 (VM): the guest's EVPN block inside router bgp %d holds `neighbor %s activate` and "
          "`advertise-all-vni`" % (D["asn"], sp_ip), block_ok(blk, sp_ip), "%r" % (blk,))
    if blk is not None:
        print("BLOCK-SHA256 %s" % sha("\n".join(blk).encode("utf-8")))

    check("L5 45E-S25-R2: one record for each of the %d converged runs" % len(CONVERGED),
          len(collected) == len(CONVERGED), "%d collected" % len(collected))
    print("RECORDS-SHA256 %s" % records_digest(collected))

    rc, _r, res = run_test(lab, None, scenario=SCENARIO)
    steps = [st.get("run") for st in (D["scen"].get(SCENARIO) or {}).get("steps") or []]
    evs = {n: find_record(res, n, SCENARIO) for n in steps}
    check("L6 45E-S25-R4 (VM): the scenario %s passes, each of its %d tests with verdict pass" % (SCENARIO, len(steps)),
          rc == 0 and steps and all(e is not None and e.get("verdict") == "pass" for e in evs.values()),
          "rc=%d; %s" % (rc, {k: (v or {}).get("verdict") for k, v in evs.items()}))
    shutil.rmtree(REPLAY_DIR, ignore_errors=True)
    os.makedirs(REPLAY_DIR)
    copied = {}
    for f in REPLAY_FILES:
        src = os.path.join(lab_dir(lab), f)
        if os.path.isfile(src):
            shutil.copyfile(src, os.path.join(REPLAY_DIR, f))
            copied[f] = sha(open(src, "rb").read()) == sha(open(os.path.join(REPLAY_DIR, f), "rb").read())
    check("L6 45E-S25-R4: the scenario run's %s are saved in %s for the replay step" % (
        " and ".join(REPLAY_FILES), os.path.relpath(REPLAY_DIR, ROOT)),
        sorted(copied) == sorted(REPLAY_FILES) and all(copied.values()), "%s" % copied)
    broken(lab, son, fl, sp)


BROKEN = ("B1 P-12 row 73", "B2 P-11 rows 72, 101", "B3 SA2-P12 rows 82, 83, 101", "B4 P-13, P-14 rows 74, 75, 78",
          "B5 SA2-P6 rows 79, 101")


def run_stop(lab, *args):
    """Leg (i): one `cassian test` run; its exit code, its whole output and the results.json it wrote."""
    path = os.path.join(lab_dir(lab), "results.json")
    if os.path.exists(path):
        os.remove(path)  # never read a previous run's file
    rc, out = cassian("test", lab, *args)
    try:
        res = json.load(open(path, encoding="utf-8"))
    except Exception:  # noqa: BLE001 -- a run that wrote nothing fails the leg's `bool(res)`
        res = {}
    return rc, out, res


def broken(lab, son, fl, sp):
    """45E-S25-R1's broken states, in its order; leg (ii) by 45E-S25-R3 and -R5."""
    resolved = E.load_yaml(Path(lab_dir(lab), "topology.resolved.yaml"))
    rt = E.get_runtime(resolved)
    tests = {t.get("name"): t for t in resolved.get("tests") or [] if isinstance(t, dict)}
    asn, links = D["asn"], D["links"]

    def leg2(name):
        """cmd_test's own run_invariant_test on the live lab (45E-S25-R3); the record as record_test writes it
        (src -> from, dst -> to; engine L4614). Nothing is written to results.json."""
        t = tests.get(name)
        if t is None:
            print("     leg (ii) %s: not in the resolved topology" % name)
            return None
        cap, buf = {}, io.StringIO()
        try:
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                lift_run_invariant_test(resolved, rt, lab)(test_name=name, src=t.get("src"), t=dict(t),
                                                           record_fn=lambda **kw: cap.update(kw))
        except SystemExit as e:
            print("     leg (ii) %s: exit %s" % (name, e.code))
            return None
        if not cap:
            return None
        r = dict(cap)
        r["from"], r["to"] = r.pop("src", None), r.pop("dst", None)
        print("     leg (ii) %s: %s" % (name, json.dumps({k: r.get(k) for k in (
            "expected", "observed", "verdict", "error", "observed_state")}, sort_keys=True)[:600]))
        return r

    def settled(name):
        """Leg (ii) once the session has left the reset's transient states (bound SETTLE_BOUND_S)."""
        t0 = time.monotonic()
        while True:
            r = leg2(name)
            st = str(((r or {}).get("observed_state") or {}).get("state", ""))
            if st not in TRANSIENT or time.monotonic() - t0 > SETTLE_BOUND_S:
                print("     settled at state %r after %.0fs" % (st, time.monotonic() - t0))
                return r
            time.sleep(3)

    def X(node, argv):
        cp = rt.exec(lab, node, list(argv), check=False, capture_output=True)
        print("---- %s: %s -> rc=%d" % (node, " ".join(argv), cp.returncode))
        return cp.returncode, _text(cp)

    def af(neighbor, on):
        return ["vtysh", "-c", "configure terminal", "-c", "router bgp %d" % asn, "-c", "address-family l2vpn evpn",
                "-c", ("" if on else "no ") + "neighbor %s activate" % neighbor]

    def reactivated(name):
        t0 = time.monotonic()
        while time.monotonic() - t0 < REACTIVATE_BOUND_S:
            rc, r, _res = run_test(lab, name)
            if rc == 0 and r is not None and r.get("verdict") == "pass":
                return True, time.monotonic() - t0
        return False, time.monotonic() - t0

    def stop_after(leg):
        for later in BROKEN[BROKEN.index(leg) + 1:]:
            blocked.append((later, "NOT ATTEMPTED -- the state of %s was not restored" % leg))

    # B1 P-12: a VNI no VLAN declares, on the converged fabric.
    for n, ty, nd, ex, _ob in WITHHELD:
        want_rc = 0 if ex == "fail" else 1
        rc, r, _res = run_test(lab, n)
        check("B1 row 73 P-12 (VM): %s on %s, VNI %d declared by no VLAN, expect %s, observed fail, exit %d" % (
            n, nd, WITHHELD_VNI, ex, want_rc), rc == want_rc and withheld_ok(r, nd, WITHHELD_VNI, ex), "rc=%d" % rc)

    # B2 P-11: spine1 deactivates the SONiC leaf in the EVPN family.
    s1 = CONVERGED[0][0]
    leaf_ip, spine_ip = peer_ip(links, sp, son), peer_ip(links, son, sp)
    rc, _o = X(sp, af(leaf_ip, False))
    check("B2 P-11 (VM): %s deactivates %s (%s) in the EVPN family" % (sp, son, leaf_ip), rc == 0, "rc=%d" % rc)
    rc, out, res = run_stop(lab, "--name", s1)
    check("B2 row 101 P-11 leg (i) (VM): `cassian test --name %s` fails at the precheck: results.json written, %s's "
          "wait recorded failed, its stop naming %s:NoNeg (U17)" % (s1, son, spine_ip),
          rc != 0 and bool(res) and precheck_stop_ok(res, out, son, spine_ip), "rc=%d" % rc)
    r = settled(s1)
    check("B2 rows 72, 101 P-11 leg (ii) (VM): evpn_bgp_session_up on %s toward %s fails with state NoNeg" % (son, sp),
          rec_state_ok(r, "evpn_bgp_session_up", son, sp, "NoNeg"))
    rc, _o = X(sp, af(leaf_ip, True))
    ok, secs = reactivated(s1)
    if not check("B2 P-11 (VM): re-activated at %s, %s passes again before the next leg (%.0fs, bound %ds)" % (
            sp, s1, secs, REACTIVATE_BOUND_S), rc == 0 and ok, "rc=%d" % rc):
        stop_after(BROKEN[1])
        return

    # B3 SA2-P12: spine1 deactivates the FRR leaf in the EVPN family.
    s2 = CONVERGED[1][0]
    fl_ip, spine_ip2 = peer_ip(links, sp, fl), peer_ip(links, fl, sp)
    rc, _o = X(sp, af(fl_ip, False))
    check("B3 SA2-P12 (VM): %s deactivates %s (%s) in the EVPN family" % (sp, fl, fl_ip), rc == 0, "rc=%d" % rc)
    rc, out, res = run_stop(lab, "--name", s2)
    check("B3 row 101 SA2-P12 leg (i) (VM): `cassian test --name %s` fails at readiness naming %s; results.json "
          "written" % (s2, fl), rc != 0 and bool(res) and readiness_stop_ok(res, out, fl), "rc=%d" % rc)
    r = settled(s2)
    check("B3 rows 82, 101 SA2-P12 leg (ii) (VM): evpn_bgp_session_up on %s toward %s fails with state NoNeg" % (
        fl, sp), rec_state_ok(r, "evpn_bgp_session_up", fl, sp, "NoNeg"))
    buf, returned = io.StringIO(), True
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            CTm.wait_for_bgp(rt, lab, fl, timeout=5, require_evpn=True)
    except SystemExit:
        returned = False
    tail = [ln for ln in buf.getvalue().splitlines() if not ln.startswith("+ ")][-3:]
    check("B3 row 83 SA2-P12 leg (ii) (VM, 45E-S25-R3): wait_for_bgp(%s, timeout=5, require_evpn=True) does not "
          "return" % fl, not returned, " | ".join(tail)[:300])
    up, detail = lift_evpn_neighbors_up()(rt, lab, fl)
    check("B3 row 83 SA2-P12 leg (ii) (VM, 45E-S25-R5): the lifted evpn_neighbors_up does not take %s as up and names "
          "%s:NoNeg" % (sp, spine_ip2), up is False and ("%s:NoNeg" % spine_ip2) in detail.splitlines(), repr(detail))
    _mut2 = b28_reverted()
    up_r, detail_r = lift_evpn_neighbors_up(_mut2)(rt, lab, fl) if _mut2 else (None, "")
    check("B3 row 83 SA2-P12 leg (ii) (VM, 45E-S25-R5): with B28's block removed (REQ-45E-83 reverted) the same call on "
          "the live lab takes %s as up -- the leg above is RED under the revert" % sp, up_r is True, repr((up_r, detail_r)))
    rc, _o = X(sp, af(fl_ip, True))
    ok, secs = reactivated(s2)
    if not check("B3 SA2-P12 (VM): re-activated at %s, %s passes again before the next leg (%.0fs, bound %ds)" % (
            sp, s2, secs, REACTIVATE_BOUND_S), rc == 0 and ok, "rc=%d" % rc):
        stop_after(BROKEN[2])
        return

    # B4 P-13, P-14: host2's port on the FRR leaf taken out of its bridge; not restored.
    host = D["host"]["name"]
    hl = link_between(links, host, fl)
    port = [str(e).split(":", 1)[1] for e in (hl or {}).get("endpoints") or [] if _ep(e) == fl]
    rc, _o = X(fl, ["ip", "link", "set", port[0] if port else "?", "nomaster"])
    check("B4 P-13, P-14 (VM): %s's port %s on %s taken out of its bridge" % (host, port, fl), rc == 0 and len(port) == 1,
          "rc=%d" % rc)
    t0, gone = time.monotonic(), False
    while time.monotonic() - t0 < WITHDRAW_BOUND_S and not gone:
        r = leg2("leaf1_host2_mac_absent")
        gone = r is not None and r.get("verdict") == "pass"
        if not gone:
            time.sleep(3)
    check("B4 P-13, P-14 (VM): the withdrawal reaches %s (%.0fs, bound %ds)" % (son, time.monotonic() - t0,
                                                                             WITHDRAW_BOUND_S), gone)
    for sid, n, ty, ex, ob in WITHDRAWN:
        want_rc = 0 if ex == ob else 1
        rc, r, _res = run_test(lab, n, scenario=sid)
        check("B4 %s (VM): scenario %s, %s on %s with %s's MAC withdrawn, expect %s, observed %s, verdict %s, exit %d" % (
            "rows 75, 78" if (ty, ex) == ("evpn_mac_route_absent", "pass") else ("row 74" if "present" in ty else "row 75"),
            sid, n, son, host, ex, ob, "pass" if ex == ob else "fail", want_rc),
            rc == want_rc and quad_ok(r, ty, son, ex, ob) and (ex == ob or bool((r or {}).get("observed_state"))),
            "rc=%d" % rc)

    # B5 SA2-P6: the EVPN lines removed on the SONiC guest, inside the address family; last, not restored.
    rc, _o = X(son, ["vtysh", "-c", "configure terminal", "-c", "router bgp %d" % asn, "-c", "address-family l2vpn evpn",
                     "-c", "no neighbor %s activate" % spine_ip, "-c", "no advertise-all-vni"])
    _rc, running = X(son, list(S._EVPN_RUNNING_CONFIG_ARGV))
    check("B5 SA2-P6 (VM): the EVPN lines removed on %s; its running configuration holds no EVPN block in router bgp %d"
          % (son, asn), rc == 0 and _rc == 0 and evpn_block(running, asn) is None, "rc=%d" % rc)
    rc, out, res = run_stop(lab, "--scenario", "withdrawn_absent")
    check("B5 row 101 SA2-P6 leg (i) (VM): `cassian test --scenario withdrawn_absent` fails at readiness naming the FRR "
          "route reflector %s; results.json written" % sp,
          rc != 0 and bool(res) and readiness_stop_ok(res, out, sp), "rc=%d" % rc)
    r = leg2("leaf1_host2_mac_absent")
    check("B5 rows 79, 101 SA2-P6 leg (ii) (VM): evpn_mac_route_absent with expect pass on %s, %s's MAC withdrawn, is a "
          "collection failure quoting U8" % (son, host), u8_ok(r, "evpn_mac_route_absent", son))


argv = sys.argv[1:]
if not argv:
    for leg in ("L1 rows 72, 88, 89", "L2 rows 72 to 75, 78, 82, 90", "L3 row 60", "L4 row 99", "L5 45E-S25-R2",
                "L6 45E-S25-R4") + BROKEN:
        blocked.append((leg, "no live argv: run `live <topo> <lab>` on a lab that is up"))
elif argv[0] == "live" and len(argv) == 3:
    live(argv[1], argv[2])
else:
    sys.exit("usage: sonic_evpn_collection_live_proof.py [live <topo> <lab>]")

ok = True
for name, passed in checks:
    print("[%s] %s" % ("PASS" if passed else "FAIL", name))
    ok = ok and passed
for name, why in blocked:
    print("[BLOCKED] %s -- %s" % (name, why))
print("=" * 60)
print("cases:", len(checks), "blocked:", len(blocked))
print("RESULT:", "PASS" if ok else "FAIL", "(a BLOCKED or NOT ATTEMPTED leg is not a pass)")
sys.exit(0 if ok else 1)
