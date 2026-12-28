#!/usr/bin/env python3
"""tests/sonic_precheck_proof.py — §4.5-c WI-3.

Req-IDs: REQ-45C-8  (BGP convergence precheck dispatched through the provider
                     seam; declared-peer scoping)
         REQ-45C-29 (polling bounds/interval/timeout identical to the FRR leg;
                     deterministic timeout FAIL with per-neighbour evidence;
                     never a hang)

The §6.7.2 assignment for this file is [8, 9, 24, 29]. All four now carry
assertions. The docstring this replaces claimed LAB-FREE LEGS ONLY and that
REQ-45C-9 and REQ-45C-24 had no assertions here; that was true at the file's
birth and became stale at 4b-iii (req24) and at this packet (req9). Corrected
under founder ruling LD-45C-R3 (2026-08-27) R5.

TWO MODES. With no argv the lab-free legs run: the provider seam is driven
through a stub `rt` whose `exec` returns canned `show bgp summary json`
payloads, the pattern the four-quadrant proofs use. With a subcommand the (VM)
legs run against a real guest through the product's own runtime seam.

req9 MUTATES GUEST STATE -- it stops and restarts the `bgp` service. Founder
ruling LD-45C-R5 (2026-08-27) R1/R3: the stop lives in the proof rather than in
CI, no `ssh`/`systemctl` enters the workflow, restoration is structural
(try/finally) and is asserted on the restart's OWN verdict rather than on the
absence of an error. That last clause is Rule 13: a control that was never
reached is indistinguishable from a control that passed.

§4.5-e addendum 01, rule B17 (REQ-45E-57; handover §15.2 row 57). Lab-free: the
engine's own `_expected_peer_ips`, AST-extracted with `_is_bgp_peer` and
`expected_bgp_peers` and bound with the names `cmd_test` binds, hands a sonic-vm
fabric participant its session-set peer IPs (the P-7 fixture,
tests/fixtures/sonic-4_5e-add01/p7-sonic-leaf.yaml), and a sonic-vm node outside
a fabric, or in a fabric topology but no participant, the linked BGP speakers,
as without rule B17. Non-vacuity: without B17's three lines the fabric leaf is
handed (), and the positive leg is red.

§4.5-e addendum 01, rule B29 (REQ-45E-87; handover §15.2 row 87; rulings
45E-S21-R1 to -R4). Lab-free: SONiC's convergence_wait against a stand-in
guest that answers each read by its argv, the running configuration and the
neighbour reads being the committed captures under
tests/fixtures/sonic-4_5e-add01/. A guest whose ConfigDB holds a VXLAN_TUNNEL
entry under `cassvtep` returns only with the EVPN block in force and the
family negotiated; the block absent, a peer `advertised` only, and each read
with no answer fail at the bound with U17's detail and 45E-S21-R4's texts; a
guest with no tunnel table, or a tunnel under another name (S2-11), returns as
at 9663477. Non-vacuity: in-file, each failing leg goes red with its part of
the rule taken out.

Phase 2 pre-main repairs, WI-5 (REQ-PMR-8; PO-6; row BL-P2-4.5c-320). req9 also
judges the first BGP read after `up`, on each sonic-vm node that declares a peer,
the node provisioned last first: it must be answered. Beside it, it records the
first read of advertised routes toward a declared peer (D-13); that record judges
nothing. Both reads are made at the top of this file, before the lab-free legs:
those take about seven seconds, and in that time every late `bgpd` the lab saw had
answered, so a read made after them could never be red. COVERAGE LIMIT (PBE-P2-8):
on a generated node the lab saw one late boot in ten, by 1.0 s at most (lab probe
record 01 §4.1), so CI's read can be green without the repair. On a preconfigured
node every boot was late, by 3.4 s or more; CI boots none that declares BGP. There
the check was run by hand on ai-netsim (2026-12-28): red on two boots with the wait
taken out of `_provision_preconfigured`, and green on two with it; in each pair one
node declared BGP in its config_db.json only.

Coverage limit (PBE-P2-8), rule B29: the stand-in prints the present tunnel
table as a JSON object; the guest's own form under `--var-json` is not in probe
record 01 (L87), and the live proof's P-15 reads it.

Coverage limits (PBE-P2-8), stated rather than implied:
  1. The stub returns payloads in the shape continuation rider rev 11 §2
     records as MEASURED on `sonic-vm:202405` (`peers` keyed by peer IP with a
     `state` field). That measurement is INHERITED. This proof cannot verify
     the guest's actual JSON shape; REQ-45C-22 (VM) settles that.
  2. Timing is exercised with SMALL timeouts against a real clock. This proves
     boundedness and per-neighbour evidence at timeout. It does NOT prove the
     interval is exactly 1s in wall-clock terms -- the interval is asserted
     against the module constant, which is what the FRR leg's own 1s sleep is
     compared to. Rule B29's legs are the exception (45E-S21-R8): they run on
     a fake clock, `_B29Clock`, set as the module's `time` for each call and
     restored in `finally`, so they take no wall time and poll the same number
     of times on every run. Their texts depend on `timeout`, not on elapsed
     time.
  3. Nothing here observes a device. Rendering-to-acceptance is REQ-45C-22.
"""
import ast
import io
import json
import os
import sys
import time

_STARTED = time.monotonic()
_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
sys.path.insert(0, os.path.join(_ROOT, "src"))

import cassian_nos_sonic as S  # noqa: E402
from cassian_nos_types import is_deferred  # noqa: E402

_checks = []


def check(name, ok, detail=""):
    _checks.append((name, bool(ok), detail))


def _declared_peers(topo_path):
    """[(node, peer_ip)] declared under bgp.neighbors, matched to link ipv4.

    Read from the topology, not from the device: the point of REQ-45C-8 is
    that every DECLARED peer reached Established, so the declared set is the
    subject and the device is the observation.
    """
    import yaml
    doc = yaml.safe_load(io.open(topo_path, encoding="utf-8").read()) or {}
    by_pair = {}
    for link in doc.get("links") or []:
        if not isinstance(link, dict):
            continue
        eps = [str(e).split(":")[0] for e in (link.get("endpoints") or [])]
        ips = [str(i).split("/")[0] for i in (link.get("ipv4") or [])]
        if len(eps) == 2 and len(ips) == 2:
            by_pair[(eps[0], eps[1])] = ips[1]
            by_pair[(eps[1], eps[0])] = ips[0]
    out = []
    for n in doc.get("nodes") or []:
        if not isinstance(n, dict):
            continue
        name = n.get("name")
        bgp = n.get("bgp") if isinstance(n.get("bgp"), dict) else {}
        for nbr in bgp.get("neighbors") or []:
            if not isinstance(nbr, dict):
                continue
            ip = by_pair.get((name, nbr.get("peer")))
            if ip:
                out.append((name, ip))
    return sorted(out)


def _bgpd_answered(rc, out):
    """LD-O: exit 0 and a JSON object, `{}` included."""
    try:
        return rc == 0 and isinstance(json.loads(out), dict)
    except ValueError:
        return False


def _first_reads(topo_path, lab, rt=None):
    """PO-6 (REQ-PMR-8). LIVE DEVICE, READS ONLY. The first BGP read of each sonic-vm node that declares a peer, the node
    provisioned last first, and then its first read of advertised routes toward that peer (D-13):
    [(node, rc, stdout, seconds since this file started, peer, list_state, reason)]."""
    import yaml
    doc = yaml.safe_load(io.open(topo_path, encoding="utf-8").read()) or {}
    if rt is None:
        import cassian_runtime_vm
        rt = cassian_runtime_vm.build_runtime(doc)
    peers = dict(reversed(_declared_peers(topo_path)))
    out = []
    for node in [n["name"] for n in reversed(doc.get("nodes") or []) if n.get("type") == S.SONIC_NODE_TYPE]:
        if node in peers:
            at = time.monotonic() - _STARTED
            rc, text = S._sonic_read(rt, lab, node, S._BGP_SUMMARY_ARGV)
            state, _prefixes, why = S._advertised_reply(*S._sonic_read(rt, lab, node, S._advertised_argv(peers[node])))
            out.append((node, rc, text, round(at, 2), peers[node], state, why))
    return out


# Before everything else in this file: see the docstring.
_FIRST = _first_reads(sys.argv[2], sys.argv[3]) if sys.argv[1:2] == ["req9"] and len(sys.argv) == 4 else []


class _Cp:
    def __init__(self, stdout, returncode=0):
        self.stdout = stdout
        self.stderr = ""
        self.returncode = returncode


class _Rt:
    """Stub runtime. Records argv; replays a scripted sequence of payloads."""

    def __init__(self, payloads):
        self._payloads = list(payloads)
        self.calls = []

    def exec(self, lab, node, argv, check=False, capture_output=False):
        self.calls.append(tuple(argv))
        if self._payloads:
            item = self._payloads.pop(0)
        else:
            item = self._payloads_last if hasattr(self, "_payloads_last") else ("", 0)
        self._payloads_last = item
        body, rc = item
        return _Cp(body, rc)


def _summary(states):
    inner = ", ".join('"%s": {"state": "%s"}' % (ip, st) for ip, st in states.items())
    return '{"ipv4Unicast": {"peers": {%s}}}' % inner


# --- the leg is wired, not deferred -----------------------------------------
check("REQ-45C-8 SONiC convergence_wait is WIRED, not a deferred placeholder",
      not is_deferred(S.SONIC_PROVIDER.convergence_wait),
      "LD-H2 point 2: the decision site switches in the handover landing the leg")
check("NG-9 the read argv is single-sourced (PBE-P2-6)",
      S._BGP_SUMMARY_ARGV == ("vtysh", "-c", "show bgp summary json"),
      "the proof imports the tuple rather than restating the command")
check("REQ-45C-29 poll interval matches the FRR leg's 1s sleep",
      S._CONVERGENCE_POLL_INTERVAL_S == 1,
      "cassian_tests.py wait_for_bgp sleeps 1s per iteration")
check("NG-9 the REQ-45C-9 daemon-observation argv is single-sourced (PBE-P2-6)",
      S._BGP_IS_ACTIVE_ARGV == ("sudo", "systemctl", "is-active", "bgp"),
      "the proof imports the tuple rather than restating the command")

# --- positive: every declared peer Established -> returns --------------------
_rt = _Rt([(_summary({"192.0.2.1": "Established", "192.0.2.5": "Established"}), 0)])
_ok = True
try:
    S.convergence_wait(_rt, "lab", "s1", 5, ("192.0.2.1", "192.0.2.5"))
except SystemExit:
    _ok = False
check("REQ-45C-8 all declared peers Established -> returns", _ok)
check("REQ-45C-8 the read goes to the guest via the single-sourced argv",
      _rt.calls and _rt.calls[0] == S._BGP_SUMMARY_ARGV,
      "calls: %s" % (_rt.calls[:1],))

# --- THE SCOPING PROPERTY: stock peers do not block success ------------------
_stock = {"10.0.0.1": "Active", "10.0.0.3": "Connect", "10.0.0.5": "Idle",
          "192.0.2.1": "Established", "192.0.2.5": "Established"}
_rt2 = _Rt([(_summary(_stock), 0)])
_scoped_ok = True
try:
    S.convergence_wait(_rt2, "lab", "s1", 5, ("192.0.2.1", "192.0.2.5"))
except SystemExit:
    _scoped_ok = False
check("REQ-45C-8 SCOPING: un-declared stock peers in Active/Connect/Idle do "
      "NOT block convergence", _scoped_ok,
      "sonic-vm:202405 ships stock neighbours that never establish "
      "(BL-P2-4.5c-9); an all-peers wait could never pass")

# --- NON-VACUITY: a declared peer that is NOT Established DOES block ---------
_rt3 = _Rt([(_summary({"192.0.2.1": "Established", "192.0.2.5": "Active"}), 0)])
_blocked = False
_t0 = time.time()
try:
    S.convergence_wait(_rt3, "lab", "s1", 1, ("192.0.2.1", "192.0.2.5"))
except SystemExit as _e:
    _blocked = (_e.code == 2)
_elapsed = time.time() - _t0
check("REQ-45C-8 NON-VACUITY: a declared peer not Established DOES block, exit 2",
      _blocked, "proves the scoping discriminates rather than always passing")
check("REQ-45C-29 the wait is BOUNDED -- no hang",
      _elapsed < 10, "elapsed %.1fs against a 1s timeout" % _elapsed)

# --- positive test only: unknown states are never enumerated ----------------
_rt4 = _Rt([(_summary({"192.0.2.1": "SomeStateNobodyEnumerated"}), 0)])
_unknown_blocks = False
try:
    S.convergence_wait(_rt4, "lab", "s1", 1, ("192.0.2.1",))
except SystemExit as _e:
    _unknown_blocks = (_e.code == 2)
check("REQ-45C-8 POSITIVE TEST: an unrecognised state is NOT treated as up",
      _unknown_blocks,
      "the FSM oscillates; only `Established` counts (rev 11 §2)")

# --- an absent peer is not-present, not silently up -------------------------
_rt5 = _Rt([(_summary({"192.0.2.1": "Established"}), 0)])
_absent_blocks = False
try:
    S.convergence_wait(_rt5, "lab", "s1", 1, ("192.0.2.1", "192.0.2.9"))
except SystemExit as _e:
    _absent_blocks = (_e.code == 2)
check("Doctrine 1.11 a declared peer absent from the read is NOT silence-as-up",
      _absent_blocks)

# --- unparseable / not-yet-serving is NOT-YET, not a verdict ----------------
check("REQ-45C-29 unparseable output yields no peers rather than a verdict",
      S._peers_from_summary("Error: BGP not running") == {}
      and S._peers_from_summary("") == {},
      "during convergence the bgp container may not be serving yet")
_rt6 = _Rt([("", 1), ("Error: not running", 1),
            (_summary({"192.0.2.1": "Established"}), 0)])
_recovers = True
try:
    S.convergence_wait(_rt6, "lab", "s1", 5, ("192.0.2.1",))
except SystemExit:
    _recovers = False
check("REQ-45C-29 a non-zero rc while starting is NOT-YET, not a fault",
      _recovers and len(_rt6.calls) >= 3,
      "polls: %d" % len(_rt6.calls))

# --- timeout evidence names EVERY non-established declared peer -------------
_err = io.StringIO()
_saved, sys.stderr = sys.stderr, _err
_rt7 = _Rt([(_summary({"192.0.2.1": "Active", "192.0.2.5": "Established"}), 0)])
try:
    S.convergence_wait(_rt7, "lab", "s1", 1, ("192.0.2.1", "192.0.2.5", "192.0.2.9"))
except SystemExit:
    pass
finally:
    sys.stderr = _saved
_msg = _err.getvalue()
check("REQ-45C-29 timeout evidence names every non-established declared peer",
      "192.0.2.1" in _msg and "192.0.2.9" in _msg,
      "per-neighbour evidence, not a bare timeout")
check("REQ-45C-29 timeout evidence does NOT name an already-Established peer",
      "192.0.2.5" not in _msg,
      "proves the message discriminates rather than dumping the declaration")
check("REQ-45C-29 timeout message carries the §13 element set",
      all(k in _msg for k in ("ERROR:", "node:", "reason:", "detail:", "required:")))

# --- empty declared set is a loud failure, never a silent pass ---------------
_empty = False
try:
    S.convergence_wait(_Rt([]), "lab", "s1", 1, ())
except SystemExit as _e:
    _empty = (_e.code == 2)
check("Doctrine 1.11 an empty declared-peer set fails loud, exit 2", _empty,
      "a bounded wait with no target would return success observing nothing")

# --- REQ-45C-23 / packet 2: the engine predicates are declaration-driven ----
# AST-extracted from the shipped engine and bound, the pattern the four-quadrant
# proofs use. Proves packet 2's property in CI rather than only in a sandbox.
_eng = os.path.join(_ROOT, "src", "cassian_engine.py")
_tree = ast.parse(io.open(_eng, encoding="utf-8").read())
_wanted = {"_is_bgp_node", "_is_bgp_peer"}
_found = {n.name: n for n in ast.walk(_tree)
          if isinstance(n, ast.FunctionDef) and n.name in _wanted}
check("REQ-45C-8 both declaration-driven predicates exist in the engine",
      set(_found) == _wanted, "found: %s" % sorted(_found))

if set(_found) == _wanted:
    _ns = {"NOS_PROVIDERS": {"frr": object(), "nft-fw": object(),
                             "sonic-vm": object()}}
    for _name in sorted(_wanted):
        exec(compile(ast.Module(body=[_found[_name]], type_ignores=[]),
                     "<engine>", "exec"), _ns)
    _is_node, _is_peer = _ns["_is_bgp_node"], _ns["_is_bgp_peer"]

    def _old_node(n):
        return n.get("type") == "frr"

    def _old_peer(p):
        return bool(p and p.get("type") == "frr" and "asn" in p)

    _mismatch = []
    for _t in ("frr", "host", "linux"):
        for _asn in (True, False):
            _n = {"name": "x", "type": _t}
            if _asn:
                _n["asn"] = 65001
            if _old_node(_n) != _is_node(_n):
                _mismatch.append(("node", _t, _asn))
            if _old_peer(_n) != _is_peer(_n):
                _mismatch.append(("peer", _t, _asn))
    check("REQ-45C-8 ZERO DELTA: all-FRR topologies select the identical "
          "node and peer sets", not _mismatch,
          "12 comparisons; mismatches: %s" % (_mismatch or "none"))

    _sonic = {"name": "s1", "type": "sonic-vm", "asn": 65001}
    check("REQ-45C-8 NON-VACUITY: a sonic-vm node declaring asn IS a "
          "participant under the new predicates",
          _is_node(_sonic) and _is_peer(_sonic),
          "under the old filters it was excluded on BOTH sides -- the peer-side "
          "exclusion is the one that made the precheck silently never run")
    check("REQ-45C-8 an un-provider'd type is still excluded",
          not _is_node({"name": "h1", "type": "host", "asn": 65001})
          and not _is_peer({"name": "h1", "type": "host", "asn": 65001}))

# --- REQ-45C-2 / BR-2: provision reconciles the daemon after applying ---------
# BR-2 requires that provisioning's generated config converges a declared eBGP
# pair to Established. Measured 2026-08-25: `config load` writes ConfigDB and
# bgpcfgd REFUSES the update path -- ERR on an existing peer, silent no-op on
# DEVICE_METADATA.localhost.bgp_asn, WARNING on the set-src template. A restart
# rebuilds FRR from ConfigDB through the ADD path, which works.
_prov_src = ast.parse(io.open(
    os.path.join(_ROOT, "src", "cassian_nos_sonic.py"), encoding="utf-8").read())
_fns = {n.name: n for n in ast.walk(_prov_src) if isinstance(n, ast.FunctionDef)}

check("REQ-45C-2 provision has a reconcile step at all",
      "_reconcile_bgp" in _fns,
      "without it the overlay reaches ConfigDB and never reaches FRR")
check("REQ-45C-2 the reconcile argv is single-sourced (PBE-P2-6)",
      S._BGP_RECONCILE_ARGV == ("sudo", "systemctl", "restart", "bgp"),
      "the proof imports the tuple rather than restating the command")

# ORDER MATTERS: reconciling before the overlay is merged rebuilds from stale
# ConfigDB and looks identical to success.
_prov_body = ast.dump(_fns["provision"]) if "provision" in _fns else ""
_i_load = _prov_body.find("'load'")
_i_rec = _prov_body.find("_reconcile_bgp")
check("REQ-45C-2 reconcile is called AFTER `config load`, not before",
      _i_load != -1 and _i_rec != -1 and _i_load < _i_rec,
      "a rebuild from stale ConfigDB would look exactly like success")

# --- NON-VACUITY: the reconcile fails LOUD, never silently ------------------
_rc_loud = False
try:
    S._reconcile_bgp(_Rt([("", 1)]), "lab", "s1")
except SystemExit as _e:
    _rc_loud = (_e.code == 2)
check("REQ-45C-2 NON-VACUITY: a failed reconcile exits 2, never silence",
      _rc_loud,
      "Doctrine 1.11 -- a merged overlay that never reached FRR must not read clean")

_rc_ok = True
_rt_rec = _Rt([("", 0)])
try:
    S._reconcile_bgp(_rt_rec, "lab", "s1")
except SystemExit:
    _rc_ok = False
check("REQ-45C-2 a successful reconcile returns quietly", _rc_ok)
check("REQ-45C-2 the reconcile reaches the guest via the single-sourced argv",
      _rt_rec.calls and _rt_rec.calls[0] == S._BGP_RECONCILE_ARGV,
      "calls: %s" % (_rt_rec.calls[:1],))

# --- the ruled shape: no readiness wait INSIDE the reconcile (2026-08-25); the
# wait follows it in provision (founder ruling S29-R7, 2026-10-13) ------------
check("REQ-45C-29 reconcile does NOT re-poll for readiness",
      "_CONVERGENCE_POLL_INTERVAL_S" not in ast.dump(_fns["_reconcile_bgp"]),
      "the reconcile issues one restart; the bounded waits are "
      "_await_routing_daemon (S29-R7) and, where BGP is declared, "
      "_await_bgpd (REQ-PMR-8), which provision calls after it")
check("REQ-45C-2 the during-boot limit is stated in-file, not implied",
      "DURING-BOOT RESTART, MEASURED ONCE" in (_fns["_reconcile_bgp"].body[0].value.value
                                               if isinstance(_fns["_reconcile_bgp"].body[0], ast.Expr)
                                               else ""),
      "PBE-P2-8: bgp arrives up to ~90s after CONFIG_DB and provision runs earlier; "
      "one during-boot restart measured 2026-10-13 (S29-R7)")

# --- REQ-45C-24: undeclared-neighbor asymmetry, named never silent ----------
# CORE-side, founder ruling 2026-08-25: the asymmetry is a TOPOLOGY property and
# the provider seam carries only `expected_peer_ips`, a tuple of IP strings with
# no notion of the far node's declaration (cassian_nos_types.py:215). The three
# closures are AST-extracted from the shipped engine and bound, the pattern the
# four-quadrant proofs use, so this proves the SHIPPED code and not a copy.
_eng_src = io.open(os.path.join(_ROOT, "src", "cassian_engine.py"),
                   encoding="utf-8").read()
_eng_tree = ast.parse(_eng_src)
_want24 = {"_declared_neighbor_names", "_declaration_asymmetries", "_is_bgp_peer"}
_f24 = {n.name: n for n in ast.walk(_eng_tree)
        if isinstance(n, ast.FunctionDef) and n.name in _want24}

check("REQ-45C-24 the asymmetry detector exists in the engine",
      set(_f24) == _want24, "found: %s" % sorted(_f24))

if set(_f24) == _want24:
    _ns = {"NOS_PROVIDERS": {"frr": object(), "sonic-vm": object()}}
    for _n in ("_is_bgp_peer", "_declared_neighbor_names"):
        exec(compile(ast.Module(body=[_f24[_n]], type_ignores=[]), "<engine>", "exec"), _ns)
    _decl = _ns["_declared_neighbor_names"]

    check("REQ-45C-24 declared names are read from bgp.neighbors[].peer",
          _decl({"bgp": {"neighbors": [{"peer": "s2"}, {"peer": "s3"}]}}) == {"s2", "s3"},
          "cassian_model.py:1697 binds peer_name from nbr['peer']")
    check("REQ-45C-24 a node declaring nothing yields the empty set",
          _decl({"name": "s2", "asn": 65002}) == set()
          and _decl({"bgp": {}}) == set() and _decl(None) == set())

    # Bind the detector against the SHIPPED fixture, with the engine's own
    # closure variables supplied exactly as cmd_test builds them.
    def _asym(topo):
        nodes = topo["nodes"]
        ns = dict(_ns)
        ns["nodes_by_name"] = {n["name"]: n for n in nodes}
        ns["bgp_speakers"] = [n for n in nodes
                              if str(n.get("type") or "") in ns["NOS_PROVIDERS"]
                              and "asn" in n]
        lbn = {}
        for l in topo.get("links") or []:
            eps, ips = l["endpoints"], l["ipv4"]
            (n1, i1), (n2, i2) = [(e.split(":", 1)[0], p.split("/")[0])
                                  for e, p in zip(eps, ips)]
            lbn.setdefault(n1, []).append({"peer": n2, "peer_ip": i2})
            lbn.setdefault(n2, []).append({"peer": n1, "peer_ip": i1})
        ns["links_by_node"] = lbn
        ns["_is_bgp_peer"] = _ns["_is_bgp_peer"]
        ns["_declared_neighbor_names"] = _decl
        exec(compile(ast.Module(body=[_f24["_declaration_asymmetries"]], type_ignores=[]),
                     "<engine>", "exec"), ns)
        return ns["_declaration_asymmetries"]()

    _fx = os.path.join(_ROOT, "topologies", "sonic-bgp-asymmetric.yaml")
    check("REQ-45C-24 the negative fixture is present", os.path.isfile(_fx))

    _ASYM = {"nodes": [
        {"name": "s1", "type": "sonic-vm", "asn": 65001,
         "bgp": {"neighbors": [{"peer": "s2", "remote_as": 65002}]}},
        {"name": "s2", "type": "sonic-vm", "asn": 65002}],
        "links": [{"endpoints": ["s1:eth1", "s2:eth1"],
                   "ipv4": ["198.51.100.4/31", "198.51.100.5/31"]}]}
    check("REQ-45C-24 a one-sided declaration IS named, with both parties",
          _asym(_ASYM) == [("s1", "s2")],
          "got %s -- §19.1's evidence shape: 'A declares B; B declares no "
          "matching neighbor'" % (_asym(_ASYM),))

    _SYM = {"nodes": [
        {"name": "s1", "type": "sonic-vm", "asn": 65001,
         "bgp": {"neighbors": [{"peer": "s2", "remote_as": 65002}]}},
        {"name": "s2", "type": "sonic-vm", "asn": 65002,
         "bgp": {"neighbors": [{"peer": "s1", "remote_as": 65001}]}}],
        "links": [{"endpoints": ["s1:eth1", "s2:eth1"],
                   "ipv4": ["198.51.100.0/31", "198.51.100.1/31"]}]}
    check("REQ-45C-24 NON-VACUITY: a SYMMETRIC pair is NOT named",
          _asym(_SYM) == [],
          "a detector that fires on everything names nothing")

    _NEITHER = {"nodes": [
        {"name": "s1", "type": "sonic-vm", "asn": 65001},
        {"name": "s2", "type": "sonic-vm", "asn": 65002}],
        "links": _SYM["links"]}
    check("REQ-45C-24 neither-declares is NOT an asymmetry (stated limit)",
          _asym(_NEITHER) == [],
          "REQ-45C-24's case is 'one side declares... the other does not'")

    _REV = {"nodes": [_ASYM["nodes"][1], _ASYM["nodes"][0]], "links": _ASYM["links"]}
    check("REQ-45C-24 the pair is DIRECTIONAL and node-order independent",
          _asym(_REV) == [("s1", "s2")],
          "the declarer is named first regardless of iteration order")

    check("REQ-45C-24 a non-speaker peer is not named",
          _asym({"nodes": [_ASYM["nodes"][0], {"name": "s2", "type": "host"}],
                 "links": _ASYM["links"]}) == [],
          "_is_bgp_peer gates it -- an unlinked or non-speaking peer is a "
          "different defect class")

# The corrected docstring, pinned so the defect cannot silently return.
check("REQ-45C-24 _expected_peer_ips no longer claims to return DECLARED peers",
      "Peer IPs of the LINKED BGP speakers" in _eng_src
      and '"""Declared peer IPs for `node_name`, deterministic order.' not in _eng_src,
      "corrected in packet 4a; the linked/declared divergence IS REQ-45C-24")

# --- REQ-45E-57 (§4.5-e addendum 01, rule B17; handover §15.2 row 57) --------
# The engine's own `_expected_peer_ips`, AST-extracted with `_is_bgp_peer` and
# `expected_bgp_peers` and bound with the names `cmd_test` binds (the pattern above).
import yaml as _yaml  # noqa: E402
import cassian_engine as _E  # noqa: E402
import cassian_model as _M  # noqa: E402
from pathlib import Path as _Path  # noqa: E402

_B17_LINES = (
    "        for _fp_name, _fp_peer_ips in (_precheck_fabric_participants(topo) or ()):\n"
    "            if _fp_name == node_name:\n"
    "                return tuple(_fp_peer_ips)\n")


def _engine_epi(topo, without_b17=False):
    """The engine's `_expected_peer_ips` bound on `topo` as cmd_test binds it; with
    without_b17, rule B17's three lines removed first. None unless each of the three
    closures, and B17's lines, occur exactly once."""
    src = _eng_src
    if src.count(_B17_LINES) != 1:
        return None
    if without_b17:
        src = src.replace(_B17_LINES, "", 1)
    want = ("_is_bgp_peer", "expected_bgp_peers", "_expected_peer_ips")
    found = {}
    for nd in ast.walk(ast.parse(src)):
        if isinstance(nd, ast.FunctionDef) and nd.name in want:
            found.setdefault(nd.name, []).append(nd)
    if sorted(found) != sorted(want) or any(len(v) != 1 for v in found.values()):
        return None
    nodes = [n for n in topo.get("nodes", []) if isinstance(n, dict)]
    ns = {"NOS_PROVIDERS": _E.NOS_PROVIDERS, "nodes_by_name": {n["name"]: n for n in nodes},
          "links_by_node": _M.build_node_links(topo), "topo": topo,
          "_precheck_fabric_participants": _E._precheck_fabric_participants}
    for w in want:
        exec(compile(ast.Module(body=found[w], type_ignores=[]), "<engine>", "exec"), ns)
    return ns["_expected_peer_ips"]


_b17_fx = os.path.join(_ROOT, "tests", "fixtures", "sonic-4_5e-add01", "p7-sonic-leaf.yaml")
with open(_b17_fx, encoding="utf-8") as _fh:
    _b17_doc = _yaml.safe_load(_fh)
_b17_topo = _yaml.safe_load(_yaml.safe_dump(_M.resolve_topology(_b17_doc, topo_path=_Path(_b17_fx)),
                                            sort_keys=False))
_b17_set = dict(_E._precheck_fabric_participants(_b17_topo) or [])
_epi_new, _epi_old = _engine_epi(_b17_topo), _engine_epi(_b17_topo, without_b17=True)
check("REQ-45E-57 the engine's _expected_peer_ips is found once, rule B17's lines in it once",
      _epi_new is not None and _epi_old is not None)
if _epi_new is not None and _epi_old is not None:
    check("REQ-45E-57 a sonic-vm fabric participant (the P-7 fixture's leaf1) is handed its session-set peer IPs",
          _epi_new("leaf1") == _b17_set.get("leaf1") == ("172.16.0.0",),
          "got %s, session set %s" % (_epi_new("leaf1"), _b17_set.get("leaf1")))
    _red = _epi_old("leaf1") == ()
    if _red:
        print("MUTATION-FAIL: without rule B17's lines the fabric leaf is handed the linked BGP speakers, ()")
    check("REQ-45E-57 NV without rule B17's lines the fabric leaf is handed () (no fabric node declares asn), "
          "so the leg above is red", _red, "got %s" % (_epi_old("leaf1"),))
    _NF = {"name": "nf", "nodes": [
        {"name": "s1", "type": "sonic-vm", "asn": 65001},
        {"name": "s2", "type": "sonic-vm", "asn": 65002}],
        "links": [{"endpoints": ["s1:eth1", "s2:eth1"],
                   "ipv4": ["198.51.100.0/31", "198.51.100.1/31"]}]}
    _nf_new, _nf_old = _engine_epi(_NF), _engine_epi(_NF, without_b17=True)
    check("REQ-45E-57 a sonic-vm node outside a fabric keeps the linked BGP speakers, as without rule B17",
          (_nf_new("s1"), _nf_new("s2")) == (_nf_old("s1"), _nf_old("s2"))
          == (("198.51.100.1",), ("198.51.100.0",)),
          "got %s %s" % ((_nf_new("s1"), _nf_new("s2")), (_nf_old("s1"), _nf_old("s2"))))
    _MIX = _yaml.safe_load(_yaml.safe_dump(_b17_topo, sort_keys=False))
    _MIX["nodes"] += [{"name": "s8", "type": "sonic-vm", "asn": 65008},
                      {"name": "s9", "type": "sonic-vm", "asn": 65009}]
    _MIX["links"] += [{"endpoints": ["s8:eth1", "s9:eth1"],
                       "ipv4": ["198.51.100.8/31", "198.51.100.9/31"]}]
    _mx_new, _mx_old = _engine_epi(_MIX), _engine_epi(_MIX, without_b17=True)
    check("REQ-45E-57 in a fabric.evpn topology a sonic-vm node that is no participant keeps the linked "
          "BGP speakers, as without rule B17",
          _mx_new("s8") == _mx_old("s8") == ("198.51.100.9",) and _mx_new("leaf1") == ("172.16.0.0",),
          "got %s %s %s" % (_mx_new("s8"), _mx_old("s8"), _mx_new("leaf1")))

# --- §4.5-e addendum 01, rule B29 (REQ-45E-87; 45E-S21-R1 to -R4) -----------
# Handover §15.2 row 87: PRE drives SONiC's convergence_wait against a stand-in guest that answers each read by
# its argv. The running configuration and the neighbour reads are the committed guest captures (probe record 01 §6;
# the session-15 capture record), read here, never generated by this proof.
_B29_PEER = "198.51.100.60"
_B29_FX = os.path.join(_HERE, "fixtures", "sonic-4_5e-add01")


def _b29_fx(name):
    with open(os.path.join(_B29_FX, name), encoding="utf-8") as fh:
        return fh.read()


_B29_BLOCK = _b29_fx("evpn_running_config_block.out")
_B29_NO_BLOCK = _b29_fx("evpn_running_config_no_block.out")
_B29_NEG = _b29_fx("evpn_neighbor_negotiated.out")
_B29_NOT_NEG = _b29_fx("evpn_neighbor_not_negotiated.out")
_B29_SUM = tuple(S._BGP_SUMMARY_ARGV)
_B29_TUN = tuple(S._VXLAN_TUNNEL_ARGV)
_B29_RUN = tuple(S._EVPN_RUNNING_CONFIG_ARGV)
_B29_NBR = tuple(S._evpn_neighbor_argv(_B29_PEER))
_B29_UP = (_summary({_B29_PEER: "Established"}), 0)
_B29_OURS = ('{"%s": {"src_ip": "192.0.2.132"}}' % S._CASSIAN_VTEP_NAME, 0)
_B29_OTHER = ('{"vtep1": {"src_ip": "192.0.2.132"}}', 0)


class _RtArgv:
    """Stand-in guest for rule B29: each argv answers from its own script; the last answer repeats. Records argv."""

    def __init__(self, answers):
        self._answers = {k: list(v) for k, v in answers.items()}
        self._last = {}
        self.calls = []

    def exec(self, lab, node, argv, check=False, capture_output=False):
        key = tuple(argv)
        self.calls.append(key)
        script = self._answers.get(key)
        if script is None:
            return _Cp("", 127)
        item = script.pop(0) if script else self._last[key]
        self._last[key] = item
        return _Cp(item[0], item[1])


class _B29Clock:
    """45E-S21-R8: a fake clock for rule B29's lab-free legs. `time()` reads a counter that only `sleep()` advances,
    so a leg takes no wall time and polls the same number of times on every run. `_b29_run` sets it as the module's
    `time` for one call and restores the real module in `finally`."""

    def __init__(self):
        self.now = 0.0

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def _b29_run(answers, timeout=1):
    rt = _RtArgv(answers)
    err = io.StringIO()
    saved, sys.stderr = sys.stderr, err
    saved_time = S.time
    code = None
    try:
        S.time = _B29Clock()
        S.convergence_wait(rt, "lab", "s1", timeout, (_B29_PEER,))
    except SystemExit as e:
        code = e.code
    finally:
        S.time = saved_time
        sys.stderr = saved
    return code, err.getvalue(), rt.calls


def _b29_line(msg, key):
    for line in msg.splitlines():
        if line.startswith(key + ": "):
            return line[len(key) + 2:]
    return None


_U7_REMEDY = "check the peer's EVPN configuration for this node, then run cassian up again"
_B29_REASON = "declared peers are Established, but EVPN is not ready within 1s"

check("REQ-45E-87 rule B29's tunnel read is the measured form, single-sourced (PBE-P2-6; 45E-S21-R1)",
      S._VXLAN_TUNNEL_ARGV == ("sonic-cfggen", "-d", "--var-json", "VXLAN_TUNNEL")
      and S._CASSIAN_VTEP_NAME == "cassvtep",
      "probe record 01 L75; the one constant rule B19 generates with (S2-11)")
check("REQ-45E-87 the captures read as their records say: the block found and not found; negotiated and not",
      S._evpn_block_found(_B29_BLOCK, ()) and not S._evpn_block_found(_B29_NO_BLOCK, ())
      and S._evpn_capability_value(_B29_NEG, _B29_PEER) == "advertisedAndReceived"
      and S._evpn_capability_value(_B29_NOT_NEG, _B29_PEER) == "advertised",
      "so each leg below is driven by the state it names")

_code, _msg, _calls = _b29_run({_B29_SUM: [_B29_UP], _B29_TUN: [_B29_OURS], _B29_RUN: [(_B29_BLOCK, 0)],
                                _B29_NBR: [(_B29_NEG, 0)]})
check("REQ-45E-87 positive: a participant with the block and the family negotiated returns",
      _code is None, "exit %r: %s" % (_code, _msg.strip()[:200]))
check("REQ-45E-87 the reads in order: the BGP summary, the tunnel table, the running configuration, one neighbour read",
      _calls == [_B29_SUM, _B29_TUN, _B29_RUN, _B29_NBR], "calls: %s" % (_calls,))

_code, _msg, _calls = _b29_run({_B29_SUM: [_B29_UP], _B29_TUN: [_B29_OURS], _B29_RUN: [(_B29_BLOCK, 0)],
                                _B29_NBR: [(_B29_NOT_NEG, 0), (_B29_NEG, 0)]}, timeout=5)
check("REQ-45E-87 positive: it returns only once the family is negotiated, and reads the tunnel table once",
      _code is None and _calls.count(_B29_NBR) == 2 and _calls.count(_B29_TUN) == 1,
      "exit %r; neighbour reads %d; tunnel reads %d" % (_code, _calls.count(_B29_NBR), _calls.count(_B29_TUN)))

_code, _msg, _calls = _b29_run({_B29_SUM: [_B29_UP], _B29_TUN: [_B29_OURS], _B29_RUN: [(_B29_NO_BLOCK, 0)],
                                _B29_NBR: [(_B29_NEG, 0)]})
check("REQ-45E-87 negative: the block absent -> exit 2, U8's reason in the detail (U17), no neighbour read",
      _code == 2 and _b29_line(_msg, "reason") == _B29_REASON
      and _b29_line(_msg, "detail") == "per-neighbour state at timeout: " + S._EVPN_NOT_IN_RUNNING_CONFIG
      and _B29_NBR not in _calls,
      _msg.strip()[:400])

_code, _msg, _calls = _b29_run({_B29_SUM: [_B29_UP], _B29_TUN: [_B29_OURS], _B29_RUN: [(_B29_BLOCK, 0)],
                                _B29_NBR: [(_B29_NOT_NEG, 0)]})
check("REQ-45E-87 negative: a peer `advertised` only -> exit 2, `<ip>:NoNeg` (U17), U7's remedy",
      _code == 2 and _b29_line(_msg, "reason") == _B29_REASON
      and _b29_line(_msg, "detail") == "per-neighbour state at timeout: %s:NoNeg" % _B29_PEER
      and _b29_line(_msg, "required") == _U7_REMEDY
      and _b29_line(_msg, "ERROR") == "SONiC BGP did not converge",
      _msg.strip()[:400])
check("REQ-45E-87 the EVPN leg's failure carries the §13 element set",
      all(k in _msg for k in ("ERROR:", "node:", "reason:", "detail:", "required:")))

_b29_no_answer = []
for _label, _answers, _want in (
        ("a neighbour read that exits 1", {_B29_NBR: [("", 1)]}, "%s:no-answer" % _B29_PEER),
        ("a neighbour read not in JSON", {_B29_NBR: [("% Unknown command", 0)]}, "%s:no-answer" % _B29_PEER),
        ("a running-configuration read that exits 1", {_B29_RUN: [("", 1)]},
         "`vtysh` exited 1 reading the running configuration"),
        ("a running-configuration read of white space only", {_B29_RUN: [(" \n", 0)]},
         "the running configuration read printed nothing"),
        ("a tunnel read that exits 2", {_B29_TUN: [("", 2)]},
         "`sonic-cfggen` exited 2 reading the VXLAN tunnel table"),
        ("a tunnel read of white space only", {_B29_TUN: [("\n", 0)]},
         "the VXLAN tunnel table read printed output that is not a JSON object"),
        ("a tunnel read of JSON that is not an object", {_B29_TUN: [("[]", 0)]},
         "the VXLAN tunnel table read printed output that is not a JSON object")):
    _a = {_B29_SUM: [_B29_UP], _B29_TUN: [_B29_OURS], _B29_RUN: [(_B29_BLOCK, 0)], _B29_NBR: [(_B29_NEG, 0)]}
    _a.update(_answers)
    _code, _msg, _calls = _b29_run(_a, timeout=2)
    _b29_no_answer.append((_label, _code == 2 and _b29_line(_msg, "reason") == "declared peers are Established, "
                           "but EVPN is not ready within 2s" and _b29_line(_msg, "detail") ==
                           "per-neighbour state at timeout: " + _want, _code, _msg.strip()[:240]))
for _label, _ok, _code, _m in _b29_no_answer:
    check("REQ-45E-87 no answer is not yet, then the bound (45E-S21-R2, -R4): " + _label,
          _ok, "exit %r: %s" % (_code, _m))

_code, _msg, _calls = _b29_run({_B29_SUM: [_B29_UP], _B29_TUN: [("", 2)]}, timeout=2)
check("REQ-45E-87 a tunnel read with no answer is read again, and never taken as no tunnel (45E-S21-R1, -R2)",
      _code == 2 and _calls.count(_B29_TUN) >= 2 and _B29_RUN not in _calls,
      "exit %r; tunnel reads %d" % (_code, _calls.count(_B29_TUN)))
_code, _msg, _calls = _b29_run({_B29_SUM: [_B29_UP], _B29_TUN: [("", 2), _B29_OURS], _B29_RUN: [(_B29_BLOCK, 0)],
                                _B29_NBR: [(_B29_NEG, 0)]}, timeout=5)
check("REQ-45E-87 a tunnel read that answers after no answer is used: the participant converges and returns",
      _code is None and _calls.count(_B29_TUN) == 2, "exit %r; calls %s" % (_code, _calls))

_code, _msg, _calls = _b29_run({_B29_SUM: [_B29_UP], _B29_TUN: [("", 0)]})
check("REQ-45E-87 regression: no tunnel table (exit 0, nothing printed) returns as at 9663477, no EVPN read",
      _code is None and _calls == [_B29_SUM, _B29_TUN], "exit %r; calls %s" % (_code, _calls))
_code, _msg, _calls = _b29_run({_B29_SUM: [_B29_UP], _B29_TUN: [_B29_OTHER], _B29_RUN: [(_B29_NO_BLOCK, 0)]})
check("REQ-45E-87 regression (S2-11): a tunnel under another name returns as at 9663477; red if the EVPN "
      "requirement is applied to it",
      _code is None and _calls == [_B29_SUM, _B29_TUN], "exit %r; calls %s" % (_code, _calls))
_code, _msg, _calls = _b29_run({_B29_SUM: [(_summary({_B29_PEER: "Active"}), 0)], _B29_TUN: [_B29_OURS]})
check("REQ-45E-87 regression: a declared peer not Established keeps the BGP leg's text, and no tunnel read is made",
      _code == 2 and _b29_line(_msg, "reason") == "declared peers not Established within 1s"
      and _B29_TUN not in _calls, _msg.strip()[:300])

# Non-vacuity, in-file: each failing leg above goes red when the rule's part is taken out.
_saved_tp, _saved_cp = S._evpn_tunnel_participant, S._evpn_convergence_pending
try:
    S._evpn_tunnel_participant = lambda rt, lab, node: (False, "")
    _nv1, _m1, _c1 = _b29_run({_B29_SUM: [_B29_UP], _B29_TUN: [_B29_OURS], _B29_RUN: [(_B29_NO_BLOCK, 0)]})
    S._evpn_tunnel_participant = _saved_tp
    S._evpn_convergence_pending = lambda rt, lab, node, declared: []
    _nv2, _m2, _c2 = _b29_run({_B29_SUM: [_B29_UP], _B29_TUN: [_B29_OURS], _B29_RUN: [(_B29_BLOCK, 0)],
                               _B29_NBR: [(_B29_NOT_NEG, 0)]})
finally:
    S._evpn_tunnel_participant, S._evpn_convergence_pending = _saved_tp, _saved_cp
check("REQ-45E-87 NV: with the participant read taken out, the block-absent guest returns, so that leg is red",
      _nv1 is None, "exit %r" % (_nv1,))
check("REQ-45E-87 NV: with the EVPN leg taken out, the not-negotiated peer returns, so that leg is red",
      _nv2 is None, "exit %r" % (_nv2,))

# --- Seam symbols the (VM) legs use, asserted LAB-FREE ----------------------
# Rule 16: the (VM) path cannot run on the dev side, so a wrong symbol name
# would pass here and RED in CI mid-lab on ai-netsim. Assert the names now.

try:
    import cassian_runtime_vm as _RV  # noqa: E402
    _rv_err = ""
except Exception as _e:  # pragma: no cover - import failure is the finding
    _RV = None
    _rv_err = repr(_e)

check("(VM) seam: cassian_runtime_vm.build_runtime is callable",
      _RV is not None and callable(getattr(_RV, "build_runtime", None)),
      _rv_err or "cassian_runtime_vm.py:406")
check("(VM) seam: cassian_nos_sonic._guest_stdout is callable",
      callable(getattr(S, "_guest_stdout", None)),
      "cassian_nos_sonic.py:457 -- stdout only; the guest SSH banner lands on "
      "stderr (F-45C-C3-20) and merging it breaks every parse")


# --- PO-6's judgement, on a stand-in (REQ-PMR-8) ----------------------------
def _po6_stand_in(first):
    """The first reads of req9's own topology, on guests that answer the summary read with `first`: (reads, calls)."""
    calls = []

    class _G:
        def exec(self, lab, node, argv, check=False, capture_output=False):
            calls.append((node, tuple(argv)))
            return _Cp(*(first if tuple(argv) == S._BGP_SUMMARY_ARGV
                         else ('{ "warning":"No such neighbor in this view/vrf" }', 0)))
    return _first_reads(os.path.join(_ROOT, "topologies", "sonic-bgp-daemon-stop.yaml"), "lab", rt=_G()), calls


_po6, _po6_calls = _po6_stand_in(("{}", 0))
check("REQ-PMR-8 PO-6 the first guest calls are the summary read and the advertised-routes read of the node provisioned "
      "last, then the other's",
      _po6_calls == [("s2", S._BGP_SUMMARY_ARGV), ("s2", S._advertised_argv("203.0.113.0")),
                     ("s1", S._BGP_SUMMARY_ARGV), ("s1", S._advertised_argv("203.0.113.1"))], "%r" % (_po6_calls,))
check("REQ-PMR-8 PO-6 NON-VACUITY: `{}` is judged an answer; exit 1, nothing printed and `[]` are not",
      [_bgpd_answered(r[1], r[2]) for r in _po6] == [True, True]
      and not any(_bgpd_answered(r[1], r[2]) for f in (("", 1), ("{}", 1), ("", 0), ("[]", 0)) for r in _po6_stand_in(f)[0]))
check("REQ-PMR-8 PO-6 a reply without a list is recorded as `no-list`, with the device's words (D-13)",
      [(r[5], "No such neighbor" in r[6]) for r in _po6] == [("no-list", True)] * 2, "%r" % (_po6,))


# --- (VM) legs --------------------------------------------------------------
# Founder ruling LD-45C-R1 (2026-08-26, `e8da5c4`), extended GENERALLY the same
# day: a (VM) leg observes the device itself through the product's runtime
# seam. The product records nothing on the success path and is not changed.
#
# The three legs do NOT share an evidence channel:
#   req8  -> live device via rt.exec
#   req24 -> results.json summary.precheck_declaration_asymmetries
#   req29 -> the §13-grade timeout text from the run's captured output
#
# usage, one leg per invocation so each CI sub-step is attributable:
#   sonic_precheck_proof.py                      -> lab-free only, 3 BLOCKED, exit 0
#   sonic_precheck_proof.py req8  <topology> <lab>
#   sonic_precheck_proof.py req24 <results.json>
#   sonic_precheck_proof.py req29 <captured-output-file>

_blocked = []


def blocked(name, reason):
    _blocked.append((name, reason))


# Harness-only argvs. LD-45C-R5 R5 as NARROWED by the founder ruling of
# 2026-08-27 ("product only"): PBE-P2-6 single-sourcing binds the PRODUCT argv
# -- S._BGP_IS_ACTIVE_ARGV, imported and identity-asserted above. The stop/start
# pair has NO product source to follow, because the product never stops a
# daemon, so it lives here rather than putting harness-only code in a shipping
# module.
_STOP_BGP_ARGV = ("sudo", "systemctl", "stop", "bgp")
_START_BGP_ARGV = ("sudo", "systemctl", "start", "bgp")

# Measured 2026-08-27 on SONiC.202405.1033627-fecd4ec81: after `systemctl start
# bgp`, a 20s settle returned is-active=active and a full 13867-byte summary.
# One observation, not a bound (LD-45C-R4 §8).
_RESTORE_SETTLE_S = 20


def _leg_req8(topo_path, lab):
    """LIVE DEVICE. Every declared peer Established, states printed."""
    import yaml
    doc = yaml.safe_load(io.open(topo_path, encoding="utf-8").read()) or {}
    declared = _declared_peers(topo_path)
    check("REQ-45C-8 (VM) NON-VACUITY: the topology declares at least one peer",
          bool(declared), "declared: %r" % (declared,))
    if not declared:
        return
    rt = _RV.build_runtime(doc)
    observed = {}
    for node, peer_ip in declared:
        out = S._guest_stdout(rt, lab, node, ["vtysh", "-c", "show bgp summary"],
                              "REQ-45C-8 (VM) per-neighbour state")
        state = ""
        for line in out.splitlines():
            parts = line.split()
            if parts and parts[0] == peer_ip and len(parts) >= 10:
                state = parts[9]
                break
        observed[(node, peer_ip)] = state
    def _up(s):
        return bool(s) and (s.isdigit() or s.lower() == "established")
    not_up = sorted("%s->%s:%s" % (n, p, st or "(absent)")
                    for (n, p), st in observed.items() if not _up(st))
    check("REQ-45C-8 (VM) every DECLARED peer is Established",
          not not_up,
          "per-neighbour states: " + "; ".join(
              "%s->%s:%s" % (n, p, st or "(absent)")
              for (n, p), st in sorted(observed.items())))


def _leg_req9(topo_path, lab):
    """LIVE DEVICE, MUTATING. REQ-45C-9 positive + negative.

    Founder rulings: LD-45C-R3 (homing -- the named-daemon observation lives on
    convergence_wait's timeout path), LD-45C-R4 (shape -- an EMPTY convergence
    read gates ONE `systemctl is-active bgp`), LD-45C-R5 (harness -- the stop
    lives here, not in CI; restoration is structural and asserted).

    WHY stderr IS CAPTURED: `_fail` writes the §13-grade message to stderr and
    then raises SystemExit(2) (cassian_nos_sonic.py `_fail`). The message is NOT
    carried on the exception -- str(e) is "2". Asserting the daemon name against
    the exception would be vacuous, so the assertion reads the captured stream.
    """
    import contextlib
    import time as _time
    import yaml
    doc = yaml.safe_load(io.open(topo_path, encoding="utf-8").read()) or {}
    for _n, _rc, _out, _at, _peer, _state, _why in _FIRST:
        check("REQ-PMR-8 (VM) PO-6 the first BGP read of %s after `up` is answered" % _n, _bgpd_answered(_rc, _out),
              "rc %r, %d B, read %.2f s after this file started" % (_rc, len(_out), _at))
        print("RECORD PO-6 (D-13): the first advertised-routes read of %s toward %s after `up`: list_state %s%s"
              % (_n, _peer, _state, "; " + _why if _why else ""))
    _sonic = [n.get("name") for n in doc.get("nodes") or [] if n.get("type") == S.SONIC_NODE_TYPE]
    declared = [d for d in _declared_peers(topo_path) if d[0] in _sonic]
    check("REQ-45C-9 (VM) NON-VACUITY: the topology declares at least one peer",
          bool(declared) and {r[0] for r in _FIRST} == {n for n, _ip in declared}, "declared: %r" % (declared,))
    if not declared:
        return
    rt = _RV.build_runtime(doc)
    node = declared[0][0]
    peers = tuple(p for (n, p) in declared if n == node)

    def _is_active():
        cp = rt.exec(lab, node, list(S._BGP_IS_ACTIVE_ARGV),
                     check=False, capture_output=True)
        return (getattr(cp, "stdout", "") or "").strip()

    def _wait(timeout):
        """-> (raised, stderr_text). Never lets SystemExit escape the leg."""
        buf = io.StringIO()
        try:
            with contextlib.redirect_stderr(buf):
                S.convergence_wait(rt, lab, node, timeout, peers)
        except SystemExit:
            return True, buf.getvalue()
        return False, buf.getvalue()

    # --- POSITIVE: healthy control plane passes ------------------------------
    check("REQ-45C-9 (VM) POSITIVE precondition: bgp reports active",
          _is_active() == "active", "is-active: %r" % _is_active())
    _raised, _ = _wait(60)
    check("REQ-45C-9 (VM) POSITIVE healthy control plane -> precheck passes",
          not _raised, "convergence_wait raised on a healthy guest")

    # --- NEGATIVE: downed daemon fails NAMED --------------------------------
    # LD-45C-R5 R3: the restart is paired in finally so it runs even if an
    # assertion raises, and RESTORE asserts on is-active's own verdict.
    _stopped = False
    try:
        _cp = rt.exec(lab, node, list(_STOP_BGP_ARGV),
                      check=False, capture_output=True)
        _stopped = True
        check("REQ-45C-9 (VM) NEGATIVE the stop was accepted",
              getattr(_cp, "returncode", None) == 0,
              "stop rc: %r" % (getattr(_cp, "returncode", None),))
        _state = _is_active()
        check("REQ-45C-9 (VM) NEGATIVE NON-VACUITY: bgp is no longer active",
              _state != "active", "is-active: %r" % _state)
        _raised, _text = _wait(10)
        check("REQ-45C-9 (VM) NEGATIVE downed daemon -> deterministic FAIL",
              _raised, "convergence_wait returned instead of failing")
        check("REQ-45C-9 (VM) NEGATIVE the failure NAMES the daemon (16 row 4)",
              "`bgp`" in _text and "not serving" in _text,
              "stderr: %s" % _text.replace("\n", " | ")[:300])
        check("REQ-45C-9 (VM) NEGATIVE the failure is §13-grade "
              "(reason/detail/required all present)",
              all(k in _text for k in ("reason:", "detail:", "required:")),
              "stderr: %s" % _text.replace("\n", " | ")[:300])
    finally:
        if _stopped:
            rt.exec(lab, node, list(_START_BGP_ARGV),
                    check=False, capture_output=True)
            _time.sleep(_RESTORE_SETTLE_S)
            _restored = _is_active()
            check("REQ-45C-9 (VM) RESTORE bgp reports active again "
                  "(asserted on the restart's own verdict, not on absence "
                  "of error -- Rule 13)",
                  _restored == "active", "is-active: %r" % _restored)


def _leg_req24(results_path):
    """ARTIFACT. Named asymmetry evidence in results.json, not silence."""
    import json
    doc = json.loads(io.open(results_path, encoding="utf-8").read())
    key = "precheck_declaration_asymmetries"
    present = key in (doc.get("summary") or {})
    check("REQ-45C-24 (VM) results.json carries %s" % key, present,
          "cassian_engine.py:10327, landed packet 4a")
    if not present:
        return
    entries = doc["summary"][key]
    # SHAPE READ FROM SOURCE, NOT INFERRED (packet 4b-iv). The engine builds
    # `[{"declares": a, "silent": b} for a, b in _asymmetries]` at
    # cassian_engine.py:10327-10329. The first authoring of this leg asserted
    # a list of STRINGS because "named evidence" sounded like prose; run
    # 33041629461 reported [{'declares': 's1', 'silent': 's2'}] and failed on
    # correct evidence.
    _shaped = (isinstance(entries, list) and len(entries) > 0
               and all(isinstance(e, dict)
                       and str(e.get("declares") or "").strip()
                       and str(e.get("silent") or "").strip()
                       for e in entries))
    check("REQ-45C-24 (VM) asymmetry surfaces as NAMED evidence, not silence",
          _shaped,
          "each entry names BOTH parties -- engine:10327-10329; "
          "entries: %r" % (entries,))


def _leg_req29(capture_path):
    """CAPTURED OUTPUT. Deterministic timeout FAIL naming every non-up peer."""
    text = io.open(capture_path, encoding="utf-8", errors="replace").read()
    marker = "per-neighbour state at timeout"
    check("REQ-45C-29 (VM) timeout produced the §13-grade per-neighbour text",
          marker in text,
          "cassian_nos_sonic.py:767-778; searched %s" % capture_path)
    check("REQ-45C-29 (VM) no hang: the run terminated and produced output",
          bool(text.strip()),
          "an empty capture is a claim about the capture, not the run")
    if marker in text:
        seg = text.split(marker, 1)[1].splitlines()[0]
        check("REQ-45C-29 (VM) the timeout text names at least one peer state",
              ":" in seg, "segment: %s" % seg.strip()[:160])


_vm_args = sys.argv[1:]
if not _vm_args:
    blocked("REQ-45C-8 (VM) converging pair -> precheck PASS with per-neighbor "
            "states",
            "no (VM) argv supplied; run: req8 <topology> <lab>. Wired at 4b-iii")
    blocked("REQ-45C-24 (VM) asymmetric declaration -> named evidence in "
            "precheck output",
            "no (VM) argv supplied; run: req24 <results.json>. Wired at 4b-iii")
    blocked("REQ-45C-29 (VM) non-converging pair -> deterministic timeout FAIL",
            "no (VM) argv supplied; run: req29 <captured-output>. Wired at 4b-iii")
    blocked("REQ-45C-9 (VM) healthy control plane passes; downed daemon fails "
            "named",
            "no (VM) argv supplied; run: req9 <topology> <lab>. Wired at "
            "Unit A packet 2")
    blocked("REQ-PMR-8 (VM) PO-6 the first BGP read after `up` is answered",
            "no (VM) argv supplied; run straight after `up`: req9 <topology> <lab>")
elif _vm_args[0] == "req8" and len(_vm_args) == 3:
    _leg_req8(_vm_args[1], _vm_args[2])
elif _vm_args[0] == "req9" and len(_vm_args) == 3:
    _leg_req9(_vm_args[1], _vm_args[2])
elif _vm_args[0] == "req24" and len(_vm_args) == 2:
    _leg_req24(_vm_args[1])
elif _vm_args[0] == "req29" and len(_vm_args) == 2:
    _leg_req29(_vm_args[1])
else:
    sys.exit("usage: sonic_precheck_proof.py [req8 <topology> <lab> | "
             "req9 <topology> <lab> | req24 <results.json> | "
             "req29 <captured-output>]  (no argv = lab-free legs only)")


# --- Report -----------------------------------------------------------------
_failed = [c for c in _checks if not c[1]]
for _name, _ok2, _detail in _checks:
    print("%-4s %s%s" % ("PASS" if _ok2 else "FAIL", _name,
                         ("  [%s]" % _detail) if _detail else ""))
for _bn, _br in _blocked:
    print("BLOCKED %s  [%s]" % (_bn, _br))
print("=" * 60)
print("RESULT: %s -- %d checks, %d BLOCKED (WI-3 SONiC precheck%s)"
      % ("PASS" if not _failed else "FAIL", len(_checks), len(_blocked),
         "" if _vm_args else ", lab-free legs"))
if _blocked:
    print("NOTE: %d (VM) leg(s) BLOCKED. A BLOCKED leg is not a pass; the "
          "closure report carries it as a condition (PBE-P2-8)." % len(_blocked))
sys.exit(1 if _failed else 0)
