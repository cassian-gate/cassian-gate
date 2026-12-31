#!/usr/bin/env python3
"""Unsupported-capability disposition proof (BL-P2-4.5c-44).

Founder ruling 2026-08-22: when a NOS provider does not declare an observation
capability, `_nos_collect` raises NosCapabilityUnsupported and the core must
record an UNSUP-fail and exit 2 -- it must NEVER let the predicate read the
unsupported state's absent keys as a negative observation, because a negative
observation SATISFIES `expect: fail` and yields a passing verdict on a device
that was never queried (Doctrine 1.11: absence must never imply pass).

Before the repair, 7 of 15 invariant types did exactly that:
  bgp_as_path, bgp_community, bgp_session_up, interface_state,
  ospf_neighbor_up, route_present  (all at expect: fail)
  route_absent                     (at expect: pass)

Proof obligations:
  P-UNSUP-ALL   every one of the 16 catalog types, at both polarities, takes
                the UNSUP disposition: record verdict="fail" then SystemExit(2).
  P-UNSUP-CTRL  per-row validator-hit control: the same declaration driven with
                SUPPORTED provider evidence must REACH the predicate (no exit),
                proving the row entered the branch under test rather than
                firing an input validator. A row whose control does not pass
                proves nothing about the disposition (Addendum rev 4, Rule 13).
  P-UNSUP-CAT   the driven type set is exactly the catalogue's, Site A
                (`_INVARIANT_TYPES` in cassian_model.py): 16 types since §4.5-e
                (45E-S4-R4) -- enumerate the class, do not sample it
                (Addendum rev 4, Rule 14).
  P-UNSUP-AIM   §4.5-e addendum 01, S2-3 (REQ-45E-76; §15.2 row 76): no row drives one of the five tokens SONiC
                declares (evpn_bgp_session_up, evpn_vni_route_present, evpn_mac_route_present,
                evpn_mac_route_absent and the text-leg token evpn_mac_route_text) as undeclared on a node type
                that declares it. The EVPN rows (their kind, and for the MAC kinds the text-leg token the denial
                stub raises for) are re-aimed from sonic-vm to nft-fw, whose map declares none; the check reads
                the real provider maps, so a row still aimed at sonic-vm is red.
  P-UNSUP-TEXT  §4.5-e addendum 01, row 78 (REQ-45E-78; ruling 45E-S19-R2; the founder's ruling of 2026-11-24,
                10:38): one leg with the text-leg token evpn_mac_route_text removed from a copy of SONiC's map,
                driven through the engine's real `_nos_collect`, reaches the misuse record and exit 2 for each
                MAC kind SONiC declares. Its control: the same copy with the token present reaches the provider's
                collect and does not exit 2, so the leg is load-bearing. The leg sits OUTSIDE P-UNSUP-CAT's
                catalogue enumeration, because the text-leg token is not a check kind.
  P-UNSUP-NV    non-vacuity: the harness WOULD detect a non-exiting row; P-UNSUP-AIM's check is red on the
                rows aimed as before S2-3 (every row on sonic-vm).

Coverage limits (PBE-P2-8, stated in-file):
  - Lab-free: the provider seam is stubbed. This proves the CORE record path
    on a denial, not provider behaviour on a live NOS.
  - route_advertised_to / route_not_advertised_to: their CONTROL DOES NOT PASS.
    Both exit 2 under supported evidence too, with error "unsupported route
    advertisement peer mapping" -- the harness cannot supply the topology peer
    mapping the branch resolves. Their UNSUP result is therefore NOT attributed
    to the unsupported path. Both are in the already-safe eight, not the
    repaired seven, so the repair's proof is unaffected; the gap is recorded,
    not papered over. Same shape as the open bgp_community attribution control.
  - The unsupported state is modelled as a state dict carrying none of the keys
    the predicates read. That is the essential property the handlers produce;
    per-handler key sets are not reproduced individually.
  - The node type a row names is the denial's label, not a provider lookup: outside P-UNSUP-AIM's five
    tokens and P-UNSUP-TEXT, the rows model the denial on sonic-vm whatever SONiC's map declares. The
    property proved, the core's record on a denial, does not depend on the real map; only the five tokens'
    rows are bound to it (S2-3).
  - P-UNSUP-TEXT stubs the provider's collect (a copy of SONiC's provider with its map and collect replaced);
    it proves the core's denial path for the text leg, not SONiC's handler on a live guest.

Exit 0 on all-pass; exit 1 on first failure.
"""
import ast
import dataclasses
import os
import sys
import textwrap

_HERE = os.path.dirname(os.path.abspath(__file__))
_SRC = os.path.join(os.path.dirname(_HERE), "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import cassian_engine as E  # noqa: E402
import cassian_model as M  # noqa: E402
try:
    import cassian_common as C  # noqa: E402
    if hasattr(C, "_QUIET_DIE"):
        C._QUIET_DIE = True
except Exception:
    pass

checks = []


def check(name, cond):
    checks.append((name, bool(cond)))


# ---- extract the shipped run_invariant_test body and bind it -------------
_engine_src = open(os.path.join(_SRC, "cassian_engine.py"), encoding="utf-8").read()
_node = next((n for n in ast.walk(ast.parse(_engine_src))
              if isinstance(n, ast.FunctionDef) and n.name == "run_invariant_test"), None)
check("run_invariant_test located in engine", _node is not None)
_body = "\n".join(ast.unparse(s) for s in _node.body)

check("guard present at seven unsafe branches",
      _engine_src.count('== "unsupported_provider_capability"') == 6)

_ns = dict(E.__dict__)


class _FakeTime:
    @staticmethod
    def time():
        return 0.0

    @staticmethod
    def sleep(_s):
        return None


def _denied_collect(rt, lab, node, ntype, request, seam):
    # §4.5-e addendum 01, S2-3: the denial names the node type the row is aimed at and the kind the branch
    # requests (the text leg's `evpn_mac_route_text`), not a fixed sonic-vm.
    raise E.NosCapabilityUnsupported(ntype, request.kind, "capability not declared")


_ns["time"] = _FakeTime
_ns["rt"] = None
_ns["lab"] = None
_ns["topo"] = {"nodes": [{"name": "r1", "type": "sonic-vm"}]}
_ns["_nos_collect"] = _denied_collect
_ns["_nos_ntype"] = lambda *_a, **_k: "sonic-vm"
# (`topo`, `_nos_ntype` and `_nos_collect` are set per row by `_drive`.)
exec("def _rit(test_name, src, t, record_fn):\n" + textwrap.indent(_body, "    "), _ns)
rit = _ns["_rit"]

UNSUP_EV = {"cmd": "", "rc": None, "parse_error": "provider capability unsupported",
            "reason": "unsupported_provider_capability", "node_type": "sonic-vm"}
SUPPORTED_EV = {"cmd": "vtysh -c 'show x json'", "rc": 0,
                "parse_error": "", "empty_first_doc": False}

HEALTHY = {"present": True, "route_present": True, "observed_as_path": "65001",
           "observed_communities": ["65001:100"], "observed_prefixes": ["10.0.0.0/24"],
           "peer_present": True, "state": "Established", "neighbor_present": True,
           "admin_state": "up", "operstate": "UP", "carrier": "up",
           "observed_med": 100, "observed_localpref": 200,
           "evidence_entries": [{"seen": 1}], "advertised_prefixes": ["1.1.1.1/32"],
           "neighbors": [{"peer": "10.9.9.1", "state": "Established"}]}

# One declaration per catalog type. Field names are the ones the branch reads;
# a wrong name fires an input validator, which is what P-UNSUP-CTRL catches.
DECLS = {
    "route_present": {"prefix": "10.0.0.0/24"},
    "route_absent": {"prefix": "10.0.0.0/24"},
    "bgp_session_up": {"dst": "10.9.9.1"},
    "ospf_neighbor_up": {"neighbor": "10.9.9.1", "state": "Full"},
    "interface_state": {"interface": "eth1", "admin_state": "up"},
    "bgp_community": {"prefix": "1.1.1.1/32", "community": "65001:100"},
    "bgp_as_path": {"prefix": "1.1.1.1/32", "as_path": "_65001_"},
    "bgp_med_equals": {"prefix": "1.1.1.1/32", "expected": 100},
    "bgp_localpref_equals": {"prefix": "1.1.1.1/32", "expected": 200},
    "evpn_bgp_session_up": {"peer": "10.9.9.1"},
    "evpn_mac_route_present": {"mac": "aa:bb:cc:dd:ee:ff", "vni": 100},
    "evpn_mac_route_absent": {"mac": "aa:bb:cc:dd:ee:ff", "vni": 100},
    "evpn_mac_route_valid": {"mac": "aa:bb:cc:dd:ee:ff", "vni": 100},
    "evpn_vni_route_present": {"vni": 100, "prefix": "1.1.1.1/32"},
    "route_advertised_to": {"prefix": "1.1.1.1/32", "peer": "10.9.9.1"},
    "route_not_advertised_to": {"prefix": "1.1.1.1/32", "peer": "10.9.9.1"},
}

# §4.5-e addendum 01, S2-3 (REQ-45E-76): the five tokens SONiC declares, the MAC kinds whose branch requests the
# text-leg token, and the node type each row is aimed at. The EVPN rows move to nft-fw, which declares no capability
# (cassian_model's registry); every other row keeps sonic-vm (coverage limits).
FIVE = ("evpn_bgp_session_up", "evpn_vni_route_present", "evpn_mac_route_present", "evpn_mac_route_absent",
        "evpn_mac_route_text")
TEXT_LEG_KINDS = ("evpn_mac_route_present", "evpn_mac_route_absent", "evpn_mac_route_valid")
ROW_NTYPE = {k: ("nft-fw" if k.startswith("evpn_") else "sonic-vm") for k in DECLS}

# Controls that cannot pass in a lab-free harness -- see coverage limits.
CONTROL_UNAVAILABLE = {"route_advertised_to", "route_not_advertised_to"}

# The seven the founder ruling repairs. Named so a regression is legible.
REPAIRED = ("bgp_as_path", "bgp_community", "bgp_session_up", "interface_state",
            "ospf_neighbor_up", "route_present", "route_absent")


def _drive(inv_type, expect, state, evidence, ntype=None, collect=None):
    ntype = ntype or ROW_NTYPE[inv_type]
    rit.__globals__["topo"] = {"nodes": [{"name": "r1", "type": ntype}]}
    rit.__globals__["_nos_ntype"] = lambda *_a, **_k: ntype
    rit.__globals__["_nos_collect"] = collect or _denied_collect
    if evidence.get("reason") == "unsupported_provider_capability":
        evidence = dict(evidence, node_type=ntype)
    cap = {}

    def record_fn(**kw):
        cap.update(kw)

    def _attempt(*, inv_type, t, src):
        st = dict(state)
        st.setdefault("norm_prefix", str(t.get("_norm_prefix") or ""))
        return (evidence.get("rc") == 0,
                bool(st.get("present") or st.get("route_present")),
                st, dict(evidence))

    rit.__globals__["_evaluate_invariant_attempt"] = _attempt
    t = {"type": inv_type, "node": "r1", "src": "r1", "expect": expect}
    t.update(DECLS[inv_type])
    try:
        v = rit("t1", "r1", dict(t), record_fn)
        return {"exit": None, "verdict": v, "rec": cap.get("verdict"),
                "error": str(cap.get("error") or ""), "meta": dict(cap.get("meta") or {})}
    except SystemExit as exc:
        return {"exit": exc.code, "verdict": None, "rec": cap.get("verdict"),
                "error": str(cap.get("error") or ""), "meta": dict(cap.get("meta") or {})}


# ---- P-UNSUP-CAT: enumerate the class, do not sample it -------------------
_model_src = open(os.path.join(_SRC, "cassian_model.py"), encoding="utf-8").read()
check("P-UNSUP-CAT 16 types declared", len(DECLS) == 16)
# §4.5-e (45E-S4-R4): compared with Site A both ways, as handover §6.7.2 L388 says it asserts, so a
# kind missing from DECLS is red.
check("P-UNSUP-CAT the driven type set is exactly the catalogue's (Site A)",
      len(DECLS) == len(M._INVARIANT_TYPES) and set(DECLS) == set(M._INVARIANT_TYPES))
check("P-UNSUP-CAT the seven repaired types are all driven",
      all(ty in DECLS for ty in REPAIRED))

# ---- P-UNSUP-AIM: no row drives a token SONiC declares as undeclared on a type that declares it (S2-3) ----
from cassian_nos_types import CAP_IMPL, CAP_UNSUP, Observation, capability_for  # noqa: E402

_SP = M.NOS_PROVIDERS["sonic-vm"]


def _driven_undeclared(inv_type):
    """The tokens a row drives as undeclared: its kind, where it is one of the five, and for the MAC kinds the
    text-leg token the denial stub raises for."""
    return ([inv_type] if inv_type in FIVE else []) + (["evpn_mac_route_text"] if inv_type in TEXT_LEG_KINDS else [])


def _aim_breaches(row_ntype):
    """Rows whose node type, in the real registry, declares a token the row drives as undeclared."""
    bad = {}
    for k in DECLS:
        prov = M.NOS_PROVIDERS[row_ntype(k)]
        declared = [tok for tok in _driven_undeclared(k) if capability_for(prov, tok).state != CAP_UNSUP]
        if declared:
            bad[k] = (row_ntype(k), declared)
    return bad


check("P-UNSUP-AIM each of the five tokens is declared IMPL in SONiC's real map (REQ-45E-76)",
      all(capability_for(_SP, tok).state == CAP_IMPL for tok in FIVE))
check("P-UNSUP-AIM the re-aimed rows are exactly the EVPN kinds', on nft-fw, which declares no capability",
      {k for k, nt in ROW_NTYPE.items() if nt != "sonic-vm"} == {k for k in DECLS if k.startswith("evpn_")}
      and all(ROW_NTYPE[k] == "nft-fw" for k in DECLS if k.startswith("evpn_"))
      and not dict(M.NOS_PROVIDERS["nft-fw"].capabilities))
_aim = _aim_breaches(lambda k: ROW_NTYPE[k])
check("P-UNSUP-AIM no row drives one of the five as undeclared on a node type that declares it", not _aim)
if _aim:
    print("  P-UNSUP-AIM breaches: %r" % (_aim,))

# ---- P-UNSUP-ALL + P-UNSUP-CTRL -----------------------------------------
results = {}
for inv_type in DECLS:
    for expect in ("pass", "fail"):
        rid = f"{inv_type}/{expect}"
        unsup = _drive(inv_type, expect, {}, UNSUP_EV)
        ctrl = _drive(inv_type, expect, HEALTHY, SUPPORTED_EV)
        results[rid] = (unsup, ctrl)

        check(f"P-UNSUP-ALL {rid} exits 2 on denial",
              unsup["exit"] == 2)
        check(f"P-UNSUP-ALL {rid} records verdict=fail on denial",
              unsup["rec"] == "fail")
        check(f"P-UNSUP-ALL {rid} never records a passing verdict on denial",
              unsup["rec"] != "pass" and unsup["verdict"] != "pass")
        if inv_type not in CONTROL_UNAVAILABLE:
            check(f"P-UNSUP-CTRL {rid} reaches the predicate when supported",
                  ctrl["exit"] is None)

# ---- P-UNSUP-TEXT: row 78, the text-leg token removed from SONiC's map (outside P-UNSUP-CAT) ----
_TEXT_JSON_EV = {"cmd": "vtysh -c 'show bgp l2vpn evpn route json'", "rc": 0, "parse_error": ""}


def _text_leg(inv_type, with_token):
    """Drive the engine's real `_nos_collect` against a copy of SONiC's provider whose map lacks (or keeps) the
    text-leg token and whose collect is stubbed. The JSON leg (stubbed) answers with no matching route, so the
    branch requests the text leg. The real provider and `E.nos_provider_for` are restored before returning."""
    caps = dict(_SP.capabilities)
    if not with_token:
        caps.pop("evpn_mac_route_text", None)
    seen = []

    def _stub_collect(rt, lab, node, request):
        seen.append(request.kind)
        return Observation(kind=request.kind,
                           data={"records": [{"mac": "aa:bb:cc:dd:ee:ff", "vni": 100}], "parse_error": ""},
                           evidence={"cmd": "vtysh -c 'show bgp l2vpn evpn route'", "excerpt": "", "returncode": 0})

    copy = dataclasses.replace(_SP, capabilities=caps, collect=_stub_collect)
    saved = E.nos_provider_for
    E.nos_provider_for = lambda ntype, seam: copy if ntype == "sonic-vm" else saved(ntype, seam)
    try:
        res = _drive(inv_type, "pass", {}, _TEXT_JSON_EV, ntype="sonic-vm", collect=E._nos_collect)
    finally:
        E.nos_provider_for = saved
    return res, seen, set(_SP.capabilities) - set(caps)


for _k in ("evpn_mac_route_present", "evpn_mac_route_absent"):
    _rm, _rm_seen, _rm_diff = _text_leg(_k, with_token=False)
    _ct, _ct_seen, _ct_diff = _text_leg(_k, with_token=True)
    check(f"P-UNSUP-TEXT {_k}: the copy differs from SONiC's map by the text-leg token alone",
          _rm_diff == {"evpn_mac_route_text"} and not _ct_diff)
    check(f"P-UNSUP-TEXT {_k}: token removed -> the misuse record (verdict fail, misuse) and exit 2",
          _rm["exit"] == 2 and _rm["rec"] == "fail" and _rm["meta"].get("misuse") is True
          and _rm["error"] == "unsupported EVPN VNI/MAC-route evidence provider capability")
    check(f"P-UNSUP-TEXT {_k}: token removed -> the provider's collect is never reached (denied in core)",
          _rm_seen == [])
    check(f"P-UNSUP-TEXT {_k}: control, token present -> the provider's collect answers the text leg, no exit 2",
          _ct["exit"] is None and _ct_seen == ["evpn_mac_route_text"])
check("P-UNSUP-TEXT SONiC's real map and the engine's provider lookup are restored",
      "evpn_mac_route_text" in _SP.capabilities and M.NOS_PROVIDERS["sonic-vm"] is _SP
      and E.nos_provider_for is M.nos_provider_for)

# ---- P-UNSUP-NV: the harness can fail ------------------------------------
_nv = _drive("bgp_as_path", "fail", HEALTHY, SUPPORTED_EV)
check("P-UNSUP-NV a supported row does NOT exit 2 (harness would detect it)",
      _nv["exit"] is None)
check("P-UNSUP-NV the four-quadrant seam still operates under support",
      _drive("route_present", "pass", HEALTHY, SUPPORTED_EV)["verdict"] == "pass")
_nv_aim = _aim_breaches(lambda k: "sonic-vm")
check("P-UNSUP-NV P-UNSUP-AIM is red on the rows aimed as before S2-3 (every row on sonic-vm): the five's rows",
      set(_nv_aim) == {"evpn_bgp_session_up", "evpn_vni_route_present", "evpn_mac_route_present",
                       "evpn_mac_route_absent", "evpn_mac_route_valid"})

ok = True
for name, passed in checks:
    print(f"[{'PASS' if passed else 'FAIL'}] {name}")
    ok = ok and passed
print("=" * 60)
print("RESULT:", "PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
