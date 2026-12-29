#!/usr/bin/env python3
"""evpn_eval_match_proof.py -- §4.5-e base, the EVPN-on-FRR proof family: scope amendment 01 A-4 row 3 (REQ-45E-31).

DOCTRINE SURFACES THIS SCRIPT OWNS (proof-script ruling 1a): Design Contract v2.1 §8 Routing invariant contract;
Doctrine §1.7 Evidence-First Validation -- the EVPN predicates: what each EVPN kind reads as satisfied.

EXISTING OWNERS OF THE REST (proof-script ruling 1b): none. EVPN has no module-level predicate helper; the bgp
twins test module-level helpers, EVPN's predicates are inline. The verdict line (observed vs expect) is
tests/expf_four_quadrant_catalog_proof.py's and the record branch's quadrants are
tests/evpn_four_quadrant_proof.py's; this script repeats neither.

LEGS (one leg per EVPN kind; a new kind adds a leg)
  EM-MAP      The engine's own observed mapping in run_invariant_test's route branch (AST-extracted, the
              `if inv_type == "evpn_mac_route_present"` chain that assigns `observed`), run on every
              (present, valid) pair: present -> pass for evpn_mac_route_present and evpn_vni_route_present;
              not present -> pass for evpn_mac_route_absent; valid -> pass for evpn_mac_route_valid, so a
              route present with no valid path reads fail (REQ-45E-25). The session branch's mapping
              (`observed = "pass" if present else "fail"`) is read the same way.
  EM-SESS     evpn_bgp_session_up: FRR's collector (`_collect_evpn_bgp_summary`) on synthetic
              `show bgp l2vpn evpn summary json` shapes: present iff the peer, by name or by a link IP the
              core derived, is Established. Established to another peer, or the peer in another state, is
              not present.
  EM-PEER     Phase 2 pre-main repairs WI-8 (REQ-PMR-13 to -15; PO-7, PO-8; rules B25 to B27; LD-K; row BL-P2-4.5c-353;
              PMR-S4-R2): evpn_bgp_session_up through the whole command, on an frr and on a sonic-vm node, under both
              expects, as a test, a scenario step and a wait_for. A network has the session at one address: the peer's
              link address, or the higher of two; its router_id, with an idle session at the link, with none, and with no
              link; another address that the topology gives the peer; an address that it gives no node; an interface name;
              another declared node's (PO-8). Beside each, its controls: down, without the EVPN family, and a neighbour
              read that gives no answer in three ways. The records are compared whole, with the address of no node in
              `error` and in `undeclared_address`; so are the reads that each check makes. Three networks' records are made
              twice. RED when: a must-not passes while such a session is up; one that is right fails; a session without the
              family fails one; a must-pass makes the extra read, so that a silent one fails it; an entry under an interface
              name is dropped; the record does not name the address; the two node types differ.
  EM-BACK     PMR-S5-R1, which reads REQ-45E-79: on a SONiC leaf, whose read-back runs before the check, the five rows of
              the ruling and a control, on the guest's captured running configuration. A second leaf, with no link and
              with one: the right must-not passes. The reflector with its line lost, and the whole block lost: the EVPN
              lines are gone, under both expects. The reflector with its line and its session at its router_id: seen. RED
              when: the request does not carry the declared fact (rows 1 and 2); the line is looked for at the link address
              alone (row 5); a lost line, or a lost block, is read as an answer.
  EM-ROUTE    evpn_mac_route_present / _absent / evpn_vni_route_present: FRR's JSON collector
              (`_collect_evpn_routes`) on synthetic `show bgp l2vpn evpn route json` shapes: a type-2 route for
              the (mac, vni) is present; a route for another MAC or VNI is not; the VNI kind reads the VNI.
  EM-VJSON    evpn_mac_route_valid, JSON leg: `valid` iff a path of a matching type-2 route has `valid` true.
              A matching route whose paths are all not valid is present and not valid; a valid path on
              another MAC is not valid; no matching route is not valid.
  EM-VTEXT    evpn_mac_route_valid, text leg (`_collect_evpn_routes_text` asked for validity), on the fixture
              captured on FRR 10.7.1, tests/fixtures/evpn-mac-route-valid/frr-10.7.1-show-bgp-l2vpn-evpn-route.txt
              (sha256 9cf7c8cf...b636, capture run 2 state 1; ruling 45E-S5-R1): host1's MAC route, whose two
              paths FRR lists valid then not valid, is valid, with and without its IP suffix; host2's MAC is
              valid; an undeclared MAC is not; a request without validity returns no `valid_macs`
              (REQ-45E-47).
  EM-DERIVED  Ruling 45E-S5-R2. The two cases FRR 10.7.1 does not print are tested on variants DERIVED from the
              captured lines, never captured, and named as derived here and in the closure report:
                Each derivation is applied to both of host1's captured two-path routes, its MAC route and its
                MAC+IP route, so host1's validity is decided by the derived lines alone.
                D-SWAP     the two path blocks swapped: the first path not valid, the second valid (handover
                           §15.2 row 25). Valid.
                D-NOPFX    the captured order with the second path line's prefix removed. Valid (its first
                           path is), and the no-prefix line is read without error.
                D-SWAP-NOPFX  D-SWAP with the second (valid) path line's prefix removed: the only valid paths
                           carry no prefix and belong to the last prefix above them (rule B08). Valid.
                D-RD       D-SWAP-NOPFX with a `Route Distinguisher:` line inserted before each prefix-less
                           valid line: that line then follows no prefix in its own block, so it belongs to none
                           (rule B08). Not valid.
                D-NOSTAR   the captured text with every `*` removed from the status columns. Not valid.
  EM-NV       Non-vacuity. Each mutant below is a copy of the shipped module with one line changed, loaded
              in memory; the leg it targets goes red under it:
                text leg requires a prefix on the valid line            -> D-SWAP-NOPFX red
                text leg ignores `Route Distinguisher:` boundaries      -> D-RD red
                text leg reads the first path line of a prefix only     -> D-SWAP red
                JSON leg ignores the path's `valid` flag                -> EM-VJSON present-not-valid red
                engine maps the valid kind on `present`                 -> EM-MAP present-not-valid red
                session collector ignores the state                     -> EM-SESS not-Established red

COVERAGE LIMITS (PBE-P2-8). The JSON shapes are synthetic, built in FRR's documented form; the text legs read
the captured fixture and its derived variants. A layout change on another FRR image is not seen here: the
image pin holds it (handover D19). This script reads no lab. EM-PEER's replies are CONSTRUCTED: every summary, every
neighbour read, a session at an address of no node, one under an interface name. The session at the peer's router_id, at
another address of the peer and at one of no node were read on a real SONiC guest and on real FRR routers before this landed,
and so was the reflector's line taken out (Phase 2 pre-main repairs, lab probe record 04). EM-BACK's running configuration, summary
and neighbour read are the SONiC guest's own (tests/fixtures/sonic-4_5e-add01/); the topology, every address but the
reflector's, and its line or session at its router_id are constructed. A peer that the device names by `peerName` is
matched by that name first, as before (EM-SESS); no network here has one. `validate` admits a topology that gives one address
to two nodes: such an address, unless it is one of the peer's declared ones, counts as the other node's.

Writes nothing. Exit 0 = GREEN, 1 = RED.
"""

import ast
import contextlib
import io
import json
import os
import sys
import types

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
_SRC = os.path.join(_ROOT, "src")
sys.path.insert(0, _SRC)

FIXTURE = os.path.join(_HERE, "fixtures", "evpn-mac-route-valid", "frr-10.7.1-show-bgp-l2vpn-evpn-route.txt")
HOST1 = "00:11:22:33:44:55"
HOST2 = "00:11:22:33:44:66"
UNDECLARED = "00:11:22:33:44:77"
VNI = 10100

_FAILED = []
_COUNT = [0]
_QUIET = [False]


def check(name, ok, detail=""):
    if not _QUIET[0]:
        _COUNT[0] += 1
        print(("PASS   " if ok else "FAIL   ") + name + ("" if ok or not detail else "  -- " + str(detail)))
    if not ok:
        _FAILED.append(name)
    return bool(ok)


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def load_mutant(module, old, new):
    """A copy of src/<module>.py with `old` (which must occur exactly once) replaced by `new`, loaded in memory."""
    text = _read(os.path.join(_SRC, module + ".py"))
    if text.count(old) != 1:
        raise SystemExit("mutant anchor in %s found %d times, expected 1: %r" % (module, text.count(old), old))
    name = "%s_evpn_eval_mutant" % module
    mod = types.ModuleType(name)
    mod.__file__ = os.path.join(_SRC, module + ".py")
    sys.modules[name] = mod
    try:
        exec(compile(text.replace(old, new), "<%s>" % name, "exec"), mod.__dict__)
    finally:
        sys.modules.pop(name, None)
    return mod


# ------------------------------------------------------------------ a fake runtime --
class _Completed:
    def __init__(self, stdout, returncode=0):
        self.stdout = stdout
        self.returncode = returncode


class _Rt:
    """Answers each read by its argv (rule B27, 45E-S21-R6: the neighbour read is answered as itself, never with the
    summary's bytes): `by_argv` maps an argv to (rc, stdout); every other read answers `out` with exit 0."""

    def __init__(self, out, by_argv=None):
        self.out = out
        self.by_argv = {tuple(k): v for k, v in (by_argv or {}).items()}
        self.calls = []

    def exec(self, lab, node, cmd, check=False, capture_output=True):
        self.calls.append(list(cmd))
        if tuple(cmd) in self.by_argv:
            rc, out = self.by_argv[tuple(cmd)]
            return _Completed(out, rc)
        return _Completed(self.out)


def collect(frr, kind, out, by_argv=None, rt=None, **params):
    from cassian_nos_types import ObservationRequest
    handler = {"evpn_bgp_session_up": frr._collect_evpn_bgp_summary,
               "evpn_mac_route_text": frr._collect_evpn_routes_text}.get(kind, frr._collect_evpn_routes)
    return handler(rt or _Rt(out, by_argv), "lab", "leaf2", ObservationRequest(kind=kind, params=params))


# ------------------------------------------------------------------ EM-MAP --
def _mapping_text(engine_src):
    """The route branch's observed mapping and the session branch's, from run_invariant_test's own source."""
    fn = next(n for n in ast.walk(ast.parse(engine_src))
              if isinstance(n, ast.FunctionDef) and n.name == "run_invariant_test")
    route = sess = None
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and isinstance(node.test, ast.Compare):
            t = ast.unparse(node.test)
            if t == "inv_type == 'evpn_mac_route_present'" and route is None:
                if any(isinstance(s, ast.Assign) and ast.unparse(s.targets[0]) == "observed" for s in node.body):
                    route = ast.unparse(node)
            if t == "inv_type == 'evpn_bgp_session_up'" and sess is None:
                for s in node.body:
                    if isinstance(s, ast.Assign) and ast.unparse(s.targets[0]) == "observed":
                        sess = ast.unparse(s)
    return route, sess


def em_map(engine_src, label="EM-MAP"):
    route, sess = _mapping_text(engine_src)
    if not check("%s the route branch's observed mapping and the session branch's are found" % label,
                 route is not None and sess is not None):
        return False

    def obs(inv_type, present, valid):
        ns = {"inv_type": inv_type, "present": present, "valid": valid}
        exec(route, ns)
        return ns["observed"]

    ok = True
    for present in (False, True):
        ok &= check("%s evpn_mac_route_present, present=%s -> %s" % (label, present, "pass" if present else "fail"),
                    obs("evpn_mac_route_present", present, False) == ("pass" if present else "fail"))
        ok &= check("%s evpn_mac_route_absent, present=%s -> %s" % (label, present, "fail" if present else "pass"),
                    obs("evpn_mac_route_absent", present, False) == ("fail" if present else "pass"))
        ok &= check("%s evpn_vni_route_present, present=%s -> %s" % (label, present, "pass" if present else "fail"),
                    obs("evpn_vni_route_present", present, False) == ("pass" if present else "fail"))
    for present, valid, want in ((True, True, "pass"), (True, False, "fail"), (False, False, "fail")):
        ok &= check("%s evpn_mac_route_valid, present=%s valid=%s -> %s" % (label, present, valid, want),
                    obs("evpn_mac_route_valid", present, valid) == want)
    for present in (False, True):
        ns = {"present": present}
        exec(sess, ns)
        ok &= check("%s evpn_bgp_session_up, present=%s -> %s" % (label, present, "pass" if present else "fail"),
                    ns["observed"] == ("pass" if present else "fail"))
    return ok


# ------------------------------------------------------------------ EM-SESS --
def _summary(peers):
    return json.dumps({"peers": {ip: {"peerName": n, "state": s} for ip, n, s in peers}})


# Rule B27 (REQ-45E-82, -84, -86; 45E-S21-R7): FRR's neighbour read is answered with JSON on the path SONiC's reader
# uses, in the shape the SONiC guest's FRR 8.5.4 printed (tests/fixtures/sonic-4_5e-add01/, probe record 01 §6.3).
# COVERAGE LIMIT (PBE-P2-8): these bytes are hand-built in that shape; FRR 10.7.1's own neighbour read is the live
# proof's (rows 82, 101). The summary JSON carries `peerName` here as the existing cases always did; FRR's own summary
# JSON leaves it out, which the second match arm (`neighbor` in `peer_ips`) covers.
def _neighbor(ip, value):
    return json.dumps({ip: {"neighborCapabilities": {"multiprotocolExtensions": {"l2VpnEvpn": {value: True}}},
                            "afiSafiInfo": {"l2VpnEvpn": {"advertisedAndReceived": True}}}})


EM_ENTRY_KEYS = ["l2VpnEvpn", "neighbor", "node", "peerName", "state"]   # row 84, both providers


def em_nbr_argv(ip):
    """FRR's neighbour read for one peer, as row 82 names it: `show bgp neighbors <ip> json`. Written here, not
    read from the provider, so that a wrong argv in the provider is seen."""
    return ("vtysh", "-c", "show bgp neighbors %s json" % ip)


def em_sess(frr, label="EM-SESS"):
    ok = True
    nargv = em_nbr_argv("172.16.0.2")
    neg, adv = _neighbor("172.16.0.2", "advertisedAndReceived"), _neighbor("172.16.0.2", "advertised")
    absent = json.dumps({"172.16.0.2": {"neighborCapabilities": {"multiprotocolExtensions": {}}}})
    # (what, summary peers, the neighbour read's (rc, stdout), present, the requested entry's l2VpnEvpn, reads made).
    # A matched peer's neighbour read is the negotiated one wherever the case is not about the read itself, so a
    # collector that skipped the state test would read the Active peer present.
    cases = (
        ("Established, by name, family negotiated (row 82)", [("172.16.0.2", "spine1", "Established")],
         (0, neg), True, "advertisedAndReceived", 2),
        ("Established, by a core-derived link IP, family negotiated (row 82)", [("172.16.0.2", "", "Established")],
         (0, neg), True, "advertisedAndReceived", 2),
        ("Established, by name, family advertised only (row 82 negative; SA2-P12's case)",
         [("172.16.0.2", "spine1", "Established")], (0, adv), False, "advertised", 2),
        ("Established, by a core-derived link IP, no EVPN family in the read", [("172.16.0.2", "", "Established")],
         (0, absent), False, "absent", 2),
        ("Active, by name: no neighbour read", [("172.16.0.2", "spine1", "Active")], (0, neg), False, "not-read", 1),
        ("Established to another peer: no neighbour read", [("172.16.0.9", "spine9", "Established")], (0, neg),
         False, None, 1),
        ("no peers", [], (0, neg), False, None, 1),
    )
    for what, peers, nbr, want, cap, reads in cases:
        rt = _Rt(_summary(peers), {nargv: nbr})
        o = collect(frr, "evpn_bgp_session_up", None, rt=rt, peer="spine1", peer_ips=["172.16.0.2"])
        ents = o.data.get("neighbors") or []
        req = next((e for e in ents if e.get("neighbor") == "172.16.0.2"), None)
        ok &= check("%s %s -> present=%s" % (label, what, want),
                    o.data.get("present") is want and o.evidence.get("probe_ok") is True
                    and len(rt.calls) == reads and (cap is None or (req or {}).get("l2VpnEvpn") == cap), o.data)
    # Row 84: each entry carries FRR's keys and l2VpnEvpn, every value a str; state is the summary's FSM state,
    # unchanged; an entry the request does not name carries not-read and gets no neighbour read.
    rt = _Rt(_summary([("172.16.0.2", "", "Established"), ("172.16.0.9", "spine9", "Established")]), {nargv: (0, adv)})
    o = collect(frr, "evpn_bgp_session_up", None, rt=rt, peer="spine1", peer_ips=["172.16.0.2"])
    ents = o.data.get("neighbors") or []
    ok &= check("%s row 84: entry keys %s on every entry, values str; state the summary's; the unnamed peer not-read, "
                "one neighbour read only" % (label, EM_ENTRY_KEYS),
                len(ents) == 2 and all(sorted(e) == EM_ENTRY_KEYS and all(type(v) is str for v in e.values())
                                       for e in ents)
                and [e["state"] for e in ents] == ["Established", "Established"]
                and [e["l2VpnEvpn"] for e in ents] == ["advertised", "not-read"]
                and o.evidence.get("neighbors") == ents
                and rt.calls.count(list(nargv)) == 1 and len(rt.calls) == 2, ents)
    # Row 86, FRR's half (45E-S14-R2, -R3 as on SONiC): a neighbour read with no answer is a collection failure.
    bad = (
        ("a non-zero exit", 1, neg, "`vtysh` exited 1 reading the EVPN neighbour 172.16.0.2"),
        ("empty output", 0, "", "the EVPN neighbour read for 172.16.0.2 printed nothing"),
        ("output that is only white space", 0, " \n", "the EVPN neighbour read for 172.16.0.2 printed nothing"),
        ("output that is not JSON", 0, "{ not json",
         "the EVPN neighbour read for 172.16.0.2 printed output that is not a JSON object"),
        ("JSON that is not an object", 0, "[]",
         "the EVPN neighbour read for 172.16.0.2 printed output that is not a JSON object"),
    )
    for what, nrc, nout, reason in bad:
        rt = _Rt(_summary([("172.16.0.2", "spine1", "Established")]), {nargv: (nrc, nout)})
        o = collect(frr, "evpn_bgp_session_up", None, rt=rt, peer="spine1", peer_ips=["172.16.0.2"])
        e = (o.data.get("neighbors") or [{}])[0]
        ok &= check("%s row 86: a neighbour read with %s is a collection failure, %r; the summary's rc; the entry kept, "
                    "l2VpnEvpn no-answer" % (label, what, reason),
                    o.evidence.get("probe_ok") is False and o.data.get("present") is False
                    and o.evidence.get("rc") == 0 and o.evidence.get("parse_error") == reason
                    and e.get("l2VpnEvpn") == "no-answer" and e.get("state") == "Established", o.evidence)
    # The summary read with a non-zero exit is handled as before (45E-S14-R1's ground): no neighbour read is made.
    rt = _Rt("", {})
    rt.by_argv[("vtysh", "-c", "show bgp l2vpn evpn summary json")] = (1, _summary([("172.16.0.2", "spine1",
                                                                                     "Established")]))
    o = collect(frr, "evpn_bgp_session_up", None, rt=rt, peer="spine1", peer_ips=["172.16.0.2"])
    ok &= check("%s a summary read with a non-zero exit makes no neighbour read; rc carried" % label,
                len(rt.calls) == 1 and o.evidence.get("rc") == 1 and o.data.get("present") is False, rt.calls)
    return ok


# ------------------------------------------------------------------ EM-PEER, EM-BACK --
# Each case is a network. Its sessions: {where: (state, what the neighbour read gives)}, `where` as the sweep's leg ADDR
# names an address of the peer (`low`, `high`: its links with the node; `id`: its router_id; `third`, `third ten`: its links
# with f2; `both`: one of those that the topology gives f2 as well), of no node (`far`, `far ten`, `near`; `unnumbered`: an
# interface name), or f2's router_id (`f2`). The three finds: the entry that is up, or None; "?" before the entry whose read
# left the check without an answer. First a must-pass's, then a must-not's; then the reads that a must-not makes beside the
# summary and the reads at the peer's declared addresses.
_UP, _ADV, _NOF, _DOWN = ("Established", "up"), ("Established", "advertised"), ("Established", "absent"), ("Active", "up")
PEER_CASES = {
    # the peer's declared addresses (REQ-PMR-13)
    "at the peer's link address": (("low",), True, {"low": _UP}, "low", "low", ()),
    "at the higher of two links": (("low", "high"), True, {"low": ("Idle", "up"), "high": _UP}, "high", "high", ()),
    "at the peer's router_id, no session at the link": (("low",), True, {"id": _UP}, "id", "id", ()),
    "at the peer's router_id, an idle one at the link": (("low",), True, {"low": ("Idle", "up"), "id": _UP}, "id", "id", ()),
    "at the peer's router_id, no link between the two": ((), True, {"id": _UP}, "id", "id", ()),
    "at the peer's router_id, the family not negotiated": ((), True, {"id": _ADV}, None, None, ()),
    "at the link, no router_id in the topology": (("low",), False, {"low": _UP}, "low", "low", ()),
    "at the peer's router_id, no answer from its read": (("low",), True, {"id": ("Established", "exits 1")}, "?id", "?id", ()),
    # an address that no node holds (REQ-PMR-14; B26, B27)
    "at an address of no node": (("low",), True, {"far": _UP}, None, "far", ("far",)),
    "at an address of no node, the peer's session down": (("low",), True, {"low": _DOWN, "far": _UP}, None, "far", ("far",)),
    "at an address of no node, the peer's session without the family": (("low",), True, {"low": _ADV, "far": _UP}, None, "far", ("far",)),
    "at an address of no node, and at the peer's": (("low",), True, {"low": _UP, "far": _UP}, "low", "low", ()),
    "at an address of no node, the family not negotiated": (("low",), True, {"far": _ADV}, None, None, ("far",)),
    "at an address of no node, no EVPN family": (("low",), True, {"far": _NOF}, None, None, ("far",)),
    "at an address of no node, down": (("low",), True, {"far": _DOWN}, None, None, ()),
    "at two addresses of no node, by the order of their text": (("low",), True, {"far": _UP, "far ten": _UP}, None, "far ten", ("far ten",)),
    "at an address of no node, its read exits 1": (("low",), True, {"far": ("Established", "exits 1")}, None, "?far", ("far",)),
    "at an address of no node, its read prints nothing": (("low",), True, {"far": ("Established", "nothing")}, None, "?far", ("far",)),
    "at an address of no node, its read is text": (("low",), True, {"far": ("Established", "text")}, None, "?far", ("far",)),
    "two of no node, no answer from the first": (("low",), True, {"far ten": ("Established", "exits 1"), "far": _UP}, None, "far", ("far ten", "far")),
    "two of no node, no answer from the first, no family at the second":
        (("low",), True, {"far ten": ("Established", "exits 1"), "far": _ADV}, None, "?far ten", ("far ten", "far")),
    "no answer at the peer's address, one at an address of no node":
        (("low",), True, {"low": ("Established", "exits 1"), "far": _UP}, "?low", "?low", ()),
    "under an interface name": (("low",), True, {"unnumbered": _UP}, None, "unnumbered", ("unnumbered",)),
    "under an interface name, the family not negotiated": (("low",), True, {"unnumbered": _ADV}, None, None, ("unnumbered",)),
    # another address that the topology gives the peer (PMR-S4-R2)
    "at another address of the peer": (("low",), True, {"third": _UP}, None, "third", ("third",)),
    "at another address of the peer, an idle one at its link": (("low",), True, {"low": ("Idle", "up"), "third": _UP}, None, "third", ("third",)),
    "at another address of the peer, the family not negotiated": (("low",), True, {"third": _ADV}, None, None, ("third",)),
    "at another address of the peer, down": (("low",), True, {"third": _DOWN}, None, None, ()),
    "at two others of the peer, the first without the family": (("low",), True, {"third ten": _ADV, "third": _UP}, None, "third", ("third ten", "third")),
    "at another address of the peer, its read exits 1": (("low",), True, {"third": ("Established", "exits 1")}, None, "?third", ("third",)),
    "at another address of the peer, and at one of no node": (("low",), True, {"near": _UP, "third": _UP}, None, "third", ("third",)),
    "at another of the peer without the family, and at one of no node": (("low",), True, {"near": _UP, "third": _ADV}, None, "near", ("third", "near")),
    "at another address of the peer that is f2's too": (("low",), True, {"both": _UP}, None, None, ()),
    # PO-8: no session with the peer
    "with another declared node": (("low",), True, {"f2": _UP}, None, None, ()),
    "with another declared node, the peer's session idle": (("low",), True, {"low": ("Idle", "up"), "f2": _UP}, None, None, ()),
    "with another declared node, no link between the two": ((), True, {"f2": _UP}, None, None, ()),
    "none at all": (("low",), True, {}, None, None, ()),
}
# What a neighbour read gives: (exit status, its output for the address `%s`, the entry's l2VpnEvpn, the reason).
_NBR = '{"%%s": {"neighborCapabilities": {"multiprotocolExtensions": {%s}}}}'
PEER_READS = {
    "up": (0, _NBR % '"l2VpnEvpn": {"advertisedAndReceived": true}', "advertisedAndReceived", ""),
    "advertised": (0, _NBR % '"l2VpnEvpn": {"advertised": true}', "advertised", ""),
    "absent": (0, _NBR % '"ipv4Unicast": {"advertisedAndReceived": true}', "absent", ""),
    "exits 1": (1, "bgpd is not running", "no-answer", "`vtysh` exited 1 reading the EVPN neighbour %s"),
    "nothing": (0, "", "no-answer", "the EVPN neighbour read for %s printed nothing"),
    "text": (0, "%% No such neighbor", "no-answer", "the EVPN neighbour read for %s printed output that is not a JSON object"),
}
SUMMARY_CMD = "vtysh -c 'show bgp l2vpn evpn summary json'"
SESSION_SAID = ": session up at %s, which the topology gives no node"
_OWN, _THIRDS = ("low", "high", "id"), ("third", "third ten")


def _filled(text, address):
    return text.replace("%s", address).replace("%%", "%")


def peer_want(sw, case, node, peer, exp):
    """What one check gives: (verdict, error, evidence, observed_state), the reads it makes after the summary, in their
    order, and what a wait records beside the verdict: (is a session found, the address of no node or None)."""
    _links, _ids, sessions, passes, must_not, more = case
    find = must_not if exp == "fail" else passes
    at = {w: sw.addr_at(peer, w) for w in sessions}
    own = sorted((w for w in sessions if w in _OWN and sessions[w][0] == "Established"), key=at.get)
    reads = own + (list(more) if exp == "fail" else [])
    entries = [{"neighbor": at[w], "peerName": "", "state": sessions[w][0], "node": node,
                "l2VpnEvpn": PEER_READS[sessions[w][1]][2] if w in reads else "not-read"} for w in sorted(sessions, key=at.get)]
    asked = [at[w] for w in reads]
    if find and find[0] == "?":
        reason = _filled(PEER_READS[sessions[find[1:]][1]][3], at[find[1:]])
        return (("fail", "evpn_bgp_session_up collection failed on '%s': %s" % (node, reason),
                 {"cmd": SUMMARY_CMD, "rc": 0, "parse_error": reason, "read_unusable": reason}, None), asked, None)
    seen, nobodys = "pass" if find else "fail", at[find] if find and find not in _OWN + _THIRDS else None
    ev = {"cmd": SUMMARY_CMD, "rc": 0, "neighbors": entries}
    if seen == exp:
        return ("pass", "", ev, None), asked, (bool(find), None)
    theirs = [w for w in sorted(sessions, key=at.get) if w in _OWN]
    state = "Unknown"
    if find and not nobodys:
        state = "Established"
    elif theirs:
        state = "NoNeg" if sessions[theirs[0]][0] == "Established" else sessions[theirs[0]][0]
    payload = {"type": "evpn_bgp_session_up", "peer": peer, "state": state, "last_reset_reason": "", "source_node": node}
    payload.update({"undeclared_address": nobodys} if nobodys else {})
    return (("fail", "evpn_bgp_session_up mismatch (expected %s, observed %s)" % (exp, seen)
             + (SESSION_SAID % nobodys if nobodys else ""), ev, payload), asked, (bool(find), nobodys))


def peer_rt(sw, case):
    """A runtime on which each node has the case's sessions; `asked` lists its reads, a neighbour's by its address."""
    class PeerRT(sw.ModeRT):
        def __init__(self):
            super().__init__("answer", "{}")
            self.asked = []
            self.has = {n: {sw.addr_at(p, w): v for w, v in case[2].items()} for n, _nt, p, _a in sw.ADV_NODES}

        def exec(self, lab, node, argv, *a, **k):
            cmd = argv[-1]
            if cmd == "show running-config bgpd":
                self.asked.append((node, "block"))   # a neighbour's line stands there for each session the node has
                lines = "".join("  neighbor %s activate\n" % ip for ip in sorted(set(self.has[node]) | {"10.0.0.2"}))
                return sw.CP(0, sw.RUNCFG_BLOCK.replace("l2vpn evpn\n  neighbor 10.0.0.2 activate\n", "l2vpn evpn\n" + lines), "")
            if cmd == "show bgp l2vpn evpn summary json":
                self.asked.append((node, "summary"))
                return sw.CP(0, json.dumps({"peers": {ip: {"state": st} for ip, (st, _r) in sorted(self.has[node].items())}}), "")
            if cmd.startswith("show bgp neighbors ") and cmd.endswith(" json") and len(cmd.split()) == 5:
                ip = cmd.split()[3]
                self.asked.append((node, ip))
                rc, out = PEER_READS[self.has[node][ip][1]][:2]
                return sw.CP(rc, _filled(out, ip), "")
            return super().exec(lab, node, argv, *a, **k)
    return PeerRT()


def em_peer():
    """EM-PEER. See the header."""
    import unusable_read_sweep_proof as sw
    names = [(n, p, exp) for n, _nt, p, _a in sw.ADV_NODES for exp in ("pass", "fail")]
    tests = [{"name": "%s-%s" % (n, exp), "kind": "invariant", "type": "evpn_bgp_session_up", "node": n, "src": n, "peer": p,
              "expect": exp} for n, p, exp in names]
    scenarios = ([{"id": "run-" + t["name"], "steps": [{"run": t["name"]}]} for t in tests]
                 + [{"id": "wait-%s-%s" % (n, exp), "steps": [{"wait_for": {"type": "evpn_bgp_session_up", "from": n, "peer": p,
                                                                          "expect": exp, "timeout": 1, "interval_s": 0.5}}]}
                    for n, p, exp in names])
    bad, bad_step, bad_wait, bad_reads, bad_code, twice, named, count = [], [], [], [], [], [], 0, 0
    for label, case in PEER_CASES.items():
        kw = {"links": [sw.ADDR_LINKS[k] for k in case[0]], "ids": sw.ADDR_IDS if case[1] else {}, "third": sw.addr_third(case[2])}
        rt = peer_rt(sw, case)
        code, doc = sw.v6_command(tests, rt=rt, **kw)
        with sw.own_clock([]):
            s_code, s_doc = sw.v6_command(tests, rt=peer_rt(sw, case), scenarios=scenarios, **kw)
        steps = {s["id"]: s["steps"][0] for s in (s_doc or {}).get("scenarios") or []}
        order, verdicts = [], []
        for node, peer, exp in names:
            name, (want, reads, found) = "%s-%s" % (node, exp), peer_want(sw, case, node, peer, exp)
            count, named = count + 1, named + ("which the topology gives no node" in want[1])
            verdicts.append(want[0])
            sonic, own = node == "s1", len(reads) - (len(case[5]) if exp == "fail" else 0)
            order += ([(node, "block")] if sonic else []) + [(node, "summary")] + [(node, r) for r in reads[:own]]
            for r in reads[own:]:
                order += ([(node, "block")] if sonic else []) + [(node, r)]
            for d, into in ((doc, bad), (s_doc, bad_step)):
                rec = sw.adv_records(d).get(name) or {}
                got = tuple(rec.get(k) for k in ("verdict", "error", "evidence", "observed_state"))
                if got != want:
                    into.append((label, name, got, want))
            if (steps.get("run-" + name) or {}).get("verdict") != want[0]:
                bad_step.append((label, name, "step"))
            step = steps.get("wait-" + name) or {}
            if found is None:
                got = (step.get("verdict"), step.get("error"))
                wanted = ("fail", "wait_for evpn_bgp_session_up: collection failed on '%s': %s" % (node, want[2]["read_unusable"]))
            else:
                there, nobodys = found
                there = there if want[0] == "fail" or exp == "pass" else False
                state = dict({"peer": peer, "present": there, "neighbors": want[2]["neighbors"]},
                             **({"undeclared_address": nobodys} if nobodys else {}))
                got = (step.get("verdict"), step.get("error"), (step.get("meta") or {}).get("evidence"))
                wanted = (want[0], want[1] if nobodys else None, dict(want[2], parse_error="", observed_state=state))
            if got != wanted:
                bad_wait.append((label, name, got, wanted))
        if (code, s_code) != ((0, 1)[("fail" in verdicts)],) * 2:
            bad_code.append((label, code, s_code))
        if rt.asked != order:
            bad_reads.append((label, rt.asked, order))
        if label in ("at an address of no node", "at another address of the peer", "at the peer's router_id, an idle one at the link"):
            again = sw.v6_command(tests, rt=peer_rt(sw, case), **kw)[1]
            twice.append((sw.adv_untimed((doc or {}).get("tests")), sw.adv_untimed((again or {}).get("tests"))))
    check("EM-PEER TEST the session is looked for at every declared address of the peer; a must-not passes only if every session that "
          "is up is another declared node's, and names an address of no node; on frr and on sonic-vm (%d networks, %d records, "
          "%d of them name such an address; REQ-PMR-13 to -15; PO-7, PO-8; PMR-S4-R2)" % (len(PEER_CASES), count, named),
          (len(PEER_CASES), count, named) == (37, 148, 14) and not bad, bad[:2])
    check("EM-PEER STEP so it is in a scenario step", not bad_step, bad_step[:2])
    check("EM-PEER WAIT so it is in a wait_for, whose error names such an address and is null for any other failure (U-15; PMR-S4-R1)",
          not bad_wait, bad_wait[:2])
    check("EM-PEER READS a must-pass reads the summary and the neighbours at the peer's declared addresses, and no other; a must-not "
          "that found no session there then reads the peer's other addresses, and with none up the addresses of no node, in the "
          "order of their text, up to the first that is up (B27; LD-K; DS-1, DS-8)", not bad_reads, bad_reads[:2])
    check("EM-PEER EXIT the command ends at 1 where a check failed and at 0 where none did", not bad_code, bad_code[:3])
    check("EM-PEER TWICE the records made twice are the same, timing apart (ruling 24)",
          len(twice) == 3 and all(a and a == b for a, b in twice))


# EM-BACK. The guest's captures (tests/fixtures/sonic-4_5e-add01/): the running configuration with its EVPN block and without
# it, the EVPN summary and the reflector's neighbour read. The capture's reflector is 198.51.100.60. CONSTRUCTED: every other
# address, a reflector's line or session at its router_id, and the topology.
BACK_FIX = os.path.join(_HERE, "fixtures", "sonic-4_5e-add01")
BACK_U8 = "the EVPN lines are not in the guest's running configuration (a restart of bgp removes them); run cassian up again"
_RR, _RR_ID, _LEAF_ID, _OTHER_IP = "198.51.100.60", "192.0.2.60", "192.0.2.12", "192.0.2.250"


def back_topo(peer_is, linked=False):
    """A fabric whose SONiC leaf is n1. n2, the peer of the check, is the reflector or a second leaf; n3 is the other."""
    rr, leaf = ("n2", "n3") if peer_is == "reflector" else ("n3", "n2")
    links = [{"endpoints": ["%s:eth1" % rr, "n1:eth1"], "ipv4": [_RR + "/31", "198.51.100.61/31"]},
             {"endpoints": ["%s:eth2" % rr, "%s:eth1" % leaf], "ipv4": ["198.51.100.62/31", "198.51.100.63/31"]},
             {"endpoints": ["h1:eth1", "%s:eth2" % leaf], "ipv4": ["192.0.2.200/31", "192.0.2.201/31"]}]
    if linked:
        links.append({"endpoints": ["n1:eth2", "%s:eth3" % leaf], "ipv4": ["198.51.100.76/31", "198.51.100.77/31"]})
    return {"name": "lab", "fabric": {"evpn": {"enabled": True, "mode": "vlan-aware", "asn": 65100}},
            "nodes": [{"name": "n1", "type": "sonic-vm", "role": "leaf", "router_id": "192.0.2.11"},
                      {"name": rr, "type": "frr", "role": "spine", "evpn_rr": True, "router_id": _RR_ID},
                      {"name": leaf, "type": "frr", "role": "leaf", "router_id": _LEAF_ID},
                      {"name": "h1", "type": "host", "attach": leaf, "vlan": 10, "ip": "10.10.10.12/24",
                       "mac": "00:11:22:33:44:66"}],
            "links": links, "vlans": {10: {"vni": 10100}}}


def back_rows():
    """{row: (topology, running configuration, the reflector's address in the summary, (must-pass, must-not), does U8 say so)}."""
    block, none = (_read(os.path.join(BACK_FIX, "evpn_running_config_%s.out" % n)) for n in ("block", "no_block"))
    line = "neighbor %s activate" % _RR
    lost, at_id = block.replace(line, "neighbor %s activate" % _OTHER_IP), block.replace(line, "neighbor %s activate" % _RR_ID)
    if len({block, none, lost, at_id}) != 4:
        raise SystemExit("EM-BACK: the capture does not hold the reflector's line")
    return {
        "1 a second leaf with no link": (back_topo("leaf"), block, _RR, ("fail", "pass"), False),
        "2 a linked leaf without a declared session": (back_topo("leaf", True), block, _RR, ("fail", "pass"), False),
        "3 the reflector, its line lost and the block there": (back_topo("reflector"), lost, _RR, ("fail", "fail"), True),
        "4 the reflector, the whole block lost": (back_topo("reflector"), none, _RR, ("fail", "fail"), True),
        "4 a second leaf, the whole block lost": (back_topo("leaf"), none, _RR, ("fail", "fail"), True),
        "5 the reflector, its line and its session at its router_id": (back_topo("reflector"), at_id, _RR_ID, ("pass", "fail"), False),
        "control: the reflector, its line there": (back_topo("reflector"), block, _RR, ("pass", "fail"), False),
    }


def em_back():
    """EM-BACK. See the header."""
    import unusable_read_sweep_proof as sw
    summary, neighbor = (_read(os.path.join(BACK_FIX, "evpn_%s_negotiated.out" % n)) for n in ("summary", "neighbor"))
    got = {}
    for row, (topo, running, at, want, lines_gone) in back_rows().items():
        fixed = {tuple(sw.RUNCFG_ARGV): running, tuple(sw.SUMMARY_ARGV): summary.replace(_RR, at),
                 em_nbr_argv(at): neighbor.replace(_RR, at)}
        for exp, verdict in zip(("pass", "fail"), want):
            try:
                sw.OVERRIDES["topo"] = topo
                out, rec = sw.run_test_path("evpn_bgp_session_up", "invariant", "sonic-vm", sw.ModeRT("answer", "{}", fixed), exp)
                waited = sw.run_wait("evpn_bgp_session_up", "sonic-vm", sw.ModeRT("answer", "{}", fixed), exp)
            finally:
                sw.OVERRIDES.pop("topo", None)
            said = "evpn_bgp_session_up collection failed on 'n1': " + BACK_U8
            ok = (out, waited, rec.get("error") == said) == (verdict, "RAISE" if lines_gone else verdict, lines_gone)
            if not ok:
                got[(row, exp)] = (out, waited, rec.get("error"))
    check("EM-BACK on a SONiC leaf the read-back asks for the peer's own line only where the topology declares an EVPN session "
          "between the two, at any address where the check looks for the peer; for any other peer the block alone is enough "
          "(5 rows and a control; PMR-S5-R1, REQ-45E-79)", len(back_rows()) == 7 and not got, got)


# ------------------------------------------------------------------ EM-ROUTE / EM-VJSON --
def _routes(entries):
    """A `show bgp l2vpn evpn route json` document; each entry (mac, vni, route_type, [valid flags])."""
    rd = {"rd": "10.255.0.11:2"}
    for i, (mac, vni, rtype, flags) in enumerate(entries):
        rd["[2]:[0]:[48]:[%s]#%d" % (mac, i)] = {
            "paths": [[{"mac": mac, "vni": vni, "routeType": rtype, "valid": f} for f in flags]]}
    return json.dumps({"10.255.0.11:2": rd, "numPrefix": len(entries)})


def em_route(frr, label="EM-ROUTE"):
    ok = True
    doc = _routes([(HOST1, VNI, 2, [True])])
    for kind in ("evpn_mac_route_present", "evpn_mac_route_absent"):
        o = collect(frr, kind, doc, mac=HOST1, vni_i=VNI)
        ok &= check("%s %s: a type-2 route for (mac, vni) is present" % (label, kind), o.data.get("present") is True)
        o = collect(frr, kind, doc, mac=HOST2, vni_i=VNI)
        ok &= check("%s %s: a route for another MAC is not present" % (label, kind), o.data.get("present") is False)
        o = collect(frr, kind, doc, mac=HOST1, vni_i=VNI + 1)
        ok &= check("%s %s: a route in another VNI is not present" % (label, kind), o.data.get("present") is False)
        ok &= check("%s %s: the observation carries no `valid` key (REQ-45E-47)" % (label, kind), "valid" not in o.data)
    o = collect(frr, "evpn_vni_route_present", doc, mac="", vni_i=VNI)
    ok &= check("%s evpn_vni_route_present: a route in the VNI is present" % label, o.data.get("present") is True)
    o = collect(frr, "evpn_vni_route_present", doc, mac="", vni_i=VNI + 1)
    ok &= check("%s evpn_vni_route_present: no route in the VNI is not present" % label, o.data.get("present") is False)
    return ok


def em_vjson(frr, label="EM-VJSON"):
    ok = True
    cases = (
        ("a matching route with a valid path", [(HOST1, VNI, 2, [True])], True, True),
        ("a matching route, first path not valid and second valid", [(HOST1, VNI, 2, [False, True])], True, True),
        ("a matching route whose paths are all not valid", [(HOST1, VNI, 2, [False, False])], True, False),
        ("a valid path on another MAC only", [(HOST2, VNI, 2, [True])], False, False),
        ("a valid path in another VNI only", [(HOST1, VNI + 1, 2, [True])], False, False),
        ("no route", [], False, False),
    )
    for what, entries, present, valid in cases:
        o = collect(frr, "evpn_mac_route_valid", _routes(entries), mac=HOST1, vni_i=VNI)
        ok &= check("%s %s -> present=%s valid=%s" % (label, what, present, valid),
                    o.data.get("present") is present and o.data.get("valid") is valid, o.data)
    return ok


# ------------------------------------------------------------------ EM-VTEXT / EM-DERIVED --
_NH1 = "                    10.255.0.11                   100      0 i\n                    RT:65100:10100 ET:8\n"
_NH2 = "                    192.0.2.254                   100      0 i\n                    RT:65100:10100 ET:8\n"
# host1's two captured two-path routes: its MAC route and its MAC+IP route, each listed valid then not valid
_HOST1_PREFIXES = ("[2]:[0]:[48]:[%s]" % HOST1, "[2]:[0]:[48]:[%s]:[32]:[10.10.10.11]" % HOST1)


def _block(prefix):
    p1 = " *>i %s RD 10.255.0.11:2\n" % prefix
    p2 = "   i %s RD 10.255.0.11:2\n" % prefix
    return p1, p2


def derived(text):
    """The derived variants of ruling 45E-S5-R2, built from the captured lines; None if an anchor is missing.

    Each derivation is applied to both of host1's captured two-path routes (the MAC route and the MAC+IP
    route), so host1's validity is decided by the derived lines alone."""
    out = {"D-SWAP": text, "D-NOPFX": text, "D-SWAP-NOPFX": text, "D-RD": text}
    for prefix in _HOST1_PREFIXES:
        p1, p2 = _block(prefix)
        block = p1 + _NH1 + p2 + _NH2
        if text.count(block) != 1:
            return None
        out["D-SWAP"] = out["D-SWAP"].replace(block, p2 + _NH2 + p1 + _NH1)
        out["D-NOPFX"] = out["D-NOPFX"].replace(block, p1 + _NH1 + "   i\n" + _NH2)
        out["D-SWAP-NOPFX"] = out["D-SWAP-NOPFX"].replace(block, p2 + _NH2 + " *>i\n" + _NH1)
        out["D-RD"] = out["D-RD"].replace(
            block, p2 + _NH2 + "Route Distinguisher: 10.255.0.99:2\n" + " *>i\n" + _NH1)
    out["D-NOSTAR"] = "\n".join((line[:4].replace("*", " ") + line[4:]) for line in text.split("\n"))
    return out


def text_valid(frr, text, mac):
    o = collect(frr, "evpn_mac_route_text", text, vni_i=VNI, validity=True)
    return mac in (o.data.get("valid_macs") or []), o


def em_vtext(frr, text, label="EM-VTEXT"):
    ok = True
    for mac, want, what in ((HOST1, True, "host1's MAC route (paths listed valid, then not valid)"),
                            (HOST2, True, "host2's MAC route"),
                            (UNDECLARED, False, "an undeclared MAC")):
        got, o = text_valid(frr, text, mac)
        ok &= check("%s captured fixture: %s -> valid=%s" % (label, what, want), got is want, o.data.get("valid_macs"))
    o = collect(frr, "evpn_mac_route_text", text, vni_i=VNI, validity=True)
    ok &= check("%s captured fixture: no parse error" % label, not o.data.get("parse_error"), o.data.get("parse_error"))
    o = collect(frr, "evpn_mac_route_text", text, vni_i=VNI)
    ok &= check("%s a request without validity returns no valid_macs (REQ-45E-47)" % label, "valid_macs" not in o.data)
    return ok


def em_derived(frr, variants, only=None, label="EM-DERIVED"):
    ok = True
    for name, want in (("D-SWAP", True), ("D-NOPFX", True), ("D-SWAP-NOPFX", True), ("D-RD", False),
                       ("D-NOSTAR", False)):
        if only and name != only:
            continue
        got, o = text_valid(frr, variants[name], HOST1)
        ok &= check("%s %s (derived, not captured): host1's MAC -> valid=%s" % (label, name, want), got is want,
                    o.data.get("valid_macs"))
        ok &= check("%s %s: no parse error" % (label, name), not o.data.get("parse_error"), o.data.get("parse_error"))
    return ok


# ------------------------------------------------------------------ EM-NV --
_TEXT_LINE = '                if "*" in line[:4] and last_prefix:\n'
_MUTANTS = (
    ("text leg requires a prefix on the valid line", "cassian_nos_frr", _TEXT_LINE,
     '                if "*" in line[:4] and mp and last_prefix:\n', ("derived", "D-SWAP-NOPFX")),
    ("text leg ignores `Route Distinguisher:` boundaries", "cassian_nos_frr",
     '                if line.startswith("Route Distinguisher:"):\n                    last_prefix = None\n',
     "", ("derived", "D-RD")),
    ("text leg reads the first path line of a prefix only", "cassian_nos_frr", _TEXT_LINE,
     '                if mp:\n'
     '                    _first = mp.group(0) not in _seen_first\n'
     '                    _seen_first.append(mp.group(0))\n'
     '                if "*" in line[:4] and last_prefix and mp and _first:\n',
     ("derived", "D-SWAP")),
    ("JSON leg ignores the path's `valid` flag", "cassian_nos_frr",
     '                                and entry.get("valid") is True\n', "", ("vjson", None)),
    ("session collector ignores the state", "cassian_nos_frr",
     '            if rec["state"].lower() != "established":\n                continue\n', "", ("sess", None)),
    # Rule B27 (REQ-45E-82, -86): the two guards the neighbour read adds.
    ("session collector ignores the neighbour read (BL-P2-4.5c-261's defect)", "cassian_nos_frr",
     '                elif rec["l2VpnEvpn"] == _FRR_EVPN_NEGOTIATED:\n', '                elif True:\n',
     ("sess", None)),
    ("session collector reads a no-answer neighbour read as an answer", "cassian_nos_frr",
     '                if _why:\n', '                if False:\n', ("sess", None)),
)


def em_nv(engine_src, text):
    for label, module, old, new, (leg, only) in _MUTANTS:
        src_new = new
        if "_seen_first" in new:
            # the first-path-only mutant keeps a list of prefixes already read
            old2 = "        last_prefix = None\n        for line in text.splitlines():\n"
            frr_text = _read(os.path.join(_SRC, "cassian_nos_frr.py"))
            if frr_text.count(old2) != 1 or frr_text.count(old) != 1:
                check("EM-NV %s: anchors found once" % label, False)
                continue
            mod = types.ModuleType("frr_first_path_mutant")
            mod.__file__ = os.path.join(_SRC, "cassian_nos_frr.py")
            sys.modules[mod.__name__] = mod
            try:
                patched = frr_text.replace(old2, "        last_prefix = None\n        _seen_first = []\n        _first = False\n"
                                                 "        for line in text.splitlines():\n").replace(old, src_new)
                exec(compile(patched, "<frr_first_path_mutant>", "exec"), mod.__dict__)
            finally:
                sys.modules.pop(mod.__name__, None)
            frr_m = mod
        else:
            frr_m = load_mutant(module, old, src_new)
        _QUIET[0] = True
        n0 = len(_FAILED)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                if leg == "derived":
                    variants = derived(text)
                    held = em_derived(frr_m, variants, only=only, label="(mutant)")
                elif leg == "vjson":
                    held = em_vjson(frr_m, label="(mutant)")
                else:
                    held = em_sess(frr_m, label="(mutant)")
        finally:
            _QUIET[0] = False
            del _FAILED[n0:]
        if not held:
            print("MUTATION-FAIL: %s -> red" % label)
        check("EM-NV %s: the leg goes red" % label, not held)
    # the engine mapping mutant: the valid kind mapped on `present`
    old = '                observed = "pass" if valid else "fail"\n'
    if engine_src.count(old) != 1:
        check("EM-NV engine mapping anchor found once", False)
        return
    _QUIET[0] = True
    n0 = len(_FAILED)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            held = em_map(engine_src.replace(old, '                observed = "pass" if present else "fail"\n'),
                          label="(mutant)")
    finally:
        _QUIET[0] = False
        del _FAILED[n0:]
    if not held:
        print("MUTATION-FAIL: engine maps the valid kind on `present` -> EM-MAP red")
    check("EM-NV engine maps the valid kind on `present`: EM-MAP goes red", not held)


def main():
    import cassian_common
    cassian_common._QUIET_DIE = True
    import cassian_nos_frr as frr

    engine_src = _read(os.path.join(_SRC, "cassian_engine.py"))
    text = _read(FIXTURE)
    import hashlib
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    check("EM-VTEXT the fixture is capture run 2 state 1 (45E-S5-R1)",
          digest == "9cf7c8cfd80cdb239a29da28221628960d279f92f7b4a89d56553a9d9274b636", digest)

    em_map(engine_src)
    em_sess(frr)
    cassian_common._QUIET_DIE = False   # the whole command ends as the operator sees it: a message, and exit 1 or 2
    try:
        em_peer()
        em_back()
    finally:
        cassian_common._QUIET_DIE = True
    em_route(frr)
    em_vjson(frr)
    em_vtext(frr, text)
    variants = derived(text)
    if check("EM-DERIVED host1's two captured two-path routes are each found once", variants is not None):
        em_derived(frr, variants)
        em_nv(engine_src, text)

    if _FAILED:
        print("RESULT: RED -- %d checks, %d failed (evpn_eval_match_proof, §4.5-e WI-5)" % (_COUNT[0], len(_FAILED)))
        return 1
    print("RESULT: GREEN -- %d checks, 0 failed (evpn_eval_match_proof, §4.5-e WI-5)" % _COUNT[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
