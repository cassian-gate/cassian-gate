"""
REQ-45D-21 -- SONiC observed-state render proof (hosted, lab-free).

Phase 2 §4.5-d, H1-b1 script 2. Lands with H1-b1 by founder ruling (i) of
2026-09-25 and is extended in H1-b2 / H1-b3. Covers bgp_neighbor through its
test-record line by founder ruling of 2026-09-28 (Decision 1 (ii)). Extended in
H1-b2 script 2 to the advertised pair, REQ-45D-13 / -14 (ruling (i); founder
ruling 1 of 2026-09-29). Extended in H1-b3 script 2b-i to the route pair,
REQ-45D-11 / -12, and to route_prefix, REQ-45D-2, through its test-record line
(founder ruling of 2026-10-05). Authors no governance; numbers no precedent.

Property (handover REQ-45D-21, DC v2.1 §13(c), §14 item 9): for every SONiC-
collected kind, a failure renders SONiC's ACTUAL observed state in
results.summary.txt through the EXISTING core render, with NO NOS branch. The
mechanism is key parity: SONiC's Observation.data carries the keys FRR's handler
fills for the kind (FRR's keys derived at run time over the same bytes -- keys
only, never values: SONiC's correctness is proven from SONiC's own evidence,
founder statement of 2026-09-26).

Sections:
  R-SEAM    static (AST): the engine's _evaluate_invariant_attempt copies
            _obs.data wholesale into observed_state for each of the five
            H1-b1 invariant kinds and in the advertised pair's one shared
            branch, with no node-type constant in that branch;
            run_bgp_neighbor_test reads data["observed"] into its error line;
            the two render functions carry no node-type string constant.
  R-RENDER  per invariant kind: a failed record built as the engine builds it
            renders an `observed:` block whose keys equal FRR's and whose lines
            equal the block rendered from SONiC's own data.
  R-NEIGH   bgp_neighbor: the failed record's line carries SONiC's observed
            value (an Established variant of the captured summary, expected
            'down'), through the unchanged `failed_tests` line.
  R-RPFX    route_prefix: the failed record's line carries SONiC's observed
            value, derived by the core from data["routes"], through the
            unchanged `failed_tests` line, in both directions.
  R-ENGINE  BL-P2-4.5c-238 (REQ-45E-8): the engine's OWN record for a SONiC
            observation -- bgp_session_up through the engine's scenario wait
            path (_evaluate_invariant_attempt + wait_for_predicate, extracted
            from the shipped engine source), on a neighbour absent from the
            captured summary so last_error is non-empty -- carries the keys
            FRR's handler fills over the same bytes, and renders through
            _format_test_summary with the keys a record built from FRR's own
            data renders. Shown red on V21a (an engine-side branch keyed on
            startswith("son") that drops last_error after the copy) and V21b
            (last_error dropped for every NOS after the copy), each rebuilt
            in-process from the shipped engine source.
  R-EVPN    §4.5-e addendum 01 (rows 73, 74 and 77's engine-path render; rule B26 declares the kinds): for
            evpn_vni_route_present and evpn_mac_route_present, the engine's own run_invariant_test on a sonic-vm
            vantage, over captured route reads, fails the check; its record renders observed state from SONiC's
            read on s1 (rule B22's read-back first, which only SONiC's provider makes), and the rendered block equals
            the one the engine renders for an frr vantage over the same bytes. NV: the frr vantage's own run, a
            source node that is the FRR leaf, and dropped routes.
  R-SESS    §4.5-e addendum 01, rule B27 (row 85; S2-5; rulings 45E-S21-R6, 45E-S23-R2 and -R4): evpn_bgp_session_up
            on an frr vantage, the engine's own run_invariant_test over synthetic reads in FRR's form (no peerName,
            as FRR's summary JSON carries none). A failed check on an Established peer whose family is not
            negotiated renders state NoNeg; on an Idle peer, found by its neighbor, Idle, whichever endpoint the
            link lists first; on a peer absent from the read and on another peer only, Unknown. observed_state
            keeps the five keys of schema v1.5 §4.2. Corrected by §4.5-g WI-16 (row BL-P2-S1D2-38): the case whose
            link lists the vantage first expected Unknown, because peer_ips then held the vantage's own address
            (Correction 1). That was the defect; the peer's state there is Idle. Control: negotiated, the check
            passes. NV: the payload's second
            arm removed (peerName alone, as at 9663477) and the NoNeg line removed, each rebuilt in-process from
            the shipped engine source.
  R-ROUTE   §4.5-g WI-16 (C4-F1): route_present and route_absent through the engine's own run_invariant_test, on
            frr and on sonic-vm over the same captured RIB read, for a prefix the RIB holds and one it does not,
            under both expects. Every failed record's `routes` holds the prefix exactly when the route was found,
            and the rendered block shows it; a passing check carries no observed state.
  R-ORDER   §4.5-g WI-16 (row BL-P2-S1D2-38): evpn_bgp_session_up on one network written with each of the link's
            two endpoints first, on frr and on sonic-vm, over captured session reads in three states (up; up
            without the EVPN family; down), under both expects. The verdict is the right one and the two orders'
            records are equal, the failed ones showing the peer's own state; a scenario's wait_for gives the right
            result in both orders.
  R-NV      mutations that MUST fail: a dropped key and a renamed key per
            invariant kind, a dropped `observed` for bgp_neighbor and a dropped
            `routes` for route_prefix. Each
            prints MUTATION-FAIL when the proof detects it.

Coverage limits (PBE-P2-8): R-SEAM has two limits of its own (BL-P2-4.5c-238).
(i) Its "no NOS branch" check intersects the string constants of each branch
with the four exact NOS names in NOS_CONSTANTS, so an engine-side NOS branch
keyed on any other string -- for example a startswith("son") test -- is not
seen. (ii) _copies_obs_data checks only that the copy statement
`observed_state = dict(_obs.data)` exists, not what happens to observed_state
after it, so an engine-side key drop after the copy is not seen. R-ENGINE
covers both on the engine's scenario wait path for bgp_session_up, the one
kind whose data carries last_error; it exercises no other kind's engine path.
Further: lab-free; one image (local/sonic-vm:202405, FRR
8.5.4); the records are built in-process in the engine's shape, not by running
the engine's retry driver; truncation is not exercised (the payloads are far
below the cap). R-ORDER's down state is the captured summary with the session's
state rewritten to Active, and its frr cells run FRR's handler over the guest's
bytes, because FRR's summary JSON carries no peerName either. R-ROUTE and R-ORDER
run lab-free; the up state was read once in both orders, on a guest and on frr
nodes, before this landed (§4.5-g lab probe record 10). The advertised pair's
failing observations are the captured
reads in which each kind fails -- BEFORE (test prefix not yet advertised) for
route_advertised_to, AFTER (advertised) for route_not_advertised_to -- from
tests/fixtures/sonic-4_5d-h1b2/, values citing capture procedure rev 2 §1. The
route pair's and route_prefix's observations are reads of
tests/fixtures/sonic-4_5d-h1b3/h1b3_rib_table_after.out at capture procedure
4_5d-h1b3-rib rev 1 §1 prefixes (the static prefix, present; the absent
control). The (VM) legs are the handover §18's, not asserted here.
Exit 0 on all-pass; exit 1 on any failure.
"""
import ast
import inspect
import json
import os
import sys
from types import SimpleNamespace

_HERE = os.path.dirname(os.path.abspath(__file__))
_SRC = os.path.join(_HERE, "..", "src")
sys.path.insert(0, _SRC)

import cassian_nos_frr as FRR  # noqa: E402
import cassian_model as M  # noqa: E402
import cassian_nos_sonic as S  # noqa: E402
import cassian_tests as T  # noqa: E402
from cassian_nos_types import ObservationRequest  # noqa: E402

FIX = os.path.join(_HERE, "fixtures", "sonic-4_5d-h1b1")
PREFIX = "198.51.100.0/24"          # capture procedure §1 (f87f87d1…ba35a)
NEIGHBOR = "10.0.0.1"               # session-8 note §5: stock neighbour
INV_KINDS = ("bgp_session_up", "bgp_localpref_equals", "bgp_med_equals",
             "bgp_community", "bgp_as_path")
NOS_CONSTANTS = ("sonic-vm", "sonic", "frr", "nft-fw")

checks = []


def check(name, cond):
    checks.append((name, bool(cond)))


def load(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as fh:
        return fh.read()


SUMMARY = load("bgp_summary.out")
AFTER = load("h1b1v_prefix_after.out")

FIX2 = os.path.join(_HERE, "fixtures", "sonic-4_5d-h1b2")
ADV_PEER = "198.51.100.1"           # capture procedure rev 2 §1 (2e7ca8bd…e68f)
ADV_PREFIX = "203.0.113.0/24"       # capture procedure rev 2 §1
ADV_KINDS = ("route_advertised_to", "route_not_advertised_to")


def load2(name):
    with open(os.path.join(FIX2, name), encoding="utf-8") as fh:
        return fh.read()


ADV_BEFORE = load2("h1b2_adv_before.out")
ADV_AFTER = load2("h1b2_adv_after.out")

FIX3 = os.path.join(_HERE, "fixtures", "sonic-4_5d-h1b3")
RIB_STATIC = "198.18.0.0/24"        # capture procedure 4_5d-h1b3-rib rev 1 §1 (d89089c9…96ca)
RIB_ABSENT = "198.18.1.0/24"        # capture procedure rev 1 §1: the absent control
RIB_KINDS = ("route_present", "route_absent")
RIB_PREFIX = {"route_present": RIB_ABSENT,   # fails: the absent control is not in the RIB
              "route_absent": RIB_STATIC}    # fails: the static prefix is in the RIB


def load3(name):
    with open(os.path.join(FIX3, name), encoding="utf-8") as f:
        return f.read()


RIB_AFTER = load3("h1b3_rib_table_after.out")


def stdout_for(kind):
    """The captured read each kind's FAILING observation comes from."""
    if kind == "route_advertised_to":
        return ADV_BEFORE           # fails: the test prefix is not yet advertised
    if kind == "route_not_advertised_to":
        return ADV_AFTER            # fails: the test prefix is advertised
    if kind in RIB_KINDS:
        return RIB_AFTER            # fails at RIB_PREFIX[kind]
    return AFTER if kind != "bgp_session_up" else SUMMARY


class FakeRt:
    def __init__(self, stdout):
        self.stdout = stdout

    def exec(self, lab, node, argv, check=False, **_kw):
        return SimpleNamespace(returncode=0, stdout=self.stdout, stderr="banner")


def _req(kind):
    if kind in ADV_KINDS:
        return ObservationRequest(kind=kind, params={"peer_ip": ADV_PEER, "prefix": ADV_PREFIX})
    if kind in ("bgp_neighbor", "bgp_session_up"):
        return ObservationRequest(kind=kind, params={"neighbor": NEIGHBOR})
    if kind in RIB_KINDS:
        return ObservationRequest(kind=kind, params={"prefix": RIB_PREFIX[kind]})
    return ObservationRequest(kind=kind, params={"prefix": PREFIX})


def sonic_obs(kind, stdout):
    return S.collect(FakeRt(stdout), "lab", "s1", _req(kind))


def frr_data_keys(kind, stdout):
    return sorted(FRR._COLLECT_HANDLERS[kind](FakeRt(stdout), "lab", "s1", _req(kind)).data)


def _results(record):
    return {"lab": "r45d21", "result": "fail",
            "summary": {"total": 1, "passed": 0, "failed": 1}, "tests": [record]}


def inv_record(kind, observed_state):
    """A failed invariant record in the engine's shape (observed_state is
    dict(_obs.data), asserted in R-SEAM)."""
    return {"name": "r-" + kind, "kind": "invariant", "from": "s1", "to": "",
            "verdict": "fail", "error": "FAIL: %s did not hold" % kind,
            "observed_state": observed_state, "observed_state_truncated": False,
            "meta": {"type": kind}, "expected": ""}


def rendered_block(summary_text):
    """The `observed:` block lines of the one failed record, and its keys."""
    lines = summary_text.splitlines()
    try:
        i = lines.index("    observed:")
    except ValueError:
        return [], []
    block = [lines[i]]
    for ln in lines[i + 1:]:
        if not ln.startswith("      "):
            break
        block.append(ln)
    keys = sorted({ln[6:].split(":", 1)[0] for ln in block[1:]
                   if ln.startswith("      ") and not ln.startswith("        ")})
    return block, keys


def parity_holds(kind, observed_state, stdout):
    text = T._format_test_summary(_results(inv_record(kind, observed_state)))
    block, keys = rendered_block(text)
    return (keys == frr_data_keys(kind, stdout)
            and block == T._format_observed_state_block(dict(observed_state), False))


# ----------------------------------------------------------------- R-SEAM
_eng_src = open(os.path.join(_SRC, "cassian_engine.py"), encoding="utf-8").read()
_eng = ast.parse(_eng_src)
_fn = {n.name: n for n in ast.walk(_eng) if isinstance(n, ast.FunctionDef)}


def _branch_for(fn, kind):
    for n in ast.walk(fn):
        if (isinstance(n, ast.If) and isinstance(n.test, ast.Compare)
                and isinstance(n.test.left, ast.Name) and n.test.left.id == "inv_type"
                and len(n.test.comparators) == 1
                and isinstance(n.test.comparators[0], ast.Constant)
                and n.test.comparators[0].value == kind):
            return n
    return None


def _copies_obs_data(branch):
    for n in ast.walk(ast.Module(body=branch.body, type_ignores=[])):
        if (isinstance(n, ast.Assign) and len(n.targets) == 1
                and isinstance(n.targets[0], ast.Name) and n.targets[0].id == "observed_state"
                and isinstance(n.value, ast.Call) and isinstance(n.value.func, ast.Name)
                and n.value.func.id == "dict" and len(n.value.args) == 1
                and ast.unparse(n.value.args[0]) == "_obs.data"):
            return True
    return False


def _branch_in(fn, kinds):
    """The one `if inv_type in (<kinds>):` branch whose constants are exactly kinds."""
    for n in ast.walk(fn):
        if (isinstance(n, ast.If) and isinstance(n.test, ast.Compare)
                and isinstance(n.test.left, ast.Name) and n.test.left.id == "inv_type"
                and len(n.test.ops) == 1 and isinstance(n.test.ops[0], ast.In)
                and isinstance(n.test.comparators[0], ast.Tuple)
                and all(isinstance(e, ast.Constant) for e in n.test.comparators[0].elts)
                and {e.value for e in n.test.comparators[0].elts} == set(kinds)):
            return n
    return None


def _str_consts(node):
    return {c.value for c in ast.walk(node) if isinstance(c, ast.Constant) and isinstance(c.value, str)}


_ev = _fn.get("_evaluate_invariant_attempt")
check("R-SEAM engine _evaluate_invariant_attempt present", _ev is not None)
for k in INV_KINDS:
    br = _branch_for(_ev, k) if _ev else None
    check("R-SEAM %s: branch copies _obs.data wholesale into observed_state" % k,
          br is not None and _copies_obs_data(br))
    check("R-SEAM %s: branch names no node type (no NOS branch)" % k,
          br is not None and not (_str_consts(ast.Module(body=br.body, type_ignores=[]))
                                  & set(NOS_CONSTANTS)))
_adv_br = _branch_in(_ev, ADV_KINDS) if _ev else None
check("R-SEAM advertised pair: one shared branch copies _obs.data wholesale into observed_state",
      _adv_br is not None and _copies_obs_data(_adv_br))
check("R-SEAM advertised pair: branch names no node type (no NOS branch)",
      _adv_br is not None and not (_str_consts(ast.Module(body=_adv_br.body, type_ignores=[]))
                                   & set(NOS_CONSTANTS)))
_rib_br = _branch_in(_ev, RIB_KINDS) if _ev else None
check("R-SEAM route pair: one shared branch copies _obs.data wholesale into observed_state",
      _rib_br is not None and _copies_obs_data(_rib_br))
check("R-SEAM route pair: branch names no node type (no NOS branch)",
      _rib_br is not None and not (_str_consts(ast.Module(body=_rib_br.body, type_ignores=[]))
                                   & set(NOS_CONSTANTS)))
_rp = _fn.get("run_route_prefix_test")
_rp_src = ast.get_source_segment(_eng_src, _rp) if _rp else ""
check("R-SEAM run_route_prefix_test derives observed from data['routes'] into its mismatch line",
      'present = bool(_obs.data.get("routes"))' in _rp_src
      and 'observed = "pass" if present else "fail"' in _rp_src
      and "route_prefix mismatch (expected {expected}, observed {observed})" in _rp_src)
check("R-SEAM run_route_prefix_test names no node type (no NOS branch)",
      _rp is not None and not (_str_consts(_rp) & set(NOS_CONSTANTS)))
_bn = _fn.get("run_bgp_neighbor_test")
_bn_src = ast.get_source_segment(_eng_src, _bn) if _bn else ""
check("R-SEAM run_bgp_neighbor_test reads data['observed'] into its mismatch line",
      'last_obs.data.get("observed")' in _bn_src
      and "bgp neighbor mismatch (expected {expected}, observed {observed})" in _bn_src)
for fname in ("_format_test_summary", "_format_observed_state_block"):
    tree = ast.parse(inspect.getsource(getattr(T, fname)))
    check("R-SEAM render %s carries no node-type string constant" % fname,
          not (_str_consts(tree) & set(NOS_CONSTANTS)))

# --------------------------------------------------------------- R-RENDER
check("R-RENDER route_advertised_to: its observation is a failing state (test prefix not advertised)",
      sonic_obs("route_advertised_to", stdout_for("route_advertised_to")).data.get("present") is False)
check("R-RENDER route_not_advertised_to: its observation is a failing state (test prefix advertised)",
      sonic_obs("route_not_advertised_to", stdout_for("route_not_advertised_to")).data.get("present") is True)
check("R-RENDER route_present: its observation is a failing state (the absent control is not in the RIB)",
      sonic_obs("route_present", stdout_for("route_present")).data.get("present") is False)
check("R-RENDER route_absent: its observation is a failing state (the static prefix is in the RIB)",
      sonic_obs("route_absent", stdout_for("route_absent")).data.get("present") is True)
for k in INV_KINDS + ADV_KINDS + RIB_KINDS:
    stdout = stdout_for(k)
    o = sonic_obs(k, stdout)
    check("R-RENDER %s: SONiC observation collected without parse error" % k,
          not o.evidence.get("parse_error"))
    check("R-RENDER %s: rendered observed keys equal FRR's; lines equal SONiC's own block" % k,
          parity_holds(k, dict(o.data), stdout))

# ---------------------------------------------------------------- R-NEIGH
_doc = json.loads(SUMMARY)


def _set_state(d, state):
    if isinstance(d, dict):
        peers = d.get("peers")
        if isinstance(peers, dict) and NEIGHBOR in peers:
            peers[NEIGHBOR]["state"] = state
        for v in d.values():
            _set_state(v, state)


_set_state(_doc, "Established")
UP_SUMMARY = json.dumps(_doc)
_no = sonic_obs("bgp_neighbor", UP_SUMMARY)
_observed = str(_no.data.get("observed") or "down")


def neigh_line(obs_data):
    observed = str(obs_data.get("observed") or "down")
    rec = {"name": "r-bgp_neighbor", "kind": "bgp_neighbor", "from": "s1", "to": NEIGHBOR,
           "verdict": "fail", "expected": "down", "observed": observed,
           "error": "bgp neighbor mismatch (expected down, observed %s)" % observed}
    text = T._format_test_summary(_results(rec))
    return [ln for ln in text.splitlines() if ln.startswith(" - r-bgp_neighbor ")]


check("R-NEIGH bgp_neighbor: keys equal FRR's over the same bytes",
      sorted(_no.data) == frr_data_keys("bgp_neighbor", UP_SUMMARY))
check("R-NEIGH bgp_neighbor: SONiC reads the Established neighbour as up",
      _observed == "up" and not _no.evidence.get("parse_error"))
_nl = neigh_line(dict(_no.data))
check("R-NEIGH bgp_neighbor: the failed_tests line carries SONiC's observed value",
      len(_nl) == 1 and _nl[0].endswith(": bgp neighbor mismatch (expected down, observed up)"))
check("R-NEIGH bgp_neighbor: no observed: block for a test kind (R27 unchanged)",
      "    observed:" not in T._format_test_summary(_results(
          {"name": "r-bgp_neighbor", "kind": "bgp_neighbor", "verdict": "fail",
           "error": "x", "observed_state": dict(_no.data)})))

# ---------------------------------------------------------------- R-RPFX
# REQ-45D-2, founder ruling of 2026-10-05 (Decision 1 (ii)'s method): route_prefix is
# a test kind; its failure surfaces as the record's observed value in the
# failed_tests line, derived by the core from the provider's data["routes"] (R-SEAM).
def rpfx_obs(prefix):
    return S.collect(FakeRt(RIB_AFTER), "lab", "s1",
                     ObservationRequest(kind="route_prefix", params={"prefix": prefix}))


def rpfx_line(obs_data, expected):
    present = bool(obs_data.get("routes"))          # the engine's rule (R-SEAM)
    observed = "pass" if present else "fail"
    verdict = "pass" if observed == expected else "fail"
    rec = {"name": "r-route_prefix", "kind": "route_prefix", "from": "s1", "to": "",
           "verdict": verdict, "expected": expected, "observed": observed,
           "error": "" if verdict == "pass" else
           "route_prefix mismatch (expected %s, observed %s)" % (expected, observed)}
    text = T._format_test_summary(_results(rec))
    return [ln for ln in text.splitlines() if ln.startswith(" - r-route_prefix ")]


_rs, _ra = rpfx_obs(RIB_STATIC), rpfx_obs(RIB_ABSENT)
check("R-RPFX route_prefix: keys equal FRR's over the same bytes",
      sorted(_rs.data) == sorted(FRR._COLLECT_HANDLERS["route_prefix"](
          FakeRt(RIB_AFTER), "lab", "s1",
          ObservationRequest(kind="route_prefix", params={"prefix": RIB_STATIC})).data))
check("R-RPFX route_prefix: SONiC reads the static prefix as present and the absent control as "
      "absent, no parse error",
      bool(_rs.data.get("routes")) and not _ra.data.get("routes")
      and not _rs.evidence.get("parse_error") and not _ra.evidence.get("parse_error"))
_rl_s = rpfx_line(dict(_rs.data), "fail")
_rl_a = rpfx_line(dict(_ra.data), "pass")
check("R-RPFX route_prefix: the failed_tests line carries SONiC's observed value (static prefix, expect fail)",
      len(_rl_s) == 1 and _rl_s[0].endswith(": route_prefix mismatch (expected fail, observed pass)"))
check("R-RPFX route_prefix: the failed_tests line carries SONiC's observed value (absent control, expect pass)",
      len(_rl_a) == 1 and _rl_a[0].endswith(": route_prefix mismatch (expected pass, observed fail)"))
check("R-RPFX route_prefix: no observed: block for a test kind (R27 unchanged)",
      "    observed:" not in T._format_test_summary(_results(
          {"name": "r-route_prefix", "kind": "route_prefix", "verdict": "fail",
           "error": "x", "observed_state": dict(_rs.data)})))

# ------------------------------------------------------------------- R-NV
for k in INV_KINDS + ADV_KINDS + RIB_KINDS:
    stdout = stdout_for(k)
    data = dict(sonic_obs(k, stdout).data)
    victim = sorted(data)[0]
    dropped = {kk: vv for kk, vv in data.items() if kk != victim}
    renamed = {(kk + "_x" if kk == victim else kk): vv for kk, vv in data.items()}
    for label, mutant in (("key-drop", dropped), ("key-rename", renamed)):
        detected = not parity_holds(k, mutant, stdout)
        if detected:
            print("MUTATION-FAIL: %s %s (%s)" % (label, k, victim))
        check("R-NV %s %s is detected" % (label, k), detected)
_nd = {kk: vv for kk, vv in _no.data.items() if kk != "observed"}
_det = neigh_line(_nd) != _nl
if _det:
    print("MUTATION-FAIL: key-drop bgp_neighbor (observed)")
check("R-NV key-drop bgp_neighbor (observed) is detected", _det)
_rd = {kk: vv for kk, vv in _rs.data.items() if kk != "routes"}
_rdet = rpfx_line(_rd, "fail") != _rl_s
if _rdet:
    print("MUTATION-FAIL: key-drop route_prefix (routes)")
check("R-NV key-drop route_prefix (routes) is detected", _rdet)

# -------------------------------------------------------------- R-ENGINE
# BL-P2-4.5c-238 (REQ-45E-8; §4.5-d closure record §5 R-a): the engine's own record path.
import contextlib  # noqa: E402
import io  # noqa: E402
import re  # noqa: E402
import textwrap  # noqa: E402

import cassian_engine as E  # noqa: E402

ABSENT_NEIGHBOR = "10.255.255.1"    # not in the captured summary: last_error is filled
_V21_ANCHOR = ('            st_norm = str(observed_state.get("state") or "").strip().lower()\n'
               '            predicate_ok = bool(observed_state.get("peer_present") and st_norm == "established")\n')


def _eng_seg(src, name):
    tree = ast.parse(src)
    lines = src.splitlines(keepends=True)
    defs = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == name]
    if len(defs) != 1:
        return None
    return textwrap.dedent("".join(lines[defs[0].lineno - 1:defs[0].end_lineno]))


def _wait_step(meta, wait_type, observed, verdict, expect):
    return {"type": "wait_for", "wait_type": wait_type, "wait_for": None, "expected": expect,
            "observed": observed, "verdict": verdict, "duration_ms": 12, "meta": meta}


def _render_keys(step):
    res = {"lab": "r45e8", "result": "pass", "summary": {"total": 0, "passed": 0, "failed": 0},
           "tests": [], "scenarios": [{"id": "s-r45e8", "verdict": "pass", "duration_ms": 12, "steps": [step]}]}
    line = [ln for ln in T._format_test_summary(res).splitlines() if "type=bgp_session_up" in ln]
    return sorted(set(re.findall(r"(\w+)=", line[0]))) if len(line) == 1 else None


def engine_wait(eng_src, ntype="sonic-vm"):
    """bgp_session_up through the given engine source's own scenario wait path, on a node of
    ntype reading the captured summary. Returns (recorded observed_state, rendered keys), or
    (None, None) when the path cannot be extracted or raises."""
    ns = dict(E.__dict__)
    ns.update(topo={"nodes": [{"name": "s1", "type": ntype}]}, rt=FakeRt(SUMMARY), lab="lab")
    try:
        for name in ("_evaluate_invariant_attempt", "wait_for_predicate"):
            seg = _eng_seg(eng_src, name)
            if seg is None:
                return None, None
            exec(compile(seg, "<R-ENGINE:%s>" % name, "exec"), ns)
        w = {"type": "bgp_session_up", "from": "s1", "neighbor": ABSENT_NEIGHBOR, "expect": "fail",
             "timeout": 1, "interval_s": 0.05}
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            wt, _ex, observed, _dur, meta, verdict = ns["wait_for_predicate"](w)
    except Exception:  # noqa: BLE001 -- an engine that cannot run the path fails the leg
        return None, None
    ostate = (meta.get("evidence") or {}).get("observed_state")
    return ostate, _render_keys(_wait_step(meta, wt, observed, verdict, "fail"))


def engine_leg_ok(eng_src):
    ostate, rkeys = engine_wait(eng_src)
    return (isinstance(ostate, dict) and sorted(ostate) == _FRR_KEYS
            and rkeys is not None and rkeys == _REF_KEYS)


_FRR_DATA = FRR._COLLECT_HANDLERS["bgp_session_up"](
    FakeRt(SUMMARY), "lab", "s1",
    ObservationRequest(kind="bgp_session_up", params={"neighbor": ABSENT_NEIGHBOR})).data
_FRR_KEYS = sorted(_FRR_DATA)
_REF_KEYS = _render_keys(_wait_step({"type": "bgp_session_up", "from": "s1", "succeeded": False,
                                     "evidence": {"observed_state": dict(_FRR_DATA)}},
                                    "bgp_session_up", "fail", "pass", "fail"))
_ENG_SRC_R = open(E.__file__, encoding="utf-8").read()
check("R-ENGINE FRR's handler fills last_error for the absent neighbour, and a record built from "
      "FRR's own data renders it", bool(str(_FRR_DATA.get("last_error") or "").strip())
      and _REF_KEYS is not None and "last_error" in _REF_KEYS)
_os, _rk = engine_wait(_ENG_SRC_R)
check("R-ENGINE the engine's own scenario record for a SONiC observation carries FRR's keys "
      "and renders FRR's keys through _format_test_summary", engine_leg_ok(_ENG_SRC_R))
for _tag, _ins in (
        ("V21a", '            if str(_nos_ntype(topo, src)).startswith("son"):\n'
                 '                observed_state.pop("last_error", None)\n'),
        ("V21b", '            observed_state.pop("last_error", None)\n')):
    _ok_anchor = _ENG_SRC_R.count(_V21_ANCHOR) == 1
    _mut = _ENG_SRC_R.replace(_V21_ANCHOR, _ins + _V21_ANCHOR) if _ok_anchor else None
    _det = _ok_anchor and not engine_leg_ok(_mut)
    if _det:
        print("MUTATION-FAIL: %s (last_error dropped after the copy)" % _tag)
    check("R-ENGINE NV %s is detected by the engine-path leg" % _tag, _det)

# ---------------------------------------------------------------- R-EVPN
# §4.5-e addendum 01, rules B24 and B26 (rows 73, 74 and 77's engine-path render; the founder's ruling of 2026-11-24,
# 10:38: the lab-free leg of rows 73 and 74 is RENDER's). Lands with rule B26, which declares the kinds. Inputs: the
# COLL captures of tests/fixtures/sonic-4_5e-add01/ (route JSON [005], [014]; route text [015]; the running
# configuration [017]). The engine's own run_invariant_test (cmd_test's nested functions, extracted from the shipped
# engine source as tests/unusable_read_sweep_proof.py does) evaluates a failing check on a sonic-vm vantage and,
# over the same bytes, on an frr vantage; the failed record renders through _format_test_summary.
# COVERAGE LIMIT (PBE-P2-8): one image's captures; the engine's observed_state for these kinds is core-built from the
# evidence entries (filtered to declared host MACs), so the parity shown is of that payload, not of _obs.data.
FIX4 = os.path.join(_HERE, "fixtures", "sonic-4_5e-add01")


def load4(name):
    with open(os.path.join(FIX4, name), encoding="utf-8") as fh:
        return fh.read()


EVPN_RT_CONV = load4("evpn_route_converged.out")       # [005]: h1's MAC present in VNI 10100
EVPN_RT_WDRN = load4("evpn_route_mac_withdrawn.out")    # [014]: h1's MAC withdrawn
EVPN_TXT_WDRN = load4("evpn_route_text_mac_withdrawn.out")   # [015]
EVPN_RUNCFG = load4("evpn_running_config_block.out")    # [017]: the EVPN block present
EVPN_H1, EVPN_H2, EVPN_VNI, EVPN_NOVNI = "00:11:22:33:48:01", "00:11:22:33:48:02", 10100, 10200
# kind -> (route JSON, the test's declared fields): each a failing check (expect pass)
EVPN_CASES = {
    "evpn_vni_route_present": (EVPN_RT_CONV, {"vni": EVPN_NOVNI}),             # row 73: VNI 10200 never configured
    "evpn_mac_route_present": (EVPN_RT_WDRN, {"mac": EVPN_H1, "vni": EVPN_VNI}),  # row 74: h1's MAC withdrawn
}


class EvpnRt:
    """Answers by argv: the running configuration ([017]), the route JSON read and the route text read ([015]);
    records (node, argv)."""

    def __init__(self, route_json):
        self.route_json, self.calls = route_json, []

    def exec(self, lab, node, argv, check=False, **_kw):
        self.calls.append((node, list(argv)))
        cmd = " ".join(argv)
        out = (EVPN_RUNCFG if "running-config" in cmd else self.route_json if cmd.endswith("route json")
               else EVPN_TXT_WDRN if cmd.endswith("l2vpn evpn route") else "")
        return SimpleNamespace(returncode=0, stdout=out, stderr="banner")


def _ct_children(src):
    tree = ast.parse(src)
    lines = src.splitlines(keepends=True)
    ct = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "cmd_test"]
    if len(ct) != 1:
        return {}
    return {n.name: textwrap.dedent("".join(lines[n.lineno - 1:n.end_lineno]))
            for n in ct[0].body if isinstance(n, ast.FunctionDef)}


_CT_CHILDREN = _ct_children(_ENG_SRC_R)


def engine_evpn(kind, ntype):
    """The engine's own record for a failing `kind` on an `ntype` vantage s1, over EVPN_CASES' bytes."""
    route_json, fields = EVPN_CASES[kind]
    rt, cap = EvpnRt(route_json), {}
    ns = dict(E.__dict__)
    for name, seg in _CT_CHILDREN.items():
        try:
            exec(compile(seg, "<R-EVPN:%s>" % name, "exec"), ns)
        except Exception:  # noqa: BLE001 -- a child the harness does not need
            pass
    ns.update(rt=rt, lab="lab", record_test=lambda **kw: cap.update(kw),
              topo={"name": "r-evpn", "nodes": [{"name": "s1", "type": ntype}, {"name": "l2", "type": "frr"},
                                                {"name": "h1", "type": "host", "mac": EVPN_H1},
                                                {"name": "h2", "type": "host", "mac": EVPN_H2}],
                    "links": [{"endpoints": ["l2:eth1", "s1:eth1"], "ipv4": ["10.0.0.0/31", "10.0.0.1/31"]}]},
              retry_until=lambda to, iv, fn: (lambda r: (r[0], r[1], 1, 0))(fn()))
    t = dict({"name": "r-" + kind, "kind": "invariant", "type": kind, "src": "s1", "expect": "pass",
              "timeout_s": 0}, **fields)
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            ns["run_invariant_test"](test_name="r-" + kind, src="s1", t=t, record_fn=lambda **kw: cap.update(kw))
    except BaseException as exc:  # noqa: BLE001 -- recorded, the leg fails
        cap["_raised"] = repr(exc)
    return cap, rt


def evpn_render(cap):
    """The record as results.json carries it, rendered; returns (summary text, observed block)."""
    rec = {"name": cap.get("name"), "kind": cap.get("kind"), "from": cap.get("src"), "to": cap.get("dst"),
           "expected": cap.get("expected"), "observed": cap.get("observed"), "verdict": cap.get("verdict"),
           "duration_ms": 0, "error": cap.get("error"), "evidence": cap.get("evidence"), "meta": cap.get("meta"),
           "observed_state": cap.get("observed_state"), "observed_state_truncated": False}
    text = T._format_test_summary(_results(rec))
    return text, rendered_block(text)[0]


def evpn_leg_ok(kind, cap, rt, frr_block):
    """Rows 73, 74: the SONiC vantage's failed record renders observed state, from SONiC's own read (the read-back
    of rule B22, which only SONiC's provider makes, then the route read, both on s1). Row 77: the rendered block
    equals the one the engine renders for the frr vantage over the same bytes."""
    text, block = evpn_render(cap)
    os_ = cap.get("observed_state") or {}
    nodes = {n for n, _a in rt.calls}
    return (cap.get("verdict") == "fail" and "_raised" not in cap and bool(block)
            and os_.get("source_node") == "s1" and os_.get("type") == kind
            and rt.calls and rt.calls[0][1] == list(S._EVPN_RUNNING_CONFIG_ARGV) and nodes == {"s1"}
            and ["vtysh", "-c", "show bgp l2vpn evpn route json"] in [a for _n, a in rt.calls]
            and block == frr_block)


for _k in EVPN_CASES:
    _fcap, _frt = engine_evpn(_k, "frr")
    _ftext, _fblock = evpn_render(_fcap)
    check("R-EVPN %s: on an frr vantage over the same bytes, the engine fails the check and renders observed state "
          "(the reference)" % _k, _fcap.get("verdict") == "fail" and bool(_fblock)
          and all(" ".join(a) != "vtysh -c show running-config bgpd" for _n, a in _frt.calls))
    _scap, _srt = engine_evpn(_k, "sonic-vm")
    check("R-EVPN %s: on the sonic-vm vantage the engine's own failed record renders observed state, from SONiC's "
          "read on s1 (the read-back first, then the route read), and the block equals the frr vantage's over the "
          "same bytes (rows %s, 77)" % (_k, "73" if _k == "evpn_vni_route_present" else "74"),
          evpn_leg_ok(_k, _scap, _srt, _fblock))
    # R-NV for R-EVPN: an FRR-vantage record (no read-back), a record whose source node is the FRR leaf, and a block
    # with the routes dropped are each detected.
    _wrong_node = dict(_scap, observed_state=dict(_scap.get("observed_state") or {}, source_node="l2"))
    _no_routes = dict(_scap, observed_state=dict(_scap.get("observed_state") or {}, evpn_routes=[]))
    _nv = (not evpn_leg_ok(_k, _fcap, _frt, _fblock), not evpn_leg_ok(_k, _wrong_node, _srt, _fblock),
           bool((_scap.get("observed_state") or {}).get("evpn_routes")) and not evpn_leg_ok(_k, _no_routes, _srt, _fblock))
    for _lbl, _d in zip(("the FRR vantage's own run", "source_node the FRR leaf", "evpn_routes dropped"), _nv):
        if _d:
            print("MUTATION-FAIL: R-EVPN %s %s" % (_k, _lbl))
    check("R-NV R-EVPN %s: the FRR vantage's own run, a source node that is the FRR leaf, and dropped routes are each "
          "detected" % _k, all(_nv))

# ---------------------------------------------------------------- R-SESS
# §4.5-e addendum 01, rule B27 (row 85; REQ-45E-85, S2-5; rulings 45E-S21-R6, 45E-S23-R2 and -R4): the engine's own
# run_invariant_test (cmd_test's nested functions, as R-EVPN extracts them) evaluates evpn_bgp_session_up on an frr
# vantage s1 toward l2, over summary and neighbour reads in FRR's form. The request's peer_ips hold l2's address,
# 10.0.0.0, whichever endpoint the link lists first (R-ORDER, below).
# COVERAGE LIMIT (PBE-P2-8): synthetic JSON in FRR's documented form, not a capture (45E-S21-R7; the not-negotiated
# neighbour JSON was not captured from a node, D31); the frr vantage only -- the payload's lookup is engine-side and the
# same for both providers (B27), and the providers' entries are EM's, COLL's and KINDS'.
SESS_PEER, SESS_IP = "l2", "10.0.0.0"
SESS_KEYS = ["last_reset_reason", "peer", "source_node", "state", "type"]   # schema v1.5 §4.2's five (row 85)
SESS_LINK = [{"endpoints": ["l2:eth1", "s1:eth1"], "ipv4": ["10.0.0.0/31", "10.0.0.1/31"]}]
SESS_LINK_VANTAGE_FIRST = [{"endpoints": ["s1:eth1", "l2:eth1"], "ipv4": ["10.0.0.1/31", "10.0.0.0/31"]}]
SESS_NBR_ARGV = ["vtysh", "-c", "show bgp neighbors %s json" % SESS_IP]


def sess_summary(peers):
    return json.dumps({"routerId": "10.0.0.1", "as": 65001, "peers": peers})


def sess_neighbor(value):
    return json.dumps({SESS_IP: {"neighborCapabilities": {"multiprotocolExtensions": {"l2VpnEvpn": {value: True}}}}})


class SessRt:
    """Answers by argv: FRR's EVPN summary read and its neighbour read for 10.0.0.0; records (node, argv)."""

    def __init__(self, summary, neighbor):
        self.summary, self.neighbor, self.calls = summary, neighbor, []

    def exec(self, lab, node, argv, check=False, **_kw):
        self.calls.append((node, list(argv)))
        out = (self.summary if list(argv) == ["vtysh", "-c", "show bgp l2vpn evpn summary json"]
               else (self.neighbor or "") if list(argv) == SESS_NBR_ARGV else "")
        return SimpleNamespace(returncode=0, stdout=out, stderr="banner")


def engine_sess(summary, neighbor, links=SESS_LINK, children=None):
    """The engine's own record for evpn_bgp_session_up (expect pass) on the frr vantage s1 toward l2."""
    rt, cap = SessRt(summary, neighbor), {}
    ns = dict(E.__dict__)
    for name, seg in (_CT_CHILDREN if children is None else children).items():
        try:
            exec(compile(seg, "<R-SESS:%s>" % name, "exec"), ns)
        except Exception:  # noqa: BLE001 -- a child the harness does not need
            pass
    ns.update(rt=rt, lab="lab", record_test=lambda **kw: cap.update(kw),
              topo={"name": "r-sess", "nodes": [{"name": "s1", "type": "frr"}, {"name": "l2", "type": "frr"}],
                    "links": links},
              retry_until=lambda to, iv, fn: (lambda r: (r[0], r[1], 1, 0))(fn()))
    t = {"name": "r-sess", "kind": "invariant", "type": "evpn_bgp_session_up", "src": "s1", "peer": SESS_PEER,
         "expect": "pass", "timeout_s": 0}
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            ns["run_invariant_test"](test_name="r-sess", src="s1", t=t, record_fn=lambda **kw: cap.update(kw))
    except BaseException as exc:  # noqa: BLE001 -- recorded, the leg fails
        cap["_raised"] = repr(exc)
    return cap, rt


# label -> (summary, neighbour read, links, the rendered state, whether the neighbour read is made)
SESS_CASES = {
    "an Established peer whose family is not negotiated":
        (sess_summary({SESS_IP: {"remoteAs": 65002, "state": "Established"}}), sess_neighbor("advertised"),
         SESS_LINK, "NoNeg", True),
    "an Idle peer whose entry carries no peerName, found by its neighbor":
        (sess_summary({SESS_IP: {"remoteAs": 65002, "state": "Idle"}}), None, SESS_LINK, "Idle", False),
    "a peer absent from the read":
        (sess_summary({}), None, SESS_LINK, "Unknown", False),
    "another peer only, Established":
        (sess_summary({"192.0.2.250": {"remoteAs": 65009, "state": "Established"}}), None, SESS_LINK, "Unknown", False),
    # §4.5-g WI-16 (row BL-P2-S1D2-38): this case expected Unknown, the defect's own result. The peer is Idle.
    "an Idle peer found by its neighbor on a link that lists the vantage first":
        (sess_summary({SESS_IP: {"remoteAs": 65002, "state": "Idle"}}), None, SESS_LINK_VANTAGE_FIRST, "Idle",
         False),
}


def sess_ok(cap, rt, want, nbr_read):
    """Row 85: a failed check (not a collection failure) whose observed_state reads `want`, with the five keys, and
    whose rendered block shows it; the neighbour read made only where B27 makes it."""
    os_ = cap.get("observed_state") or {}
    _text, block = evpn_render(cap)
    return (cap.get("verdict") == "fail" and "_raised" not in cap
            and "read_unusable" not in (cap.get("evidence") or {})
            and sorted(os_) == SESS_KEYS and os_.get("state") == want
            and os_.get("peer") == SESS_PEER and os_.get("source_node") == "s1"
            and ("      state: %s" % want) in block
            and (SESS_NBR_ARGV in [a for _n, a in rt.calls]) == nbr_read)


def sess_results(children=None):
    out = {}
    for _lbl, (_sum, _nbr, _links, _want, _read) in SESS_CASES.items():
        _cap, _rt = engine_sess(_sum, _nbr, _links, children)
        out[_lbl] = (_cap, _rt, sess_ok(_cap, _rt, _want, _read))
    return out


_SESS = sess_results()
for _lbl, (_cap, _rt, _ok) in _SESS.items():
    check("R-SESS row 85: a failed evpn_bgp_session_up on %s renders state %s, with observed_state's five keys "
          "(rule B27, S2-5)" % (_lbl, SESS_CASES[_lbl][3]), _ok)
_ccap, _crt = engine_sess(sess_summary({SESS_IP: {"remoteAs": 65002, "state": "Established"}}),
                          sess_neighbor("advertisedAndReceived"))
check("R-SESS control: an Established peer whose family is negotiated passes, after the summary and the neighbour read",
      _ccap.get("verdict") == "pass" and "_raised" not in _ccap
      and [a for _n, a in _crt.calls] == [["vtysh", "-c", "show bgp l2vpn evpn summary json"], SESS_NBR_ARGV])

# R-NV for R-SESS: each mutant is the shipped engine source with one line changed, its cmd_test children rebuilt.
_SESS_MUTANTS = (
    ("the payload's second arm removed (peerName alone)",
     "                if _matched is None and any(", "                if False and any(",
     "an Idle peer whose entry carries no peerName, found by its neighbor"),
    ("the NoNeg line removed",
     '                        state_value = "NoNeg"\n', "                        pass\n",
     "an Established peer whose family is not negotiated"),
)
_snv = []
for _lbl, _old, _new, _case in _SESS_MUTANTS:
    _hit = False
    if _ENG_SRC_R.count(_old) == 1:
        _mres = sess_results(_ct_children(_ENG_SRC_R.replace(_old, _new)))
        _hit = not _mres[_case][2]
    if _hit:
        print("MUTATION-FAIL: R-SESS %s" % _lbl)
    _snv.append(_hit)
check("R-NV R-SESS: the payload's second arm removed and the NoNeg line removed are each detected", all(_snv))

# ---------------------------------------------------------------- R-ROUTE
# §4.5-g WI-16 (C4-F1; DC v2.1 §13(c); schema v1.5 §4.3): a failed must-not on route_present recorded `routes: []`
# although the route was there. The engine's own run_invariant_test, on both vantages, over the captured RIB read.


class RibRt:
    """Answers every read with the captured RIB; records (node, argv)."""

    def __init__(self):
        self.calls = []

    def exec(self, lab, node, argv, check=False, **_kw):
        self.calls.append((node, list(argv)))
        return SimpleNamespace(returncode=0, stdout=RIB_AFTER, stderr="banner")


def engine_children(children):
    ns = dict(E.__dict__)
    for name, seg in (_CT_CHILDREN if children is None else children).items():
        try:
            exec(compile(seg, "<R-WI16:%s>" % name, "exec"), ns)
        except Exception:  # noqa: BLE001 -- a child the harness does not need
            pass
    return ns


def engine_route(kind, ntype, prefix, expect, children=None):
    rt, cap = RibRt(), {}
    ns = engine_children(children)
    ns.update(rt=rt, lab="lab", record_test=lambda **kw: cap.update(kw),
              topo={"name": "r-route", "nodes": [{"name": "s1", "type": ntype}], "links": []},
              retry_until=lambda to, iv, fn: (lambda r: (r[0], r[1], 1, 0))(fn()))
    t = {"name": "r-route", "kind": "invariant", "type": kind, "src": "s1", "node": "s1", "prefix": prefix,
         "expect": expect, "timeout_s": 0}
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            ns["run_invariant_test"](test_name="r-route", src="s1", t=t, record_fn=lambda **kw: cap.update(kw))
    except BaseException as exc:  # noqa: BLE001 -- recorded, the leg fails
        cap["_raised"] = repr(exc)
    return cap


def routes_shown(cap):
    """What the rendered block gives under `routes`: the text after its key, joined to the list lines below it."""
    block = evpn_render(cap)[1]
    at = [i for i, ln in enumerate(block) if ln.strip().startswith("routes:")]
    if len(at) != 1:
        return None
    ind = len(block[at[0]]) - len(block[at[0]].lstrip())
    tail = []
    for ln in block[at[0] + 1:]:
        if len(ln) - len(ln.lstrip()) <= ind:
            break
        tail.append(ln.strip())
    return " ".join([block[at[0]].strip()] + tail)


def route_ok(kind, prefix, expect, cap):
    """The four-quadrant verdict, and, on a failure, `routes` holding the prefix exactly when it was found."""
    found = prefix == RIB_STATIC
    holds = found if kind == "route_present" else not found
    if "_raised" in cap or cap.get("verdict") != ("pass" if holds == (expect == "pass") else "fail"):
        return False
    if (cap.get("meta") or {}).get("present") is not found:
        return False
    os_ = cap.get("observed_state")
    if cap["verdict"] == "pass":
        return os_ is None
    routes = (os_ or {}).get("routes")
    shown = routes_shown(cap)
    return (isinstance(routes, list) and [r.get("prefix") for r in routes] == ([prefix] if found else [])
            and os_.get("prefix") == prefix and shown is not None
            and (prefix in shown if found else shown == "routes: []"))


for _k in RIB_KINDS:
    for _p in (RIB_STATIC, RIB_ABSENT):
        check("R-ROUTE %s, the route %s: on frr and on sonic-vm, under both expects, the verdict is right and a failed "
              "record shows the route exactly when it was found" % (_k, "there" if _p == RIB_STATIC else "not there"),
              all(route_ok(_k, _p, _e, engine_route(_k, _n, _p, _e)) for _n in ("frr", "sonic-vm")
                  for _e in ("pass", "fail")))

# ---------------------------------------------------------------- R-ORDER
# §4.5-g WI-16 (row BL-P2-S1D2-38; REQ-45E-85's peer_ips): the peer's address is the one at the peer's own position in
# the link. One network, its link written both ways round, `ipv4` turned round with `endpoints` as
# cassian_model.build_node_links pairs them.
ORDER_PEER_IP = "198.51.100.60"      # the captured session's peer (tests/fixtures/sonic-4_5e-add01)
ORDER_OWN_IP = "198.51.100.61"
_PEER_END, _OWN_END = ("l2:eth1", ORDER_PEER_IP + "/31"), ("s1:eth1", ORDER_OWN_IP + "/31")
ORDER_LINKS = {
    label: [{"endpoints": [a[0], b[0]], "ipv4": [a[1], b[1]]}]
    for label, a, b in (("the peer first", _PEER_END, _OWN_END), ("the node first", _OWN_END, _PEER_END))
}


def _order_down():
    doc = json.loads(load4("evpn_summary_negotiated.out"))
    doc["peers"][ORDER_PEER_IP]["state"] = "Active"
    return json.dumps(doc)


# state -> (summary, neighbour read, whether the session is up with the family, the state a failed check shows)
ORDER_STATES = {
    "up": (load4("evpn_summary_negotiated.out"), load4("evpn_neighbor_negotiated.out"), True, "Established"),
    "up without the EVPN family": (load4("evpn_summary_not_negotiated.out"),
                                   load4("evpn_neighbor_not_negotiated.out"), False, "NoNeg"),
    "down": (_order_down(), "{}", False, "Active"),
}


class OrderRt:
    """Answers by argv: the guest's running configuration, the EVPN summary, the neighbour read; records the calls."""

    def __init__(self, state):
        self.summary, self.neighbour, self.calls = ORDER_STATES[state][0], ORDER_STATES[state][1], []

    def exec(self, lab, node, argv, check=False, **_kw):
        cmd = " ".join(argv)
        self.calls.append((node, cmd))
        out = (EVPN_RUNCFG if "running-config" in cmd else self.summary if "summary" in cmd
               else self.neighbour if "neighbor" in cmd else "")
        return SimpleNamespace(returncode=0, stdout=out, stderr="")


def _order_ns(ntype, order, rt, cap, children):
    ns = engine_children(children)
    topo = {"name": "r-order", "nodes": [{"name": "s1", "type": ntype}, {"name": "l2", "type": "frr"}],
            "links": json.loads(json.dumps(ORDER_LINKS[order]))}
    ns.update(rt=rt, lab="lab", record_test=lambda **kw: cap.update(kw), topo=topo)
    return ns


def order_check(ntype, order, state, expect, children=None):
    """(record without its duration, calls) of the engine's own evpn_bgp_session_up on s1 toward l2."""
    rt, cap = OrderRt(state), {}
    ns = _order_ns(ntype, order, rt, cap, children)
    ns["retry_until"] = lambda to, iv, fn: (lambda r: (r[0], r[1], 1, 0))(fn())
    t = {"name": "r-order", "kind": "invariant", "type": "evpn_bgp_session_up", "src": "s1", "peer": "l2",
         "expect": expect, "timeout_s": 0}
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            ns["run_invariant_test"](test_name="r-order", src="s1", t=t, record_fn=lambda **kw: cap.update(kw))
    except BaseException as exc:  # noqa: BLE001 -- recorded, the leg fails
        cap["_raised"] = repr(exc)
    return {k: v for k, v in cap.items() if k != "duration_ms"}, rt.calls


def order_wait(ntype, order, state, expect, children=None):
    """The verdict of a scenario's wait_for on the same check, or RAISE when the step stops on its read."""
    rt = OrderRt(state)
    ns = _order_ns(ntype, order, rt, {}, children)
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return ns["wait_for_predicate"]({"type": "evpn_bgp_session_up", "from": "s1", "peer": "l2",
                                             "expect": expect, "timeout": 1, "interval_s": 0.2})[5]
    except Exception:  # noqa: BLE001 -- the scenario runner records a raised wait as a failed step
        return "RAISE"


def order_cell(ntype, state, expect, children=None):
    """Both orders right, equal, and, on a failure, showing the peer's own state."""
    _s, _n, holds, shown = ORDER_STATES[state]
    want = "pass" if holds == (expect == "pass") else "fail"
    got = {o: order_check(ntype, o, state, expect, children) for o in ORDER_LINKS}
    recs = [r for r, _c in got.values()]
    if any("_raised" in r or r.get("verdict") != want for r in recs) or got["the peer first"] != got["the node first"]:
        return False
    if want == "pass":
        return all(r.get("observed_state") is None for r in recs)
    return all((r.get("observed_state") or {}).get("state") == shown
               and ("      state: %s" % shown) in evpn_render(r)[1] for r in recs)


def order_wait_cell(ntype, state, expect, children=None):
    want = "pass" if ORDER_STATES[state][2] == (expect == "pass") else "fail"
    return [order_wait(ntype, o, state, expect, children) for o in ORDER_LINKS] == [want, want]


_ol = [M.build_node_links({"nodes": [{"name": "s1"}, {"name": "l2"}], "links": ORDER_LINKS[o]})["s1"][0]
       for o in ORDER_LINKS]
check("R-ORDER the two links describe one network: s1 holds %s and faces %s in both (cassian_model.build_node_links)"
      % (ORDER_OWN_IP, ORDER_PEER_IP), all((x["ip"], x["peer_ip"]) == (ORDER_OWN_IP + "/31", ORDER_PEER_IP) for x in _ol))
for _n in ("frr", "sonic-vm"):
    for _st in ORDER_STATES:
        check("R-ORDER %s, the session %s: evpn_bgp_session_up gives the right verdict, and one and the same record in "
              "both orders of the link's endpoints, under both expects; a failure shows %s"
              % (_n, _st, ORDER_STATES[_st][3]), all(order_cell(_n, _st, _e) for _e in ("pass", "fail")))
        check("R-ORDER %s, the session %s: a scenario's wait_for gives the right result in both orders, under both "
              "expects" % (_n, _st), all(order_wait_cell(_n, _st, _e) for _e in ("pass", "fail")))

# R-NV for R-ROUTE and R-ORDER: the shipped engine source with each repair undone, its cmd_test children rebuilt.
# R-ORDER's place is the shared lookup of a peer's addresses (Phase 2 pre-main repairs WI-8; B25), a function of the module,
# so the undone one is defined in front of the child that calls it.
_LOOKUP, _AT = "_peer_declared_ips", "given.append(ips[1 - ends.index(node)])"
_look_src = "".join(ast.get_source_segment(_ENG_SRC_R, n) or "" for n in ast.parse(_ENG_SRC_R).body
                    if isinstance(n, ast.FunctionDef) and n.name == _LOOKUP)
_child = _CT_CHILDREN.get("_evpn_session_peer_ips", "")
_oc = (dict(_CT_CHILDREN, _evpn_session_peer_ips=_look_src.replace(_AT, "given.append(ips[0])") + "\n\n" + _child)
       if _look_src.count(_AT) == 1 and _child.count(_LOOKUP + "(") == 1 else None)
_ROUTES_LINE = "                routes_value: list = [\n"
_undo_route = (_ENG_SRC_R.replace(_ROUTES_LINE, '                routes_value: list = [] if inv_type == "route_present" '
                                  "else [\n") if _ENG_SRC_R.count(_ROUTES_LINE) == 1 else None)
_det_r = _undo_route is not None and not route_ok("route_present", RIB_STATIC, "fail", engine_route(
    "route_present", "sonic-vm", RIB_STATIC, "fail", _ct_children(_undo_route)))
_det_o = (_oc is not None and not order_cell("frr", "up", "fail", _oc)
          and not order_wait_cell("sonic-vm", "up", "pass", _oc))
for _lbl, _d in (("R-ROUTE route_present's routes empty in every failure", _det_r),
                 ("R-ORDER the lookup reading the link's first address", _det_o)):
    if _d:
        print("MUTATION-FAIL: %s" % _lbl)
check("R-NV R-ROUTE, R-ORDER: each repair undone in the engine's source is detected", _det_r and _det_o)

# ---------------------------------------------------------------- summary
for name, ok in checks:
    print(("[PASS] " if ok else "[FAIL] ") + name)
print("=" * 60)
print("cases: %d" % len(checks))
_failed = [n for n, ok in checks if not ok]
print("RESULT: " + ("PASS" if not _failed else "FAIL (%d)" % len(_failed)))
sys.exit(0 if not _failed else 1)
