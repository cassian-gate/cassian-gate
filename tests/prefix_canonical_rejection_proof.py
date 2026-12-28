#!/usr/bin/env python3
"""prefix_canonical_rejection_proof.py -- Phase 2 pre-main repairs (REQ-PMR-1 to -5, -31; B01 to B05; PO-1, PO-2).

DOCTRINE SURFACES THIS SCRIPT OWNS: Doctrine §1.6 and §2.7 (hard failure on bad authoritative input), as to one kind of
input: a prefix that can be read two ways. The topology says `192.0.2.0`, the network holds `192.0.2.0/24`, and a must-not
read as a /32 passed (row BL-P2-4.5c-249).

EXISTING OWNERS OF THE REST: tests/unusable_read_sweep_proof.py, what a check with a masked prefix does with the route
there (leg K MASK) and what one with an IPv6 prefix does (leg V6); tests/scenario_isolation_proof.py, that a refused
`cassian run` leaves a lab alone.

HOW. Lab-free, red or green. The model's and the scenarios' validators run in this process on topologies made here; legs CMD
and EXIT run the commands themselves, in a temporary folder, with stand-ins for `sudo`, `containerlab` and `docker` that
write their call down and fail. A command that is not refused starts nothing, and its calls show that it went on.

THE PLACES: 14. The nine checks that take a `prefix`, the three `wait_for` types that take one, the fault
`prefix_blackhole`, and `ospf.networks` on an frr node.

LEGS
  SET    The nine checks are the catalogue's checks with a parameter of type `cidr`; the three waits are the types that
         refuse a wait without a `prefix`, asked of every type the refusal of an unknown type names.
  FORM   Every place against every form: a missing mask, host bits, surrounding space, a netmask, a hostmask, a padded
         mask, IPv6 in four spellings, and a value that is no prefix. Each is refused, exit 2, with the text whole
         (U-1 to U-3, U-5, U-18, U-19); a canonical IPv6 prefix still validates in the nine checks (B05); a value that is
         no prefix keeps the text it had, except in the fault, which refused nothing (U-4, U-19).
  ADMIT  Every place admits a network with its mask, a /32 written out, and the default route.
  CMD    One wrong prefix in a check, and one in a wait: refused by every command that reads a topology, at exit 2, a
         `topology.resolved.yaml` and a kept lab among them, with nothing touched (REQ-PMR-1; PMR-S1-R1). For the wait,
         not `collect`, which judges no scenario, and not yet a two-run: see COVERAGE LIMITS. The control: `up` on the
         same topology with the mask goes on to deploy, and the stand-in stops it.
  EXIT   The exit goes with the text (PMR-S1-R4), read on `validate` and on `up`, which differ where a refusal is raised at
         1. A value that gets one of the new texts ends at 2 on both, also where it was refused at 1 with another text:
         U-1, U-2 and U-3 in `ospf.networks`, U-5 in a wait. A value that keeps the text it had keeps its exits, 2 and 1:
         one that is no prefix, and an IPv6 one in `ospf.networks`.
  ONE    One definition (REQ-PMR-3): the function is defined once, in the model; each of the 14 places hands it the value
         as written, and with the function taken out each admits a missing mask again. `_normalize_prefix` answers as it
         did.
  DET    The same input gives the same bytes twice.

NON-VACUITY. FORM, CMD, EXIT and ONE are red on the tree before the rule. The planted mutations and their outcomes are in the
message of the commit that landed this script.

COVERAGE LIMITS (PBE-P2-8). In a two-run every refusal of a scenario still ends at exit 1, "deploy/provision failed",
because each half is judged in its own `up`; B29's check, before the hand-over, is what makes it exit 2 (WI-11). The forms
and the commands are lists by hand; `replay` is not among the commands run. A place added later is found by SET only if it
is a check of the catalogue or a `wait_for` type; a new fault or node key is not.

Run:  python3 tests/prefix_canonical_rejection_proof.py      Exit 0 = GREEN, 1 = RED.
"""
import ast
import contextlib
import copy
import io
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

import cassian  # noqa: E402,F401
import cassian_common as CM  # noqa: E402
import cassian_model as M  # noqa: E402
import cassian_tests as T  # noqa: E402
from vm_runtime_validate_rejection_proof import PMR_FRR_EXITS, pmr_commands  # noqa: E402

_FAILED, _COUNT = [], [0]


def check(name, ok, detail=""):
    _COUNT[0] += 1
    print("[%s] %s%s" % ("PASS" if ok else "FAIL", name, "" if ok or detail == "" else " -- %s" % (detail,)))
    if not ok:
        _FAILED.append(name)


GOOD = "192.0.2.0/24"
TOPO = {
    "name": "prefix-proof",
    "nodes": [{"name": "r1", "type": "frr", "asn": 65001, "router_id": "192.0.2.201", "networks": ["192.0.2.201/32"]},
              {"name": "r2", "type": "frr", "asn": 65002, "router_id": "192.0.2.202"}],
    "links": [{"endpoints": ["r1:eth1", "r2:eth1"], "ipv4": ["10.0.12.1/24", "10.0.12.2/24"]}],
    "tests": [],
}
EXTRA = {"bgp_as_path": {"as_path": "65002"}, "bgp_community": {"expected": "65001:100"}, "bgp_med_equals": {"expected": 50},
         "bgp_localpref_equals": {"expected": 100}, "route_advertised_to": {"peer": "r2"},
         "route_not_advertised_to": {"peer": "r2"}}


def with_check(cid, prefix):
    t = copy.deepcopy(TOPO)
    head = {"kind": "route_prefix"} if cid == "route_prefix" else {"kind": "invariant", "type": cid}
    t["tests"] = [dict(head, name="t1", src="r1", prefix=prefix, expect="pass", **EXTRA.get(cid, {}))]
    return t


def with_step(step):
    t = copy.deepcopy(TOPO)
    t["tests"] = [{"name": "p", "kind": "ping", "src": "r1", "dst": "r2", "expect": "pass"}]
    t["scenarios"] = [{"id": "s1", "steps": [step, {"run": "p"}]}]
    return t


def with_wait(typ, prefix):
    wait = {"type": typ, "from": "r1", "prefix": prefix, "expect": "pass", "timeout": 2, "interval_s": 1}
    more = {"route_prefix": {"src": "r1"}, "route_advertised_to": {"peer": "r2"}}
    return with_step({"wait_for": dict(wait, **more.get(typ, {}))})


def with_fault(prefix):
    return with_step({"fault": {"prefix_blackhole": {"node": "r1", "prefix": prefix}}})


def with_ospf(prefix):
    t = copy.deepcopy(TOPO)
    t["nodes"][0]["ospf"] = {"area": 0, "networks": [prefix]}
    return t


def judge(topo):
    """(exit code or None, what is printed): the validators in the order every command has them."""
    t, err, quiet = copy.deepcopy(topo), io.StringIO(), CM._QUIET_DIE
    CM._QUIET_DIE = False
    try:
        with contextlib.redirect_stderr(err):
            M.ensure_valid_topology(t)
            T.validate_scenarios(M.resolve_topology(t, topo_path=None))
        return None, ""
    except SystemExit as e:
        return e.code, err.getvalue()
    finally:
        CM._QUIET_DIE = quiet


def catalogue_checks():
    cat = json.loads((ROOT / "tests" / "fixtures" / "checks_catalogue.json").read_text(encoding="utf-8"))
    return {c["id"]: [p["name"] for p in c["parameters"]["params"] if "cidr" in p["types"]] for c in cat["checks"]
            if any("cidr" in p["types"] for p in c["parameters"]["params"])}


def wait_types():
    """(every wait_for type the refusal of an unknown one names, those of them that say a `prefix` is missing). Each type is
    given the keys it asks for, one refusal after another, and never a prefix."""
    named = re.search(r"wait_for\.type: must be one of ([\w|]+)", judge(with_wait("no_such_type", GOOD))[1])
    every, takes = set(named.group(1).split("|")) if named else set(), set()
    for t in every:
        wait = {"type": t, "from": "r1", "expect": "pass", "timeout": 2, "interval_s": 1}
        for _ in range(8):
            text = judge(with_step({"wait_for": wait}))[1]
            asked = set(re.findall(r"'(\w+)'", text.split("missing keys")[1])) if "missing keys" in text else set()
            asked |= {"src"} if "requires 'on/src'" in text else set()
            asked |= {"prefix"} if "requires 'prefix'" in text else set()
            if "prefix" in asked:
                takes.add(t)
            if "prefix" in asked or not asked:
                break
            wait.update({k: "r1" if k in ("src", "on", "from", "node") else "r2" for k in asked})
    return every, takes


CHECKS = sorted(M._PREFIX_INVARIANT_TYPES | {"route_prefix"}) if hasattr(M, "_PREFIX_INVARIANT_TYPES") else sorted(catalogue_checks())
WAITS = ("route_advertised_to", "route_prefix", "route_present")
WAIT_ONLY = "a wait_for of type '%s' is IPv4 only"
# (place, the topology with a value there, the key path a text names it by, why it takes IPv4 only or None)
PLACES = [(c, lambda p, c=c: with_check(c, p), "tests[1] (t1): %s.prefix" % c, None) for c in CHECKS]
PLACES += [("wait_for " + w, lambda p, w=w: with_wait(w, p), "scenario 's1' step[1].wait_for.prefix", WAIT_ONLY % w) for w in WAITS]
PLACES += [("the fault prefix_blackhole", with_fault, "scenario 's1' step[1].fault.prefix_blackhole.prefix",
            "the fault prefix_blackhole is IPv4 only"),
           ("ospf.networks", with_ospf, "Topology invalid: nodes[1] 'r1': 'ospf.networks'", "")]

V4 = "Valid: an IPv4 prefix with its mask, for example '192.0.2.0/24'."
HOST = "%s has host bits set. Why: it names an address inside a network, so either could be meant. Valid: '%s' for the network, or '%s' for that one address."
BARE = "%s has no mask. Why: without a mask it would be read as one address, not as a network. Valid: '%s' for that one address, or the network with its mask, for example '%s'."
FORM = "%s is not in canonical form. Why: a prefix has one valid spelling, so that what the file says is what is checked. Valid: '%s'."
FORMS = [  # (value, what its text says)
    ("192.0.2.0", lambda v: BARE % (v, "192.0.2.0/32", "192.0.2.0/24")),
    ("192.0.2.5", lambda v: BARE % (v, "192.0.2.5/32", "192.0.2.0/24")),
    (" 192.0.2.0", lambda v: BARE % (v, "192.0.2.0/32", "192.0.2.0/24")),
    ("192.0.2.5/24", lambda v: HOST % (v, "192.0.2.0/24", "192.0.2.5/32")),
    ("192.0.2.5/255.255.255.0", lambda v: HOST % (v, "192.0.2.0/24", "192.0.2.5/32")),
    (" 192.0.2.0/24", lambda v: FORM % (v, "192.0.2.0/24")),
    ("192.0.2.0/24 ", lambda v: FORM % (v, "192.0.2.0/24")),
    ("192.0.2.0/255.255.255.0", lambda v: FORM % (v, "192.0.2.0/24")),
    ("192.0.2.0/0.0.0.255", lambda v: FORM % (v, "192.0.2.0/24")),
    ("192.0.2.0/024", lambda v: FORM % (v, "192.0.2.0/24")),
]
FORMS6 = [
    ("2001:DB8::/32", lambda v: FORM % (v, "2001:db8::/32")),
    ("2001:db8:0:0::/32", lambda v: FORM % (v, "2001:db8::/32")),
    ("2001:db8::", lambda v: BARE % (v, "2001:db8::/128", "2001:db8::/64")),
    ("2001:db8::5/64", lambda v: HOST % (v, "2001:db8::/64", "2001:db8::5/128")),
]
OSPF_TODAY = "ERROR: Topology invalid: nodes[1] 'r1': has invalid CIDR %r in 'ospf.networks' (expected: canonical IPv4 CIDR, e.g. '10.0.0.0/24')\n"


def leg_set():
    cat = catalogue_checks()
    check("SET the nine checks are the catalogue's checks with a `cidr` parameter, `prefix` in each",
          sorted(cat) == CHECKS and len(CHECKS) == 9 and all(v == ["prefix"] for v in cat.values()), (sorted(cat), CHECKS))
    every, takes = wait_types()
    check("SET the three waits are the wait_for types that ask for a prefix (of %d types)" % len(every),
          len(every) > 3 and takes == set(WAITS), (sorted(every), sorted(takes)))


def leg_form():
    for place, topo, at, only in PLACES:
        for value, says in FORMS:
            check("FORM %s: %r is refused, exit 2, the text whole" % (place, value),
                  judge(topo(value)) == (2, "ERROR: %s: %s\n" % (at, says("'%s'" % value))), judge(topo(value)))
        for value, says in FORMS6 + [("2001:db8::/32", None)]:
            got = judge(topo(value))
            if only:
                want = (2, "ERROR: %s: '%s' is an IPv6 prefix. Why: %s. %s\n" % (at, value, only, V4))
            elif only == "":
                want = (1, OSPF_TODAY % value)
            else:
                want = (2, "ERROR: %s: %s\n" % (at, says("'%s'" % value))) if says else (None, "")
            check("FORM %s: IPv6 %r %s" % (place, value, "still validates (B05)" if want[0] is None else "is refused, the text whole"),
                  got == want, got)
        code, text = judge(topo("nope"))
        if only is None:
            ok = code == 1 and re.search(r"%s\.prefix must be a valid CIDR \(e\.g\. 10\.0\.0\.0/24\)\n$" % place, text)
        elif only == "":
            ok = (code, text) == (1, OSPF_TODAY % "nope")
        elif place.startswith("wait_for"):
            ok = (code, text) == (1, "ERROR: %s: invalid CIDR 'nope'\n" % at)
        else:
            ok = (code, text) == (2, "ERROR: %s: 'nope' is not a prefix. Why: the fault drops one network, and this names none. %s\n" % (at, V4))
        check("FORM %s: a value that is no prefix is refused%s" % (place, " (U-19)" if "fault" in place else " with the text it had (U-4)"),
              ok, (code, text))


def leg_admit():
    for place, topo, _at, _only in PLACES:
        for value in (GOOD, "192.0.2.5/32", "0.0.0.0/0"):
            check("ADMIT %s: %r" % (place, value), judge(topo(value)) == (None, ""), judge(topo(value)))


def leg_cmd():
    for label, bad, at in (("a check", with_check("route_present", "192.0.2.0"), "tests[1] (t1): route_present.prefix"),
                           ("a wait", with_wait("route_present", "192.0.2.0"), "scenario 's1' step[1].wait_for.prefix")):
        want = "ERROR: %s: %s\n" % (at, BARE % ("'192.0.2.0'", "192.0.2.0/32", "192.0.2.0/24"))
        got = pmr_commands(bad, bad)  # both halves of a two-run hold it: halves that differ in it are refused for that
        check("CMD the commands are those of handover §6.2 (%d)" % len(got), set(got) == set(PMR_FRR_EXITS))
        for cmd, (code, said, touched) in got.items():
            if label == "a wait" and (cmd == "collect" or "--two-run" in cmd):
                continue  # `collect` judges no scenario; a two-run does in each half's `up`, until B29's check lands (WI-11)
            check("CMD `%s` with a prefix without a mask in %s: exit 2, the text, nothing touched" % (cmd, label),
                  code == 2 and want in said and not touched, (code, said[-300:], touched))
    code, said, touched = pmr_commands(with_wait("route_present", GOOD), with_wait("route_present", GOOD), only=("up",))["up"]
    check("CMD the control: `up` with the prefix's mask goes on to `containerlab deploy`, and gets no further",
          code != 0 and any("containerlab deploy" in t for t in touched), (code, said[-300:], touched))


def leg_exit():
    ospf, wait = PLACES[-1][2], PLACES[len(CHECKS)][2]
    cases = [("U-1", with_ospf("192.0.2.5/24"), 2, "%s: %s" % (ospf, HOST % ("'192.0.2.5/24'", "192.0.2.0/24", "192.0.2.5/32"))),
             ("U-2", with_ospf("192.0.2.0"), 2, "%s: %s" % (ospf, BARE % ("'192.0.2.0'", "192.0.2.0/32", "192.0.2.0/24"))),
             ("U-3", with_ospf(" 192.0.2.0/24"), 2, "%s: %s" % (ospf, FORM % ("' 192.0.2.0/24'", "192.0.2.0/24"))),
             ("the text it had, no prefix", with_ospf("nope"), 1, (OSPF_TODAY % "nope")[7:-1]),
             ("the text it had, IPv6", with_ospf("2001:db8::/32"), 1, (OSPF_TODAY % "2001:db8::/32")[7:-1])]
    cases = [("`ospf.networks`, " + n, t, up, text) for n, t, up, text in cases]
    cases += [("a wait, U-5", with_wait("route_present", "2001:db8::/32"), 2,
               "%s: '2001:db8::/32' is an IPv6 prefix. Why: %s. %s" % (wait, WAIT_ONLY % "route_present", V4)),
              ("a wait, the text it had, no prefix", with_wait("route_present", "nope"), 1, "%s: invalid CIDR 'nope'" % wait)]
    for name, topo, up, text in cases:
        got = pmr_commands(topo, topo, only=("validate", "up"))
        for cmd, code in (("validate", 2), ("up", up)):
            check("EXIT %s: `%s` ends at %d, the text whole, nothing touched" % (name, cmd, code),
                  got[cmd] == (code, "ERROR: %s\n" % text, []), got[cmd])


def leg_one():
    defs = [(p.name, n.name) for p in sorted((ROOT / "src").glob("*.py")) for n in ast.walk(ast.parse(p.read_text(encoding="utf-8")))
            if isinstance(n, ast.FunctionDef) and n.name == "refuse_noncanonical_prefix"]
    check("ONE the rule is defined once, in the model", defs == [("cassian_model.py", "refuse_noncanonical_prefix")], defs)
    if not defs:
        return
    real, seen = M.refuse_noncanonical_prefix, []
    try:
        M.refuse_noncanonical_prefix = T.refuse_noncanonical_prefix = lambda value, *_a, **_k: seen.append(value)
        for place, topo, _at, _only in PLACES:
            del seen[:]
            got = judge(topo(" 192.0.2.0"))
            check("ONE %s hands the one function its value as written, and decides nothing without it" % place,
                  seen == [" 192.0.2.0"] and got == (None, ""), (seen, got))
    finally:
        M.refuse_noncanonical_prefix = T.refuse_noncanonical_prefix = real
    table = {"192.0.2.0": "192.0.2.0/32", " 192.0.2.5/24 ": "192.0.2.0/24", "192.0.2.0/255.255.255.0": "192.0.2.0/24",
             "192.0.2.0/0.0.0.255": "192.0.2.0/24", "2001:db8::/32": None, "nope": None, "": None}
    got = {k: CM._normalize_prefix(k) for k in table}
    check("ONE _normalize_prefix answers as it did (REQ-PMR-3)", got == table, got)


def leg_det():
    for place, topo, _at, _only in PLACES:
        check("DET %s: the same bytes twice" % place, judge(topo("192.0.2.5/24")) == judge(topo("192.0.2.5/24")))


leg_set()
leg_form()
leg_admit()
leg_cmd()
leg_exit()
leg_one()
leg_det()

if _FAILED:
    print("RESULT: RED -- %d of %d checks failed: %s" % (len(_FAILED), _COUNT[0], "; ".join(_FAILED)))
    sys.exit(1)
print("RESULT: GREEN -- %d checks: a prefix is admitted only in its canonical form, at 14 places, by one rule." % _COUNT[0])
sys.exit(0)
