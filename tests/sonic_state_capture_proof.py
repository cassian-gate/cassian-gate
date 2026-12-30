#!/usr/bin/env python3
"""P-4 -- SONiC state capture proof (phase2 §4.5-f, handover v9-rev3 §15.2).

Owns (handover §6.7.2): the SONiC state-capture surface -- its three profiles,
the one site where provider profiles join the profile table, the SONiC argv
rule, and capture's authority boundary.

`--lab-free` (WI-3) runs every leg below on the shipped modules; the one
recorded `cassian test <lab>` pair runs on a scripted guest. No lab, no guest,
no wait. `--vm-run <lab dir>` (WI-6, CI step S5) runs row 38's VM leg on the
folder a real `cassian test <lab> --state-capture both` run wrote with the three
SONiC profiles, on a lab that declares no test: the six captures are the pre set on
`s1` (the run returns before the post capture), no pre/post comparison is made,
and the engine's own verdict core holds none of their content. It takes no boot
of its own: S5's one boot is shared with P-3's preconfigured apply (LD-16).

Rows (REQ-45F-n): 35 profiles-exact, no-other-node-type; 36 one-merge-site,
collision (B14, with a built-in and between providers), built-ins-unchanged;
37 six-admitted, others-refused, refusal-text (B13); 38 result-core-unchanged
(the same `cassian test <lab>` run on a scripted guest, with and without
capture, compared on the engine's own verdict core) and
captures-present-core-clean (on the run with capture); 40 profile-shape (one
negative per member of an entry's shape); 53 the refusal's summary, location
and valid form.

Every scratch folder is made under one temporary directory, which is removed
on every exit path. Exit 0 when every leg passes; 1 on any failure; 2 without
`--lab-free` or `--vm-run`.
"""
from __future__ import annotations

import argparse
import ast
import contextlib
import dataclasses
import io
import json
import shlex
import shutil
import subprocess
import sys
import tempfile
import types
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
sys.path.insert(0, str(SRC))

VM = "--vm-run" in sys.argv[1:]
if not VM and "--lab-free" not in sys.argv[1:]:
    print("usage: sonic_state_capture_proof.py --lab-free | --vm-run <lab dir>")
    sys.exit(2)

import cassian  # noqa: E402,F401  (the facade the engine's helpers resolve through)
import cassian_artifacts as A  # noqa: E402
import cassian_common as CM  # noqa: E402
import cassian_engine as E  # noqa: E402
import cassian_model as M  # noqa: E402
import cassian_nos_sonic as S  # noqa: E402
import cassian_runtime_container as RCT  # noqa: E402
import cassian_state as ST  # noqa: E402
import yaml  # noqa: E402
from cassian_nos_types import StateProfile, is_deferred, validate_provider  # noqa: E402

FAILS: list = []
PASSES = 0


def check(name, cond, detail=""):
    global PASSES
    if cond:
        PASSES += 1
        print("PASS " + name)
    else:
        FAILS.append(name)
        print("FAIL " + name + (": " + str(detail)[:600] if detail else ""))


@contextlib.contextmanager
def patched(obj, name, value):
    old = getattr(obj, name)
    setattr(obj, name, value)
    try:
        yield
    finally:
        setattr(obj, name, old)


def exit_of(fn, *a, **k):
    """(exit code or None, stderr text, cassian_common.LAST_ERROR_MSG) of one call."""
    err = io.StringIO()
    CM.LAST_ERROR_MSG = None
    code = None
    with contextlib.redirect_stderr(err):
        try:
            fn(*a, **k)
        except SystemExit as exc:
            code = exc.code
    return code, err.getvalue(), CM.LAST_ERROR_MSG


def cp(rc=0, out="", err=""):
    return subprocess.CompletedProcess(["fake"], rc, stdout=out, stderr=err)


class Clock:
    """A virtual clock for any bounded wait the run reaches: sleep advances time."""

    def __init__(self):
        self.t = 1_000_000.0

    def time(self):
        return self.t

    def sleep(self, s):
        self.t += float(s)


# REQ-45F-35, frozen here from the handover's text (not read from the provider).
PROFILES_35 = {
    "sonic-routing-basic": [["vtysh", "-c", "show ip route json"], ["vtysh", "-c", "show ipv6 route json"]],
    "sonic-bgp-basic": [["vtysh", "-c", "show bgp summary json"], ["vtysh", "-c", "show bgp ipv4 unicast json"]],
    "sonic-interfaces-basic": [["show", "interfaces", "status"], ["show", "ip", "interfaces"]],
}
FORMS_35 = [tuple(a) for cmds in PROFILES_35.values() for a in cmds]
RULE_13 = ("state-capture: SONiC commands must be one of the six commands of the SONiC profiles ("
           + "; ".join(shlex.join(f) for f in FORMS_35) + ")")

# The nine built-in profiles as src/cassian_state.py carries them at cassian-gate@4dc2129 (REQ-45F-36).
BUILTINS_4DC2129 = {
    "frr-routing-basic": {"node_types": ["frr"], "commands": [
        ["vtysh", "-c", "show ip route json"], ["vtysh", "-c", "show ipv6 route json"]]},
    "frr-bgp-basic": {"node_types": ["frr"], "commands": [
        ["vtysh", "-c", "show bgp summary json"], ["vtysh", "-c", "show bgp neighbors json"],
        ["vtysh", "-c", "show bgp ipv4 unicast json"]]},
    "frr-ospf-basic": {"node_types": ["frr"], "commands": [
        ["vtysh", "-c", "show ip ospf neighbor json"], ["vtysh", "-c", "show ip ospf interface json"],
        ["vtysh", "-c", "show ip ospf database json"]]},
    "frr-interfaces-basic": {"node_types": ["frr"], "commands": [
        ["ip", "-j", "link", "show"], ["ip", "-j", "addr", "show"]]},
    "frr-comprehensive": {"node_types": ["frr"], "commands": [
        ["vtysh", "-c", "show ip route json"], ["vtysh", "-c", "show ipv6 route json"],
        ["vtysh", "-c", "show bgp summary json"], ["vtysh", "-c", "show bgp neighbors json"],
        ["vtysh", "-c", "show bgp ipv4 unicast json"], ["vtysh", "-c", "show ip ospf neighbor json"],
        ["vtysh", "-c", "show ip ospf interface json"], ["vtysh", "-c", "show ip ospf database json"],
        ["ip", "-j", "link", "show"], ["ip", "-j", "addr", "show"]]},
    "linux-net-basic": {"node_types": ["host"], "commands": [
        ["ip", "addr"], ["ip", "link"], ["ip", "route"], ["ip", "neigh"]]},
    "linux-sockets-basic": {"node_types": ["host"], "commands": [["ss", "-tulpn"]]},
    "nft-ruleset-basic": {"node_types": ["nft-fw"], "commands": [["nft", "list", "ruleset"]]},
    "linux-forwarding-basic": {"node_types": ["nft-fw"], "commands": [
        ["sysctl", "-n", "net.ipv4.ip_forward"], ["sysctl", "-n", "net.ipv4.conf.all.rp_filter"],
        ["sysctl", "-n", "net.ipv4.conf.default.rp_filter"]]},
}

TMP = Path(tempfile.mkdtemp(prefix="p4-sonic-state-"))


# ================================================================ 35: the three profiles, exactly, on sonic-vm only
def row35():
    sp = S.SONIC_PROVIDER.state_profiles
    got = {n: [list(c) for c in p.commands] for n, p in sp.items()}
    check("35 profiles-exact: SONiC's provider carries exactly the three profiles with the six commands, in order",
          got == PROFILES_35 and list(sp) == list(PROFILES_35), got)
    check("35 profiles-exact: each applies to sonic-vm only",
          all(p.node_types == ("sonic-vm",) for p in sp.values()), {n: p.node_types for n, p in sp.items()})
    merged = {n: ST.STATE_CAPTURE_PROFILES.get(n) for n in PROFILES_35}
    check("35 profiles-exact: the profile table carries them in the built-in shape",
          merged == {n: {"node_types": ["sonic-vm"], "commands": c} for n, c in PROFILES_35.items()}, merged)
    topo = {"nodes": [{"name": "s1", "type": "sonic-vm"}, {"name": "r1", "type": "frr"},
                      {"name": "h1", "type": "host"}]}
    code, err, _ = exit_of(lambda: ROW35_PLAN.append(
        ST._state_capture_expand_plan_or_die(topo=topo, mode="post", profiles=list(PROFILES_35))))
    tasks = [(t["node"], t["profile"], t["command_id"], t["argv"]) for t in (ROW35_PLAN[-1]["tasks"] if ROW35_PLAN else [])]
    want = [("s1", p, "cmd-%03d" % (i + 1), a)
            for i, (p, a) in enumerate([(p, a) for p, cmds in PROFILES_35.items() for a in cmds])]
    check("35 no other node type: a plan over sonic-vm, frr and host nodes gives the six tasks on s1 only, in "
          "declared order", code is None and tasks == want, (code, err[-300:], tasks))


ROW35_PLAN: list = []


# ================================================================ 36: one merge site; collisions; the built-ins
def _enclosing_function(tree):
    owner = {}
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for n in ast.walk(fn):
                owner.setdefault(id(n), fn.name)
    return owner


def row36():
    readers, writers, calls = [], [], []
    for p in sorted(SRC.glob("*.py")):
        tree = ast.parse(p.read_text(encoding="utf-8"))
        owner = _enclosing_function(tree)
        for n in ast.walk(tree):
            if isinstance(n, ast.Attribute) and n.attr == "state_profiles" and p.name != "cassian_nos_types.py":
                readers.append((p.name, owner.get(id(n), "<module>")))
            if (isinstance(n, ast.Subscript) and isinstance(n.ctx, (ast.Store, ast.Del))
                    and isinstance(n.value, ast.Name) and n.value.id == "STATE_CAPTURE_PROFILES"):
                writers.append((p.name, n.lineno))
            if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                    and isinstance(n.func.value, ast.Name) and n.func.value.id == "STATE_CAPTURE_PROFILES"
                    and n.func.attr in ("update", "setdefault", "pop", "popitem", "clear", "__setitem__")):
                writers.append((p.name, n.lineno))
            if (isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                    and n.func.id == "_state_capture_merge_provider_profiles"):
                calls.append((p.name, owner.get(id(n), "<module>"),
                              [a.id if isinstance(a, ast.Name) else ast.dump(a) for a in n.args]))
    check("36 one-merge-site: outside the contract module, only the merge function reads a provider's state_profiles",
          readers and set(readers) == {("cassian_state.py", "_state_capture_merge_provider_profiles")}, readers)
    check("36 one-merge-site: nothing in src/ writes into STATE_CAPTURE_PROFILES by name", not writers, writers)
    check("36 one-merge-site: the merge is called once, at cassian_state's import, on the table and the registry",
          calls == [("cassian_state.py", "<module>", ["STATE_CAPTURE_PROFILES", "NOS_PROVIDERS"])], calls)

    def fake(profs):
        return types.SimpleNamespace(state_profiles=profs)

    def sp(name):
        return StateProfile(name=name, node_types=("x-vm",), commands=(("show", "x"),))

    table = json.loads(json.dumps(BUILTINS_4DC2129))
    code, _, msg = exit_of(ST._state_capture_merge_provider_profiles, table,
                           {"x-vm": fake({"frr-bgp-basic": sp("frr-bgp-basic")})})
    check("36 collision with a built-in: exit 2 at the merge, naming the profile and both owners (B14)",
          code == 2 and msg == ("state-capture: profile 'frr-bgp-basic' is defined by the built-in profiles and by "
                                "the 'x-vm' provider; a profile name has one owner")
          and table == BUILTINS_4DC2129, (code, msg))
    table = json.loads(json.dumps(BUILTINS_4DC2129))
    code, _, msg = exit_of(ST._state_capture_merge_provider_profiles, table,
                           {"b-vm": fake({"p-dup": sp("p-dup")}), "a-vm": fake({"p-dup": sp("p-dup")})})
    check("36 collision between two providers: exit 2 at the merge, naming the profile and both providers (B14)",
          code == 2 and msg == ("state-capture: profile 'p-dup' is defined by the 'a-vm' provider and by the "
                                "'b-vm' provider; a profile name has one owner"), (code, msg))
    table = json.loads(json.dumps(BUILTINS_4DC2129))
    code, _, msg = exit_of(ST._state_capture_merge_provider_profiles, table, {"x-vm": fake({"p-new": sp("p-new")})})
    want = json.loads(json.dumps(BUILTINS_4DC2129))
    want["p-new"] = {"node_types": ["x-vm"], "commands": [["show", "x"]]}
    check("36 no collision: the entry joins the table in the built-in shape and the built-ins are unchanged",
          code is None and table == want, (code, msg, table.get("p-new")))
    live = {n: ST.STATE_CAPTURE_PROFILES.get(n) for n in BUILTINS_4DC2129}
    check("36 built-ins-unchanged: the nine built-in profiles equal cassian_state.py's table at 4dc2129",
          live == BUILTINS_4DC2129, [n for n in BUILTINS_4DC2129 if live[n] != BUILTINS_4DC2129[n]])
    check("36 the table holds the nine built-ins and SONiC's three, and nothing else",
          sorted(ST.STATE_CAPTURE_PROFILES) == sorted(list(BUILTINS_4DC2129) + list(PROFILES_35)),
          sorted(ST.STATE_CAPTURE_PROFILES))


# ================================================================ 37, 53: the argv rule and its refusal (B13)
OTHERS_37 = [
    ["vtysh", "-c", "show ip route"], ["vtysh", "-c", "show ip route json "], ["vtysh", "-c", "SHOW ip route json"],
    ["vtysh", "-c", "sh ip route json"], ["vtysh", "-c", "show bgp neighbors json"],
    ["vtysh", "-c", "show running-config"], ["vtysh", "show ip route json"],
    ["show", "interfaces", "status", "Ethernet0"], ["show", "ip", "interface"], ["show", "interfaces"],
    ["show", "ip", "interfaces", "extra"], ["sudo", "show", "ip", "interfaces"], ["ip", "-j", "addr", "show"],
    ["show", "runningconfiguration", "all"], ["config", "reload", "-y"], ["show", "version"],
]


def row37():
    check("37 the rule is wired on SONiC's provider (no placeholder)", not is_deferred(S.SONIC_PROVIDER.state_argv_allow))
    admitted = []
    for a in FORMS_35:
        code, err, msg = exit_of(ST._state_capture_validate_argv_or_die, profile="sonic-bgp-basic", node="s1",
                                 node_type="sonic-vm", argv=list(a))
        admitted.append((a, code, msg))
    check("37 six-admitted: each of the six forms passes the single decision site",
          all(c is None for _, c, _ in admitted), admitted)
    bad = []
    for a in OTHERS_37:
        code, err, msg = exit_of(ST._state_capture_validate_argv_or_die, profile="sonic-bgp-basic", node="s1",
                                 node_type="sonic-vm", argv=list(a))
        want = RULE_13 + " (profile 'sonic-bgp-basic' node 's1'): %r" % (list(a),)
        if code != 2 or msg != want:
            bad.append((a, code, msg))
    check("37 others-refused, refusal-text: each of %d other argv exits 2 with the rule, the profile, the node and the "
          "refused argv (B13)" % len(OTHERS_37), not bad, bad[:2])
    code, _, msg = exit_of(ST._state_capture_validate_argv_or_die, profile="sonic-interfaces-basic", node="leaf1",
                           node_type="sonic-vm", argv=["show", "interfaces"])
    check("53 the refusal carries its summary, its location (the profile and the node) and the valid form (the six "
          "commands)", code == 2 and msg is not None
          and msg.startswith("state-capture: SONiC commands must be one of the six commands of the SONiC profiles")
          and "(profile 'sonic-interfaces-basic' node 'leaf1')" in msg
          and all(shlex.join(f) in msg for f in FORMS_35), (code, msg))


# ================================================================ 40: an entry's shape, at the import-time check
def row40():
    good = []
    for nt, prov in sorted(M.NOS_PROVIDERS.items()):
        code, err, _ = exit_of(validate_provider, prov)
        good.append((nt, code, err[-200:]))
    check("40 profile-shape: every registered provider passes, SONiC's three profiles and the empty tables alike",
          all(c is None for _, c, _ in good) and "sonic-vm" in [g[0] for g in good], good)
    ok = StateProfile(name="p", node_types=("sonic-vm",), commands=(("show", "x"),))
    t_name = "state_profiles['p'].name must be a non-empty str equal to its key"
    t_types = "state_profiles['p'].node_types must be a non-empty tuple of non-empty str"
    t_cmds = "state_profiles['p'].commands must be a non-empty tuple of argv tuples of non-empty str"
    cases = [
        ("value-not-a-StateProfile", {"p": {"node_types": ["sonic-vm"], "commands": [["show", "x"]]}},
         "state_profiles['p'] must be a StateProfile"),
        ("name-empty", {"p": dataclasses.replace(ok, name="")}, t_name),
        ("name-not-str", {"p": dataclasses.replace(ok, name=7)}, t_name),
        ("name-not-its-key", {"p": dataclasses.replace(ok, name="q")}, t_name),
        ("node_types-not-a-tuple", {"p": dataclasses.replace(ok, node_types=["sonic-vm"])}, t_types),
        ("node_types-empty", {"p": dataclasses.replace(ok, node_types=())}, t_types),
        ("node_type-empty-str", {"p": dataclasses.replace(ok, node_types=("",))}, t_types),
        ("node_type-not-str", {"p": dataclasses.replace(ok, node_types=(1,))}, t_types),
        ("commands-not-a-tuple", {"p": dataclasses.replace(ok, commands=[("show", "x")])}, t_cmds),
        ("commands-empty", {"p": dataclasses.replace(ok, commands=())}, t_cmds),
        ("command-not-a-tuple", {"p": dataclasses.replace(ok, commands=(["show", "x"],))}, t_cmds),
        ("command-empty", {"p": dataclasses.replace(ok, commands=((),))}, t_cmds),
        ("argv-element-blank", {"p": dataclasses.replace(ok, commands=(("show", " "),))}, t_cmds),
        ("argv-element-not-str", {"p": dataclasses.replace(ok, commands=(("show", 1),))}, t_cmds),
    ]
    for label, profiles, want in cases:
        code, err, _ = exit_of(validate_provider, dataclasses.replace(S.SONIC_PROVIDER, state_profiles=profiles))
        check("40 profile-shape: %s is refused at the import-time check" % label, code == 2 and want in err,
              (code, err[-300:]))
    code, err, _ = exit_of(validate_provider, dataclasses.replace(S.SONIC_PROVIDER, state_profiles={"p": ok}))
    check("40 profile-shape: a well-formed entry passes (control)", code is None, (code, err[-300:]))


# ================================================================ 38: capture changes no verdict, exit code or core
ENTRY_TOPO = {
    "name": "p4-entry",
    "nodes": [{"name": "s1", "type": "sonic-vm", "runtime": "vm", "image": "local/sonic-vm:202405",
               "router_id": "192.0.2.72"}],
    "links": [],
    "tests": [{"name": "p4_route_prefix_loopback", "kind": "route_prefix", "src": "s1",
               "prefix": "192.0.2.72/32", "expect": "pass"}],
}
ENTRY_NS = dict(capture_config=False, list_scenarios=False, name=None, kind=None, tag=None, keep_going=False,
                json=False, scenario=None, all_scenarios=False, scenario_verbose=False, precheck_controlplane=False,
                two_run=False, candidate_config=None)
MARK = "P4-CAPTURE-MARK"


class Guest:
    """A scripted guest: the route the test reads, an empty BGP table, and a marked answer to every other
    capture command. Any other runtime verb the run reaches is recorded and answers nothing."""

    def __init__(self):
        self.calls = []

    def is_running(self, lab, node):
        return True

    def node_id(self, lab, node):
        return "clab-%s-%s" % (lab, node)

    def exists_id(self, node_id):
        return True

    def container_id(self, lab, node):
        return "id-" + node

    def exec(self, lab, node, cmd, check=False, capture_output=True, **kw):
        argv = tuple(cmd)
        self.calls.append(("exec", argv))
        if argv == S._RIB_ARGV:
            return cp(0, json.dumps({"192.0.2.72/32": [{}], "0.0.0.0/0": [{}]}))
        if argv == S._BGP_SUMMARY_ARGV:
            return cp(0, json.dumps({"ipv4Unicast": {"peers": {}}}))
        if argv in FORMS_35:
            return cp(0, "%s %s\n" % (MARK, " ".join(argv)))
        return cp(0, "")

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)

        def verb(*a, **k):
            self.calls.append(("verb", name))
            return cp(0, "")
        return verb


def entry_run(capture):
    """One `cassian test <lab>` run through the engine's own cmd_test; (exit, results, lab dir, guest, stderr)."""
    work = Path(tempfile.mkdtemp(prefix="entry-", dir=TMP))
    resolved = M.resolve_topology(json.loads(json.dumps(ENTRY_TOPO)), topo_path=work / "p4-entry.yaml")
    topo_file = work / "topology.resolved.yaml"
    topo_file.write_text(yaml.safe_dump(resolved), encoding="utf-8")
    (work / "labs").mkdir()
    (work / "labs" / "p4-entry.lab-mark.json").write_text(json.dumps(  # the lab's mark, as `up` leaves it
        {"schema": 1, "deployment": {n["name"]: "id-" + n["name"] for n in resolved["nodes"]}, "fault": None}), encoding="utf-8")
    guest = Guest()
    saved = {m: m.LABS_DIR for m in (CM, A, RCT)}
    saved_e = E.LABS_DIR
    E._bind_workspace_labs_dir(work)
    err = io.StringIO()
    code = None
    ns = argparse.Namespace(lab="p4-entry", state_capture="post" if capture else "none",
                            state_profile=list(PROFILES_35) if capture else [], **ENTRY_NS)
    try:
        with patched(E, "topo_path_for_lab", lambda lab: topo_file), patched(E, "get_runtime", lambda *a, **k: guest), \
                patched(E, "verify_lab_ready", lambda rt, topo, lab: None), patched(S, "time", Clock()), \
                contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            try:
                E.cmd_test(ns)
            except SystemExit as exc:
                code = exc.code
    finally:
        for m, v in saved.items():
            m.LABS_DIR = v
        E.LABS_DIR = saved_e
    found = sorted(work.glob("labs/**/results.json"))
    results = json.loads(found[-1].read_text(encoding="utf-8")) if found else {}
    return code, results, (found[-1].parent if found else None), guest, err.getvalue()


def product_verdict_core():
    """The engine's own `_extract_verdict_core` (replay --verify-results), compiled from its source with the three
    helpers it is defined beside, so this proof compares on the product's definition and copies none of it."""
    tree = ast.parse((SRC / "cassian_engine.py").read_text(encoding="utf-8"))
    want = ("_get", "_canon_test", "_canon_scenario", "_extract_verdict_core")
    homes = []
    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if isinstance(body, list) and any(isinstance(b, ast.FunctionDef) and b.name == "_extract_verdict_core"
                                          for b in body):
            homes.append(body)
    if len(homes) != 1:
        return None
    defs = {b.name: b for b in homes[0] if isinstance(b, ast.FunctionDef) and b.name in want}
    if set(defs) != set(want):
        return None
    ns: dict = {}
    exec(compile(ast.Module(body=[defs[k] for k in want], type_ignores=[]), "cassian_engine.py:verdict-core",
                 "exec"), ns)
    return ns["_extract_verdict_core"]


def captures_present_core_clean(lab, results, core):
    """The captures the plan names exist under the run's post folder; the verdict core holds none of them."""
    post = (lab / "artifacts" / "state_capture" / "post" / "s1") if lab is not None else Path("-")
    recs = []
    for i in range(1, 7):
        mp, op = post / ("cmd-%03d.json" % i), post / ("cmd-%03d.out.txt" % i)
        recs.append((json.loads(mp.read_text(encoding="utf-8")) if mp.is_file() else {}, op.is_file()))
    got = [(r.get("profile"), r.get("argv"), r.get("authority"), out) for r, out in recs]
    want = [(p, a, "supporting_evidence", True) for p, cmds in PROFILES_35.items() for a in cmds]
    sc = results.get("state_capture") or {}
    blob = json.dumps(core, sort_keys=True)
    return (got == want and sc.get("profiles") == list(PROFILES_35) and (sc.get("post") or {}).get("ran") == 6
            and "state_capture" not in blob and MARK not in blob and not any(p in blob for p in PROFILES_35)), \
        (got, sc.get("post"), blob[:300])


def row38():
    vc = product_verdict_core()
    check("38 the engine's verdict core is found once, with its three helpers, and compiles", vc is not None)
    if vc is None:
        return
    c1, r1, lab1, g1, e1 = entry_run(capture=True)
    c0, r0, lab0, g0, e0 = entry_run(capture=False)
    t1 = [(t.get("name"), t.get("verdict")) for t in r1.get("tests") or []]
    t0 = [(t.get("name"), t.get("verdict")) for t in r0.get("tests") or []]
    check("38 both runs reached the declared test, and it passed in both",
          t1 == t0 == [("p4_route_prefix_loopback", "pass")], (t1, t0, e1[-400:], e0[-400:]))
    core1, core0 = vc(r1), vc(r0)
    check("38 result-core-unchanged: the verdict core and the exit code are equal with and without capture",
          json.dumps(core1, sort_keys=True) == json.dumps(core0, sort_keys=True) and c1 == c0,
          (c1, c0, core1, core0))
    ok, detail = captures_present_core_clean(lab1, r1, core1)
    check("38 captures-present-core-clean: the run with capture holds the six captures of the three profiles, as "
          "supporting evidence, and its verdict core holds none of their content", ok, detail)
    check("38 the run without capture holds no capture",
          lab0 is not None and not (lab0 / "artifacts" / "state_capture").exists()
          and (r0.get("state_capture") or {}).get("enabled") is False, r0.get("state_capture"))


def vm_run():
    """Row 38's VM leg (S5), on the folder of a real `cassian test <lab> --state-capture both` run on a lab that
    declares no test. The engine runs the pre capture after the candidate apply and returns before the post
    capture (the default path's no-test return), so the six captures of the three profiles are the pre set on s1,
    as supporting evidence; no post capture runs, so the pre/post comparison is never made; and the verdict core
    holds none of their content."""
    a = sys.argv[1:]
    i = a.index("--vm-run") + 1
    lab = Path(a[i]) if i < len(a) else Path("-")
    rp = lab / "results.json"
    check("vm usage: --vm-run names a run's lab folder that holds its results.json", rp.is_file(), str(rp))
    results = json.loads(rp.read_text(encoding="utf-8")) if rp.is_file() else {}
    vc = product_verdict_core()
    check("38 vm: the engine's verdict core is found once, with its three helpers, and compiles", vc is not None)
    core = vc(results) if (vc is not None and results) else None
    sc = results.get("state_capture") or {}
    pre = lab / "artifacts" / "state_capture" / "pre" / "s1"
    recs = []
    for n in range(1, 7):
        mp, op = pre / ("cmd-%03d.json" % n), pre / ("cmd-%03d.out.txt" % n)
        recs.append((json.loads(mp.read_text(encoding="utf-8")) if mp.is_file() else {}, op.is_file()))
    got = [(r.get("profile"), r.get("argv"), r.get("authority"), out) for r, out in recs]
    want = [(p, c, "supporting_evidence", True) for p, cmds in PROFILES_35.items() for c in cmds]
    check("38 vm captures-present (S5): the run holds the six captures of the three profiles on s1, in plan order, "
          "as supporting evidence", got == want and sc.get("mode") == "both" and sc.get("profiles") == list(PROFILES_35)
          and (sc.get("pre") or {}).get("ran") == 6, (got, sc.get("mode"), sc.get("profiles"), sc.get("pre")))
    sd = sc.get("state_diff") or {}
    check("38 vm never-compared (S5): no post capture ran and no pre/post comparison was made",
          (sc.get("post") or {}).get("ran") == 0 and not (lab / "artifacts" / "state_capture" / "post").exists()
          and sd.get("compared") == 0 and not (lab / "artifacts" / "state-diff").exists(),
          (sc.get("post"), {k: sd.get(k) for k in ("enabled", "compared")}))
    blob = json.dumps(core, sort_keys=True)
    check("38 vm core-clean (S5): the verdict core holds none of the captures' content",
          core is not None and "state_capture" not in blob and not any(p in blob for p in PROFILES_35)
          and not any(" ".join(c) in blob for cmds in PROFILES_35.values() for c in cmds), blob[:300])


try:
    if VM:
        vm_run()
    else:
        row35()
        row36()
        row37()
        row40()
        row38()
finally:
    shutil.rmtree(TMP, ignore_errors=True)

print("P-4 %s: %d passed, %d failed" % ("--vm-run" if VM else "--lab-free", PASSES, len(FAILS)))
if FAILS:
    print("FAILED: " + ", ".join(FAILS))
    sys.exit(1)
print("OK")
