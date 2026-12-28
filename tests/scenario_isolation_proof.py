#!/usr/bin/env python3
"""scenario_isolation_proof.py -- Phase 2 pre-main repairs (REQ-PMR-31).

DOCTRINE SURFACES THIS SCRIPT OWNS: Doctrine §1.9 (clean state) and §2.11, as to what one run or one scenario may leave
to the next: the lab a refused run finds, faults, captures, and the record of what was not reached. The legs land with
the work items that build them; this header names the ones that are here.

EXISTING OWNERS OF THE REST (no leg is proved twice):
  - tests/reconfigure_clean_state_proof.py: `up --reconfigure` destroys the lab whatever the workspace holds.
  - tests/two_run_baseline_topology_proof.py: a two-run's refusals before its first `up`.

HOW. Lab-free. The engine's own cmd_run, cmd_up and cmd_down run in this process, in a temporary folder bound as the
labs folder. A stand-in takes the place of containerlab, docker, `cassian test` and `collect`, and records each call.
The stand-in says that a lab of the topology's name is up, and its files are on disk.

LEGS (PO-11's part for REQ-PMR-27; row BL-P2-4.5c-339)
  RUN-REFUSED  `cassian run` on an input that is refused, while a lab of that name is up: no containerlab call, no test
               and no collect, every file of the lab byte for byte as it was, and the exit code. The ways an input is
               refused are listed by where the refusal comes from and by the code it is raised with, since the
               teardown took a 2 for a success and a 1 for a failure: the topology's validator with 2 and with 1, the
               resolver with 1, the scenario validator with 2 and with 1. Each under every set of teardown flags:
               none, --destroy-always, --keep, --reconfigure, --reconfigure --destroy-always. Where the run says what
               became of the lab, it says RETAINED.
  RUN-STAGE    An accepted input whose `up`, capture, test or collect ends at exit 2, by number and by text, is a failure
               like one at exit 1: the lab is kept and said to be RETAINED, what follows a failed capture or test still
               runs, and the run exits 2. With --destroy-always the lab is destroyed and said to be DESTROYED.
  RUN-CONTROL  A run that succeeds destroys its lab, and keeps it with --keep; a run whose test or deploy fails at exit 1
               keeps it; --keep on a lab that is up deploys nothing and tests it; a resolved file is not resolved again.

NON-VACUITY. RUN-REFUSED and RUN-STAGE are red on the tree before the repair (cassian-gate ed80003). The planted
mutations and their outcomes are in the message of the commit that landed the legs.

COVERAGE LIMITS (PBE-P2-8, -14). The stand-in answers as it is told: that containerlab removes a lab when it is asked to
is not shown here. The five ways of refusing are a list by hand, one for each source and code; a refusal raised later,
inside `up` after the input was judged valid (an image that is missing, a deploy that fails), is RUN-STAGE's.

Run:  python3 tests/scenario_isolation_proof.py      Exit 0 = GREEN, 1 = RED.
"""
import argparse
import contextlib
import copy
import io
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import cassian  # noqa: E402
import cassian_artifacts as A  # noqa: E402
import cassian_common as CM  # noqa: E402
import cassian_engine as E  # noqa: E402
import cassian_runtime_container as RCT  # noqa: E402

_FAILED, _COUNT = [], [0]


def check(name, ok, detail=""):
    _COUNT[0] += 1
    print("[%s] %s%s" % ("PASS" if ok else "FAIL", name, "" if ok or detail == "" else " -- %s" % (detail,)))
    if not ok:
        _FAILED.append(name)


@contextlib.contextmanager
def workspace():
    """A temporary folder bound as the labs folder, the module globals put back afterwards."""
    saved = {m: m.LABS_DIR for m in (CM, A, RCT, E)}
    with tempfile.TemporaryDirectory(prefix="scen-iso-") as tmp:
        try:
            E._bind_workspace_labs_dir(Path(tmp))
            yield Path(tmp)
        finally:
            for m, v in saved.items():
                m.LABS_DIR = v


@contextlib.contextmanager
def patched(pairs):
    saved = [(o, n, getattr(o, n)) for o, n, _v in pairs]
    try:
        for o, n, v in pairs:
            setattr(o, n, v)
        yield
    finally:
        for o, n, v in saved:
            setattr(o, n, v)


LAB = "scen-iso"
TOPO = {
    "name": LAB,
    "nodes": [{"name": "r1", "type": "frr", "asn": 65001, "router_id": "192.0.2.1"},
              {"name": "h1", "type": "host", "ip": "10.0.1.10/24", "gw": "10.0.1.1"}],
    "links": [{"endpoints": ["r1:eth1", "h1:eth1"], "ipv4": ["10.0.1.1/24", "10.0.1.10/24"]}],
    "tests": [{"name": "t1", "kind": "ping", "src": "h1", "dst": "r1", "expect": "pass"}],
    "scenarios": [{"id": "s1", "steps": [{"run": "t1"}]}],
}


def topo_with(edit):
    t = copy.deepcopy(TOPO)
    edit(t)
    return t


# Every way an input is refused: where the refusal comes from, and the code it is raised with. (label, edit, exit code)
REFUSED_INPUTS = (
    ("the topology validator, raised with 2", lambda t: t.update(no_such_key=1), 2),
    ("the topology validator, raised with 1", lambda t: t["nodes"][0].update(router_id="abc"), 2),
    ("the resolver, raised with 1", lambda t: t["tests"].append({"name": "t2", "kind": "invariant", "type": "nope"}), 1),
    ("the scenario validator, raised with 2", lambda t: t["scenarios"][0]["steps"].append({"no_such_step": 1}), 2),
    ("the scenario validator, raised with 1", lambda t: t["scenarios"][0]["steps"].append({"wait_for": {"type": "x"}}), 2),
)
FLAG_SETS = ((), ("destroy_always",), ("keep",), ("reconfigure",), ("reconfigure", "destroy_always"))
FLAGS = ("reconfigure", "keep", "destroy_always")


def run_command(topo, flags=(), *, name="topo.yaml", lab_up=True, up=None, capture=None, test=None, collect=None):
    """`cassian run` through the engine's own cmd_run. `lab_up`: whether the stand-in says that the lab's containers run
    (its files are on disk either way). `up`, `capture`, `test` and `collect` replace a stage by what it raises (None: it
    succeeds, but `capture` None asks for no capture, and `up` None is the engine's own cmd_up, whose deploy the stand-in
    fails at exit 1). Returns a dict."""
    calls = []

    def containerlab(cmd, *_a, **_k):
        calls.append("containerlab " + cmd[2])
        if cmd[2] == "deploy":
            raise SystemExit(1)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def tool(cmd, *_a, **_k):
        calls.append(" ".join(str(c) for c in cmd[:2]))
        return subprocess.CompletedProcess(cmd, 0 if lab_up else 1, "true\n" if lab_up else "", "")

    def stage(name, end):
        def f(_ns):
            calls.append(name)
            if end is not None:
                raise SystemExit(end)
        return f

    with workspace() as tmp:
        f = tmp / name
        f.write_text(yaml.safe_dump(topo, sort_keys=False), encoding="utf-8")
        lab = A.lab_dir(LAB)
        lab.mkdir(parents=True)
        (lab / "topology.resolved.yaml").write_text("name: the lab that is up\n", encoding="utf-8")
        (lab / "results.json").write_text("{}\n", encoding="utf-8")
        (lab.parent / (LAB + ".clab.yaml")).write_text("name: the lab that is up\n", encoding="utf-8")

        def files():
            return {str(p.relative_to(lab.parent)): p.read_bytes() for p in sorted(lab.parent.rglob("*")) if p.is_file()}

        before, out, code = files(), io.StringIO(), 0
        CM.LAST_ERROR_MSG = ""  # as in a new process: cmd_run reads the last message to choose its exit code
        pairs = [(E, "_run_containerlab", containerlab), (E, "run", tool), (cassian, "cmd_test", stage("test", test)),
                 (E, "cmd_collect", stage("collect", collect))]
        if capture is not None:
            pairs += [(E, "get_runtime", lambda _t: None),
                      (E, "_capture_config_run_exploration", lambda _rt, lab: stage("capture", capture)(lab))]
        if up is not None:
            pairs.append((E, "cmd_up", stage("up", None if up == "ok" else up)))
        with patched(pairs), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            try:
                E.cmd_run(argparse.Namespace(topology=str(f), no_collect=False, no_test=False,
                                             capture_config=capture is not None,
                                             scenario=None, all_scenarios=False, **{k: k in flags for k in FLAGS}))
            except SystemExit as e:
                code = e.code
        text = out.getvalue()
        return {"code": code, "calls": calls, "same": files() == before, "text": text,
                "lifecycle": [ln.split(":", 1)[1].strip() for ln in text.splitlines() if ln.startswith("Lab lifecycle:")],
                "destroyed": "containerlab destroy" in calls}


def leg_run_refused():
    for label, edit, want in REFUSED_INPUTS:
        for flags in FLAG_SETS:
            r = run_command(topo_with(edit), flags)
            name = "RUN-REFUSED %s; flags: %s" % (label, " ".join("--" + x.replace("_", "-") for x in flags) or "none")
            check(name + ": the lab that is up is left as it was",
                  not [c for c in r["calls"] if c.split()[0] in ("containerlab", "test", "collect", "up")] and r["same"],
                  (r["calls"], "files the same: %s" % r["same"]))
            check(name + ": exit %d, with a reason, and never DESTROYED" % want,
                  r["code"] == want and "ERROR:" in r["text"] and set(r["lifecycle"]) <= {"RETAINED"},
                  (r["code"], r["lifecycle"], r["text"][-200:]))


def leg_run_stage():
    ends = (("a 2", 2), ("a text", "some message"))
    for word, end in ends:
        for where in ("up", "capture", "test", "collect"):
            kw = dict(up="ok")
            kw[where] = end
            for flags, kept in (((), True), (("keep",), True), (("destroy_always",), False)):
                r = run_command(TOPO, flags, lab_up=False, **kw)
                want = "RETAINED" if kept else "DESTROYED"
                stages = ["up"] if where == "up" else ["up"] + ["capture"] * (where == "capture") + ["test", "collect"]
                check("RUN-STAGE %s ends at %s; flags: %s: exit 2, the lab %s, and the run says so"
                      % (where, word, " ".join("--" + x.replace("_", "-") for x in flags) or "none", want),
                      r["code"] == 2 and r["destroyed"] != kept and r["lifecycle"] == [want]
                      and [c for c in r["calls"] if c in ("up", "capture", "test", "collect")] == stages,
                      (r["code"], r["calls"], r["lifecycle"]))


def leg_run_control():
    for flags, end, code, kept in (((), None, 0, False), (("keep",), None, 0, True), ((), 1, 1, True),
                                   (("destroy_always",), 1, 1, False)):
        r = run_command(TOPO, flags, lab_up=False, up="ok", test=end)
        check("RUN-CONTROL the test %s; flags: %s: exit %d, the lab %s"
              % ("passes" if end is None else "ends at 1", " ".join("--" + x.replace("_", "-") for x in flags) or "none",
                 code, "kept" if kept else "destroyed"),
              r["code"] == code and r["destroyed"] != kept and r["lifecycle"] == ["RETAINED" if kept else "DESTROYED"],
              (r["code"], r["calls"], r["lifecycle"]))
    r = run_command(TOPO)
    check("RUN-CONTROL the accepted input reaches the engine's own `up`, whose deploy fails at 1: exit 1, the lab kept",
          (r["code"], r["calls"], r["lifecycle"]) == (1, ["containerlab deploy"], ["RETAINED"]),
          (r["code"], r["calls"], r["lifecycle"], r["text"][-200:]))
    r = run_command(topo_with(REFUSED_INPUTS[2][1]), name="topology.resolved.yaml", up="ok")
    check("RUN-CONTROL a file named topology.resolved.yaml is not resolved again, as in `up`: what only the resolver refuses "
          "goes on to `up`", (r["code"], r["calls"][:1]) == (0, ["up"]), (r["code"], r["calls"], r["text"][-200:]))
    r = run_command(TOPO, ("keep",), test=None)
    check("RUN-CONTROL --keep on a lab that is up: nothing is deployed, the test runs on it, and it is kept",
          r["code"] == 0 and [c for c in r["calls"] if "containerlab" in c] == [] and "test" in r["calls"]
          and r["lifecycle"] == ["RETAINED"], (r["code"], r["calls"], r["lifecycle"]))


leg_run_refused()
leg_run_stage()
leg_run_control()

if _FAILED:
    print("RESULT: RED -- %d of %d checks failed: %s" % (len(_FAILED), _COUNT[0], "; ".join(_FAILED)))
    sys.exit(1)
print("RESULT: GREEN -- %d checks: a refused `cassian run` leaves a running lab alone (REQ-PMR-27)." % _COUNT[0])
sys.exit(0)
