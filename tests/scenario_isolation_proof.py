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

LEGS (PO-20; REQ-PMR-43, row BL-P2-4.5c-362; PMR-S1-R2, PMR-S6-R1, PMR-S6-R2). Here the engine's own cmd_test runs too,
on the gate, in `cassian run` and as `cassian test <lab>`; the stand-ins are `up`, `down`, `collect` and the nodes' answers.
  SCEN-FAIL    A scenario that fails, by its test and by its wait, alone, among all of them, and with --keep-going: the
               process exits 1, and so say its `EXIT:` line and results.json. Control: a scenario that passes gives 0.
  SCEN-ID      A --scenario id that the topology does not have: exit 2 with the refusal's own text, where the topology has
               other scenarios, where it has none, and where the ids differ only by spaces, on the command line or in the
               file. `cassian run` keeps the lab it brought up and says so. Control: --all-scenarios on a topology without
               scenarios stays at 1, with its record.
  SCEN-INPUT   A scenario that is wrong in the file: exit 2 on the gate and in `cassian run`, before `up`. The six refusals
               that ended `cassian run` at 1, and two that did not. Every first word that a refusal of validate_scenarios
               can have is read from its code and planted, so a new refusal in other words, with no code of its own, is red.

LEG (PO-13; REQ-PMR-28, row BL-P2-4.5c-346)
  NOT-REACHED  A test the run does not reach, at each of the four places that record one: after a failure that ends the run,
               and left out by --name, by --kind and by --tag. The record's `expected` is what the topology declares, `fail`
               and `pass`, and `pass` where it declares nothing. The places are read from the engine's code by the reason each
               writes, so a fifth, or one of these written elsewhere too, is red. Control: the test that ran keeps its record.

LEG (PO-12, the refusals; REQ-PMR-19 and -22, rows BL-P2-4.5c-334, -337 and -360; rulings 5 and 12)
  CAPTURE-REFUSED  A packet capture whose target is no host by `node` and `iface`: refused, exit 2, with U-8's text whole, for
               `pcap_start` and for a `pcap_stop` that names a target. The node types are the model's own registry, so one that
               is added with no case here is red. By link: refused whatever its ends are. An image of the operator's own changes
               nothing. A second start before a stop: refused with U-9's text, which names both steps. Every command that judges
               a scenario before a lab refuses both, with nothing touched. Controls, admitted: a host by `node` and `iface`, two
               captures one after the other, one in each of two scenarios, a stop with no target.

NON-VACUITY. RUN-REFUSED and RUN-STAGE are red on the tree before the repair (cassian-gate ed80003). The planted
mutations and their outcomes are in the message of the commit that landed the legs. SCEN-FAIL, SCEN-ID, SCEN-INPUT and
NOT-REACHED are red on cassian-gate fbf3dd5, and CAPTURE-REFUSED on 439238d.

COVERAGE LIMITS (PBE-P2-8, -14). The stand-in answers as it is told: that containerlab removes a lab when it is asked to
is not shown here. The five ways of refusing are a list by hand, one for each source and code; a refusal raised later,
inside `up` after the input was judged valid (an image that is missing, a deploy that fails), is RUN-STAGE's. SCEN-FAIL
fails a scenario by a ping test and by a ping wait: another step that fails ends the run by the same line of the engine, and
is not driven here. A two-run judges its halves by their records, not by these exit codes, and is not driven either.
NOT-REACHED reads the records of ping and tcp tests; the four places do not look at the kind of the test. CAPTURE-REFUSED judges
the validator's own answer: that an image has no tcpdump is not shown here. Its commands are a list by hand, without `replay`;
`collect` judges no scenario, and a two-run does so in each half's `up` until handover B29's check lands (WI-11).

Run:  python3 tests/scenario_isolation_proof.py      Exit 0 = GREEN, 1 = RED.
"""
import argparse
import ast
import contextlib
import copy
import inspect
import io
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests")]

import cassian  # noqa: E402
import cassian_artifacts as A  # noqa: E402
import cassian_common as CM  # noqa: E402
import cassian_engine as E  # noqa: E402
import cassian_model as M  # noqa: E402
import cassian_runtime_container as RCT  # noqa: E402
import cassian_tests as T  # noqa: E402
import vm_runtime_validate_rejection_proof as V  # noqa: E402

CM._QUIET_DIE = False  # that proof turns it on when it is imported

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


HOSTS = {
    "name": LAB,
    "nodes": [{"name": "h1", "type": "host", "ip": "10.0.1.10/24", "gw": "10.0.1.1"},
              {"name": "h2", "type": "host", "ip": "10.0.1.11/24", "gw": "10.0.1.1"}],
    "links": [{"endpoints": ["h1:eth1", "h2:eth1"]}],
    "tests": [{"name": "there", "kind": "ping", "src": "h1", "dst": "h2", "expect": "pass"},
              {"name": "not there", "kind": "ping", "src": "h1", "to": "10.0.1.99", "expect": "pass", "timeout_s": 1}],
    "scenarios": [{"id": "passes", "steps": [{"run": "there"}]},
                  {"id": "fails by its test", "steps": [{"run": "not there"}]},
                  {"id": "fails by its wait", "steps": [{"wait_for": {"type": "ping", "from": "h1", "to": "10.0.1.99",
                                                                     "expect": "pass", "timeout": 1, "interval_s": 1}}]}],
}


def hosts_with(edit):
    t = copy.deepcopy(HOSTS)
    edit(t)
    return t


class Nodes:
    """The nodes' answers, constructed: 10.0.1.99 answers no ping, every other address does, through the lab's own link."""
    def is_running(self, *_a):
        return True

    def exec(self, _lab, _node, cmd, **_k):
        text = " ".join(str(c) for c in cmd)
        if "ping -c" in text:
            gone = "10.0.1.99" in text
            return subprocess.CompletedProcess(cmd, int(gone), "2 packets transmitted, %d received\n" % (0 if gone else 2), "")
        if "addr show" in text:
            return subprocess.CompletedProcess(cmd, 0, "2: eth1    inet 10.0.1.10/24 scope global eth1\n", "")
        return subprocess.CompletedProcess(cmd, 0, "10.0.1.11 dev eth1 src 10.0.1.10\n", "")


COMMANDS = ("the gate", "run", "test <lab>")


def lab_command(command, topo, up_says=None, **asked):
    """One of COMMANDS through the engine's own cmd_run and cmd_test, over Nodes. `up` writes the lab's resolved topology,
    as the real one does, or stops at exit 1 with the text `up_says`; `up`, `down` and `collect` are written down. `asked`:
    the command's options. Returns a dict."""
    calls = []
    with workspace() as tmp:
        f, lab = tmp / "topo.yaml", A.lab_dir(LAB)
        f.write_text(yaml.safe_dump(topo, sort_keys=False), encoding="utf-8")

        def up(_ns):
            calls.append("up")
            if up_says:
                CM.die(up_says)
            lab.mkdir(parents=True, exist_ok=True)
            resolved = E.resolve_topology(yaml.safe_load(f.read_text(encoding="utf-8")), topo_path=f)
            (lab / "topology.resolved.yaml").write_text(yaml.safe_dump(resolved, sort_keys=False), encoding="utf-8")

        ns = dict(dict(scenario=None, all_scenarios=False, keep_going=False, name=None, kind=None, tag=None, json=False,
                       candidate_config=None, verbose=False, list_scenarios=False, scenario_verbose=False), **asked)
        out, code = io.StringIO(), 0
        pairs = [(m, n, v) for m in (cassian, E) for n, v in (
            ("cmd_up", up), ("cmd_down", lambda _ns: calls.append("down")), ("cmd_collect", lambda _ns: calls.append("collect")),
            ("get_runtime", lambda _t: Nodes()), ("verify_lab_ready", lambda *_a, **_k: None),
            ("_run_containerlab", lambda *_a, **_k: calls.append("containerlab"))) if hasattr(m, n)]
        with patched(pairs), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            if command == "test <lab>":
                up(None)
                calls.clear()
            CM.LAST_ERROR_MSG = ""  # as in a new process
            try:
                if command == "run":
                    E.cmd_run(argparse.Namespace(topology=str(f), scenario=ns["scenario"], all_scenarios=ns["all_scenarios"],
                                                 no_collect=False, no_test=False, capture_config=False,
                                                 **{k: bool(asked.get(k)) for k in FLAGS}))
                else:
                    E.cmd_test(argparse.Namespace(lab=str(f) if command == "the gate" else LAB, **ns))
            except SystemExit as e:
                code = e.code
        rec, text = lab / "results.json", out.getvalue()
        return {"code": code, "calls": calls, "text": text, "record": json.loads(rec.read_text()) if rec.is_file() else {},
                "exit": [ln.split(":", 1)[1].strip() for ln in text.splitlines() if ln.startswith("EXIT:")],
                "lifecycle": [ln.split(":", 1)[1].strip() for ln in text.splitlines() if ln.startswith("Lab lifecycle:")]}


def said(r):
    """What the run says its exit code is: its EXIT: line, results.json's, and results.json's verdict."""
    return r["exit"], (r["record"].get("overall") or {}).get("exit_code"), r["record"].get("result")


def leg_scen_fail():
    for command in COMMANDS:
        for sid in ("fails by its test", "fails by its wait"):
            r = lab_command(command, HOSTS, scenario=sid)
            check("SCEN-FAIL %s, a scenario that %s: exit 1, and the run says 1" % (command, sid),
                  r["code"] == 1 and said(r) == (["1"], 1, "fail") and "ERROR: Scenario FAIL: %s\n" % sid in r["text"]
                  and [s["verdict"] for s in r["record"]["scenarios"]] == ["fail"], (r["code"], said(r), r["text"][-200:]))
        r = lab_command(command, HOSTS, all_scenarios=True)
        check("SCEN-FAIL %s, --all-scenarios: the second one fails: exit 1, and the run says 1" % command,
              r["code"] == 1 and said(r) == (["1"], 1, "fail")
              and [s["verdict"] for s in r["record"]["scenarios"]] == ["pass", "fail"],
              (r["code"], said(r), r["text"][-200:]))
        r = lab_command(command, HOSTS, scenario="passes")
        check("SCEN-FAIL control: %s, a scenario that passes: exit 0, and the run says 0" % command,
              r["code"] == 0 and said(r) == (["0"], 0, "pass"), (r["code"], said(r), r["text"][-200:]))
    r = lab_command("the gate", HOSTS, all_scenarios=True, keep_going=True)
    check("SCEN-FAIL the gate, --all-scenarios --keep-going: all three run, in place of the declared tests, and two fail: exit 1, "
          "and the run says 1",
          r["code"] == 1 and said(r) == (["1"], 1, "fail")
          and [s["verdict"] for s in r["record"]["scenarios"]] == ["pass", "fail", "fail"] and r["record"]["tests"] == [],
          (r["code"], said(r), r["record"].get("tests"), r["text"][-200:]))


VALID = "Valid scenario ids: fails by its test, fails by its wait, passes"
NO_SUCH_ID = (  # (label, topology, the id asked for, the refusal's text)
    ("other scenarios are declared", HOSTS, "nope", "ERROR: scenario id 'nope' not found. " + VALID),
    ("no scenario is declared", hosts_with(lambda t: t.pop("scenarios")), "nope",
     "ERROR: no scenarios are defined in this topology (requested: nope)"),
    ("spaces on the command line", HOSTS, " passes ", "ERROR: requested scenario id(s) not found in topology:  passes "),
    ("spaces in the file", hosts_with(lambda t: t["scenarios"][0].update(id=" passes ")), "passes",
     "ERROR: requested scenario id(s) not found in topology: passes"),
)


def leg_scen_id():
    for label, topo, sid, text in NO_SUCH_ID:
        for command in COMMANDS:
            r = lab_command(command, topo, scenario=sid)
            check("SCEN-ID %s, an id the topology does not have, %s: exit 2, with the refusal's text" % (command, label),
                  r["code"] == 2 and text + "\n" in r["text"] and not r["record"].get("scenarios"), (r["code"], r["text"][-300:]))
            if command == "run":
                check("SCEN-ID run, %s: the lab it brought up is kept, and the run says so" % label,
                      r["calls"] == ["up", "collect"] and r["lifecycle"] == ["RETAINED"], (r["calls"], r["lifecycle"]))
    r = lab_command("run", HOSTS, scenario="nope", destroy_always=True)
    check("SCEN-ID run --destroy-always: exit 2, the lab is destroyed, and the run says so",
          (r["code"], r["calls"], r["lifecycle"]) == (2, ["up", "collect", "down"], ["DESTROYED"]), (r["code"], r["calls"], r["lifecycle"]))
    code = None
    CM.LAST_ERROR_MSG = ""
    with contextlib.redirect_stderr(io.StringIO()):
        try:
            T.validate_scenario_run_refs_or_die(HOSTS, scenario_ids=["nope", "nor this"])
        except SystemExit as e:
            code = e.code
    check("SCEN-ID two ids at once, which no command asks for: exit 2, with the refusal's text",
          (code, CM.LAST_ERROR_MSG) == (2, "scenario ids not found: nope, nor this. " + VALID), (code, CM.LAST_ERROR_MSG))
    for command in COMMANDS:
        r = lab_command(command, NO_SUCH_ID[1][1], all_scenarios=True)
        check("SCEN-ID control: %s, --all-scenarios where none is declared: exit 1, and its record" % command,
              r["code"] == 1 and said(r) == (["1"], 1, "fail")
              and [t["name"] for t in r["record"]["tests"]] == ["scenarios:none-defined"],
              (r["code"], said(r), r["text"][-200:]))


STEP = [{"run": "there"}]
WRONG_IN_FILE = (  # (label, edit, the first words of the refusal)
    ("scenarios is no list", lambda t: t.update(scenarios={"a": 1}), "ERROR: scenarios: "),
    ("a scenario is no mapping", lambda t: t["scenarios"].append("x"), "ERROR: scenarios[4]: "),
    ("an unknown key", lambda t: t["scenarios"].append({"id": "x", "no_such_key": 1, "steps": STEP}), "ERROR: scenarios[4]: "),
    ("no id", lambda t: t["scenarios"].append({"steps": STEP}), "ERROR: scenarios[4]: "),
    ("an id given twice", lambda t: t["scenarios"].append({"id": "passes", "steps": STEP}), "ERROR: scenarios[4]: "),
    ("a run of a test that is not there", lambda t: t["scenarios"].append({"id": "x", "steps": [{"run": "no such test"}]}),
     "ERROR: scenario 'x' references unknown test"),
    ("control: steps is no list", lambda t: t["scenarios"].append({"id": "x", "steps": "a"}), "ERROR: scenario 'x': "),
    ("control: an unknown fault", lambda t: t["scenarios"].append({"id": "x", "steps": [{"fault": {"no_such_fault": {}}}]}),
     "ERROR: scenario 'x' step[1].fault: "),
)
PREFIXES = {"ctx": "scenarios[1]", "sctx": "scenario 'x' step[1]"}  # what the function's two prefixes stand for


def first_words():
    """The first words of each refusal in validate_scenarios that has no code of its own, read from its code: {words: line}."""
    found = {}
    for c in ast.walk(ast.parse(inspect.getsource(T.validate_scenarios))):
        if not (isinstance(c, ast.Call) and isinstance(c.func, ast.Name) and c.func.id == "die"):
            continue
        if len(c.args) > 1 or any(k.arg == "code" for k in c.keywords):
            continue
        part = c.args[0].values[0] if isinstance(c.args[0], ast.JoinedStr) else c.args[0]
        name = getattr(getattr(part, "value", None), "id", None)
        found.setdefault(PREFIXES.get(name) if name else getattr(part, "value", None), c.lineno)
    return found


def leg_scen_input():
    for label, edit, words in WRONG_IN_FILE:
        for command in COMMANDS[:2]:
            r = lab_command(command, hosts_with(edit), scenario="passes")
            check("SCEN-INPUT %s, %s: exit 2, before `up`, with its text" % (command, label),
                  r["code"] == 2 and words in r["text"] and r["calls"] == [], (r["code"], r["calls"], r["text"][-300:]))
    found = first_words()
    check("SCEN-INPUT the first words of every refusal of validate_scenarios are read, and there are some of each prefix",
          all(isinstance(w, str) and w for w in found) and set(PREFIXES.values()) <= set(found), found)
    for words in sorted(w for w in found if isinstance(w, str)):
        with patched([(E, "_judge_run_input", lambda _p, _w=words: CM.die(_w + " and the rest"))]):
            r = lab_command("run", HOSTS, scenario="passes")
        check("SCEN-INPUT run, a refusal that begins %r: exit 2" % words, r["code"] == 2, (r["code"], r["text"][-200:]))
    for command in COMMANDS[:2]:
        r = lab_command(command, HOSTS, up_says="scenario 'x': some other text", scenario="passes")
        check("SCEN-INPUT control: %s, another text that begins \"scenario \", raised with 1 in `up`: exit 2, as before" % command,
              (r["code"], r["calls"][:1]) == (2, ["up"]), (r["code"], r["calls"], r["text"][-200:]))


def not_reached(first):
    """HOSTS's test named `first`, then a must-not, a must and one that declares nothing, of another kind and with no tag."""
    def edit(t):
        t["tests"] = [dict(next(x for x in t["tests"] if x["name"] == first), tags=["mine"])] + [
            dict({"name": n, "kind": "tcp", "src": "h1", "to": "10.0.1.11", "port": 80}, **e) for n, e in (
                ("must not", {"expect": "fail"}), ("must", {"expect": "pass"}), ("says nothing", {}))]
        del t["scenarios"]
    return hosts_with(edit)


NOT_REACHED = (  # (the reason the place writes, the test that runs, the options)
    ("fail_fast", "not there", {}),
    ("filtered_by_name", "there", {"name": "there"}),
    ("filtered_by_kind", "there", {"kind": "ping"}),
    ("filtered_by_tag", "there", {"tag": ["mine"]}),
)


def leg_not_reached():
    written = [v.value for d in ast.walk(ast.parse(inspect.getsource(E))) if isinstance(d, ast.Dict)
               for k, v in zip(d.keys, d.values) if isinstance(k, ast.Constant) and k.value == "not_executed_reason"]
    check("NOT-REACHED the engine records a test that was not reached at four places, one for each reason driven here",
          sorted(written) == sorted(r for r, _f, _o in NOT_REACHED), written)
    for reason, first, asked in NOT_REACHED:
        for command in (COMMANDS[0], COMMANDS[2]):
            r = lab_command(command, not_reached(first), **asked)
            got = [(t["name"], t["expected"], (t.get("meta") or {}).get("not_executed_reason"))
                   for t in r["record"].get("tests") or [] if t["verdict"] == "not_executed"]
            check("NOT-REACHED %s, %s: `expected` is what the topology declares" % (command, reason),
                  got == [("must not", "fail", reason), ("must", "pass", reason), ("says nothing", "pass", reason)], got)
            ran = [(t["name"], t["expected"], t["verdict"]) for t in r["record"].get("tests") or [] if t["verdict"] != "not_executed"]
            check("NOT-REACHED control: %s, %s: the one test that ran keeps its record, and the exit code is its own" % (command, reason),
                  (ran, r["code"]) == (([(first, "pass", "fail")], 1) if reason == "fail_fast" else ([(first, "pass", "pass")], 0)),
                  (ran, r["code"], r["text"][-300:]))


def cap_topo(*scenarios):
    """V's topology, r1 (frr), s1 (sonic-vm), h1 and h2 (hosts), with fw1 (nft-fw) and a link between the hosts. A scenario is a
    list of steps; they are named c1, c2 and so on."""
    t = V._w14_topo()
    t["nodes"].append({"name": "fw1", "type": "nft-fw"})
    t["links"] += [{"endpoints": ["fw1:eth1", "r1:eth3"]}, {"endpoints": ["h1:eth2", "h2:eth2"]}]
    t["scenarios"] = [{"id": "c%d" % i, "steps": s} for i, s in enumerate(scenarios, start=1)]
    return t


WAIT = {"wait": {"seconds": 1}}
START, STOP = {"pcap_start": {"target": {"node": "h1", "iface": "eth1"}}}, {"pcap_stop": {}}
TWICE = ("ERROR: scenario '%s' step[%d].pcap_start: a capture is already running, started at step[%d]. Why: a scenario runs one "
         "capture at a time. Valid: stop it with pcap_stop before step[%d].\n")


def leg_capture_refused():
    on = {n["type"]: n["name"] for n in cap_topo()["nodes"] if n["type"] != "host"}
    check("CAPTURE-REFUSED the node types driven here are the ones the model registers", set(on) == set(M.NOS_PROVIDERS), on)
    links = (("h1", "h2", {}), ("r1", "h1", {}), ("fw1", "r1", {}), ("h1", "h2", {"a_if": "eth2", "b_if": "eth2"}))
    for act in ("pcap_start", "pcap_stop"):
        place = "ERROR: scenario 'c1' step[1].%s.target: %s\n"
        for ntype, name in sorted(on.items()):
            step = {act: {"target": {"node": name, "iface": "eth1"}}}
            want = V.PMR_CAPTURE_NODE % (name, ntype)
            if ntype == "sonic-vm":  # T-16 stands: the provider's own reason
                want = want.split("Why: ")[0] + "Why: " + V.W14_REASONS["packet_capture"] + ". " + V.PMR_CAPTURE_VALID
            got = V._w14(cap_topo([step]))
            check("CAPTURE-REFUSED %s on a node of type %s: exit 2, the text whole" % (act, ntype), got == (2, place % (act, want)), got)
            own = cap_topo([step])
            next(n for n in own["nodes"] if n["name"] == name)["image"] = "example.org/with-tcpdump:1"
            got = V._w14(own)
            check("CAPTURE-REFUSED %s on a node of type %s with an image of the operator's own: the same" % (act, ntype),
                  got == (2, place % (act, want)), got)
        for a, b, ifs in links:
            got = V._w14(cap_topo([{act: {"target": dict(ifs, a=a, b=b)}}]))
            check("CAPTURE-REFUSED %s by link, %s and %s%s: exit 2, the text whole" % (act, a, b, ", with interfaces" if ifs else ""),
                  got == (2, place % (act, V.PMR_CAPTURE_LINK % (a, b))), got)
        new = {"nodes": [{"name": "n1", "type": "a-new-type"}], "scenarios": [{"id": "c1", "steps": [{act: {"target": {
            "node": "n1", "iface": "eth1"}}}]}]}
        err, code = io.StringIO(), None
        with contextlib.redirect_stderr(err):
            try:
                T.validate_scenarios(new)
            except SystemExit as e:
                code = e.code
        check("CAPTURE-REFUSED %s on a node of a type nobody registered: refused by default" % act,
              (code, err.getvalue()) == (2, place % (act, V.PMR_CAPTURE_NODE % ("n1", "a-new-type"))), (code, err.getvalue()))
    for label, scenarios, sid, n, m in (("two starts", [[START, START]], "c1", 2, 1),
                                        ("a third one, after a stop", [[START, WAIT, STOP, START, WAIT, START]], "c1", 6, 4),
                                        ("in the second scenario", [[START, STOP], [WAIT, START, START]], "c2", 3, 2)):
        got = V._w14(cap_topo(*scenarios))
        check("CAPTURE-REFUSED %s: exit 2, and the text names both steps" % label, got == (2, TWICE % (sid, n, m, n)), got)
    for label, scenarios in (("a host by node and iface, then a stop", [[START, STOP]]), ("two captures, one after the other", [[START, STOP, START, STOP]]),
                             ("one in each of two scenarios, the first never stopped", [[START, WAIT], [START, STOP]]),
                             ("a stop that names a host", [[START, {"pcap_stop": START["pcap_start"]}, START]])):
        got = V._w14(cap_topo(*scenarios))
        check("CAPTURE-REFUSED control: %s: admitted" % label, got == (None, ""), got)
    for label, steps, text in (("a capture on an frr node", [{"pcap_start": {"target": {"node": "r1", "iface": "eth1"}}}],
                                "step[1].pcap_start.target: " + V.PMR_CAPTURE_NODE % ("r1", "frr")),
                               ("a second start", [START, START], (TWICE % ("c1", 2, 1, 2)).split("' ", 1)[1].strip())):
        bad = cap_topo(steps)
        got = V.pmr_commands(bad, bad, only=[c for c in V.PMR_FRR_EXITS if c != "collect" and "--two-run" not in c])
        for cmd, (code, text_out, touched) in got.items():
            check("CAPTURE-REFUSED `%s` with %s: exit 2, the text, nothing touched" % (cmd, label),
                  code == 2 and "scenario 'c1' " + text in text_out and not touched, (code, text_out[-300:], touched))
    good = {"name": "capture-control", "nodes": [{"name": n, "type": "host"} for n in ("h1", "h2")],  # no VM: `up` asks for /dev/kvm
            "links": [{"endpoints": ["h1:eth1", "h2:eth1"], "ipv4": ["192.0.2.1/24", "192.0.2.2/24"]}], "tests": [],
            "scenarios": [{"id": "c1", "steps": [START, STOP]}]}
    code, text_out, touched = V.pmr_commands(good, good, only=("up",))["up"]
    check("CAPTURE-REFUSED control: `up` with a capture on a host goes on to `containerlab deploy`, and gets no further",
          code != 0 and any("containerlab deploy" in t for t in touched), (code, text_out[-300:], touched))


leg_run_refused()
leg_run_stage()
leg_run_control()
leg_scen_fail()
leg_scen_id()
leg_scen_input()
leg_not_reached()
leg_capture_refused()

if _FAILED:
    print("RESULT: RED -- %d of %d checks failed: %s" % (len(_FAILED), _COUNT[0], "; ".join(_FAILED)))
    sys.exit(1)
print("RESULT: GREEN -- %d checks: a refused `cassian run` leaves a running lab alone (REQ-PMR-27); a failed scenario exits 1 and "
      "a wrong one 2 (REQ-PMR-43); a test not reached is recorded with what the topology expects of it (REQ-PMR-28); a capture is "
      "taken on a host only, one at a time (REQ-PMR-19, -22)." % _COUNT[0])
sys.exit(0)
