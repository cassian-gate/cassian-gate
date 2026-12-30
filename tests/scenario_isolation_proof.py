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

LEGS (PO-10; REQ-PMR-23, -25 and -26, row BL-P2-4.5c-335; PMR-S8-R2 and -R3). The violation: h1 reaches h2, which it must not. A fault
that a scenario injected hides it from every later read of these nodes, whether it was undone or not.
  AFTER-FAULT  A run that selects a scenario after one that injects a fault: refused, exit 2, with U-10's text whole and the way out of
               the command in use, with nothing brought up and nothing run. Each fault, left and undone, under `expect: fail` and
               `pass`; on the gate, in `cassian run` under every set of teardown flags, on a kept lab, in both halves of a two-run and
               in `replay --gate`. Selected alone, the scenario is judged: the must-not fails and the must-pass passes. The faults
               are the validator's own list, so one that is added with no case here is red. So is a new function that holds the
               selection. Controls, admitted: the fault last, the fault's scenario alone, a scenario that only brings a link up.
  TWO-RUN      What a two-run is told before it starts: a wrong scenario in either half gives one reason, exit 2, and the line that
               names the half where there are two; never "deploy/provision failed". A half that cannot be read, validated or
               resolved is left to the two-run's own lines, with nothing printed before them.
  REPLAY       `replay --gate` runs what the run of the record had selected, and `--verify-results` finds it the same: all scenarios,
               one by its id, or the declared tests. A record that an older version made over a fault is refused.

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

LEGS (PO-12, the captures; REQ-PMR-20 and -21, row BL-P2-4.5c-360; PMR-S7-R1 to -R3). The nodes have a shell and a tcpdump that
are constructed: a start writes a file in the node, and a file whose tcpdump still runs says so when it is copied out.
  CAPTURE-ENDS   A capture never stopped, however its scenario ends: after its last step, after a test and after a wait_for that
               fails, with and without --keep-going, and after a step that stops the run. On the three commands: tcpdump is
               stopped, then the file is copied out under the scenario's folder; its .meta.json and its evidence entry say how the
               closing went, with no `step_seq_stop`. The exit code, the verdicts and the message are those of the same scenario
               with no capture. Where a step stopped the run, what remains is the file and its .meta.json (PMR-S7-R3).
  CAPTURE-OWN    Two scenarios with a capture each: each has its own folder, file and entries, and nothing goes to `None`. The
               second one's capture starts whatever became of the first. Ids that would share a folder get their own, inside the
               folder of captures, and the same one when the scenario runs alone (PMR-S7-R2). The scenario runner does not read
               the id that was asked for on the command line.
  CAPTURE-WRONG  Every command that a capture sends, failing in each way it can: the run goes on, no verdict, exit code or
               message moves, the evidence says what went wrong and names no path of this machine, and the next capture starts. A
               file that an earlier run left in the node is not taken for this capture's.

NON-VACUITY. RUN-REFUSED and RUN-STAGE are red on the tree before the repair (cassian-gate ed80003). The planted
mutations and their outcomes are in the message of the commit that landed the legs. SCEN-FAIL, SCEN-ID, SCEN-INPUT and
NOT-REACHED are red on cassian-gate fbf3dd5, and CAPTURE-REFUSED, CAPTURE-ENDS, CAPTURE-OWN and
CAPTURE-WRONG on 439238d. AFTER-FAULT, TWO-RUN and REPLAY are red on f32b704.

COVERAGE LIMITS (PBE-P2-8, -14). The stand-in answers as it is told: that containerlab removes a lab when it is asked to
is not shown here. The five ways of refusing are a list by hand, one for each source and code; a refusal raised later,
inside `up` after the input was judged valid (an image that is missing, a deploy that fails), is RUN-STAGE's. SCEN-FAIL
fails a scenario by a ping test and by a ping wait: another step that fails ends the run by the same line of the engine, and
is not driven here. A two-run judges its halves by their records, not by these exit codes, and is not driven either.
NOT-REACHED reads the records of ping and tcp tests; the four places do not look at the kind of the test. CAPTURE-REFUSED judges
the validator's own answer: that an image has no tcpdump is not shown here. Its commands are a list by hand, without `replay`;
`collect` judges no scenario.
AFTER-FAULT shows that no such run starts. That a fault really changes a network, and that the ways out work, is for a lab. In a
two-run the hand-over is written down and no half runs. REPLAY's bundles are the gate's own records over the stand-in nodes.
The other capture legs run no tcpdump and no container. A process that is killed from outside closes nothing. Folders are told
apart as they are written: a file system that takes `S1` for `s1` puts the two in one.

Run:  python3 tests/scenario_isolation_proof.py      Exit 0 = GREEN, 1 = RED.
"""
import argparse
import ast
import contextlib
import copy
import inspect
import io
import itertools
import json
import os
import subprocess
import sys
import tempfile
import textwrap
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


def run_command(topo, flags=(), *, name="topo.yaml", lab_up=True, up=None, capture=None, test=None, collect=None, **asked):
    """`cassian run` through the engine's own cmd_run. `lab_up`: whether the stand-in says that the lab's containers run
    (its files are on disk either way). `up`, `capture`, `test` and `collect` replace a stage by what it raises (None: it
    succeeds, but `capture` None asks for no capture, and `up` None is the engine's own cmd_up, whose deploy the stand-in
    fails at exit 1). `asked`: other options of the command. Returns a dict."""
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
                E.cmd_run(argparse.Namespace(topology=str(f), capture_config=capture is not None,
                                             **dict(dict(no_collect=False, no_test=False, scenario=None, all_scenarios=False), **asked),
                                             **{k: k in flags for k in FLAGS}))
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


def lab_command(command, topo, up_says=None, nodes=None, **asked):
    """One of COMMANDS through the engine's own cmd_run and cmd_test, over Nodes. `up` writes the lab's resolved topology,
    as the real one does, or stops at exit 1 with the text `up_says`; `up`, `down` and `collect` are written down. `nodes`: what
    answers in place of Nodes. `asked`: the command's options. Returns a dict."""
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
            ("get_runtime", lambda _t: nodes or Nodes()), ("verify_lab_ready", lambda *_a, **_k: None),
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
            except Exception as e:  # nothing may escape a command: no exit code is this text
                code = "%s escaped: %s" % (type(e).__name__, e)
        rec, text = lab / "results.json", out.getvalue()
        pcap = lab / "artifacts" / "pcap"
        return {"code": code, "calls": calls, "text": text, "record": json.loads(rec.read_text()) if rec.is_file() else {},
                "captures": {os.path.relpath(p, pcap): p.read_text() for p in tmp.rglob("*") if p.name.endswith((".pcap", ".meta.json"))},
                "exit": [ln.split(":", 1)[1].strip() for ln in text.splitlines() if ln.startswith("EXIT:")],
                "lifecycle": [ln.split(":", 1)[1].strip() for ln in text.splitlines() if ln.startswith("Lab lifecycle:")]}


def replay(record, topo, verify=False, nodes=None):
    """`cassian replay --gate` of the bundle that `record` and `topo` make, through the engine's own cmd_replay and cmd_test."""
    calls = []
    with workspace() as tmp:
        given, bundle = tmp / "topo.yaml", tmp / "bundle"
        bundle.mkdir()
        given.write_text(yaml.safe_dump(topo, sort_keys=False), encoding="utf-8")
        (bundle / "results.json").write_text(json.dumps(record), encoding="utf-8")
        resolved = E.resolve_topology(yaml.safe_load(given.read_text(encoding="utf-8")), topo_path=given)
        (bundle / "topology.resolved.yaml").write_text(yaml.safe_dump(resolved, sort_keys=False), encoding="utf-8")

        def up(ns):
            calls.append("up")
            t = yaml.safe_load(Path(ns.topology).read_text(encoding="utf-8"))
            A.lab_dir(t["name"]).mkdir(parents=True)
            (A.lab_dir(t["name"]) / "topology.resolved.yaml").write_text(yaml.safe_dump(t, sort_keys=False), encoding="utf-8")

        out, code = io.StringIO(), 0
        pairs = [(m, n, v) for m in (cassian, E) for n, v in (
            ("cmd_up", up), ("cmd_down", lambda _ns: None), ("cmd_collect", lambda _ns: None),
            ("get_runtime", lambda _t: nodes or Nodes()), ("verify_lab_ready", lambda *_a, **_k: None)) if hasattr(m, n)]
        with patched(pairs), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            CM.LAST_ERROR_MSG = ""
            try:
                E.cmd_replay(argparse.Namespace(artifacts=str(bundle), gate=True, verbose=False, verify_results=verify))
            except SystemExit as e:
                code = e.code
        made = [json.loads(p.read_text()) for p in (tmp / "labs").glob("clab-*/results.json")]
        return {"code": code, "calls": calls, "text": out.getvalue(), "record": made[0] if made else {}}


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


IFACE = {"node": "h1", "if": "eth1"}
LINK = {"a": "h1", "a_if": "eth1", "b": "h2", "b_if": "eth1"}
FAULTS = {  # each fault that a scenario can inject: the step, and the step that undoes it, where the language has one
    "link_down": (LINK, {"link_up": LINK}),
    "interface_down": (IFACE, {"interface_up": IFACE}),
    "packet_loss": (dict(IFACE, loss_percent=30), {"packet_loss": dict(IFACE, loss_percent=0)}),
    "latency": (dict(IFACE, latency_ms=50), {"latency": dict(IFACE, latency_ms=0)}),
    "bandwidth_cap": (dict(IFACE, bandwidth_mbps=1), None),
    "prefix_blackhole": ({"node": "h1", "prefix": "10.0.1.0/24"}, None),
}
RESTORES = {"link_up", "interface_up"}
FRESH = "run them one by one, each with --scenario <id> in place of --all-scenarios."
KEPT = ("run them one by one, each with --scenario <id>, and rebuild the lab with `cassian up <topology.yaml> --reconfigure` "
        "after each one that injects a fault.")
AGAIN = ("a replay cannot select one scenario. Run them one by one from the topology file: cassian test <topology.yaml> "
         "--scenario <id>.")
WAY_OUT = {"the gate": FRESH, "run": FRESH, "test <lab>": KEPT}
HALF = "ERROR: two-run: the refusal above concerns the %s topology given with %s: %s. Nothing was deployed.\n"


def after_fault_text(fault, way_out, earlier="breaks", later="asks"):
    return ("ERROR: scenario '%s' comes after scenario '%s', which injects a fault (%s). Why: a verdict may not rest on what an "
            "earlier scenario left in the lab, restored or not. Valid: %s\n" % (later, earlier, fault, way_out))


def fault_topo(steps, expect="fail", last=False):
    """HOSTS with the check that h1 reaches h2 under `expect`, a scenario `breaks` with `steps`, and a scenario `asks` that runs
    the check: after `breaks`, or before it (`last`)."""
    def edit(t):
        t["tests"] = [dict(t["tests"][0], expect=expect)]
        t["scenarios"] = [{"id": "breaks", "steps": steps}, {"id": "asks", "steps": [{"run": "there"}]}][::-1 if last else 1]
    return hosts_with(edit)


class FaultNodes(Nodes):
    """Nodes on which a fault, once applied, hides h2 from h1 for good, undone or not."""
    def __init__(self):
        self.applied = []

    def substrate_exec(self, _lab, _node, cmd, **_k):
        if "show" not in cmd:
            self.applied.append(" ".join(cmd))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def exec(self, lab, node, cmd, **k):
        text = " ".join(str(c) for c in cmd)
        if "blackhole" in text:
            self.applied.append(text)
        elif "ping -c" in text and self.applied:
            return subprocess.CompletedProcess(cmd, 1, "2 packets transmitted, 0 received\n", "")
        return super().exec(lab, node, cmd, **k)


def two_run(topo, baseline=None, *, edit_file=None, **asked):
    """`cassian test --two-run` through the engine's own cmd_test. The hand-over is written down and goes no further."""
    handed = []
    with workspace() as tmp:
        f, g = tmp / "change.yaml", tmp / "baseline.yaml"
        f.write_text(yaml.safe_dump(topo, sort_keys=False), encoding="utf-8")
        if baseline is not None:
            g.write_text(yaml.safe_dump(baseline, sort_keys=False), encoding="utf-8")
        if edit_file:
            edit_file(f, g)
        ns = dict(dict(lab=None, two_run=True, two_run_topology=str(f), two_run_baseline_topology=None if baseline is None else str(g),
                       candidate_config=str(tmp), scenario=None, all_scenarios=False), **asked)
        out, code = io.StringIO(), 0
        with patched([(E, "_cmd_test_two_run", lambda a: handed.append((a.scenario, a.all_scenarios)))]), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            CM.LAST_ERROR_MSG = "as it was"
            try:
                E.cmd_test(argparse.Namespace(**ns))
            except SystemExit as e:
                code = e.code
        return {"code": code, "handed": handed, "text": out.getvalue().replace(str(tmp), "<tmp>"), "last": CM.LAST_ERROR_MSG}


def fault_names():
    """The faults validate_scenarios admits, read from its code."""
    found = [{e.value for e in c.comparators[0].elts} for c in ast.walk(ast.parse(inspect.getsource(T.validate_scenarios)))
             if isinstance(c, ast.Compare) and isinstance(c.comparators[0], ast.Tuple)
             and isinstance(c.left, ast.Name) and c.left.id == "action" and isinstance(c.ops[0], ast.NotIn)]
    return found[0] if len(found) == 1 else found


HOLD_THE_SELECTION = {  # each function in src/ that reads or passes `all_scenarios`
    "cassian_engine.py": {"_selected_scenarios", "_refuse_scenario_after_fault", "_refuse_two_run_scenarios", "cmd_replay", "cmd_run",
                          "cmd_test"},
    "cassian_two_run.py": {"_cmd_test_two_run"},       # each half, judged before the hand-over (TWO-RUN)
    "cassian_tests.py": {"write_test_summary_artifact"},  # prints what a finished run had selected
}


def leg_after_fault():
    check("AFTER-FAULT the faults of this leg, and the two that bring something up, are the ones the validator admits",
          fault_names() == set(FAULTS) | RESTORES, fault_names())
    check("AFTER-FAULT a fault that nobody has written yet counts as injected",
          getattr(E, "_injected_fault", lambda _step: "")({"fault": {"no_such_fault": {}}}) == "no_such_fault")
    held = {}
    for f in sorted((ROOT / "src").glob("cassian*.py")):
        names = {d.name for d in ast.parse(f.read_text(encoding="utf-8")).body if isinstance(d, ast.FunctionDef) for n in ast.walk(d)
                 if "all_scenarios" in [getattr(n, a, None) for a in ("id", "arg", "attr", "value")]}
        if names:
            held[f.name] = names
    check("AFTER-FAULT the functions that hold the selection are the ones this leg drives", held == HOLD_THE_SELECTION, held)
    for fault, (spec, undo) in FAULTS.items():
        for word, steps in (("left", [{"fault": {fault: spec}}]),) + ((("undone", [{"fault": {fault: spec}}, {"fault": undo}]),) if undo else ()):
            for expect in ("fail", "pass"):
                topo, name = fault_topo(steps, expect), "%s, %s, expect: %s" % (fault, word, expect)
                for command, way_out in WAY_OUT.items():
                    nodes = FaultNodes()
                    r = lab_command(command, topo, nodes=nodes, all_scenarios=True)
                    check("AFTER-FAULT %s, %s: exit 2, U-10's text, nothing brought up and nothing run" % (command, name),
                          r["code"] == 2 and after_fault_text(fault, way_out) in r["text"] and r["text"].count("ERROR:") == 1
                          and not r["calls"] and not nodes.applied and not r["record"], (r["code"], r["calls"], nodes.applied, r["text"][-400:]))
                    nodes = FaultNodes()
                    r = lab_command(command, topo, nodes=nodes, scenario="asks")
                    want = 1 if expect == "fail" else 0
                    check("AFTER-FAULT %s, %s: the scenario alone is judged: exit %d" % (command, name, want),
                          r["code"] == want and [x["id"] for x in r["record"].get("scenarios", [])] == ["asks"], (r["code"], r["text"][-300:]))
    lost = [{"fault": {"packet_loss": FAULTS["packet_loss"][0]}}]
    text = after_fault_text("packet_loss", FRESH)
    for flags in FLAG_SETS:
        r = run_command(fault_topo(lost), flags, all_scenarios=True)
        check("AFTER-FAULT run; flags: %s: exit 2, U-10's text, and the lab that is up is left as it was"
              % (" ".join("--" + x.replace("_", "-") for x in flags) or "none"),
              r["code"] == 2 and text in r["text"] and r["same"] and set(r["lifecycle"]) <= {"RETAINED"}
              and not [c for c in r["calls"] if c.split()[0] in ("containerlab", "test", "collect", "up")], (r["code"], r["calls"], r["text"][-300:]))
    r = run_command(fault_topo(lost), all_scenarios=True, no_test=True, up="ok", lab_up=False)
    check("AFTER-FAULT control: `run --no-test --all-scenarios` runs no scenario, and goes on", (r["code"], r["calls"][:2]) == (0, ["up", "collect"]), r)
    r = lab_command("the gate", fault_topo(lost), all_scenarios=True, list_scenarios=True)
    check("AFTER-FAULT control: `--list-scenarios` lists them", r["code"] == 0 and "- breaks: (steps: 1)" in r["text"], (r["code"], r["text"]))
    three = fault_topo(lost)
    three["scenarios"].insert(0, {"id": "first", "steps": [{"run": "there"}]})
    three["scenarios"].append({"id": "later still", "steps": lost})
    for command, way_out in WAY_OUT.items():
        r = lab_command(command, three, all_scenarios=True, scenario="asks")
        check("AFTER-FAULT %s, both options given, a scenario before the fault: the text names the fault's scenario and the next one" % command,
              r["code"] == 2 and after_fault_text("packet_loss", way_out) in r["text"], (r["code"], r["text"][-300:]))
        for label, topo, asked, ran in (
                ("the fault last", fault_topo(lost, "pass", last=True), dict(all_scenarios=True), ["asks", "breaks"]),
                ("the fault's scenario alone, which asks after its own fault", fault_topo(lost + [{"run": "there"}]), dict(scenario="breaks"), ["breaks"]),
                ("a scenario before it that only brings a link up", fault_topo([{"fault": FAULTS["link_down"][1]}], "fail"),
                 dict(all_scenarios=True), ["breaks", "asks"])):
            nodes = FaultNodes()
            r = lab_command(command, topo, nodes=nodes, **asked)
            check("AFTER-FAULT control: %s, %s: admitted, exit 0, and it ran" % (command, label),
                  r["code"] == 0 and [x["id"] for x in r["record"].get("scenarios", [])] == ran and nodes.applied, (r["code"], nodes.applied, r["text"][-300:]))


def leg_two_run():
    bad, good = fault_topo([{"fault": {"packet_loss": FAULTS["packet_loss"][0]}}]), hosts_with(lambda t: None)
    first, change = after_fault_text("packet_loss", FRESH), ("change", "--two-run-topology", "<tmp>/change.yaml")
    base = ("baseline", "--two-run-baseline-topology", "<tmp>/baseline.yaml")
    for label, topo, baseline, half in (("one topology", bad, None, None), ("two topologies, the baseline", good, bad, base),
                                        ("two topologies, the change", bad, good, change), ("two topologies, both", bad, bad, base)):
        r = two_run(topo, baseline, all_scenarios=True)
        check("TWO-RUN a scenario after a fault, %s: exit 2, U-10's text, the half where there are two, and no hand-over" % label,
              (r["code"], r["text"], r["handed"]) == (2, first + (HALF % half if half else ""), []), r)
        r = two_run(topo, baseline, scenario="asks" if half is None or half is change else "passes")
        check("TWO-RUN control: one scenario selected, %s: handed over, with nothing printed" % label,
              (r["code"], r["text"], len(r["handed"]), r["last"]) == (0, "", 1, "as it was"), r)
    for label, edit, _code in REFUSED_INPUTS[3:]:
        topo = topo_with(edit)
        got = V.pmr_commands(topo, topo, only=("test --two-run, one topology", "test --two-run, two topologies"))
        for cmd, (code, text, touched) in got.items():
            errors = [ln for ln in text.splitlines() if ln.startswith("ERROR:")]
            check("TWO-RUN `%s` with a scenario refused by %s: exit 2, one reason, nothing deployed" % (cmd, label),
                  code == 2 and errors[0].startswith("ERROR: scenario 's1' step[2]") and "deploy/provision failed" not in text and not touched
                  and len(errors) == (2 if "two topologies" in cmd else 1) and all("two-run: the refusal above" in e for e in errors[1:]),
                  (code, text[-400:], touched))
    for label, kw in (("a change file that is not there", dict(edit_file=lambda f, g: f.unlink())),
                      ("a change file that is no YAML", dict(edit_file=lambda f, g: f.write_text("a: [", encoding="utf-8"))),
                      ("a topology the validator refuses", dict(edit_file=lambda f, g: f.write_text("name: x\nno_such_key: 1\n", encoding="utf-8")))):
        for baseline in (None, bad):
            r = two_run(bad, baseline, all_scenarios=True, **kw)
            check("TWO-RUN %s, %s: left to the two-run's own lines, with nothing printed before them"
                  % (label, "one topology" if baseline is None else "a baseline that B29 would refuse"),
                  (r["code"], r["text"], len(r["handed"]), r["last"]) == (0, "", 1, "as it was"), r)
    unresolved = hosts_with(lambda t: (t.update(scenarios=bad["scenarios"]), t["tests"].append({"name": "x", "kind": "invariant", "type": "nope"})))
    r = two_run(unresolved, all_scenarios=True)
    check("TWO-RUN a topology the resolver refuses: the same", (r["code"], r["text"], len(r["handed"]), r["last"]) == (0, "", 1, "as it was"), r)
    r = two_run(bad, bad, all_scenarios=True, lab="given")
    check("TWO-RUN a positional with two topologies: the same", (r["code"], r["text"], len(r["handed"])) == (0, "", 1), r)


def leg_replay():
    lost = [{"fault": {"packet_loss": FAULTS["packet_loss"][0]}}]
    two = hosts_with(lambda t: t.update(tests=t["tests"][:1], scenarios=[{"id": x, "steps": [{"run": "there"}]} for x in ("a", " b ")]))
    for label, topo, asked, ran, tests in (
            ("all of two scenarios", two, dict(all_scenarios=True), ["a", " b "], 0),
            ("one of two, by an id with spaces", two, dict(scenario=" b "), [" b "], 0),
            ("the declared tests", two, {}, [], 1),
            ("a fault last", fault_topo(lost, "pass", last=True), dict(all_scenarios=True), ["asks", "breaks"], 0)):
        source = lab_command("the gate", topo, nodes=FaultNodes(), **asked)
        for verify in (False, True):
            r = replay(source["record"], topo, verify, nodes=FaultNodes())
            check("REPLAY of %s%s: exit 0, and it runs the same" % (label, ", --verify-results" if verify else ""),
                  (source["code"], r["code"], r["calls"]) == (0, 0, ["up"]) and len(r["record"]["tests"]) == tests
                  and [x["id"] for x in r["record"]["scenarios"]] == [x["id"] for x in source["record"]["scenarios"]] == ran,
                  (source["code"], r["code"], [x["id"] for x in r["record"].get("scenarios", [])], r["text"][-300:]))
    topo = fault_topo(lost, "pass")
    with patched([(E, "_refuse_scenario_after_fault", lambda *_a, **_k: None)] * hasattr(E, "_refuse_scenario_after_fault")):
        source = lab_command("the gate", topo, all_scenarios=True, keep_going=True, nodes=FaultNodes())
    check("REPLAY the older record is one of both scenarios", [x["id"] for x in source["record"]["scenarios"]] == ["breaks", "asks"], source["record"])
    for verify in (False, True):
        r = replay(source["record"], topo, verify)
        check("REPLAY of an older record over a fault%s: exit 2, U-10's text with a replay's way out, nothing brought up"
              % (", --verify-results" if verify else ""),
              r["code"] == 2 and after_fault_text("packet_loss", AGAIN) in r["text"] and not r["calls"], (r["code"], r["calls"], r["text"][-400:]))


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
        got = V.pmr_commands(bad, bad, only=[c for c in V.PMR_FRR_EXITS if c != "collect"])
        for cmd, (code, text_out, touched) in got.items():
            check("CAPTURE-REFUSED `%s` with %s: exit 2, the text, nothing touched" % (cmd, label),
                  code == 2 and "scenario 'c1' " + text in text_out and not touched, (code, text_out[-300:], touched))
    good = {"name": "capture-control", "nodes": [{"name": n, "type": "host"} for n in ("h1", "h2")],  # no VM: `up` asks for /dev/kvm
            "links": [{"endpoints": ["h1:eth1", "h2:eth1"], "ipv4": ["192.0.2.1/24", "192.0.2.2/24"]}], "tests": [],
            "scenarios": [{"id": "c1", "steps": [START, STOP]}]}
    code, text_out, touched = V.pmr_commands(good, good, only=("up",))["up"]
    check("CAPTURE-REFUSED control: `up` with a capture on a host goes on to `containerlab deploy`, and gets no further",
          code != 0 and any("containerlab deploy" in t for t in touched), (code, text_out[-300:], touched))


class CaptureNodes(Nodes):
    """Nodes with a shell and a tcpdump, for captures. `log`: what the engine asked for, in order. `wrong`: {the command, by its
    word in the log: what is raised in its place, or what a start prints}. `files`: {(node, path): (its text, the pid that
    writes it)}. A ping to `stops_at` ends the process, as a step that refuses does."""
    def __init__(self, wrong=None, files=None, stops_at=None, tcpdump=True, suffix=""):
        self.log, self.wrong, self.files, self.live = [], wrong or {}, dict(files or {}), set()
        self.stops_at, self.tcpdump, self.suffix = stops_at, tcpdump, suffix

    def exec(self, lab, node, cmd, **k):
        if self.stops_at and self.stops_at in " ".join(map(str, cmd)):
            CM.die("the node is gone", code=2)
        return super().exec(lab, node, cmd, **k)

    def substrate_exec(self, _lab, node, cmd, **_k):
        line, printed, rc = cmd[-1], "", 0
        word = "start" if "tcpdump " in line and "echo $!" in line else {"test": "look", "kill": "stop", "pkill": "stop", "rm": "clean"}[line.split()[0]]
        self.log.append((word, node))
        wrong = self.wrong.get(word)
        if isinstance(wrong, BaseException):
            raise wrong
        if callable(wrong):
            wrong()
        for part in line.split("; "):
            a = part.split(" 2>")[0].split(" >")[0].split(" &&")[0].split()
            if a[0] == "rm":
                for f in a[2:]:
                    self.files.pop((node, f), None)
            elif a[0] == "test":
                printed = "OK\n" if (node, a[2]) in self.files else ""
            elif a[0] in ("kill", "pkill"):
                self.live -= {int(a[1])} if a[0] == "kill" else set(self.live)
            else:
                pid = 100 + len(self.log)
                printed, rc = ("%d\n" % pid, 0) if wrong is None else wrong
                if self.tcpdump and rc == 0:
                    self.files[(node, a[a.index("-w") + 1] + self.suffix)] = ("capture %d" % sum(w == "start" for w, _n in self.log), pid)
                    self.live.add(pid)
        return subprocess.CompletedProcess(cmd, rc, printed, "")

    def substrate_copy_from(self, _lab, node, src, dst, **_k):
        self.log.append(("copy", node))
        wrong = self.wrong.get("copy")
        if isinstance(wrong, BaseException):
            raise wrong
        if callable(wrong):
            wrong(dst)
        text, pid = self.files[(node, src)]
        Path(dst).write_text(text + (", still being written" if pid in self.live else ""), encoding="utf-8")


def with_steps(*scenarios):
    """The hosts, with these scenarios: (id, steps)."""
    return hosts_with(lambda t: t.update(scenarios=[{"id": i, "steps": st} for i, st in scenarios]))


def entries(r):
    """The captures' evidence entries of a run, as (scenario, start step, stop step, status, error, file)."""
    return [tuple(e.get(k) for k in ("scenario_id", "step_seq_start", "step_seq_stop", "tool_status", "error", "pcap_file"))
            for e in (r["record"].get("authority") or {}).get("supporting_evidence") or [] if e.get("type") == "pcap"]


def judged(r):
    """What a run judged: its exit code, what it says of it, each scenario's and each step's verdict but a capture's, its message."""
    rec = r["record"]
    return (r["code"], said(r), [(s["id"], s["verdict"], [st["verdict"] for st in s["steps"]]) for s in rec.get("scenarios") or []],
            [t.get("verdict") for t in rec.get("tests") or []], rec.get("hard_failure"), [ln for ln in r["text"].splitlines() if "ERROR" in ln])


NAME = "001_capture_h1_eth1"
THERE, GONE = {"run": "there"}, {"run": "not there"}
GONE_WAIT = {"wait_for": {"type": "ping", "from": "h1", "to": "10.0.1.99", "expect": "pass", "timeout": 1, "interval_s": 1}}
CLOSED = ["start", "look", "stop", "copy", "clean"]  # what the engine sends for one capture, in this order
ENDINGS = (  # (how the scenario ends, its steps after the start, --keep-going, the exit code, the stop step of its capture)
    ("after its last step", [THERE], False, 0, None), ("after its last step", [THERE], True, 0, None),
    ("a test fails before its stop", [GONE, STOP], False, 1, None), ("a test fails, and it goes on to its stop", [GONE, STOP], True, 1, 3),
    ("a test fails, and it has no stop", [GONE, THERE], True, 1, None),
    ("a wait_for fails before its stop", [GONE_WAIT, STOP], False, 1, None),
    ("a wait_for fails, and it has no stop", [GONE_WAIT, THERE], True, 1, None),
    ("a step stops the run", [THERE, GONE, STOP], False, 2, None), ("a step stops the run", [THERE, GONE, STOP], True, 2, None))


def leg_capture_ends():
    for how, rest, going, code, stop in ENDINGS:
        for command in [c for c in COMMANDS if c != "run" or not going]:  # `cassian run` has no --keep-going
            where = "CAPTURE-ENDS %s%s, %s" % (command, " --keep-going" if going else "", how)
            stops_at = "10.0.1.99" if code == 2 else None
            nodes = CaptureNodes(stops_at=stops_at)
            r = lab_command(command, with_steps(("s", [START] + rest)), nodes=nodes, scenario="s", keep_going=going)
            bare = lab_command(command, with_steps(("s", [x for x in rest if x != STOP])), nodes=CaptureNodes(stops_at=stops_at),
                               scenario="s", keep_going=going)
            check("%s: tcpdump is stopped, then its file is copied out" % where, [w for w, _n in nodes.log] == CLOSED and not nodes.live
                  and r["captures"].get("s/%s.pcap" % NAME) == "capture 1", (nodes.log, r["captures"]))
            meta = json.loads(r["captures"].get("s/%s.meta.json" % NAME) or "{}")
            check("%s: the .meta.json says how it was closed" % where, set(r["captures"]) == {"s/%s.pcap" % NAME, "s/%s.meta.json" % NAME}
                  and [meta.get(k, "none") for k in ("scenario_id", "step_seq_start", "step_seq_stop", "tool_status", "bytes_written", "error")]
                  == ["s", 1, stop, "ok", 9, "none"], (sorted(r["captures"]), meta))
            want = [("s", 1, None, "ok", "", None), ("s", 1, stop, "ok", "", "artifacts/pcap/s/%s.pcap" % NAME)]
            if code == 2:
                check("%s: the record is the one with no capture: %s" % (where, "the gate's own, with no evidence" if command == "the gate"
                      else "none"), entries(r) == [] and bool(r["record"]) == (command == "the gate"), (entries(r), sorted(r["record"])))
            else:
                check("%s: its entries say that it started, and how it was closed" % where, entries(r) == want, entries(r))
            check("%s: exit %d, and what the run judges, as with no capture" % (where, code), r["code"] == code and judged(r) == judged(bare),
                  (judged(r), judged(bare)))


PLAIN = ["s1", "s2", "a_b", "a_b-2", "_", "__", "x.y"]
ODD = ["a b", "a/b", "a:b", ".", "..", " ", "a b-2", "../s1"]


def leg_capture_own():
    for command in COMMANDS:
        for label, first, going, code in (("each stopped", [START, THERE, STOP], False, 0), ("the first never stopped", [START, THERE], False, 0),
                                          ("the first fails and is never stopped", [START, GONE], True, 1)):
            if going and command == "run":  # it has no --keep-going
                continue
            nodes = CaptureNodes()
            r = lab_command(command, with_steps(("s1", first), ("s2", [START, THERE, STOP])), nodes=nodes, all_scenarios=True, keep_going=going)
            check("CAPTURE-OWN %s, two scenarios, %s: each capture has its scenario's folder, and both run" % (command, label),
                  r["code"] == code and [w for w, _n in nodes.log] == CLOSED * 2
                  and {k: v for k, v in r["captures"].items() if k.endswith(".pcap")} == {"s%d/%s.pcap" % (i, NAME): "capture %d" % i for i in (1, 2)},
                  (r["code"], nodes.log, r["captures"]))
            stop = 3 if len(first) == 3 else None
            check("CAPTURE-OWN %s, two scenarios, %s: each entry carries its own scenario" % (command, label),
                  entries(r) == [("s1", 1, None, "ok", "", None), ("s1", 1, stop, "ok", "", "artifacts/pcap/s1/%s.pcap" % NAME),
                                 ("s2", 1, None, "ok", "", None), ("s2", 1, 3, "ok", "", "artifacts/pcap/s2/%s.pcap" % NAME)], entries(r))
    r = lab_command("the gate", with_steps(("s", [START, THERE, STOP, START, THERE])), nodes=CaptureNodes(), scenario="s")
    check("CAPTURE-OWN two captures one after the other in a scenario: two files",
          {k: v for k, v in r["captures"].items() if k.endswith(".pcap")}
          == {"s/%s.pcap" % NAME: "capture 1", "s/004_capture_h1_eth1.pcap": "capture 2"}, r["captures"])
    ids = ["a b", "a_b", "a/b", ".", ".."]
    both = with_steps(*((i, [START, THERE]) for i in ids))
    r = lab_command("the gate", both, nodes=CaptureNodes(), all_scenarios=True)
    folders = dict(zip(ids, ("a_b-2", "a_b", "a_b-3", "_", "__")))
    check("CAPTURE-OWN ids that a folder's name cannot hold: a folder each, and the entries carry the id as written",
          sorted(k for k in r["captures"] if k.endswith(".pcap")) == sorted("%s/%s.pcap" % (f, NAME) for f in folders.values())
          and [(e[0], e[5]) for e in entries(r) if e[5]] == [(i, "artifacts/pcap/%s/%s.pcap" % (folders[i], NAME)) for i in ids]
          and [json.loads(r["captures"]["%s/%s.meta.json" % (folders[i], NAME)])["scenario_id"] for i in ids] == ids, r["captures"])
    for i in ids:
        r = lab_command("the gate", both, nodes=CaptureNodes(), scenario=i)
        check("CAPTURE-OWN the scenario %r run alone: the same folder" % i,
              sorted(r["captures"]) == ["%s/%s.%s" % (folders[i], NAME, x) for x in ("meta.json", "pcap")], sorted(r["captures"]))
    wrong, folder_of = [], getattr(E, "_capture_folders", lambda ids: {i: i for i in ids})
    for three in itertools.permutations(PLAIN + ODD, 3):
        got = folder_of(list(three))
        paths = [A.pcap_session_paths(lab_name=LAB, scenario_id=got[i], step_seq=1, label=None, node="h1", iface="eth1")[0].resolve().parent for i in three]
        if (len(set(paths)) != 3 or any(p.parent != (A.lab_dir(LAB) / "artifacts" / "pcap").resolve() for p in paths)
                or any(got[i] != i for i in three if i in PLAIN)):
            wrong.append((three, got))
    check("CAPTURE-OWN every three of %d ids: three folders in the folder of captures, and a plain name keeps its own" % len(PLAIN + ODD),
          not wrong, wrong[:3])
    tree = ast.parse(textwrap.dedent(inspect.getsource(E.cmd_test)))
    for name in ("run_scenario", "close_capture"):
        fs = [f for f in ast.walk(tree) if isinstance(f, ast.FunctionDef) and f.name == name]
        used = [n.lineno for f in fs for n in ast.walk(f) if isinstance(n, ast.Name) and n.id == "scenario_id"]
        check("CAPTURE-OWN %s is there once, and does not read the id asked for on the command line" % name, len(fs) == 1 and not used, used)


def leg_capture_wrong():
    here = lambda dst=None: CM.die("cannot do it at %s" % (A.lab_dir(LAB) / "x"), code=2)
    failed = lambda out: subprocess.CalledProcessError(1, ["docker", "cp", "h1:/tmp/x", "/home/of/someone/x"], stderr=out)
    ways = (("an error of the system", OSError("no docker"), "no docker"), ("a command that fails", failed("no such container\n"), "no such container"),
            ("a refusal", here, "cannot do it at <lab>/x"), ("an error with no words", OSError(), "OSError"))
    late = "pcap tmp file not found in node"
    steps = [("s1", [START, THERE, STOP]), ("s2", [START, THERE])]
    plain = {c: judged(lab_command(c, with_steps(*((i, [x for x in st if x not in (START, STOP)]) for i, st in steps)), nodes=CaptureNodes(),
                                   all_scenarios=True)) for c in COMMANDS}
    for word in ("start", "look", "stop", "copy", "clean"):
        for way, raised, words in ways:
            for command in COMMANDS if way == "a refusal" else COMMANDS[:1]:
                nodes = CaptureNodes(wrong={word: raised})
                r = lab_command(command, with_steps(*steps), nodes=nodes, all_scenarios=True)
                at_start = ("failed", words) if word == "start" else ("ok", "")
                at_end = {"start": ("failed", late), "clean": ("ok", "")}.get(word, ("failed", words))
                want = [(s, 1, stop) + x for s, end in (("s1", 3), ("s2", None)) for stop, x in ((None, at_start), (end, at_end))]
                check("CAPTURE-WRONG %s, %s at the %s: the evidence says so, in both scenarios" % (command, way, word),
                      [e[:5] for e in entries(r)] == want and sum(w == "start" for w, _n in nodes.log) == 2, (entries(r), nodes.log))
                metas = [json.loads(v) for k, v in sorted(r["captures"].items()) if k.endswith(".meta.json")]
                check("CAPTURE-WRONG %s, %s at the %s: each .meta.json says the same" % (command, way, word),
                      [(m["tool_status"], m.get("error", "")) for m in metas] == [at_end] * 2, metas)
                got = judged(r)
                check("CAPTURE-WRONG %s, %s at the %s: the run ends as with no capture" % (command, way, word),
                      got[:5] == plain[command][:5] and got[0] == 0, (got, plain[command]))
    for label, nodes, first, last in (
            ("a start that ends at 1", CaptureNodes(wrong={"start": ("", 1)}), ("failed", "tcpdump start failed"), ("failed", late)),
            ("a start that prints no pid", CaptureNodes(wrong={"start": ("\n", 0)}), ("ok", ""), ("ok", "")),
            ("a node with no tcpdump, where an earlier run left a file", CaptureNodes(tcpdump=False, files={
                ("h1", "/tmp/netsim_pcap_001.pcap"): ("an earlier run's", 0)}), ("ok", ""), ("failed", late))):
        r = lab_command("the gate", with_steps(("s", [START, THERE])), nodes=nodes, scenario="s")
        check("CAPTURE-WRONG %s: exit 0, and the evidence says what is there" % label,
              r["code"] == 0 and [e[3:5] for e in entries(r)] == [first, last] and not nodes.live
              and [v for k, v in r["captures"].items() if k.endswith(".pcap")] == (["capture 1"] if last[0] == "ok" else []), (entries(r), r["captures"]))
    for suffix in ("0", ""):
        capped = {"pcap_start": dict(START["pcap_start"], max_kb=2048, max_seconds=9)}
        nodes = CaptureNodes(suffix=suffix, files={("h1", "/tmp/netsim_pcap_001" + x): ("an earlier run's", 0) for x in ("", "0")})
        r = lab_command("the gate", with_steps(("s", [capped, THERE])), nodes=nodes, scenario="s")
        meta = json.loads(r["captures"].get("s/%s.meta.json" % NAME) or "{}")
        check("CAPTURE-WRONG control: a capture with a cap, whose tcpdump writes `<name>%s`: its own file is copied out" % suffix,
              r["captures"].get("s/%s.pcap" % NAME) == "capture 1" and (meta.get("max_kb"), meta.get("max_seconds")) == (2048, 9)
              and not nodes.files, (r["captures"], nodes.files))
    real = E.write_file

    def full(path, text):
        if str(path).endswith(".meta.json"):
            raise OSError(28, "No space left on device", str(path))
        real(path, text)
    with patched([(E, "write_file", full)]):
        r = lab_command("the gate", with_steps(*steps), nodes=CaptureNodes(), all_scenarios=True)
    check("CAPTURE-WRONG a .meta.json that cannot be written: exit 0, and the entries say so, with no path of this machine",
          r["code"] == 0 and [e[3:5] for e in entries(r) if e[5]]
          == [("failed", "[Errno 28] No space left on device: '<lab>/artifacts/pcap/%s/%s.meta.json'" % (s, NAME)) for s in ("s1", "s2")],
          (r["code"], entries(r)))
    nodes = CaptureNodes(wrong={"copy": here}, stops_at="10.0.1.99")
    r = lab_command("the gate", with_steps(("s", [START, GONE])), nodes=nodes, scenario="s")
    check("CAPTURE-WRONG a closing that fails after a step stopped the run: the run still ends by that step's words",
          r["code"] == 2 and "the node is gone" in json.dumps(r["record"].get("hard_failure")) and "cannot do it" not in json.dumps(r["record"]),
          (r["code"], r["record"].get("hard_failure")))


leg_run_refused()
leg_run_stage()
leg_run_control()
leg_after_fault()
leg_two_run()
leg_replay()
leg_scen_fail()
leg_scen_id()
leg_scen_input()
leg_not_reached()
leg_capture_refused()
leg_capture_ends()
leg_capture_own()
leg_capture_wrong()

if _FAILED:
    print("RESULT: RED -- %d of %d checks failed: %s" % (len(_FAILED), _COUNT[0], "; ".join(_FAILED)))
    sys.exit(1)
print("RESULT: GREEN -- %d checks: a refused `cassian run` leaves a running lab alone (REQ-PMR-27); no run gives a verdict for a "
      "scenario after a fault, on any path (REQ-PMR-23, -25, -26); a failed scenario exits 1 and "
      "a wrong one 2 (REQ-PMR-43); a test not reached is recorded with what the topology expects of it (REQ-PMR-28); a capture is "
      "taken on a host only, one at a time (REQ-PMR-19, -22), is filed under its own scenario (REQ-PMR-20), and is closed when that "
      "ends (REQ-PMR-21)." % _COUNT[0])
sys.exit(0)
