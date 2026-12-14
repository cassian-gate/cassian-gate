#!/usr/bin/env python3
"""§4.4b: the two-run with a baseline topology, proven (handover §15.1; REQ-44B-26, -27).

One script, two modes:

  --lab-free
      PO-1 the relation; PO-2 the shipped mode unchanged; PO-3 the shipped relation still gates;
      PO-7 the phrases; PO-8 a refusal deploys nothing; PO-9 each new-mode refusal; PO-10 the
      candidate (lab-free half); PO-11 one writer; PO-16 a half's own record; PO-17's two refusals
      on the recorded bundles; PO-18 the abbreviation; PO-15's docs leg (outside the seven legs;
      handover §6.7.2, §15.1); and the fixture directory's file list and the recorded bundles'
      digest list (REQ-44B-42).
  --vm-bundles EQUAL PLANTED_RUN_1 PLANTED_RUN_2
      PO-4 the equal pair; PO-5 the planted difference; PO-6 identity; PO-10 (the equal pair ran
      with no candidate); PO-17 (each bundle is its own run's). Run on the three bundles the VM step
      of handover §14.1 (M-8) writes, or on the recorded ones.

The seven legs of the design addendum's §B.3, and the obligations each carries here:
  relation                         PO-1, PO-8, PO-9
  shipped mode unchanged           PO-2, PO-10, PO-11, PO-16, PO-18
  shipped relation still gates     PO-3
  real run, equal pair             PO-4
  real run, planted difference     PO-5
  identity                         PO-6, PO-17
  phrases                          PO-7

Coverage limits, stated (PBE-P2-8, -14):
  - The lab-free legs drive the real entry (`cassian_engine.cmd_test`, or `_cmd_test_two_run` for
    the one shipped refusal the engine screens out) with the four lifecycle commands of the
    `cassian` module replaced by fakes. They show the two-run's own decisions; they do not show what
    a lab, a guest or containerlab does.
  - PO-2 and PO-16's controls compare with the outputs the base commit's code gave for the same
    inputs, captured once by `--capture-shipped-base` from a worktree of the base commit and
    committed as shipped-base.json with its digest (SHIPPED_BASE_SHA256) and the command that made
    it. The proof does not re-run the base.
  - PO-7 reads, case ignored, only this item's files and this item's own lines of shared files:
    src/cassian_two_run.py, docs/audit-grade-evidence.md, the recipe's README and every file under
    tests/fixtures/two-run-4_4b/, whole; and the definitions of --two-run and
    --two-run-baseline-topology in src/cassian_cli.py, the engine's two-run dispatch block, the CLI
    reference's two-run group and the two §4.4b steps of .github/workflows/cassian.yml. The last two
    are read when they exist; their presence is PO-15's and PO-14's. It looks for four families of
    words; a claim worded otherwise escapes it. §4.5-f's leg stays the instrument for its own files.
  - PO-11 and PO-16 read the source by name: a write of `baseline_diff`, or a clock read in BR-15's
    two functions (time, datetime, monotonic, perf_counter, stat, st_mtime, getmtime, started_at),
    made under another name escapes them.
  - The VM legs read the bundles a two-run wrote; they do not run a lab.
  - PO-15's docs leg reads the three documents' wording, not what an operator understands from it: T-13's
    ruled sentences word for word (a run of whitespace read as one space) inside the CLI reference's two-run
    group, from its '####' heading to the next heading; the group's flag entries against the `test` parser's
    two-run flags; the candidate rule, the exit code and the bundle's place as fixed strings; the audit page's
    keys and statements as fixed strings; the recipe's command through the product's own parser, and its three
    `overall.verdict` blocks byte for byte. "No new page" is read as: no page under docs/ but the two
    documents names --two-run-baseline-topology; a page that names neither flag escapes it. T-13 (3) is in
    T13 from the commit that writes it, after F-1 (REQ-44B-44).
"""
from __future__ import annotations

import argparse
import ast
import contextlib
import copy
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
FX = ROOT / "tests" / "fixtures" / "two-run-4_4b"
REC = FX / "recorded"
CASES = FX / "relation-cases.json"
SHIPPED_BASE = FX / "shipped-base.json"
SHIPPED_BASE_SHA256 = "355235409747a69022d411a8c99d9bab466961eecbc92102714194f342688ea7"
BASE_COMMIT = "7da3f34a2165e06667efb9d9ec46e12ad69957c6"

SEVEN_LEGS = (
    ("relation", ("PO-1", "PO-8", "PO-9")),
    ("shipped mode unchanged", ("PO-2", "PO-10", "PO-11", "PO-16", "PO-18")),
    ("shipped relation still gates", ("PO-3",)),
    ("real run, equal pair", ("PO-4",)),
    ("real run, planted difference", ("PO-5",)),
    ("identity", ("PO-6", "PO-17")),
    ("phrases", ("PO-7",)),
)
LAB_FREE_POS = ("PO-1", "PO-2", "PO-3", "PO-7", "PO-8", "PO-9", "PO-10", "PO-11", "PO-16", "PO-17", "PO-18")
VM_POS = ("PO-4", "PO-5", "PO-6", "PO-10", "PO-17")
DOCS_POS = ("PO-15",)

FIXTURE_FILES = (
    "equal-frr.yaml", "equal-sonic.yaml", "planted-loopback-frr.yaml", "planted-loopback-sonic.yaml",
    "cand-move-loopback/sonic/r2.json",
)
NOT_COMMITTED = ("planted-session", "planted-d1", "cand-drop-neighbour", "cand-unchanged")
BUNDLE_FILES = (
    "baseline/results.json", "baseline/topology.resolved.yaml", "change/results.json",
    "change/topology.resolved.yaml", "diff/summary.json", "diff/summary.txt",
)
IDENTITY_KEYS = ("type", "runtime", "_runtime", "image", "frr_mode", "sonic_mode", "sonic_config_db")
SUB_KEYS = ["_runtime", "image", "runtime", "sonic_mode", "type"]
PLANTED_TEST = "r1_learns_r2_network"

PASSES = 0
FAILS: list[str] = []
SEEN: set[str] = set()


def check(po: str, label: str, ok: bool, detail: object = "") -> None:
    global PASSES
    SEEN.add(po)
    if ok:
        PASSES += 1
        print(f"PASS  {po} {label}")
    else:
        FAILS.append(f"{po} {label}")
        print(f"FAIL  {po} {label}" + ("" if detail in ("", None, []) else f"  -- {detail}"))


def canon(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def load_json(p: Path) -> dict:
    return json.loads(p.read_text(encoding="utf-8"))


def fx(name: str) -> str:
    return str(FX / name)


# ============================================================================ the lab-free driver
# One scenario per process: the real entry of the tree given, its four lifecycle commands replaced.
def _drive(tree: Path, spec: dict) -> dict:
    sys.path.insert(0, str(tree / "src"))
    import yaml
    import cassian
    import cassian_cli
    import cassian_engine
    import cassian_two_run
    from cassian_model import resolve_topology

    work = Path(tempfile.mkdtemp(prefix="44b-proof-"))
    labs = work / "labs"
    cassian_two_run.LABS_DIR = labs
    calls: list[str] = []
    seen_candidates: dict[str, object] = {}
    for d in spec.get("candidates", []):
        for rel, text in d["files"].items():
            p = work / d["dir"] / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
    for lab, plant in (spec.get("prior") or {}).items():
        d = labs / f"clab-{lab}"
        d.mkdir(parents=True, exist_ok=True)
        if plant.get("dir"):
            (d / "results.json").mkdir()
        else:
            (d / "results.json").write_bytes((ROOT / plant["file"]).read_bytes())

    def half_of(name: str) -> str:
        return "change" if name.endswith("-change") else "baseline"

    def f_up(ns):
        calls.append("up")
        p = Path(ns.topology)
        r = resolve_topology(yaml.safe_load(p.read_text(encoding="utf-8")), topo_path=p)
        m = (spec.get("mutate_resolved") or {}).get(half_of(r["name"]))
        if m:
            for node in r["nodes"]:
                if node.get("name") == m["node"]:
                    node[m["key"]] = m["value"]
        d = labs / f"clab-{r['name']}"
        d.mkdir(parents=True, exist_ok=True)
        (d / "topology.resolved.yaml").write_text(yaml.safe_dump(r, sort_keys=True), encoding="utf-8")

    def f_test(ns):
        calls.append("test")
        half = half_of(ns.lab)
        seen_candidates[half] = ns.candidate_config
        rec = (spec.get("records") or {}).get(half)
        if rec is None:
            return
        target = labs / f"clab-{ns.lab}" / "results.json"
        if target.is_dir():
            shutil.rmtree(target)
        obj = load_json(ROOT / rec["file"])
        for k in rec.get("strip", []):
            obj.pop(k, None)
        for k, v in (rec.get("set") or {}).items():
            cur = obj
            keys = k.split(".")
            for kk in keys[:-1]:
                cur = cur[kk]
            cur[keys[-1]] = v
        target.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    def f_named(name):
        def f(ns):
            calls.append(name)
        return f

    cassian.cmd_up, cassian.cmd_test = f_up, f_test
    cassian.cmd_collect, cassian.cmd_down = f_named("collect"), f_named("down")
    argv = [a.replace("<WORK>", str(work)) for a in spec.get("argv", [])]
    os.chdir(work)
    out, err = io.StringIO(), io.StringIO()
    code = 0
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            if spec.get("entry") == "two_run":
                ns = argparse.Namespace(**{k: (v.replace("<WORK>", str(work)) if isinstance(v, str) else v)
                                           for k, v in spec["namespace"].items()})
                cassian_two_run._cmd_test_two_run(ns)
            else:
                args = cassian_cli.build_parser().parse_args(["test", *argv])
                cassian_engine.cmd_test(args)
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else 1

    def norm(s: str) -> str:
        return s.replace(str(work), "<WORK>").replace(str(ROOT), "<ROOT>").replace(str(tree), "<ROOT>")

    rep = {"code": code, "stdout": norm(out.getvalue()), "stderr": norm(err.getvalue()), "calls": calls,
           "candidates": {k: (norm(v) if isinstance(v, str) else v) for k, v in seen_candidates.items()},
           "labs": sorted(str(p.relative_to(work)) for p in labs.rglob("*")) if labs.exists() else None,
           "bundle": None}
    bundles = sorted(labs.glob("clab-*/two_run/diff")) if labs.exists() else []
    if bundles:
        b = bundles[0].parent
        rep["bundle"] = norm(str(b))
        rep["summary_json"] = load_json(b / "diff" / "summary.json")
        rep["summary_txt"] = (b / "diff" / "summary.txt").read_text(encoding="utf-8")
        cr = b / "change" / "results.json"
        if cr.is_file():
            c = load_json(cr)
            rep["baseline_diff"] = c.get("baseline_diff")
            rep["change_has_baseline_diff"] = "baseline_diff" in c
    shutil.rmtree(work, ignore_errors=True)
    return rep


def drive(spec: dict, tree: Path = ROOT) -> dict:
    p = subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()), "--drive", str(tree), json.dumps(spec)],
                       capture_output=True, text=True, cwd=str(ROOT))
    if p.returncode != 0:
        return {"code": "DRIVER-ERROR", "stderr": p.stderr[-2000:], "stdout": p.stdout[-500:], "calls": []}
    return json.loads(p.stdout.strip().splitlines()[-1])


# ---------------------------------------------------------------------------- the scenarios
FRR_CAND = {"dir": "cand-frr", "files": {"frr/r2.conf": "router bgp 65094\n"}}
P1 = "tests/fixtures/two-run-4_4b/recorded/planted-run1"
EQ = "tests/fixtures/two-run-4_4b/recorded/equal"


def shipped(topology: str, **kw) -> dict:
    s = {"argv": ["--two-run", "--two-run-topology", fx(topology), "--candidate-config", "<WORK>/cand-frr"],
         "candidates": [FRR_CAND]}
    s.update(kw)
    return s


def recs(base: str, *, strip_change=("baseline_diff",), **sets) -> dict:
    return {"baseline": {"file": f"{base}/baseline/results.json"},
            "change": {"file": f"{base}/change/results.json", "strip": list(strip_change), "set": sets}}


# PO-2 and PO-16's controls: the shipped mode, run by this tree's code and by the base commit's.
SHIPPED_SCENARIOS = {
    "planted-records": shipped("planted-loopback-frr.yaml", records=recs(P1)),
    "equal-records": shipped("equal-frr.yaml", records=recs(EQ)),
    "engine-L3997": {"argv": ["--two-run", "--candidate-config", fx("cand-move-loopback")]},
    "engine-L3999": {"argv": ["--two-run", "--two-run-topology", fx("planted-loopback-frr.yaml")]},
    "two-run-L308": {"entry": "two_run", "namespace": {"two_run": True, "two_run_topology": fx("planted-loopback-frr.yaml"),
                                                       "candidate_config": None, "lab": None}},
    "baseline-missing": shipped("planted-loopback-frr.yaml", records={"change": recs(P1)["change"]}),
    "change-missing": shipped("planted-loopback-frr.yaml", records={"baseline": recs(P1)["baseline"]}),
    "comparison-invalid": shipped("planted-loopback-frr.yaml", records=recs(P1),
                                  mutate_resolved={"change": {"node": "r1", "key": "asn", "value": 65099}}),
    "apply-failed": shipped("planted-loopback-frr.yaml", records=recs(P1, **{"candidate_apply.verdict": "fail"})),
    "dir-planted-half-silent": shipped("planted-loopback-frr.yaml", records={"change": recs(P1)["change"]},
                                       prior={"two-run-planted-loopback-frr-baseline": {"dir": True}}),
    "dir-planted-half-writes": shipped("planted-loopback-frr.yaml", records=recs(P1),
                                       prior={"two-run-planted-loopback-frr-baseline": {"dir": True}}),
}
COMPARED_KEYS = ("code", "stdout", "stderr", "calls", "labs", "bundle", "summary_json", "summary_txt",
                 "baseline_diff", "change_has_baseline_diff")


def _strip_rep(rep: dict) -> dict:
    return {k: rep.get(k) for k in COMPARED_KEYS}


# ============================================================================ lab-free legs
def leg_fixture_files() -> None:
    files = sorted(str(p.relative_to(FX)) for p in FX.rglob("*") if p.is_file())
    want = sorted(list(FIXTURE_FILES) + ["relation-cases.json", "shipped-base.json"]
                  + ["recorded/SHA256SUMS"] + [f"recorded/{b}/{f}" for b in ("equal", "planted-run1", "planted-run2")
                                               for f in BUNDLE_FILES])
    check("PO-1", "fixture directory: the five fixture files, the relation cases, the base capture and the "
          "recorded bundles, and nothing else (REQ-44B-42)", files == want, sorted(set(files) ^ set(want)))
    check("PO-1", "fixture directory: no planted-session or planted-d1 file (REQ-44B-40)",
          not any(n in f for f in files for n in NOT_COMMITTED))
    sums = (REC / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    bad = []
    for line in sums:
        digest, rel = line.split("  ", 1)
        if hashlib.sha256((REC / rel).read_bytes()).hexdigest() != digest:
            bad.append(rel)
    check("PO-1", "recorded bundles: 18 digests listed, each equal to its file (REQ-44B-42)", len(sums) == 18 and not bad, bad)
    got = hashlib.sha256(SHIPPED_BASE.read_bytes()).hexdigest()
    check("PO-2", "the base capture is the committed one (SHIPPED_BASE_SHA256)", got == SHIPPED_BASE_SHA256, got)


def _resolved(bundle: str, half: str) -> dict:
    import yaml
    return yaml.safe_load((ROOT / bundle / half / "topology.resolved.yaml").read_text(encoding="utf-8"))


def _walk(obj, path):
    for step in path:
        if isinstance(step, dict):
            obj = next(x for x in obj if isinstance(x, dict) and x.get("name") == step["name"])
        else:
            obj = obj[step]
    return obj


def _edit(doc, ed):
    *head, last = ed["path"]
    tgt = _walk(doc, head)
    if isinstance(last, dict):
        last = next(i for i, x in enumerate(tgt) if isinstance(x, dict) and x.get("name") == last["name"])
    if ed["op"] == "set":
        tgt[last] = ed["value"]
    elif ed["op"] == "pop":
        tgt.pop(last) if isinstance(tgt, list) else tgt.pop(last)
    elif ed["op"] == "append":
        _walk(tgt, [last]).append(copy.deepcopy(ed["value"]))
    elif ed["op"] == "reverse":
        _walk(tgt, [last]).reverse()


def leg_relation() -> None:
    from cassian_two_run import (_TWO_RUN_NOS_IDENTITY_KEYS, _TWO_RUN_PROVEN_NOS_PAIRS,
                                 _two_run_compare, _two_run_determinism_safe_subset,
                                 _two_run_logical_topology_relation)
    check("PO-1", "the identity keys and the proven pairs are the two constants (REQ-44B-3, -4, -7)",
          tuple(_TWO_RUN_NOS_IDENTITY_KEYS) == IDENTITY_KEYS and tuple(_TWO_RUN_PROVEN_NOS_PAIRS) == (("frr", "sonic-vm"),),
          (_TWO_RUN_NOS_IDENTITY_KEYS, _TWO_RUN_PROVEN_NOS_PAIRS))
    cases = load_json(CASES)["cases"]
    check("PO-1", "the relation's fifteen cases are present (three admitted, twelve refused)",
          len(cases) == 15 and sum(c["expect"]["admitted"] for c in cases) == 3, len(cases))
    place = re.compile(r"\(baseline .+, change .+\)|is not proven|node names differ")
    for case in cases:
        b, c = _resolved(EQ, "baseline"), _resolved(EQ, "change")
        if case.get("pair") == "baseline-twice":
            c = copy.deepcopy(b)
        if case.get("pair") == "reversed":
            b, c = c, b
        for ed in case.get("edits", []):
            _edit(b if ed["side"] == "baseline" else c, ed)
        items, subs = _two_run_logical_topology_relation(b, c)
        exp = case["expect"]
        if exp["admitted"]:
            ok = items == [] and subs == exp["substitutions"]
            detail = (items, subs)
            if "stored_tests" in exp:
                tmp = Path(tempfile.mkdtemp(prefix="44b-rel-"))
                for half in ("baseline", "change"):
                    (tmp / half).mkdir()
                    shutil.copy(ROOT / EQ / half / "topology.resolved.yaml", tmp / half / "topology.resolved.yaml")
                    res = load_json(ROOT / EQ / half / "results.json")
                    for ed in case.get("result_edits", []):
                        if ed["side"] == half:
                            _edit(res, ed)
                    (tmp / half / "results.json").write_text(json.dumps(res), encoding="utf-8")
                summary, _txt = _two_run_compare(baseline_dir=tmp / "baseline", change_dir=tmp / "change",
                                                 base_name="t", logical_relation=True)
                stored = _two_run_determinism_safe_subset(summary)["diffs"]["tests"]
                shutil.rmtree(tmp)
                ok = ok and summary["comparability"]["ok"] and [d["name"] for d in stored] == exp["stored_tests"]
                detail = (detail, summary["comparability"], stored)
        else:
            ok = (len(items) == exp.get("count", len(items)) and len(items) > 0
                  and all(any(s in it for it in items) for s in exp["items_contain"])
                  and all(place.search(it) for it in items))
            if "order" in exp:
                pos = [next(i for i, it in enumerate(items) if s in it) for s in exp["order"]] if ok else []
                ok = ok and pos == sorted(pos)
            detail = items
        check("PO-1", f"relation case '{case['name']}': {'admitted' if exp['admitted'] else 'refused'} as stated", ok, detail)

    tree = ast.parse((SRC / "cassian_two_run.py").read_text(encoding="utf-8"))
    defs = [n for f in sorted(SRC.glob("*.py")) for n in ast.walk(ast.parse(f.read_text(encoding="utf-8")))
            if isinstance(n, ast.FunctionDef) and n.name == "_two_run_logical_topology_relation"]
    sites = []
    for fn in ast.walk(tree):
        if isinstance(fn, ast.FunctionDef):
            for n in ast.walk(fn):
                if isinstance(n, ast.Call) and getattr(n.func, "id", None) == "_two_run_logical_topology_relation":
                    sites.append(fn.name)
    check("PO-1", "the relation is defined once and called at two sites, the pre-flight and the post-run "
          "comparison (REQ-44B-6)", len(defs) == 1 and sorted(sites) == ["_two_run_baseline_topology_preflight", "_two_run_compare"],
          (len(defs), sites))
    imports = [a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
    imports += [n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)]
    check("PO-1", "the two-run module imports no NOS provider (REQ-44B-7)",
          not any(m.startswith("cassian_nos") for m in imports), imports)


def leg_shipped(base: dict) -> None:
    for name, spec in SHIPPED_SCENARIOS.items():
        now = _strip_rep(drive(spec))
        then = (base.get("scenarios") or {}).get(name)
        check("PO-2" if not name.startswith("dir-") else "PO-16",
              f"shipped mode, '{name}': code, messages, lifecycle calls, bundle, summary and baseline_diff equal the "
              f"base commit's ({now.get('code')}, {now.get('stderr', '').strip()[:90]!r})", now == then,
              {k: (now.get(k), (then or {}).get(k)) for k in COMPARED_KEYS if now.get(k) != (then or {}).get(k)})
        if name == "planted-records":
            comp = (now.get("summary_json") or {}).get("comparability")
            check("PO-2", "shipped mode: comparability is exactly {ok, errors} (REQ-44B-18)",
                  isinstance(comp, dict) and sorted(comp) == ["errors", "ok"], comp)
            check("PO-2", "shipped mode: the stored diff names the planted test (the populate path ran)",
                  [d["name"] for d in (now.get("baseline_diff") or {}).get("diffs", {}).get("tests", [])] == [PLANTED_TEST],
                  now.get("baseline_diff"))
    expected = {
        "engine-L3997": (1, "--two-run requires --two-run-topology <topology.yaml>"),
        "engine-L3999": (1, "--two-run requires --candidate-config <dir> (used for the change run)"),
        "two-run-L308": (1, "two-run: missing required --candidate-config for CHANGE run"),
        "baseline-missing": (1, "baseline: hard failure (missing results.json)"),
        "change-missing": (1, "change: hard failure (missing results.json)"),
        "comparison-invalid": (1, "comparison invalid: topology identity mismatch (normalized resolved topology differs)"),
        "apply-failed": (1, "change: candidate apply failed (tests/scenarios did not run)"),
        "planted-records": (1, "two-run: CHANGE verdict is FAIL"),
    }
    for name, (code, text) in expected.items():
        then = (base.get("scenarios") or {}).get(name) or {}
        check("PO-2", f"base capture: '{name}' is the shipped refusal '{text[:60]}', exit {code}",
              then.get("code") == code and text in then.get("stderr", ""), (then.get("code"), then.get("stderr")))
    nm = drive({"argv": ["--two-run", "--two-run-baseline-topology", fx("planted-loopback-frr.yaml"), "--two-run-topology",
                         fx("planted-loopback-sonic.yaml"), "--candidate-config", fx("cand-move-loopback")],
                "records": recs(P1, **{"candidate_apply.verdict": "fail"})})
    check("PO-2", "second mode: a failed apply gives the shipped text, exit 1 and no baseline_diff",
          nm["code"] == 1 and "change: candidate apply failed (tests/scenarios did not run)" in nm["stderr"]
          and not nm.get("change_has_baseline_diff"), (nm["code"], nm["stderr"], nm.get("change_has_baseline_diff")))


def leg_shipped_gates() -> None:
    from cassian_two_run import _two_run_compare
    summary, _txt = _two_run_compare(baseline_dir=ROOT / EQ / "baseline", change_dir=ROOT / EQ / "change",
                                     base_name="two-run-equal-sonic")
    errs = summary["comparability"]["errors"]
    check("PO-3", "the recorded equal pair through the shipped comparison reads 'topology identity mismatch "
          "(normalized resolved topology differs)'",
          "topology identity mismatch (normalized resolved topology differs)" in errs
          and sorted(summary["comparability"]) == ["errors", "ok"], summary["comparability"])


PO7_FAMILIES = re.compile(r"parit(y|ies)|sonic[\s-]+(is\s+)?support(s|ed)?|supports?\s+sonic|behav\w*\s+(as|like)\s+(frr|sonic)", re.I)


def _segments() -> list[tuple[str, str]]:
    segs: list[tuple[str, str]] = []
    for rel in ("src/cassian_two_run.py", "docs/audit-grade-evidence.md",
                "contrib/topologies/recipes/two-run-what-changed-between-baseline-and-change/README.md"):
        segs.append((rel, (ROOT / rel).read_text(encoding="utf-8")))
    for p in sorted(FX.rglob("*")):
        if p.is_file():
            segs.append((str(p.relative_to(ROOT)), p.read_text(encoding="utf-8")))
    cli = (SRC / "cassian_cli.py").read_text(encoding="utf-8")
    for n in ast.walk(ast.parse(cli)):
        if (isinstance(n, ast.Call) and getattr(n.func, "attr", None) == "add_argument" and n.args
                and isinstance(n.args[0], ast.Constant) and n.args[0].value in ("--two-run", "--two-run-baseline-topology")):
            segs.append((f"src/cassian_cli.py {n.args[0].value}", ast.get_source_segment(cli, n)))
    eng = (SRC / "cassian_engine.py").read_text(encoding="utf-8")
    fn = next(n for n in ast.walk(ast.parse(eng)) if isinstance(n, ast.FunctionDef) and n.name == "cmd_test")
    blk = next(n for n in fn.body if isinstance(n, ast.If) and "two_run" in ast.get_source_segment(eng, n.test))
    segs.append(("src/cassian_engine.py two-run dispatch", ast.get_source_segment(eng, blk)))
    ref = (ROOT / "docs" / "cli-reference-v1.md").read_text(encoding="utf-8").splitlines()
    starts = [i for i, l in enumerate(ref) if l.startswith("#") and "two-run" in l.lower()]
    for s in starts:
        e = next((j for j in range(s + 1, len(ref)) if ref[j].startswith("#")), len(ref))
        segs.append((f"docs/cli-reference-v1.md L{s + 1}", "\n".join(ref[s:e])))
    wf = (ROOT / ".github" / "workflows" / "cassian.yml").read_text(encoding="utf-8").splitlines()
    for i, l in enumerate(wf):
        if re.match(r"\s*- name: .*\(§4\.4b\)", l):
            ind = len(l) - len(l.lstrip())
            e = next((j for j in range(i + 1, len(wf)) if wf[j].strip() and len(wf[j]) - len(wf[j].lstrip()) <= ind), len(wf))
            segs.append((f".github/workflows/cassian.yml L{i + 1}", "\n".join(wf[i:e])))
    return segs


def leg_phrases() -> None:
    segs = _segments()
    hits = [(name, l) for name, text in segs for l in text.splitlines() if PO7_FAMILIES.search(l)]
    check("PO-7", f"no line of the build's files, or of its own lines in shared files, claims support or parity "
          f"({len(segs)} segments read)", not hits and len(segs) >= 12, hits[:5])


def leg_refusals() -> None:
    import yaml
    tmp = Path(tempfile.mkdtemp(prefix="44b-ref-"))
    eqf, eqs = fx("equal-frr.yaml"), fx("equal-sonic.yaml")
    asn = yaml.safe_load(Path(eqs).read_text(encoding="utf-8"))
    for n in asn["nodes"]:
        if n["name"] == "r2":
            n["asn"] = 65099
    for n in asn["nodes"]:
        for nb in (n.get("bgp") or {}).get("neighbors", []):
            if nb.get("peer") == "r2":
                nb["remote_as"] = 65099
    (tmp / "asn.yaml").write_text(yaml.safe_dump(asn, sort_keys=False), encoding="utf-8")
    (tmp / "list.yaml").write_text("- not\n- a mapping\n", encoding="utf-8")
    bogus = yaml.safe_load(Path(eqs).read_text(encoding="utf-8"))
    bogus["nodes"][0]["type"] = "no-such-nos"
    (tmp / "bogus.yaml").write_text(yaml.safe_dump(bogus, sort_keys=False), encoding="utf-8")
    (tmp / "cand" / "sonic").mkdir(parents=True)
    (tmp / "cand" / "sonic" / "r9.json").write_text("{}\n", encoding="utf-8")
    nm = ["--two-run", "--two-run-baseline-topology"]
    cases = {
        "T-1": (["--two-run-baseline-topology", eqf, "--two-run-topology", eqs],
                ["--two-run-baseline-topology (", eqf, "requires --two-run", "Add --two-run"]),
        "T-2": (nm + [eqf], [eqf, "requires --two-run-topology <change-topology.yaml>"]),
        "T-3": (nm + [eqf, "--two-run-topology", eqs, "somelab"],
                ["'somelab'", eqf, eqs, "Remove the positional"]),
        "T-4": (nm + [str(tmp / "list.yaml"), "--two-run-topology", eqs],
                ["--two-run-baseline-topology", str(tmp / "list.yaml"), "not a YAML mapping", "'cassian validate' accepts"]),
        "T-5": (nm + [eqf, "--two-run-topology", str(tmp / "bogus.yaml")],
                ["the refusal above concerns the change topology given with --two-run-topology", str(tmp / "bogus.yaml"),
                 "Nothing was deployed"]),
        "T-6": (nm + [eqf, "--two-run-topology", eqs, "--candidate-config", str(tmp / "cand")],
                ["--candidate-config " + str(tmp / "cand"), "parsed against the change topology " + eqs, "Nothing was deployed"]),
        "T-7": (nm + [eqf, "--two-run-topology", str(tmp / "asn.yaml")],
                [eqf, str(tmp / "asn.yaml"), "node 'r2': 'asn' differs (baseline 65092, change 65099)",
                 "only type, runtime, _runtime, image, frr_mode, sonic_mode, sonic_config_db may differ", "(frr, sonic-vm)",
                 "Nothing was deployed"]),
        "T-7 unproven pair": (nm + [eqs, "--two-run-topology", eqf],
                              ["node 'r2': the NOS pair (sonic-vm, frr) is not proven", "Nothing was deployed"]),
    }
    for name, (argv, parts) in cases.items():
        rep = drive({"argv": argv})
        text = rep["stderr"].replace("<ROOT>", str(ROOT))
        check("PO-9", f"{name}: exit 2, and the text names the flag, each file, the place and the valid form",
              rep["code"] == 2 and all(p in text for p in parts), (rep["code"], rep["stderr"][-400:]))
        check("PO-8", f"{name}: refused before any lab: no lifecycle call and no lab folder",
              rep["calls"] == [] and not rep["labs"], (rep["calls"], rep["labs"]))
    t8 = drive({"argv": nm + [eqf, "--two-run-topology", eqs], "records": recs(EQ),
                "mutate_resolved": {"change": {"node": "r1", "key": "asn", "value": 65099}}})
    check("PO-9", "T-8: the relation at the post-run site refuses, exit 2, naming both bundled topologies",
          t8["code"] == 2 and "comparison invalid: node 'r1': 'asn' differs (baseline 65091, change 65099)" in t8["stderr"]
          and "two_run/baseline/topology.resolved.yaml, change <WORK>/labs/clab-two-run-equal-sonic/two_run/change/topology.resolved.yaml)" in t8["stderr"]
          and not t8.get("change_has_baseline_diff"), (t8["code"], t8["stderr"][-400:]))
    shutil.rmtree(tmp)


def leg_candidate() -> None:
    rep = drive({"argv": ["--two-run", "--two-run-baseline-topology", fx("equal-frr.yaml"), "--two-run-topology",
                          fx("equal-sonic.yaml")], "records": recs(EQ)})
    check("PO-10", "second mode: the equal pair runs with no candidate, exit 0, each run given none",
          rep["code"] == 0 and rep["calls"] == ["up", "test", "collect", "down"] * 2
          and rep["candidates"] == {"baseline": None, "change": None}, (rep["code"], rep["stderr"][-300:], rep["candidates"]))
    check("PO-10", "second mode: the stored diff of the recorded equal pair is empty, and the two keys are written",
          (rep.get("baseline_diff") or {}).get("diffs") == {"tests": [], "scenarios": []}
          and rep["summary_json"]["comparability"].get("relation") == "logical-topology", rep.get("baseline_diff"))
    shp = drive(SHIPPED_SCENARIOS["engine-L3999"])
    check("PO-10", "shipped mode: the candidate is still required, its shipped text and exit 1",
          shp["code"] == 1 and "--two-run requires --candidate-config <dir> (used for the change run)" in shp["stderr"],
          (shp["code"], shp["stderr"]))


def leg_one_writer() -> None:
    writes = []
    for f in sorted(SRC.glob("*.py")):
        src = f.read_text(encoding="utf-8")
        for fn in ast.walk(ast.parse(src)):
            if not isinstance(fn, ast.FunctionDef):
                continue
            for n in ast.walk(fn):
                tgts = n.targets if isinstance(n, ast.Assign) else [n.target] if isinstance(n, (ast.AugAssign, ast.AnnAssign)) else []
                for t in tgts:
                    if isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant) and t.slice.value == "baseline_diff":
                        writes.append((f.name, fn.name))
    check("PO-11", "one writer: baseline_diff is assigned only in _two_run_populate_baseline_diff (REQ-44B-19)",
          sorted(set(writes)) == [("cassian_two_run.py", "_two_run_populate_baseline_diff")], writes)
    src = (SRC / "cassian_two_run.py").read_text(encoding="utf-8")
    fn = next(n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.FunctionDef) and n.name == "_two_run_populate_baseline_diff")
    body = ast.get_source_segment(src, fn)
    calls = [getattr(n.func, "id", getattr(n.func, "attr", "")) for n in ast.walk(fn) if isinstance(n, ast.Call)]
    check("PO-11", "the populate path writes through write_json_canonical, tamper_check recomputed after baseline_diff",
          "write_json_canonical" in calls and not {"dump", "dumps", "write_text", "write_bytes"} & set(calls)
          and body.index('results["baseline_diff"]') < body.index('results["tamper_check"]'), calls)


def leg_own_record() -> None:
    pf, ps = fx("planted-loopback-frr.yaml"), fx("planted-loopback-sonic.yaml")
    older = f"{P1}/baseline/results.json"
    modes = {
        "shipped": (["--two-run", "--two-run-topology", pf, "--candidate-config", "<WORK>/cand-frr"], "two-run-planted-loopback-frr", [FRR_CAND]),
        "second": (["--two-run", "--two-run-baseline-topology", pf, "--two-run-topology", ps, "--candidate-config",
                    fx("cand-move-loopback")], "two-run-planted-loopback-sonic", []),
    }
    for mode, (argv, base, cands) in modes.items():
        for half in ("baseline", "change"):
            r = recs(P1)
            r.pop(half)
            rep = drive({"argv": argv, "candidates": cands, "records": r,
                         "prior": {f"{base}-{half}": {"file": older}}})
            path = f"<WORK>/labs/clab-{base}-{half}/results.json"
            check("PO-16", f"{mode} mode, {half} silent over an older passing record: T-9, exit 1, no bundle, no baseline_diff",
                  rep["code"] == 1 and f"{half}: hard failure (results.json not written by this run: {path} is unchanged "
                  "from before the run)" in rep["stderr"] and rep["bundle"] is None and "baseline_diff" not in rep,
                  (rep["code"], rep["stderr"][-300:], rep["bundle"]))
    same = load_json(ROOT / older)
    fresh = recs(P1)
    fresh["baseline"] = {"file": older, "set": {"summary.duration_ms": same["summary"]["duration_ms"] + 1}}
    rep = drive({"argv": modes["shipped"][0], "candidates": [FRR_CAND], "records": fresh,
                 "prior": {"two-run-planted-loopback-frr-baseline": {"file": older}}})
    check("PO-16", "an older and a fresh record equal in summary.started_at and different in bytes: the fresh one is the "
          "half's own, and the run goes on to its comparison",
          rep["code"] == 1 and "CHANGE verdict is FAIL" in rep["stderr"] and rep["bundle"] is not None, (rep["code"], rep["stderr"][-200:]))
    src = (SRC / "cassian_two_run.py").read_text(encoding="utf-8")
    fns = [n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.FunctionDef)
           and n.name in ("_two_run_record_state", "_two_run_own_record_or_die")]
    clock = {"time", "datetime", "monotonic", "perf_counter", "stat", "st_mtime", "getmtime", "started_at"}
    used = {getattr(n, "id", getattr(n, "attr", None)) for f in fns for n in ast.walk(f) if isinstance(n, (ast.Name, ast.Attribute))}
    consts = {n.value for f in fns for n in ast.walk(f) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    check("PO-16", "BR-15's two functions read no clock and no timestamp field (REQ-44B-39)",
          len(fns) == 2 and not (clock & (used | consts)), sorted(clock & (used | consts)))


def leg_bundle_refusals() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="44b-b-"))
    for b in ("equal", "planted-run1"):
        shutil.copytree(REC / b, tmp / b)
    (tmp / "equal" / "change" / "results.json").unlink()
    r1 = vm_bundles(str(tmp / "equal"), str(REC / "planted-run1"), str(REC / "planted-run2"), dry=True)
    check("PO-17", "--vm-bundles refuses a bundle with no change/results.json", r1 is not None and "change/results.json" in r1, r1)
    r2 = vm_bundles(str(REC / "equal"), str(tmp / "planted-run1"), str(REC / "planted-run1"), dry=True)
    check("PO-17", "--vm-bundles refuses two planted bundles whose change records carry the same summary.started_at",
          r2 is not None and "same summary.started_at" in r2, r2)
    shutil.rmtree(tmp)


def leg_abbreviation() -> None:
    import cassian_cli
    p = cassian_cli.build_parser()
    err = io.StringIO()
    code = None
    with contextlib.redirect_stderr(err):
        try:
            p.parse_args(["test", "--two-run", "--two-run-", "x.yaml"])
        except SystemExit as e:
            code = e.code
    check("PO-18", "the prefix --two-run- is refused as ambiguous, exit 2",
          code == 2 and "ambiguous option: --two-run- could match" in err.getvalue(), (code, err.getvalue()[-200:]))
    err = io.StringIO()
    a = None
    with contextlib.redirect_stderr(err):
        try:
            a = p.parse_args(["test", "--two-run", "--two-run-t", "c.yaml", "--two-run-b", "b.yaml"])
        except SystemExit:
            pass
    check("PO-18", "--two-run-t resolves to --two-run-topology, --two-run-b to --two-run-baseline-topology",
          a is not None and a.two_run_topology == "c.yaml" and getattr(a, "two_run_baseline_topology", None) == "b.yaml",
          err.getvalue()[-200:])


# ============================================================================ PO-15's docs leg
# Outside the seven legs of §B.3: the handover puts PO-15's docs leg in this script (§6.7.2, §15.1; Rider 6).
CLI_REF = ROOT / "docs" / "cli-reference-v1.md"
AUDIT_DOC = ROOT / "docs" / "audit-grade-evidence.md"
RECIPE = ROOT / "contrib" / "topologies" / "recipes" / "two-run-what-changed-between-baseline-and-change" / "README.md"
T13 = (  # T-13's ruled sentences (handover §6.6), word for word; (3) since F-1 (REQ-44B-44; C-10)
    ("(1)", "A test that fails on both networks for different reasons shows no difference, and behaviour no "
            "declared test reads is not compared."),
    ("(2)", "With `--two-run` alone, a positional topology or lab name is ignored: both runs are built from "
            "`--two-run-topology`."),
    ("(3)", "A two-run given a baseline topology shows whether the declared tests and scenarios give the same "
            "results on the change network as on the baseline network; it says nothing about behaviour no test "
            "declares."),
)
GROUP_FLAGS = ("--two-run", "--two-run-topology", "--two-run-baseline-topology")
GROUP_STATES = (  # which mode needs the candidate (T-10), the refusals' exit code (LD-c), the bundle's place (§6.4)
    "With one topology, `--candidate-config` is required and is the change.",
    "With `--two-run-baseline-topology`, the baseline run is built from that file and `--candidate-config` is "
    "optional.",
    "a refusal exits with code 2",
    "The bundle is written to `labs/clab-<name>/two_run/`",
)
AUDIT_STATES = (  # the two keys, when they appear, what differing_keys holds, the shipped record (§6.7.1)
    "`relation`", "`logical-topology`", "`nos_substitutions`", "`differing_keys`",
    "When the baseline run is built from `--two-run-baseline-topology`",
    "never their values",
    "With `--two-run` alone neither key is written, and the record is unchanged.",
    "for example, the topology identity differs",
)
RECIPE_TOPOLOGY = "topologies/rw-bgp-tenant30-change.yaml"
RECIPE_KEPT = (  # the recipe's `overall.verdict` lines at BASE_COMMIT: L22-L24, L63-L65, L75-L78 (R-8)
    "Per-run `results.json` files carry each run's verdict at\n"
    "`overall.verdict`; the diff summary in the bundle is advisory\n"
    "evidence describing what differs between the two runs.\n",
    "- `two_run/baseline/results.json` — the baseline run's per-run\n"
    "  results. The verdict lives at `overall.verdict`;\n"
    "  `authority.verdict_source` reports `\"tests\"`.\n",
    "Read each `results.json`'s `overall.verdict` first; that is where\n"
    "the per-run verdict lives. Consult `diff/summary.{json,txt}` after\n"
    "you have both verdicts in hand, when you want to understand\n"
    "specifically what changed between the two runs.\n",
)


def _flat(text: str) -> str:
    return " ".join(text.split())


def _group(ref: list[str]) -> tuple[list[int], list[str]]:
    heads = [i for i, l in enumerate(ref) if l.startswith("#") and "two-run" in l.lower()]
    if len(heads) != 1:
        return heads, []
    e = next((j for j in range(heads[0] + 1, len(ref)) if ref[j].startswith("#")), len(ref))
    return heads, ref[heads[0]:e]


def leg_docs() -> None:
    import cassian_cli
    text = CLI_REF.read_text(encoding="utf-8")
    ref = text.splitlines()
    heads, grp = _group(ref)
    sect = next((i for i, l in enumerate(ref) if l.startswith("### `cassian test ")), -1)
    end = next((j for j in range(sect + 1, len(ref)) if ref[j].startswith(("## ", "### "))), len(ref))
    cand = next((i for i in range(sect + 1, end) if ref[i] == "Candidate configuration:"), -1)
    check("PO-15", "the CLI reference has one two-run group: a '####' heading naming the two-run, in `cassian test`'s "
          "section after 'Candidate configuration:', running to the section's end (§6.7.1)",
          len(heads) == 1 and ref[heads[0]].startswith("#### ") and 0 <= sect < cand < heads[0] < end
          and heads[0] + len(grp) == end, (heads, sect, cand, end))
    flat, page = _flat("\n".join(grp)), _flat(text)
    for label, s in T13:
        check("PO-15", f"T-13 {label} is in the two-run group word for word, and once in the page (REQ-44B-24, -31, -44)",
              s in flat and page.count(s) == 1)
    p = cassian_cli.build_parser()
    tp = next(a for a in p._actions if isinstance(a, argparse._SubParsersAction)).choices["test"]
    entries = {m.group(1) for m in (re.match(r"\* `(--[a-z-]+)(?: <[^>]+>)?`", l) for l in grp) if m}
    parser_flags = {o for a in tp._actions for o in a.option_strings if "two-run" in o}
    check("PO-15", "the group's flag entries are --two-run, --two-run-topology and --two-run-baseline-topology, the "
          "`test` parser's two-run flags (REQ-44B-30)",
          entries == set(GROUP_FLAGS) == parser_flags, (sorted(entries), sorted(parser_flags)))
    missing = [s for s in GROUP_STATES if s not in flat]
    check("PO-15", "the group states which mode needs the candidate, that a refusal exits with code 2, and where the "
          "bundle is written (REQ-44B-30)", not missing, missing)
    audit = _flat(AUDIT_DOC.read_text(encoding="utf-8"))
    missing = [s for s in AUDIT_STATES if s not in audit]
    check("PO-15", "docs/audit-grade-evidence.md documents relation and nos_substitutions, when they appear, that "
          "differing_keys holds names and never values, and that the shipped record is unchanged; L72's example "
          "stays (REQ-44B-32)", not missing, missing)
    rec = RECIPE.read_text(encoding="utf-8")
    cmds = [b for b in re.findall(r"```bash\n(.*?)```", rec, re.S) if "cassian test" in b]
    a, err = None, io.StringIO()
    if len(cmds) == 1:
        toks = shlex.split(cmds[0].replace("\\\n", " "))
        with contextlib.redirect_stderr(err):
            try:
                a = p.parse_args(toks[1:]) if toks[:2] == ["cassian", "test"] else None
            except SystemExit:
                a = None
    check("PO-15", f"the recipe's command, parsed by the product's own parser, is a two-run of {RECIPE_TOPOLOGY} with "
          "--candidate-config and no positional (REQ-44B-33)",
          a is not None and a.cmd == "test" and a.two_run is True and a.lab is None
          and a.two_run_topology == RECIPE_TOPOLOGY and bool(a.candidate_config)
          and a.two_run_baseline_topology is None, (len(cmds), err.getvalue()[-200:]))
    check("PO-15", "the recipe keeps its three `overall.verdict` blocks byte for byte, lists no baseline topology, "
          "and points to the CLI reference for --two-run-baseline-topology (REQ-44B-33; R-8)",
          all(rec.count(b) == 1 for b in RECIPE_KEPT) and "rw-bgp-tenant30-baseline.yaml" not in rec
          and "`--two-run-baseline-topology`" in rec and "cli-reference-v1.md" in rec)
    named = sorted(q.relative_to(ROOT).as_posix() for q in (ROOT / "docs").rglob("*.md")
                   if "two-run-baseline-topology" in q.read_text(encoding="utf-8", errors="replace"))
    check("PO-15", "no page under docs/ but the two documents names --two-run-baseline-topology (no new page)",
          named == ["docs/audit-grade-evidence.md", "docs/cli-reference-v1.md"], named)


def docs_self_check() -> None:
    check("PO-15", "PO-15's docs leg ran in this mode, outside the seven legs (handover §6.7.2, §15.1)",
          set(DOCS_POS) <= SEEN)


# ============================================================================ the VM legs
def _bundle(path: str) -> dict | str:
    p = Path(path)
    missing = [f for f in BUNDLE_FILES if not (p / f).is_file()]
    if missing:
        return f"{path}: no {', '.join(missing)} (a two-run that produced nothing leaves no bundle record)"
    return {"path": p, "summary": load_json(p / "diff" / "summary.json"), "txt": (p / "diff" / "summary.txt").read_text(encoding="utf-8"),
            "baseline": load_json(p / "baseline" / "results.json"), "change": load_json(p / "change" / "results.json")}


def vm_bundles(eq: str, run1: str, run2: str, dry: bool = False) -> str | None:
    loaded = [_bundle(x) for x in (eq, run1, run2)]
    refusals = [x for x in loaded if isinstance(x, str)]
    if refusals:
        return "; ".join(refusals)
    s1, s2 = (loaded[i]["change"].get("summary", {}).get("started_at") for i in (1, 2))
    if s1 == s2:
        return f"{run1} and {run2}: the change records carry the same summary.started_at ({s1}): one run given twice"
    if dry:
        return None
    _vm_legs(*loaded)
    return None


def _run_counts(res: dict) -> tuple:
    s = res.get("summary") or {}
    tests = res.get("tests") or []
    return s.get("total"), s.get("not_executed"), len(tests)


def _vm_legs(eq: dict, p1: dict, p2: dict) -> None:
    from cassian_engine import _audit_compute_tamper_check
    from cassian_two_run import _two_run_normalized_topo_hash
    comp = eq["summary"]["comparability"]
    check("PO-4", "equal pair: comparable, relation logical-topology, one substitution (r2, frr to sonic-vm) with its "
          "sorted keys (REQ-44B-17)", comp.get("ok") is True and comp.get("errors") == []
          and comp.get("relation") == "logical-topology"
          and comp.get("nos_substitutions") == [{"node": "r2", "baseline": "frr", "change": "sonic-vm", "differing_keys": SUB_KEYS}], comp)
    bd = eq["change"].get("baseline_diff") or {}
    check("PO-4", "equal pair: the stored diff is empty, and holds the two keys (REQ-44B-18)",
          bd.get("diffs") == {"tests": [], "scenarios": []} and (bd.get("comparability") or {}).get("relation") == "logical-topology", bd.get("diffs"))
    check("PO-4", "equal pair: the change run's tamper_check is valid",
          eq["change"].get("tamper_check") == _audit_compute_tamper_check(eq["change"]))
    for half in ("baseline", "change"):
        res = eq[half]
        tests = res.get("tests") or []
        check("PO-4", f"equal pair: the {half} record holds 15 tests, all executed and passed",
              _run_counts(res) == (15, 0, 15) and all(t.get("verdict") == "pass" for t in tests), _run_counts(res))
    hashes = eq["summary"]["two_run"]
    ok = True
    for half in ("baseline", "change"):
        h = (hashes.get(half) or {}).get("topo_hash")
        ok = ok and bool(h) and h == _two_run_normalized_topo_hash(eq["path"] / half / "topology.resolved.yaml")
    check("PO-4", "equal pair: both topo_hash values present, each its bundle's resolved topology without name, and "
          "different (REQ-44B-8, -21)", ok and hashes["baseline"]["topo_hash"] != hashes["change"]["topo_hash"], hashes)
    check("PO-4", "equal pair: the bundle is the change file's (base_lab two-run-equal-sonic)",
          hashes.get("base_lab") == "two-run-equal-sonic", hashes.get("base_lab"))
    lines = eq["txt"].splitlines()
    check("PO-4", "equal pair: summary.txt carries T-12's lines (REQ-44B-22)",
          "relation: logical-topology" in lines and "nos_substitutions: 1" in lines
          and " - r2: frr to sonic-vm; differing keys: " + ", ".join(SUB_KEYS) in lines, lines)
    blob = canon(bd)
    check("PO-4", "equal pair: no host path or run id in the stored subset (REQ-44B-20)",
          "/home/" not in blob and "labs/" not in blob and "started_at" not in blob)
    check("PO-10", "equal pair: the change run applied no candidate",
          not (eq["change"].get("candidate_apply") or {}).get("enabled"), eq["change"].get("candidate_apply"))
    for name, p in (("planted run 1", p1), ("planted run 2", p2)):
        d = p["change"].get("baseline_diff") or {}
        tests = (d.get("diffs") or {}).get("tests")
        check("PO-5", f"{name}: the stored diff names {PLANTED_TEST} and no other, with observed and verdict",
              isinstance(tests, list) and [t.get("name") for t in tests] == [PLANTED_TEST]
              and sorted(tests[0].get("changes", {})) == ["observed", "verdict"]
              and (d.get("diffs") or {}).get("scenarios") == [], tests)
        ca = p["change"].get("candidate_apply") or {}
        check("PO-5", f"{name}: the change run's candidate apply was enabled and passed; the baseline took none",
              ca.get("enabled") is True and ca.get("verdict") == "pass"
              and not (p["baseline"].get("candidate_apply") or {}).get("enabled"), (ca, p["baseline"].get("candidate_apply")))
        check("PO-5", f"{name}: each run executed 12 tests",
              _run_counts(p["baseline"]) == (12, 0, 12) and _run_counts(p["change"]) == (12, 0, 12),
              (_run_counts(p["baseline"]), _run_counts(p["change"])))
        check("PO-5", f"{name}: comparable on the relation", p["summary"]["comparability"].get("ok") is True
              and p["summary"]["comparability"].get("relation") == "logical-topology", p["summary"]["comparability"])
    check("PO-6", "identity: the two planted runs' baseline_diff values are byte-identical",
          canon(p1["change"].get("baseline_diff")) == canon(p2["change"].get("baseline_diff")))
    check("PO-17", "the two planted bundles are two runs (their change records' summary.started_at differ)",
          p1["change"]["summary"]["started_at"] != p2["change"]["summary"]["started_at"])


# ============================================================================ capture and main
def capture(base_tree: Path, out: Path) -> None:
    scen = {name: _strip_rep(drive(spec, tree=base_tree)) for name, spec in SHIPPED_SCENARIOS.items()}
    doc = {"what": "outputs of the base commit's code for PO-2's shipped scenarios and PO-16's controls, "
                   "each scenario run by this script's lab-free driver",
           "base_commit": BASE_COMMIT,
           "command": "python3 -B tests/two_run_baseline_topology_proof.py --capture-shipped-base <worktree of base_commit> "
                      "tests/fixtures/two-run-4_4b/shipped-base.json",
           "scenarios": scen}
    out.write_text(json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"CAPTURED {out} sha256 {hashlib.sha256(out.read_bytes()).hexdigest()}")


def legs_self_check(mode_pos: tuple[str, ...]) -> None:
    names = [n for n, _ in SEVEN_LEGS]
    owned = [po for _, pos in SEVEN_LEGS for po in pos]
    check("PO-1" if "PO-1" in mode_pos else "PO-4", "the leg list is the seven legs of the design addendum's §B.3, and each "
          "obligation of this mode ran under its leg (REQ-44B-26)",
          names == ["relation", "shipped mode unchanged", "shipped relation still gates", "real run, equal pair",
                    "real run, planted difference", "identity", "phrases"]
          and len(owned) == len(set(owned)) and set(mode_pos) <= set(owned) and set(mode_pos) <= SEEN,
          sorted(set(mode_pos) - SEEN))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--lab-free", action="store_true")
    g.add_argument("--vm-bundles", nargs=3, metavar=("EQUAL", "PLANTED_RUN_1", "PLANTED_RUN_2"))
    g.add_argument("--capture-shipped-base", nargs=2, metavar=("BASE_TREE", "OUT"))
    g.add_argument("--drive", nargs=2, metavar=("TREE", "SPEC"))
    a = ap.parse_args()
    if a.drive:
        print(json.dumps(_drive(Path(a.drive[0]).resolve(), json.loads(a.drive[1]))))
        return 0
    if a.capture_shipped_base:
        capture(Path(a.capture_shipped_base[0]).resolve(), Path(a.capture_shipped_base[1]))
        return 0
    sys.path.insert(0, str(SRC))
    if a.vm_bundles:
        refusal = vm_bundles(*a.vm_bundles)
        if refusal:
            print(f"REFUSED: {refusal}")
            print("RESULT: FAIL")
            return 1
        legs_self_check(VM_POS)
    else:
        base = load_json(SHIPPED_BASE)
        leg_fixture_files()
        leg_relation()
        leg_shipped(base)
        leg_shipped_gates()
        leg_phrases()
        leg_refusals()
        leg_candidate()
        leg_one_writer()
        leg_own_record()
        leg_bundle_refusals()
        leg_abbreviation()
        leg_docs()
        legs_self_check(LAB_FREE_POS)
        docs_self_check()
    print(f"{PASSES} passed, {len(FAILS)} failed")
    print("RESULT:", "PASS" if not FAILS else "FAIL")
    return 0 if not FAILS else 1


if __name__ == "__main__":
    sys.exit(main())
