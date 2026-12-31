from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

import yaml

from cassian_common import LABS_DIR, TOPO_DIR, die
from cassian_artifacts import load_yaml, write_json_canonical

def _two_run_load_yaml_path(arg: str) -> Path:
    p = (TOPO_DIR / arg) if not Path(arg).is_file() else Path(arg)
    return p

def _two_run_make_temp_topology(*, base_topo_path: Path, new_name: str, out_path: Path) -> None:
    topo = load_yaml(base_topo_path) or {}
    if not isinstance(topo, dict):
        die(f"two-run: topology must be a mapping: {base_topo_path}")
    topo["name"] = new_name
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(yaml.safe_dump(topo, sort_keys=True), encoding="utf-8")

def _two_run_copy_tree(src: Path, dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(src, dst)

def _two_run_load_json(p: Path) -> dict[str, Any]:
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:
        die(f"two-run: failed to read JSON {p}: {e}")
    raise RuntimeError("unreachable")

def _two_run_normalized_topo_hash(resolved_topo_path: Path) -> str:
    topo = load_yaml(resolved_topo_path) or {}
    if not isinstance(topo, dict):
        return ""
    topo2 = dict(topo)
    topo2.pop("name", None)
    blob = json.dumps(topo2, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()

def _two_run_extract_declared_sets(resolved_topo_path: Path) -> tuple[list[str], list[tuple[str, int, list[str]]]]:
    topo = load_yaml(resolved_topo_path) or {}
    tests = topo.get("tests", []) or []
    test_names: list[str] = []
    for i, t in enumerate(tests, start=1):
        if isinstance(t, dict) and isinstance(t.get("name"), str) and t.get("name").strip():
            test_names.append(t["name"].strip())
        else:
            test_names.append(f"tests[{i}]")

    scenarios = topo.get("scenarios", []) or []
    scen_sig: list[tuple[str, int, list[str]]] = []
    for s in scenarios:
        if not isinstance(s, dict):
            continue
        sid = str(s.get("id") or "").strip()
        steps = s.get("steps", []) or []
        step_types: list[str] = []
        if isinstance(steps, list):
            for st in steps:
                if not isinstance(st, dict):
                    step_types.append("invalid")
                    continue
                # determine step type by key intersection (contract)
                keys = set(st.keys())
                for k in ("run", "fault", "wait_for", "wait_for_bgp"):
                    if k in keys:
                        step_types.append(k)
                        break
                else:
                    step_types.append("unknown")
        scen_sig.append((sid, len(steps) if isinstance(steps, list) else 0, step_types))

    scen_sig.sort(key=lambda x: x[0])
    return (test_names, scen_sig)

# §4.4b (REQ-44B-1 to -7; BR-3, BR-4): the logical-topology relation. Two resolved
# topologies are comparable when they describe the same logical network: every top-level
# key but `name` and `nodes` equal; the same node names in the same order; and each node
# either identical or a NOS substitution on a proven pair that differs only at the NOS
# identity keys. Deny by default. The identity keys and the proven pairs are core
# constants: the relation reads only the two resolved topologies and dispatches on no NOS
# provider (REQ-44B-7).
_TWO_RUN_NOS_IDENTITY_KEYS: tuple[str, ...] = (
    "type", "runtime", "_runtime", "image", "frr_mode", "sonic_mode", "sonic_config_db",
)
_TWO_RUN_PROVEN_NOS_PAIRS: tuple[tuple[str, str], ...] = (("frr", "sonic-vm"),)
_TWO_RUN_ABSENT = object()


def _two_run_value_text(value: Any) -> str:
    """How an item prints a value: compact JSON with sorted keys, or <absent> (D-16)."""
    if value is _TWO_RUN_ABSENT:
        return "<absent>"
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _two_run_value_diffs(b: Any, c: Any, path: str) -> list[tuple[str, str, Any, Any]]:
    """Every difference between two values as (path, kind, baseline, change), depth-first,
    mapping keys sorted and lists by index (BR-3). Two lists of different length give one
    "length" entry at the list and are not descended; any other difference is "value"."""
    if isinstance(b, dict) and isinstance(c, dict):
        out: list[tuple[str, str, Any, Any]] = []
        for k in sorted(set(b) | set(c), key=str):
            out.extend(_two_run_value_diffs(b.get(k, _TWO_RUN_ABSENT), c.get(k, _TWO_RUN_ABSENT), f"{path}.{k}"))
        return out
    if isinstance(b, list) and isinstance(c, list):
        if len(b) != len(c):
            return [(path, "length", b, c)]
        out = []
        for i, (bi, ci) in enumerate(zip(b, c)):
            out.extend(_two_run_value_diffs(bi, ci, f"{path}[{i}]"))
        return out
    if _two_run_value_text(b) != _two_run_value_text(c):
        return [(path, "value", b, c)]
    return []


def _two_run_logical_topology_relation(
    baseline: dict[str, Any], change: dict[str, Any]
) -> tuple[list[str], list[dict[str, Any]]]:
    """§4.4b: the one definition of the relation, used at both call sites (REQ-44B-6).

    Returns (items, substitutions). `items` lists every difference in BR-3's order, each in
    its handover §6.6 form, naming its place and both values (REQ-44B-5); the two topologies
    are comparable when it is empty. `substitutions` lists each admitted NOS substitution in
    node order: the node, both types, and the sorted names of the identity keys that differ,
    never their values (REQ-44B-17, -20).
    """
    items: list[str] = []
    for key in sorted((set(baseline) | set(change)) - {"name", "nodes"}, key=str):
        diffs = _two_run_value_diffs(baseline.get(key, _TWO_RUN_ABSENT), change.get(key, _TWO_RUN_ABSENT), "")
        for path, kind, bv, cv in diffs:
            if kind == "length":
                items.append(f"top-level key '{key}'{path}: length differs (baseline {len(bv)}, change {len(cv)})")
            else:
                items.append(
                    f"top-level key '{key}'{path} differs "
                    f"(baseline {_two_run_value_text(bv)}, change {_two_run_value_text(cv)})"
                )

    b_nodes = baseline.get("nodes") if isinstance(baseline.get("nodes"), list) else []
    c_nodes = change.get("nodes") if isinstance(change.get("nodes"), list) else []
    b_names = [n.get("name") if isinstance(n, dict) else None for n in b_nodes]
    c_names = [n.get("name") if isinstance(n, dict) else None for n in c_nodes]
    if _two_run_value_text(b_names) != _two_run_value_text(c_names):
        items.append(
            "nodes: the node names differ "
            f"(baseline {_two_run_value_text(b_names)}, change {_two_run_value_text(c_names)})"
        )
        return items, []

    substitutions: list[dict[str, Any]] = []
    for b_node, c_node in zip(b_nodes, c_nodes):
        nb = b_node if isinstance(b_node, dict) else {}
        nc = c_node if isinstance(c_node, dict) else {}
        name = nb.get("name")
        b_type, c_type = nb.get("type"), nc.get("type")
        same_type = _two_run_value_text(nb.get("type", _TWO_RUN_ABSENT)) == _two_run_value_text(
            nc.get("type", _TWO_RUN_ABSENT)
        )
        node_items: list[str] = []
        differing_identity: list[str] = []
        for key in sorted(set(nb) | set(nc), key=str):
            bv, cv = nb.get(key, _TWO_RUN_ABSENT), nc.get(key, _TWO_RUN_ABSENT)
            diffs = _two_run_value_diffs(bv, cv, "")
            if not diffs:
                continue
            if key in _TWO_RUN_NOS_IDENTITY_KEYS:
                differing_identity.append(key)
                if same_type:
                    node_items.append(
                        f"node '{name}': identity key '{key}' differs "
                        f"(baseline {_two_run_value_text(bv)}, change {_two_run_value_text(cv)}) "
                        f"but its type is '{b_type}' in both"
                    )
                elif key == "type" and (b_type, c_type) not in _TWO_RUN_PROVEN_NOS_PAIRS:
                    node_items.append(f"node '{name}': the NOS pair ({b_type}, {c_type}) is not proven")
                continue
            for path, _kind, dbv, dcv in diffs:
                node_items.append(
                    f"node '{name}': '{key}'{path} differs "
                    f"(baseline {_two_run_value_text(dbv)}, change {_two_run_value_text(dcv)})"
                )
        items.extend(node_items)
        if not same_type and not node_items:
            substitutions.append(
                {"node": name, "baseline": b_type, "change": c_type, "differing_keys": sorted(differing_identity)}
            )
    return items, substitutions


def _two_run_compare(
    *, baseline_dir: Path, change_dir: Path, base_name: str, logical_relation: bool = False
) -> tuple[dict[str, Any], str]:
    b_results = _two_run_load_json(baseline_dir / "results.json")
    c_results = _two_run_load_json(change_dir / "results.json")

    b_resolved = baseline_dir / "topology.resolved.yaml"
    c_resolved = change_dir / "topology.resolved.yaml"

    topo_hash_b = _two_run_normalized_topo_hash(b_resolved)
    topo_hash_c = _two_run_normalized_topo_hash(c_resolved)

    b_tests, b_scens = _two_run_extract_declared_sets(b_resolved)
    c_tests, c_scens = _two_run_extract_declared_sets(c_resolved)

    comparability_errors: list[str] = []
    if logical_relation:
        # §4.4b BR-9 (REQ-44B-6): in the second mode the relation, evaluated again on the two
        # bundles' resolved topologies, takes the place of the topology-identity term. The two
        # declared-set terms below stay as shipped.
        b_topo_r = load_yaml(b_resolved) or {}
        c_topo_r = load_yaml(c_resolved) or {}
        relation_items, _substitutions = _two_run_logical_topology_relation(
            b_topo_r if isinstance(b_topo_r, dict) else {}, c_topo_r if isinstance(c_topo_r, dict) else {}
        )
        comparability_errors.extend(relation_items)
    elif topo_hash_b != topo_hash_c:
        comparability_errors.append("topology identity mismatch (normalized resolved topology differs)")
    if b_tests != c_tests:
        comparability_errors.append("declared test set mismatch between baseline and change")
    if b_scens != c_scens:
        comparability_errors.append("declared scenario set mismatch between baseline and change")

    def _index_tests(results: dict[str, Any]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for t in results.get("tests", []) or []:
            if not isinstance(t, dict):
                continue
            name = str(t.get("name") or "").strip()
            if not name:
                continue
            out[name] = t
        return out

    b_idx = _index_tests(b_results)
    c_idx = _index_tests(c_results)

    # Deterministic per-test diffs (declared order)
    test_diffs: list[dict[str, Any]] = []
    for name in b_tests:
        bt = b_idx.get(name, {})
        ct = c_idx.get(name, {})
        fields = ("expected", "observed", "verdict", "duration_ms")
        changed: dict[str, Any] = {}
        for f in fields:
            bv = bt.get(f)
            cv = ct.get(f)
            if bv != cv:
                changed[f] = {"baseline": bv, "change": cv}
        if changed:
            test_diffs.append({"name": name, "changes": changed})

    # Scenario diffs (from results.json scenarios)
    def _idx_scen(results: dict[str, Any]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for s in results.get("scenarios", []) or []:
            if not isinstance(s, dict):
                continue
            sid = str(s.get("id") or "").strip()
            if sid:
                out[sid] = s
        return out

    b_sidx = _idx_scen(b_results)
    c_sidx = _idx_scen(c_results)

    scen_diffs: list[dict[str, Any]] = []
    for (sid, _nsteps, _types) in b_scens:
        bs = b_sidx.get(sid, {})
        cs = c_sidx.get(sid, {})
        changed: dict[str, Any] = {}
        for f in ("verdict", "duration_ms"):
            if bs.get(f) != cs.get(f):
                changed[f] = {"baseline": bs.get(f), "change": cs.get(f)}

        # step verdict/duration diffs by index
        b_steps = bs.get("steps", []) or []
        c_steps = cs.get("steps", []) or []
        step_changes: list[dict[str, Any]] = []
        if isinstance(b_steps, list) and isinstance(c_steps, list):
            for i in range(min(len(b_steps), len(c_steps))):
                bst = b_steps[i] if isinstance(b_steps[i], dict) else {}
                cst = c_steps[i] if isinstance(c_steps[i], dict) else {}
                sc: dict[str, Any] = {}
                for f in ("type", "verdict", "duration_ms"):
                    if bst.get(f) != cst.get(f):
                        sc[f] = {"baseline": bst.get(f), "change": cst.get(f)}
                if sc:
                    step_changes.append({"step": i + 1, "changes": sc})
        if step_changes:
            changed["steps"] = step_changes

        if changed:
            scen_diffs.append({"id": sid, "changes": changed})

    summary = {
        "schema_version": "1",
        "authority": "supporting_evidence",
        "statement": "This diff is evidence-only and never determines verdicts.",
        "two_run": {
            "base_lab": base_name,
            "baseline": {"overall": (b_results.get("result") or ""), "topo_hash": topo_hash_b},
            "change": {"overall": (c_results.get("result") or ""), "topo_hash": topo_hash_c},
        },
        "comparability": {
            "ok": (len(comparability_errors) == 0),
            "errors": comparability_errors,
        },
        "diffs": {
            "tests": test_diffs,
            "scenarios": scen_diffs,
        },
    }
    if logical_relation:
        # §4.4b REQ-44B-17, -18 (BR-5, BR-10): the second mode's two keys, in comparability, taken
        # from the relation's post-run call above (_substitutions). They reach baseline_diff through
        # the shipped subset and populate path, which copy comparability whole. nos_substitutions
        # follows the node list's order and holds key names, never values (REQ-44B-20). The
        # shipped mode's comparability stays {ok, errors}.
        summary["comparability"]["relation"] = "logical-topology"
        summary["comparability"]["nos_substitutions"] = _substitutions

    # Deterministic human summary
    lines: list[str] = []
    lines.append("Cassian Gate two-run diff (evidence-only)")
    lines.append(f"base_lab: {base_name}")
    lines.append(f"baseline_overall: {b_results.get('result')}")
    lines.append(f"change_overall: {c_results.get('result')}")
    lines.append(f"comparability_ok: {str(len(comparability_errors) == 0).lower()}")
    if comparability_errors:
        lines.append("comparability_errors:")
        for e in comparability_errors:
            lines.append(f" - {e}")
    if logical_relation:
        # §4.4b T-12 (REQ-44B-22; BR-19): the relation and each substitution, in node order.
        lines.append("relation: logical-topology")
        lines.append(f"nos_substitutions: {len(_substitutions)}")
        for s in _substitutions:
            lines.append(
                f" - {s['node']}: {s['baseline']} to {s['change']}; differing keys: {', '.join(s['differing_keys'])}"
            )

    lines.append(f"test_diffs: {len(test_diffs)}")
    for d in test_diffs[:25]:
        lines.append(f" - {d['name']}: {', '.join(sorted(d['changes'].keys()))}")
    if len(test_diffs) > 25:
        lines.append(f" - (+{len(test_diffs)-25} more)")

    lines.append(f"scenario_diffs: {len(scen_diffs)}")
    for d in scen_diffs[:25]:
        lines.append(f" - {d['id']}: changed")
    if len(scen_diffs) > 25:
        lines.append(f" - (+{len(scen_diffs)-25} more)")

    return summary, "\n".join(lines) + "\n"


def _two_run_determinism_safe_subset(summary: dict[str, Any]) -> dict[str, Any]:
    """§4.4 (LD-A(ii)): determinism-safe subset of the two-run diff, for the
    authoritative results.json.baseline_diff field. Evidence-only.

    Strips timing/host-noise (duration_ms) so the STORED field is byte-identical on
    replay over identical evidence (REQ-44-9 / BR-4 / D02). A diff entry whose only
    change was timing has no behavioural difference and is dropped (REQ-44-8 semantics).
    Single shared source: this function is the one definition of the subset field-set,
    consumed by both the population path and the determinism proof (BR-10).
    """
    _NOISE = ("duration_ms",)  # D02 timing noise; D03 run-ids/host-paths absent from summary shape

    def _clean(changes: dict[str, Any] | None) -> dict[str, Any]:
        return {k: v for k, v in (changes or {}).items() if k not in _NOISE}

    diffs = summary.get("diffs") or {}

    test_diffs: list[dict[str, Any]] = []
    for d in diffs.get("tests", []) or []:
        ch = _clean(d.get("changes"))
        if ch:
            test_diffs.append({"name": d.get("name"), "changes": ch})

    scen_diffs: list[dict[str, Any]] = []
    for d in diffs.get("scenarios", []) or []:
        raw = d.get("changes") or {}
        step_changes: list[dict[str, Any]] = []
        for st in raw.get("steps", []) or []:
            sc = _clean(st.get("changes"))
            if sc:
                step_changes.append({"step": st.get("step"), "changes": sc})
        ch = _clean({k: v for k, v in raw.items() if k != "steps"})
        if step_changes:
            ch["steps"] = step_changes
        if ch:
            scen_diffs.append({"id": d.get("id"), "changes": ch})

    return {
        "schema_version": summary.get("schema_version"),
        "authority": summary.get("authority"),
        "statement": summary.get("statement"),
        "two_run": summary.get("two_run"),
        "comparability": summary.get("comparability"),
        "diffs": {"tests": test_diffs, "scenarios": scen_diffs},
    }


def _two_run_populate_baseline_diff(results_path: Path, summary: dict[str, Any]) -> None:
    """§4.4 Option A (LD-A(i) patch-after-diff): inject the determinism-safe subset into
    the change run's authoritative results.json as `baseline_diff` (additions-only), then
    recompute tamper_check LAST over the full object including baseline_diff (BR-5, DC §14
    item 8). Reuses the engine's existing audit helper via a function-level import to avoid
    a module-load cycle (engine imports this module at top).
    """
    from cassian_engine import _audit_compute_tamper_check  # deferred: avoids import cycle

    results = _two_run_load_json(results_path)
    if "baseline_diff" in results:
        # additions-only: never overwrite an existing field (idempotent).
        return
    results["baseline_diff"] = _two_run_determinism_safe_subset(summary)
    # tamper_check recomputed LAST so it covers baseline_diff; the audit helper
    # self-excludes the prior tamper_check token from its hash domain.
    results["tamper_check"] = _audit_compute_tamper_check(results)
    # F-1: write through the frozen canonical serializer (ensure_ascii=False + newline
    # policy) so the authoritative results.json is not written non-canonically for
    # non-ASCII content. Matches the engine's own results.json writer.
    write_json_canonical(results_path, results)


def _two_run_baseline_topology_preflight(
    args: argparse.Namespace, *, ensure_valid_topology: Any, resolve_topology: Any, candidate_parse: Any
) -> tuple[str, Path, Path, Path | None]:
    """§4.4b: the second mode's pre-flight (REQ-44B-10, -11, -13 to -15; BR-2, BR-13, BR-17).

    Fail-fast, in the scope's order: the positional; load and validate the baseline file; load
    and validate the change file; resolve both; parse the candidate, if given, against the
    resolved change topology; evaluate the relation. Each refusal prints its text (T-3 to T-7)
    through `die` and exits 2, and nothing has been deployed: no lab, container or lab folder.
    The validator's, resolver's and parser's own texts are printed first, unchanged.

    Returns (base name, baseline file, change file, candidate directory or None). The base name
    is the change file's `name` (BR-18); the baseline file's `name` names nothing.
    """
    baseline_given = str(getattr(args, "two_run_baseline_topology"))
    change_given = str(getattr(args, "two_run_topology"))

    # T-3 (BR-13): a positional is refused in this mode; it is never read as the baseline.
    positional = getattr(args, "lab", None)
    if positional is not None:
        die(
            f"two-run: a positional argument ('{positional}') is not accepted with --two-run-baseline-topology. "
            f"The baseline run is built from --two-run-baseline-topology ({baseline_given}) and the change run "
            f"from --two-run-topology ({change_given}). Remove the positional.",
            code=2,
        )

    def _load(given: str, half: str, flag: str) -> tuple[Path, dict[str, Any]]:
        # T-4 (BR-17): the file cannot be read, is not a mapping, or has no valid `name`.
        path = _two_run_load_yaml_path(given)
        data: Any = None
        reason = ""
        if not path.is_file():
            reason = "no such file"
        else:
            try:
                data = yaml.safe_load(path.read_text(encoding="utf-8"))
            except yaml.YAMLError as e:
                reason = "not valid YAML (" + " ".join(str(e).split()) + ")"
            except (OSError, UnicodeDecodeError) as e:
                reason = "cannot be read (" + " ".join(str(e).split()) + ")"
        if not reason and not isinstance(data, dict):
            reason = "not a YAML mapping"
        if not reason:
            name = data.get("name")
            if not isinstance(name, str) or not name.strip():
                reason = "no valid 'name'"
        if reason:
            die(
                f"two-run: cannot use the {half} topology given with {flag}: {given}: {reason}. "
                "Give a topology YAML file that 'cassian validate' accepts.",
                code=2,
            )
        return path, data

    def _refused_above(half: str, flag: str, given: str) -> None:
        # T-5 (BR-17): printed after the validator's or the resolver's own refusal.
        die(
            f"two-run: the refusal above concerns the {half} topology given with {flag}: {given}. "
            "Nothing was deployed.",
            code=2,
        )

    halves = (
        ("baseline", "--two-run-baseline-topology", baseline_given),
        ("change", "--two-run-topology", change_given),
    )
    loaded: list[tuple[Path, dict[str, Any]]] = []
    for half, flag, given in halves:
        path, topo = _load(given, half, flag)
        try:
            ensure_valid_topology(topo)
        except SystemExit:
            _refused_above(half, flag, given)
        loaded.append((path, topo))
    resolved: list[dict[str, Any]] = []
    for (half, flag, given), (path, topo) in zip(halves, loaded):
        try:
            resolved.append(resolve_topology(topo, topo_path=path))
        except SystemExit:
            _refused_above(half, flag, given)

    # T-6 (REQ-44B-10): the candidate is optional; when given it is parsed against the resolved
    # change topology, before any lab, and it is the change run's alone.
    cand_dir: Path | None = None
    cand_raw = getattr(args, "candidate_config", None)
    if cand_raw is not None:
        cand_dir = Path(str(cand_raw)).expanduser()
        if not cand_dir.is_absolute():
            cand_dir = Path.cwd() / cand_dir
        cand_dir = cand_dir.resolve()
        try:
            candidate_parse(resolved[1], cand_dir)
        except SystemExit:
            die(
                f"two-run: the refusal above concerns --candidate-config {cand_raw}, parsed against the change "
                f"topology {change_given}. Nothing was deployed.",
                code=2,
            )

    # T-7 (REQ-44B-5, -6; BR-3): the relation's pre-flight call site.
    items, _substitutions = _two_run_logical_topology_relation(resolved[0], resolved[1])
    if items:
        die(
            "comparison invalid: logical topology mismatch between --two-run-baseline-topology "
            f"{baseline_given} and --two-run-topology {change_given}: " + "; ".join(items)
            + "; only " + ", ".join(_TWO_RUN_NOS_IDENTITY_KEYS) + " may differ, and only on a node whose "
            "(baseline type, change type) pair is proven: "
            + ", ".join(f"({b}, {c})" for b, c in _TWO_RUN_PROVEN_NOS_PAIRS) + ". Nothing was deployed.",
            code=2,
        )
    return str(loaded[1][1]["name"]).strip(), loaded[0][0], loaded[1][0], cand_dir


def _cmd_test_two_run(args: argparse.Namespace) -> None:
    from cassian import cmd_up, cmd_test, cmd_collect, cmd_down, _candidate_parse_dir_or_die, ensure_valid_topology, resolve_topology
    # §4.4b (BR-1, BR-2): --two-run-baseline-topology selects the second mode. Its pre-flight
    # refuses, exit 2, before any lab, container or lab folder exists. Without the flag the
    # shipped mode runs as before.
    new_mode = getattr(args, "two_run_baseline_topology", None) is not None
    if new_mode:
        base_name, baseline_src_path, base_topo_path, cand_dir = _two_run_baseline_topology_preflight(
            args,
            ensure_valid_topology=ensure_valid_topology,
            resolve_topology=resolve_topology,
            candidate_parse=_candidate_parse_dir_or_die,
        )
    else:
        # Shipped mode: one topology builds both runs; the candidate is required and is the change.
        base_topo_path = _two_run_load_yaml_path(str(getattr(args, "two_run_topology")))
        topo = load_yaml(base_topo_path) or {}
        if not isinstance(topo, dict):
            die(f"two-run: invalid topology: {base_topo_path}")
        base_name = topo.get("name")
        if not isinstance(base_name, str) or not base_name.strip():
            die(f"two-run: topology has no valid 'name': {base_topo_path}")
        base_name = base_name.strip()

        # two-run requires candidate-config for the CHANGE run (even though baseline does not use it)
        cand_raw = getattr(args, "candidate_config", None)
        if cand_raw is None:
            die("two-run: missing required --candidate-config for CHANGE run")

        # Normalize candidate dir to an absolute, resolved path to avoid cwd ambiguity
        cand_dir = Path(str(cand_raw)).expanduser()
        if not cand_dir.is_absolute():
            cand_dir = (Path.cwd() / cand_dir)
        cand_dir = cand_dir.resolve()

        # Pre-validate candidate dir *before any runs* so we fail fast without deploying labs.
        # This enforces the "recognized inputs exist" invariant and gives a deterministic error.
        # REQ-45F-13: the parse receives the validated, resolved topology, so a provider's
        # validate(file, node_d) sees the node's resolved declaration (REQ-45F-12).
        ensure_valid_topology(topo)
        _candidate_parse_dir_or_die(resolve_topology(topo, topo_path=base_topo_path), cand_dir)
        baseline_src_path = base_topo_path

    # Bundle root (stable)
    bundle_root = LABS_DIR / f"clab-{base_name}" / "two_run"
    tmp_dir = bundle_root / "_tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)

    baseline_name = f"{base_name}-baseline"
    change_name = f"{base_name}-change"

    baseline_topo = tmp_dir / "baseline.topology.yaml"
    change_topo = tmp_dir / "change.topology.yaml"

    _two_run_make_temp_topology(base_topo_path=baseline_src_path, new_name=baseline_name, out_path=baseline_topo)
    _two_run_make_temp_topology(base_topo_path=base_topo_path, new_name=change_name, out_path=change_topo)

    def run_one(*, topo_path: Path, lab_name: str, candidate: Path | None, label: str) -> tuple[int, str]:
        """
        Returns: (exit_code, overall_result_string)
        exit_code is for hard failure decisions; test failures are not treated as hard here.
        """
        # Always clean-state for this run
        up_args = argparse.Namespace(topology=str(topo_path), reconfigure=True)
        try:
            cmd_up(up_args)
        except SystemExit as e:
            die(f"{label}: deploy/provision failed")
        except Exception:
            die(f"{label}: deploy/provision failed")

        # If candidate is provided, re-validate it against the resolved topology
        # produced by THIS run (stronger than base YAML).
        if candidate is not None:
            rpath = LABS_DIR / f"clab-{lab_name}" / "topology.resolved.yaml"
            if not rpath.exists():
                die(f"{label}: missing resolved topology: {rpath}")
            rtopo = load_yaml(rpath) or {}
            if not isinstance(rtopo, dict):
                die(f"{label}: invalid resolved topology: {rpath}")
            ensure_valid_topology(rtopo)
            _candidate_parse_dir_or_die(rtopo, candidate)

        # Run tests (may fail normally)
        test_ns = argparse.Namespace(
            lab=lab_name,
            name=getattr(args, "name", None),
            kind=getattr(args, "kind", None),
            keep_going=bool(getattr(args, "keep_going", False)),
            json=bool(getattr(args, "json", False)),
            candidate_config=(str(candidate) if candidate is not None else None),
            scenario=getattr(args, "scenario", None),
            all_scenarios=bool(getattr(args, "all_scenarios", False)),
            scenario_verbose=bool(getattr(args, "scenario_verbose", False)),
            precheck_controlplane=bool(getattr(args, "precheck_controlplane", False)),
            list_scenarios=False,
        )
        try:
            cmd_test(test_ns)
        except SystemExit:
            # Normal test failure OR candidate apply failure. Decide later by inspecting results.json.
            pass

        # Collect best-effort (still deterministic)
        try:
            cmd_collect(argparse.Namespace(lab=lab_name))
        except SystemExit:
            pass
        except Exception:
            pass

        # Read overall result (if available)
        rpath = LABS_DIR / f"clab-{lab_name}" / "results.json"
        overall = ""
        if rpath.exists():
            overall = str((_two_run_load_json(rpath)).get("result") or "")

        # Always destroy for clean-state gate semantics
        try:
            cmd_down(argparse.Namespace(name=lab_name))
        except SystemExit:
            pass
        except Exception:
            pass

        return (0, overall)

    # §4.4b BR-15 (REQ-44B-38, -39), both modes: before the first `up`, each half's existing
    # results.json is recorded as one of three states: absent, cannot be read, or its bytes.
    # After each half, a record whose bytes are those recorded before was not written by the
    # half's own run, and the two-run ends with a hard failure (T-9, exit 1) before any bundle
    # is written or any baseline_diff populated. A new file, a file whose bytes differ, or a file
    # that could not be read before and can be read now is the half's own record. Bytes only:
    # no clock, file time or timestamp field is read, and nothing is written (D-14).
    def _two_run_record_state(path: Path) -> tuple[str, bytes | None]:
        if not path.exists():
            return ("absent", None)
        try:
            return ("bytes", path.read_bytes())
        except OSError:
            return ("unreadable", None)

    def _two_run_own_record_or_die(label: str, path: Path, before: tuple[str, bytes | None]) -> None:
        state, data = before
        if state == "bytes" and path.read_bytes() == data:
            die(f"{label}: hard failure (results.json not written by this run: {path} is unchanged from before the run)")

    baseline_before = _two_run_record_state(LABS_DIR / f"clab-{baseline_name}" / "results.json")
    change_before = _two_run_record_state(LABS_DIR / f"clab-{change_name}" / "results.json")

    # Run baseline first
    run_one(topo_path=baseline_topo, lab_name=baseline_name, candidate=None, label="baseline")

    # If baseline artifacts missing, treat as hard failure
    baseline_dir = LABS_DIR / f"clab-{baseline_name}"
    if not (baseline_dir / "results.json").exists():
        die("baseline: hard failure (missing results.json)")
    _two_run_own_record_or_die("baseline", baseline_dir / "results.json", baseline_before)

    # Run change second (with candidate apply)
    run_one(topo_path=change_topo, lab_name=change_name, candidate=cand_dir, label="change")

    change_dir = LABS_DIR / f"clab-{change_name}"
    if not (change_dir / "results.json").exists():
        die("change: hard failure (missing results.json)")
    _two_run_own_record_or_die("change", change_dir / "results.json", change_before)

    # If candidate apply failed, treat as hard failure (per handover)
    cjson = _two_run_load_json(change_dir / "results.json")
    ca = cjson.get("candidate_apply") or {}
    if isinstance(ca, dict) and ca.get("enabled") and str(ca.get("verdict") or "") == "fail":
        # still proceed to bundle copy + diff if possible, but exit non-zero
        apply_failed = True
    else:
        apply_failed = False

    # Bundle placement (stable dirs)
    bdst = bundle_root / "baseline"
    cdst = bundle_root / "change"
    ddst = bundle_root / "diff"
    ddst.mkdir(parents=True, exist_ok=True)

    _two_run_copy_tree(baseline_dir, bdst)
    _two_run_copy_tree(change_dir, cdst)

    summary, txt = _two_run_compare(baseline_dir=bdst, change_dir=cdst, base_name=base_name, logical_relation=new_mode)
    (ddst / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (ddst / "summary.txt").write_text(txt, encoding="utf-8")

    # Comparability broken => hard failure
    comp = summary.get("comparability") or {}
    if isinstance(comp, dict) and not bool(comp.get("ok")):
        if new_mode:
            # §4.4b T-8 (BR-9, REQ-44B-14): a refusal at the post-run call site exits 2 and names
            # the two resolved topologies it read; baseline_diff is not populated.
            die(
                "comparison invalid: " + "; ".join(comp.get("errors") or [])
                + f" (baseline {bdst / 'topology.resolved.yaml'}, change {cdst / 'topology.resolved.yaml'})",
                code=2,
            )
        die("comparison invalid: " + "; ".join(comp.get("errors") or []))

    # Candidate apply failure => hard failure
    if apply_failed:
        die("change: candidate apply failed (tests/scenarios did not run)")

    # §4.4 Option A (LD-A(i) patch-after-diff): the comparison is valid (comparability ok,
    # candidate applied) — land its determinism-safe subset in the change run's authoritative
    # bundle results.json as baseline_diff, tamper_check recomputed last (REQ-44-3/-4; BR-5/6).
    _two_run_populate_baseline_diff(cdst / "results.json", summary)

    # Exit code reflects change verdict only
    if str(cjson.get("result") or "") != "pass":
        die("two-run: CHANGE verdict is FAIL", code=1)

    print(f"✅ two-run PASS: bundle at {bundle_root}")
