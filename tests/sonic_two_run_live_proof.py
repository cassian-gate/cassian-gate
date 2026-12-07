#!/usr/bin/env python3
"""tests/sonic_two_run_live_proof.py -- §4.5-f P-5: C2, a SONiC two-run with a candidate.

Req-IDs (handover §15.2 rows 32, 41, 42 and 44): REQ-45F-41 (the fixture's shape);
REQ-45F-42 (in the change run the candidate apply is enabled and passed, the scenario's
session check goes from pass to fail, comparability is ok, and change/results.json's
baseline_diff is byte-identical across two two-runs); REQ-45F-32 (one apply per boot);
REQ-45F-44 (no phrase of the kind the handover bars, in the files of §14.1 and §14.2).
WI-4; founder ruling 45F-S2-R1 places C2's CI step (S6) in WI-4.

Usage:
  python tests/sonic_two_run_live_proof.py --lab-free
  python tests/sonic_two_run_live_proof.py <bundle 1> <bundle 2>
A bundle is a two-run bundle root (labs/clab-sonic-change-live/two_run); CI step S6 copies
the first aside, because the second two-run rewrites it. Given two bundles, the lab-free
legs run as well. Exit 0 when every leg passes, 1 on any failure, 2 on a usage error:
without arguments nothing is judged and nothing passes.

What it reads. Lab-free: the fixture, the candidate and the files of handover §14.1 and
§14.2. Bundles: each run's results.json, the change run's apply records
(change/artifacts/apply/) and the overlay each run provisioned (<run>/nodes/s1/config_db.json).
It never opens diff/: the identity leg compares the change runs' baseline_diff (REQ-45F-42;
handover D10: diff/summary.* is not byte-stable).

Legs:
  41  fixture-shape   one sonic-vm s1 and one FRR r1 on one link, eBGP declared both ways;
                      scenario c2_session with one judged step, a wait_for of type
                      bgp_session_up from s1 to r1's address, expect pass, timeout 30,
                      interval_s 1 (LD-6); no declared test expects a failure; the product's
                      validators and the two-run's own candidate parse accept both inputs.
  42a candidate       the candidate is s1's generated overlay without r1's BGP_NEIGHBOR key,
                      a table the omission empties not carried (the field-level merge gives
                      an empty table no effect), and the overlay carries that key, so the
                      omission has an effect. Lab-free: against the overlay generated here
                      with the Force10-S6000 port order, as sonic_lifecycle_proof.py does.
                      Bundles: against the overlay each run recorded.
  42b apply           change: candidate_apply enabled, verdict pass, plan [s1], from this
                      candidate directory; its apply record applied_ok, by config reload.
  32  one apply       the change run holds exactly one apply record; the baseline run holds
                      none and applied nothing.
  42c prediction      baseline: the scenario and its one step pass; the step read the session
                      Established. Change: the scenario and the step fail; the step ran to
                      its bound with no error, and its last read found r1's neighbour not
                      configured on s1 (the omitted key is gone, not merely slow). Read from
                      the run's own record: baseline_diff keeps a step's type and verdict
                      only, so a step that raised reads the same there.
  42d comparability   the change run's baseline_diff: comparability ok with no error, its
                      base lab, overall pass then fail, one topology hash, evidence-only,
                      and diffs exactly the prediction; the record carries its tamper_check.
  42e identity        the two change runs' baseline_diff, serialized as write_json_canonical
                      serializes (indent 2, keys sorted, UTF-8), are byte-identical.
  44  phrases         no line of the files of §14.1 and §14.2 carries a barred phrase, except
                      the lines that carried one at the base 4dc2129, exempt by the sha256 of
                      their full text. Forced reading of row 44, recorded in the Chat 3
                      rider: none of those lines presents C2, and rewriting them would break
                      REQ-45F-47's additions-only rule and the CLI help pin.
  NV                  each leg fails on an in-memory counter-example built from its own
                      property: a test that expects failure, a step without its bound (the
                      product's validator refuses it too), a candidate that keeps r1's key
                      (no effect), a failed apply, a second apply record, a change run whose
                      session check passes, a comparability error, a perturbed baseline_diff,
                      an added line carrying a barred phrase.

Coverage limits (PBE-P2-8):
  - The bundle legs judge recorded evidence and re-run no lab. The apply's own read-back is
    P-3's --vm-record leg, run in the same CI step on the second change run's record.
  - "Every test passes on a healthy lab" is checked as "no declared test expects a
    failure"; the fixture declares none, and under --scenario declared tests do not run.
  - The phrase leg is a text search, case ignored, on the phrases and their ASCII
    spellings; a paraphrase without them is not caught.
  - The lab-free candidate leg assumes the Force10-S6000 port order; the bundle form checks
    the recorded overlays and assumes nothing.
"""
import collections
import contextlib
import copy
import hashlib
import io
import json
import os
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
os.chdir(ROOT)
sys.path.insert(0, str(ROOT / "src"))

import cassian_nos_sonic as S  # noqa: E402
from cassian import (  # noqa: E402
    _candidate_parse_dir_or_die,
    ensure_valid_topology,
    resolve_topology,
    validate_scenarios,
)

FIXTURE = "tests/fixtures/sonic-4_5f/change-live.yaml"
CAND_DIR = "tests/fixtures/sonic-4_5f/cand-drop-peer"
CAND = CAND_DIR + "/sonic/s1.json"
BASE_LAB = "sonic-change-live"
SCENARIO = "c2_session"
NODE, PEER = "s1", "r1"
BOUND_S, INTERVAL_S = 30, 1
LAB_FREE_HWSKU = "Force10-S6000"

PASSES = 0
FAILS = []


def check(label, ok, detail=""):
    global PASSES
    if ok:
        PASSES += 1
        print("PASS  " + label)
    else:
        FAILS.append(label)
        print("FAIL  " + label + ("" if detail in ("", None, []) else "  -- %s" % (detail,)))


ARGS = sys.argv[1:]
if ARGS == ["--lab-free"]:
    BUNDLES = None
elif len(ARGS) == 2 and not any(a.startswith("-") for a in ARGS):
    BUNDLES = [Path(a) for a in ARGS]
else:
    print("usage: sonic_two_run_live_proof.py --lab-free | <bundle 1> <bundle 2>")
    sys.exit(2)


# ======================================================================== 41: the fixture
def _nodes(topo):
    return {str(n.get("name")): n for n in (topo.get("nodes") or []) if isinstance(n, dict)}


def _remote_as(node, peer):
    for nb in ((node.get("bgp") or {}).get("neighbors") or []):
        if isinstance(nb, dict) and nb.get("peer") == peer:
            return nb.get("remote_as")
    return None


def peer_address(topo):
    """r1's address on the s1-r1 link, or None."""
    for link in topo.get("links") or []:
        ends = [str(e).split(":", 1)[0] for e in ((link or {}).get("endpoints") or [])]
        ips = (link or {}).get("ipv4") or []
        if sorted(ends) == sorted([NODE, PEER]) and len(ips) == 2:
            return str(ips[ends.index(PEER)]).split("/", 1)[0]
    return None


def fixture_problems(topo):
    p = []
    if topo.get("name") != BASE_LAB:
        p.append("name %r" % topo.get("name"))
    nodes = _nodes(topo)
    if sorted(nodes) != sorted([NODE, PEER]):
        p.append("nodes %s" % sorted(nodes))
    s1, r1 = nodes.get(NODE) or {}, nodes.get(PEER) or {}
    if s1.get("type") != "sonic-vm" or s1.get("runtime") != "vm":
        p.append("s1 is not a sonic-vm node on the vm runtime")
    if r1.get("type") != "frr":
        p.append("r1 is not an FRR node")
    if not (s1.get("asn") is not None and r1.get("asn") is not None and s1.get("asn") != r1.get("asn")
            and _remote_as(s1, PEER) == r1.get("asn") and _remote_as(r1, NODE) == s1.get("asn")):
        p.append("no eBGP session declared both ways between s1 and r1")
    if len([lk for lk in (topo.get("links") or []) if isinstance(lk, dict)]) != 1:
        p.append("not exactly one link")
    addr = peer_address(topo)
    if addr is None:
        p.append("no s1-r1 link with two addresses")
    failing = [t.get("name") for t in (topo.get("tests") or [])
               if not isinstance(t, dict) or str(t.get("expect", "pass")) != "pass"]
    if failing:
        p.append("declared tests a healthy lab fails: %s" % failing)
    scen = [s for s in (topo.get("scenarios") or []) if isinstance(s, dict)]
    if [s.get("id") for s in scen] != [SCENARIO]:
        p.append("scenarios %s" % [s.get("id") for s in scen])
        return p
    steps = scen[0].get("steps") or []
    if len(steps) != 1 or not isinstance(steps[0], dict) or list(steps[0]) != ["wait_for"]:
        p.append("%s does not have exactly one step, a wait_for" % SCENARIO)
        return p
    want = {"type": "bgp_session_up", "from": NODE, "dst": addr, "expect": "pass",
            "timeout": BOUND_S, "interval_s": INTERVAL_S}
    if steps[0]["wait_for"] != want:
        p.append("wait_for %r, not %r" % (steps[0]["wait_for"], want))
    return p


def product_refusal(topo, cand_dir):
    """(plan, "") when the product's validators and the two-run's candidate parse accept; (None, text)."""
    err = io.StringIO()
    try:
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            ensure_valid_topology(copy.deepcopy(topo))
            res = resolve_topology(copy.deepcopy(topo), topo_path=ROOT / FIXTURE)
            validate_scenarios(res)
            plan = _candidate_parse_dir_or_die(res, ROOT / cand_dir)
    except SystemExit as exc:
        return None, (err.getvalue().strip() or "exit %s" % exc.code)
    return plan, ""


TOPO = yaml.safe_load((ROOT / FIXTURE).read_text(encoding="utf-8"))
ADDR = peer_address(TOPO)
check("41 fixture-shape: one sonic-vm s1, one FRR r1, eBGP both ways; c2_session's one step is a wait_for "
      "bgp_session_up from s1 to r1's address, expect pass, timeout %d, interval_s %d; no test expects a failure"
      % (BOUND_S, INTERVAL_S), not fixture_problems(TOPO), fixture_problems(TOPO))
_plan, _why = product_refusal(TOPO, CAND_DIR)
check("41 the product's validators and the two-run's candidate parse accept the fixture and the candidate (plan [s1])",
      _plan is not None and [r.get("node") for r in _plan] == [NODE], _why or _plan)


# ======================================================================== 42a: the candidate
def drop_peer(overlay, addr):
    out = copy.deepcopy(overlay)
    table = out.get("BGP_NEIGHBOR")
    if isinstance(table, dict):
        for key in [k for k in table if str(k).rsplit("|", 1)[-1] == addr]:
            del table[key]
        if not table:
            del out["BGP_NEIGHBOR"]
    return out


def candidate_problems(cand, overlay, addr):
    if not isinstance(overlay, dict):
        return ["no overlay to compare with"]
    p = []
    keys = (overlay.get("BGP_NEIGHBOR") or {}) if isinstance(overlay.get("BGP_NEIGHBOR"), dict) else {}
    if not any(str(k).rsplit("|", 1)[-1] == addr for k in keys):
        p.append("the overlay has no BGP_NEIGHBOR key for r1, so leaving it out has no effect")
    if cand != drop_peer(overlay, addr):
        p.append("the candidate is not the overlay without r1's key")
    return p


CAND_DOC = json.loads((ROOT / CAND).read_text(encoding="utf-8"))
GEN = S.gen_node_config(_nodes(TOPO)[NODE], TOPO, {"hwsku": LAB_FREE_HWSKU,
                        "port_order": S._SONIC_PORT_MAPS[LAB_FREE_HWSKU]})["config_db.json"]
check("42a lab-free: the candidate is s1's generated overlay (%s port order) without r1's BGP_NEIGHBOR key, "
      "and the overlay carries that key" % LAB_FREE_HWSKU,
      not candidate_problems(CAND_DOC, GEN, ADDR), candidate_problems(CAND_DOC, GEN, ADDR))


# ======================================================================== 44: the phrases
_PHRASES = ("frr\\s*(?:↔|<->|<=>|-to-)\\s*sonic", "cross[- ]?nos", "equi" + "valen")
PHRASE = re.compile("|".join(_PHRASES), re.I)
SECTION_14_1 = (
    # source (9)
    "src/cassian_runtime_vm.py", "src/cassian_runtime_container.py", "src/cassian_nos_sonic.py",
    "src/cassian_candidate.py", "src/cassian_engine.py", "src/cassian_nos_types.py", "src/cassian_two_run.py",
    "src/cassian_state.py", "src/cassian_cli.py",
    # existing verification scripts (15)
    "tests/wf_12_13_replay_proof.py", "tests/wf_added_steps_if_key_proof.py", "tests/wf_additions_only_proof.py",
    "tests/exec_rule_parity_proof.py", "tests/vm_runtime_validate_rejection_proof.py",
    "tests/sonic_provision_supply_proof.py", "tests/cli_surface_preservation_proof.py",
    "tests/sonic_leaf_import_proof.py", "tests/nos_leaf_import_proof.py", "tests/bgp_as_path_preservation_proof.py",
    "tests/bgp_community_preservation_proof.py", "tests/importer/preservation_proof.py",
    "tests/tag_preservation_proof.py", "tests/udi_preservation_proof.py", "tests/audit_nonscoped_preservation_proof.py",
    # Step G candidates (8)
    "tests/sonic_within_boot_reprovision_proof.py", "tests/sonic_preconfigured_proof.py",
    "tests/sonic_routing_mode_precondition_proof.py", "tests/substrate_target_preservation_proof.py",
    "tests/nos_census_instrument.py", "tests/two_run_real_run_positive_proof.py", "tests/preservation_manifest.py",
    "tests/nos_deny_by_default_proof.py",
    # docs (4) and CI (1)
    "docs/cheatsheet.md", "docs/cli-reference-v1.md", "docs/vm-runtime-capabilities.md",
    "contrib/state-profiles/README.md", ".github/workflows/cassian.yml",
)
SECTION_14_2 = ("tests/vm_guest_copy_proof.py", "tests/sonic_candidate_contract_proof.py",
                "tests/sonic_candidate_apply_live_proof.py", "tests/sonic_state_capture_proof.py",
                "tests/sonic_two_run_live_proof.py")
SECTION_14_2_DIR = "tests/fixtures/sonic-4_5f"
# The lines that carried a barred phrase at the base 4dc2129 (measured equal at be139c9, package
# 20261207-160213-1e0542): sha256 of the full line, indentation kept, newline dropped. None of them
# is §4.5-f text and none presents C2.
EXEMPT = {
    ".github/workflows/cassian.yml": (
        "2f7058eeb581c11362390eefb6c2fe3eb715b38d16f2edd4b68a231b49fabf6f",  # Phase 2 4.4's two-run step, its name
        "592bbe87700536f60ad6e96394c13fdaf0157631b2783b6c9cdd21870f6e12b0",  # §4.5-d row-15 step, its comment
        "c905055389bb59825d48d1fd6c5e2c8fd150b39516c61ad0c6b08b2c630e4e91",  # §4.5-d row-15 step, its name
    ),
    "docs/cheatsheet.md": (
        "f6019b40bc79aa4e1330d7c82febf03a17aaba423a00ebf2ad848dc7f4961421",  # replay --verify-results, line 1
        "074d41b2d4908547e43712b76a07916c58bdd8a56fe88d92091783ff928685bf",  # replay --verify-results, line 2
    ),
    "src/cassian_cli.py": (
        "4c606c3b66105a405510bd132366d870b6810d4cc7d2ecf620377cfd674739ed",  # --verify-results help (CLI pin)
    ),
    "src/cassian_engine.py": (
        "64d42ee599376a7c82aab949046ff95a81cdb8eb447ba5a578b979e432fb4f14",  # gate-style run comment
        "d40e94ace8a855df52c0671c519e7d47f5dbed0ba556b4764f856132c35f7dda",  # gate-style run comment
        "9461cdce252b86f22a46b354e530c67d8ca63d6164327208f90dc3decae03e44",  # peer-IP resolution comment
    ),
    "src/cassian_nos_sonic.py": (
        "0d6d54496f54062e221d118443396f17ea52b0b64564970850c719c60014dcec",  # peer-IP derivation docstring
    ),
    "src/cassian_nos_types.py": (
        "59fb1c496326528bd282f9f5b09f9bcde6606b23434f7ba8783b1f8ba7bf4d80",  # REQ-45C-8 comment
    ),
    "tests/cli_surface_preservation_proof.py": (
        "7497cfd2e96241882ac74592a45793e147ad79e55d5ba57198f5900f1fe41319",  # the pinned help text
    ),
}


def _digest(line):
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def phrase_hits(text):
    return [(i, line) for i, line in enumerate(text.split("\n"), 1) if PHRASE.search(line)]


def excess_hits(rel, text, exempt):
    """The hits in `text` beyond the file's exempt lines (a multiset: one exemption covers one line)."""
    left = collections.Counter(exempt.get(rel, ()))
    out = []
    for i, line in phrase_hits(text):
        d = _digest(line)
        if left[d] > 0:
            left[d] -= 1
        else:
            out.append("%s:%d: %s" % (rel, i, line.strip()[:100]))
    return out


SEARCHED = list(SECTION_14_1) + list(SECTION_14_2) + sorted(
    str(p.relative_to(ROOT)) for p in (ROOT / SECTION_14_2_DIR).rglob("*") if p.is_file())
TEXTS = {}
missing = []
for rel in SEARCHED:
    f = ROOT / rel
    if f.is_file():
        TEXTS[rel] = f.read_text(encoding="utf-8", errors="replace")
    else:
        missing.append(rel)
check("44 every file of §14.1 and §14.2 is present and searched (%d files)" % len(SEARCHED), not missing, missing)
_excess = [h for rel in sorted(TEXTS) for h in excess_hits(rel, TEXTS[rel], EXEMPT)]
check("44 phrases (§15.2 row 44): no line of those files carries a barred phrase beyond the lines exempt at 4dc2129",
      not _excess, _excess)
_raw = sum(len(phrase_hits(t)) for t in TEXTS.values())
check("44 the search was reached: %d line(s) carrying a phrase found, %d exempt"
      % (_raw, sum(len(v) for v in EXEMPT.values())), _raw > 0)


# ======================================================================== bundles
def load_bundle(root):
    d = {"root": str(root)}
    for run in ("baseline", "change"):
        rp = Path(root) / run / "results.json"
        d[run] = json.loads(rp.read_text(encoding="utf-8")) if rp.is_file() else None
        ov = Path(root) / run / "nodes" / NODE / "config_db.json"
        d[run + "_overlay"] = json.loads(ov.read_text(encoding="utf-8")) if ov.is_file() else None
        ad = Path(root) / run / "artifacts" / "apply"
        d[run + "_apply"] = ({p.name: json.loads(p.read_text(encoding="utf-8")) for p in sorted(ad.glob("*.apply.json"))}
                             if ad.is_dir() else {})
    return d


def scenario_and_step(results):
    sc = [s for s in ((results or {}).get("scenarios") or []) if isinstance(s, dict) and s.get("id") == SCENARIO]
    if len(sc) != 1:
        return None, None
    steps = sc[0].get("steps") or []
    return sc[0], (steps[0] if len(steps) == 1 and isinstance(steps[0], dict) else None)


def apply_problems(b):
    ca = (b["change"] or {}).get("candidate_apply") or {}
    p = []
    if not (ca.get("enabled") is True and ca.get("verdict") == "pass" and ca.get("plan") == [NODE]
            and not ca.get("failed_nodes") and not ca.get("failed")):
        p.append("candidate_apply %r" % {k: ca.get(k) for k in ("enabled", "verdict", "plan", "failed_nodes")})
    if Path(str(ca.get("input_dir") or "")).parts[-4:] != tuple(CAND_DIR.split("/")):
        p.append("input_dir %r is not %s" % (ca.get("input_dir"), CAND_DIR))
    rec = b["change_apply"].get(NODE + ".apply.json") or {}
    if not ((rec.get("result") or {}).get("applied_ok") is True and rec.get("method") == "sonic_config_reload"):
        p.append("apply record %r" % {k: rec.get(k) for k in ("method", "result")})
    return p


def one_apply_problems(b):
    p = []
    if sorted(b["change_apply"]) != [NODE + ".apply.json"]:
        p.append("change run apply records %s" % sorted(b["change_apply"]))
    if b["baseline_apply"] or ((b["baseline"] or {}).get("candidate_apply") or {}).get("enabled"):
        p.append("the baseline run applied a candidate")
    return p


def _obs(step):
    return (((step.get("meta") or {}).get("evidence") or {}).get("observed_state") or {})


def prediction_problems(b, addr):
    bs, bst = scenario_and_step(b["baseline"])
    cs, cst = scenario_and_step(b["change"])
    if None in (bs, bst, cs, cst):
        return ["%s with one step is not in both runs" % SCENARIO]
    p = []
    # A wait_for step record carries every key, null where there is no value (cassian_engine.py, scen_step),
    # so an error is a non-empty value, not a key; the exception path also leaves wait_type null.
    for run, st in (("baseline", bst), ("change", cst)):
        meta = st.get("meta") or {}
        if not (st.get("type") == "wait_for" and st.get("wait_type") == "bgp_session_up" and st.get("expected") == "pass"
                and not st.get("error") and meta.get("from") == NODE and meta.get("dst") == addr
                and st.get("timeout_s") == BOUND_S):
            p.append("%s step is not the judged wait_for from s1 to %s: %r"
                     % (run, addr, {k: st.get(k) for k in ("type", "wait_type", "expected", "error", "timeout_s")}))
    if not (bs.get("verdict") == "pass" and bst.get("verdict") == "pass" and bst.get("observed") == "pass"
            and bst.get("succeeded") is True and str(_obs(bst).get("state") or "").lower() == "established"):
        p.append("baseline: scenario %r, step %r, observed %r, state %r" % (
            bs.get("verdict"), bst.get("verdict"), bst.get("observed"), _obs(bst).get("state")))
    if not (cs.get("verdict") == "fail" and cst.get("verdict") == "fail" and cst.get("observed") == "fail"
            and cst.get("succeeded") is False and int(cst.get("duration_ms") or 0) >= BOUND_S * 1000
            and _obs(cst).get("peer_present") is False and _obs(cst).get("state") == "NotConfigured"):
        p.append("change: scenario %r, step %r, observed %r, %sms, peer_present %r, state %r" % (
            cs.get("verdict"), cst.get("verdict"), cst.get("observed"), cst.get("duration_ms"),
            _obs(cst).get("peer_present"), _obs(cst).get("state")))
    if (b["baseline"] or {}).get("result") != "pass" or (b["change"] or {}).get("result") != "fail":
        p.append("overall %r then %r" % ((b["baseline"] or {}).get("result"), (b["change"] or {}).get("result")))
    return p


EXPECTED_DIFFS = {"tests": [], "scenarios": [{"id": SCENARIO, "changes": {
    "verdict": {"baseline": "pass", "change": "fail"},
    "steps": [{"step": 1, "changes": {"verdict": {"baseline": "pass", "change": "fail"}}}]}}]}


def diff_problems(b):
    bd = (b["change"] or {}).get("baseline_diff")
    if not isinstance(bd, dict):
        return ["the change run's results.json has no baseline_diff"]
    p = []
    if bd.get("comparability") != {"ok": True, "errors": []}:
        p.append("comparability %r" % bd.get("comparability"))
    tr = bd.get("two_run") or {}
    hb, hc = (tr.get("baseline") or {}).get("topo_hash"), (tr.get("change") or {}).get("topo_hash")
    if not (tr.get("base_lab") == BASE_LAB and (tr.get("baseline") or {}).get("overall") == "pass"
            and (tr.get("change") or {}).get("overall") == "fail" and hb and hb == hc):
        p.append("two_run %r" % tr)
    if bd.get("authority") != "supporting_evidence":
        p.append("authority %r" % bd.get("authority"))
    if bd.get("diffs") != EXPECTED_DIFFS:
        p.append("diffs %r" % bd.get("diffs"))
    tc = (b["change"] or {}).get("tamper_check")
    if not (isinstance(tc, dict) and tc.get("digest")):
        p.append("no tamper_check over the change record")
    return p


def canonical(obj):
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8")


def identity_ok(b1, b2):
    d1, d2 = (b1["change"] or {}).get("baseline_diff"), (b2["change"] or {}).get("baseline_diff")
    return isinstance(d1, dict) and isinstance(d2, dict) and canonical(d1) == canonical(d2)


if BUNDLES is not None:
    LOADED = []
    for n, root in enumerate(BUNDLES, 1):
        b = load_bundle(root)
        check("bundle %d (%s): baseline and change results.json present" % (n, root),
              b["baseline"] is not None and b["change"] is not None)
        if b["baseline"] is None or b["change"] is None:
            continue
        LOADED.append(b)
        for run in ("baseline", "change"):
            _cp = candidate_problems(CAND_DOC, b[run + "_overlay"], ADDR)
            check("42a bundle %d: the candidate is the overlay the %s run provisioned without r1's key, "
                  "and that overlay carries the key" % (n, run), not _cp, _cp)
        check("42b bundle %d apply-enabled-and-passed: candidate_apply enabled and passed for [s1] from %s; "
              "the record applied by config reload" % (n, CAND_DIR), not apply_problems(b), apply_problems(b))
        check("32 bundle %d one apply per boot: one apply record in the change run, none in the baseline run" % n,
              not one_apply_problems(b), one_apply_problems(b))
        check("42c bundle %d prediction: the session check passes in the baseline run and fails in the change run, "
              "run to its bound, r1's neighbour not configured on s1" % n,
              not prediction_problems(b, ADDR), prediction_problems(b, ADDR))
        check("42d bundle %d comparability: baseline_diff ok, evidence-only, exactly the prediction" % n,
              not diff_problems(b), diff_problems(b))
    if len(LOADED) == 2:
        check("42e baseline-diff-identical: the two change runs' baseline_diff are byte-identical (canonical form)",
              identity_ok(LOADED[0], LOADED[1]))


# ======================================================================== NV
print("== non-vacuity")
_t = copy.deepcopy(TOPO)
_t.setdefault("tests", []).append({"name": "nv_neg", "kind": "invariant", "type": "bgp_session_up",
                                   "node": NODE, "neighbor": ADDR, "expect": "fail"})
check("NV 41 a declared test that expects a failure turns fixture-shape red", bool(fixture_problems(_t)))
_t = copy.deepcopy(TOPO)
del _t["scenarios"][0]["steps"][0]["wait_for"]["interval_s"]
check("NV 41 a step without interval_s turns fixture-shape red, and the product's validator refuses it",
      bool(fixture_problems(_t)) and product_refusal(_t, CAND_DIR)[0] is None)
_t = copy.deepcopy(TOPO)
_t["scenarios"][0]["steps"][0]["wait_for"]["timeout"] = 24
check("NV 41 another bound turns fixture-shape red", bool(fixture_problems(_t)))
check("NV 42a a candidate that keeps r1's key (a candidate with no effect) is refused",
      bool(candidate_problems(GEN, GEN, ADDR)))
check("NV 42a an overlay without r1's key (an omission with no effect) is refused",
      bool(candidate_problems(CAND_DOC, CAND_DOC, ADDR)))
check("NV 44 each barred phrase and its ASCII spellings match; a plain peer phrase does not",
      all(PHRASE.search(s) for s in ("FRR\u2194SONiC", "frr <" + "-> sonic", "FRR-" + "to-SONiC", "cross" + "-NOS",
                                      "Cross" + " NOS", "behavioural equi" + "valence"))
      and not PHRASE.search("an FRR peer to the SONiC node"))
_rel = ".github/workflows/cassian.yml"
check("NV 44 an added line carrying a barred phrase in a searched file turns the phrase leg red",
      bool(excess_hits(_rel, TEXTS.get(_rel, "") + "\n      - name: C2 shows cross" + "-NOS parity\n", EXEMPT)))
check("NV 44 without the exemptions the base lines turn the phrase leg red",
      any(excess_hits(rel, TEXTS[rel], {}) for rel in TEXTS))
if BUNDLES is not None and LOADED:
    b = LOADED[0]
    m = copy.deepcopy(b)
    m["change"]["candidate_apply"]["verdict"] = "fail"
    check("NV 42b a failed apply turns apply-enabled-and-passed red", bool(apply_problems(m)))
    m = copy.deepcopy(b)
    m["change_apply"]["s1-second.apply.json"] = dict(m["change_apply"].get(NODE + ".apply.json") or {})
    check("NV 32 a second apply record turns one-apply-per-boot red", bool(one_apply_problems(m)))
    m = copy.deepcopy(b)
    _bs, _bst = scenario_and_step(m["baseline"])
    _cs, _cst = scenario_and_step(m["change"])
    if _cs is not None and _bs is not None:
        _cs.clear()
        _cs.update(copy.deepcopy(_bs))
    check("NV 42c a change run whose session check passes (a candidate with no effect) turns the prediction red",
          bool(prediction_problems(m, ADDR)))
    m = copy.deepcopy(b)
    _cs, _cst = scenario_and_step(m["change"])
    if _cst is not None:
        _cst.update({"error": "wait_for bgp_session_up: collection failed on 's1': nv", "wait_type": None,
                     "observed": None, "succeeded": None})
    check("NV 42c a change run whose step raised turns the prediction red, though its baseline_diff reads the same",
          bool(prediction_problems(m, ADDR)) and diff_problems(m) == diff_problems(b))
    m = copy.deepcopy(b)
    m["change"]["baseline_diff"]["comparability"] = {"ok": False, "errors": ["nv"]}
    check("NV 42d a comparability error turns comparability red", bool(diff_problems(m)))
    m = copy.deepcopy(b)
    m["change"]["baseline_diff"]["diffs"]["scenarios"] = []
    check("NV 42d an empty diff (no behavioural change) turns comparability red", bool(diff_problems(m)))
    m = copy.deepcopy(b)
    m["change"]["baseline_diff"]["two_run"]["base_lab"] = "nv"
    check("NV 42e a perturbed baseline_diff turns baseline-diff-identical red", not identity_ok(b, m))

print("=" * 60)
print("P-5 (%s): %d passed, %d failed" % ("lab-free" if BUNDLES is None else "bundles", PASSES, len(FAILS)))
print("RESULT:", "PASS" if not FAILS else "FAIL")
sys.exit(0 if not FAILS else 1)
