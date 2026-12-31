#!/usr/bin/env python3
"""summary_failed_list_proof.py -- Phase 2 §4.5-g WI-3, PO-5 (REQ-45G-24; RS-24; T-9; G-LD-6; G-LD-11).

DOCTRINE SURFACE THIS SCRIPT OWNS: Design Contract v2.1 §13, "Failed-invariant rendering in results.summary.txt",
as to the completeness of the summary's two failed lists, `failed_tests:` and `failed_scenarios:` (Doctrine §1.11,
silence is not a pass; §1.13). G-LD-6, ruled: no cap on the two failed lists; both lists name every entry, and
neither has an over-cap line. R-9: the cap on the terminal's passed and not-executed lists
(`src/cassian_tests.py`, `render_gate_result_block`, the block at L3766) is outside this reach and stays.

EXISTING OWNERS OF THE REST (no leg is proved twice):
  - tests/bl6_observed_state_absence_render_proof.py: the absence block's content.
  - tests/evpn_render_boundary_proof.py, tests/sonic_observed_state_render_proof.py: the present block's content,
    and the observed block's own five-entry cap on list values, which this item does not touch.
  - tests/probe_unusable_verdict_proof.py, tests/udi_render_boundary_proof.py: the exec block's content.

HOW. Lab-free. cassian_tests._format_test_summary renders synthetic results documents. One case per rendered list
(a new failed list adds a case). The fixtures hold every branch a failed test renders by: an invariant with a dict
observed_state (the present block), an invariant with none (the absence block), an exec record, and a ping record.

LEGS
  FL-TESTS   Eleven failed tests: the `failed_tests:` block names each of them exactly once, in name order; every
             failed invariant, the eleventh included, is followed by its `observed:` block, and the exec record
             by its `exec:` block; the block has no ` - (+N more)` line.
  FL-SCEN    Eleven failed scenarios: the `failed_scenarios:` block names each of them exactly once, in id order,
             and has no ` - (+N more)` line.
  FL-BELOW   Ten failed tests and ten failed scenarios: the rendered summary is byte-identical to the one the
             renderer wrote before the cap was removed (its sha256, measured at cassian-gate f9ccd80, whose
             src/cassian_tests.py is 92930995...87dd). The cap's removal changes nothing at or below ten.
  FL-3766    R-9: the terminal's passed and not-executed lists keep their cap. Asserted by content: the block at
             src/cassian_tests.py L3766 (f9ccd80) is present exactly once, byte for byte.
  FL-DET     Two renders of the eleven-entry document are byte-identical.

NON-VACUITY. Run under proof-mutate-v1 with the WI-3 mutation set (the cap restored at each of the two sites; the
block dropped past the tenth; the name order removed at each list; an over-cap line added to an uncapped list; the
L3766 cap edited; a below-cap byte changed). At the revision before WI-3 the script is RED (FL-TESTS, FL-SCEN).

COVERAGE LIMITS (PBE-P2-8). The documents are synthetic, in results.json's shape; that the engine writes that shape
is other proofs'. The CI-header lists (`write_test_summary_artifact`) were never capped and are not read here.
This script reads no lab and writes nothing.

Run:  python3 tests/summary_failed_list_proof.py      Exit 0 = GREEN, 1 = RED.
"""

import hashlib
import os
import re
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
_SRC = os.path.join(_ROOT, "src")
sys.path.insert(0, _SRC)

import cassian_tests as ct  # noqa: E402

_FAILED = []
_COUNT = [0]

OVER_CAP = re.compile(r"^ - \(\+\d+ more\)$")

# FL-BELOW: sha256 of the below-cap render, measured with the shipped renderer at cassian-gate f9ccd80.
BELOW_CAP_SHA256 = "958923c343d17f64a81e7ed5100c183e6ac978511ce8b903b1371deb2aea0682"

# FL-3766: the terminal's passed and not-executed lists, src/cassian_tests.py L3765-L3783 at f9ccd80 (R-9).
L3766_BLOCK = (
    '        out.append("Tests:")\n'
    "        cap = 10\n"
    "        for t in executed[:cap]:\n"
    "            if not isinstance(t, dict):\n"
    "                continue\n"
    '            name = str(t.get("name") or "<unnamed>").strip() or "<unnamed>"\n'
    '            out.append(f" - PASS {name}")\n'
    "        if len(executed) > cap:\n"
    '            out.append(f" - (+{len(executed) - cap} more)")\n'
    '        not_exec = [t for t in tests if isinstance(t, dict) and str(t.get("verdict") or "").strip().lower() == "not_executed"]\n'
    "        if not_exec:\n"
    '            out.append("")\n'
    '            out.append("Not executed:")\n'
    "            for t in not_exec[:cap]:\n"
    '                name = str(t.get("name") or "<unnamed>").strip() or "<unnamed>"\n'
    '                reason = str((t.get("meta") or {}).get("not_executed_reason") or "unspecified")\n'
    '                out.append(f" - {name} (not_executed: {reason})")\n'
    "            if len(not_exec) > cap:\n"
    '                out.append(f" - (+{len(not_exec) - cap} more)")\n'
)


def check(name, ok, detail=""):
    _COUNT[0] += 1
    print(("PASS   " if ok else "FAIL   ") + name + ("" if ok or not detail else "  -- " + str(detail)))
    if not ok:
        _FAILED.append(name)
    return bool(ok)


# ------------------------------------------------------------------------------------------------ fixtures
def _present(name):
    return {"name": name, "kind": "invariant", "from": "r1", "to": "", "expected": "pass", "observed": "fail",
            "verdict": "fail", "error": "bgp_session_up mismatch (expected pass, observed fail)",
            "meta": {"type": "bgp_session_up", "peer": "r2"},
            "observed_state": {"type": "bgp_session_up", "peer": "r2", "state": "Active", "source_node": "r1"}}


def _absent(name):
    return {"name": name, "kind": "invariant", "from": "r1", "to": "", "expected": "pass", "observed": "fail",
            "verdict": "fail", "error": "route_present mismatch (expected pass, observed fail)",
            "meta": {"type": "route_present", "prefix": "198.51.100.0/24"}}


def _exec(name):
    return {"name": name, "kind": "exec", "from": "r1", "to": "", "expected": "pass", "observed": "fail",
            "verdict": "fail", "error": "exec assertion failed",
            "meta": {"exec": {"command": "vtysh -c 'show ip route json'", "assertion": {"rc": 0}}},
            "observed_state": {"type": "exec", "rc": 1, "source_node": "r1"}}


def _ping(name):
    return {"name": name, "kind": "ping", "from": "h1", "to": "h2", "expected": "pass", "observed": "fail",
            "verdict": "fail", "error": "ping failed"}


_MAKERS = (_present, _absent, _exec, _ping)


def failed_tests(n):
    """n failed tests, declared out of name order, every branch represented. Names t-01 .. t-<n>."""
    order = list(range(1, n + 1))
    order = order[1::2] + order[0::2]  # declared out of name order; the renderer sorts by name
    return [_MAKERS[(i + 1) % len(_MAKERS)]("t-%02d" % i) for i in order]  # t-11 is an invariant


def failed_scenarios(n):
    order = list(range(1, n + 1))
    order = order[::-1]  # declared in reverse; the renderer sorts by id
    return [{"id": "sc-%02d" % i, "verdict": "fail"} for i in order]


def doc(n_tests, n_scen):
    tests = failed_tests(n_tests)
    return {"lab": "summary-failed-list-proof", "result": "fail",
            "summary": {"total": len(tests), "passed": 0, "failed": len(tests)},
            "tests": tests, "scenarios": failed_scenarios(n_scen)}


def block(text, header):
    """The lines of a top-level block: its header line, then every line until the next top-level line."""
    lines = text.split("\n")
    if header not in lines:
        return None
    i = lines.index(header)
    out = []
    for ln in lines[i + 1:]:
        if not ln.startswith(" "):
            break
        out.append(ln)
    return out


def entries(blk):
    return [ln for ln in blk if ln.startswith(" - ")]


# ------------------------------------------------------------------------------------------------ FL-TESTS
ELEVEN = doc(11, 11)
TXT = ct._format_test_summary(ELEVEN)
FT = block(TXT, "failed_tests:")
want_names = ["t-%02d" % i for i in range(1, 12)]
check("FL-TESTS precondition: the document holds eleven failed tests, declared out of name order",
      [t["name"] for t in ELEVEN["tests"]] != want_names and sorted(t["name"] for t in ELEVEN["tests"]) == want_names
      and FT is not None, FT)
FT = FT or []
named = [ln.split(" ")[2] for ln in entries(FT) if not OVER_CAP.match(ln)]
check("FL-TESTS every failed test named exactly once, in name order (eleven of eleven)",
      named == want_names, named)
check("FL-TESTS no over-cap line in the failed_tests block",
      not any(OVER_CAP.match(ln) for ln in FT), [ln for ln in FT if OVER_CAP.match(ln)])
by_name = {t["name"]: t for t in ELEVEN["tests"]}
line_at = {ln.split(" ")[2]: i for i, ln in enumerate(FT) if ln.startswith(" - ") and not OVER_CAP.match(ln)}
missing_block = []
for nm in sorted(by_name):
    kind = by_name[nm]["kind"]
    if kind not in ("invariant", "exec"):
        continue
    want = "    observed:" if kind == "invariant" else "    exec:"
    i = line_at.get(nm)
    nxt = FT[i + 1] if i is not None and i + 1 < len(FT) else None
    if nxt != want:
        missing_block.append((nm, want.strip(), nxt))
inv_names = sorted(n for n, t in by_name.items() if t["kind"] == "invariant")
check("FL-TESTS every failed invariant has its observed: block and the exec record its exec: block, past the tenth too",
      not missing_block and (by_name.get("t-11") or {}).get("kind") == "invariant" and len(inv_names) >= 5,
      missing_block)

# ------------------------------------------------------------------------------------------------ FL-SCEN
FS = block(TXT, "failed_scenarios:")
want_sids = ["sc-%02d" % i for i in range(1, 12)]
check("FL-SCEN precondition: the document holds eleven failed scenarios, declared out of id order",
      [s["id"] for s in ELEVEN["scenarios"]] != want_sids and FS is not None, FS)
FS = FS or []
sids = [ln[3:] for ln in entries(FS) if not OVER_CAP.match(ln)]
check("FL-SCEN every failed scenario named exactly once, in id order (eleven of eleven)", sids == want_sids, sids)
check("FL-SCEN no over-cap line in the failed_scenarios block",
      not any(OVER_CAP.match(ln) for ln in FS), [ln for ln in FS if OVER_CAP.match(ln)])

# ------------------------------------------------------------------------------------------------ FL-BELOW
TEN = ct._format_test_summary(doc(10, 10))
ten_sha = hashlib.sha256(TEN.encode("utf-8")).hexdigest()
check("FL-BELOW ten failed tests and ten failed scenarios render byte-identically to the shipped renderer (f9ccd80)",
      ten_sha == BELOW_CAP_SHA256, ten_sha)
check("FL-BELOW precondition: the below-cap render names ten tests and ten scenarios",
      len(entries(block(TEN, "failed_tests:") or [])) == 10 and len(entries(block(TEN, "failed_scenarios:") or [])) == 10)

# ------------------------------------------------------------------------------------------------ FL-3766
with open(os.path.join(_SRC, "cassian_tests.py"), encoding="utf-8") as fh:
    SRC_TEXT = fh.read()
check("FL-3766 the terminal's passed and not-executed lists keep their cap: the L3766 block is present once, unedited",
      SRC_TEXT.count(L3766_BLOCK) == 1, SRC_TEXT.count(L3766_BLOCK))

# ------------------------------------------------------------------------------------------------ FL-DET
check("FL-DET two renders of the eleven-entry document are byte-identical", ct._format_test_summary(doc(11, 11)) == TXT)

print("=" * 72)
if _FAILED:
    print("RESULT: RED -- %d of %d checks failed: %s" % (len(_FAILED), _COUNT[0], "; ".join(_FAILED)))
    sys.exit(1)
print("RESULT: GREEN -- %d checks: PO-5, the two failed lists name every entry (G-LD-6)." % _COUNT[0])
sys.exit(0)
