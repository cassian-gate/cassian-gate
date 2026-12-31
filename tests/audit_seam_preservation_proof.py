#!/usr/bin/env python3
"""PO-6 (REQ-413-P / REQ-413-13BC) — §13(b)(c) render-seam preservation, lab-free.
Source-segment SHA-256 (§4.12 B-6 method) on the seam functions extracted by AST from
the LIVE cassian_tests.py, plus whole-module SHA. The §4.13 audit additions land entirely
in the engine; the seam must be byte-identical to v9."""
import sys, os, ast, hashlib
SRC = os.path.join(os.path.dirname(__file__), "..", "src", "cassian_tests.py")

# v9 baselines (computed from the declared v9 consolidated snapshot).
WHOLE_MODULE_V9 = "d220c90c5a1c24b9453993ebaf61ce056a476e6283753b6bc586286ee37b4f0c"  # re-baselined from 1f37c25a (phase2 pre-main repairs WI-10, a packet capture is refused unless its target is a host given by node and iface, and a second start before a stop is refused, both with code 2 (REQ-PMR-19, -22; B36, B37; U-8, U-9), touched module src/cassian_tests.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from b48cf52f (phase2 pre-main repairs WI-9, the four refusals of a scenario id that the topology does not have are raised with code 2, their texts unchanged (PMR-S1-R2, PMR-S6-R1), touched module src/cassian_tests.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from ad898ee2 (phase2 pre-main repairs WI-1, a prefix is admitted only in its canonical form, by one rule in the model (REQ-PMR-1 to -5; rows BL-P2-4.5c-249, -352), touched module src/cassian_tests.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 162477ac (phase2 §4.5-g WI-14, validate_scenarios refuses prefix_blackhole and a packet capture on a vm-runtime node (REQ-45G-51, -52; T-15, T-16; 45G-S13-R2, -R3), touched module src/cassian_tests.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 92930995 (phase2 §4.5-g WI-3, T-9: the two failed lists of results.summary.txt name every entry, with no cap and no over-cap line (REQ-45G-24; G-LD-6), touched module src/cassian_tests.py; named check DC v2.1 §14 item 8: No silent mutation introduced), taken with the _format_test_summary segment pin re-baselined in the same packet (founder ruling 45G-S2-R1) and the write_test_summary_artifact segment pin PASSING; re-baselined from eebf128b (phase2 §4.5-e addendum 01 packet 12, rule B28 (REQ-45E-83; 45E-S21-R6, 45E-S23-R3 and -R5), touched module src/cassian_tests.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from d977b4b1 (phase2 §4.5-d BL-P2-4.5c-216 fix (founder rulings S30-R13, S30-R18 and S30-R20 of 2026-10-14), touched module src/cassian_tests.py; named check DC v2.1 §14 item 8: No silent mutation introduced), taken with both seam segment pins PASSING (re-measured in the packet's sandbox run); re-baselined from b8dc8534 (phase2 §4.5-c Unit B: wait_for_bgp gate predicate + LD-45C-R10 header import; LD-45C-R9/R10/R11; LD-45C-R2 D-5, founder ruling D-6, taken only with both seam segment pins PASSING -- re-measured PASSING at apply time 2026-08-31); prior 49f484b0; prior dd56046b; orig ba0a1f36
SEAM_SEGMENT_V9 = {
    "_format_test_summary":        "f91ddf88bdd57ddf9aee8cf6c76c86a888272bfa8b9d241227e4166e831112f6",  # re-baselined from 2119d19a (phase2 §4.5-g WI-3, T-9: the two failed lists of results.summary.txt name every entry, with no cap and no over-cap line (REQ-45G-24; G-LD-6); founder ruling 45G-S2-R1, touched function _format_test_summary of src/cassian_tests.py; named check DC v2.1 §14 item 8: No silent mutation introduced)
    "write_test_summary_artifact": "ff523b7eb74ebdff684ac8cb179842cd71c099e73913398ed280507343263420",
}

fails = []
def ck(c, msg):
    print(("PASS  " if c else "FAIL  ") + msg)
    if not c: fails.append(msg)

src = open(SRC, encoding="utf-8").read()
whole = hashlib.sha256(src.encode("utf-8")).hexdigest()
ck(whole == WHOLE_MODULE_V9, f"whole-module cassian_tests.py == v9 (49f484b0...)  [{whole[:12]}...]")

tree = ast.parse(src)
lines = src.splitlines(keepends=True)
for fn, baseline in SEAM_SEGMENT_V9.items():
    node = next((n for n in ast.walk(tree)
                 if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == fn), None)
    if node is None:
        ck(False, f"seam function {fn} present"); continue
    seg = "".join(lines[node.lineno - 1:node.end_lineno])
    seg_sha = hashlib.sha256(seg.encode("utf-8")).hexdigest()
    ck(seg_sha == baseline, f"seam segment {fn} byte-unchanged vs v9  (lines {node.lineno}-{node.end_lineno})")

print("=" * 60)
print("RESULT:", "PASS" if not fails else "FAIL", "-- PO-6 §13(b)(c) seam preservation")
sys.exit(1 if fails else 0)
