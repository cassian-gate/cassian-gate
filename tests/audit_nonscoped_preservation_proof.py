#!/usr/bin/env python3
"""PO-7 (REQ-413-P) — non-scoped module preservation, lab-free.
Per-module SHA-256 byte-identity vs the v9 baseline for EVERY non-scoped src/ module.
Scoped set {cassian_engine.py, cassian_model.py} is excluded (free to modify per LD-5);
every other module must be byte-identical to v9."""
import sys, os, hashlib
from preservation_manifest import MODULE_ROSTER
# REQ-45b-14: baseline keys carry the src/ prefix (manifest convention), so
# paths join from the repo root, not from src/.
ROOTDIR = os.path.join(os.path.dirname(__file__), "..")

SCOPED = {"src/cassian_engine.py", "src/cassian_model.py"}
# v9 baselines (computed from the declared v9 consolidated snapshot).
V9 = {
    "src/cassian_ai.py":                "6900c52ea52f2a4a588b99478f10e967603b7a1a5f87b3b257878d4fde569361",
    "src/cassian_artifacts.py":         "ae8a54302e4fa8fe2f89e3af0e1e16dcda0ff2ae7bc4a805b671f69029fbb04c",
    "src/cassian_candidate.py":         "16d45dd7b77b6d38bb54477ecab05a6ad34c27b17040b73ed044ea551ace8176",  # re-baselined from 217d8f08 (phase2 §4.5-f WI-2 packet 1, the candidate contract, parser and validate (REQ-45F-8 to -16, -58), touched module src/cassian_candidate.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 7775a062 (undef remediation: _cand_misuse helper, vty import, cmd_test rebinds + scenarios reads, resolve_topology names); orig 93db9b61
    "src/cassian_cli.py":               "8444617d3a3590b7ca10ab8e917fc5841a45ae7b9b722cbbdc9c984a18c6f0bc",  # re-baselined from 91002bfd (phase2 §4.5-f WI-7, docs and operator text: the --candidate-config help string names sonic/<node>.json (REQ-45F-49), touched module src/cassian_cli.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 9234f3fd (Stage-1 gap item (d)(2) WI-2: build_parser() factored out of main() and the checks command registered (REQ-S1D2-1, -19, -30; S1D2-S19-R2), touched module src/cassian_cli.py; named check DC v2.1 §14 item 8: No silent mutation introduced)
    "src/cassian_common.py":            "0f5a326f3407811ba9afa8c449a15a9526e101a0ba258998b29bd633e48223bb",  # re-baselined from a0469a2a (phase2 §4.5-b WI-C1/C2 NOS-neutral re-homes + A-S6 provenance comment); orig a0469a2a
    "src/cassian_nos_frr.py": "8ee6419b7c0b676a2e76c72d0fe0544e570bbf4bf348967758398a7d683e972b",  # re-baselined from df7f054f (phase2 §4.5-e addendum 01 packet 11, rule B27 (REQ-45E-82, -84 to -86; 45E-S21-R6, 45E-S23-R3), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from a3b5c6d9 (Stage-1 gap item (d)(2) WI-15 script 1a-ii: empty output from a JSON reader is no answer (S1D2-S10-R6; S1D2-S11-R3, -R4; S1D2-S10-R1), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from d037bc2f (Stage-1 gap item (d)(2) WI-15 script 1a: the JSON readers report output that is not JSON with probe_ok False, and FRR route_prefix takes probe_ok from the ip exit (S1D2-S9-R1, -R2; S1D2-S10-R1, -R3), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 8e303f0a (phase2 §4.5-d S30-R5 readiness packet (founder rulings S31-R10 to S31-R19 of 2026-10-16), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from b9b5bb53 (phase2 §4.5-d BL-P2-4.5c-229 fix (founder rulings S31-R3 of 2026-10-15, S31-R6 and S31-R7 of 2026-10-16), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 8ecb147b (phase2 §4.5-d H1-b3 script 1b (founder rulings A of 2026-09-25, D-1 and D-4 of 2026-09-30, Q-A, Q-B and Q13 a of 2026-10-01, and Q20-1 A and Q20-2 A of 2026-10-02), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 0b48fba1 (phase2 §4.5-d REQ-45D-33 early re-baseline at c619814 (founder ruling 2026-09-24), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 898eb296 (§4.5-c WI-7: supplementary EVPN text collect leg, REQ-45C-14); §4.5-b new module (WI-B NOS provider structure); enforced (REQ-45b-13; LD-9)
    "src/cassian_nos_types.py": "e008ecdecfbeda54615585a11f831e50362dc64ff5acff11f32e731934ec14bf",  # re-baselined from a90f7510 (phase2 §4.5-f WI-3, the SONiC state profiles, the merge site, the argv rule and StateProfile (REQ-45F-35 to -37, -40), touched module src/cassian_nos_types.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 49246567 (phase2 §4.5-f WI-2 packet 1, the candidate contract, parser and validate (REQ-45F-8 to -16, -58), touched module src/cassian_nos_types.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 470ea87f (phase2 §4.5-d REQ-45D-33 early re-baseline at c619814 (founder ruling 2026-09-24), touched module src/cassian_nos_types.py; named check DC v2.1 §14 item 8: No silent mutation introduced); §4.5-b new module (WI-B NOS provider structure); enforced (REQ-45b-13; LD-9)
    "src/cassian_runtime_container.py": "971e36d6f8345b5e433fbdb05b20e217880f23b379b902704318c94cc6ea71f7",  # re-baselined from 2603f8fd (phase2 §4.5-f WI-1, the bytes path (REQ-45F-1 to -7), touched module src/cassian_runtime_container.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from c6d36548 (phase2 §4.5-d VM-3 ping-through packet, REQ-45D-26 (founder rulings S34-R1 to S34-R4 of 2026-10-19), touched module src/cassian_runtime_container.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 1863184e (phase2 §4.5-d BL-P2-4.5c-233 fix (founder rulings S33-R1 to S33-R5 of 2026-10-19), touched module src/cassian_runtime_container.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from b3e45fa2 (phase2 §4.5-b WI-C1 _normalize_prefix shim + WI-F ensure_ip_tools removal); orig b2a493f9
    "src/cassian_runtime_vm.py": "00d8fdc85499cd0e9a90aa58e1b4e72072547c0f00914a22244c22b93bb92be6",  # re-baselined from a4c48685 (phase2 §4.5-f WI-1, the bytes path (REQ-45F-1 to -7), touched module src/cassian_runtime_vm.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 3832ad07 (phase2 §4.5-d BL-P2-4.5c-32 rc=5 fix under founder rulings R1 and D-i (2026-09-24), touched module src/cassian_runtime_vm.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 865545e4 (phase2 §4.5-b WI-D2 node_runtime_map model-homing); orig 865545e4
    "src/cassian_state.py":             "03cf85d424144f677c2b44eaf14768f50c40df06e4dc9b043ced5048618e19c9",  # re-baselined from 771d8c06 (phase2 §4.5-f WI-3, the SONiC state profiles, the merge site, the argv rule and StateProfile (REQ-45F-35 to -37, -40), touched module src/cassian_state.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from aec4d412 (phase2 §4.5-d REQ-45D-33 early re-baseline at c619814 (founder ruling 2026-09-24), touched module src/cassian_state.py; named check DC v2.1 §14 item 8: No silent mutation introduced)
    "src/cassian_tests.py":             "92930995399c33243e6b6bd1ab626575df7b04bf1ca3da046b3cd3fe2fff87dd",  # re-baselined from eebf128b (phase2 §4.5-e addendum 01 packet 12, rule B28 (REQ-45E-83; 45E-S21-R6, 45E-S23-R3 and -R5), touched module src/cassian_tests.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from d977b4b1 (phase2 §4.5-d BL-P2-4.5c-216 fix (founder rulings S30-R13, S30-R18 and S30-R20 of 2026-10-14), touched module src/cassian_tests.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from b8dc8534 (phase2 §4.5-c Unit B: wait_for_bgp gate predicate + LD-45C-R10 header import; LD-45C-R9/R10/R11); prior dd56046b; orig ba0a1f36
    "src/cassian_two_run.py":           "564ebdfdb1a3e8c33ad4b17623adbcc354c089367829c5327c34e866a749a3b6",  # re-baselined from 4cc0bebc (phase2 §4.4b WI-1, the logical-topology relation and its two constants (REQ-44B-1 to -7), touched module src/cassian_two_run.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from a6432665 (phase2 §4.5-f WI-2 packet 1, the candidate contract, parser and validate (REQ-45F-8 to -16, -58), touched module src/cassian_two_run.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from cfafdfa6 (phase2 4.4 F-1 canonical serializer); orig 694f4e0d
    "src/cassian.py":                   "2da8db410415bb4e77fc6da1e944ff0919a5b6c03e1e630d42a99e5e10cbc664",  # re-baselined from 588fbed5 (phase2 §4.5-b WI-F dead-code sweep (ensure_ip_tools import) + guardrail comment correction); orig cbc931d2
}

fails = []
def ck(c, msg):
    print(("PASS  " if c else "FAIL  ") + msg)
    if not c: fails.append(msg)

ck(not (SCOPED & set(V9)), "scoped modules excluded from preservation set (engine/model free)")
# REQ-43-5: subset consistency -- the curated subset may not reference a non-rostered module.
# REQ-45b-14: keys are src/<n>.py (the manifest convention); the "src/"+k
# adapter shim is removed -- no bare-name key survives.
ck(set(V9) <= MODULE_ROSTER,
   "curated subset registered in module roster (no non-rostered key)")
for mod, baseline in V9.items():
    p = os.path.join(ROOTDIR, mod)
    if not os.path.isfile(p):
        ck(False, f"{mod} present"); continue
    sha = hashlib.sha256(open(p, "rb").read()).hexdigest()
    ck(sha == baseline, f"{mod} byte-identical to v9  [{sha[:12]}...]")

print("=" * 60)
print("RESULT:", "PASS" if not fails else "FAIL", "-- PO-7 non-scoped preservation")
sys.exit(1 if fails else 0)
