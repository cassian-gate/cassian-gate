#!/usr/bin/env python3
"""preservation_proof.py -- §4.14 WI-4 (PO-6), lab-free, CI-safe (static-pinned).

Proves §4.14 preservation (REQ-414-PRES-1/-2/-3): every src/ module OUTSIDE the
scoped set is byte-identical to its pre-§4.14 baseline (the fork point,
`git merge-base HEAD develop/phase1b`), via reproducible per-module SHA-256, plus
a module-set-drift guard. The baseline below was generated at apply-time from the
live merge-base and is pinned static for the cassian-test-alone CI posture (no
runtime git; runs under a shallow checkout), matching the sibling preservation
proofs.

Scoped (modifiable by §4.14; excluded from byte-identity enforcement):
  src/cassian_cli.py    -- additive `cassian import` registration (WI-2)
Allowed new module (added by §4.14; absent at baseline):
  src/cassian_import.py -- the importer (WI-1)

Everything else in src/ -- including cassian_model.py (reuse-by-import only,
LD-4), the §13(b)(c) render seam + invariant-evaluation path (cassian_tests.py,
cassian_engine.py), the results.json writer (cassian_artifacts.py), and the
advisory adapt/adapters.v1 surface (cassian_engine.py) -- must be byte-identical.

Exit 0 on all-pass; loud exit 1 on any drift or module-set change. Run from the
repo root:
    python tests/importer/preservation_proof.py
"""
import hashlib
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(_HERE))
sys.path.insert(0, os.path.join(_ROOT, "tests"))  # locate preservation_manifest (script-dir is tests/importer/)

from preservation_manifest import MODULE_ROSTER

# === FORK_BASELINE BEGIN (generated at apply-time from the live merge-base) ===
BASELINE = {
    "src/__init__.py": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "src/cassian.py": "2da8db410415bb4e77fc6da1e944ff0919a5b6c03e1e630d42a99e5e10cbc664",  # re-baselined from 588fbed5 (phase2 §4.5-b WI-F dead-code sweep (ensure_ip_tools import) + guardrail comment correction); orig cbc931d2
    "src/cassian_ai.py": "6900c52ea52f2a4a588b99478f10e967603b7a1a5f87b3b257878d4fde569361",
    "src/cassian_artifacts.py": "ae8a54302e4fa8fe2f89e3af0e1e16dcda0ff2ae7bc4a805b671f69029fbb04c",
    "src/cassian_candidate.py": "16d45dd7b77b6d38bb54477ecab05a6ad34c27b17040b73ed044ea551ace8176",  # re-baselined from 217d8f08 (phase2 §4.5-f WI-2 packet 1, the candidate contract, parser and validate (REQ-45F-8 to -16, -58), touched module src/cassian_candidate.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 7775a062 (undef remediation: _cand_misuse helper, vty import, cmd_test rebinds + scenarios reads, resolve_topology names); orig 93db9b61
    "src/cassian_catalogue.py": "3f73665b8de7f86df466030b1213e297501d260b0f9c9432ff51c8ddaf7012f3",  # Stage-1 gap item (d)(2) new module (WI-1 capability catalogue); enforced (REQ-S1D2-35; LD-9)
    "src/cassian_common.py": "0f5a326f3407811ba9afa8c449a15a9526e101a0ba258998b29bd633e48223bb",  # re-baselined from a0469a2a (phase2 §4.5-b WI-C1/C2 NOS-neutral re-homes + A-S6 provenance comment); orig a0469a2a
    "src/cassian_engine.py": "acd03a2f86b2f67c324e4f8ff2190625b8e03e7d32566aedadc0a7829f9fa959",  # re-baselined from 20aaa2e9 (phase2 §4.4b WI-2, the two-run dispatch (L3992 to L3999) admits the second mode and refuses its flag without --two-run, T-1 and T-2; the shipped two refusals unchanged (REQ-44B-12, -14), touched module src/cassian_engine.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 6b475939 (phase2 §4.5-f WI-2 packet 2a, texts to 45F-S1-R1 and send entries to section 7 (REQ-45F-19, -28, -29, -31), touched module src/cassian_engine.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from c52e421d (phase2 §4.5-f WI-2 packet 2, compose, core's write and send, and apply (REQ-45F-14, -17 to -31), touched module src/cassian_engine.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 94918256 (phase2 §4.5-e addendum 01 packet 11, rule B27 (REQ-45E-85; 45E-S21-R6, 45E-S23-R2 and -R4), touched module src/cassian_engine.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from fc8e4bba (phase2 §4.5-e addendum 01 packet 3, rules B18 to B20 (REQ-45E-58 to -64; 45E-S10-R1, -R2), touched module src/cassian_engine.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 394e01fa (phase2 §4.5-e addendum 01 packet 2, rule B17 (REQ-45E-57), touched module src/cassian_engine.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 13faabf6 (Stage-1 gap item (d)(2) WI-5b: the engine edits of WI-13, WI-14, WI-15 scripts 1b-i(i), 1b-i(ii) and 1b-ii, and WI-16, swapped once here (S1D2-S3-R5, S1D2-S19-R2; rulings note 2 section 4 reading 2), touched module src/cassian_engine.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 289fbd6d (phase2 §4.5-d BL-P2-4.5c-230 fix (founder rulings S32-R1 to S32-R4 of 2026-10-18), touched module src/cassian_engine.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 6447ba16 (phase2 §4.5-d S30-R5 readiness packet (founder rulings S31-R10 to S31-R19 of 2026-10-16), touched module src/cassian_engine.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 76ca244b (phase2 §4.5-d BL-P2-4.5c-216 fix (founder rulings S30-R1 to S30-R3, S30-R9 to S30-R11, S30-R16 to S30-R18, S30-R20, S30-R21 and S30-R23 to S30-R25 of 2026-10-14), touched module src/cassian_engine.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from f547ff56 (phase2 §4.5-d BL-P2-4.5c-223 fix (founder ruling S29-R4 of 2026-10-12), touched module src/cassian_engine.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 5cee95a7 (phase2 §4.5-d BL-P2-4.5c-220 fix (founder rulings S28-R1 and S28-R2 of 2026-10-11), touched module src/cassian_engine.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 2287e7d0 (phase2 §4.5-d hosted packet REQ-45D-19/-20 (founder rulings S27-R4 and S27-R8 to S27-R12 of 2026-10-09), touched module src/cassian_engine.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 58dcf113 (phase2 §4.5-d S24-R5 script (founder rulings S24-R5 of 2026-10-06 and S25-R4 of 2026-10-08), touched module src/cassian_engine.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 5fda5624 (phase2 §4.5-d H1-b3 script 2a (founder rulings Q20-3 i of 2026-10-02, and F-S21-1 A, R2 and Decision A a of 2026-10-03), touched module src/cassian_engine.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from c409d4dd (phase2 §4.5-d H1-b3 script 1b (founder rulings A of 2026-09-25, D-1 and D-4 of 2026-09-30, Q-A, Q-B and Q13 a of 2026-10-01, and Q20-1 A and Q20-2 A of 2026-10-02), touched module src/cassian_engine.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined (phase2 §4.5-c WI-1 packet 1 script A: resolve_topology topo_path keyword at four call sites; LD-45C-R21 R2/R5)
    "src/cassian_model.py": "d97275f8e0e576e1d1e2ed171ae012488b736bb50cf850e0697ab120a126943a",  # re-baselined from da35a0be (phase2 §4.5-e addendum 01 packet 1, rules B15 and B16 (REQ-45E-49 to -56), touched module src/cassian_model.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from e5419b5a (Stage-1 gap item (d)(2) WI-5b: the model edits of WI-3, WI-12 and WI-17, swapped once here (S1D2-S3-R5, S1D2-S19-R2), touched module src/cassian_model.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from a1834f70 (phase2 §4.5-d hosted packet REQ-45D-17/-18/-28 (founder rulings S27-R4 to S27-R7 of 2026-10-09), touched module src/cassian_model.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 247bd14e (phase2 §4.5-d BL-P2-4.5c-219 script (founder rulings S25-R5 and S26-R5 to S26-R8 of 2026-10-08, and S26-R9 of 2026-10-09), touched module src/cassian_model.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 844be3bc (phase2 §4.5-d H1-b3 script 2b-ii (founder rulings D-2 A of 2026-09-30 and Decision 2 of 2026-10-05), touched module src/cassian_model.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 6fcfd028 (phase2 §4.5-d H1-b1 script 2 (founder rulings A of 2026-09-25, alpha of 2026-09-25, D1 of 2026-09-26 and A-prime of 2026-09-28), touched module src/cassian_model.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from ff8253bc (phase2 §4.5-d REQ-45D-33 early re-baseline at c619814 (founder ruling 2026-09-24), touched module src/cassian_model.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined (phase2 §4.5-c WI-1 packet 1 script A: sonic_mode/sonic_config_db resolution + cassian_common import; LD-45C-R17 R1/R9, LD-45C-R21 R1/R3)
    "src/cassian_nos_frr.py": "8ee6419b7c0b676a2e76c72d0fe0544e570bbf4bf348967758398a7d683e972b",  # re-baselined from df7f054f (phase2 §4.5-e addendum 01 packet 11, rule B27 (REQ-45E-82, -84 to -86; 45E-S21-R6, 45E-S23-R3), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from d037bc2f (Stage-1 gap item (d)(2) WI-5b: the provider edits of WI-15 scripts 1a and 1a-ii, swapped once here (S1D2-S10-R1, S1D2-S19-R2), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 8e303f0a (phase2 §4.5-d S30-R5 readiness packet (founder rulings S31-R10 to S31-R19 of 2026-10-16), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from b9b5bb53 (phase2 §4.5-d BL-P2-4.5c-229 fix (founder rulings S31-R3 of 2026-10-15, S31-R6 and S31-R7 of 2026-10-16), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 8ecb147b (phase2 §4.5-d H1-b3 script 1b (founder rulings A of 2026-09-25, D-1 and D-4 of 2026-09-30, Q-A, Q-B and Q13 a of 2026-10-01, and Q20-1 A and Q20-2 A of 2026-10-02), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 0b48fba1 (phase2 §4.5-d REQ-45D-33 early re-baseline at c619814 (founder ruling 2026-09-24), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 898eb296 (§4.5-c WI-7: supplementary EVPN text collect leg, REQ-45C-14); §4.5-b new module (WI-B NOS provider structure); enforced (REQ-45b-13; LD-9)
    "src/cassian_nos_sonic.py": "f95c45989ce57819883cf15677983c8fbc00df7229fba9362c684b029bd8fb47",  # re-baselined from fc2d7625 (phase2 §4.5-f WI-3, the SONiC state profiles, the merge site, the argv rule and StateProfile (REQ-45F-35 to -37, -40), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 6157efe6 (phase2 §4.5-f WI-2 packet 3, B8 as ruled by 45F-S1-R5 (REQ-45F-22), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 3e879019 (phase2 §4.5-f WI-2 packet 2a, texts to 45F-S1-R1 and send entries to section 7 (REQ-45F-19, -28, -29, -31), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 0bc23d01 (phase2 §4.5-f WI-2 packet 2, compose, core's write and send, and apply (REQ-45F-14, -17 to -31), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from d06f92c5 (phase2 §4.5-f WI-2 packet 1, the candidate contract, parser and validate (REQ-45F-8 to -16, -58), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 63e7e17d (phase2 §4.5-f WI-1, the bytes path (REQ-45F-1 to -7), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 9bb96f0a (phase2 §4.5-e addendum 01 packet 13, rule B21's pre-push wait (REQ-45E-65; 45E-S24-R1 to -R4), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 1aa78429 (phase2 §4.5-e addendum 01 packet 9, rule B29 (REQ-45E-87; 45E-S21-R1 to -R4), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 1b9c4153 (phase2 §4.5-e addendum 01 packet 8, rules B22 and B26 (REQ-45E-76, -79 to -81, -86, -104; 45E-S13-R1 to -R6, 45E-S19-R2), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 60360e65 (phase2 §4.5-e addendum 01 packet 7, rule B25 (REQ-45E-78; 45E-S13-R1, 45E-S19-R1), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 7575bf05 (phase2 §4.5-e addendum 01 packet 6, rule B24 (REQ-45E-73 to -75, -77; 45E-S13-R1), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from c3359a43 (phase2 §4.5-e addendum 01 packet 5, rule B23 (REQ-45E-72, -84; 45E-S13-R1, 45E-S14-R1 to -R3), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from f3d772e5 (phase2 §4.5-e addendum 01 packet 4a, rule B21 (REQ-45E-67, -68; row 86, D24; 45E-S11-R4, -R5), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from ffb06aaf (phase2 §4.5-e addendum 01 packet 4, rule B21 (REQ-45E-65 to -71; 45E-S11-R1 to -R3), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 7c518f0d (phase2 §4.5-e addendum 01 packet 3, rules B18 to B20 (REQ-45E-58 to -64; 45E-S10-R1, -R2), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from d612f835 (Stage-1 gap item (d)(2) WI-5b: the provider edits of WI-15 scripts 1a and 1a-ii, swapped once here (S1D2-S10-R1, S1D2-S19-R2), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from d7ed7cdf (phase2 §4.5-d readiness-wait packet BL-P2-4.5c-236 (founder rulings S37-R9, S37-R10 and S37-R13 of 2026-10-21), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 71b3235f (phase2 §4.5-d VM-6 within-boot packet REQ-45D-30 (founder rulings S37-R1 to S37-R3 of 2026-10-20), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from db7b3048 (phase2 §4.5-d BL-P2-4.5c-224 and -225 fix (founder rulings S29-R7 to S29-R9 of 2026-10-13), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 9ed99ffe (phase2 §4.5-d hosted packet REQ-45D-19/-20 (founder rulings S27-R4 and S27-R8 to S27-R12 of 2026-10-09), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from a7c212fa (phase2 §4.5-d H1-b3 script 2b-ii (founder rulings D-2 A of 2026-09-30 and Decision 2 of 2026-10-05), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 7d715dce (phase2 §4.5-d H1-b3 script 2b-i (founder rulings R2 of 2026-10-03 and Decision 2, Decision 3 i and the REQ-45D-2 render ruling ii of 2026-10-05), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from a3f904eb (phase2 §4.5-d H1-b3 script 1b (founder rulings A of 2026-09-25, D-1 and D-4 of 2026-09-30, Q-A, Q-B and Q13 a of 2026-10-01, and Q20-1 A and Q20-2 A of 2026-10-02), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 7306690b (phase2 §4.5-d H1-b3 script 1a (founder rulings A of 2026-09-25, D-3 and D-4 of 2026-09-30, and Q13 a, IPv6 I and B of 2026-10-01), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from b86372da (phase2 §4.5-d H1-b2 script 2 (founder rulings A of 2026-09-25, D2 A-prime of 2026-09-29 and 1 of 2026-09-29), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 765ad929 (phase2 §4.5-d H1-b2 script 1 (founder rulings A of 2026-09-25, D1 P1 and D2 A-prime of 2026-09-29, and the session-15 two-script split of 2026-09-29), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 775c7c54 (phase2 §4.5-d H1-b1 script 2 (founder rulings A of 2026-09-25, alpha of 2026-09-25, D1 of 2026-09-26 and A-prime of 2026-09-28), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 14180f56 (phase2 §4.5-d H1-b1 script 1 (founder rulings A of 2026-09-25 and D1 of 2026-09-26), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 12ba458e (phase2 §4.5-d REQ-45D-33 early re-baseline at c619814 (founder ruling 2026-09-24), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 0cd5bc21 (LD-45C-R36: REQ-45C-44(b) abort message names the key and its value), itself from 44aae825 (WI-3 REQ-45C-9: gated daemon observation on convergence_wait's timeout path; LD-45C-R4); §4.5-c new module (WI-1 SONiC provider); enforced (REQ-45C-39; LD-9)
    "src/cassian_nos_types.py": "e008ecdecfbeda54615585a11f831e50362dc64ff5acff11f32e731934ec14bf",  # re-baselined from a90f7510 (phase2 §4.5-f WI-3, the SONiC state profiles, the merge site, the argv rule and StateProfile (REQ-45F-35 to -37, -40), touched module src/cassian_nos_types.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 49246567 (phase2 §4.5-f WI-2 packet 1, the candidate contract, parser and validate (REQ-45F-8 to -16, -58), touched module src/cassian_nos_types.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 470ea87f (phase2 §4.5-d REQ-45D-33 early re-baseline at c619814 (founder ruling 2026-09-24), touched module src/cassian_nos_types.py; named check DC v2.1 §14 item 8: No silent mutation introduced); §4.5-b new module (WI-B NOS provider structure); enforced (REQ-45b-13; LD-9)
    "src/cassian_runtime_container.py": "971e36d6f8345b5e433fbdb05b20e217880f23b379b902704318c94cc6ea71f7",  # re-baselined from 2603f8fd (phase2 §4.5-f WI-1, the bytes path (REQ-45F-1 to -7), touched module src/cassian_runtime_container.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from c6d36548 (phase2 §4.5-d VM-3 ping-through packet, REQ-45D-26 (founder rulings S34-R1 to S34-R4 of 2026-10-19), touched module src/cassian_runtime_container.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 1863184e (phase2 §4.5-d BL-P2-4.5c-233 fix (founder rulings S33-R1 to S33-R5 of 2026-10-19), touched module src/cassian_runtime_container.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from b3e45fa2 (phase2 §4.5-b WI-C1 _normalize_prefix shim + WI-F ensure_ip_tools removal); orig b2a493f9
    "src/cassian_runtime_vm.py": "00d8fdc85499cd0e9a90aa58e1b4e72072547c0f00914a22244c22b93bb92be6",  # re-baselined from a4c48685 (phase2 §4.5-f WI-1, the bytes path (REQ-45F-1 to -7), touched module src/cassian_runtime_vm.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 3832ad07 (phase2 §4.5-d BL-P2-4.5c-32 rc=5 fix under founder rulings R1 and D-i (2026-09-24), touched module src/cassian_runtime_vm.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 865545e4 (phase2 §4.5-b WI-D2 node_runtime_map model-homing); orig 865545e4
    "src/cassian_state.py": "03cf85d424144f677c2b44eaf14768f50c40df06e4dc9b043ced5048618e19c9",  # re-baselined from 771d8c06 (phase2 §4.5-f WI-3, the SONiC state profiles, the merge site, the argv rule and StateProfile (REQ-45F-35 to -37, -40), touched module src/cassian_state.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from aec4d412 (phase2 §4.5-d REQ-45D-33 early re-baseline at c619814 (founder ruling 2026-09-24), touched module src/cassian_state.py; named check DC v2.1 §14 item 8: No silent mutation introduced)
    "src/cassian_tests.py": "92930995399c33243e6b6bd1ab626575df7b04bf1ca3da046b3cd3fe2fff87dd",  # re-baselined from eebf128b (phase2 §4.5-e addendum 01 packet 12, rule B28 (REQ-45E-83; 45E-S21-R6, 45E-S23-R3 and -R5), touched module src/cassian_tests.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from d977b4b1 (phase2 §4.5-d BL-P2-4.5c-216 fix (founder rulings S30-R13, S30-R18 and S30-R20 of 2026-10-14), touched module src/cassian_tests.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from b8dc8534 (phase2 §4.5-c Unit B: wait_for_bgp gate predicate + LD-45C-R10 header import; LD-45C-R9/R10/R11); prior dd56046b; orig ba0a1f36
    "src/cassian_two_run.py": "7fdd9f120d7a9e020334d029e20567c417c85832e360769265bfba5942558364",  # re-baselined from 24818cbe (phase2 §4.4b WI-9, BR-15: a two-run half whose results.json its own run did not write is a hard failure, T-9, in both modes (REQ-44B-38, -39; R-2), touched module src/cassian_two_run.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 02b4c92c (phase2 §4.4b WI-3, the keys relation and nos_substitutions in comparability and T-12's summary lines, in the second mode only (REQ-44B-17, -18, -20, -22), touched module src/cassian_two_run.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 564ebdfd (phase2 §4.4b WI-2, the second two-run mode's entry, pre-flight and post-run call site of the relation, T-3 to T-8 (REQ-44B-6, -10, -11, -13 to -15; BR-2, BR-9), touched module src/cassian_two_run.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 4cc0bebc (phase2 §4.4b WI-1, the logical-topology relation and its two constants (REQ-44B-1 to -7), touched module src/cassian_two_run.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from a6432665 (phase2 §4.5-f WI-2 packet 1, the candidate contract, parser and validate (REQ-45F-8 to -16, -58), touched module src/cassian_two_run.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from cfafdfa6 (phase2 4.4 F-1 canonical serializer); orig 694f4e0d
}
# === FORK_BASELINE END ===

SCOPED = {"src/cassian_cli.py"}
ALLOWED_NEW = {"src/cassian_import.py"}
PRES_CRITICAL = {
    "src/cassian_model.py",      # LD-4 reuse-by-import; never edited
    "src/cassian_tests.py",      # §13(b)(c) render seam + invariant evaluation
    "src/cassian_engine.py",     # results.json path + advisory adapt surface
    "src/cassian_artifacts.py",  # results.json canonical writer
}

checks = []


def record(name, ok, detail=""):
    checks.append((name, ok, detail))


def _sha_file(rel):
    h = hashlib.sha256()
    with open(os.path.join(_ROOT, rel), "rb") as f:
        for c in iter(lambda: f.read(65536), b""):
            h.update(c)
    return h.hexdigest()


def main():
    src_dir = os.path.join(_ROOT, "src")
    if not os.path.isdir(src_dir):
        print("FAIL: run from repo root (src/ not found)")
        sys.exit(1)
    head = set("src/" + n for n in os.listdir(src_dir) if n.endswith(".py"))

    # module-set drift read from the roster (bidirectional; LD-9 leg).
    added, removed = head - MODULE_ROSTER, MODULE_ROSTER - head
    record("PO-6 module-set matches roster (denom " + str(len(MODULE_ROSTER)) + ", bidirectional)",
           (not added) and (not removed),
           "added=" + str(sorted(added)) + " removed=" + str(sorted(removed)))

    # enforced set derived FROM THE ROSTER (not baseline keys); a rostered-enforced
    # module absent from the baseline fails loud, never skipped, never auto-baselined.
    enforced_set = MODULE_ROSTER - SCOPED - ALLOWED_NEW
    unbaselined = sorted(m for m in enforced_set if m not in BASELINE)
    record("PO-6 all enforced modules baselined (F-1 re-baseline guard)",
           not unbaselined, "re-baseline required: " + str(unbaselined))

    enforced = 0
    drift = []
    for mod in sorted(enforced_set):
        if mod not in BASELINE:
            continue
        enforced += 1
        actual = _sha_file(mod)
        if actual != BASELINE[mod]:
            drift.append(mod + " expected " + BASELINE[mod][:12]
                         + " actual " + actual[:12])
    record("PO-6 non-scoped byte-identity vs baseline (" + str(enforced)
           + " enforced, cassian_cli.py scoped)", not drift and enforced >= 1,
           "; ".join(drift))

    record("PO-6 §13(b)(c) seam + advisory + results-writer + model in enforced set",
           PRES_CRITICAL.issubset(enforced_set),
           "missing=" + str(sorted(PRES_CRITICAL - enforced_set)))

    failed = [n for n, ok, _ in checks if not ok]
    for n, ok, detail in checks:
        print(("PASS" if ok else "FAIL") + "  " + n + (("  -- " + detail) if detail else ""))
    if failed:
        print("\nPRESERVATION FAIL: " + str(len(failed)) + " check(s)")
        sys.exit(1)
    print("\nRESULT: PASS -- " + str(len(checks)) + " checks (PO-6)")
    sys.exit(0)


if __name__ == "__main__":
    main()
