#!/usr/bin/env python3
"""§4.8 WI-5 preservation proof (REQ-TAG-PRES-1): the 8 modules outside this handover's scope
are byte-unchanged from the post-§4.7 baseline (captured at the phase1b-4_8 branch cut).
Reproducible per-module SHA-256; exit 0 if all match, exit 1 on any drift (fails loudly).
Independent of udi_preservation_proof.py; this is NOT the founder-reserved composite pin (BL-1b4-1)."""
import hashlib
import os
import sys

from preservation_manifest import MODULE_ROSTER

# REQ-45b-14: baseline keys carry the src/ prefix (manifest convention), so
# paths join from the repo root, not from src/.
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Post-§4.7 baseline (branch-cut state). The 4 scoped modules (cassian_engine, cassian_model,
# cassian_cli, cassian_tests) are intentionally excluded -- they are modified by §4.8.
BASELINE = {
    "src/cassian.py": "2da8db410415bb4e77fc6da1e944ff0919a5b6c03e1e630d42a99e5e10cbc664",  # re-baselined from 588fbed5 (phase2 §4.5-b WI-F dead-code sweep (ensure_ip_tools import) + guardrail comment correction); orig cbc931d2
    "src/cassian_ai.py": "6900c52ea52f2a4a588b99478f10e967603b7a1a5f87b3b257878d4fde569361",
    "src/cassian_artifacts.py": "ae8a54302e4fa8fe2f89e3af0e1e16dcda0ff2ae7bc4a805b671f69029fbb04c",
    "src/cassian_candidate.py": "ec72a20cc6ff3bc564905d5956938d1ac9a05db24247dee1fe0b333508864fe0",  # re-baselined from 16d45dd7 (phase2 §4.5-g WI-4, the support-boundary line (T-3; BR-6) and the candidate parse's docstring contract (REQ-45G-29), touched module src/cassian_candidate.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 217d8f08 (phase2 §4.5-f WI-2 packet 1, the candidate contract, parser and validate (REQ-45F-8 to -16, -58), touched module src/cassian_candidate.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 7775a062 (undef remediation: _cand_misuse helper, vty import, cmd_test rebinds + scenarios reads, resolve_topology names); orig 93db9b61
    "src/cassian_common.py": "0f5a326f3407811ba9afa8c449a15a9526e101a0ba258998b29bd633e48223bb",  # re-baselined from a0469a2a (phase2 §4.5-b WI-C1/C2 NOS-neutral re-homes + A-S6 provenance comment); orig a0469a2a
    "src/cassian_runtime_container.py": "971e36d6f8345b5e433fbdb05b20e217880f23b379b902704318c94cc6ea71f7",  # re-baselined from 2603f8fd (phase2 §4.5-f WI-1, the bytes path (REQ-45F-1 to -7), touched module src/cassian_runtime_container.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from c6d36548 (phase2 §4.5-d VM-3 ping-through packet, REQ-45D-26 (founder rulings S34-R1 to S34-R4 of 2026-10-19), touched module src/cassian_runtime_container.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 1863184e (phase2 §4.5-d BL-P2-4.5c-233 fix (founder rulings S33-R1 to S33-R5 of 2026-10-19), touched module src/cassian_runtime_container.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from b3e45fa2 (phase2 §4.5-b WI-C1 _normalize_prefix shim + WI-F ensure_ip_tools removal); orig b2a493f9
    "src/cassian_state.py": "03cf85d424144f677c2b44eaf14768f50c40df06e4dc9b043ced5048618e19c9",  # re-baselined from 771d8c06 (phase2 §4.5-f WI-3, the SONiC state profiles, the merge site, the argv rule and StateProfile (REQ-45F-35 to -37, -40), touched module src/cassian_state.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from aec4d412 (phase2 §4.5-d REQ-45D-33 early re-baseline at c619814 (founder ruling 2026-09-24), touched module src/cassian_state.py; named check DC v2.1 §14 item 8: No silent mutation introduced)
    "src/cassian_two_run.py": "7fdd9f120d7a9e020334d029e20567c417c85832e360769265bfba5942558364",  # re-baselined from 24818cbe (phase2 §4.4b WI-9, BR-15: a two-run half whose results.json its own run did not write is a hard failure, T-9, in both modes (REQ-44B-38, -39; R-2), touched module src/cassian_two_run.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 02b4c92c (phase2 §4.4b WI-3, the keys relation and nos_substitutions in comparability and T-12's summary lines, in the second mode only (REQ-44B-17, -18, -20, -22), touched module src/cassian_two_run.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 564ebdfd (phase2 §4.4b WI-2, the second two-run mode's entry, pre-flight and post-run call site of the relation, T-3 to T-8 (REQ-44B-6, -10, -11, -13 to -15; BR-2, BR-9), touched module src/cassian_two_run.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 4cc0bebc (phase2 §4.4b WI-1, the logical-topology relation and its two constants (REQ-44B-1 to -7), touched module src/cassian_two_run.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from a6432665 (phase2 §4.5-f WI-2 packet 1, the candidate contract, parser and validate (REQ-45F-8 to -16, -58), touched module src/cassian_two_run.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from cfafdfa6 (phase2 4.4 F-1 canonical serializer); orig 694f4e0d
}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    drift = []
    # REQ-43-5: subset consistency -- the curated subset may not reference a non-rostered module.
    # REQ-45b-14: keys are src/<n>.py; the "src/"+k adapter shim is removed.
    non_rostered = sorted(k for k in BASELINE if k not in MODULE_ROSTER)
    if non_rostered:
        print("FAIL: curated subset references non-rostered module(s): %s" % ", ".join(non_rostered))
        sys.exit(1)
    for mod, expected in sorted(BASELINE.items()):
        path = os.path.join(_ROOT, mod)
        if not os.path.isfile(path):
            print("  MISSING %s" % mod)
            drift.append(mod)
            continue
        actual = sha256(path)
        if actual == expected:
            print("  MATCH  %s" % mod)
        else:
            print("  DRIFT  %s" % mod)
            print("           expected %s" % expected)
            print("           actual   %s" % actual)
            drift.append(mod)
    if drift:
        print("\nPRESERVATION DRIFT in %d module(s): %s" % (len(drift), ", ".join(drift)))
        sys.exit(1)
    print("\nPreservation intact: all %d non-scoped modules byte-unchanged from baseline." % len(BASELINE))
    sys.exit(0)


if __name__ == "__main__":
    main()
