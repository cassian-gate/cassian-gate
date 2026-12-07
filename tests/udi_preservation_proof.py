#!/usr/bin/env python3
"""
udi_preservation_proof.py — PRES-1 regression guard (§4.7 UDI).

PRES-1: every src/ module OUTSIDE the §4.7 scoped set must be byte-identical
to its v484 fork-point baseline (develop/phase1b post-§4.5-merge; merge-base
8e87e6409c946acfc9033a46762e7abce8699ab6).

This is the reproducible per-module SHA-256 regression guard. It is distinct
from the founder-reserved composite per-module pin (BL-1b4-1), which is a
separate certification attestation whose derivation is not reproducible by
standard means — and therefore not the right instrument for a CI guard.

Scoped (modifiable by §4.7; NOT enforced against v484 here):
  cassian_model.py, cassian_engine.py, cassian_tests.py.

Exits 1 (loud) on:
  * any non-scoped module whose HEAD SHA-256 != its v484 baseline (drift), or
  * any src/ module-set change (a module added or removed vs the known set).

Run from the repo root:  python tests/udi_preservation_proof.py
"""
import hashlib
import pathlib
import sys

from preservation_manifest import MODULE_ROSTER

# v484 fork-point per-module SHA-256 baselines (merge-base 8e87e640).
# Full set recorded for the module-set check; only non-scoped modules are enforced.
V484_BASELINE = {
    "src/__init__.py": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "src/cassian.py": "2da8db410415bb4e77fc6da1e944ff0919a5b6c03e1e630d42a99e5e10cbc664",  # re-baselined from 588fbed5 (phase2 §4.5-b WI-F dead-code sweep (ensure_ip_tools import) + guardrail comment correction); orig cbc931d2
    "src/cassian_ai.py": "6900c52ea52f2a4a588b99478f10e967603b7a1a5f87b3b257878d4fde569361",
    "src/cassian_artifacts.py": "ae8a54302e4fa8fe2f89e3af0e1e16dcda0ff2ae7bc4a805b671f69029fbb04c",
    "src/cassian_candidate.py": "16d45dd7b77b6d38bb54477ecab05a6ad34c27b17040b73ed044ea551ace8176",  # re-baselined from 217d8f08 (phase2 §4.5-f WI-2 packet 1, the candidate contract, parser and validate (REQ-45F-8 to -16, -58), touched module src/cassian_candidate.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 7775a062 (undef remediation: _cand_misuse helper, vty import, cmd_test rebinds + scenarios reads, resolve_topology names); orig 93db9b61
    "src/cassian_catalogue.py": "3f73665b8de7f86df466030b1213e297501d260b0f9c9432ff51c8ddaf7012f3",  # Stage-1 gap item (d)(2) new module (WI-1 capability catalogue); enforced (REQ-S1D2-35; LD-9)
    "src/cassian_cli.py": "91002bfd28f37b7634cd7a158f569e589a442101769b166121e6a68cdb6b8f34",  # re-baselined from 9234f3fd (Stage-1 gap item (d)(2) WI-2: build_parser() factored out of main() and the checks command registered (REQ-S1D2-1, -19, -30; S1D2-S19-R2), touched module src/cassian_cli.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 920e0e7f (F3): section 4.8 --tag flag (dc89591, REQ-TAG-CLI-1)
    "src/cassian_import.py": "ac72742f926201e810d73dd876fd075db1c7db94e411164ee0513f88c68db8d2",  # re-baselined from a5251a87 (§4.6 repair packet, rev 5 §10.10, RP-32 to RP-34: a string or key holding a lone surrogate rejected at exit 2 when its file is loaded, an endpoint name the file system cannot open rejected as a missing file, and a rendered 'router bgp' number Python cannot convert read as 'router bgp x' is, under the ruling of 2026-11-27 20:30 on HOLD-13, text 46-S10-R13, REQ-46-13, -38), touched module src/cassian_import.py; named check DC v2.1 §14 item 8: No silent mutation introduced; re-baselined from a5ccbaa0 (§4.6 repair packet, rev 5 §10.8, RP-25 to RP-27 and RP-29: a router_id that is not an IPv4 address, from the export or a rendered config, a device name holding ':', and a rendered config that cannot be read as UTF-8 text rejected at exit 2, and the nodes ordered by the device name as read, under the rulings of 2026-11-27 18:22 on HOLD-6, HOLD-7 and HOLD-9, texts 46-S10-R10 to -R12, REQ-46-13), touched module src/cassian_import.py; named check DC v2.1 §14 item 8: No silent mutation introduced; re-baselined from 6bc7b3f7 (§4.6 repair packet, rev 5 §10.3, RP-11 to RP-14: a device name that is not a string in either backend, a bundle address with no vrf key, and an entry of devices or bgp_sessions that is not an object rejected at exit 2 under rulings 3 and 4 of 2026-11-27, texts 46-S10-R4 to -R6 and the shipped text, REQ-46-13), touched module src/cassian_import.py; named check DC v2.1 §14 item 8: No silent mutation introduced; re-baselined from ad5b28db (§4.6 repair packet, rev 5 §10.2, RP-7 to RP-10 and RP-22 to RP-24: a non-string interface name, device reference or site.name, a list key that is not a list, and a router_id, a_ip or b_ip not a non-empty string rejected at exit 2 under ruling 2 and the rulings of 2026-11-27 17:37, texts 46-S10-R1 to -R3 and -R7 to -R9, REQ-46-13), touched module src/cassian_import.py; named check DC v2.1 §14 item 8: No silent mutation introduced; re-baselined from 6eea2d59 (§4.6 repair packet, rev 5 §10.1, RP-1 to RP-6: a padded interface name, static-route prefix or link address rejected as written in both backends under ruling 1 of 2026-11-27, REQ-46-10, -11, -12), touched module src/cassian_import.py; named check DC v2.1 §14 item 8: No silent mutation introduced; re-baselined from 6b5e677c (§4.6 stage 6 script 6-c: a contract site or cable end that is not a JSON object rejected at exit 2 under 46-S7-R2 and 46-S8-R4, the INVARIANT_ALLOWLIST comment's last sentence under 46-S7-R3, and a null or absent interface object in a bundle rejected under 46-S8-R1 and 46-S8-R3, REQ-46-13, -40, -47), touched module src/cassian_import.py; named check DC v2.1 §14 item 8: No silent mutation introduced; re-baselined from f6ff07b5 (§4.6 stage 6 script 6-0: REQ-46-49's wrong-layout message corrected under 46-S7-R1, REQ-46-49, -13), touched module src/cassian_import.py; named check DC v2.1 §14 item 8: No silent mutation introduced; re-baselined from a26ed151 (§4.6 stage 5 piece (ii) follow-up: 46-S5-R1 named at the reader's locator, its NetBox-side corrective action reworded, REQ-46-13), touched module src/cassian_import.py; named check DC v2.1 §14 item 8: No silent mutation introduced; re-baselined from c577d3e9 (§4.6 WI-1, WI-2, WI-3 stage 5 piece (ii): the netbox-dump reader, its load checks, filter and checks on kept objects, registered as a second backend under 46-S4-R2, REQ-46-35 to -54, -64 to -72), touched module src/cassian_import.py; named check DC v2.1 §14 item 8: No silent mutation introduced; re-baselined from d05d8a73 (§4.6 WI-1 stage 5 piece (i): the netbox-dump reader's key lists and filter values as literals, derived from the committed schema under 46-S4-R1, REQ-46-48, -69), touched module src/cassian_import.py; named check DC v2.1 §14 item 8: No silent mutation introduced; re-baselined from 604c8d8f (§4.6 WI-2, WI-3, WI-5, WI-7 stage 1: contract-backend checks and rejection messages, neighbour peer written as the far-end node name (F-11), route_present checks set aside, success block, REQ-46-1 to -28), touched module src/cassian_import.py; named check DC v2.1 §14 item 8: No silent mutation introduced; §4.14 new module, enforced (LD-8/LD-9)
    "src/cassian_nos_frr.py": "8ee6419b7c0b676a2e76c72d0fe0544e570bbf4bf348967758398a7d683e972b",  # re-baselined from df7f054f (phase2 §4.5-e addendum 01 packet 11, rule B27 (REQ-45E-82, -84 to -86; 45E-S21-R6, 45E-S23-R3), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from a3b5c6d9 (Stage-1 gap item (d)(2) WI-15 script 1a-ii: empty output from a JSON reader is no answer (S1D2-S10-R6; S1D2-S11-R3, -R4; S1D2-S10-R1), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from d037bc2f (Stage-1 gap item (d)(2) WI-15 script 1a: the JSON readers report output that is not JSON with probe_ok False, and FRR route_prefix takes probe_ok from the ip exit (S1D2-S9-R1, -R2; S1D2-S10-R1, -R3), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 8e303f0a (phase2 §4.5-d S30-R5 readiness packet (founder rulings S31-R10 to S31-R19 of 2026-10-16), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from b9b5bb53 (phase2 §4.5-d BL-P2-4.5c-229 fix (founder rulings S31-R3 of 2026-10-15, S31-R6 and S31-R7 of 2026-10-16), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 8ecb147b (phase2 §4.5-d H1-b3 script 1b (founder rulings A of 2026-09-25, D-1 and D-4 of 2026-09-30, Q-A, Q-B and Q13 a of 2026-10-01, and Q20-1 A and Q20-2 A of 2026-10-02), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 0b48fba1 (phase2 §4.5-d REQ-45D-33 early re-baseline at c619814 (founder ruling 2026-09-24), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 898eb296 (§4.5-c WI-7: supplementary EVPN text collect leg, REQ-45C-14); §4.5-b new module (WI-B NOS provider structure); enforced (REQ-45b-13; LD-9)
    "src/cassian_nos_sonic.py": "3e879019b9060e74586c060053c948ff076c4acef4b35b4fcb52e013b0e2a91b",  # re-baselined from 0bc23d01 (phase2 §4.5-f WI-2 packet 2, compose, core's write and send, and apply (REQ-45F-14, -17 to -31), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from d06f92c5 (phase2 §4.5-f WI-2 packet 1, the candidate contract, parser and validate (REQ-45F-8 to -16, -58), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 63e7e17d (phase2 §4.5-f WI-1, the bytes path (REQ-45F-1 to -7), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 9bb96f0a (phase2 §4.5-e addendum 01 packet 13, rule B21's pre-push wait (REQ-45E-65; 45E-S24-R1 to -R4), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 1aa78429 (phase2 §4.5-e addendum 01 packet 9, rule B29 (REQ-45E-87; 45E-S21-R1 to -R4), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 1b9c4153 (phase2 §4.5-e addendum 01 packet 8, rules B22 and B26 (REQ-45E-76, -79 to -81, -86, -104; 45E-S13-R1 to -R6, 45E-S19-R2), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 60360e65 (phase2 §4.5-e addendum 01 packet 7, rule B25 (REQ-45E-78; 45E-S13-R1, 45E-S19-R1), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 7575bf05 (phase2 §4.5-e addendum 01 packet 6, rule B24 (REQ-45E-73 to -75, -77; 45E-S13-R1), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from c3359a43 (phase2 §4.5-e addendum 01 packet 5, rule B23 (REQ-45E-72, -84; 45E-S13-R1, 45E-S14-R1 to -R3), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from f3d772e5 (phase2 §4.5-e addendum 01 packet 4a, rule B21 (REQ-45E-67, -68; row 86, D24; 45E-S11-R4, -R5), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from ffb06aaf (phase2 §4.5-e addendum 01 packet 4, rule B21 (REQ-45E-65 to -71; 45E-S11-R1 to -R3), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 7c518f0d (phase2 §4.5-e addendum 01 packet 3, rules B18 to B20 (REQ-45E-58 to -64; 45E-S10-R1, -R2), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from c01fb736 (Stage-1 gap item (d)(2) WI-15 script 1a-ii: empty output from a JSON reader is no answer (S1D2-S10-R6; S1D2-S11-R3, -R4; S1D2-S10-R1), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from d612f835 (Stage-1 gap item (d)(2) WI-15 script 1a: the JSON readers report output that is not JSON with probe_ok False, and FRR route_prefix takes probe_ok from the ip exit (S1D2-S9-R1, -R2; S1D2-S10-R1, -R3), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from d7ed7cdf (phase2 §4.5-d readiness-wait packet BL-P2-4.5c-236 (founder rulings S37-R9, S37-R10 and S37-R13 of 2026-10-21), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 71b3235f (phase2 §4.5-d VM-6 within-boot packet REQ-45D-30 (founder rulings S37-R1 to S37-R3 of 2026-10-20), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from db7b3048 (phase2 §4.5-d BL-P2-4.5c-224 and -225 fix (founder rulings S29-R7 to S29-R9 of 2026-10-13), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 9ed99ffe (phase2 §4.5-d hosted packet REQ-45D-19/-20 (founder rulings S27-R4 and S27-R8 to S27-R12 of 2026-10-09), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from a7c212fa (phase2 §4.5-d H1-b3 script 2b-ii (founder rulings D-2 A of 2026-09-30 and Decision 2 of 2026-10-05), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 7d715dce (phase2 §4.5-d H1-b3 script 2b-i (founder rulings R2 of 2026-10-03 and Decision 2, Decision 3 i and the REQ-45D-2 render ruling ii of 2026-10-05), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from a3f904eb (phase2 §4.5-d H1-b3 script 1b (founder rulings A of 2026-09-25, D-1 and D-4 of 2026-09-30, Q-A, Q-B and Q13 a of 2026-10-01, and Q20-1 A and Q20-2 A of 2026-10-02), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 7306690b (phase2 §4.5-d H1-b3 script 1a (founder rulings A of 2026-09-25, D-3 and D-4 of 2026-09-30, and Q13 a, IPv6 I and B of 2026-10-01), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from b86372da (phase2 §4.5-d H1-b2 script 2 (founder rulings A of 2026-09-25, D2 A-prime of 2026-09-29 and 1 of 2026-09-29), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 765ad929 (phase2 §4.5-d H1-b2 script 1 (founder rulings A of 2026-09-25, D1 P1 and D2 A-prime of 2026-09-29, and the session-15 two-script split of 2026-09-29), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 775c7c54 (phase2 §4.5-d H1-b1 script 2 (founder rulings A of 2026-09-25, alpha of 2026-09-25, D1 of 2026-09-26 and A-prime of 2026-09-28), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 14180f56 (phase2 §4.5-d H1-b1 script 1 (founder rulings A of 2026-09-25 and D1 of 2026-09-26), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 12ba458e (phase2 §4.5-d REQ-45D-33 early re-baseline at c619814 (founder ruling 2026-09-24), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 0cd5bc21 (LD-45C-R36: REQ-45C-44(b) abort message names the key and its value), itself from 44aae825 (WI-3 REQ-45C-9: gated daemon observation on convergence_wait's timeout path; LD-45C-R4); §4.5-c new module (WI-1 SONiC provider); enforced (REQ-45C-39; LD-9)
    "src/cassian_nos_types.py": "a90f751033a74f01b8d8b4fcc778fde614e537ebd504d787b717e6d38eb262ae",  # re-baselined from 49246567 (phase2 §4.5-f WI-2 packet 1, the candidate contract, parser and validate (REQ-45F-8 to -16, -58), touched module src/cassian_nos_types.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 470ea87f (phase2 §4.5-d REQ-45D-33 early re-baseline at c619814 (founder ruling 2026-09-24), touched module src/cassian_nos_types.py; named check DC v2.1 §14 item 8: No silent mutation introduced); §4.5-b new module (WI-B NOS provider structure); enforced (REQ-45b-13; LD-9)
    "src/cassian_common.py": "0f5a326f3407811ba9afa8c449a15a9526e101a0ba258998b29bd633e48223bb",  # re-baselined from a0469a2a (phase2 §4.5-b WI-C1/C2 NOS-neutral re-homes + A-S6 provenance comment); orig a0469a2a
    "src/cassian_runtime_container.py": "971e36d6f8345b5e433fbdb05b20e217880f23b379b902704318c94cc6ea71f7",  # re-baselined from 2603f8fd (phase2 §4.5-f WI-1, the bytes path (REQ-45F-1 to -7), touched module src/cassian_runtime_container.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from c6d36548 (phase2 §4.5-d VM-3 ping-through packet, REQ-45D-26 (founder rulings S34-R1 to S34-R4 of 2026-10-19), touched module src/cassian_runtime_container.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 1863184e (phase2 §4.5-d BL-P2-4.5c-233 fix (founder rulings S33-R1 to S33-R5 of 2026-10-19), touched module src/cassian_runtime_container.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from b3e45fa2 (phase2 §4.5-b WI-C1 _normalize_prefix shim + WI-F ensure_ip_tools removal); orig b2a493f9
    "src/cassian_runtime_vm.py": "00d8fdc85499cd0e9a90aa58e1b4e72072547c0f00914a22244c22b93bb92be6",  # re-baselined from a4c48685 (phase2 §4.5-f WI-1, the bytes path (REQ-45F-1 to -7), touched module src/cassian_runtime_vm.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 3832ad07 (phase2 §4.5-d BL-P2-4.5c-32 rc=5 fix under founder rulings R1 and D-i (2026-09-24), touched module src/cassian_runtime_vm.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 865545e4 (phase2 §4.5-b WI-D2 node_runtime_map model-homing); orig 865545e4
    "src/cassian_state.py": "771d8c069e1cdd48c002d5ff3edd25912a8941912395b56844ef6f4df041bf57",  # re-baselined from aec4d412 (phase2 §4.5-d REQ-45D-33 early re-baseline at c619814 (founder ruling 2026-09-24), touched module src/cassian_state.py; named check DC v2.1 §14 item 8: No silent mutation introduced)
    "src/cassian_two_run.py": "4cc0bebc460b1ae8d3a56c7431c8d8df10c094eac07816b55ba0338c3aa28e99",  # re-baselined from a6432665 (phase2 §4.5-f WI-2 packet 1, the candidate contract, parser and validate (REQ-45F-8 to -16, -58), touched module src/cassian_two_run.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from cfafdfa6 (phase2 4.4 F-1 canonical serializer); orig 694f4e0d
}

# §4.7 scoped set — modifiable; excluded from the v484 byte-identity enforcement.
SCOPED = {
    "src/cassian_model.py",
    "src/cassian_engine.py",
    "src/cassian_tests.py",
}

ALLOWED_NEW = set()  # #1 udi: no allowed-new; cassian_import is enforced


def sha256(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def main():
    src = pathlib.Path("src")
    if not src.is_dir():
        sys.exit("FAIL: run from the repo root (src/ not found)")

    head_modules = {f"src/{p.name}" for p in src.glob("*.py")}

    # (1) module-set drift — read the roster (bidirectional); a new or removed
    #     src/ module must not slip past the guard (LD-9 leg).
    added, removed = head_modules - MODULE_ROSTER, MODULE_ROSTER - head_modules
    if added or removed:
        if added:
            print(f"FAIL: src/ modules absent from the module roster (unregistered): {sorted(added)}")
        if removed:
            print(f"FAIL: rostered src/ modules missing at HEAD: {sorted(removed)}")
        sys.exit(1)

    # (2) PRES-1 — enforced set derived FROM THE ROSTER (not baseline keys); a
    #     rostered-enforced module absent from the baseline fails loud, never
    #     skipped, never auto-baselined.
    enforced = MODULE_ROSTER - SCOPED - ALLOWED_NEW
    failures = []
    checked = 0
    for mod in sorted(enforced):
        if mod not in V484_BASELINE:
            print(f"FAIL: re-baseline required: {mod} (rostered + enforced, absent from the v484 baseline)")
            sys.exit(1)
        checked += 1
        actual, expected = sha256(mod), V484_BASELINE[mod]
        if actual != expected:
            failures.append((mod, expected, actual))

    if failures:
        print("FAIL: PRES-1 violated — non-scoped module(s) drifted from the v484 baseline:")
        for mod, exp, act in failures:
            print(f"  {mod}\n    expected {exp}\n    actual   {act}")
        sys.exit(1)

    print(f"PASS: PRES-1 — {checked} non-scoped src/ modules byte-identical to v484 "
          f"(fork-point 8e87e640); scoped set {sorted(SCOPED)} excluded.")


if __name__ == "__main__":
    main()
