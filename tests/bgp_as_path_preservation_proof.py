#!/usr/bin/env python3
"""
bgp_as_path_preservation_proof.py -- REQ-BGPASPATH-PRES-1 (Phase 1b s4.11 WI-5).

Two halves, both lab-free (cassian-test-alone CI posture):

  P16 -- out-of-scope byte-identity. Every src/ module OUTSIDE
         {cassian_model.py, cassian_engine.py} is byte-identical to its
         post-s4.10-merge baseline (the s4.11 fork point,
         `git merge-base HEAD develop/phase1b`) via reproducible per-module
         SHA-256, plus a module-set-drift guard (denominator 14). This is the
         BL-1b4-1 reproducible regression instrument, NOT the founder-reserved
         composite per-module pin. cassian_tests.py is in the ENFORCED set
         (LD-D (a): byte-unchanged; the s4.11 absence-half is synthetic at the
         render boundary, not a runtime test path).

  P17 -- predecessor positive replay. One representative positive topology
         fixture for each pre-s4.11 invariant family (incl. s4.10 bgp_community
         via its set-gen positive fixture) resolves cleanly through the real
         resolve_topology seam, proving the 15th-type catalog addition did not
         newly reject any predecessor fixture. (Deployed verdict/output replay
         is covered by the cassian.yml "Project gate" step; this harness covers
         the lab-free resolve boundary where s4.11's model change lives.)

Scoped (modifiable by s4.11; excluded from P16 byte-identity enforcement):
  cassian_model.py, cassian_engine.py.

Mirrors bgp_community_preservation_proof.py (s4.10). No f-strings (version-port).
Exit 0 on all-pass; exit 1 (loud) on any drift, module-set change, or
predecessor resolve failure. Run from the repo root:
    python tests/bgp_as_path_preservation_proof.py
"""
import hashlib
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
_SRC = os.path.join(_ROOT, "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from preservation_manifest import MODULE_ROSTER

# Post-s4.10-merge per-module SHA-256 baseline. Authoritative source:
#   git show $(git merge-base HEAD develop/phase1b):src/<module>
# Generated at apply-time by the s4.11 WI-5 apply-script from the live
# merge-base; pinned static below for the cassian-test-alone CI posture.
# === FORK_BASELINE BEGIN ===
FORK_BASELINE = {
    "src/__init__.py": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "src/cassian.py": "2da8db410415bb4e77fc6da1e944ff0919a5b6c03e1e630d42a99e5e10cbc664",  # re-baselined from 588fbed5 (phase2 §4.5-b WI-F dead-code sweep (ensure_ip_tools import) + guardrail comment correction); orig cbc931d2
    "src/cassian_ai.py": "6900c52ea52f2a4a588b99478f10e967603b7a1a5f87b3b257878d4fde569361",
    "src/cassian_artifacts.py": "ae8a54302e4fa8fe2f89e3af0e1e16dcda0ff2ae7bc4a805b671f69029fbb04c",
    "src/cassian_candidate.py": "ec72a20cc6ff3bc564905d5956938d1ac9a05db24247dee1fe0b333508864fe0",  # re-baselined from 16d45dd7 (phase2 §4.5-g WI-4, the support-boundary line (T-3; BR-6) and the candidate parse's docstring contract (REQ-45G-29), touched module src/cassian_candidate.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 217d8f08 (phase2 §4.5-f WI-2 packet 1, the candidate contract, parser and validate (REQ-45F-8 to -16, -58), touched module src/cassian_candidate.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 7775a062 (undef remediation: _cand_misuse helper, vty import, cmd_test rebinds + scenarios reads, resolve_topology names); orig 93db9b61
    "src/cassian_catalogue.py": "3f73665b8de7f86df466030b1213e297501d260b0f9c9432ff51c8ddaf7012f3",  # Stage-1 gap item (d)(2) new module (WI-1 capability catalogue); enforced (REQ-S1D2-35; LD-9)
    "src/cassian_cli.py": "afabf2bde02be1a748fcc5f80690647ab8a3b4d0e0fcc98cc6eb1cb67b619f3f",  # re-baselined from c6666164 (phase2 §4.5-g WI-4, the --candidate-config help without 'atomic' (T-2; REQ-45G-27), touched module src/cassian_cli.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 8444617d (phase2 §4.4b WI-2, the flag --two-run-baseline-topology and --two-run's help for two modes, T-10 and T-11; the abbreviation --two-run- becomes ambiguous (REQ-44B-8, -35, -41), touched module src/cassian_cli.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 91002bfd (phase2 §4.5-f WI-7, docs and operator text: the --candidate-config help string names sonic/<node>.json (REQ-45F-49), touched module src/cassian_cli.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 9234f3fd (Stage-1 gap item (d)(2) WI-2: build_parser() factored out of main() and the checks command registered (REQ-S1D2-1, -19, -30; S1D2-S19-R2), touched module src/cassian_cli.py; named check DC v2.1 §14 item 8: No silent mutation introduced)
    "src/cassian_import.py": "ac72742f926201e810d73dd876fd075db1c7db94e411164ee0513f88c68db8d2",  # re-baselined from a5251a87 (§4.6 repair packet, rev 5 §10.10, RP-32 to RP-34: a string or key holding a lone surrogate rejected at exit 2 when its file is loaded, an endpoint name the file system cannot open rejected as a missing file, and a rendered 'router bgp' number Python cannot convert read as 'router bgp x' is, under the ruling of 2026-11-27 20:30 on HOLD-13, text 46-S10-R13, REQ-46-13, -38), touched module src/cassian_import.py; named check DC v2.1 §14 item 8: No silent mutation introduced; re-baselined from a5ccbaa0 (§4.6 repair packet, rev 5 §10.8, RP-25 to RP-27 and RP-29: a router_id that is not an IPv4 address, from the export or a rendered config, a device name holding ':', and a rendered config that cannot be read as UTF-8 text rejected at exit 2, and the nodes ordered by the device name as read, under the rulings of 2026-11-27 18:22 on HOLD-6, HOLD-7 and HOLD-9, texts 46-S10-R10 to -R12, REQ-46-13), touched module src/cassian_import.py; named check DC v2.1 §14 item 8: No silent mutation introduced; re-baselined from 6bc7b3f7 (§4.6 repair packet, rev 5 §10.3, RP-11 to RP-14: a device name that is not a string in either backend, a bundle address with no vrf key, and an entry of devices or bgp_sessions that is not an object rejected at exit 2 under rulings 3 and 4 of 2026-11-27, texts 46-S10-R4 to -R6 and the shipped text, REQ-46-13), touched module src/cassian_import.py; named check DC v2.1 §14 item 8: No silent mutation introduced; re-baselined from ad5b28db (§4.6 repair packet, rev 5 §10.2, RP-7 to RP-10 and RP-22 to RP-24: a non-string interface name, device reference or site.name, a list key that is not a list, and a router_id, a_ip or b_ip not a non-empty string rejected at exit 2 under ruling 2 and the rulings of 2026-11-27 17:37, texts 46-S10-R1 to -R3 and -R7 to -R9, REQ-46-13), touched module src/cassian_import.py; named check DC v2.1 §14 item 8: No silent mutation introduced; re-baselined from 6eea2d59 (§4.6 repair packet, rev 5 §10.1, RP-1 to RP-6: a padded interface name, static-route prefix or link address rejected as written in both backends under ruling 1 of 2026-11-27, REQ-46-10, -11, -12), touched module src/cassian_import.py; named check DC v2.1 §14 item 8: No silent mutation introduced; re-baselined from 6b5e677c (§4.6 stage 6 script 6-c: a contract site or cable end that is not a JSON object rejected at exit 2 under 46-S7-R2 and 46-S8-R4, the INVARIANT_ALLOWLIST comment's last sentence under 46-S7-R3, and a null or absent interface object in a bundle rejected under 46-S8-R1 and 46-S8-R3, REQ-46-13, -40, -47), touched module src/cassian_import.py; named check DC v2.1 §14 item 8: No silent mutation introduced; re-baselined from f6ff07b5 (§4.6 stage 6 script 6-0: REQ-46-49's wrong-layout message corrected under 46-S7-R1, REQ-46-49, -13), touched module src/cassian_import.py; named check DC v2.1 §14 item 8: No silent mutation introduced; re-baselined from a26ed151 (§4.6 stage 5 piece (ii) follow-up: 46-S5-R1 named at the reader's locator, its NetBox-side corrective action reworded, REQ-46-13), touched module src/cassian_import.py; named check DC v2.1 §14 item 8: No silent mutation introduced; re-baselined from c577d3e9 (§4.6 WI-1, WI-2, WI-3 stage 5 piece (ii): the netbox-dump reader, its load checks, filter and checks on kept objects, registered as a second backend under 46-S4-R2, REQ-46-35 to -54, -64 to -72), touched module src/cassian_import.py; named check DC v2.1 §14 item 8: No silent mutation introduced; re-baselined from d05d8a73 (§4.6 WI-1 stage 5 piece (i): the netbox-dump reader's key lists and filter values as literals, derived from the committed schema under 46-S4-R1, REQ-46-48, -69), touched module src/cassian_import.py; named check DC v2.1 §14 item 8: No silent mutation introduced; re-baselined from 604c8d8f (§4.6 WI-2, WI-3, WI-5, WI-7 stage 1: contract-backend checks and rejection messages, neighbour peer written as the far-end node name (F-11), route_present checks set aside, success block, REQ-46-1 to -28), touched module src/cassian_import.py; named check DC v2.1 §14 item 8: No silent mutation introduced; §4.14 new module, enforced (LD-8/LD-9)
    "src/cassian_nos_frr.py": "e6d6538636d5e340559606b99ddbdfcc728ae9ef0b584c4b8e4ea08aaf05baea",  # re-baselined from 4c4e6f9a (phase2 pre-main repairs WI-8, the reader of the EVPN session check also makes one neighbour read, when core asks for it (REQ-PMR-14; B27; LD-K), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from d3ca645d (phase2 pre-main repairs WI-7, the reader of advertised routes also gives the node's Established sessions of the IPv4 unicast family, when core asks for them (REQ-PMR-38; LD-I; B23, B24; rulings 20, 32), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 8ee6419b (phase2 pre-main repairs WI-3, a reply without a list of advertised routes, or with a key that is no prefix, is no answer, and the reader says what it got (REQ-PMR-10, -12; B11; row BL-P2-S1D2-58), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from df7f054f (phase2 §4.5-e addendum 01 packet 11, rule B27 (REQ-45E-82, -84 to -86; 45E-S21-R6, 45E-S23-R3), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from a3b5c6d9 (Stage-1 gap item (d)(2) WI-15 script 1a-ii: empty output from a JSON reader is no answer (S1D2-S10-R6; S1D2-S11-R3, -R4; S1D2-S10-R1), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from d037bc2f (Stage-1 gap item (d)(2) WI-15 script 1a: the JSON readers report output that is not JSON with probe_ok False, and FRR route_prefix takes probe_ok from the ip exit (S1D2-S9-R1, -R2; S1D2-S10-R1, -R3), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 8e303f0a (phase2 §4.5-d S30-R5 readiness packet (founder rulings S31-R10 to S31-R19 of 2026-10-16), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from b9b5bb53 (phase2 §4.5-d BL-P2-4.5c-229 fix (founder rulings S31-R3 of 2026-10-15, S31-R6 and S31-R7 of 2026-10-16), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 8ecb147b (phase2 §4.5-d H1-b3 script 1b (founder rulings A of 2026-09-25, D-1 and D-4 of 2026-09-30, Q-A, Q-B and Q13 a of 2026-10-01, and Q20-1 A and Q20-2 A of 2026-10-02), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 0b48fba1 (phase2 §4.5-d REQ-45D-33 early re-baseline at c619814 (founder ruling 2026-09-24), touched module src/cassian_nos_frr.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 898eb296 (§4.5-c WI-7: supplementary EVPN text collect leg, REQ-45C-14); §4.5-b new module (WI-B NOS provider structure); enforced (REQ-45b-13; LD-9)
    "src/cassian_nos_sonic.py": "9c1694db617e600b69d9f309a643eb1325046c37789d5a81cfa4346e6d743936",  # re-baselined from 21297ff7 (phase2 pre-main repairs WI-8, the reader of the EVPN session check also makes one neighbour read, when core asks for it, and its read-back asks for the peer's own line only for a session that the topology declares (REQ-PMR-14; B27; LD-K; PMR-S5-R1), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from db199453 (phase2 pre-main repairs WI-7, the reader of advertised routes also gives the node's Established sessions of the IPv4 unicast family, when core asks for them (REQ-PMR-38; LD-I; B23, B24; rulings 20, 32), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 00eab4db (phase2 pre-main repairs WI-5, `up` and a candidate apply wait until bgpd answers where BGP is declared, for at most 30 s (REQ-PMR-8, -9; B08 to B10; row BL-P2-4.5c-320), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 51e72ba2 (phase2 pre-main repairs WI-3, a reply without a list of advertised routes, or with a key that is no prefix, is no answer, and the reader says what it got (REQ-PMR-10, -12; B11; row BL-P2-S1D2-58), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from cb59596f (phase2 §4.5-g WI-15, fabric_leaf_bgp declared unsupported with its reason, and the candidate refusal's text on an EVPN leaf (REQ-45G-56, -57; T-24; BR-27; 45G-S15-R1, -R10), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from f2da2539 (phase2 §4.5-g WI-14, seven tokens declared unsupported with their reasons (REQ-45G-51 to -54; BR-23; 45G-S13-R2 to -R5, 45G-S14-R2), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from b6994a55 (phase2 §4.5-g WI-12 order (3), the SONiC provider's tcp, tcp_src and interface_state declarations (REQ-45G-43, -44, -49; T-6), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from f95c4598 (phase2 §4.5-g WI-2, `_fail` carries the five lines it writes, its exit code and the candidate leg's method to the caller (REQ-45G-23; G-LD-7 (a)), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from fc2d7625 (phase2 §4.5-f WI-3, the SONiC state profiles, the merge site, the argv rule and StateProfile (REQ-45F-35 to -37, -40), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 6157efe6 (phase2 §4.5-f WI-2 packet 3, B8 as ruled by 45F-S1-R5 (REQ-45F-22), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 3e879019 (phase2 §4.5-f WI-2 packet 2a, texts to 45F-S1-R1 and send entries to section 7 (REQ-45F-19, -28, -29, -31), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 0bc23d01 (phase2 §4.5-f WI-2 packet 2, compose, core's write and send, and apply (REQ-45F-14, -17 to -31), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from d06f92c5 (phase2 §4.5-f WI-2 packet 1, the candidate contract, parser and validate (REQ-45F-8 to -16, -58), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 63e7e17d (phase2 §4.5-f WI-1, the bytes path (REQ-45F-1 to -7), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 9bb96f0a (phase2 §4.5-e addendum 01 packet 13, rule B21's pre-push wait (REQ-45E-65; 45E-S24-R1 to -R4), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 1aa78429 (phase2 §4.5-e addendum 01 packet 9, rule B29 (REQ-45E-87; 45E-S21-R1 to -R4), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 1b9c4153 (phase2 §4.5-e addendum 01 packet 8, rules B22 and B26 (REQ-45E-76, -79 to -81, -86, -104; 45E-S13-R1 to -R6, 45E-S19-R2), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 60360e65 (phase2 §4.5-e addendum 01 packet 7, rule B25 (REQ-45E-78; 45E-S13-R1, 45E-S19-R1), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 7575bf05 (phase2 §4.5-e addendum 01 packet 6, rule B24 (REQ-45E-73 to -75, -77; 45E-S13-R1), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from c3359a43 (phase2 §4.5-e addendum 01 packet 5, rule B23 (REQ-45E-72, -84; 45E-S13-R1, 45E-S14-R1 to -R3), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from f3d772e5 (phase2 §4.5-e addendum 01 packet 4a, rule B21 (REQ-45E-67, -68; row 86, D24; 45E-S11-R4, -R5), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from ffb06aaf (phase2 §4.5-e addendum 01 packet 4, rule B21 (REQ-45E-65 to -71; 45E-S11-R1 to -R3), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 7c518f0d (phase2 §4.5-e addendum 01 packet 3, rules B18 to B20 (REQ-45E-58 to -64; 45E-S10-R1, -R2), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from c01fb736 (Stage-1 gap item (d)(2) WI-15 script 1a-ii: empty output from a JSON reader is no answer (S1D2-S10-R6; S1D2-S11-R3, -R4; S1D2-S10-R1), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from d612f835 (Stage-1 gap item (d)(2) WI-15 script 1a: the JSON readers report output that is not JSON with probe_ok False, and FRR route_prefix takes probe_ok from the ip exit (S1D2-S9-R1, -R2; S1D2-S10-R1, -R3), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from d7ed7cdf (phase2 §4.5-d readiness-wait packet BL-P2-4.5c-236 (founder rulings S37-R9, S37-R10 and S37-R13 of 2026-10-21), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 71b3235f (phase2 §4.5-d VM-6 within-boot packet REQ-45D-30 (founder rulings S37-R1 to S37-R3 of 2026-10-20), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from db7b3048 (phase2 §4.5-d BL-P2-4.5c-224 and -225 fix (founder rulings S29-R7 to S29-R9 of 2026-10-13), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 9ed99ffe (phase2 §4.5-d hosted packet REQ-45D-19/-20 (founder rulings S27-R4 and S27-R8 to S27-R12 of 2026-10-09), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from a7c212fa (phase2 §4.5-d H1-b3 script 2b-ii (founder rulings D-2 A of 2026-09-30 and Decision 2 of 2026-10-05), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 7d715dce (phase2 §4.5-d H1-b3 script 2b-i (founder rulings R2 of 2026-10-03 and Decision 2, Decision 3 i and the REQ-45D-2 render ruling ii of 2026-10-05), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from a3f904eb (phase2 §4.5-d H1-b3 script 1b (founder rulings A of 2026-09-25, D-1 and D-4 of 2026-09-30, Q-A, Q-B and Q13 a of 2026-10-01, and Q20-1 A and Q20-2 A of 2026-10-02), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 7306690b (phase2 §4.5-d H1-b3 script 1a (founder rulings A of 2026-09-25, D-3 and D-4 of 2026-09-30, and Q13 a, IPv6 I and B of 2026-10-01), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from b86372da (phase2 §4.5-d H1-b2 script 2 (founder rulings A of 2026-09-25, D2 A-prime of 2026-09-29 and 1 of 2026-09-29), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 765ad929 (phase2 §4.5-d H1-b2 script 1 (founder rulings A of 2026-09-25, D1 P1 and D2 A-prime of 2026-09-29, and the session-15 two-script split of 2026-09-29), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 775c7c54 (phase2 §4.5-d H1-b1 script 2 (founder rulings A of 2026-09-25, alpha of 2026-09-25, D1 of 2026-09-26 and A-prime of 2026-09-28), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 14180f56 (phase2 §4.5-d H1-b1 script 1 (founder rulings A of 2026-09-25 and D1 of 2026-09-26), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 12ba458e (phase2 §4.5-d REQ-45D-33 early re-baseline at c619814 (founder ruling 2026-09-24), touched module src/cassian_nos_sonic.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 0cd5bc21 (LD-45C-R36: REQ-45C-44(b) abort message names the key and its value), itself from 44aae825 (WI-3 REQ-45C-9: gated daemon observation on convergence_wait's timeout path; LD-45C-R4); §4.5-c new module (WI-1 SONiC provider); enforced (REQ-45C-39; LD-9)
    "src/cassian_nos_types.py": "e008ecdecfbeda54615585a11f831e50362dc64ff5acff11f32e731934ec14bf",  # re-baselined from a90f7510 (phase2 §4.5-f WI-3, the SONiC state profiles, the merge site, the argv rule and StateProfile (REQ-45F-35 to -37, -40), touched module src/cassian_nos_types.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 49246567 (phase2 §4.5-f WI-2 packet 1, the candidate contract, parser and validate (REQ-45F-8 to -16, -58), touched module src/cassian_nos_types.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 470ea87f (phase2 §4.5-d REQ-45D-33 early re-baseline at c619814 (founder ruling 2026-09-24), touched module src/cassian_nos_types.py; named check DC v2.1 §14 item 8: No silent mutation introduced); §4.5-b new module (WI-B NOS provider structure); enforced (REQ-45b-13; LD-9)
    "src/cassian_common.py": "0f5a326f3407811ba9afa8c449a15a9526e101a0ba258998b29bd633e48223bb",  # re-baselined from a0469a2a (phase2 §4.5-b WI-C1/C2 NOS-neutral re-homes + A-S6 provenance comment); orig a0469a2a
    "src/cassian_runtime_container.py": "971e36d6f8345b5e433fbdb05b20e217880f23b379b902704318c94cc6ea71f7",  # re-baselined from 2603f8fd (phase2 §4.5-f WI-1, the bytes path (REQ-45F-1 to -7), touched module src/cassian_runtime_container.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from c6d36548 (phase2 §4.5-d VM-3 ping-through packet, REQ-45D-26 (founder rulings S34-R1 to S34-R4 of 2026-10-19), touched module src/cassian_runtime_container.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 1863184e (phase2 §4.5-d BL-P2-4.5c-233 fix (founder rulings S33-R1 to S33-R5 of 2026-10-19), touched module src/cassian_runtime_container.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from b3e45fa2 (phase2 §4.5-b WI-C1 _normalize_prefix shim + WI-F ensure_ip_tools removal); orig b2a493f9
    "src/cassian_runtime_vm.py": "00d8fdc85499cd0e9a90aa58e1b4e72072547c0f00914a22244c22b93bb92be6",  # re-baselined from a4c48685 (phase2 §4.5-f WI-1, the bytes path (REQ-45F-1 to -7), touched module src/cassian_runtime_vm.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 3832ad07 (phase2 §4.5-d BL-P2-4.5c-32 rc=5 fix under founder rulings R1 and D-i (2026-09-24), touched module src/cassian_runtime_vm.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 865545e4 (phase2 §4.5-b WI-D2 node_runtime_map model-homing); orig 865545e4
    "src/cassian_state.py": "03cf85d424144f677c2b44eaf14768f50c40df06e4dc9b043ced5048618e19c9",  # re-baselined from 771d8c06 (phase2 §4.5-f WI-3, the SONiC state profiles, the merge site, the argv rule and StateProfile (REQ-45F-35 to -37, -40), touched module src/cassian_state.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from aec4d412 (phase2 §4.5-d REQ-45D-33 early re-baseline at c619814 (founder ruling 2026-09-24), touched module src/cassian_state.py; named check DC v2.1 §14 item 8: No silent mutation introduced)
    "src/cassian_tests.py": "d220c90c5a1c24b9453993ebaf61ce056a476e6283753b6bc586286ee37b4f0c",  # re-baselined from 1f37c25a (phase2 pre-main repairs WI-10, a packet capture is refused unless its target is a host given by node and iface, and a second start before a stop is refused, both with code 2 (REQ-PMR-19, -22; B36, B37; U-8, U-9), touched module src/cassian_tests.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from b48cf52f (phase2 pre-main repairs WI-9, the four refusals of a scenario id that the topology does not have are raised with code 2, their texts unchanged (PMR-S1-R2, PMR-S6-R1), touched module src/cassian_tests.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from ad898ee2 (phase2 pre-main repairs WI-1, a prefix is admitted only in its canonical form, by one rule in the model (REQ-PMR-1 to -5; rows BL-P2-4.5c-249, -352), touched module src/cassian_tests.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 162477ac (phase2 §4.5-g WI-14, validate_scenarios refuses prefix_blackhole and a packet capture on a vm-runtime node (REQ-45G-51, -52; T-15, T-16; 45G-S13-R2, -R3), touched module src/cassian_tests.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 92930995 (phase2 §4.5-g WI-3, T-9: the two failed lists of results.summary.txt name every entry, with no cap and no over-cap line (REQ-45G-24; G-LD-6), touched module src/cassian_tests.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from eebf128b (phase2 §4.5-e addendum 01 packet 12, rule B28 (REQ-45E-83; 45E-S21-R6, 45E-S23-R3 and -R5), touched module src/cassian_tests.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from d977b4b1 (phase2 §4.5-d BL-P2-4.5c-216 fix (founder rulings S30-R13, S30-R18 and S30-R20 of 2026-10-14), touched module src/cassian_tests.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from b8dc8534 (phase2 §4.5-c Unit B: wait_for_bgp gate predicate + LD-45C-R10 header import; LD-45C-R9/R10/R11); prior dd56046b; orig ba0a1f36
    "src/cassian_two_run.py": "7fdd9f120d7a9e020334d029e20567c417c85832e360769265bfba5942558364",  # re-baselined from 24818cbe (phase2 §4.4b WI-9, BR-15: a two-run half whose results.json its own run did not write is a hard failure, T-9, in both modes (REQ-44B-38, -39; R-2), touched module src/cassian_two_run.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 02b4c92c (phase2 §4.4b WI-3, the keys relation and nos_substitutions in comparability and T-12's summary lines, in the second mode only (REQ-44B-17, -18, -20, -22), touched module src/cassian_two_run.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 564ebdfd (phase2 §4.4b WI-2, the second two-run mode's entry, pre-flight and post-run call site of the relation, T-3 to T-8 (REQ-44B-6, -10, -11, -13 to -15; BR-2, BR-9), touched module src/cassian_two_run.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from 4cc0bebc (phase2 §4.4b WI-1, the logical-topology relation and its two constants (REQ-44B-1 to -7), touched module src/cassian_two_run.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from a6432665 (phase2 §4.5-f WI-2 packet 1, the candidate contract, parser and validate (REQ-45F-8 to -16, -58), touched module src/cassian_two_run.py; named check DC v2.1 §14 item 8: No silent mutation introduced); re-baselined from cfafdfa6 (phase2 4.4 F-1 canonical serializer); orig 694f4e0d
}
# === FORK_BASELINE END ===

# s4.11 scoped set -- modifiable; excluded from byte-identity enforcement.
SCOPED = {"src/cassian_model.py", "src/cassian_engine.py"}
ALLOWED_NEW = set()  # #2 bgp_as_path: no allowed-new; cassian_import is enforced

# P17 -- one representative positive fixture per pre-s4.11 invariant family
# (incl. s4.10 bgp_community via its set-gen positive fixture).
PREDECESSOR_FIXTURES = [
    "bgp_med_equals.yaml",          # s4.5 bgp_med_equals (route-map set-block)
    "bgp_localpref_equals.yaml",    # s4.5 bgp_localpref_equals (route-map set-block)
    "route_advertised_to.yaml",     # s4.4 route_advertised_to
    "evpn_bgp_session_up.yaml",     # s4.1 bgp_session_up (evpn variant)
    "evpn_mac_route_present.yaml",  # evpn mac-route
    "evpn_vni_route_present.yaml",  # evpn vni-route
    "ospf_neighbor_up.yaml",        # ospf_neighbor_up
    "interface_state_up.yaml",      # interface_state
    "bgp_community_set_gen.yaml",   # s4.10 bgp_community (positive set-gen fixture)
]


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _p16(checks):
    src = os.path.join(_ROOT, "src")
    if not os.path.isdir(src):
        print("FAIL: run from the repo root (src/ not found)")
        checks.append(("P16 src/ present", False))
        return
    head = set("src/" + n for n in os.listdir(src) if n.endswith(".py"))
    # module-set drift read from the roster (bidirectional; LD-9 leg).
    added, removed = head - MODULE_ROSTER, MODULE_ROSTER - head
    set_ok = True
    if added:
        print("FAIL: src/ modules absent from the module roster (unregistered): " + str(sorted(added)))
        set_ok = False
    if removed:
        print("FAIL: rostered src/ modules missing at HEAD: " + str(sorted(removed)))
        set_ok = False
    checks.append(("P16 module-set matches roster (denom " + str(len(MODULE_ROSTER)) + ")", set_ok))

    # enforced set derived FROM THE ROSTER (not baseline keys); a rostered-enforced
    # module absent from the baseline fails loud, never skipped, never auto-baselined.
    enforced_set = MODULE_ROSTER - SCOPED - ALLOWED_NEW
    unbaselined = sorted(m for m in enforced_set if m not in FORK_BASELINE)
    if unbaselined:
        print("FAIL: re-baseline required (rostered + enforced, absent from baseline): " + str(unbaselined))
    checks.append(("P16 all enforced modules baselined (F-1 re-baseline guard)", not unbaselined))

    enforced = 0
    drift_ok = True
    for mod in sorted(enforced_set):
        if mod not in FORK_BASELINE:
            continue
        enforced += 1
        actual, expected = _sha256(os.path.join(_ROOT, mod)), FORK_BASELINE[mod]
        if actual != expected:
            print("FAIL: P16 drift " + mod)
            print("        expected " + expected)
            print("        actual   " + actual)
            drift_ok = False
    checks.append(("P16 non-scoped byte-identity vs baseline (" + str(enforced)
                   + " enforced, {model,engine} scoped)", drift_ok and enforced >= 11))


def _p17(checks):
    import yaml
    import cassian_common as _cc
    _cc._QUIET_DIE = True  # mirror cmd_validate: die -> SystemExit(str(msg))
    import cassian_model as cm

    topo_dir = os.path.join(_ROOT, "topologies")
    resolved_count = 0
    for fx in PREDECESSOR_FIXTURES:
        path = os.path.join(topo_dir, fx)
        if not os.path.isfile(path):
            checks.append(("P17 " + fx + " present", False))
            continue
        ok = True
        try:
            with open(path, "r", encoding="utf-8") as f:
                topo = yaml.safe_load(f)
            cm.resolve_topology(topo)
        except SystemExit as e:
            ok = False
            print("FAIL: P17 " + fx + " newly REJECTED at resolve: " + str(e))
        except Exception as e:
            ok = False
            print("FAIL: P17 " + fx + " resolve raised " + type(e).__name__ + ": " + str(e))
        if ok:
            resolved_count += 1
        checks.append(("P17 " + fx + " resolves clean", ok))
    # non-vacuity guard: the curated predecessor set must actually have run
    checks.append(("P17 non-vacuity (>=7 predecessor fixtures resolved clean)",
                   resolved_count >= 7))


def main():
    checks = []
    _p16(checks)
    _p17(checks)
    for name, ok in checks:
        print(("PASS" if ok else "FAIL") + "  " + name)
    failed = [n for n, ok in checks if not ok]
    if failed:
        print("\nPRESERVATION FAIL: " + str(len(failed)) + " check(s): " + "; ".join(failed))
        sys.exit(1)
    print("\nRESULT: PASS -- " + str(len(checks))
          + " checks: P16 out-of-scope byte-identity (denom 14) + P17 predecessor resolve intact.")
    sys.exit(0)


if __name__ == "__main__":
    main()
