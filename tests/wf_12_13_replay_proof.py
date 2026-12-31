#!/usr/bin/env python3
"""wf_12_13_replay_proof.py — §4.12 WI-3 fold (BL-1b3-1) PO-B3-fold.

A committed, CI-safe, LAB-FREE WF-12/13 byte-identity replay regression. Replaces
the §4.3 PO-2 leg that ran through `verify_phase1.sh` (a lab deploy) and so was not
reproducible from committed artifacts (BL-§4.3-V1 / Finding B). TM-CI-1 preserved.

  REQ-WF-12  cassian `test` TEST-path render is byte-identical on replay.
  REQ-WF-13  existing declared-tests `wait_for` types (ping/tcp/route_prefix) render
             byte-identical; the legacy block is drift-guarded against a committed golden.
  TM-CI-1    the regression is lab-free; `verify_phase1.sh` is reintroduced nowhere;
             this proof is itself wired into the public CI gate.
  REQ-45E-15 (§4.5-e, ER-5, BL-P2-4.5c-64) the lockstep is two-directional: every
             listed proof appears in the gate, and every `python tests/<name>_proof.py`
             invocation in the gate is named in this file's lists.
  REQ-45F-46 (§4.5-f WI-6, BL-P2-4.5c-270 (1)) the reverse direction also reads
             `python3.<minor> tests/...` and flagged (`python -B tests/...`) invocations,
             and the item's new proofs are listed.
  REQ-45F-48 (§4.5-f WI-6) the docs step S8 is listed, strict, and uses the gate's own
             Python setup, with no interpreter of its own.

Method (PBE-1b-8): render the real cassian_tests surfaces over committed synthetic
fixtures, twice, and assert byte-identity; non-vacuity guards against a trivial
constant. No container, no `cassian up/test/down`, no `verify_phase1.sh`.

Run:  PYTHONPATH=src python3 tests/wf_12_13_replay_proof.py
"""
import copy
import pathlib
import re
import sys
import tempfile

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import cassian_tests as ct  # noqa: E402

checks: list[tuple[str, bool]] = []


def check(name: str, ok: object) -> None:
    checks.append((name, bool(ok)))


# ----- lab-free TEST-path render harness (same approach as the WI-1 b6 proof) -----
def _render_summary(results: dict, lab: str = "wf12demo") -> str:
    tmp = pathlib.Path(tempfile.mkdtemp()) / f"clab-{lab}"
    tmp.mkdir(parents=True, exist_ok=True)
    orig = ct.lab_dir
    try:
        ct.lab_dir = lambda _l: tmp
        return ct.write_test_summary_artifact(lab, results).read_text(encoding="utf-8")
    finally:
        ct.lab_dir = orig


# ===== Committed fixtures =====
# WF-13: declared-tests scenario path exercising the legacy ping/tcp/route_prefix block.
SCEN = {
    "scenarios": [
        {"id": "s1", "verdict": "pass", "steps": [
            {"type": "run", "ref": "t_core"},
            {"type": "wait_for", "wait_for": {"type": "ping", "from": "h1", "to": "h2", "expect": "ok"}},
            {"type": "wait_for", "wait_for": {"type": "tcp", "from": "h1", "to_ip": "10.0.0.2", "expect": "open"}},
            {"type": "wait_for", "wait_for": {"type": "route_prefix", "from": "r1", "to": "10.0.0.0/24", "expect": "present"}},
            {"type": "fault", "action": "link_down", "target": "r1-r2"},
        ]},
        {"id": "s2", "verdict": "pass", "steps": [
            {"type": "wait_for", "wait_for": {"type": "ping", "from": "h2", "to": "h1", "expect": "ok"}},
        ]},
    ]
}
# WF-12: TEST-path summary fixture.
TEST = {"result": "pass", "topology": {"name": "wf12demo"},
        "tests": [{"name": "t1", "verdict": "pass"}, {"name": "t2", "verdict": "pass"}],
        "scenarios": [{"id": "s1", "verdict": "pass"}]}

# ----- REQ-WF-13: declared-tests render replay byte-identity -----
r1 = ct._render_scenarios_summary(copy.deepcopy(SCEN))
r2 = ct._render_scenarios_summary(copy.deepcopy(SCEN))
check("REQ-WF-13 scenarios render is byte-identical on replay", r1 == r2)

# ----- REQ-WF-13: legacy ping/tcp/route_prefix lines drift-guarded (committed golden) -----
GOLDEN_LINES = [
    "    [1] run test=t_core",
    "    [2] wait_for ping h1->h2 expect=ok",
    "    [3] wait_for tcp h1->10.0.0.2 expect=open",
    "    [4] wait_for route_prefix r1->10.0.0.0/24 expect=present",
    "    [5] fault link_down r1-r2",
]
_r1_lines = r1.splitlines()
for gl in GOLDEN_LINES:
    check(f"REQ-WF-13 golden line preserved: {gl.strip()}", gl in _r1_lines)
check("REQ-WF-13 scenario headers rendered", "scenario s1: PASS" in r1 and "scenario s2: PASS" in r1)

# ----- REQ-WF-12: TEST-path summary render replay byte-identity -----
t1 = _render_summary(copy.deepcopy(TEST))
t2 = _render_summary(copy.deepcopy(TEST))
check("REQ-WF-12 TEST-path summary is byte-identical on replay", t1 == t2)

# ----- Non-vacuity: distinct input -> distinct render (not a trivial constant) -----
SCEN_ALT = copy.deepcopy(SCEN)
SCEN_ALT["scenarios"][0]["steps"][1]["wait_for"]["to"] = "h9"  # ping target h2 -> h9
check("NV WF-13 distinct scenario input -> distinct render",
      ct._render_scenarios_summary(SCEN_ALT) != r1)
TEST_ALT = copy.deepcopy(TEST)
TEST_ALT["tests"] = [TEST_ALT["tests"][0]]  # 2 declared tests -> 1; changes "Tests executed: N"
check("NV WF-12 distinct test input -> distinct render", _render_summary(TEST_ALT) != t1)

# ----- TM-CI-1: lab-free CI posture preserved + this regression is CI-wired -----
gate = (ROOT / ".github" / "workflows" / "cassian.yml").read_text(encoding="utf-8")
# REQ-45E-15: every name this file lists, gathered as each loop checks it, so the
# reverse direction below compares the gate against the declared list (never a
# list derived from the workflow).
LISTED: list[str] = []
check("TM-CI-1 verify_phase1.sh reintroduced nowhere in cassian.yml",
      "verify_phase1.sh" not in gate)
check("TM-CI-1 scripts/verify_phase1.sh absent from the repo",
      not (ROOT / "scripts" / "verify_phase1.sh").exists())
check("fold is CI-wired: wf_12_13_replay_proof.py present in the gate",
      "wf_12_13_replay_proof.py" in gate)
LISTED.append("wf_12_13_replay_proof.py")

# §4.5-b (REQ-45b-18 / §14.4 conditional entry): the three NOS provider-structure
# proofs are gate-wired in lockstep with the cassian.yml step that runs them.
for _p in ("nos_leaf_import_proof.py", "nos_deny_by_default_proof.py",
           "nos_census_instrument.py"):
    check(f"§4.5-b proof is CI-wired: {_p} present in the gate", _p in gate)
    LISTED.append(_p)

# §4.5-c (§14.4 conditional lockstep; Ledger BL-P2-4.5c-11): the four lab-free
# SONiC base-lifecycle proofs are gate-wired in lockstep with the cassian.yml
# step that runs them. A proof that never gates enforces nothing.
# Coverage limit (PBE-P2-8), stated rather than implied: this is a substring test
# over cassian.yml. It proves each proof is NAMED in the gate. It does NOT prove
# the step executes, that the runner reaches it, or that the proof passes.
for _p in ("sonic_leaf_import_proof.py", "sonic_configgen_determinism_proof.py",
           "sonic_provision_supply_proof.py", "sonic_image_lifecycle_proof.py",
           "sonic_lifecycle_proof.py", "sonic_status_probe_sequence_proof.py",
           "wheel_import_proof.py", "reconfigure_clean_state_proof.py",
           "sonic_provision_readiness_gate_proof.py",
           "sonic_nos_ready_proof.py",
           "evpn_collection_migration_proof.py",
           "cmd_evidence_derivation_differential_proof.py",
           "sonic_unsupported_capability_disposition_proof.py",
           "sonic_endpoint_recognition_proof.py",
           "sonic_routing_mode_precondition_proof.py",
           # §4.5-c WI-3 packet 4b-iii: CI-wired by the (VM) steps.
           "sonic_precheck_proof.py",
           # §4.5-c WI-3 packet 5b: the scenario wait_for_bgp legs
           # (REQ-45C-10/-30), CI-wired by the (VM) steps.
           # LD-45C-R14 R4, §14.4 conditional lockstep.
           "sonic_wait_for_bgp_proof.py",
           # §4.5-c WI-1 packet 2 C2: the preconfigured-mode proof. Created in
           # packet 1 and left unwired (BL-P2-4.5c-109); LD-45C-R27 R1 assigns
           # the wiring to packet 2 and R2 requires this lockstep entry as its
           # price. Three cassian.yml steps run it -- the lab-free harness, the
           # row-4 mode4 arm and the row-26 req26 arm (LD-45C-R30 R2) -- and
           # this substring test proves only that the NAME appears, per the
           # coverage limit stated above.
           "sonic_preconfigured_proof.py"):
    check(f"§4.5-c proof is CI-wired: {_p} present in the gate", _p in gate)
    LISTED.append(_p)

# §4.5-d (REQ-45D-27; founder ruling (B), 2026-09-24): §4.5-d's hosted proofs
# are gate-wired in lockstep with the cassian.yml steps that run them, in a
# section loop of their own beside §4.5-b's and §4.5-c's, so each check names
# the section that owns the proof. Coverage limit (PBE-P2-8), as stated for
# §4.5-c above: this substring test proves each proof is NAMED in the gate; it
# does NOT prove the step executes, that the runner reaches it, or that the
# proof passes.
for _p in ("sonic_exec_allowlist_proof.py",   # H1-a2-ii, REQ-45D-5
           "vm_guest_probe_rc5_proof.py",    # S7, BL-P2-4.5c-32 (R1/D-i)
           "sonic_observation_kinds_proof.py",  # H1-b1 script 1, REQ-45D-1/-8/-9/-10/-15/-16
           "sonic_observed_state_render_proof.py",  # H1-b1 script 2, REQ-45D-21 (ruling (i))
           "exec_rule_parity_proof.py",       # H1-a2-ii, REQ-45D-6/-7
           "route_prefix_seam_parity_proof.py",  # H1-b3 script 1b, REQ-45D-2 (ruling Q-B)
           "evpn_precheck_mac_poll_proof.py",  # S24-R5, BL-P2-4.5c-53 (S25-R4)
           "evpn_rr_next_hop_self_proof.py",  # S26-R8/R9, BL-P2-4.5c-219 (S25-R5)
           "sonic_ospf_unsupported_proof.py",  # S27-R4, REQ-45D-17
           "wf_added_steps_if_key_proof.py",  # S27-R4, REQ-45D-28
           "sonic_status_collect_proof.py",  # S27-R4, REQ-45D-19/-20 (lab-free legs)
           "sonic_bgp_session_live_proof.py",  # S29-R1, row 15, REQ-45D-1/-8/-16/-19 (VM)
           "sonic_rib_collection_live_proof.py",  # S29-R6, row 8, REQ-45D-2/-11/-12 (VM)
           "frr_nos_ready_proof.py",  # S31-R10 to S31-R19, S30-R5 readiness packet
           "results_tamper_check_bundle_proof.py",  # S32-R3, BL-P2-4.5c-230 (tamper seal)
           "frr_address_step_window_proof.py",  # S33-R4, BL-P2-4.5c-233 (address-step window)
           "sonic_ping_through_proof.py",  # S34-R1 to S34-R4, row 10, REQ-45D-3/-4/-26 (VM)
           "sonic_exec_live_proof.py",  # S35-R1 to S35-R6, row 9, REQ-45D-5 (VM)
           # S36-R1 to S36-R3, row 11, REQ-45D-19/-20 (VM): the (VM) step's invocation;
           # the file name alone is already named, by its lab-free step, above
           "sonic_status_collect_proof.py live topologies/sonic-status-collect.yaml",
           "sonic_within_boot_reprovision_proof.py",  # S37-R1 to S37-R3, row 13, REQ-45D-30 (VM)
           "sonic_init_cfg_layering_proof.py",  # S37-R4, row 12, REQ-45D-29 (VM)
           "sonic_grey_failure_proof.py"):  # S37-R5, S37-R6, S37-R14, row 14, REQ-45D-22 (VM)
    check(f"§4.5-d proof is CI-wired: {_p} present in the gate", _p in gate)
    LISTED.append(_p)

# Stage-1 gap item (d)(2) (handover WI-9, Am-1; founder rulings of 2026-10-27): the item's
# hosted proofs are gate-wired in lockstep with the cassian.yml steps that run them, in a
# section loop of their own. HS-7 is entered with WI-13 (ruling D4); WI-9 adds HS-1 to HS-6.
# Coverage limit (PBE-P2-8), as stated for §4.5-c above: this substring test proves each
# proof is NAMED in the gate; it does NOT prove the step executes, that the runner reaches
# it, or that the proof passes. Since §4.5-e it is also two-directional (REQ-45E-15,
# BL-P2-4.5c-64): the reverse check below reds a gate step that runs a proof no list names.
for _p in ("probe_unusable_verdict_proof.py",  # HS-7, WI-13, PO-30 (ruling D4)
           "unusable_read_sweep_proof.py",  # HS-8, WI-15 script 2, PO-32 (S1D2-S18-R1)
           "checks_catalogue_drift_proof.py",  # HS-1, WI-9 step A (REQ-S1D2-15, -29)
           "checks_catalogue_coherence_proof.py",  # HS-2, WI-9 step B
           "checks_param_conformance_proof.py",  # HS-3, WI-9 step A
           "checks_command_surface_proof.py",  # HS-4, WI-9 step B
           "checks_readonly_ai_free_proof.py",  # HS-5, WI-9 step B
           "cli_surface_preservation_proof.py"):  # HS-6, WI-9 step B
    check(f"(d)(2) proof is CI-wired: {_p} present in the gate", _p in gate)
    LISTED.append(_p)

# §4.5-e (REQ-45E-15; ER-5; BL-P2-4.5c-64, discharged by this change): the lockstep is
# two-directional. The proofs the gate ran before §4.5-b's loop existed are entered here,
# by the section whose step runs them, so every invocation is named. Coverage limit
# (PBE-P2-8): the reverse direction's pattern, and what lies outside it, is stated at
# _INVOKED_RE below (widened by §4.5-f WI-6, REQ-45F-46).
for _s, _p in (
        ("§4.1", "bl6_observed_state_absence_render_proof.py"),
        ("§4.3", "bl_h3_8_scenarios_summary_existing_type_render_proof.py"),
        ("§4.4", "h53_resolve_interface_existence_proof.py"),
        ("§4.4", "h57_scenario_invariant_dispatch_generalization_proof.py"),
        ("§4.7", "udi_validate_rejection_proof.py"),
        ("§4.7", "udi_guardrail_uniformity_proof.py"),
        ("§4.7", "udi_dispatch_parity_proof.py"),
        ("§4.7", "udi_assertion_eval_proof.py"),
        ("§4.7", "udi_four_quadrant_proof.py"),
        ("§4.7", "udi_replay_determinism_proof.py"),
        ("§4.7", "udi_render_boundary_proof.py"),
        ("§4.7", "udi_blast_radius_coverage_proof.py"),
        ("§4.7", "udi_preservation_proof.py"),
        ("§4.8", "tag_validate_rejection_proof.py"),
        ("§4.8", "tag_selector_proof.py"),
        ("§4.8", "tag_nonexec_schema_proof.py"),
        ("§4.8", "tag_authority_parity_proof.py"),
        ("§4.8", "tag_schema_invariance_proof.py"),
        ("§4.8", "tag_replay_determinism_proof.py"),
        ("§4.8", "tag_nonexec_render_boundary_proof.py"),
        ("§4.8", "tag_preservation_proof.py"),
        ("§4.9", "ai_change_reference_case_proof.py"),
        ("§4.10", "bgp_community_validate_rejection_proof.py"),
        ("§4.10", "bgp_community_catalog_coherence_proof.py"),
        ("§4.10", "bgp_community_set_gen_proof.py"),
        ("§4.10", "bgp_community_eval_match_proof.py"),
        ("§4.10", "bgp_community_four_quadrant_proof.py"),
        ("§4.10", "bgp_community_authority_parity_proof.py"),
        ("§4.10", "bgp_community_replay_determinism_proof.py"),
        ("§4.10", "bgp_community_render_boundary_proof.py"),
        ("§4.10", "bgp_community_preservation_proof.py"),
        ("§4.10", "expf_four_quadrant_catalog_proof.py"),
        ("§4.11", "bgp_as_path_validate_rejection_proof.py"),
        ("§4.11", "bgp_as_path_catalog_coherence_proof.py"),
        ("§4.11", "bgp_as_path_eval_match_proof.py"),
        ("§4.11", "bgp_as_path_four_quadrant_proof.py"),
        ("§4.11", "bgp_as_path_authority_parity_proof.py"),
        ("§4.11", "bgp_as_path_replay_determinism_proof.py"),
        ("§4.11", "bgp_as_path_render_boundary_proof.py"),
        ("§4.11", "bgp_as_path_preservation_proof.py"),
        ("§4.12", "b6_pass_scope_render_proof.py"),
        ("§4.12", "b6_13bc_seam_preservation_proof.py"),
        ("§4.12", "h54_doctor_ip_j_probe_proof.py"),
        ("§4.13", "audit_evidence_schema_format_proof.py"),
        ("§4.13", "audit_tamper_check_replay_proof.py"),
        ("§4.13", "audit_release_version_determinism_proof.py"),
        ("§4.13", "audit_baseline_diff_determinism_proof.py"),
        ("§4.13", "audit_intent_input_sufficiency_proof.py"),
        ("§4.13", "audit_intent_verdict_invariance_proof.py"),
        ("§4.13", "audit_self_contained_interpretation_proof.py"),
        ("§4.13", "audit_unverifiable_render_boundary_proof.py"),
        ("§4.13", "audit_seam_preservation_proof.py"),
        ("§4.13", "audit_nonscoped_preservation_proof.py"),
        ("§4.14", "importer/importer_behavior_proof.py"),
        ("§4.14", "importer/backend_seam_proof.py"),
        ("§4.14", "importer/preservation_proof.py"),
        ("§4.6", "importer/import_deploy_proof.py"),
        ("Phase 2 §4.4", "two_run_injected_difference_proof.py"),
        ("Phase 2 §4.4", "two_run_verdict_substitution_proof.py"),
        ("Phase 2 §4.4", "two_run_config_vs_behaviour_proof.py"),
        ("Phase 2 §4.4", "two_run_canonical_serialization_proof.py"),
        ("Phase 2 §4.4", "two_run_real_run_positive_proof.py"),
        ("R-O1", "vm_runtime_validate_rejection_proof.py")):
    check(f"{_s} proof is CI-wired: {_p} present in the gate", _p in gate)
    LISTED.append(_p)

# §4.5-e base: the proofs its own CI steps run (handover §6.7.4), one entry per step, entered
# with the step (REQ-45E-15).
for _p in ("wf_additions_only_proof.py",  # WI-3, REQ-45E-14, §6.7.4 row 2
           "substrate_target_preservation_proof.py",  # WI-3, REQ-45E-16, §6.7.4 row 3
           # WI-5, REQ-45E-29 to -36, §6.7.4 row 1: the EVPN-on-FRR family step (the row-4 hosted step
           # runs `cassian up`/`test`, no proof file)
           "evpn_authority_parity_proof.py",
           "evpn_catalog_coherence_proof.py",
           "evpn_eval_match_proof.py",
           "evpn_four_quadrant_proof.py",
           "evpn_render_boundary_proof.py",
           "evpn_replay_determinism_proof.py",
           "evpn_validate_rejection_proof.py",
           "evpn_gen_proof.py"):
    check(f"§4.5-e proof is CI-wired: {_p} present in the gate", _p in gate)
    LISTED.append(_p)
# §4.5-e addendum 01: the LIVE proof's CI step (§6.7.2; REQ-45E-90, -99, -101), entered with the step
# (REQ-45E-15). The gate replay step after it (45E-S25-R4) runs `cassian replay`, no proof file.
for _p in ("sonic_evpn_collection_live_proof.py",):
    check(f"§4.5-e addendum 01 proof is CI-wired: {_p} present in the gate", _p in gate)
    LISTED.append(_p)
# §4.5-f WI-4 (handover §14.1 S6; founder ruling 45F-S2-R1): the two proofs C2's step runs, entered with
# the step (REQ-45E-15). WI-6 enters the other §4.5-f proofs and the two invocation forms (REQ-45F-46).
for _p in ("sonic_two_run_live_proof.py", "sonic_candidate_apply_live_proof.py"):
    check(f"§4.5-f WI-4 proof is CI-wired: {_p} present in the gate", _p in gate)
    LISTED.append(_p)
# §4.5-f WI-6 (handover §6.7.2, §14.1 S1 to S5 and S8; REQ-45F-46, -48; founder ruling 45F-S2-R1): the item's
# other new proofs, entered with the steps that run them (REQ-45E-15). S5 runs P-3's VM leg (listed above, at WI-4)
# and P-4's. The docs step S8 runs no proof file; its build command is listed whole, so a gate without the step, or
# with a build that is not strict, turns this check red (REQ-45F-48: "P-8 lists it").
for _p in ("vm_guest_copy_proof.py",  # P-1, S1, REQ-45F-1 to -7
           "sonic_candidate_contract_proof.py",  # P-2, S2, REQ-45F-8 to -16, -53, -58
           "sonic_state_capture_proof.py",  # P-4, S4 (--lab-free) and S5 (--vm-run), REQ-45F-35 to -40
           "mkdocs build --strict"):  # S8, REQ-45F-48
    check(f"§4.5-f WI-6 entry is CI-wired: {_p} present in the gate", _p in gate)
    LISTED.append(_p)
# §4.4b WI-6 (handover §6.7.2, §14.1 M-6 and M-8; REQ-44B-28, -43; PO-14, PO-17): the item's one proof, entered
# with the two steps that run it (REQ-45E-15), each invocation listed whole, and the VM step's `rm -rf` and `mv`
# lines listed whole, as §4.5-f's block lists its docs build. A gate without either step, or whose VM step no
# longer clears the bundle paths first or moves the first planted bundle aside (a copy in its place), turns this
# check red.
for _p in ("two_run_baseline_topology_proof.py --lab-free",  # the lab-free step, C-1
           "two_run_baseline_topology_proof.py --vm-bundles",  # the VM step, C-2
           'rm -rf "$EQ" "$PL" "$RUN1"',  # the VM step: no earlier bundle at a path the proof reads
           'mv "$PL" "$RUN1"'):  # the VM step: the first planted bundle moved aside before the second run
    check(f"§4.4b WI-6 entry is CI-wired: {_p} present in the gate", _p in gate)
    LISTED.append(_p)

# §4.5-g WI-8 (handover §6.7.2, §14.1 CI; REQ-45G-1 to -5, -50; PO-10 to PO-13): script 3, entered with the two
# steps that run it (REQ-45E-15), each invocation listed whole, and the VM step's gate replay of the passing
# half (REQ-45G-5). A gate without either step, or whose VM step no longer runs one of the three legs or the
# replay, turns this check red.
for _p in ("contrib_sonic_proof.py --lab-free",  # the lab-free step
           "contrib_sonic_proof.py --vm-live",  # the VM step: PO-13 on the passing half's live guest
           "contrib_sonic_proof.py --vm-runs",  # the VM step: PO-10 to PO-12 on both halves' runs
           'replay "$PR" --gate --verify-results'):  # the VM step: the passing half's replay
    check(f"§4.5-g WI-8 entry is CI-wired: {_p} present in the gate", _p in gate)
    LISTED.append(_p)

# §4.5-g WI-12 order (4) (45G-S11-R1; PO-18 m; LD-3): the VM step runs the pair's scenario alone on the live passing
# lab before the declared run, moves the files that run writes aside, and hands its results.json to --vm-runs. A
# gate whose VM step no longer runs the scenario there, moves one of the three aside or hands the results on turns
# this check red.
for _p in ("test sonic-proof-passing --scenario s1_reaches_r1_bgp_port",  # the scenario alone, on the live lab
           'mv "$PR/results.json" "$SC/results.json"',  # what the scenario's run writes, moved aside
           'mv "$PR/results.summary.txt" "$SC/results.summary.txt"',
           'mv "$PR/artifacts/blast-radius/blast_radius.json" "$SC/blast_radius.json"',
           'contrib_sonic_proof.py --vm-runs "$PR" labs/clab-sonic-proof-failing "$SC/results.json"'):  # leg m
    check(f"§4.5-g WI-12 order (4) entry is CI-wired: {_p} present in the gate", _p in gate)
    LISTED.append(_p)

# §4.5-g WI-10 (handover §6.7.2, §14.1 CI; REQ-45G-24, -37, -39; PO-5, PO-8): PO-5's proof, which WI-3 landed, and
# script 2, entered with the two lab-free steps that run them (REQ-45E-15). Each is read as its invocation, since
# the step's name also carries the file name. A gate that no longer runs either turns this check red.
for _p in ("summary_failed_list_proof.py",  # PO-5, REQ-45G-24
           "nos_support_surface_proof.py"):  # script 2: PO-8; PO-9's legs as they land
    check(f"§4.5-g WI-10 entry is CI-wired: python tests/{_p} present in the gate", f"python tests/{_p}" in gate)
    LISTED.append(_p)

# Phase 2 pre-main repairs (handover §14.2, Annex A S-21; REQ-PMR-31; PO-19): the item's new proofs, each entered with
# the lab-free step that runs it (REQ-45E-15), and read as its invocation: a whole line of the gate, because the first
# name also begins the second's line, and the hosted step would answer for a lab-free one that is gone.
def _gate_runs(line: str, text: str) -> bool:
    return line in [_l.strip() for _l in text.splitlines()]


for _p in ("scenario_isolation_proof.py",  # PO-10 to -13, -16, -20, lab-free
           "scenario_isolation_proof.py --hosted",  # PO-11's leg on an FRR lab
           "prefix_canonical_rejection_proof.py"):  # PO-1, PO-2
    check(f"Phase 2 pre-main repairs entry is CI-wired: python tests/{_p} is a line of the gate",
          _gate_runs(f"python tests/{_p}", gate))
    LISTED.append(_p)
_gate_nv19 = "".join(_l for _l in gate.splitlines(keepends=True) if _l.strip() != "python tests/scenario_isolation_proof.py")
check("NV PO-19 a gate that runs only the hosted leg of the isolation proof reds the lab-free entry",
      _gate_runs("python tests/scenario_isolation_proof.py --hosted", _gate_nv19)
      and not _gate_runs("python tests/scenario_isolation_proof.py", _gate_nv19))

# REQ-45F-48: the docs step uses the gate's own Python setup and sets up no interpreter of its own. Read from the
# parsed workflow: exactly one step runs `mkdocs build`; it takes no action (`uses:`), it makes its venv with the
# gate's `python`, and the gate's setup-python steps are the two it had before §4.5-f. Coverage limit (PBE-P2-8):
# an interpreter brought in by a command other than a setup-python action is seen only where it is the one the
# docs step's venv is made from.
GATE_SETUP_PYTHON = ["Setup Python (guard matrix - 3.10, 3.12)", "Setup Python (pinned)"]


def _docs_step_problems(steps):
    docs = [s for s in steps if "mkdocs build" in str(s.get("run") or "")]
    p = [] if len(docs) == 1 else ["%d steps run mkdocs build, not 1" % len(docs)]
    for s in docs:
        if "uses" in s:
            p.append("the docs step takes an action: %s" % s.get("uses"))
        if not re.search(r"(?m)^\s*python -m venv\b", str(s.get("run") or "")):
            p.append("the docs step does not make its venv with the gate's `python`")
    setups = [s.get("name") for s in steps if "actions/setup-python" in str(s.get("uses") or "")]
    if setups != GATE_SETUP_PYTHON:
        p.append("the gate's setup-python steps are %s" % setups)
    return p


_STEPS = [s for _j in (yaml.safe_load(gate).get("jobs") or {}).values() for s in ((_j or {}).get("steps") or [])
          if isinstance(s, dict)]
_dp = _docs_step_problems(_STEPS)
check("REQ-45F-48 the docs step uses the gate's own Python setup and sets up no interpreter of its own"
      + ("" if not _dp else " (" + "; ".join(_dp) + ")"), not _dp)
_ds = next((i for i, s in enumerate(_STEPS) if "mkdocs build" in str(s.get("run") or "")), None)
check("NV REQ-45F-48 the docs step was found for the counter-examples", _ds is not None)
if _ds is not None:
    _m1 = copy.deepcopy(_STEPS)
    _m1[_ds]["uses"] = "actions/setup-python@v5"
    _m2 = copy.deepcopy(_STEPS)
    _m2[_ds]["run"] = str(_m2[_ds]["run"]).replace("python -m venv", "python3.12 -m venv")
    _m3 = copy.deepcopy(_STEPS) + [{"name": "nv second interpreter", "uses": "actions/setup-python@v5"}]
    for _label, _ms in (("the docs step given a setup-python action", _m1),
                        ("the docs step's venv made by another interpreter", _m2),
                        ("a third setup-python step in the gate", _m3)):
        check(f"NV REQ-45F-48 {_label} turns the docs-step check red", bool(_docs_step_problems(_ms)))
check("NV REQ-45F-48 a build that is not strict turns the listed entry red",
      "mkdocs build --strict" in gate
      and "mkdocs build --strict" not in gate.replace("mkdocs build --strict", "mkdocs build"))
# Non-vacuity (handover §15.2, negative-proof row 16): with the proof listed, an in-memory
# gate without its step turns the existing direction red.
_gate_nv16 = "".join(_l for _l in gate.splitlines(keepends=True)
                     if "substrate_target_preservation_proof" not in _l)
check("NV REQ-45E-16 a gate without the substrate step reds the listed proof's existing-direction check",
      "substrate_target_preservation_proof.py" in gate
      and "substrate_target_preservation_proof.py" not in _gate_nv16)

# REQ-45E-15, widened by §4.5-f WI-6 (REQ-45F-46; BL-P2-4.5c-270 (1)): the reverse direction reads every
# `python`, `python3` or `python3.<minor>` invocation of `tests/<name>_proof.py` in the gate, with or without
# single-dash flag groups before the path (`python -B tests/...`, `python3.11 -u tests/...`). Coverage limit
# (PBE-P2-8): a proof run through an interpreter variable (`"python$v"`, the (d)(2) matrix step's `"$py"`),
# after a flag that takes a separate value (`-W x`, `-X x`, `-m mod`), through another launcher (`env python`,
# a venv's own path), or a script not named `*_proof.py`, is outside the pattern, and is covered only by the
# existing direction where a list names it.
_INVOKED_RE = r"\bpython(?:3(?:\.[0-9]+)?)?(?:\s+-[A-Za-z]+)*\s+tests/([A-Za-z0-9_./-]+_proof\.py)\b"


def _unlisted(gate_text: str) -> list[str]:
    """REQ-45E-15, B13: the gate's `python tests/<name>_proof.py` invocations that no list names."""
    _named = {_n.split()[0] for _n in LISTED}
    return sorted({_m for _m in re.findall(_INVOKED_RE, gate_text) if _m not in _named})


_invoked = sorted(set(re.findall(_INVOKED_RE, gate)))
check("REQ-45E-15 reverse: every `python tests/<name>_proof.py` invocation in the gate is named in a list"
      + ("" if not _unlisted(gate) else " (unlisted: " + ", ".join(_unlisted(gate)) + ")"),
      not _unlisted(gate))
_names = {_n.split()[0] for _n in LISTED}
check(f"REQ-45E-15 reverse leg reached: {len(_invoked)} distinct invoked proofs, {len(_names)} listed names",
      len(_invoked) > 0 and len(_names) > 0)
# Non-vacuity (handover §15.2 row 15): an in-memory gate with one added step whose proof
# no list names turns the reverse check red.
_gate_nv = gate + "\n      - name: nv unlisted step\n        run: |\n          python tests/zz_nv_unlisted_step_proof.py\n"
check("NV REQ-45E-15 an in-memory gate step running an unlisted proof reds the reverse check",
      "zz_nv_unlisted_step_proof.py" in _unlisted(_gate_nv)
      and "zz_nv_unlisted_step_proof.py" not in _unlisted(gate))
_gate_nv3 = gate + "\n          python3 tests/zz_nv_unlisted_py3_proof.py\n"
check("NV REQ-45E-15 the same holds for a `python3` invocation",
      "zz_nv_unlisted_py3_proof.py" in _unlisted(_gate_nv3)
      and "zz_nv_unlisted_py3_proof.py" not in _unlisted(gate))
# §4.5-f WI-6 (REQ-45F-46; BL-P2-4.5c-270 (1)): the two forms the pattern did not read before.
for _form, _nvp in (("python3.11", "zz_nv_unlisted_py311_proof.py"), ("python -B", "zz_nv_unlisted_pyb_proof.py")):
    _g = gate + "\n          %s tests/%s\n" % (_form, _nvp)
    check(f"NV REQ-45F-46 a `{_form} tests/...` invocation of an unlisted proof reds the reverse check",
          _nvp in _unlisted(_g) and _nvp not in _unlisted(gate))

fails = [n for n, ok in checks if not ok]
print(f"PO-B3-fold (WF-12/13 replay): {len(checks) - len(fails)}/{len(checks)} checks passed.")
for n, ok in checks:
    print(f"  [{'PASS' if ok else 'FAIL'}] {n}")
if fails:
    sys.exit(f"PO-B3-fold FAILED ({len(fails)} check(s)).")
print("PO-B3-fold OK.")
