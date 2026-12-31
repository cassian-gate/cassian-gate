#!/usr/bin/env python3
"""Script 2 -- the NOS support surface (phase2 §4.5-g, handover v9-rev3 §15.1: PO-8, PO-9 and PO-20).

DOCTRINE SURFACE THIS SCRIPT OWNS (handover §6.7.2): Doctrine §1.18's documentation surface for a NOS's support
statement. What docs/vm-runtime-capabilities.md, the CLI reference's section 7 and the cheatsheet's vm-node blocks
say a `sonic-vm` node runs and refuses is held to the provider's declarations, as `cassian checks --json` prints them
(REQ-45G-37; Doctrine §1.11), and the line that declares a NOS supported is held to one place (REQ-45G-36). Extension
model: table-driven by provider and page (PAGE_LISTS, the CLI and cheatsheet markers, W11_TEXTS).

Lab-free. It reads the documents and, for the declaration, every file git tracks, as they are in the working tree, runs
`cassian checks --json`, and runs validate, resolve and the SONiC provider's config generation in process. It writes
nothing.

LEGS (from §4.5-g WI-10)
  P8-CELLS   Precondition: `cassian checks --json` exits 0 and gives every check a `sonic-vm` cell that is
             `implemented` or `not implemented`, both states occurring.
  P8-PAGE    REQ-45G-13, -14, -37: the page's lists "Test kinds it runs", "Invariant types it runs" and "Refused"
             name exactly the checks whose `sonic-vm` cell is implemented (test kinds and invariant types each in
             their own list), resp. not implemented.
  P8-CLI     REQ-45G-6: section 7's paragraph names, before "It refuses ", exactly the implemented checks, and from
             there to "(DC v2.1 §10)" exactly the checks not implemented.
  P8-REFUSE  REQ-45G-16 (PO-8: "a documented refusal is admitted by validate"): for each check the page lists as
             refused, validate refuses a minimal test whose vantage is the `sonic-vm` node and names that node; the
             same test with that node's type set to `frr` is admitted wherever the catalogue's `frr` cell is
             implemented (the controlled difference).
  P8-S11     REQ-45G-16, S-11: the resolved topology of topologies/sonic-preconfigured-boot.yaml holds its
             preconfigured node's `config_db.json` as an absolute path, the file beside the fixture; the page
             states S-11.
  P8-S13     REQ-45G-16, S-13, and REQ-45G-53, as amendment 01 (SA-11, HA-23) re-points it: on a generated `sonic-vm`
             node validate refuses `bgp.route_maps`, a neighbour's route_map_in, `ospf`, `static_routes` and a
             `networks` entry beyond the node's own loopback, and names the key; the own-loopback entry passes, and the
             configuration the SONiC provider generates with it equals the one generated without it.
  P8-W14     REQ-45G-55 (T-19 to T-21; S-7, S-13, S-20, S-21): the page, the CLI reference and the cheatsheet state the
             ratified texts, each once, and the page's earlier sentence on accepted keys is gone. The refusals the
             texts state are PO-21's, in tests/vm_runtime_validate_rejection_proof.py.
  P8-W15     REQ-45G-58 (T-25 to T-27; S-22; 45G-S15-R3, -R8, -R11): the page, the CLI reference and the cheatsheet state
             amendment 02's texts, each once. The refusals they state are PO-23's, in the same script as PO-21's.
  P8-W16     REQ-45G-62 (T-29 to T-34; S-23, S-24): the page, the topology schema and the cheatsheet state amendment 03's
             texts, each once, and the sentences they replace are gone. What the page's two sentences say is held by
             legs V6 and X2 of tests/unusable_read_sweep_proof.py; that validate admits `bgp_as_path` on exactly the
             `frr` and `sonic-vm` types is checked here.
  P8-W17     REQ-45G-63 (T-35 to T-43; S-25 to S-31): the page, the topology schema and the cheatsheet state amendment 04's
             texts, each once. What they say is held (BR-33) by legs X3 and K of tests/unusable_read_sweep_proof.py (T-36,
             T-37, T-39, T-41's prefix) and by its legs POLL, ADV and ADDR (T-36's `router_id`, D-17; the wait on
             route_advertised_to of T-37 and D-12, T-37's step; Phase 2 pre-main repairs WI-3, -4, -6, -7), by leg EM-PEER of
             tests/evpn_eval_match_proof.py (T-39 and D-17's key of a session; WI-8), by leg D-2 of tests/vm_runtime_validate_rejection_proof.py (T-40's refusal on a
             generated node), by tests/vm_guest_probe_rc5_proof.py (T-43's 300 seconds), and by the five legs below.
  P17-TAG    T-38: with another SONiC version behind the tag, `cassian doctor` reports the image present, and
             contrib/sonic-image-build/build.sh gives the tag to the first image `docker images` lists whose name holds
             "sonic". Both run whole, on stand-ins for docker, git, make and containerlab (row BL-P2-4.5c-22).
  P17-IMAGE  T-40: the captured reads of a provisioned guest hold the image's addresses, its BGP neighbours and its AS
             number beside the declared ones; the configuration Cassian Gate generates removes nothing, and sets no AS
             number when `asn` is not declared; a link of a sonic-vm node without `ipv4` gets one from 10.0.0.0/16, from
             10.0.0.0 on, which validate passes; the smoke example's link is in that range; and validate refuses
             `route_absent` on each prefix of the image on a preconfigured node too (rows BL-P2-4.5c-9, BL-P2-S1D2-15).
  P17-CHECK  T-41: no topology file git tracks runs a test with `src_if` from a sonic-vm node. What the page no longer
             says (Phase 2 pre-main repairs): a malformed `router_id` is refused on a sonic-vm node outside
             `fabric.evpn` as on a SONiC leaf inside (REQ-PMR-6; PO-3, tests/vm_runtime_validate_rejection_proof.py), and
             a `prefix` without a mask is refused in every check that takes one (REQ-PMR-1; PO-1,
             tests/prefix_canonical_rejection_proof.py).
  P17-POINT  T-42: the two documents state what the page points to.
  P17-WINDOW T-43: the readiness window has one value, written once in src/, and one reader, which takes it from no
             argument.
             P17-TAG, P17-CHECK and part of P17-IMAGE hold known defects or gaps, as the page states them. When one is
             repaired its leg turns red, and the page's sentence changes with it. A row stays OPEN until then.
  PMR-TEXT   Phase 2 pre-main repairs, PO-14 (WI-9: REQ-PMR-16 to -18; D-9's first half, D-10, D-15): the CLI reference and the
             cheatsheet state each sentence once, and the ones they replace are gone. What they say is held by leg SCEN-FAIL of
             tests/scenario_isolation_proof.py (a run of all scenarios records no declared test), by leg (ii) of
             tests/nos_deny_by_default_proof.py (the redirect) and by leg send-failed of
             tests/sonic_candidate_contract_proof.py (the record). The page's sentence on what a candidate apply waits for
             (WI-12: PMR-S3-R1; REQ-PMR-9) is held by the rows PMR of tests/sonic_candidate_apply_live_proof.py.
  P8-ROUTES  REQ-45G-58 (45G-S15-R3; S27-R8): the shipped derivation of expected routes gives an `frr` node with a
             router_id its loopback and a `sonic-vm` node with one nothing, so `status --routes` expects nothing of it.
  P22-SKIP   REQ-45G-54 (PO-22; T-18; BR-26): `cmd_run --capture-config`, in process, on a temporary lab of one node
             per type, with `up` replaced, test, collect and down left out by their flags and the capture itself real:
             one line for each node its manifest marks skipped (`linux`, `sonic-vm`), in name order, with the reason;
             none for a captured node, none without the flag; the exit code and the manifest's bytes unchanged.
  P8-TCP     REQ-45G-14, -15 (PO-8's leg for the `tcp` roles; R-1, R-2): the provider declares `tcp` unsupported
             with a message and the source-role token `tcp_src` implemented; validate admits a `tcp` test with the
             `sonic-vm` node as `src` and refuses it as `dst` and as `to`, with that message; the page states the
             provider's `tcp` and `interface_state` messages, each once. The list legs read `tcp` by role: a check
             whose cell is not implemented and whose `<check>_src` token the provider declares implemented is named
             in "Test kinds it runs" and in "Refused", and on both sides of section 7's "It refuses ".
  P8-CHEAT   45G-S11-R2 (BR-8, BR-12; PO-8's list and role legs, rows 13 to 15 of handover §15.2, on the cheatsheet):
             the boundary block states each role-split check's two roles, and names no refused check otherwise; the
             implemented set it points to names exactly the checks that run, CHEAT_ELSEWHERE apart; the reference
             list's "rejected" line names exactly the checks not implemented, a role-split check by its `dst` only,
             and its "not rejected: `src` on" lines name exactly the test kinds that run, `exec` apart. validate refuses
             every reference the list calls rejected, and admits every one it calls not rejected.
  P20-REASON REQ-45G-49 (PO-20): in `cassian checks --json` the `reason` of `tcp` on `sonic-vm` is the provider's
             message, and it says that a tcp test runs from a sonic-vm node, that only a sonic-vm destination is
             refused, and why (nc). The golden's drift and src/cassian_catalogue.py's four pins are held by
             tests/checks_catalogue_drift_proof.py and the pin holders, run in the gate; P10's per-role leg is in
             tests/checks_catalogue_coherence_proof.py.
  P9-TITLE   REQ-45G-12: the page's title is T-13's, without "(Non-Authoritative)", and the page carries T-13's
             boundary paragraph.
  P9-TEXTS   REQ-45G-11, -16, -18, -32, -36 (45G-S16-R1 to -R4, -R6): the page, the CLI reference and the README state
             the texts ratified for the declaration, each once. The refusal the spine sentence states is U2's, in
             tests/evpn_gen_proof.py. The Lifecycle item's wait for bgpd (Phase 2 pre-main repairs WI-5, REQ-PMR-8) is
             PO-5's, in tests/sonic_provision_supply_proof.py.
  P9-DECL    REQ-45G-36 (PO-9's single-carrier leg): of every line in every file git tracks, exactly one declares SONiC
             supported. It is the ratified line, and it is the first text on the page after the boundary paragraph.
  P9-HEADS   REQ-45G-18: the section right after the declaration is the checklist's, and it states what "supported"
             requires under each of the five headings of v8's checklist, in its order.
  P9-README  REQ-45G-32: README.md points to the page, and no line of it speaks of SONiC in the future tense.
  P9-CLI     REQ-45G-11: section 7's heading carries no "partial", and the section points to the page.
  P9-CAT     REQ-45G-36: the catalogue's disclaimer is unchanged, in `cassian checks --json` and in the two places of
             docs/capability-catalogue.md. Its other carriers are held by tests/checks_command_surface_proof.py.
  P9-IMAGE   45G-S16-R5: no operator document (README.md, docs/, contrib/'s markdown) names the registry image, and each
             `image:` line that names a sonic-vm image there gives the one the product resolves by default.
  N-*        Each comparator shown red once, on an in-memory copy (practice 3).

PLACED ELSEWHERE, by the handover and the rulings: the audit's mechanical half (REQ-45G-35) lands with the audit record,
last. PO-8's leg for the `tcp` roles and PO-20 landed with WI-12's order (3) (45G-S4-R1; 45G-S9-R1), PO-9's legs but
P9-TITLE with WI-11 (45G-S4-R1; 45G-S16-R1 to -R6).

COVERAGE LIMITS (PBE-P2-8, as PBE-P2-14 reads it)
  - The list legs read backticked names inside the page's three labelled list items, and whole-word names inside
    section 7's one paragraph that starts "Supported surfaces on a vm-runtime node:". A check named elsewhere on
    either page, in other words, or split across lines is not read; a paraphrase is not seen.
  - The universe is the catalogue's check ids. A name that is not a check id (a parameter, a key) is not compared.
  - P8-REFUSE builds one minimal test per check, as P10 of tests/checks_catalogue_coherence_proof.py does, on
    topologies/sonic-bgp-session-live.yaml; it proves the refusal for that instance only. That validate and the
    catalogue agree for every check is P10's.
  - P8-S11 reads the resolve. That provisioning reads the file at the resolved path (src/cassian_nos_sonic.py,
    _provision_preconfigured) and that a replay re-runs from the resolved topology (src/cassian_engine.py,
    cmd_replay) are read from the code, not run here.
  - P8-S13 renders a node that is not an EVPN participant, in generated mode. The participant's render is not run
    here.
  - The sentence legs pin S-11's text, T-19 to T-21, T-25 to T-27, T-29 to T-34 and T-35 to T-43; a sentence restated
    elsewhere is not read, nor is an opposite one.
  - P17-TAG's tools are stand-ins: that no other part of the product reads the image's version is not shown.
  - T-37's reply without a list straight after `cassian up` was read on real guests (Phase 2 pre-main repairs, WI-5, the
    record of PO-6: on both generated boots that were read from the return of `up`, for under 0.3 s; not on the one
    preconfigured boot read so). No guest is read here, and `frr` was not measured.
  - P17-IMAGE's captures are of one image and two boots (their folders' capture procedures); no guest is read here.
  - P17-CHECK reads `src_if` in topology files only, and not on a guest. P17-POINT reads that a sentence is there.
  - P8-ROUTES reads the derivation. That `status --routes` prints no ROUTES line for a `sonic-vm` node, and that
    `--strict` exits 2 on a missing route of an `frr` node, is on record from a real guest (§4.5-g lab probe record 08 §6).
  - P22-SKIP's runtime is a stand-in that answers every read; no lab runs. One run on a real guest is on record
    (§4.5-g lab probe record 07).
  - P8-CHEAT reads backticked names in the cheatsheet's boundary block, implemented-set paragraph and reference list
    only. It leaves out by name, from the implemented set, `ping` and `exec` (CHEAT_ELSEWHERE: the support-boundary
    list states them), and from the reference list `exec`, whose rule is its command's, not its node's
    (tests/exec_rule_parity_proof.py). Its admissions are one minimal test per check, as P8-REFUSE's refusals are. The
    list's `dst` / `to` / `to_ip` line for `ping` and its IP-literal line are not read, nor is the boundary block's
    line on ping.
  - P8-TCP and P20-REASON compare the page and the catalogue with the provider's messages verbatim; a reason given
    in other words is not read. The role reading takes the source role from a `<check>_src` token only.
  - P9-DECL reads one line at a time, in four forms (DECLARES). A declaration in other words, one split over two lines,
    and one in a file git does not track are not seen. A line that says SONiC "is not" supported is not a declaration.
    In this file the ratified line is written over several lines, so that it is not a second carrier.
  - P9-README knows the future tense by the words of FUTURE only. The release posts under docs/blog/ are dated and are
    not read for tense.
  - P9-HEADS reads that each heading is there and states something; P9-TEXTS holds the words. That the words are v8's
    checklist was read by hand (§4.5-g session 16 rulings note), not computed: v8 is not in this repository.

Exit 0 when every leg passes; 1 otherwise.
"""
from __future__ import annotations

import argparse
import ast
import contextlib
import copy
import dataclasses
import functools
import io
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
sys.path.insert(0, str(SRC))

import yaml  # noqa: E402

import cassian_common as cc  # noqa: E402
import cassian_engine as E  # noqa: E402
import cassian_model as M  # noqa: E402
import cassian_nos_sonic as S  # noqa: E402
import cassian_nos_types as T  # noqa: E402
from cassian_tests import derive_expected_routes_for_frr  # noqa: E402

PAGE = REPO / "docs" / "vm-runtime-capabilities.md"
CLI_REF = REPO / "docs" / "cli-reference-v1.md"
CHEAT = REPO / "docs" / "cheatsheet.md"
SCHEMA = REPO / "docs" / "topology-schema-v1.5.md"
README = REPO / "README.md"
CATALOGUE_PAGE = REPO / "docs" / "capability-catalogue.md"
NTYPE = "sonic-vm"
BASE_FX = REPO / "topologies" / "sonic-bgp-session-live.yaml"  # s1 (sonic-vm) -- r1 (frr), directly linked
VANTAGE, OTHER = "s1", "r1"
PRE_FX = REPO / "topologies" / "sonic-preconfigured-boot.yaml"
PRE_FILE = "sonic-preconfigured-boot-config-db.json"
FACTS = {"port_order": ("Ethernet0", "Ethernet4", "Ethernet8")}

PAGE_SECTION = "## What a `sonic-vm` node runs, and what it refuses"
PAGE_LISTS = (  # (label, class, kind): kind "invariant", "test" (any kind but invariant), or None (any)
    ("Test kinds it runs:", "run", "test"),
    ("Invariant types it runs:", "run", "invariant"),
    ("Refused:", "refused", None),
)
CLI_LEAD = "Supported surfaces on a vm-runtime node:"
CLI_REFUSED, CLI_REFUSED_END = "It refuses ", "(DC v2.1 §10)"
# The cheatsheet's two blocks corrected under 45G-S11-R2, and the implemented set they point to.
CHEAT_BOUNDARY = "Important current boundary for vendor NOS VM nodes:"
CHEAT_ROLE = ("- **a `%s` test runs from a `sonic-vm` node** (the node as `src`: the connection is attempted from the "
              "guest NOS); a `%s` test whose `dst` is the node is rejected at validation time")
CHEAT_DERIVED = ("- **an invariant type the node's NOS provider does not declare implemented is not supported** on the "
                 "node (DC v2.1 §10) and is rejected at validation time; the refused list is **derived** from the "
                 "provider's capability declarations (see below)")
CHEAT_SET = ("For `sonic-vm` the implemented set is currently", "A `sonic-vm` node with an")
CHEAT_REFS = "Which references to a `sonic-vm` node are rejected:"
CHEAT_REJ, CHEAT_NOT = "- rejected: ", "- not rejected: `src` on "
CHEAT_REJ_DST, CHEAT_NOT_SRC = "`dst` (or `to`) on `%s`", "`src` on `%s`"
CHEAT_NOT_INV = "`node` on every invariant type in the implemented set above"
CHEAT_ELSEWHERE = frozenset({"ping", "exec"})  # stated in the support-boundary list, not in the implemented set

T13_TITLE = "# VM Runtime Capabilities"
T13_PARA = ("This page is documentation. It is not an authoritative input in the sense of Design Contract v2.1 §1: "
            "the product does not read it, and it decides no verdict.")
S11_TEXT = ("On a node with `sonic_mode: preconfigured`, the resolved topology holds the absolute path of the "
            "`config_db.json` file that `sonic_config_db` names, and provisioning reads the file at that path. "
            "A replay of the run reads it there again.")
S13_OLD = "- **Accepted, and not rendered:**"
# T-19 to T-21, as the founder ratified them (45G-S14-R5; amendment 01 §6).
KEYS_TEXT = ("on a `sonic-vm` node whose configuration Cassian Gate generates (`sonic_mode: generated`, the default), "
             "`bgp.route_maps`, a neighbour's `ipv4_unicast.route_map_in`, `ospf`, `static_routes`, and every `networks` "
             "entry other than the node's own loopback (`<router_id>/32`) are rejected at validation time with exit code "
             "`2`: Cassian Gate renders none of them on SONiC. The own-loopback entry is accepted, because the guest "
             "advertises it by itself.")
PRE_TEXT = (" (`sonic_mode: preconfigured`) validation accepts these keys, and Cassian Gate generates nothing from them: the "
            "`config_db.json` file you supply is the node's configuration.")
STEPS_TEXT = ("he fault `prefix_blackhole` on a `sonic-vm` node, and a packet capture (`pcap_start`, or a `pcap_stop` that "
              "names a target) whose target is a `sonic-vm` node, by name or as either end of a link, are rejected at "
              "validation time with exit code `2`."
              # D-6 (Phase 2 pre-main repairs WI-10): the sentence stays for `sonic-vm`, and points to the general rule
              " A capture is taken on a `host` node only: the rule is in the [cheatsheet](cheatsheet.md), under "
              '"`pcap_start` and `pcap_stop`".')
W14_TEXTS = (  # (document, what, text)
    ("page", "S-13, the refused keys", "- **Refused keys on a generated node:** " + KEYS_TEXT),
    ("page", "S-13, a preconfigured node", "- **On a preconfigured node**" + PRE_TEXT),
    ("page", "S-7 and S-20, the refused steps", "- **Refused in scenarios:** t" + STEPS_TEXT),
    ("page", "S-21, the skip", "- **Skipped, and said so:** `cassian run --capture-config` captures nothing from a "
     "`sonic-vm` node. It prints one line for each node it skips, with the reason; the skip does not change the exit code."),
    ("cli", "T-20, the paragraph", "\n\nO" + KEYS_TEXT[1:] + " On a preconfigured node" + PRE_TEXT + " T" + STEPS_TEXT + "\n"),
    ("cli", "T-20, the flag", "\n* `--capture-config`  \n  Write host-side and live configuration of `frr`, `nft-fw` and "
     "`host` nodes to `labs/<lab>/artifacts/capture_config/`, as evidence only. It prints one line for each node it skips, "
     "with the reason.\n"),
    ("cheat", "T-21, the unsupported surfaces", "; the fault `prefix_blackhole` and packet capture on the node; on a "
     "generated node, the keys `bgp.route_maps`, `ipv4_unicast.route_map_in`, `ospf` and `static_routes`, and any `networks` "
     "entry other than the node's own loopback; `cassian run --capture-config`\n"),
    ("cheat", "T-21, the fault", "`prefix_blackhole`\n\n- `node`\n- `prefix`\n- refused on a `sonic-vm` node (exit code "
     "`2`)\n"),
)
# T-25 to T-27, as the founder ratified them (45G-S15-R12; amendment 02 §6).
W15_TEXTS = (
    ("page", "T-25, S-22", "\n- The topology cannot give a SONiC EVPN leaf a BGP session outside the fabric. The leaf's BGP "
     "is built from the fabric alone, so on a `sonic-vm` node with `role: leaf` in `fabric.evpn`, `bgp.neighbors`, and an "
     "`asn` other than `fabric.evpn.asn`, are rejected at validation time with exit code `2`. Declare that session on a node "
     "outside the fabric. The leaf's configuration is always generated: `sonic_mode: preconfigured` is rejected there.\n"),
    ("cli", "T-26, the --routes entry", "\n* `--routes`  \n  Validate expected routes exist (read-only check). Expected "
     "routes are derived for `frr` nodes only, so a `sonic-vm` node prints no ROUTES line, and `--strict` cannot fail on its "
     "routes.\n"),
    ("cli", "T-26, the paragraph", "\n\nOn a `sonic-vm` node that is a leaf of `fabric.evpn`, `bgp.neighbors`, and an `asn` "
     "other than `fabric.evpn.asn`, are rejected at validation time with exit code `2`: the leaf's BGP is built from the "
     "fabric alone. `sonic_mode: preconfigured` is rejected there too.\n"),
    ("cheat", "T-27, the rule", "\n- a `sonic-vm` leaf must not declare `bgp.neighbors`, nor an `asn` other than "
     "`fabric.evpn.asn` (exit code `2`): its BGP is built from the fabric alone\n"),
)
# T-29 to T-34 (§4.5-g WI-16; amendment 03 §6).
W16_TEXTS = (
    ("page", "T-29, S-23", "\n- **IPv6 prefixes:** a test on the node with an IPv6 `prefix` fails when it runs, whatever `expect` "
     "says, and names IPv6 as unsupported; a `wait_for` with one is rejected at validation time.\n"),
    ("page", "T-30, S-24", "\n- **Stops without a record:** the run stops at exit `2`, with no failed record, when "
     "`bgp_med_equals` or `bgp_localpref_equals` finds the route missing or without the value.\n"),
    ("schema", "D-8, the missing mask", "non-canonical values are rejected at validation time, a missing mask among them: "
     "write `192.0.2.0/24`, or `192.0.2.0/32` for that one address, never `192.0.2.0`."),
    ("schema", "T-31, the IPv6 rule", "An IPv6 prefix (e.g. `2001:db8::/32`) validates. Every invariant type that takes a "
     "`prefix` (`route_present`, `route_absent`, `route_advertised_to`, `route_not_advertised_to`, `bgp_med_equals`, "
     "`bgp_localpref_equals`, `bgp_community` and `bgp_as_path`) then fails it explicitly on `frr` and on `sonic-vm`, "
     "whatever `expect` says, as a collection failure naming IPv6 as unsupported (the reads are IPv4 only), never a pass\n"),
    ("schema", "T-32, the bgp_as_path row", "| `bgp_as_path` | BGP policy | `node` (an `frr` or `sonic-vm` node), "),
    ("schema", "T-32, the bgp_as_path rule", "The `node` MUST reference a node of `type: frr` or `type: sonic-vm` (a node of any "
     "other type, or an unknown `node`, is rejected at validation)."),
    ("cheat", "T-33, bgp_as_path's node", "| node    | `frr` or `sonic-vm` node where the route must be observed         |\n"),
    ("cheat", "T-33, bgp_as_path's refusals", "or a `node` that is unknown or neither `frr` nor `sonic-vm`) are rejected at "
     "`cassian validate` time"),
    ("cheat", "T-34, bgp_session_up's node", "| node   | Node where the BGP session is checked (an `frr` or `sonic-vm` node) |\n"),
)
W16_GONE = (("schema", "`node` (an FRR node)"), ("schema", "(a non-FRR or unknown `node` is rejected at validation)"),
            ("schema", "For `route_present` and `route_absent`, collection on"),
            ("cheat", "FRR node (`type: frr`) where the route must be observed"), ("cheat", "a non-`frr` / unknown `node`"),
            ("cheat", "(FRR-typed)"),
            # Phase 2 pre-main repairs WI-4 (REQ-PMR-29, -41): this type no longer fails at its first read with no answer.
            ("schema", "condition types `bgp_session_up`, `route_present`, `route_advertised_to`,"),
            ("page", "`bgp_session_up` or `route_advertised_to`, run straight after"),
            # Phase 2 pre-main repairs WI-5 (REQ-PMR-8, -29; D-3): `up` waits for bgpd, so this wait's first read is answered.
            ("page", "`bgp_session_up`, run straight after"),
            # Phase 2 pre-main repairs WI-3 (REQ-PMR-29; D-1 to D-3): a reply without a list is a failed record, not a stop
            # and not a pass.
            ("page", "gets a JSON reply without a list of advertised routes"),
            ("page", "it passes when the JSON reply has no list of advertised routes"),
            # Phase 2 pre-main repairs WI-6 (REQ-PMR-35, -29; D-2): the peer's `router_id` is read too.
            ("page", "that shares no addressed link with the node, for"),
            # Phase 2 pre-main repairs WI-7 (REQ-PMR-38, -29): a must-not looks beyond the named peer.
            ("cheat", "is not observed as advertised to the named peer.\n"),
            # Phase 2 pre-main repairs WI-8 (REQ-PMR-13, -14, -29; D-3, D-7): an EVPN session is looked for beyond the link.
            *[(where, "looks for the session only at the peer's IPv4 address") for where in ("page", "schema", "cheat")],
            *[(where, "can pass while the session is up") for where in ("page", "schema", "cheat")])
# T-36 to T-43 (§4.5-g WI-17; amendment 04 §6). T-35 is in DECLARATION and W11_TEXTS.
W17_TEXTS = (
    ("page", "T-36, S-25, the other stops",
     "\n- **Other stops of that kind:** the ones above are not all. For the same two types, and for `bgp_community` and "
     "`bgp_as_path`, a command that fails stops the run in the same way. So does a reply that cannot be read, for the "
     "first two, and a `peer` that shares no addressed link with the node and has no `router_id`, for "
     "`route_advertised_to` and `route_not_advertised_to`. For the four EVPN types, a command that fails, or a reply that is not JSON, can stop "
     "the run too. None of these stops, here or above, prints a reason or writes a `results.json`.\n"),
    ("page", "T-37, S-26, the known limits",
     "\n- **Known limits:** If no address of the peer gives a JSON reply with a list of "
     "advertised routes, as for a peer that is not a BGP neighbour of the node, `route_advertised_to` and "
     "`route_not_advertised_to` have no answer. A check that passes only if the route is not advertised has one all the same "
     "if the route goes out at an address that the topology gives no node: it fails. Straight after `cassian up`, the read toward a neighbour that is about to "
     "come up can give a reply without a list. A `wait_for` on `route_advertised_to` keeps polling through a read that "  # D-13
     "gets no answer, and fails if its last read gets none. A test of `route_advertised_to` or `route_not_advertised_to` "
     "that a scenario step runs at that moment fails, with a record.\n"),
    ("schema", "D-12, the wait on advertised routes",
     " For `route_advertised_to`, a JSON reply without a list of advertised routes gives no answer either, unless another "
     "address of the peer gives a list, and a read that gives no answer means \"not yet\": the step reads again at its interval until its timeout, and only an answer can pass "
     "it. If its last read gave no answer, it fails with the same text, whatever `expect:` says. With `expect: fail` the step "
     "can also read the node's other sessions (section 4.4); a reply without a list from one of those is no answer, unless "
     "another read has the route. An answer, an empty table included, is polled as before."),
    ("schema", "D-17, every address of the peer",
     "\n* Every address that the topology gives the peer and that a session with the node can use is read: its IPv4 address "
     "on each link between the two nodes, and its `router_id`. `advertised_routes` holds what the node advertises to any "
     "of them.\n"),
    ("schema", "D-17, the other sessions that a must-not reads",
     "\n* A must-not is a check that passes only if the route is not advertised: `route_not_advertised_to` with `expect: "
     "pass`, or `route_advertised_to` with `expect: fail`. If the route is at none of the addresses above, a must-not looks "
     "at the node's other Established sessions of the IPv4 unicast family. A must-not also reads a session at any other "
     "address that the topology gives the peer. `advertised_routes` then holds what the node advertises there too. If the "
     "route is not there either, it reads each session at an address that the topology gives no node, or under an interface "
     "name. If the route goes out on one of these, the check fails. If the list of sessions or one of these reads gives no "
     "answer, and no read has the route, the check has no answer and fails.\n"),
    ("schema", "D-17, the key undeclared_address",
     "\n* `undeclared_address` is in the payload only where the route goes out at an address that the topology gives no node. "
     "It holds that address, or the interface name, and the record's `error` names it too. `advertised_routes` does not hold "
     "that route, because it is not advertised to an address of the peer.\n"),
    ("schema", "D-17, whose an address is",
     "\n* An address that only a `config_db.json` names counts as an address that the topology gives no node. A must-not that "
     "is right can fail because of it; one that is wrong never passes because of it. The way out is to give the node its "
     "`router_id` in the topology. Any other address of the peer that the topology also gives to another node counts as that "
     "node's, and a must-not does not read a session there.\n"),
    ("cheat", "route_not_advertised_to's two outcomes",
     "\n- It passes when the specified prefix is not observed as advertised to the named peer, nor at an address that the "
     "topology gives no node.\n- It fails when the prefix is observed as advertised to that peer, or at such an address, "
     "which the record then names.\n"),
    ("page", "T-38, S-27, the image's version",
     " as advisory checks. Neither it nor the build script checks which SONiC version carries that tag.\n"),
    ("schema", "T-39, the session's address",
     "\n* `evpn_bgp_session_up` looks for the session at every address that the topology gives the peer and that a "
     "session with the node can use: its IPv4 address on each link between the two nodes, and its `router_id`. "
     "With `expect: fail` this check is a must-not: it passes only if every EVPN session that is up on the node is "
     "with another node of the topology. A must-not also reads a session at any other address that the topology "
     "gives the peer. If none of these is up, it reads each session at an address that the topology gives no node, "
     "or under an interface name; if one is up, the check fails and the record names the address. If one of these "
     "reads gives no answer, and none of them finds a session that is up, the check has no answer and fails. An "
     "address that only a `config_db.json` names counts as an address that the topology gives no node. A must-not "
     "that is right can fail because of it; one that is wrong never passes because of it. The way out is to give "
     "the node its `router_id` in the topology\n"),
    ("schema", "D-17, the key undeclared_address of a session",
     "\n* `undeclared_address` is in the payload only where the session that is up is at an address that the "
     "topology gives no node. It holds that address, or the interface name, and the record's `error` names it too. "
     "`state` then speaks of the peer, not of that session.\n* Any other address of the peer that the topology also "
     "gives to another node counts as that node's, and a must-not does not read a session there.\n"),
    ("cheat", "T-39, the session's address",
     "\n\n`evpn_bgp_session_up` looks for the session at every address that the topology gives the peer and that a "
     "session with the node can use: its IPv4 address on each link between the two nodes, and its `router_id`. "
     "With `expect: fail` this check is a must-not: it passes only if every EVPN session that is up on the node is "
     "with another node of the topology. A must-not also reads a session at any other address that the topology "
     "gives the peer. If none of these is up, it reads each session at an address that the topology gives no node, "
     "or under an interface name; if one is up, the check fails and the record names the address. If one of these "
     "reads gives no answer, and none of them finds a session that is up, the check has no answer and fails. An "
     "address that only a `config_db.json` names counts as an address that the topology gives no node. A must-not "
     "that is right can fail because of it; one that is wrong never passes because of it. The way out is to give "
     "the node its `router_id` in the topology.\n"),
    ("page", "T-40, S-28, what the image brings",
     "\n- **What the image brings:** a generated node keeps the image's own addresses (`10.0.0.0/31` to `10.0.0.62/31` "
     "on its ports, `10.1.0.1/32` on its loopback) and its own BGP neighbours beside yours. If a link of the node has no "
     "`ipv4`, it gets one from `10.0.0.0/16`, starting at `10.0.0.0`, which the image uses too. The shipped smoke "
     "example, `topologies/vm-assertion-smoke.yaml`, uses that range. *Operator instruction, not checked by Cassian:* "
     "declare `ipv4` on every link of a `sonic-vm` node, outside `10.0.0.0/24`, and do not copy the smoke example's "
     "addresses. A node with `bgp.neighbors` and no `asn` keeps the image's AS number, `65100`. In either `sonic_mode`, "
     "`route_absent` on a prefix the image installs is rejected at validation time with exit code `2`.\n"),
    ("page", "T-41, S-29, not checked or not proven",
     "\n- **Not checked, or not proven:** a test's `src_if` is not proven on a `sonic-vm` node.\n"),
    ("page", "T-42, S-30, stated elsewhere",
     "\n- **Stated elsewhere:** the limits of `cassian status` on a `sonic-vm` node, and the `show` commands an `exec` "
     "test refuses, are in the [CLI reference](cli-reference-v1.md). What a candidate must restate, and may not carry, "
     'is in the [cheatsheet](cheatsheet.md), under "SONiC (`sonic-vm`) candidates".\n'),
    ("page", "T-43, S-31, the readiness window",
     " rather than a silent approximation. The window is 300 seconds for each guest, and no setting changes it. The "
     "classes are:\n"),
)
# Phase 2 pre-main repairs (PO-14): the sentences of WI-9 to WI-12, and the ones they replace.
PMR_TEXTS = (
    ("page", "PMR-S3-R1, what a candidate apply waits for",
     "\n## Candidate apply on `sonic-vm` nodes\n\nA candidate apply (`cassian test --candidate-config`) attempts every planned "
     "node, and one failed apply fails the run: it is not atomic. Where BGP is declared on the node, in the topology, in the "
     "`config_db.json` it was given or in the candidate, the apply also waits until `bgpd` answers, for at most 30 seconds, "
     "and fails by name if it does not.\n\n"),
    ("cli", "D-9, --all-scenarios",
     "\n* `--all-scenarios`  \n  Run all scenarios in place of the declared tests.\n  No scenario may come after one that injects "
     "a fault, whether the fault is undone or not. Such a run is refused with exit code `2` before any lab is deployed, and "
     "the message names both scenarios and the fault. Run those scenarios one by one, each with `--scenario <id>`. The last "
     "scenario may inject a fault. Every fault counts except `link_up` and `interface_up`, which only bring something back "
     "up.\n  The rule is the same for `cassian run`, for a two-run and for `cassian replay --gate`.\n"),
    ("cli", "D-9, a two-run's scenarios",
     "\n\nIn both modes, a topology file with a scenario that is wrong, or that `--all-scenarios` would run after a fault, is "
     "refused with exit code `2` before any lab is deployed.\n\n"),
    ("cheat", "PMR-S8-R2, what a replay runs",
     "\n- the replay runs what the original run had selected: all scenarios, the one that `--scenario` named, or the declared "
     "tests\n- a run of all scenarios in which one comes after a fault is refused with exit code `2`; run its scenarios one by "
     "one from the topology file\n"),
    ("cheat", "D-9, --all-scenarios",
     "\n\nA topology in which a scenario comes after one that injects a fault is refused here. Run its scenarios one by one, "
     "each with `--scenario <scenario-id>`.\n"),
    ("cli", "D-14, a kept lab after a fault, and its mark",
     "\n  A kept lab gives no further verdict once a scenario has injected a fault, whether the fault is undone or "
     "not. Every later `cassian test <lab>` is refused with exit code `2`, and so is `cassian run <topology.yaml> "
     "--keep` on a lab that is up, until you rebuild the lab with `cassian up <topology.yaml> --reconfigure`.  \n  The "
     "file `labs/<lab>.lab-mark.json` says which deployment the lab is and whether a fault was injected. `cassian up` "
     "writes it after a deploy. A lab where it is missing, cannot be read or belongs to another deployment is refused "
     "in the same way; a lab that an older version brought up has none. Do not edit it. If it cannot be written, "
     "`cassian up` fails with exit code `1`, and a scenario's fault is not applied: the scenario fails. The whole "
     "reason is in `results.json`; the terminal may cut it, or name only the step.\n"),
    ("cheat", "D-14, after a fault",
     "\n## After a fault\n\nA verdict may not rest on what an earlier scenario left in the lab, whether the fault is "
     "undone or not. Every fault counts except `link_up` and `interface_up`, which only bring something back up.\n\n- "
     "with `--all-scenarios`, no scenario may come after one that injects a fault: the run is refused with exit code "
     "`2` before any lab is deployed. Run the scenarios one by one, each with `--scenario <id>`\n- on a kept lab, "
     "every later `cassian test <lab>` is refused with exit code `2` once a scenario has injected a fault, and so is "
     "`cassian run <topology.yaml> --keep` on a lab that is up. Rebuild the lab with `cassian up <topology.yaml> "
     "--reconfigure`\n- `labs/<lab>.lab-mark.json` says which deployment the lab is and whether a fault was injected. "
     "A lab where it is missing, cannot be read or belongs to another deployment is refused until it is rebuilt. A lab "
     "that an older version brought up has none\n- if that file cannot be written, `cassian up` fails with exit code "
     "`1`, and a scenario's fault is not applied: the scenario fails. The whole reason is in `results.json`; the "
     "terminal may cut it, or name only the step\n"),
    ("schema1", "D-14, what undoing a fault does not do",
     "\n* restoration should be explicit\n* undoing a fault does not make the lab safe for what comes after it: with "
     "`--all-scenarios`, a scenario after one that injects a fault is refused with exit code `2`, and a kept lab gives "
     "no further verdict until you rebuild it with `cassian up <topology.yaml> --reconfigure`. `link_up` and "
     "`interface_up` inject no fault\n"),
    ("cli", "D-10, the redirect", "`, which\nis NOS-agnostic. On a vm-runtime node it does not offer\n"),
    ("cheat", "D-10, the redirect", "\nOn a container node it redirects you to `cassian exec` (NOS-agnostic).\n"),
    ("cheat", "D-15, the record of a failed send",
     "\n- `labs/clab-<lab>/artifacts/apply/<node>.apply.json` is the apply record. When the file could not be sent to the node, "
     "its `stderr` names the node, the destination and the check that failed, as the terminal does.\n"),
    ("cheat", "D-11, where a capture is taken",
     "\n- a capture is taken on a `host` node, given by `node` and `iface`. On a node of any other type, and by link (`a` and "
     "`b`), it is rejected at validation time with exit code `2`. A `pcap_stop` that names a target follows the same rule\n"),
    ("cheat", "D-11, whatever image the node uses",
     "\n- this holds whatever image the node uses: your own FRR or firewall image that has `tcpdump` is refused as well\n"),
    ("cheat", "D-11, one capture at a time",
     "\n- a scenario runs one capture at a time: a second `pcap_start` before a `pcap_stop` is rejected at validation time with "
     "exit code `2`. Two captures one after the other are valid\n"),
    ("cheat", "D-11, where a capture is filed",
     "\n- each capture is filed under its own scenario: `labs/clab-<lab>/artifacts/pcap/<scenario "
     "id>/<step>_<label>_<node>_<iface>.pcap`, with a `.meta.json` beside it that says how it was closed. In an id, "
     "every character but a letter, a digit, `.`, `_` and `-` becomes `_` (in an id of dots alone, the dots do), and "
     "`-2`, `-3` and so on follow where another scenario of the file already has that folder; `scenario_id` in the "
     "`.meta.json` is the id as you wrote it\n"),
    ("cheat", "D-11, a capture is closed when its scenario ends",
     "\n- a capture that is still running when its scenario ends is closed then, as `pcap_stop` would close it: after "
     "the last step, after a step that fails, and after a step that stops the run. Its `step_seq_stop` is `null`. A "
     "`cassian` process that is killed from outside closes nothing\n"),
    ("cheat", "D-11, a capture moves no verdict",
     "\n- a capture never changes a verdict or an exit code. One that could not be started or closed says so in "
     "`results.json`, under `authority.supporting_evidence`, and the run goes on. When a step stops the run, the "
     "capture's file and its `.meta.json` are what remains: `results.json` does not list them\n"),
)
PMR_GONE = (("cli", "after steady-state tests"), ("cli", "allow-listed"), ("cheat", "allow-listed"))
SKIP_LINE = ("NOTE: --capture-config captured nothing from node '%s' (type '%s'): the command reads only frr, nft-fw and host "
             "nodes.")

# PO-9 (§4.5-g WI-11): the texts the founder ratified (45G-S16-R1 to -R4, -R6).
DECLARATION = ("SONiC is a "  # written over several lines: see P9-DECL's coverage limit
               "supported "
               "NOS in this release on `sonic-vm` nodes, with an image of SONiC 202405 built by "
               "`contrib/sonic-image-build/`. Supported means that every item of the checklist below is implemented and "
               "proven within the limits this page states, or declared unsupported with a clear message. It does not mean "
               "parity with FRR, and no other SONiC version is proven.")
CHECKLIST_HEAD = '## What "supported" means'
CHECKLIST = (  # v8's five headings, in its order, and what "supported" requires under each
    ("Lifecycle", "the topology schema recognizes the node type; the lab deploys, is destroyed, and starts clean; "
     "provisioning applies interfaces, addresses and routing configuration; Cassian Gate generates the configuration in the "
     "NOS's own format, or the documented preconfigured mode takes yours; and a readiness check waits for routing before the "
     "tests run. On a `sonic-vm` node with BGP declared, `cassian up` also waits until `bgpd` answers, for at most 30 "  # D-16
     "seconds, and fails by name if it does not."),
    ("Validation", "`ping` and `tcp` tests work from and through the node; invariant types read the NOS's own state; a failed "
     "invariant shows the state that was observed; scenarios work, with faults, waits and grey failures; and your own `exec` "
     "checks run on the node."),
    ("Change workflow", "a candidate configuration in the NOS's format is applied; a two-run comparison runs end to end; "
     "state-capture profiles exist for the NOS's own show commands; and a run with the NOS's artifacts replays."),
    ("Operational", "`cassian status` and `cassian collect` read each node type by its own means; a wait for BGP works on the "
     "NOS; and `cassian doctor` checks what the NOS needs on the host."),
    ("Documentation", "proof topologies and proof recipes exist for the NOS; the CLI reference covers its behaviour; and its "
     "limits and unsupported capabilities are stated."),
)
CLI_HEAD = "## 7) VM-runtime behaviour"
W11_TEXTS = (
    ("page", "R1, the declaration", "\n\n" + DECLARATION + "\n\n"),
    ("page", "R2, what supported means", "\n\n" + CHECKLIST_HEAD + "\n\nA NOS is supported when every item below is implemented "
     "and proven within the limits this page states, or declared unsupported with a clear message.\n\n"
     + "".join("- **%s:** %s\n" % row for row in CHECKLIST) + "\n"),
    ("page", "R6, the spine", "\n- A `sonic-vm` node cannot be an EVPN spine: `role: spine` on one is rejected at validation "
     "time with exit code `2`.\n"),
    ("readme", "R3, the roadmap sentence", "\n\nPost-v2 expansion deepened FRR first, then added SONiC as the next open NOS; "
     "its support status and its limits are stated in [VM Runtime Capabilities](docs/vm-runtime-capabilities.md). Arista "
     "follows as the first commercial NOS, without weakening deterministic gate authority.\n\n"),
    ("cli", "R4, section 7's heading and pointer", "\n\n" + CLI_HEAD + "\n\nSONiC's support status, what \"supported\" means, and "
     "the limits are stated in [VM Runtime Capabilities](vm-runtime-capabilities.md).\n\n"),
)
DECLARES = tuple(re.compile(p, re.I) for p in (  # a line that declares SONiC supported
    r"\bsonic\b[^.]{0,60}\b(?:is|are)\b(?![^.]{0,20}\bnot\b)[^.]{0,40}\bsupported\b",
    r"\bsupports\s+(?:the\s+)?sonic\b",
    r"\bsonic(?:-vm)?\b[\s`*]*[|:]+[\s`*]*supported\b",
    r"\bsupported\s+NOS(?:es)?\b[^.]{0,60}\bsonic\b"))
FUTURE = re.compile(r"\b(?:will|shall|adds?|going to|plans?|planned|upcoming|coming|future|soon|later|roadmap|not yet)\b", re.I)
DISCLAIMER = ("Status values report what this release's code implements for each check on each node type. This catalogue makes "
              "no NOS-support declaration and is not a qualification claim.")
DISCLAIMER_2 = ("A status says what this release's code can run. It is not a NOS-support declaration and not a qualification "
                "claim: it does not say that a network operating system is fit for any purpose, and it promises nothing about "
                "later releases.")
REGISTRY_IMAGE = "ghcr.io/cassian-gate/sonic-vm"

# WI-17's behaviour legs (amendment 04, BR-33): what keeps T-38 and T-40 to T-43 true.
SMOKE = REPO / "topologies" / "vm-assertion-smoke.yaml"
LEAF_FX = REPO / "tests" / "fixtures" / "sonic-4_5e-add01" / "live-ld1.yaml"
RIB_CAPTURE = REPO / "tests" / "fixtures" / "sonic-4_5d-h1b3" / "h1b3_rib_table_before.out"
BGP_CAPTURE = REPO / "tests" / "fixtures" / "sonic-4_5e-add01" / "evpn_running_config_block.out"
IMAGE_PORTS = {"10.0.0.%d/31" % (2 * i): "Ethernet%d" % (4 * i) for i in range(32)}  # 10.0.0.0/31 to 10.0.0.62/31
IMAGE_LOOPBACK, IMAGE_AS = "10.1.0.1/32", "65100"
AUTO_NET = "10.0.0.0/16"
POINTS = (  # T-42: (document, what the page says is there)
    ("cli", "Expected peers are derived only from links between two `frr` nodes, so a `sonic-vm` node prints `BGP (none)`"),
    ("cli", "Expected routes are derived for `frr` nodes only, so a `sonic-vm` node prints no ROUTES line"),
    ("cli", "refused: show followed by any leading part of \"techsupport\""),
    ("cheat", "\n## SONiC (`sonic-vm`) candidates\n"),
    ("cheat", "Restate in the candidate every field you need."),
    ("cheat", "or `hwsku`, `platform` or `mac` under `DEVICE_METADATA.localhost`, is refused before any lab"),
    ("cheat", "a candidate that sets `docker_routing_config_mode` or `frr_mgmt_framework_config` under "
              "`DEVICE_METADATA.localhost` is refused before any lab"))
WINDOW, WINDOW_READER = "VM_GUEST_READY_TIMEOUT_S", "verify_sonic_vm_ready"

# One valid value per type token for the minimal instances, as P10 of tests/checks_catalogue_coherence_proof.py.
VALUES = {
    "as_path_regex": "^65001$", "boolean": True, "cidr": "10.10.10.0/24", "community": "65000:1",
    "community_list": ["65000:1", "65000:2"], "exec_assertion": {"contains": "x"}, "integer": 1,
    "ip": "198.51.100.28", "ipv4": "198.51.100.28", "mac": "00:11:22:33:44:55", "node": OTHER,
    "number": 1.5, "string": "x", "string_list": ["t1"],
}
BY_NAME = {("node", "node"): VANTAGE, ("node", "src"): VANTAGE, ("integer", "port"): 179, ("integer", "vni"): 10100,
           ("integer", "expected"): 100, ("integer", "timeout_s"): 5, ("string", "command"): 'vtysh -c "show version"',
           ("string", "interface"): "eth1"}

FAILS: list = []
PASSES = 0


def check(name, cond, detail=""):
    global PASSES
    if cond:
        PASSES += 1
        print("PASS  " + name)
    else:
        FAILS.append(name)
        print("FAIL  " + name + (("  -- " + str(detail)[:400]) if detail != "" else ""))


# ---------------------------------------------------------------------------------------------------------------
# The provider's declarations, as `cassian checks --json` prints them
# ---------------------------------------------------------------------------------------------------------------

def catalogue():
    r = subprocess.run([sys.executable, "-B", str(SRC / "cassian.py"), "checks", "--json"], cwd=str(REPO),
                       capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        return r.returncode, None
    try:
        return 0, json.loads(r.stdout)
    except ValueError:
        return 0, None


def cells_of(cat, ntype):
    return {c["id"]: (c["kind"], (c.get("status", {}).get(ntype) or {}).get("state")) for c in cat["checks"]}


def wanted(cells, cls, kind, split=frozenset()):
    """The checks a list should name. A role-split check (split_checks) is refused as a destination and runs as a
    source, so a list of what runs names it too, outside the invariant list (§4.5-g WI-12; PO-8: `tcp_src` read as
    `tcp` from a node of this type)."""
    out = {i for i, (k, s) in cells.items()
           if (s == "implemented") == (cls == "run")
           and (kind is None or (k == "invariant") == (kind == "invariant"))}
    if cls == "run" and kind != "invariant":
        out |= set(split)
    return out


def split_checks(cells, provider=None):
    """Checks whose cell is not implemented and whose source-role token `<check>_src` the provider declares
    implemented: on a sonic-vm node, `tcp` (§4.5-g WI-12; R-1, H-5)."""
    p = provider if provider is not None else M.NOS_PROVIDERS[NTYPE]
    return {i for i, (_k, s) in cells.items()
            if s != "implemented" and T.capability_for(p, i + "_src").state == T.CAP_IMPL}


# ---------------------------------------------------------------------------------------------------------------
# The two documents
# ---------------------------------------------------------------------------------------------------------------

def section(text, heading_re):
    m = re.search(r"^%s\n(.*?)(?=^## |\Z)" % heading_re, text, flags=re.M | re.S)
    return m.group(1) if m else None


def page_lists(page, universe):
    sec = section(page, re.escape(PAGE_SECTION)) or ""
    out = {}
    for label, _cls, _kind in PAGE_LISTS:
        b = re.search(r"^- \*\*%s\*\*(.*)$" % re.escape(label), sec, flags=re.M)
        out[label] = None if b is None else {t for t in re.findall(r"`([^`]+)`", b.group(1)) if t in universe}
    return out


def page_problems(lists, cells, split=frozenset()):
    bad = []
    for label, cls, kind in PAGE_LISTS:
        got = lists.get(label)
        if got is None:
            bad.append("no list '%s'" % label)
            continue
        want = wanted(cells, cls, kind, split)
        if got != want:
            bad.append("%s missing %s, extra %s" % (label, sorted(want - got), sorted(got - want)))
    return bad


def words(text, universe):
    return {u for u in universe if re.search(r"(?<![\w-])%s(?![\w-])" % re.escape(u), text)}


def cli_lists(cli, universe):
    sec = section(cli, r"## 7\) [^\n]*") or ""
    para = next((ln for ln in sec.splitlines() if ln.startswith(CLI_LEAD)), "")
    i = para.find(CLI_REFUSED)
    j = para.find(CLI_REFUSED_END, i) if i >= 0 else -1
    if not para or i < 0 or j < 0:
        return None
    return words(para[:i], universe), words(para[i:j], universe)


def cli_problems(lists, cells, split=frozenset()):
    if lists is None:
        return ["section 7's paragraph, or its markers, not found"]
    bad = []
    for got, cls in zip(lists, ("run", "refused")):
        want = wanted(cells, cls, None, split)
        if got != want:
            bad.append("%s missing %s, extra %s" % (cls, sorted(want - got), sorted(got - want)))
    return bad


def bullets(text, lead):
    """The list that follows the line `lead`, one string per top-level item (its indented items with it)."""
    m = re.search(r"^%s\n\n((?:[- ].*\n)+)" % re.escape(lead), text, flags=re.M)
    return re.findall(r"^- .*(?:\n .*)*", m.group(1), flags=re.M) if m else []


def ticked(text, universe):
    return {t for t in re.findall(r"`([^`]+)`", text) if t in universe}


def cheat_refs(cheat, universe):
    """The checks the reference list calls rejected, and those it calls not rejected."""
    rows = bullets(cheat, CHEAT_REFS)
    return tuple(set().union(*[ticked(b, universe) for b in rows if b.startswith(p)]) for p in (CHEAT_REJ, CHEAT_NOT))


def cheat_problems(cheat, cells, split=frozenset()):
    """P8-CHEAT (45G-S11-R2; BR-8, BR-12): the cheatsheet's vm-node blocks against the provider's declarations."""
    universe, bad = set(cells), []

    def compare(what, got, want):
        if got != want:
            bad.append("%s missing %s, extra %s" % (what, sorted(want - got), sorted(got - want)))

    block = bullets(cheat, CHEAT_BOUNDARY)
    roles = [CHEAT_ROLE % (c, c) for c in sorted(split)]
    for want in roles + [CHEAT_DERIVED]:
        if block.count(want) != 1:
            bad.append("the boundary block holds %d times: %s" % (block.count(want), want[:60]))
    other = set().union(*[ticked(b, universe) for b in block if b not in roles])
    if other & wanted(cells, "refused", None):
        bad.append("the boundary block names %s outside its role line" % sorted(other & wanted(cells, "refused", None)))
    i = cheat.find(CHEAT_SET[0])
    j = cheat.find(CHEAT_SET[1], i) if i >= 0 else -1
    compare("the implemented set", ticked(cheat[i:j], universe) if j > i else set(),
            wanted(cells, "run", None, split) - CHEAT_ELSEWHERE)
    rows = bullets(cheat, CHEAT_REFS)
    rej = " ".join(b for b in rows if b.startswith(CHEAT_REJ))
    kept = " ".join(b for b in rows if b.startswith(CHEAT_NOT))
    named_rej, named_not = cheat_refs(cheat, universe)
    compare("rejected", named_rej, wanted(cells, "refused", None))
    compare("not rejected", named_not, wanted(cells, "run", "test", split) - {"exec"})
    for c in sorted(split):
        if CHEAT_REJ_DST % c not in rej or CHEAT_NOT_SRC % c not in kept:
            bad.append("%s is not listed by role (dst rejected, src not)" % c)
    if kept.count(CHEAT_NOT_INV) != 1:
        bad.append("the not-rejected lines do not give the invariant types by the implemented set")
    return bad


# ---------------------------------------------------------------------------------------------------------------
# validate, resolve and render, in process
# ---------------------------------------------------------------------------------------------------------------

def load(p):
    return yaml.safe_load(Path(p).read_text(encoding="utf-8"))


def base_topology():
    t = load(BASE_FX)
    t["tests"] = []
    t.pop("scenarios", None)
    return t


def validate(topo):
    prev = cc._QUIET_DIE
    cc._QUIET_DIE = True  # as cmd_validate --json: die() raises SystemExit(<message>)
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            E.ensure_valid_topology(topo)
            resolved = E.resolve_topology(topo, topo_path=None)
            E.validate_scenarios(resolved)
            E.build_coverage_model(resolved, topo_path=None)
        return True, "", resolved
    except SystemExit as e:
        return False, str(e).strip(), None
    finally:
        cc._QUIET_DIE = prev


def value(p):
    tok = p["types"][0]
    if (tok, p["name"]) in BY_NAME:
        return copy.deepcopy(BY_NAME[(tok, p["name"])])
    if tok == "enum":
        return "pass" if "pass" in p["values"] else p["values"][0]
    return copy.deepcopy(VALUES[tok])


def minimal_test(entry, role="src"):
    spec = entry["parameters"]
    t = {"name": "t_%s" % entry["id"], "kind": entry["kind"]}
    if entry["kind"] == "invariant":
        t["type"] = entry["id"]
    by = {p["name"]: p for p in spec["params"]}
    for p in spec["params"]:
        if p["required"]:
            t[p["name"]] = value(p)
    for c in spec["constraints"]:
        if c["operator"] == "exactly_one_of":
            first = by[c["params"][0]]
            t[first["name"]] = OTHER if "node" in first["types"] else value(first)
    if role == "dst":  # a role-split check is refused in its destination role (§4.5-g WI-12)
        t["src"], t["dst"] = OTHER, VANTAGE
    return t


def as_frr(topo, name):
    t = copy.deepcopy(topo)
    for n in t["nodes"]:
        if n.get("name") == name:
            n["type"] = "frr"
            n.pop("runtime", None)
            n.pop("image", None)
    return t


def refusal_problems(refused_ids, cat, split=frozenset()):
    byid = {c["id"]: c for c in cat["checks"]}
    bad, controls = [], 0
    for i in sorted(refused_ids):
        if i not in byid:
            bad.append("%s: not a catalogue check" % i)
            continue
        topo = base_topology()
        topo["tests"] = [minimal_test(byid[i], "dst" if i in split else "src")]
        ok, msg, _r = validate(topo)
        if ok:
            bad.append("%s: validate admits it with %s as the vantage" % (i, VANTAGE))
        elif "'%s'" % VANTAGE not in msg and " %s " % VANTAGE not in msg:
            bad.append("%s: refused, but the message does not name %s: %s" % (i, VANTAGE, msg[:120]))
        if (byid[i]["status"].get("frr") or {}).get("state") == "implemented":
            controls += 1
            ok2, msg2, _r2 = validate(as_frr(topo, VANTAGE))
            if not ok2:
                bad.append("%s: with %s as an frr node validate still refuses: %s" % (i, VANTAGE, msg2[:120]))
    return bad, controls


def admission_problems(ids, cat):
    """P8-CHEAT: validate admits each check's minimal test with the `sonic-vm` node as its vantage."""
    byid, bad = {c["id"]: c for c in cat["checks"]}, []
    for i in sorted(ids):
        topo = base_topology()
        topo["tests"] = [minimal_test(byid[i])]
        ok, msg, _r = validate(topo)
        if not ok:
            bad.append("%s: refused with %s as the vantage: %s" % (i, VANTAGE, msg[:120]))
    return bad


def tcp_role_problems(cat, page, provider=None):
    """P8-TCP: the provider's tcp declarations, validate by role, and the page's two reasons (REQ-45G-14, -15)."""
    p = provider if provider is not None else M.NOS_PROVIDERS[NTYPE]
    # The declarations themselves: capability_for answers UNSUP with a generated message for an undeclared token.
    tcp_d, src = p.capabilities.get("tcp"), T.capability_for(p, "tcp_src")
    tcp_msg = (tcp_d.message if tcp_d is not None else "") or ""
    bad = []
    if tcp_d is None or tcp_d.state == T.CAP_IMPL or not tcp_msg:
        bad.append("the provider does not declare tcp unsupported with a message (%s)"
                   % (tcp_d.state if tcp_d is not None else "undeclared"))
    if src.state != T.CAP_IMPL:
        bad.append("the provider does not declare tcp_src implemented (%s)" % src.state)
    entry = next((c for c in cat["checks"] if c["id"] == "tcp"), None)
    if entry is None:
        return bad + ["tcp is not a catalogue check"]
    for role in ("src", "dst", "to"):
        t = minimal_test(entry, "src" if role == "src" else "dst")
        if role == "to":
            t["to"] = t.pop("dst")
        topo = base_topology()
        topo["tests"] = [t]
        ok, msg, _r = validate(topo)
        if role == "src" and not ok:
            bad.append("a tcp test with %s as src is refused: %s" % (VANTAGE, msg[:120]))
        elif role != "src" and ok:
            bad.append("a tcp test with %s as %s is admitted" % (VANTAGE, role))
        elif role != "src" and ("Why: %s. " % tcp_msg) not in msg:
            bad.append("a tcp test with %s as %s is refused without the provider's message: %s"
                       % (VANTAGE, role, msg[:120]))
    ifs_d = p.capabilities.get("interface_state")
    ifs = (ifs_d.message if ifs_d is not None else "") or ""
    for name, text in (("tcp", tcp_msg), ("interface_state", ifs)):
        n = page.count(text) if text else 0
        if n != 1:
            bad.append("the page states the provider's %s message %d times" % (name, n))
    return bad


P20_STATEMENTS = ("runs from a sonic-vm node", "only a sonic-vm destination is refused", "nc")


def reason_problems(cat, provider=None):
    """P20-REASON (REQ-45G-49): `cassian checks --json`'s reason for tcp on sonic-vm."""
    p = provider if provider is not None else M.NOS_PROVIDERS[NTYPE]
    cell = next((c["status"].get(NTYPE) for c in cat["checks"] if c["id"] == "tcp"), None) or {}
    reason, want = cell.get("reason") or "", T.capability_for(p, "tcp").message
    bad = []
    if reason != want:
        bad.append("reason %r is not the provider's message %r" % (reason[:80], (want or "")[:80]))
    for s in P20_STATEMENTS:
        if not re.search(r"(?<![\w-])%s(?![\w-])" % re.escape(s), reason):
            bad.append("the reason does not say %r" % s)
    return bad


def s1_with(topo, change):
    t = copy.deepcopy(topo)
    change(next(n for n in t["nodes"] if n.get("name") == VANTAGE))
    return t


S13_KEYS = (  # (the key as validate names it, the change that declares it)
    ("bgp.route_maps", lambda n: n.setdefault("bgp", {}).update(
        route_maps=[{"name": "RM-S13", "entries": [{"seq": 10, "action": "permit"}]}])),
    ("bgp.neighbors[1].ipv4_unicast.route_map_in",
     lambda n: n["bgp"]["neighbors"][0].update(ipv4_unicast={"route_map_in": "RM-S13"})),
    ("ospf", lambda n: n.update(ospf={"area": 0, "networks": ["10.0.0.0/24"]})),
    ("static_routes", lambda n: n.update(static_routes=[{"prefix": "203.0.113.0/24"}])),
    ("networks: 203.0.113.0/24", lambda n: n.update(networks=["%s/32" % n["router_id"], "203.0.113.0/24"])),
)


def own_loopback(n):
    n["networks"] = ["%s/32" % n["router_id"]]


def key_problems(base, keys=S13_KEYS):
    bad = []
    for key, change in keys:
        ok, msg, _r = validate(s1_with(base, change))
        if ok or ("node '%s': '%s' is refused on a '%s' node" % (VANTAGE, key, NTYPE)) not in msg:
            bad.append("%s: %s" % (key, "admitted" if ok else msg[:120]))
    return bad


def expected_routes(ntype):
    """What `status --routes` expects of one linked node of `ntype` that declares a router_id (P8-ROUTES)."""
    topo = {"nodes": [{"name": "n1", "type": ntype, "router_id": "192.0.2.72"}, {"name": "h1", "type": "host"}],
            "links": [{"endpoints": ["n1:eth1", "h1:eth1"], "ipv4": ["198.51.100.2/31", "198.51.100.3/31"]}]}
    return derive_expected_routes_for_frr(topo).get("n1") or set()


def text_problems(docs, texts=W14_TEXTS):
    bad = ["%s states %s %d times" % (doc, what, docs[doc].count(text))
           for doc, what, text in texts if docs[doc].count(text) != 1]
    if S13_OLD in docs["page"]:
        bad.append("the page still says the keys pass validation")
    return bad


def w16_problems(docs):
    return text_problems(docs, W16_TEXTS) + ["%s still says %r" % (d, t) for d, t in W16_GONE if t in docs[d]]


def w17_problems(docs):
    return text_problems(docs, W17_TEXTS)


def pmr_problems(docs):
    return text_problems(docs, PMR_TEXTS) + ["%s still says %r" % (d, t) for d, t in PMR_GONE if t in docs[d]]


STAND_INS = {  # another version, 201911, is listed first and sits behind the tag
    "docker": 'echo "docker $*" >> "$P17_LOG"\ncase "$1" in\n  images) echo vrnetlab/sonic_sonic-vs:201911; '
              'echo vrnetlab/sonic_sonic-vs:202405;;\n  image) echo \'[{"Config": {"Labels": {"version": "201911"}}}]\';;\nesac',
    "git": 'mkdir -p "${@: -1}/sonic"', "make": ":", "containerlab": ":"}


def tag_run():
    """P17-TAG: (doctor's sonic-vm line, build.sh's `docker tag` calls), each run whole on the stand-ins."""
    with tempfile.TemporaryDirectory(prefix="p17-") as d:
        log, qcow2 = Path(d) / "log", Path(d) / "sonic-201911.qcow2"
        qcow2.write_text("x", encoding="utf-8")
        (Path(d) / "bin").mkdir()
        for name, body in STAND_INS.items():
            f = Path(d) / "bin" / name
            f.write_text("#!/usr/bin/env bash\n%s\nexit 0\n" % body, encoding="utf-8")
            f.chmod(0o755)
        env = dict(os.environ, P17_LOG=str(log), PATH="%s%s%s" % (Path(d) / "bin", os.pathsep, os.environ.get("PATH", "")))
        out = []
        for argv in ([sys.executable, "-B", str(SRC / "cassian.py"), "doctor"],
                     ["bash", str(REPO / "contrib" / "sonic-image-build" / "build.sh"), str(qcow2)]):
            log.write_text("", encoding="utf-8")
            r = subprocess.run(argv, cwd=str(REPO), env=env, capture_output=True, text=True, timeout=300)
            out.append((r.returncode, r.stdout, log.read_text(encoding="utf-8").splitlines()))
    (rc1, text, asked), (rc2, _t, built) = out
    return (rc1, [ln.strip() for ln in text.splitlines() if "sonic-vm" in ln], [c for c in asked if "sonic-vm" in c],
            rc2, [c for c in built if c.startswith("docker tag ")])


def captured_problems(rib, cfg):
    """P17-IMAGE: what two provisioned guests held, as the captures of §4.5-d and §4.5-e have it."""
    def on(prefix):
        return {h.get("interfaceName") for e in rib.get(prefix, []) if e.get("protocol") == "connected"
                for h in e.get("nexthops", [])}
    bad = ["%s is on %s" % (p, sorted(on(p))) for p, port in sorted(IMAGE_PORTS.items()) if on(p) != {port}]
    if on(IMAGE_LOOPBACK) != {"Loopback0"}:
        bad.append("the image's loopback is not on Loopback0")
    if on("198.51.100.0/31") != {"Ethernet0"} or on("192.0.2.11/32") != {"Loopback0"}:
        bad.append("the declared addresses are not beside the image's")
    peers = re.findall(r"^ neighbor (\S+) remote-as \d+$", cfg, flags=re.M)
    own = [p for p in peers if p.startswith("10.0.0.")]
    if len(own) != 31 or len(peers) != 32:
        bad.append("%d neighbours of the image's and %d in all, want 31 and the declared one" % (len(own), len(peers)))
    if re.findall(r"^router bgp (\d+)$", cfg, flags=re.M) != [IMAGE_AS]:
        bad.append("the captured AS number is not %s" % IMAGE_AS)
    return bad


def overlay_problems(base):
    """P17-IMAGE: the generated configuration of a node with a neighbour, with and without `asn`."""
    bad = []
    for what, topo, want in (("asn declared", base, str(next(n for n in base["nodes"] if n["name"] == VANTAGE)["asn"])),
                             ("no asn", s1_with(base, lambda n: n.pop("asn")), None)):
        ok, msg, _r = validate(topo)
        doc = (render(topo) if ok else {}).get("config_db.json") or {}
        if not ok or not doc.get("BGP_NEIGHBOR"):
            bad.append("%s: validate %s, neighbours %s" % (what, ok, doc.get("BGP_NEIGHBOR")))
        if doc.get("DEVICE_METADATA", {}).get("localhost", {}).get("bgp_asn") != want:
            bad.append("%s: bgp_asn is %r, want %r" % (what, doc.get("DEVICE_METADATA"), want))
        if "null" in json.dumps(doc) or any(k.split("|")[-1] in IMAGE_PORTS or k.split("|")[-1] == IMAGE_LOOPBACK
                                            for t in doc.values() for k in t):
            bad.append("%s: the overlay touches an address of the image" % what)
    return bad


def auto_problems(want="10.0.0.%d/31"):
    """P17-IMAGE: links without `ipv4`, the sonic-vm node on either end, one of them to a host with its own address; and a
    SONiC leaf's link in `fabric.evpn`."""
    vm = {"name": "s1", "type": NTYPE, "runtime": "vm", "image": S.SONIC_DEFAULT_IMAGE}
    topo = {"name": "p17", "tests": [], "nodes": [vm, {"name": "r1", "type": "frr"},
                                                  {"name": "h1", "type": "host", "ip": "192.168.9.10/24", "gw": "192.168.9.1"}],
            "links": [{"endpoints": ["r1:eth1", "s1:eth1"]}, {"endpoints": ["s1:eth2", "h1:eth1"]}]}
    ok, msg, res = validate(topo)
    got = [link.get("ipv4") for link in (res or {}).get("links", [])]
    bad = [] if ok and got == [[want % 0, want % 1], [want % 2, want % 3]] else ["links without ipv4 get %s (%s)" % (got, msg[:80])]
    leaf = copy.deepcopy(dict(load(LEAF_FX), tests=[]))
    leaf.pop("scenarios", None)
    for link in leaf["links"]:
        link.pop("ipv4", None)
    ok, msg, res = validate(leaf)
    if not ok or res["links"][0]["ipv4"] != [want % 0, want % 1]:
        bad.append("a fabric link without ipv4 gets another range (%s)" % msg[:80])
    topo["links"][0]["ipv4"] = ["10.0.0.4/31", "10.0.0.5/31"]
    if not validate(topo)[0]:
        bad.append("validate refuses a link inside the image's range")
    smoke = load(SMOKE)
    at = [link["ipv4"] for link in smoke["links"] if any(e.startswith("s1:") for e in link["endpoints"])]
    if at != [["10.0.0.0/31", "10.0.0.1/31"]] or not {i.split("/")[0] + "/31" for i in at[0]} & set(IMAGE_PORTS):
        bad.append("the smoke example's SONiC link is %s" % at)
    return bad


def preconfigured_absent(prefixes):
    """P17-IMAGE: the prefixes on which validate does not refuse `route_absent` as the image's own, on a preconfigured node."""
    node, left = preconfigured_paths()[0][0], []
    for p in sorted(prefixes):
        topo = dict(load(PRE_FX), tests=[{"name": "t", "kind": "invariant", "type": "route_absent", "node": node, "prefix": p}])
        topo.pop("scenarios", None)
        for n in topo["nodes"]:
            if n.get("sonic_config_db"):
                n["sonic_config_db"] = str(PRE_FX.parent / PRE_FILE)
        ok, msg, _r = validate(topo)
        if ok or ("route_absent.prefix %r is a stock route of node %r" % (p, node)) not in msg:
            left.append(p)
    return left


BAD_IDS = ("not-an-address", "300.1.1.1", "192.0.2.1/32", 17)


def malformed_ids():
    """P17-CHECK: per malformed router_id, whether validate admits it on (a sonic-vm node outside a fabric, an SONiC leaf)."""
    leaf, out = dict(load(LEAF_FX), tests=[]), {}
    leaf.pop("scenarios", None)
    for rid in BAD_IDS:
        inside = copy.deepcopy(leaf)
        next(n for n in inside["nodes"] if n.get("type") == NTYPE)["router_id"] = rid
        out[rid] = (validate(s1_with(base_topology(), lambda n: n.update(router_id=rid)))[0], validate(inside)[0])
    return out if validate(leaf)[0] else {}


def maskless(cat, prefix="192.0.2.0"):
    """P17-CHECK: (checks that take a prefix, those on which validate admits `prefix`, by default one without a mask)."""
    takes = [c for c in cat["checks"] if (c["status"].get(NTYPE) or {}).get("state") == "implemented"
             and any(p["name"] == "prefix" for p in c["parameters"]["params"])]
    return ({c["id"] for c in takes},
            {c["id"] for c in takes if validate(dict(base_topology(), tests=[dict(minimal_test(c), prefix=prefix)]))[0]})


def src_if_from_vm(tree):
    """P17-CHECK: the tracked topology files in which a test or a wait names `src_if` and starts on a sonic-vm node."""
    hits = []
    for path in sorted(p for p in tree if p.endswith((".yaml", ".yml")) and "src_if" in tree[p]):
        doc = yaml.safe_load(tree[path])
        vms = {n.get("name") for n in doc.get("nodes") or [] if isinstance(n, dict) and n.get("type") == NTYPE}
        todo = [doc]
        while todo:
            x = todo.pop()
            if isinstance(x, dict) and "src_if" in x and (x.get("src") or x.get("from")) in vms:
                hits.append(path)
            todo.extend(x.values() if isinstance(x, dict) else x if isinstance(x, list) else ())
    return hits


def window_problems(sources):
    """P17-WINDOW: `sources` is {file name: text} of src/. One literal assignment, one reader, and no argument for it."""
    sets, reads, args = [], set(), []
    for name, text in sources.items():
        for fn in ast.walk(ast.parse(text)):
            if isinstance(fn, ast.FunctionDef):
                if any(isinstance(n, ast.Name) and n.id == WINDOW and isinstance(n.ctx, ast.Load) for n in ast.walk(fn)):
                    reads.add(fn.name)
                if fn.name == WINDOW_READER:
                    a = fn.args
                    args.append([x.arg for x in a.posonlyargs + a.args + a.kwonlyargs] + [x.arg for x in (a.vararg, a.kwarg) if x])
            elif isinstance(fn, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                for t in fn.targets if isinstance(fn, ast.Assign) else [fn.target]:
                    if (t.id if isinstance(t, ast.Name) else getattr(t, "attr", "")) == WINDOW:
                        sets.append(ast.unparse(fn.value) if fn.value is not None else None)
    bad = [] if sets == ["300"] else ["%s is set to %s" % (WINDOW, sets)]
    if reads != {WINDOW_READER} or args != [["rt", "lab", "node"]]:
        bad.append("it is read by %s, whose arguments are %s" % (sorted(reads), args))
    return bad


def as_path_types():
    """The declared node types on which validate admits a minimal bgp_as_path check."""
    extra = {NTYPE: {"runtime": "vm", "image": "local/sonic-vm:202405"}}
    out = set()
    for ntype in ("frr", NTYPE, "nft-fw", "host", "linux"):
        ok, _msg, _res = validate({
            "name": "w16", "nodes": [dict({"name": "n1", "type": ntype}, **extra.get(ntype, {})), {"name": "n2", "type": "frr"}],
            "links": [{"endpoints": ["n1:eth1", "n2:eth1"]}],
            "tests": [{"name": "t", "kind": "invariant", "type": "bgp_as_path", "node": "n1", "prefix": "10.0.0.0/24",
                       "as_path": "^65001$", "expect": "pass"}]})
        if ok:
            out.add(ntype)
    return out


class Answering:
    """A stand-in runtime: every exec exits 0 with one line (P22-SKIP)."""

    def exec(self, lab, node, argv, **_k):
        return subprocess.CompletedProcess(argv, 0, "x\n", "")


def capture_run(flag=True):
    """`cassian run --capture-config` through the engine's own cmd_run: (exit, its lines on the capture, the manifest's
    skipped nodes, whether the manifest is as the capture wrote it)."""
    kinds = (("x1", "linux"), ("s1", NTYPE), ("r1", "frr"), ("h1", "host"), ("f1", "nft-fw"))
    topo = {"name": "p22-capture", "links": [], "tests": [], "nodes": [{"name": n, "type": t} for n, t in kinds]}
    topo["nodes"][1]["image"] = "local/sonic-vm:202405"
    import cassian_artifacts as A
    import cassian_runtime_container as RC
    saved = {m: m.LABS_DIR for m in (cc, A, RC)}
    saved_e = {k: getattr(E, k) for k in ("LABS_DIR", "cmd_up", "get_runtime", "_capture_config_run_exploration")}
    wrote, out, code, unchanged = {}, io.StringIO(), None, False

    def capture(rt, *, lab):
        p = saved_e["_capture_config_run_exploration"](rt, lab=lab)
        wrote["path"], wrote["bytes"] = p, p.read_bytes()
        return p

    with tempfile.TemporaryDirectory(prefix="p22-") as tmp:
        try:
            E._bind_workspace_labs_dir(Path(tmp))
            f = Path(tmp) / "p22.yaml"
            f.write_text(yaml.safe_dump(topo, sort_keys=False), encoding="utf-8")
            lab = A.lab_dir(topo["name"])
            lab.mkdir(parents=True)
            resolved = M.resolve_topology(copy.deepcopy(topo), topo_path=f)
            (lab / "topology.resolved.yaml").write_text(yaml.safe_dump(resolved, sort_keys=False), encoding="utf-8")
            E.cmd_up, E.get_runtime = (lambda ns: None), (lambda *_a, **_k: Answering())
            E._capture_config_run_exploration = capture
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                try:
                    E.cmd_run(argparse.Namespace(topology=str(f), keep=True, reconfigure=True, destroy_always=False,
                                                 no_collect=True, no_test=True, capture_config=flag))
                except SystemExit as e:
                    code = e.code
            unchanged = "path" in wrote and wrote["path"].read_bytes() == wrote["bytes"]
        finally:
            for m, v in saved.items():
                m.LABS_DIR = v
            for k, v in saved_e.items():
                setattr(E, k, v)
    rows = json.loads(wrote["bytes"])["nodes"] if wrote else []
    return (code, [ln for ln in out.getvalue().splitlines() if "capture-config" in ln],
            [(r["node"], r["node_type"]) for r in rows if r["status"] == "skipped"], unchanged)


def render(topo):
    resolved = M.resolve_topology(copy.deepcopy(topo), topo_path=None)
    node = next(n for n in resolved["nodes"] if n.get("name") == VANTAGE)
    return S.gen_node_config(node, resolved, FACTS)


def preconfigured_paths():
    res = M.resolve_topology(load(PRE_FX), topo_path=PRE_FX)
    return [(n.get("name"), n.get("sonic_config_db")) for n in res["nodes"] if n.get("sonic_mode") == "preconfigured"]


def path_problems(paths):
    want = (PRE_FX.parent / PRE_FILE).resolve()
    if not paths:
        return ["no preconfigured node resolved"]
    bad = []
    for name, v in paths:
        p = Path(str(v or ""))
        if not p.is_absolute() or p != want or not p.is_file():
            bad.append("%s: resolved sonic_config_db %r, want the existing file %s" % (name, v, want))
    return bad


def title_problems(page):
    lines = page.splitlines()
    bad = []
    if not lines or lines[0] != T13_TITLE or "Non-Authoritative" in lines[0]:
        bad.append("title %r" % (lines[0] if lines else None))
    if page.count(T13_PARA) != 1:
        bad.append("T-13's boundary paragraph occurs %d times" % page.count(T13_PARA))
    return bad


def tracked_tree():
    """Every file git tracks, with its working-tree text: (exit code, {path: text}). A file that is not UTF-8 is left out."""
    r = subprocess.run(["git", "-C", str(REPO), "ls-files", "-z"], capture_output=True, timeout=120)
    out = {}
    for p in r.stdout.decode("utf-8", "surrogateescape").split("\0"):
        if p and (REPO / p).is_file():
            try:
                out[p] = (REPO / p).read_text(encoding="utf-8")
            except UnicodeDecodeError:
                pass
    return r.returncode, out


@functools.lru_cache(maxsize=None)
def declaring(text):
    return tuple(ln for ln in text.split("\n") if any(rx.search(ln) for rx in DECLARES))


def declaration_problems(tree):
    """P9-DECL: one line of the tree declares, it is the ratified one, and it opens the page."""
    page = PAGE.relative_to(REPO).as_posix()
    hits, bad = [(p, ln) for p in sorted(tree) for ln in declaring(tree[p])], []
    if hits != [(page, DECLARATION)]:
        bad.append("%d declaring lines, want the ratified one alone, on %s: %s"
                   % (len(hits), page, [(p, ln.strip()[:80]) for p, ln in hits][:4]))
    if not tree.get(page, "").startswith("%s\n\n%s\n\n%s\n\n" % (T13_TITLE, T13_PARA, DECLARATION)):
        bad.append("the declaration is not the first text after the page's boundary paragraph")
    return bad


def heading_problems(page):
    """P9-HEADS: the section after the declaration names the five headings, in order, each with what it requires."""
    after = page.partition(DECLARATION)[2]
    head = re.search(r"^## .*$", after, flags=re.M)
    if not head or head.group(0) != CHECKLIST_HEAD:
        return ["the section after the declaration is %r" % (head.group(0) if head else None)]
    rows = re.findall(r"^- \*\*([^*]+):\*\*(.*)$", section(after, re.escape(CHECKLIST_HEAD)) or "", flags=re.M)
    want = [h for h, _t in CHECKLIST]
    bad = [] if [h for h, _t in rows] == want else ["headings %s, want %s" % ([h for h, _t in rows], want)]
    return bad + ["%s states nothing" % h for h, t in rows if not t.strip()]


def readme_problems(readme):
    lines = [ln for ln in readme.split("\n") if re.search(r"\bsonic\b", ln, flags=re.I)]
    link = "](%s)" % PAGE.relative_to(REPO).as_posix()
    bad = [] if any(link in ln for ln in lines) else ["no line on SONiC points to the page"]
    return bad + ["future tense: %s" % ln.strip()[:120] for ln in lines if FUTURE.search(ln)]


def section_7_problems(cli):
    heads = re.findall(r"^## 7\).*$", cli, flags=re.M)
    bad = [] if len(heads) == 1 and "partial" not in heads[0] else ["section 7's heading: %s" % heads]
    if "](%s)" % PAGE.name not in (section(cli, r"## 7\) [^\n]*") or ""):
        bad.append("section 7 does not point to the page")
    return bad


def disclaimer_problems(cat, text):
    bad = [] if DISCLAIMER in cat.get("notices", []) else ["`cassian checks --json` does not print it"]
    lines = text.split("\n")
    return bad + ["docs/capability-catalogue.md states %d times: %s" % (lines.count(ln), ln[:60])
                  for ln in ("> " + DISCLAIMER, DISCLAIMER_2) if lines.count(ln) != 1]


def image_problems(tree):
    """P9-IMAGE: the operator documents' sonic-vm images. The second value is the number of `image:` lines read."""
    docs = {p: t for p, t in tree.items() if p == "README.md" or p.startswith("docs/")
            or (p.startswith("contrib/") and p.endswith(".md"))}
    bad = ["%s names the registry image" % p for p in sorted(docs) if REGISTRY_IMAGE in docs[p]]
    named = [(p, m) for p in sorted(docs) for m in re.findall(r"^\s*image:\s*(\S*sonic-vm\S*)", docs[p], flags=re.M)]
    return bad + ["%s: image %s is not %s" % (p, m, S.SONIC_DEFAULT_IMAGE) for p, m in named
                  if m != S.SONIC_DEFAULT_IMAGE], len(named)


# ---------------------------------------------------------------------------------------------------------------

def main():
    page = PAGE.read_text(encoding="utf-8")
    cli = CLI_REF.read_text(encoding="utf-8")
    cheat = CHEAT.read_text(encoding="utf-8")
    readme = README.read_text(encoding="utf-8")

    rc, cat = catalogue()
    cells = cells_of(cat, NTYPE) if cat else {}
    states = {s for _k, s in cells.values()}
    check("P8-CELLS `cassian checks --json` exits 0 and every check has a sonic-vm cell, both states occurring",
          rc == 0 and cells and states == {"implemented", "not implemented"},
          "rc %s, %d checks, states %s" % (rc, len(cells), sorted(map(str, states))))
    if not cells or states != {"implemented", "not implemented"}:
        return  # the precondition failed and is recorded; no leg below can be read against it
    universe = set(cells)

    split = split_checks(cells)
    check("P8-TCP the role-split checks are exactly tcp (tcp_src declared implemented, tcp refused)",
          split == {"tcp"}, sorted(split))

    lists = page_lists(page, universe)
    bad = page_problems(lists, cells, split)
    check("P8-PAGE the page's three lists equal the sonic-vm cells, tcp by role (REQ-45G-13, -14, -37)", not bad,
          "; ".join(bad))

    cl = cli_lists(cli, universe)
    bad = cli_problems(cl, cells, split)
    check("P8-CLI section 7's paragraph names the implemented and the refused checks, tcp by role (REQ-45G-6)",
          not bad, "; ".join(bad))

    refused = lists.get("Refused:") or set()
    bad, controls = refusal_problems(refused, cat, split)
    check("P8-REFUSE each check the page lists as refused is refused by validate on the sonic-vm vantage, and "
          "admitted with that node as frr (%d refused, %d controls)" % (len(refused), controls),
          refused and controls and not bad, "; ".join(bad))

    bad = tcp_role_problems(cat, page)
    check("P8-TCP validate admits tcp from the sonic-vm node and refuses it as dst and as to with the provider's "
          "message; the page states the provider's tcp and interface_state messages (REQ-45G-14, -15)", not bad,
          "; ".join(bad))
    bad = cheat_problems(cheat, cells, split)
    check("P8-CHEAT the cheatsheet's boundary block, implemented set and reference list equal the sonic-vm cells, tcp "
          "by role (45G-S11-R2; BR-8, BR-12)", not bad, "; ".join(bad))
    rej, kept = cheat_refs(cheat, universe)
    bad, controls = refusal_problems(rej, cat, split)
    check("P8-CHEAT validate refuses each reference the list calls rejected, and admits it with that node as frr "
          "(%d refused, %d controls)" % (len(rej), controls), rej and controls and not bad, "; ".join(bad))
    admitted = kept | wanted(cells, "run", "invariant")
    bad = admission_problems(admitted, cat)
    check("P8-CHEAT validate admits each reference the list calls not rejected (%d)" % len(admitted),
          kept and not bad, "; ".join(bad))
    bad = reason_problems(cat)
    check("P20-REASON the tcp reason on sonic-vm in `cassian checks --json` is the provider's message and states "
          "both roles and why (REQ-45G-49)", not bad, "; ".join(bad))

    bad = path_problems(preconfigured_paths())
    check("P8-S11 the resolved topology holds the preconfigured node's config_db.json as an absolute path",
          not bad, "; ".join(bad))
    check("P8-S11 the page states S-11", page.count(S11_TEXT) == 1, "occurs %d times" % page.count(S11_TEXT))

    base = base_topology()
    bad = key_problems(base)
    check("P8-S13 validate refuses each key Cassian Gate does not render on a generated sonic-vm node, and names it (%d)"
          % len(S13_KEYS), not bad, "; ".join(bad))
    ok, msg, _r = validate(s1_with(base, own_loopback))
    check("P8-S13 a networks entry that is the node's own loopback passes validate", ok, msg[:200])
    with_own, without = render(s1_with(base, own_loopback)) if ok else None, render(base)
    check("P8-S13 the configuration generated with it equals the one without it", with_own == without,
          "with %s / without %s" % (json.dumps(with_own, sort_keys=True)[:160],
                                    json.dumps(without, sort_keys=True)[:160]))
    docs = {"page": page, "cli": cli, "cheat": cheat, "readme": readme, "schema": SCHEMA.read_text(encoding="utf-8"),
            "schema1": (REPO / "docs" / "topology-schema-v1.md").read_text(encoding="utf-8")}
    bad = text_problems(docs)
    check("P8-W14 the page, the CLI reference and the cheatsheet state the ratified texts, each once (REQ-45G-55)",
          not bad, "; ".join(bad))
    bad = text_problems(docs, W15_TEXTS)
    check("P8-W15 the page, the CLI reference and the cheatsheet state amendment 02's texts, each once (REQ-45G-58)",
          not bad, "; ".join(bad))
    bad = w16_problems(docs)
    check("P8-W16 the page, the topology schema and the cheatsheet state amendment 03's texts, each once, and the sentences "
          "they replace are gone (REQ-45G-62)", not bad, "; ".join(bad))
    admits = as_path_types()
    check("P8-W16 validate admits bgp_as_path on an frr and on a sonic-vm node, and on no other declared type (T-32, T-33)",
          admits == {"frr", NTYPE}, "admits %s" % sorted(admits))
    bad = w17_problems(docs)
    check("P8-W17 the page, the topology schema and the cheatsheet state amendment 04's texts, each once (REQ-45G-63)",
          not bad, "; ".join(bad))
    bad = pmr_problems(docs)
    check("PMR-TEXT the page, the CLI reference, the cheatsheet and the topology schema state the sentences of the pre-main "
          "repairs, each once, and the ones they replace are gone (REQ-PMR-9, -16 to -18)", not bad, "; ".join(bad))
    present = "\u2714 sonic-vm image present (%s)" % S.SONIC_DEFAULT_IMAGE
    want = (0, [present], ["docker image inspect " + S.SONIC_DEFAULT_IMAGE], 0,
            ["docker tag vrnetlab/sonic_sonic-vs:201911 " + S.SONIC_DEFAULT_IMAGE])
    got = tag_run()
    check("P17-TAG with another version behind it, doctor reports the image present and build.sh gives it the tag (T-38)",
          got == want, got)
    rib, cfg = json.loads(RIB_CAPTURE.read_text(encoding="utf-8")), BGP_CAPTURE.read_text(encoding="utf-8")
    bad = captured_problems(rib, cfg)
    check("P17-IMAGE two provisioned guests held the image's addresses, neighbours and AS number beside the declared ones "
          "(T-40)", not bad, "; ".join(bad))
    bad = overlay_problems(base)
    check("P17-IMAGE the generated configuration touches none of them, and sets no AS number without `asn` (T-40)", not bad,
          "; ".join(bad))
    bad = auto_problems()
    check("P17-IMAGE a sonic-vm node's link without `ipv4` gets one from %s, from 10.0.0.0 on; validate passes it, and one "
          "declared there; the smoke example's link is there (T-40)" % AUTO_NET, not bad, "; ".join(bad))
    left = preconfigured_absent(S.SONIC_STOCK_PREFIXES)
    check("P17-IMAGE validate refuses route_absent on each prefix of the image on a preconfigured node (%d; T-40)"
          % len(S.SONIC_STOCK_PREFIXES), set(IMAGE_PORTS) | {IMAGE_LOOPBACK} <= S.SONIC_STOCK_PREFIXES and not left, left)
    ids = malformed_ids()
    check("P17-CHECK validate refuses a malformed router_id on a sonic-vm node outside a fabric, as on a SONiC leaf "
          "(%d forms; REQ-PMR-6)" % len(BAD_IDS), len(ids) == len(BAD_IDS) and set(ids.values()) == {(False, False)}, ids)
    takes, admitted_bare = maskless(cat)
    masked = maskless(cat, "192.0.2.0/24")[1]
    check("P17-CHECK validate refuses a prefix without a mask in every check that takes one, and admits it with its mask (%d; "
          "REQ-PMR-1)" % len(takes), len(takes) == 9 and not admitted_bare and masked == takes, (sorted(admitted_bare), sorted(takes - masked)))
    bad = ["the %s does not state %r once" % (d, t) for d, t in POINTS if docs[d].count(t) != 1]
    check("P17-POINT the CLI reference and the cheatsheet state what the page points to (T-42)", not bad, "; ".join(bad))
    sources = {p.name: p.read_text(encoding="utf-8") for p in sorted(SRC.glob("*.py"))}
    bad = window_problems(sources)
    check("P17-WINDOW the readiness window is one literal, 300, with one reader that takes it from no argument (T-43)",
          not bad, "; ".join(bad))
    check("P8-ROUTES an frr node with a router_id is expected to hold its loopback, a sonic-vm node nothing (REQ-45G-58)",
          "192.0.2.72/32" in expected_routes("frr") and expected_routes(NTYPE) == set(),
          "frr %s, sonic-vm %s" % (sorted(expected_routes("frr")), sorted(expected_routes(NTYPE))))

    code, lines, skipped, unchanged = capture_run()
    check("P22-SKIP the capture's manifest marks exactly the sonic-vm and the linux node skipped",
          skipped == [("s1", NTYPE), ("x1", "linux")], skipped)
    check("P22-SKIP `run --capture-config` prints T-18's line for each of them, in name order, and no other",
          lines == [SKIP_LINE % s for s in (("s1", NTYPE), ("x1", "linux"))], lines)
    check("P22-SKIP the skip changes neither the exit code nor the manifest", code is None and unchanged,
          "exit %r, manifest unchanged %s" % (code, unchanged))
    check("P22-SKIP without --capture-config nothing is printed and the exit is the same",
          capture_run(flag=False)[:2] == (None, []))

    bad = title_problems(page)
    check("P9-TITLE the title is T-13's and the boundary paragraph is present (REQ-45G-12)", not bad, "; ".join(bad))
    bad = text_problems(docs, W11_TEXTS)
    check("P9-TEXTS the page, the CLI reference and the README state the texts ratified for the declaration, each once "
          "(REQ-45G-11, -16, -18, -32, -36)", not bad, "; ".join(bad))
    git_rc, tree = tracked_tree()
    bad = src_if_from_vm(tree)
    check("P17-CHECK no tracked topology file runs a test with src_if from a sonic-vm node (T-41; row BL-P2-4.5c-343)",
          not bad, bad)
    bad = declaration_problems(tree)
    check("P9-DECL exactly one line of the tracked tree declares SONiC supported: the ratified one, first on the page "
          "(REQ-45G-36; %d files read)" % len(tree), git_rc == 0 and not bad, "git exit %s; %s" % (git_rc, "; ".join(bad)))
    bad = heading_problems(page)
    check("P9-HEADS the section after the declaration states what supported requires under each of the five headings "
          "(REQ-45G-18)", not bad, "; ".join(bad))
    bad = readme_problems(readme)
    check("P9-README the README points to the page and speaks of SONiC in no future tense (REQ-45G-32)", not bad,
          "; ".join(bad))
    bad = section_7_problems(cli)
    check("P9-CLI section 7's heading carries no \"partial\" and the section points to the page (REQ-45G-11)", not bad,
          "; ".join(bad))
    catalogue_page = CATALOGUE_PAGE.read_text(encoding="utf-8")
    bad = disclaimer_problems(cat, catalogue_page)
    check("P9-CAT the catalogue's disclaimer is unchanged (REQ-45G-36)", not bad, "; ".join(bad))
    bad, images = image_problems(tree)
    check("P9-IMAGE no operator document names the registry image, and each sonic-vm `image:` line gives the image the "
          "product resolves (45G-S16-R5; %d read)" % images, images and not bad, "; ".join(bad))

    # Non-vacuity: each comparator, on an in-memory copy, reports a planted difference.
    inv = sorted(wanted(cells, "run", "invariant"))
    if inv:
        m = re.search(r"^- \*\*Invariant types it runs:\*\*.*$", page, flags=re.M)
        line = m.group(0) if m else ""
        planted = page.replace(line, line.replace("`%s`" % inv[0], "`%s-x`" % inv[0], 1), 1) if line else page
        check("N P8-PAGE an invariant dropped from the page's list is reported",
              planted != page and bool(page_problems(page_lists(planted, universe), cells, split)))
    flipped = dict(cells)
    k0 = sorted(i for i, (_k, s) in cells.items() if s != "implemented")[0]
    flipped[k0] = (cells[k0][0], "implemented")
    check("N P8-PAGE a refused check whose cell reads implemented is reported",
          bool(page_problems(lists, flipped, split)))
    check("N P8-CLI a refused check whose cell reads implemented is reported",
          bool(cli_problems(cl, flipped, split)))
    if cl is not None:
        check("N P8-CLI a check dropped from the paragraph is reported",
              bool(cli_problems((cl[0] - {inv[0]} if inv else cl[0], cl[1]), cells, split)))
    impl_inv = inv[0] if inv else None
    if impl_inv:
        nb, _c = refusal_problems({impl_inv}, cat)
        check("N P8-REFUSE an implemented check listed as refused is reported (validate admits it)", bool(nb))
    check("N P8-S11 a relative resolved path is reported", bool(path_problems([("s1", PRE_FILE)])))
    check("N P8-S13 a table added to the configuration generated with the own loopback is reported",
          dict(with_own or {}, NETWORKS={"192.0.2.72/32": {}}) != without)
    check("N P8-S13 a key validate admits is reported", bool(key_problems(base, (("networks: x", own_loopback),))))
    for doc, what, text in W14_TEXTS:
        check("N P8-W14 the %s without %s is reported" % (doc, what),
              bool(text_problems(dict(docs, **{doc: docs[doc].replace(text, "", 1)}))))
    for doc, what, text in W15_TEXTS:
        check("N P8-W15 the %s without %s is reported" % (doc, what),
              bool(text_problems(dict(docs, **{doc: docs[doc].replace(text, "", 1)}), W15_TEXTS)))
    for doc, what, text in W16_TEXTS:
        check("N P8-W16 the %s without %s is reported" % (doc, what),
              bool(w16_problems(dict(docs, **{doc: docs[doc].replace(text, "", 1)}))))
    for doc, text in W16_GONE:
        check("N P8-W16 the %s with %r back is reported" % (doc, text),
              bool(w16_problems(dict(docs, **{doc: docs[doc] + text}))))
    for doc, what, text in W17_TEXTS:
        check("N P8-W17 the %s without %s is reported" % (doc, what),
              bool(w17_problems(dict(docs, **{doc: docs[doc].replace(text, "", 1)}))))
    for doc, what, text in PMR_TEXTS:
        check("N PMR-TEXT the %s without %s is reported" % (doc, what),
              bool(pmr_problems(dict(docs, **{doc: docs[doc].replace(text, "\n", 1)}))))
    for doc, text in PMR_GONE:
        check("N PMR-TEXT the %s with %r back is reported" % (doc, text), bool(pmr_problems(dict(docs, **{doc: docs[doc] + text}))))
    check("N P17-IMAGE a capture without a neighbour of the image's, or on another port, is reported",
          bool(captured_problems(rib, cfg.replace(" neighbor 10.0.0.1 remote-as 65200\n", "", 1)))
          and bool(captured_problems(dict(rib, **{"10.0.0.0/31": rib["10.0.0.2/31"]}), cfg)))
    check("N P17-IMAGE a range other than the one stated is reported", bool(auto_problems("10.1.0.%d/31")))
    check("N P17-IMAGE a prefix that is not the image's is reported", preconfigured_absent({"198.18.1.0/24"}) == ["198.18.1.0/24"])
    vm_src_if = "nodes: [{name: s1, type: %s}]\ntests: [{name: t, kind: ping, src: s1, src_if: eth1}]\n" % NTYPE
    check("N P17-CHECK a tracked topology with src_if from a sonic-vm node is reported",
          src_if_from_vm(dict(tree, **{"topologies/x.yaml": vm_src_if})) == ["topologies/x.yaml"])
    for what, old, new in (
            ("another value", WINDOW + " = 300", WINDOW + " = 600"),
            ("a value from the environment", WINDOW + " = 300", 'import os\n%s = int(os.environ.get("W", 300))' % WINDOW)):
        planted = dict(sources, **{"cassian_runtime_vm.py": sources["cassian_runtime_vm.py"].replace(old, new, 1)})
        check("N P17-WINDOW %s is reported" % what, planted != sources and bool(window_problems(planted)))
    reader = "def %s(rt: Runtime, lab: str, node: str" % WINDOW_READER
    planted = dict(sources, **{"cassian_runtime_container.py":
                               sources["cassian_runtime_container.py"].replace(reader, reader + ", timeout_s=None", 1)})
    check("N P17-WINDOW a reader that takes the window as an argument is reported",
          planted != sources and bool(window_problems(planted)))
    check("N P8-W14 the page with the earlier sentence back is reported",
          bool(text_problems(dict(docs, page=page + S13_OLD))))
    check("N P9-TITLE the old title is reported",
          bool(title_problems(page.replace(T13_TITLE, T13_TITLE + " (Non-Authoritative)", 1))))
    for doc, what, text in W11_TEXTS:
        check("N P9-TEXTS the %s without %s is reported" % (doc, what),
              bool(text_problems(dict(docs, **{doc: docs[doc].replace(text, "\n\n", 1)}), W11_TEXTS)))
    page_at, index_at = PAGE.relative_to(REPO).as_posix(), "docs/index.md"
    for what, planted in (
            ("a second declaration in docs/index.md", dict(tree, **{index_at: tree.get(index_at, "") + DECLARATION + "\n"})),
            ("the page without the declaration", dict(tree, **{page_at: page.replace(DECLARATION, "", 1)})),
            ("the declaration in other words", dict(tree, **{page_at: page.replace("no other SONiC version is", "nothing else is")})),
            ("the declaration below the checklist", dict(tree, **{page_at: page.replace(DECLARATION + "\n\n", "", 1)
                                                                  + "\n" + DECLARATION + "\n"}))):
        check("N P9-DECL %s is reported" % what, planted != tree and bool(declaration_problems(planted)))
    for form in ("Cassian Gate supports %s.", "| %s | supported |", "Supported NOSes: FRR and %s.", "%s-vm nodes are supported now."):
        check("N P9-DECL a second line in another form is reported: %s" % (form % "<the NOS>"),
              len(declaration_problems(dict(tree, **{index_at: tree.get(index_at, "") + form % "SONiC" + "\n"}))) == 1)
    check("N P9-DECL a line that says a thing is not supported on SONiC is not read as a declaration",
          not declaration_problems(dict(tree, **{index_at: "OSPF on SONiC is not " + "supported in this release.\n"})))
    for h, t in CHECKLIST:
        check("N P9-HEADS the page without the heading %s is reported" % h,
              bool(heading_problems(page.replace("- **%s:** %s\n" % (h, t), "", 1))))
    check("N P9-HEADS a heading that states nothing is reported",
          heading_problems(page.replace(CHECKLIST[0][1], "", 1)) == ["Lifecycle states nothing"])
    check("N P9-README the earlier, future sentence is reported",
          len(readme_problems("Post-v2 expansion deepens FRR first, then adds SONiC as the next open NOS.\n")) == 2)
    for what, planted in (("the earlier heading", cli.replace(CLI_HEAD + "\n", CLI_HEAD + " (partial)\n", 1)),
                          ("section 7 without its pointer", cli.replace("](%s)" % PAGE.name, "]()"))):
        check("N P9-CLI %s is reported" % what, planted != cli and bool(section_7_problems(planted)))
    check("N P9-CAT the disclaimer changed in the catalogue, or on either line of its page, is reported",
          bool(disclaimer_problems(dict(cat, notices=[]), catalogue_page))
          and all(disclaimer_problems(cat, catalogue_page.replace(x, "x", 1)) for x in (DISCLAIMER, DISCLAIMER_2)))
    cheat_at = CHEAT.relative_to(REPO).as_posix()
    for what, new in (("the registry image", REGISTRY_IMAGE + ":202405"), ("another image", "local/sonic-vm:latest")):
        check("N P9-IMAGE %s in the cheatsheet's example is reported" % what,
              bool(image_problems(dict(tree, **{cheat_at: cheat.replace("image: " + S.SONIC_DEFAULT_IMAGE, "image: " + new, 1)}))[0]))
    tcp_msg = T.capability_for(M.NOS_PROVIDERS[NTYPE], "tcp").message or ""
    check("N P8-TCP a page without the provider's tcp message is reported",
          bool(tcp_msg) and bool(tcp_role_problems(cat, page.replace(tcp_msg, tcp_msg.upper(), 1))))
    check("N P8-PAGE the page's lists read without the role split are reported (tcp runs as a source only)",
          bool(page_problems(lists, cells)))
    check("N P8-CLI the paragraph read without the role split is reported", bool(cli_problems(cl, cells)))
    for what, old, new in (
            ("the earlier boundary line (tcp not supported)", CHEAT_ROLE % ("tcp", "tcp"),
             "- **`tcp` tests are not supported** on vm-runtime nodes"),
            ("tcp's src listed as rejected", CHEAT_REJ + CHEAT_REJ_DST % "tcp", CHEAT_REJ + "`src` on `tcp`"),
            ("an implemented kind listed as rejected", CHEAT_REJ, CHEAT_REJ + "`src` on `bgp_neighbor`, "),
            ("an invariant dropped from the implemented set", "`route_absent`, `route_advertised_to`",
             "`route_advertised_to`")):
        planted = cheat.replace(old, new)
        check("N P8-CHEAT %s is reported" % what, planted != cheat and bool(cheat_problems(planted, cells, split)))
    check("N P8-CHEAT the blocks read against a refused check turned implemented are reported",
          bool(cheat_problems(cheat, flipped, split)))
    check("N P8-CHEAT a refused reference listed as not rejected is reported (validate refuses it)",
          bool(admission_problems({k0}, cat)))
    sonic = M.NOS_PROVIDERS[NTYPE]
    shipped = dict(sonic.capabilities)
    try:
        sonic.capabilities["capture_config"] = T.unsup("planted reason")
        moved = capture_run()[1]
    finally:
        sonic.capabilities.clear()
        sonic.capabilities.update(shipped)
    check("N P22-SKIP the sonic-vm line follows the provider's message, the linux line does not",
          len(moved) == 2 and moved[0].endswith("(type 'sonic-vm'): planted reason.") and moved[1] == SKIP_LINE % ("x1", "linux"),
          moved)
    plain = dataclasses.replace(sonic, capabilities={k: v for k, v in sonic.capabilities.items() if k != "tcp_src"})
    check("N P8-TCP a provider without tcp_src is reported",
          bool(tcp_role_problems(cat, page, plain)) and split_checks(cells, plain) != {"tcp"})
    gen = copy.deepcopy(cat)
    next(c for c in gen["checks"] if c["id"] == "tcp")["status"][NTYPE]["reason"] = (
        "capability 'tcp' is not declared by NOS provider 'sonic-vm' (deny-by-default)")
    check("N P20-REASON the generated reason in place of the provider's message is reported",
          bool(reason_problems(gen)))
    cut = copy.deepcopy(cat)
    cut_cell = next(c for c in cut["checks"] if c["id"] == "tcp")["status"][NTYPE]
    cut_cell["reason"] = (cut_cell.get("reason") or "").replace("only a sonic-vm destination is refused", "x")
    cut_p = dataclasses.replace(sonic, capabilities=dict(sonic.capabilities, tcp=T.unsup(cut_cell["reason"])))
    check("N P20-REASON a reason without its destination statement is reported (the provider's message cut alike)",
          reason_problems(cut, cut_p) == ["the reason does not say 'only a sonic-vm destination is refused'"],
          reason_problems(cut, cut_p))


if __name__ == "__main__":
    main()
    print("%d passed, %d failed" % (PASSES, len(FAILS)))
    sys.exit(1 if FAILS else 0)
