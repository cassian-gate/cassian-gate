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
             tests/evpn_gen_proof.py.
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
  - The sentence legs pin S-11's text, T-19 to T-21, T-25 to T-27 and T-29 to T-34; a sentence restated elsewhere is
    not read.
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
import contextlib
import copy
import dataclasses
import functools
import io
import json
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
              "validation time with exit code `2`.")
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
     "`bgp_med_equals` or `bgp_localpref_equals` finds the route missing or without the value, and when "
     "`route_advertised_to` or `route_not_advertised_to` gets a JSON reply without a list of advertised routes, as it does "
     "for a peer that is not a BGP neighbour of the node.\n"),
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
            ("cheat", "(FRR-typed)"))
SKIP_LINE = ("NOTE: --capture-config captured nothing from node '%s' (type '%s'): the command reads only frr, nft-fw and host "
             "nodes.")

# PO-9 (§4.5-g WI-11): the texts the founder ratified (45G-S16-R1 to -R4, -R6).
DECLARATION = ("SONiC is a "  # written over several lines: see P9-DECL's coverage limit
               "supported "
               "NOS in this release on `sonic-vm` nodes, with an image of SONiC 202405 built by "
               "`contrib/sonic-image-build/`. Supported means that every item of the checklist below is implemented and "
               "proven, or declared unsupported with a clear message. It does not mean parity with FRR, and no other SONiC "
               "version is proven.")
CHECKLIST_HEAD = '## What "supported" means'
CHECKLIST = (  # v8's five headings, in its order, and what "supported" requires under each
    ("Lifecycle", "the topology schema recognizes the node type; the lab deploys, is destroyed, and starts clean; "
     "provisioning applies interfaces, addresses and routing configuration; Cassian Gate generates the configuration in the "
     "NOS's own format, or the documented preconfigured mode takes yours; and a readiness check waits for routing before the "
     "tests run."),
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
     "and proven, or declared unsupported with a clear message.\n\n"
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
    docs = {"page": page, "cli": cli, "cheat": cheat, "readme": readme, "schema": SCHEMA.read_text(encoding="utf-8")}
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
