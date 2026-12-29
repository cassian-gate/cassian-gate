"""SONiC NOS provider (Phase 2 §4.5-c, REQ-45C-1; design §3.3).

Carries SONiC's NOS content behind the provider contract: identity, capability
declarations, and the lifecycle legs the ratified design assigns to SONiC by
name -- `gen_node_config`, `provision`, `nos_ready`, `convergence_wait`
(`nos-expansion-structure-design-RATIFIED.md:228, :240`). Core owns invariants,
predicate evaluation, verdicts, rendering, and artifacts (design §5); this
module never decides pass/fail and never writes an artifact.

Import floor: stdlib + the types leaf only. `cassian_common` is NOT imported --
no concrete shared value is needed here. Never engine, model, or
runtime_container. The loud-failure idiom below mirrors
`cassian_nos_types.deferred_leg` (`:102-109`): a stderr write plus
`SystemExit(2)`, so no core import is required to fail §13-grade.

SERIALIZATION IS CORE-OWNED. `gen_node_config` returns a filename -> content
mapping and writes nothing. `cassian_model` serializes the returned
`config_db.json` through `write_json_canonical` (PBE-P2-7; REQ-45C-20/-42).
The ratified design is explicit: "Providers return observations, never write
`results.json`; all authoritative results continue through core's
`write_json_canonical`. The provider contract structurally forbids artifact
authoring" (design `:254`).

HALT-1 NOTE -- FRR's deferral markers are PROVIDER-SCOPED, not contract-scoped.
`cassian_nos_frr.py:1608-1611` binds `gen_node_config` / `provision` /
`nos_ready` / `convergence_wait` to `deferred_leg(..., "4.5-d/-f")`. Those
placeholders bind FRR ONLY. SONiC implementing the same legs here is the
ratified design's own assignment (`nos-expansion-structure-design-RATIFIED.md:240`),
not an encroachment. A reader seeing FRR's "§4.5-d/-f" markers beside a SONiC
implementation of the same leg is not looking at a contradiction.
"""

from __future__ import annotations

import ast
import contextlib
import hashlib
import io
import ipaddress
import json
import re
import shlex
import sys
import time
from typing import TYPE_CHECKING, Any, Mapping

from cassian_nos_types import (
    CandidateSpec,
    CapabilityDisposition,
    CollectTarget,
    NosProvider,
    Observation,
    ObservationRequest,
    StateProfile,
    StatusObservation,
    deferred_leg,
    impl,
    unsup,
)
from cassian_common import (
    _RE_IPV4_PREFIX,
    _RE_NEIGH_LINE,
    _canonical_community_token,
    _normalize_prefix,
)

if TYPE_CHECKING:  # annotation-only (no runtime import of the runtime leaf)
    from pathlib import Path

    from cassian_runtime_container import Runtime


SONIC_NODE_TYPE = "sonic-vm"

# Contrib-owned local tag (REQ-45C-11/-31: no registry pull; built by
# contrib/sonic-image-build/build.sh). Registry-derived by the model's
# `hard_defaults` chain via `nos_default_image` (`cassian_model.py:1821-1823`).
SONIC_DEFAULT_IMAGE = "local/sonic-vm:202405"

# Stock routes of SONIC_DEFAULT_IMAGE (founder ruling D-2 = A, 2026-09-30, SP #1;
# LD-45D-2(a)). Every IPv4 prefix the image's own RIB carries before Cassian
# configures anything that the topology did not declare: the BEFORE full-table
# read of capture procedure 4_5d-h1b3-rib rev 1 (tests/fixtures/sonic-4_5d-h1b3/
# h1b3_rib_table_before.out, 38 keys) minus s1's declared prefixes in
# topologies/probe-sonic-bgp-pair.yaml (198.51.100.0/31, 192.0.2.11/32) and the one
# BGP-learned route (192.0.2.12/32): 34 connected + 1 kernel. SONiC's own evidence
# only (founder statement 2026-09-26). Canonical _normalize_prefix form. The
# model's validate step reads it through its import of this module -- no
# contract field (D-2). STATED LIMIT: one image (ffef3b5662b0), one boot, IPv4,
# default VRF; another image's stock routes are not measured.
SONIC_STOCK_PREFIXES: frozenset[str] = frozenset((
    "0.0.0.0/0", "10.0.0.0/24", "10.0.0.0/31", "10.0.0.2/31", "10.0.0.4/31",
    "10.0.0.6/31", "10.0.0.8/31", "10.0.0.10/31", "10.0.0.12/31", "10.0.0.14/31",
    "10.0.0.16/31", "10.0.0.18/31", "10.0.0.20/31", "10.0.0.22/31", "10.0.0.24/31",
    "10.0.0.26/31", "10.0.0.28/31", "10.0.0.30/31", "10.0.0.32/31", "10.0.0.34/31",
    "10.0.0.36/31", "10.0.0.38/31", "10.0.0.40/31", "10.0.0.42/31", "10.0.0.44/31",
    "10.0.0.46/31", "10.0.0.48/31", "10.0.0.50/31", "10.0.0.52/31", "10.0.0.54/31",
    "10.0.0.56/31", "10.0.0.58/31", "10.0.0.60/31", "10.0.0.62/31", "10.1.0.1/32",
))


# -------------------------
# Platform port map (REQ-45C-5; founder ruling 2026-08-17)
# -------------------------
# Topologies declare container interface names (`eth1`, `eth2`, ...). SONiC's
# ConfigDB keys its ports by platform port name (`Ethernet0`, `Ethernet4`, ...).
# vrnetlab attaches container interfaces to guest data ports POSITIONALLY:
# `eth{N}` lands on the N-th data port in the platform's own index order.
#
# MEASURED, not assumed (sonic-vm:202405, 2026-08-17): with only `s1:eth1`
# wired, `Ethernet0` was the sole port reporting `Oper: up`; the guest's PORT
# table carries a 0-based `index` field aligned with numeric port-name order
# (Ethernet0 -> 0, Ethernet4 -> 1, ... Ethernet124 -> 31).
#
# THE TABLE IS A CROSS-CHECK, NOT THE MAPPING SOURCE (R-C3-13). The mapping is
# DERIVED from the guest's own PORT table by `derive_port_order` below --
# measured evidence beats an inferred table (Doctrine §1.7). This table is
# retained as a drift witness only.
#
# COVERAGE LIMIT (PBE-P2-8), stated rather than implied:
#   * `_cross_check_port_map` is LOUD when a LISTED HwSKU's derived order
#     differs from this table -- that means the image changed under a map this
#     module still records. It is SILENT on an unlisted HwSKU: derivation is
#     authoritative, so an unrecognised platform is supported, not refused.
#   * Neither derivation nor the cross-check verifies vrnetlab's positional
#     attachment contract -- that `eth{N}` reaches the N-th port is settled by
#     the REQ-45C-5 provisioning proof (declare a non-stock address, read it
#     back from the expected port), not here.
#   * F-45C-C3-21: derivation assumes `index` is UNIQUE per port. Measured
#     unique and contiguous 0..31 on Force10-S6000 (sonic-vm:202405, verified
#     through the exec channel 2026-08-18). Platforms with breakout ports may
#     repeat `index` across sub-ports; that is ambiguous for positional mapping
#     and fails loud below rather than picking arbitrarily. NOT verifiable on
#     the supported image -- no breakout-capable platform is in the set.
#   * Port speed is deliberately not asserted: sonic-vm:202405 reports
#     UINT32_MAX on the virtual link (F-45C-C3-6).
_SONIC_PORT_MAPS: dict[str, tuple[str, ...]] = {
    # Force10-S6000: 32 x 40G, four lanes per port, hence a stride of four.
    "Force10-S6000": tuple(f"Ethernet{i * 4}" for i in range(32)),
}

_ETH_IFACE_RE = re.compile(r"^eth(\d+)$")


def _fail(summary: str, node: str, reason: str, detail: str, required: str) -> None:
    """§13-grade loud failure, exit 2. Mirrors `deferred_leg`'s idiom so the
    provider needs no core import to fail deterministically.

    REQ-45G-23 (G-LD-7 (a)): the exception carries the five lines as written, the
    exit code and the candidate leg's own method (`candidate_apply`'s), so the
    engine's candidate block records a refusal before the reload as its failure.
    What is written to stderr is unchanged."""
    text = (
        f"ERROR: {summary}\n"
        f"node: {node}\n"
        f"reason: {reason}\n"
        f"detail: {detail}\n"
        f"required: {required}\n"
    )
    sys.stderr.write(text)
    exc = SystemExit(2)
    exc.cassian_refusal = {"method": "sonic_config_reload", "exit_code": 2, "text": text}
    raise exc


def derive_port_order(port_table: dict, node: str) -> tuple[str, ...]:
    """Derive the platform's positional port order from the guest's PORT table.

    R-C3-13: the mapping is MEASURED from the device, never inferred from a
    static table (Doctrine §1.7 -- behavioural evidence over inferred
    evidence). Ports are ordered by the platform's own `index`; `eth{N}` maps
    to position N-1. Ordering is index-base-independent, so a 1-based platform
    orders identically to a 0-based one.

    Fails loud (never guesses) when the table is empty, when `index` is absent
    or non-integer, or when `index` REPEATS -- see F-45C-C3-21 above.
    """
    if not isinstance(port_table, dict) or not port_table:
        _fail(
            "SONiC guest reported no ports",
            node,
            "the guest PORT table is empty or unreadable",
            "the positional eth<N> mapping is derived from the guest's own "
            "PORT table; without it Cassian cannot name a single interface",
            "confirm the guest booted and that ConfigDB carries a PORT table",
        )

    indexed: list[tuple[int, str]] = []
    for pname, row in port_table.items():
        raw = row.get("index") if isinstance(row, dict) else None
        try:
            idx = int(raw)
        except (TypeError, ValueError):
            _fail(
                "SONiC port carries no usable index",
                node,
                f"port {pname!r} has index {raw!r}, which is not an integer",
                "positional mapping orders ports by the platform's own index; "
                "an unusable index makes the order undefined",
                "report this with the guest's PORT table; the image may not be "
                "a supported SONiC build",
            )
        indexed.append((idx, pname))

    seen: dict[int, str] = {}
    for idx, pname in indexed:
        if idx in seen:
            _fail(
                "SONiC port index is ambiguous",
                node,
                f"index {idx} is reported by both {seen[idx]!r} and {pname!r}",
                "a repeated index makes positional eth<N> mapping ambiguous; "
                "Cassian will not pick one arbitrarily (F-45C-C3-21). Breakout "
                "platforms are outside the measured coverage of this leg",
                "declare interfaces by explicit port name, or use a platform "
                "whose PORT table carries one index per port",
            )
        seen[idx] = pname

    return tuple(pname for _, pname in sorted(indexed))


def _cross_check_port_map(hwsku: str, derived: tuple[str, ...], node: str) -> None:
    """Cross-check the derived order against the recorded map, where recorded.

    LOUD on a listed HwSKU whose derived order differs -- the image changed
    under a map this module still records, and silently adapting would hide it
    (Doctrine §1.11). SILENT on an unlisted HwSKU: derivation is authoritative
    (R-C3-13), so an unrecognised platform is supported rather than refused.
    """
    recorded = _SONIC_PORT_MAPS.get(hwsku)
    if recorded is None:
        return
    if tuple(derived) != tuple(recorded):
        _fail(
            "SONiC derived port order does not match the recorded map",
            node,
            f"HwSKU {hwsku!r} is recorded, but the guest's derived order differs",
            f"recorded[0:3]={tuple(recorded)[0:3]} derived[0:3]={tuple(derived)[0:3]}; "
            f"recorded {len(recorded)} ports, guest reports {len(derived)}",
            "the image changed under the recorded map; update _SONIC_PORT_MAPS "
            "in src/cassian_nos_sonic.py, or pin the image it was measured against",
        )


def sonic_port_for_iface(iface: str, ports: tuple[str, ...], node: str) -> str:
    """Map a topology container interface (`eth{N}`) to its SONiC port name.

    `ports` is the DERIVED order from `derive_port_order` (R-C3-13), not a
    table lookup. Pure: every input is an argument, so REQ-45C-20's determinism
    property is checkable without a runtime.
    """
    m = _ETH_IFACE_RE.match(str(iface).strip())
    if not m:
        _fail(
            "SONiC interface declaration not recognized",
            node,
            f"interface {iface!r} is not of the form 'eth<N>'",
            "sonic-vm data interfaces are declared as eth1, eth2, ... and are "
            "mapped positionally onto the platform's data ports",
            "declare link endpoints on this node as '<node>:eth<N>' with N >= 1",
        )
    n = int(m.group(1))
    if n < 1 or n > len(ports):
        _fail(
            "SONiC interface out of range",
            node,
            f"interface {iface!r} has no corresponding data port",
            f"this platform exposes {len(ports)} data ports "
            f"(eth1 .. eth{len(ports)})",
            f"declare an interface within eth1 .. eth{len(ports)}",
        )
    return ports[n - 1]


# -------------------------
# Capabilities (design §3.4 -- deny-by-default)
# -------------------------
# §4.5-c declares only what it implements. Every undeclared token resolves to a
# generated UNSUP via `capability_for` -- nothing is implicitly supported.
# Invariant-kind and operational tokens land at §4.5-d/-e.
_SONIC_CAPABILITIES: dict[str, CapabilityDisposition] = {
    "gen_node_config": impl(),
    "provision": impl(),
    # §4.5-d H1-b1 (founder ruling A of 2026-09-25; D1 of 2026-09-26): the six
    # kinds whose handlers are in _SONIC_COLLECT_HANDLERS. Each token is the
    # single source the model's R-O1 gate and _nos_collect both read.
    "bgp_neighbor": impl(),
    "bgp_session_up": impl(),
    "bgp_localpref_equals": impl(),
    "bgp_med_equals": impl(),
    "bgp_community": impl(),
    "bgp_as_path": impl(),
    # §4.5-d H1-b2 script 2 (founder ruling A of 2026-09-25; ruling 1 of
    # 2026-09-29): the two advertised kinds, one shared handler in
    # _SONIC_COLLECT_HANDLERS. Same single source as the six above.
    "route_advertised_to": impl(),
    "route_not_advertised_to": impl(),
    # §4.5-d H1-b3 script 2b-i (founder rulings R2 of 2026-10-03 and Decision 2 of
    # 2026-10-05): the three route kinds whose handlers scripts 1a and 1b wired with
    # no token. Same single source as the kinds above.
    "route_prefix": impl(),
    "route_present": impl(),
    "route_absent": impl(),
    # §4.5-d REQ-45D-19 (founder rulings S27-R8, S27-R9 and S27-R12): the two
    # operational status legs below. cmd_status reads these tokens to decide
    # whether a node gets a status record at all; a provider that does not
    # declare them keeps today's silence and its legs are never called.
    "status_bgp_summary": impl(),
    "status_routes": impl(),
    # §4.5-e addendum 01, rule B26 (REQ-45E-76; rulings 45E-S13-R1, 45E-S19-R2): the four EVPN kinds whose handlers
    # rules B23 and B24 wired with no token, and the text-leg token of rule B25's handler, declared in one commit with
    # rule B22's read-back, which every one of the five runs first (`collect`). `evpn_mac_route_valid` and
    # `ospf_neighbor_up` stay undeclared; no token is declared for parity.
    "evpn_bgp_session_up": impl(),
    "evpn_vni_route_present": impl(),
    "evpn_mac_route_present": impl(),
    "evpn_mac_route_absent": impl(),
    "evpn_mac_route_text": impl(),
    # §4.5-g WI-12 (R-1, R-2, R-7, H-5; REQ-45G-42 to -44, -49; T-6): a tcp test runs from a sonic-vm node, by the
    # engine's guest probe; the source-role token is read by the vm-node gate in cassian_model.py, and no collect
    # handler reads it. A sonic-vm destination is refused, and so is interface_state; each message is the single
    # source of validate's reason and of `cassian checks` (BR-17, BR-19).
    "tcp": unsup(
        "a tcp test runs from a sonic-vm node; only a sonic-vm destination is refused: Cassian starts the test's "
        "listener with nc on the destination node, and the SONiC guest has no nc"
    ),
    "tcp_src": impl(),
    "interface_state": unsup(
        "the check reads the guest kernel's link state, which does not reflect the port on a sonic-vm node"
    ),
    # §4.5-g WI-14 (amendment 01; 45G-S13-R2 to -R5, 45G-S14-R2; REQ-45G-51 to -54): what a sonic-vm node refuses outside
    # the tests. None of these is a check. The model's one helper (nos_vm_node_refusal) reads them for the scenario steps,
    # the routing keys of a generated node (`route_maps` also answers for a neighbour's route_map_in) and the skip line of
    # `cassian run --capture-config`; each message is the single source of the reason the operator reads (BR-23).
    "prefix_blackhole": unsup(
        "the fault installs a kernel blackhole route on the node, and the SONiC guest does not permit that to the "
        "account Cassian Gate uses"
    ),
    "packet_capture": unsup(
        "Cassian Gate runs tcpdump in the node's launcher container, and the SONiC launcher has no tcpdump, so nothing "
        "would be captured"
    ),
    "networks": unsup(
        "Cassian Gate renders no networks entry on a SONiC node; the guest advertises the node's own loopback by itself, "
        "so only that entry is accepted"
    ),
    "route_maps": unsup("Cassian Gate renders no route map on a SONiC node"),
    "ospf": unsup("OSPF on SONiC is not supported in this release"),
    "static_routes": unsup("Cassian Gate renders no static route on a SONiC node"),
    "capture_config": unsup("the command reads only frr, nft-fw and host nodes"),
    # §4.5-g WI-15 (amendment 02; 45G-S15-R1; REQ-45G-56; BR-27): an EVPN leaf's own `bgp.neighbors`, and an `asn` other
    # than the fabric's, read by the same helper. One reason for both: `_render_evpn_participant` renders neither.
    "fabric_leaf_bgp": unsup(
        "Cassian Gate builds a fabric leaf's BGP from the fabric alone: the fabric's AS number, and a session with each "
        "peer the fabric gives it"
    ),
}


# -------------------------
# Config generation (REQ-45C-1, -5, -20, -44a)
# -------------------------

_PLATFORM_OWNED = ("PORT", "hwsku", "platform", "mac")


def _links_for_node(node_name: str, topo: dict) -> list[tuple[str, str]]:
    """Return [(iface, ip_cidr)] for this node, in declaration order.

    Deliberately re-derived from `topo["links"]` rather than importing the
    model's `build_node_links` -- provider -> model is forbidden (design §3.2).
    """
    out: list[tuple[str, str]] = []
    for link in topo.get("links") or []:
        if not isinstance(link, dict):
            continue
        eps = link.get("endpoints") or []
        ips = link.get("ipv4") or []
        if len(eps) != 2 or len(ips) != 2:
            continue
        for ep, ip in zip(eps, ips):
            if not isinstance(ep, str) or ":" not in ep:
                continue
            name, iface = ep.split(":", 1)
            if name == node_name:
                out.append((iface, str(ip)))
    return out


def _bgp_link_ips_for_node(node_name: str, topo: dict) -> dict[str, tuple[str, str]]:
    """Return {peer_node_name: (local_ip, peer_ip)} for this node's links.

    Deliberately re-derived from `topo["links"]` rather than importing the
    model's `build_node_links` -- provider -> model is forbidden (design §3.2)
    and `cassian_common` is outside §14.4's approved paths. Founder ruling
    2026-08-24. Semantics match that helper: the address with its prefix length
    stripped, and the FIRST declaration winning, which is the FRR leg's
    break-on-first-match over `node_links`. Cross-NOS parity is proven, not
    co-located (BL-P2-4.5c-54).
    """
    out: dict[str, tuple[str, str]] = {}
    for link in topo.get("links") or []:
        if not isinstance(link, dict):
            continue
        eps = link.get("endpoints") or []
        ips = link.get("ipv4") or []
        if len(eps) != 2 or len(ips) != 2:
            continue
        ends: list[tuple[str, str]] = []
        for ep, ip in zip(eps, ips):
            if not isinstance(ep, str) or ":" not in ep:
                break
            ends.append((ep.split(":", 1)[0], str(ip).split("/")[0]))
        if len(ends) != 2:
            continue
        (n1, ip1), (n2, ip2) = ends
        if n1 == node_name:
            out.setdefault(n2, (ip1, ip2))
        if n2 == node_name:
            out.setdefault(n1, (ip2, ip1))
    return out


# §4.5-e addendum 01, rules B18 to B20 (REQ-45E-58 to -63; rulings 45E-S10-R1 and -R2).
# The engine hands a sonic-vm EVPN participant its session-set peers under this key, on a shallow copy of its
# node mapping, in memory only (the engine's `_EVPN_SESSION_PEERS_KEY`; this provider imports neither the engine
# nor the model, so the name is held twice and tests/sonic_provision_supply_proof.py binds the two by behaviour).
_EVPN_SESSION_PEERS_KEY = "_cassian_evpn_session_peers"
# Cassian's tunnel name, defined once (rider R-1, S2-11): rule B19 generates with it, and SONiC's EVPN
# convergence leg (rule B29) reads it. 8 characters, so the guest's kernel device `cassvtep-<VLAN id>` fits 15.
_CASSIAN_VTEP_NAME = "cassvtep"
# The NVO entry's name: the literal probe record 01 measured (45E-S10-R1).
_CASSIAN_EVPN_NVO_NAME = "nvo1"
# The fragment's record in the node's configuration directory (REQ-45E-63; LD-2): one key, `lines`.
_FRR_EVPN_FRAGMENT_FILE = "frr_evpn_fragment.json"


def gen_node_config(
    node: dict, topo: dict, facts: "Mapping[str, Any] | None" = None
) -> "dict[str, Any] | None":
    """Generate the SONiC `config_db.json` OVERLAY for one node (LD-45C-2).

    Returns {"config_db.json": <overlay>} -- a filename -> content mapping. For a
    sonic-vm EVPN participant, whose node mapping carries the session-set peers
    (rule B18), the mapping holds a second entry, `frr_evpn_fragment.json`: the
    fragment's record (rules B19 and B20; `_render_evpn_participant`).
    WRITES NOTHING: core serializes through `write_json_canonical`
    (REQ-45C-20/-42; design §:254).

    Routing-neutral baseline (REQ-45C-1): hostname, interfaces, loopback --
    rendered for every node, and the ONLY tables a node that declares no BGP
    receives. REQ-45C-2 core adds DEVICE_METADATA.localhost.bgp_asn and
    BGP_NEIGHBOR when the node declares `asn` / `bgp.neighbors`. REQ-45C-2's
    `networks` clause and REQ-45C-3 do NOT land here -- neither has a measured
    rendering target on sonic-vm:202405. Validation refuses what is not rendered
    on a generated node (§4.5-g WI-14; REQ-45G-53).

    Overlay discipline (REQ-45C-44a): carries ONLY Cassian-declared tables and
    NEVER authors `PORT`, `hwsku`, `platform` or `mac` -- those originate in the
    image's init_cfg.json and vary per platform.
    """
    name = str(node.get("name") or "").strip()
    if not name:
        _fail(
            "SONiC node declaration invalid",
            "<unnamed>",
            "node has no name",
            "every topology node requires a name",
            "add a 'name' to this node declaration",
        )

    ports = facts.get("port_order") if isinstance(facts, dict) else None
    if not ports:
        _fail(
            "SONiC generation requires observed device facts",
            name,
            "no derived port order was supplied to gen_node_config",
            "R-C3-13: interface naming is derived from the guest's own PORT "
            "table, so generation runs after boot with observed facts passed "
            "in. Generation never probes; it is a pure function of arguments",
            "call gen_node_config from provision, which probes the guest and "
            "supplies facts={'hwsku': ..., 'port_order': (...)}",
        )
    ports = tuple(ports)

    overlay: dict[str, Any] = {
        "DEVICE_METADATA": {"localhost": {"hostname": name}},
    }

    interfaces: dict[str, dict] = {}
    for iface, ip_cidr in _links_for_node(name, topo):
        port = sonic_port_for_iface(iface, ports, name)
        interfaces.setdefault(port, {})
        interfaces[f"{port}|{ip_cidr}"] = {}
    if interfaces:
        overlay["INTERFACE"] = interfaces

    rid = node.get("router_id")
    rid = str(rid).strip() if rid is not None else ""
    if rid:
        overlay["LOOPBACK_INTERFACE"] = {
            "Loopback0": {},
            f"Loopback0|{rid}/32": {},
        }

    # §4.5-e addendum 01, rules B19 and B20 (REQ-45E-59 to -62): a node mapping that
    # carries the session-set peers is a sonic-vm EVPN participant. Its BGP render is
    # the fabric's, as `gen_frr_conf` renders an FRR participant (cassian_model.py
    # L1804-L1814): its own `asn` and `bgp.neighbors`, if declared, are not rendered.
    # Without the peers key the render below is unchanged.
    if _EVPN_SESSION_PEERS_KEY in node:
        fragment = _render_evpn_participant(overlay, node, name, rid, topo)
        _assert_overlay_platform_clean(overlay, name)
        return {"config_db.json": overlay, _FRR_EVPN_FRAGMENT_FILE: {"lines": fragment}}

    # REQ-45C-2 core: declared `asn` and `bgp.neighbors` render here. The
    # targets are MEASURED on sonic-vm:202405 build fecd4ec81 -- `BGP_GLOBALS`
    # does not exist on this image; the ASN lives in
    # DEVICE_METADATA.localhost.bgp_asn and neighbours in BGP_NEIGHBOR keyed by
    # peer IP with string values. `networks` and `route_maps` are NOT rendered
    # here: neither has a measured target on this image, and both are carved to
    # a founder-reserved question (route-maps: BL-P2-4.5c-55). Validation refuses
    # both on a generated node, the own loopback apart (§4.5-g WI-14; BR-24).
    asn_raw = node.get("asn")
    if asn_raw is not None:
        try:
            asn_text = str(int(asn_raw))
        except (TypeError, ValueError):
            asn_text = ""
        if not asn_text:
            _fail(
                "SONiC BGP generation requires an integer ASN",
                name,
                f"declared 'asn' is not an integer: {asn_raw!r}",
                "DEVICE_METADATA.localhost.bgp_asn is a string field on this "
                "image, but its value must be a decimal AS number",
                "set an integer 'asn' on this node, or remove the key",
            )
        overlay["DEVICE_METADATA"]["localhost"]["bgp_asn"] = asn_text

    bgp = node.get("bgp") if isinstance(node.get("bgp"), dict) else {}
    declared = bgp.get("neighbors") if isinstance(bgp.get("neighbors"), list) else []
    link_ips = _bgp_link_ips_for_node(name, topo)
    peers: dict[str, dict] = {}
    for nbr in declared:
        if not isinstance(nbr, dict):
            continue
        peer_name = str(nbr.get("peer") or "").strip()
        if not peer_name or peer_name not in link_ips:
            continue
        try:
            remote_as = str(int(nbr.get("remote_as")))
        except (TypeError, ValueError):
            continue
        local_ip, peer_ip = link_ips[peer_name]
        # Only declaration-derived fields are authored. The image's own
        # holdtime/keepalive/nhopself/rrclient defaults are left to the image
        # -- the declaration surface carries no such keys (REQ-45C-23).
        peers[peer_ip] = {
            "asn": remote_as,
            "local_addr": local_ip,
            "name": peer_name,
        }
    if peers:
        overlay["BGP_NEIGHBOR"] = peers

    _assert_overlay_platform_clean(overlay, name)
    return {"config_db.json": overlay}


def _render_evpn_participant(overlay: dict, node: dict, name: str, rid: str,
                             topo: dict) -> "list[str]":
    """Rules B19 and B20 for one sonic-vm EVPN participant (REQ-45E-59 to -62).

    Adds to `overlay`, in place: the fabric's ASN as `bgp_asn`; one `BGP_NEIGHBOR`
    entry per session-set peer, in the shape the declared render authors (`asn`,
    `local_addr`, `name`); one `VLAN` entry `Vlan<id>` and one `VXLAN_TUNNEL_MAP`
    entry `cassvtep|map_<vni>_Vlan<id>` (45E-S10-R2) per VLAN the resolved
    `fabric.evpn` declares, in VLAN order; the `VXLAN_TUNNEL` entry `cassvtep` with
    the node's router_id as `src_ip`; and the `VXLAN_EVPN_NVO` entry `nvo1` naming
    that tunnel (45E-S10-R1). No mode key, no platform key, no `INTERFACE` entry.

    Returns the fragment (REQ-45E-62): `router bgp <asn>`, `address-family l2vpn
    evpn`, one `neighbor <ip> activate` per peer in the order received, then
    `advertise-all-vni`, and no other line. The peers are the engine's (rule B18);
    the links are read only for this node's own address toward a peer it was
    handed, never to decide a peer. A pure function of its arguments (D21).
    """
    fabric = topo.get("fabric") if isinstance(topo.get("fabric"), dict) else {}
    evpn = fabric.get("evpn") if isinstance(fabric.get("evpn"), dict) else {}
    try:
        asn_text = str(int(evpn.get("asn")))
    except (TypeError, ValueError):
        asn_text = ""
    vlans = evpn.get("vlans")
    vlan_vnis: list[tuple[int, int]] = []
    if isinstance(vlans, dict):
        try:
            vlan_vnis = sorted((int(str(k)), int(v["vni"])) for k, v in vlans.items())
        except (TypeError, ValueError, KeyError):
            vlan_vnis = []
    if not asn_text or not vlan_vnis:
        _fail(
            "SONiC EVPN generation requires the resolved fabric.evpn",
            name,
            "the topology handed to generation carries no fabric.evpn asn or no vlans",
            "an EVPN participant's tables and fragment are rendered from the resolved "
            "fabric.evpn that `up` reads from topology.resolved.yaml; this is a "
            "generation defect",
            "report this with the topology that produced it",
        )
    if not rid:
        _fail(
            "SONiC EVPN generation requires a router_id",
            name,
            "this EVPN participant has no router_id",
            "the VXLAN tunnel's source address is the node's router_id (REQ-45E-60), "
            "and validate requires one for every EVPN participant; this is a "
            "generation defect",
            "report this with the topology that produced it",
        )
    link_ips = _bgp_link_ips_for_node(name, topo)
    neighbors: dict[str, dict] = {}
    activate: list[str] = []
    for entry in node.get(_EVPN_SESSION_PEERS_KEY) or []:
        pair = tuple(entry) if isinstance(entry, (list, tuple)) else ()
        peer_name, peer_ip = (str(pair[0]), str(pair[1])) if len(pair) == 2 else ("", "")
        local = link_ips.get(peer_name)
        if local is None or local[1] != peer_ip:
            _fail(
                "SONiC EVPN generation found a session peer with no matching link",
                name,
                f"session-set peer {peer_name!r} at {peer_ip!r} has no link from "
                "this node with that address",
                "the session set and the declared links must agree; generation "
                "never guesses a neighbour's local address; this is a generation "
                "defect",
                "report this with the topology that produced it",
            )
        neighbors[peer_ip] = {"asn": asn_text, "local_addr": local[0], "name": peer_name}
        activate.append(f"neighbor {peer_ip} activate")
    overlay["DEVICE_METADATA"]["localhost"]["bgp_asn"] = asn_text
    overlay["BGP_NEIGHBOR"] = neighbors
    vlan_table: dict[str, dict] = {}
    tunnel_map: dict[str, dict] = {}
    for vlan_id, vni in vlan_vnis:
        vlan_name = f"Vlan{vlan_id}"
        vlan_table[vlan_name] = {"vlanid": str(vlan_id)}
        tunnel_map[f"{_CASSIAN_VTEP_NAME}|map_{vni}_{vlan_name}"] = {"vlan": vlan_name, "vni": str(vni)}
    overlay["VLAN"] = vlan_table
    overlay["VXLAN_TUNNEL"] = {_CASSIAN_VTEP_NAME: {"src_ip": rid}}
    overlay["VXLAN_EVPN_NVO"] = {_CASSIAN_EVPN_NVO_NAME: {"source_vtep": _CASSIAN_VTEP_NAME}}
    overlay["VXLAN_TUNNEL_MAP"] = tunnel_map
    return [f"router bgp {asn_text}", "address-family l2vpn evpn", *activate, "advertise-all-vni"]


def _assert_overlay_platform_clean(overlay: dict, node: str) -> None:
    """REQ-45C-44(a): the overlay authors no platform-owned data.

    Enforced, not documentary -- a generation bug that reintroduces PORT/hwsku/
    platform/mac fails here rather than mutating the device.
    """
    if "PORT" in overlay:
        _fail(
            "SONiC overlay contract violation",
            node,
            "generated overlay contains a PORT table",
            "PORT carries hardware lane maps owned by the image "
            "(LD-45C-2); Cassian never authors it",
            "remove PORT from the generated overlay",
        )
    dm = overlay.get("DEVICE_METADATA", {})
    local = dm.get("localhost", {}) if isinstance(dm, dict) else {}
    for key in ("hwsku", "platform", "mac"):
        if isinstance(local, dict) and key in local:
            _fail(
                "SONiC overlay contract violation",
                node,
                f"generated overlay authors platform-owned key {key!r}",
                "hwsku/platform/mac originate in the image's init_cfg.json and "
                "vary per platform (LD-45C-2); Cassian never authors them",
                f"remove {key!r} from DEVICE_METADATA.localhost",
            )


# Guest-side staging path for the overlay. /tmp is tmpfs on the image, so the
# payload does not persist across a reboot -- consistent with LD-45C-2's
# no-persistence property (`/etc/sonic/config_db.json` is never rewritten).
_OVERLAY_GUEST_PATH = "/tmp/cassian-overlay.json"

# Guest-side staging path for preconfigured mode (REQ-45C-4). Distinct from the
# overlay path deliberately: LD-45C-R17 D-7 keeps the two operations distinct,
# and a shared path would let a reader -- or a later edit -- conflate a
# field-level merge with a wholesale replacement.
_PRECONFIGURED_GUEST_PATH = "/tmp/cassian-config-db.json"


def _guest_stdout(rt: "Runtime", lab: str, node: str, argv: list,
                  what: str) -> str:
    """Run a read command on the guest and return its STDOUT only.

    F-45C-C3-20: the guest's SSH banner (`/etc/issue.net`) lands on STDERR, and
    `VmRuntime.exec` passes rc/stdout/stderr through unrewritten (REQ-45a-1a),
    so stdout is clean. Concatenating stderr would reintroduce the banner and
    break every parse -- measured 2026-08-18, do not "fix" this by merging.
    """
    cp = rt.exec(lab, node, argv, check=False, capture_output=True)
    if getattr(cp, "returncode", 1) != 0:
        _fail(
            "SONiC guest probe failed",
            node,
            f"could not read {what} from the guest",
            f"command exited {getattr(cp, 'returncode', '?')}; the guest may "
            "not have finished booting, or is not a supported SONiC build",
            "confirm the node is running and retry; if it persists, report "
            "this with the node's boot log",
        )
    return cp.stdout or ""


# Single-sourced (PBE-P2-6): `nos_ready` asserts the very read `probe_facts`
# depends on, so the two must never drift into parallel literals.
_HWSKU_ARGV = ("sonic-cfggen", "-d", "-v", "DEVICE_METADATA.localhost.hwsku")

# REQ-45C-44(b) mode precondition. A SEPARATE single-sourced argv from
# _HWSKU_ARGV, deliberately: PBE-P2-6 single-sources `nos_ready`'s assertion
# with the read `probe_facts` depends on, and widening that literal to also
# carry the mode read would put two unrelated contracts on one string. The
# read is the measured form -- `-v "DEVICE_METADATA['localhost']"` returns a
# Python repr of the whole localhost mapping, verified on sonic-vm:202405
# 2026-08-24 (SONiC.202405.1033627-fecd4ec81):
#   {'bgp_asn': '65100', 'buffer_model': 'traditional', ..., 'type': 'LeafRouter'}
_DEVICE_METADATA_ARGV = ("sonic-cfggen", "-d", "-v", "DEVICE_METADATA['localhost']")

# The two keys that switch SONiC's BGP configuration source away from the
# tables Cassian writes. Named, not pattern-matched (Rule 14 -- enumerate the
# class). LD-45C-2 chose an OVERLAY to protect platform tables; an overlay is
# meaningless if the device is reading its routing configuration from
# somewhere else.
_FORBIDDEN_MODE_KEYS = ("docker_routing_config_mode", "frr_mgmt_framework_config")


def assert_routing_mode_clean(rt: "Runtime", lab: str, node: str) -> None:
    """REQ-45C-44(b): refuse to provision a guest in a non-default routing mode.

    LD-45C-R22 R1/R2: this is a LIFECYCLE precondition, not a generation
    precondition, and it runs unconditionally for both `sonic_mode` values.
    The justification below is re-anchored accordingly -- the earlier text
    grounded it in "Cassian's overlay writes BGP state into config_db", which
    is false for the preconfigured path and would read as licensing a skip.

    If the guest declares `docker_routing_config_mode` or
    `frr_mgmt_framework_config`, its routing configuration is sourced from
    somewhere other than the tables the declared configuration lands in, and
    the configuration would be applied but not honoured -- silently. Absent
    this assertion a run can go GREEN while the declared BGP configuration was
    never applied: prechecks are opt-in (§6.5) and a topology may declare BGP
    without BGP-dependent invariants, so absence would imply pass. Doctrine
    §1.11 forbids that (`:259` silence/omission/absence cannot be misread as
    success; `:267` absence must never imply pass). Amendment A-H6 is the
    scoping act. Deny-by-default: fail loud rather than provision into a mode
    whose semantics §4.5-c has not established.

    The exposure is not smaller under preconfigured mode. `config reload -y -f`
    is wholesale replacement (LD-45C-R17 R3), not a field-level merge, so an
    operator's complete artifact is equally unhonoured by a guest reading its
    routing configuration elsewhere.

    STATED COVERAGE LIMIT (PBE-P2-8): this asserts the keys are ABSENT. It does
    not establish what SONiC does when they are present -- that is unmeasured,
    and is why the disposition is refusal rather than adaptation.

    §4.5-c writes neither key anywhere (§15.2 negative row); this leg guards
    against a guest that arrived carrying one, not against Cassian setting it.
    """
    raw = _guest_stdout(
        rt, lab, node, list(_DEVICE_METADATA_ARGV),
        "the device metadata",
    )
    try:
        meta = ast.literal_eval(raw.strip() or "{}")
    except (ValueError, SyntaxError):
        _fail(
            "SONiC guest device metadata is not parseable",
            node,
            "the guest returned a DEVICE_METADATA payload that is not a "
            "Python literal",
            "the routing-mode precondition cannot be evaluated, and Cassian "
            "will not provision into an unverified mode",
            "report this with the guest's "
            "`" + " ".join(_DEVICE_METADATA_ARGV) + "` output",
        )
        return
    if not isinstance(meta, dict):
        _fail(
            "SONiC guest device metadata has an unexpected shape",
            node,
            "expected a mapping, got " + type(meta).__name__,
            "the routing-mode precondition cannot be evaluated",
            "report this with the guest's device metadata output",
        )
        return

    present = [k for k in _FORBIDDEN_MODE_KEYS if k in meta]
    if present:
        _fail(
            "SONiC guest is in an unsupported routing configuration mode",
            node,
            "DEVICE_METADATA.localhost carries "
            + ", ".join("%s=%r" % (k, meta[k]) for k in present),
            "Cassian supplies BGP state as a config_db overlay; in this mode "
            "the guest sources its routing configuration elsewhere, so the "
            "overlay would be applied but not honoured",
            "use a guest image whose DEVICE_METADATA.localhost sets neither "
            + " nor ".join(_FORBIDDEN_MODE_KEYS),
        )


def nos_ready(rt: "Runtime", lab: str, node: str) -> None:
    """NOS-readiness leg (design :240 "control-plane responsive").

    SINGLE-SHOT, deliberately -- founder ruling 2026-08-20. Transport and
    substrate readiness are the runtime layer's and are already established
    before this leg runs: core gates vm-runtime provider nodes on
    `verify_sonic_vm_ready`, whose leg 2 polls to VM_GUEST_READY_TIMEOUT_S.
    Re-polling here would wait for something already waited for, and this
    provider is a leaf whose import floor admits neither `time` nor
    `cassian_runtime_vm` (sonic_leaf_import_proof P-SIMP-2).

    RATCHET, not a gap-closing assertion (R-C3-16, requirement (d)): measured
    across four cold boots of local/sonic-vm:202405 (2026-08-20), CONFIG_DB
    answered this read at the FIRST reachable sample every time, while SSH
    first answered at 23.0-27.6s. The leg exists to FAIL LOUDLY if that
    ordering ever ceases to hold -- silence must never read as success
    (Doctrine 1.11).

    COVERAGE LIMIT (PBE-P2-8): this asserts CONFIG_DB serves the provider's
    own read. It does NOT assert that swss, syncd, bgp or any other SONiC
    container is serving -- measured, those arrive up to ~90s later. Legs
    needing those conditions poll for them themselves (REQ-45C-8/-29 precheck;
    convergence_wait). It also does NOT bound waiting: a guest that never
    becomes reachable is caught by the runtime-layer gate, not here.
    """
    cp = rt.exec(lab, node, list(_HWSKU_ARGV), check=False, capture_output=True)
    if getattr(cp, "returncode", 1) == 0 and (cp.stdout or "").strip():
        return
    _fail(
        "SONiC control plane not ready",
        node,
        "the guest did not serve DEVICE_METADATA.localhost.hwsku from CONFIG_DB",
        f"`{' '.join(_HWSKU_ARGV)}` exited "
        f"{getattr(cp, 'returncode', '?')} with empty or no stdout; the guest "
        "is reachable but its configuration database is not serving",
        "report this with the node's boot log; the transport gate passed, so "
        "this is a NOS-readiness fault rather than a connectivity one",
    )


# REQ-45C-2 / BR-2 reconcile. Single-sourced argv (PBE-P2-6): the proof imports
# THIS tuple rather than restating the command.
_BGP_RECONCILE_ARGV = ("sudo", "systemctl", "restart", "bgp")


def _reconcile_bgp(rt: "Runtime", lab: str, node: str) -> None:
    """Make the applied overlay effective in the routing daemon.

    WHY THIS EXISTS. `config load` writes ConfigDB and `bgpcfgd` reacts within
    milliseconds -- measured 2026-08-25 -- but it REFUSES most of what Cassian
    writes, and the three surfaces fail in three different ways:

      BGP_NEIGHBOR, key already known
        ERR "Can't update the peer. Only 'admin_status' attribute is supported"
      DEVICE_METADATA.localhost.bgp_asn
        accepted with NO error and NO effect -- FRR kept the stock ASN
      router_id / set-src template
        WARNING "Update command is not supported for set src templates"

    The silent middle case is the dangerous one and it cannot be fixed by
    writing differently: `DEVICE_METADATA.localhost` ALWAYS pre-exists, so its
    write is ALWAYS an update. A restart rebuilds FRR from ConfigDB through the
    ADD path, which is the path that works -- measured: ASN, router-id and the
    declared peer all crossed into FRR after one.

    BR-2 requires the outcome: *"provisioning applies declared addresses ... and
    generated config converges a correctly-declared eBGP pair to Established."*
    Without this step that rule is unsatisfied and nothing reports it
    (BL-P2-4.5c-58).

    THE READINESS WAIT FOLLOWS, IN `provision`, NOT HERE. Founder ruling
    2026-08-25 put no readiness wait after this restart, on the premise that the
    legs needing bgp readiness poll for it themselves (`nos_ready`'s coverage
    limit). Measured 2026-10-13, that premise does not hold for the RIB tests,
    which read once: on a topology declaring no BGP nothing waited, and a
    `cassian test` straight after `up` read the RIB before it was served
    (BL-P2-4.5c-224). Founder ruling S29-R7 (2026-10-13) amends 2026-08-25
    forward: `provision` calls `_await_routing_daemon` straight after this
    function. This function still issues one restart and does not poll.

    COVERAGE LIMITS (PBE-P2-8), stated rather than implied:
      1. DURING-BOOT RESTART, MEASURED ONCE. `provision` runs as soon as
         CONFIG_DB serves, so this may restart a container that is still
         starting. Measured 2026-10-13 on ai-netsim at cassian-gate@74ffb87: the
         guest booted at 04:28:49, this restart ran 04:29:11-04:29:22, the
         service came back `active` with `NRestarts=0`, and the daemons
         answered within 15 s. One sample is not a distribution. A bgp that
         does not come back is caught by `_await_routing_daemon`'s bounded
         timeout, loudly, and for declared peers by `convergence_wait`'s; it is
         not caught here.
      2. A NON-ZERO rc IS NOT SWALLOWED, but a zero rc proves only that
         systemctl accepted the request -- not that bgpcfgd rebuilt anything.
         What proves that is the convergence read.
      3. `bgpcfgd` logs `Runner::commit was unsuccessful` on every reconcile
         against a stock guest, because the image ships a BGP_NEIGHBOR entry for
         its own management address. Measured non-blocking: a write issued after
         that failure was processed normally (BL-P2-4.5c-61).
    """
    cp = rt.exec(lab, node, list(_BGP_RECONCILE_ARGV), check=False,
                 capture_output=True)
    if getattr(cp, "returncode", 1) != 0:
        _fail(
            "SONiC routing daemon could not be reconciled",
            node,
            f"`{' '.join(_BGP_RECONCILE_ARGV)}` exited "
            f"{getattr(cp, 'returncode', '?')}",
            "the overlay was merged into ConfigDB but the routing daemon was "
            "not rebuilt from it; `bgpcfgd` refuses updates to an existing peer "
            "and silently ignores a changed local ASN, so the declared BGP "
            "configuration would be absent from FRR while the run looked clean",
            "report this with the guest's `systemctl status bgp` output",
        )


# S29-R7 (founder ruling 2026-10-13; BL-P2-4.5c-224): the bound of the wait
# that follows `_reconcile_bgp`. 30 s is the BGP control-plane precheck's own
# bound (`cassian_engine.py`, `precheck_timeout`, the non-EVPN value), reused
# rather than invented; the interval is `_CONVERGENCE_POLL_INTERVAL_S`. The
# provider cannot import the engine (leaf import floor), so the proof asserts
# the equality instead.
_ROUTING_DAEMON_WAIT_S = 30

# Phase 2 pre-main repairs (REQ-PMR-8, -9; LD-N; DS-2): the bound of the wait for `bgpd`, its own. The longest wait a
# lab has seen for an answer is 3.7 s after `up` returned, on a preconfigured node (the item's lab probe record 01).
_BGPD_WAIT_S = 30


def _declared_connected_prefixes(overlay: "Mapping[str, Any] | None") -> "list[str]":
    """The connected prefixes an applied overlay declares (S37-R9; BL-P2-4.5c-236).

    Each `LOOPBACK_INTERFACE` and `INTERFACE` key of the form `<name>|<address>/<len>`
    names an address the guest will carry; its network, as `_normalize_prefix` gives
    it, is the connected prefix the guest's routing table carries once that address is
    installed (`192.0.2.81/32` for a loopback, `198.51.100.32/31` for a link address
    `198.51.100.33/31`). A key with no address part (`Loopback0`, `Ethernet0`) declares
    no prefix; an address `_normalize_prefix` rejects (IPv6, malformed) is not one the
    IPv4 RIB read can show, and is left out rather than waited for.
    """
    out = set()
    for table in ("LOOPBACK_INTERFACE", "INTERFACE"):
        for key in ((overlay or {}).get(table) or {}):
            name, sep, addr = str(key).partition("|")
            norm = _normalize_prefix(addr) if sep else None
            if norm:
                out.add(norm)
    return sorted(out)


def _await_routing_daemon(rt: "Runtime", lab: str, node: str,
                          timeout: int = _ROUTING_DAEMON_WAIT_S,
                          expected: "tuple[str, ...] | list[str]" = (),
                          texts: "Mapping[str, str] | None" = None) -> None:
    """Bounded wait, after the reconcile restart, until the guest's routing
    daemons answer the provider's own RIB read with every declared connected
    prefix in it (S29-R7, amended forward by S37-R9; BL-P2-4.5c-224, -236).

    WHY THIS EXISTS. `systemctl restart bgp` returns when the service reports
    started; the daemons inside the container answer seconds later. Measured
    2026-10-13 on ai-netsim at cassian-gate@74ffb87: the service started and
    `up` returned at 04:29:22; the RIB read then exited 1 with nothing on
    stdout while vtysh printed "Exiting: failed to connect to any daemons."
    and the service read `active`; 15 s later it answered (rc 0, 26758 B).
    Only the BGP precheck waited for the daemons, so on a topology declaring
    no BGP the verdict of a `cassian test` run straight after `up` depended on
    timing. Founder ruling S29-R7 amends founder ruling 2026-08-25 forward.

    WHY IT WAITS FOR THE DECLARED PREFIXES. Answering is not enough: the
    guest's stock routes make a non-empty table before the overlay's addresses
    are installed. Seen once, in CI run 39554772668 attempt 2 at
    cassian-gate@9fe1c23 (2026-10-21), on two labs: a route test straight
    after `up` found the declared loopback absent, and a read about a second
    later found it; a status read straight after `up` held only 0.0.0.0/0 and
    10.0.0.0/24 (BL-P2-4.5c-236). Founder ruling S37-R9 amends S29-R7 forward.

    PREDICATE: `_RIB_ARGV` exits 0 with a table `_rib_prefixes` accepts -- the
    read the RIB kinds themselves make (single-sourced, PBE-P2-6) -- and every
    prefix in `expected` is in it; `provision` passes the connected prefixes
    its overlay declares (`_declared_connected_prefixes`). A non-zero exit, an
    empty answer, an unparseable one, or a table missing a declared prefix is
    NOT-YET, never ready.

    BOUND: `timeout` seconds (default `_ROUTING_DAEMON_WAIT_S`), polled every
    `_CONVERGENCE_POLL_INTERVAL_S`; at least one read is always issued. A
    timeout is a §13-grade failure naming the read and its last result --
    never a hang, never silence (Doctrine 1.11).

    TEXTS (§4.5-f R-B; NG-14): `texts` carries a candidate apply's failure
    texts (B8: `summary`, `daemons_detail`, `prefixes_detail`, `required`).
    Its default, None, gives the shipped texts and behaviour; `provision`
    passes none. The reason, with the bound and the last result, is the same
    either way.

    COVERAGE LIMITS (PBE-P2-8), stated rather than implied:
      1. The read proves zebra answers and carries the declared connected
         prefixes. It does not prove staticd or bgpd do: `_await_bgpd` follows
         it on a node on which BGP is declared (REQ-PMR-8). The declared peers'
         sessions stay `convergence_wait`'s, and routes learned from a peer are
         not waited for.
      2. The daemons' gap was measured once, between 0 and 15 s; the declared
         prefixes' gap is measured by the S37-R10 pre-run. The 30 s bound is
         the precheck's, not a measured distribution.
      3. Not made by `_provision_preconfigured`, which applies with `config
         reload`: that also restarts bgp, and the path's own wait is
         `_await_bgpd`, where BGP is declared (REQ-PMR-8).
    """
    want = sorted(set(expected or ()))
    deadline = time.time() + max(int(timeout), 0)
    last = "no read issued"
    served = False
    while True:
        rc, out = _sonic_read(rt, lab, node, _RIB_ARGV)
        if rc == 0:
            prefixes, last = _rib_prefixes(out)
            served = not last
            if served:
                missing = [p for p in want if p not in set(prefixes)]
                if not missing:
                    return
                last = "declared prefix(es) not in the table: " + ", ".join(missing)
        else:
            served = False
            last = f"RIB read failed (rc {rc})"
        if time.time() >= deadline:
            break
        time.sleep(_CONVERGENCE_POLL_INTERVAL_S)
    t = texts or {}
    if served:
        _fail(
            t.get("summary") or "SONiC routing table lacks the declared prefixes after the reconcile restart",
            node,
            f"`{' '.join(_RIB_ARGV)}` did not carry every declared connected "
            f"prefix within {max(int(timeout), 0)}s; last result: {last}",
            t.get("prefixes_detail") or (
                "the routing daemons answer, but the addresses the overlay declares "
                "are not installed, so a RIB-reading test on this node would read a "
                "table without them"),
            t.get("required") or (
                "report this with the guest's `show ip interface brief` and "
                "`sonic-cfggen -d --var-json INTERFACE` output"),
        )
    _fail(
        t.get("summary") or "SONiC routing daemons did not answer after the reconcile restart",
        node,
        f"`{' '.join(_RIB_ARGV)}` returned no routing table within "
        f"{max(int(timeout), 0)}s; last result: {last}",
        t.get("daemons_detail") or (
            "the restart that rebuilds FRR from ConfigDB returned, but the routing "
            "daemons never served the RIB read the route tests make, so every "
            "RIB-reading test on this node would read a daemon that is not answering"),
        t.get("required") or (
            "report this with the guest's `systemctl status bgp` and `docker ps -a` "
            "output"),
    )


def _bgp_declared(node_d: dict, *config_dbs: "Any") -> bool:
    """Whether BGP is declared on the node (LD-M; REQ-PMR-8, -9). Any of these declares it:

    - the node's topology entry has a `bgp` mapping, in either `sonic_mode`;
    - the node is a participant of `fabric.evpn`: the engine handed it its session-set peers;
    - one of `config_dbs`, the operator's own files, has an entry in `BGP_NEIGHBOR`: the `config_db.json` a preconfigured
      node was given, and, after a candidate apply, the candidate.

    No device is asked: the image has BGP neighbours of its own, which nobody declared."""
    if isinstance(node_d.get("bgp"), dict) or _EVPN_SESSION_PEERS_KEY in node_d:
        return True
    tables = [doc.get("BGP_NEIGHBOR") for doc in config_dbs if isinstance(doc, dict)]
    return any(isinstance(table, dict) and table for table in tables)


def _given_config_db(node_d: dict) -> "Any":
    """The `config_db.json` a preconfigured node was given; None on a generated node. None too if the file has gone or
    does not parse since `up` read it: it then declares nothing here, and the topology and the candidate still can."""
    if str(node_d.get("sonic_mode") or "generated") != "preconfigured":
        return None
    try:
        with open(str(node_d.get("sonic_config_db") or ""), encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _await_bgpd(rt: "Runtime", lab: str, node: str, timeout: int = _BGPD_WAIT_S, after: str = "`up`") -> None:
    """Bounded wait until the guest's `bgpd` answers one read (REQ-PMR-8, -9; B08 to B10; row BL-P2-4.5c-320).

    WHY THIS EXISTS. Neither `systemctl restart bgp` nor `config reload` waits for `bgpd`, and the routing table can
    answer before it does: in one generated boot of ten the first BGP read after `up` found `bgpd` not running, in the
    same quarter of a second in which the table was served; on a preconfigured node every boot was so (lab probe record
    01 §4.1). A test that reads BGP straight after `up` then read a daemon that was not answering.

    PREDICATE: `_BGP_SUMMARY_ARGV`, the read of the convergence precheck and of the BGP kinds (PBE-P2-6), exits 0 and
    prints a JSON object. `{}` is one: `bgpd` answers so before it has its neighbours (LD-O). Neither neighbours nor
    `Established` are waited for. Any other exit, empty output, output that is not JSON, and JSON that is no object are
    NOT-YET.

    BOUND: `timeout` seconds (`_BGPD_WAIT_S`), polled every `_CONVERGENCE_POLL_INTERVAL_S`; at least one read is made.
    At the bound the failure names the node, the daemon and the last result (U-7). `after` names what was waited after:
    `up`, or a candidate apply. The callers ask `_bgp_declared` first, so a node that declares no BGP is not read (PB-4).

    COVERAGE LIMIT (PBE-P2-8): an answer shows that `bgpd` answers, not that it has the declared neighbours. A read of
    advertised routes in that moment can still find no list."""
    deadline = time.time() + max(int(timeout), 0)
    while True:
        rc, out = _sonic_read(rt, lab, node, _BGP_SUMMARY_ARGV)
        if rc != 0:
            last = f"BGP summary read failed (rc {rc})"
        elif not out.strip():
            last = "empty BGP summary read"
        else:
            try:
                if isinstance(json.loads(out), dict):
                    return
                last = "BGP summary read is no JSON object"
            except ValueError:
                last = "BGP summary read is not JSON"
        if time.time() >= deadline:
            break
        time.sleep(_CONVERGENCE_POLL_INTERVAL_S)
    _fail(
        f"SONiC BGP daemon did not answer after {after}",
        node,
        f"`{shlex.join(_BGP_SUMMARY_ARGV)}` gave no answer from bgpd within {max(int(timeout), 0)}s; last result: {last}",
        "BGP is declared on this node, and bgpd did not answer, so a BGP or route test on it would read a daemon that is "
        "not answering",
        "report this with the guest's `systemctl status bgp` and `docker ps -a` output, then run `cassian up "
        "<topology.yaml> --reconfigure` again",
    )


# REQ-45C-8/-29 convergence read. Single-sourced argv (PBE-P2-6): the proof
# imports THIS tuple rather than restating the command.
_BGP_SUMMARY_ARGV = ("vtysh", "-c", "show bgp summary json")

# FRR's inline leg polls at a 1s interval (`cassian_tests.py:620`). REQ-45C-29
# binds SONiC to the SAME bounds, interval and timeout semantics.
_CONVERGENCE_POLL_INTERVAL_S = 1

# REQ-45C-9 daemon observation. Single-sourced argv (PBE-P2-6): the proof
# imports THIS tuple rather than restating the command. Issued ONLY on
# `convergence_wait`'s timeout path, and only when the convergence read
# returned nothing -- founder ruling LD-45C-R4 (2026-08-27) R1. Never on a
# healthy path: Doctrine 1.14 is demand-led and 16 row 4 is the demand.
_BGP_IS_ACTIVE_ARGV = ("sudo", "systemctl", "is-active", "bgp")


def _peers_from_summary(raw: str) -> "dict[str, str]":
    """Extract {peer_ip: state} from `show bgp summary json` output.

    Returns {} for anything unparseable -- during convergence the bgp container
    may not be serving yet, and an empty read is NOT-YET, never a verdict.

    SHAPE COVERAGE LIMIT (PBE-P2-8): the `peers` mapping is read at the top
    level OR one level down, because FRR nests it under an address-family key
    (`ipv4Unicast`) in some builds. The shape recorded for this image is
    `peers` keyed by peer IP with a `state` field (continuation rider rev 11 §2,
    measured session 8). That measurement is INHERITED, not re-taken here.
    """
    try:
        data = json.loads((raw or "").strip())
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    candidates = []
    if isinstance(data.get("peers"), dict):
        candidates.append(data["peers"])
    for value in data.values():
        if isinstance(value, dict) and isinstance(value.get("peers"), dict):
            candidates.append(value["peers"])
    out: "dict[str, str]" = {}
    for peers in candidates:
        for peer_ip, meta in peers.items():
            if isinstance(meta, dict):
                out.setdefault(str(peer_ip), str(meta.get("state", "")))
    return out


def _peer_names_from_summary(raw: str) -> "dict[str, str]":
    """{peer_ip: peerName} from the same summary read, walked as `_peers_from_summary` walks it.

    Rule B23 (REQ-45E-72) matches the requested peer as FRR's handler does: an entry whose `peerName` equals the
    peer first, else one whose address is in the request's `peer_ips` (`cassian_nos_frr` L1124-L1126). This reads
    the first arm's field. The guest's EVPN summary carries no `peerName` (probe record 01 §6.1), so on this image
    every value is "" and the second arm decides; the arm is kept so that both providers match by one rule.
    Returns {} for anything unparseable, as `_peers_from_summary` does.
    """
    try:
        data = json.loads((raw or "").strip())
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    candidates = []
    if isinstance(data.get("peers"), dict):
        candidates.append(data["peers"])
    for value in data.values():
        if isinstance(value, dict) and isinstance(value.get("peers"), dict):
            candidates.append(value["peers"])
    out: "dict[str, str]" = {}
    for peers in candidates:
        for peer_ip, meta in peers.items():
            if isinstance(meta, dict):
                out.setdefault(str(peer_ip), str(meta.get("peerName") or "").strip())
    return out


# Rule B29 (REQ-45E-87; 45E-S21-R1): the ConfigDB read that tells an EVPN participant. The measured form: on the
# stock guest it exits 0 and prints nothing (addendum 01 probe record 01 §4, L75, calls [008]-[013]).
_VXLAN_TUNNEL_ARGV = ("sonic-cfggen", "-d", "--var-json", "VXLAN_TUNNEL")


def _evpn_tunnel_participant(rt: "Runtime", lab: str, node: str) -> "tuple[bool | None, str]":
    """45E-S21-R1, -R2: (participant, reason) from one read of `_VXLAN_TUNNEL_ARGV`.

    Exit 0 with nothing printed is no tunnel table: (False, ""). A JSON object is the table: True when it holds the key
    `_CASSIAN_VTEP_NAME`, False otherwise -- a tunnel under any other name, such as an operator's own, is not a
    participant's (S2-11). Anything else is no answer, never "no tunnel": (None, the read's own text, 45E-S21-R4), and
    the caller polls again. "Nothing printed" is no byte at all, as measured; output that is only white space is
    output, and it is not a JSON object.

    COVERAGE LIMIT (PBE-P2-8): the stock guest's empty answer is measured; the bytes a present table prints are not
    (probe record 01 L87 records only that each table read back as loaded). Any JSON object is read as the table;
    the live proof's P-15 reads the guest's own form.
    """
    rc, raw = _sonic_read(rt, lab, node, _VXLAN_TUNNEL_ARGV)
    if rc != 0:
        return None, f"`sonic-cfggen` exited {rc} reading the VXLAN tunnel table"
    if raw == "":
        return False, ""
    try:
        table = json.loads(raw)
    except Exception:
        table = None
    if not isinstance(table, dict):
        return None, "the VXLAN tunnel table read printed output that is not a JSON object"
    return _CASSIAN_VTEP_NAME in table, ""


def _evpn_convergence_pending(rt: "Runtime", lab: str, node: str,
                              declared: "tuple[str, ...]") -> "list[str]":
    """45E-S21-R2 to -R4: what keeps a participant's EVPN leg from being done at this poll; [] when it is done.

    One read of the running configuration first, found as `_evpn_block_found` finds it with no peer required. A read
    with no answer (45E-S13-R2: a non-zero exit, or nothing but white space) gives 45E-S13-R3's text; an answer
    without the block gives U8's reason. Only when the block is found, one neighbour read per declared peer (D32),
    through the single-sourced `_evpn_neighbor_argv`, `_evpn_json_answer` and `_evpn_capability_value`: a peer
    counts when it reads `advertisedAndReceived`; any other value prints `<ip>:NoNeg` (U17); a read with no answer
    prints `<ip>:no-answer`. No EVPN summary read is made: the BGP summary already read every peer Established.
    """
    rc, running = _sonic_read(rt, lab, node, _EVPN_RUNNING_CONFIG_ARGV)
    if rc != 0:
        return [f"`vtysh` exited {rc} reading the running configuration"]
    if not (running or "").strip():
        return ["the running configuration read printed nothing"]
    if not _evpn_block_found(running, ()):
        return [_EVPN_NOT_IN_RUNNING_CONFIG]
    pending: "list[str]" = []
    for ip in declared:
        nrc, nraw = _sonic_read(rt, lab, node, tuple(_evpn_neighbor_argv(ip)))
        if _evpn_json_answer(nrc, nraw) is None:
            pending.append(f"{ip}:{_EVPN_NO_ANSWER}")
        elif _evpn_capability_value(nraw, ip) != _EVPN_NEGOTIATED:
            pending.append(f"{ip}:NoNeg")
    return pending


def convergence_wait(rt: "Runtime", lab: str, node: str, timeout: int,
                     expected_peers: "tuple[str, ...]") -> None:
    """Bounded wait until every DECLARED peer reads Established.

    Scoped to `expected_peers` -- the declared set core supplies through the
    widened contract (founder ruling 2026-08-25). Stock images ship BGP
    neighbours Cassian never declared and never removes (BL-P2-4.5c-9); an
    all-peers wait could never pass, which is why REQ-45C-8's positive leg
    needs the declared set. REQ-45C-24's "UNDECLARED-neighbor asymmetry"
    presupposes exactly this scoping.

    POSITIVE TEST, deliberately: a peer counts only when its state reads
    `Established`. Non-established states are NEVER enumerated -- the same
    guest was measured reading `Active` in the text table and `Connect` in
    JSON minutes apart, because the FSM oscillates while nothing answers
    (continuation rider rev 11 §2).

    REQ-45C-29: bounds, interval and timeout semantics match the FRR leg; a
    timeout is a deterministic §13-grade FAIL naming EVERY non-established
    declared peer with the state it last read -- never a hang, never silence
    (Doctrine §1.11).

    COVERAGE LIMIT (PBE-P2-8): this asserts the DECLARED peers reach
    Established. It asserts nothing about the stock peers, which remain in the
    device's own tables; how declared state relates to stock state is routed
    to §4.5-d (BL-P2-4.5c-9).

    THE EVPN LEG (rule B29, REQ-45E-87; 45E-S21-R1 to -R4). At the first poll where every declared peer reads
    Established, one read of the guest's ConfigDB tunnel table (`_VXLAN_TUNNEL_ARGV`) decides whether this node is an
    EVPN participant: only a `VXLAN_TUNNEL` entry under `_CASSIAN_VTEP_NAME`, the one constant rule B19 generates
    with, makes it one. A node that is not one returns at that poll, as at 9663477. For a participant each poll also
    requires the EVPN block in the running configuration and, for each declared peer, the EVPN family negotiated
    (`_evpn_convergence_pending`). A read with no answer is "not yet", polled again up to the caller's bound
    (45E-S21-R2). On the bound, a participant whose declared peers are Established fails with the EVPN leg's own
    reason and detail (U17; 45E-S21-R4); every other timeout keeps the text below. No argument, restart or node
    mapping is added: the wait is reached from the precheck and the scenario `wait_for_bgp` step on `type` alone.

    COVERAGE LIMIT (PBE-P2-8): the EVPN leg sees the lines in force and the family negotiated at one poll; a loss
    after the wait returns is reported by the next EVPN read on this node (U8, U11), not here.
    """
    declared = tuple(str(p).strip() for p in (expected_peers or ()) if str(p).strip())
    if not declared:
        _fail(
            "SONiC convergence wait received no declared peers",
            node,
            "the expected-peer set supplied by core is empty",
            "a bounded wait with no target would return success without "
            "observing anything, which Doctrine 1.11 forbids",
            "declare `bgp.neighbors` on this node, or remove it from the "
            "control-plane precheck",
        )

    deadline = time.time() + max(int(timeout), 0)
    observed: "dict[str, str]" = {}
    participant: "bool | None" = None  # unknown until a tunnel read answers (45E-S21-R1)
    evpn_pending: "list[str]" = []  # what held the EVPN leg at the last poll; empty when the BGP leg held it
    while True:
        # STDOUT ONLY (F-45C-C3-20): the guest's SSH banner lands on stderr and
        # merging it breaks every parse. `check=False` deliberately -- a
        # non-zero rc while the bgp container is still starting is NOT-YET, not
        # a fault, and must not short-circuit the bounded wait.
        cp = rt.exec(lab, node, list(_BGP_SUMMARY_ARGV), check=False,
                     capture_output=True)
        observed = _peers_from_summary(cp.stdout or "")
        evpn_pending = []
        if all(observed.get(p, "") == "Established" for p in declared):
            if participant is None:
                participant, no_answer = _evpn_tunnel_participant(rt, lab, node)
                if participant is None:
                    evpn_pending = [no_answer]
            if participant is False:
                return
            if participant:
                evpn_pending = _evpn_convergence_pending(rt, lab, node, declared)
                if not evpn_pending:
                    return
        if time.time() >= deadline:
            break
        time.sleep(_CONVERGENCE_POLL_INTERVAL_S)

    if evpn_pending:
        # 45E-S21-R4: the declared peers are Established and the EVPN leg is not done. U17's detail: `<ip>:NoNeg`
        # for a peer not negotiated, U8's reason for an absent block; `<ip>:no-answer`, 45E-S13-R3's texts and the
        # tunnel read's texts for a read with no answer. U7's remedy. The daemon read below is not made: the BGP
        # summary answered.
        _fail(
            "SONiC BGP did not converge",
            node,
            f"declared peers are Established, but EVPN is not ready within {int(timeout)}s",
            "per-neighbour state at timeout: " + "; ".join(evpn_pending),
            "check the peer's EVPN configuration for this node, then run cassian up again",
        )

    detail = "; ".join(
        "%s:%s" % (p, observed.get(p) or "not-present")
        for p in declared
        if observed.get(p, "") != "Established"
    )
    # REQ-45C-9 (16 row 4: "names the down daemon"). The FREE signal first: an
    # EMPTY stdout on the final read means the guest did not answer. MEASURED
    # 2026-08-27 on SONiC.202405.1033627-fecd4ec81 -- bgp active: rc=0, 13898 B
    # stdout, 0 B stderr; bgp stopped: rc=1, 0 B stdout, and stderr naming a
    # CONTAINER ID, never the daemon. Emptiness discriminates, and the response
    # carries no daemon identity -- so LD-45C-R4 R1 gates ONE deliberate
    # observation on it. A non-empty read means the daemon answered and the
    # per-neighbour line above is already the correct diagnosis, left unchanged.
    #
    # EMPTY vs NON-EMPTY, never a byte count (LD-45C-R4 R4): the restore read
    # measured 13867 B against the control's 13898 B, cause unexplained. stdout
    # length is not stable across reads.
    #
    # WORDING BOUND (LD-45C-R4 R3): an empty read means the guest DID NOT
    # ANSWER, never that the daemon "was stopped" -- a STARTING container also
    # returns non-zero (see the check=False note in the loop above) and was
    # never measured. `active` with an empty read is its own diagnosis.
    daemon = ""
    remedy = ("check the peer's declaration and reachability, or raise the "
              "convergence timeout for this lab")
    if not (getattr(cp, "stdout", "") or "").strip():
        probe = rt.exec(lab, node, list(_BGP_IS_ACTIVE_ARGV), check=False,
                        capture_output=True)
        state = (getattr(probe, "stdout", "") or "").strip() or "no answer"
        if state == "active":
            daemon = ("; the convergence read returned nothing while the `bgp` "
                      "service reports active -- the daemon is running but did "
                      "not answer")
            remedy = ("report this with the guest's `systemctl status bgp` and "
                      "`vtysh -c \"show bgp summary json\"` output; the service "
                      "is up but the read is empty")
        else:
            daemon = ("; the convergence read returned nothing and the `bgp` "
                      f"service reports {state} -- the routing daemon is not "
                      "serving")
            remedy = ("start the guest's `bgp` service and re-run; the routing "
                      "daemon was not serving, so no declared peer could reach "
                      "Established regardless of its declaration")

    _fail(
        "SONiC BGP did not converge",
        node,
        f"declared peers not Established within {int(timeout)}s",
        f"per-neighbour state at timeout: {detail}{daemon}",
        remedy,
    )


def probe_facts(rt: "Runtime", lab: str, node: str) -> "dict[str, Any]":
    """Observe the device facts generation needs (R-C3-13).

    Returns the opaque facts mapping passed to `gen_node_config`. Core never
    interprets it -- it is provider vocabulary by design (contract note at
    `cassian_nos_types.py`).
    """
    hwsku = _guest_stdout(
        rt, lab, node,
        list(_HWSKU_ARGV),
        "the platform HwSKU",
    ).strip()

    raw = _guest_stdout(
        rt, lab, node, ["sonic-cfggen", "-d", "--var-json", "PORT"],
        "the PORT table",
    )
    try:
        port_table = json.loads(raw)
    except ValueError:
        _fail(
            "SONiC guest PORT table is not parseable",
            node,
            "the guest returned a PORT payload that is not JSON",
            "generation derives interface naming from this table; Cassian "
            "will not proceed on an unreadable one",
            "report this with the guest's `sonic-cfggen -d --var-json PORT` "
            "output",
        )

    order = derive_port_order(port_table, node)
    _cross_check_port_map(hwsku, order, node)
    return {"hwsku": hwsku, "port_order": order}


def _verify_preconfigured_applied(rt: "Runtime", lab: str, node: str,
                                  declared: dict) -> None:
    """LD-45C-R17 R11: verify the apply by reading the database back.

    R5 forces this. `config reload`'s exit code discriminates applied from
    not-applied in NEITHER direction -- measured 0 applying a complete file, 0
    against a path that does not exist having applied nothing, and 1 when monit
    was transiently unavailable having applied nothing. The database is
    therefore the only evidence that the artifact took effect.

    Both reads are taken in ONE lab cycle. `mac` is per-boot (R17 §8), so a
    comparison spanning a reboot would compare values never meant to match.

    R12 (later-wins, measured): where the operator's file and the image's
    `init_cfg.json` both declare a field, the operator's value survives;
    `init_cfg` supplies only what the operator omits. A field the operator did
    not declare is therefore skipped rather than compared.

    STATED COVERAGE LIMIT (PBE-P2-8): the minimum set R11 names is the PORT key
    count plus `DEVICE_METADATA.localhost.{hwsku, platform, mac}`. This is a
    tripwire for "nothing was applied", NOT a full-artifact differential and
    NOT a proof that everything was applied. A guest that applied part of the
    artifact and reported these four values correctly would pass.
    """
    raw_ports = _guest_stdout(
        rt, lab, node, ["sonic-cfggen", "-d", "--var-json", "PORT"],
        "the PORT table",
    )
    try:
        guest_ports = json.loads(raw_ports.strip() or "{}")
    except ValueError:
        _fail(
            "SONiC guest PORT table is not parseable after apply",
            node,
            "the read-back returned a PORT payload that is not JSON",
            "the apply cannot be verified, and `config reload`'s exit code is "
            "not a success signal (LD-45C-R17 R5)",
            "report this with the guest's "
            "`sonic-cfggen -d --var-json PORT` output",
        )
        return
    declared_ports = declared.get("PORT") or {}
    if len(guest_ports) != len(declared_ports):
        _fail(
            "SONiC preconfigured apply did not take effect",
            node,
            f"the guest reports {len(guest_ports)} PORT entries; the declared "
            f"artifact carries {len(declared_ports)}",
            "`config reload` returns 0 whether or not it applied anything, so "
            "the database read is the only evidence; the counts disagree, so "
            "the declared configuration is not in force",
            "confirm the artifact is a complete config_db.json for this "
            "platform, then re-run",
        )
        return

    raw_meta = _guest_stdout(
        rt, lab, node, list(_DEVICE_METADATA_ARGV), "the device metadata",
    )
    try:
        guest_meta = ast.literal_eval(raw_meta.strip() or "{}")
    except (ValueError, SyntaxError):
        _fail(
            "SONiC guest device metadata is not parseable after apply",
            node,
            "the read-back returned a DEVICE_METADATA payload that is not a "
            "Python literal",
            "the apply cannot be verified, and the reload exit code is not a "
            "success signal (LD-45C-R17 R5)",
            "report this with the guest's "
            "`" + " ".join(_DEVICE_METADATA_ARGV) + "` output",
        )
        return
    if not isinstance(guest_meta, dict):
        _fail(
            "SONiC guest device metadata has an unexpected shape after apply",
            node,
            "expected a mapping, got " + type(guest_meta).__name__,
            "the apply cannot be verified against a payload of this shape",
            "report this with the guest's "
            "`" + " ".join(_DEVICE_METADATA_ARGV) + "` output",
        )
        return

    declared_meta = (declared.get("DEVICE_METADATA") or {}).get("localhost") or {}
    for field in ("hwsku", "platform", "mac"):
        want = declared_meta.get(field)
        if want is None:
            continue  # R12: undeclared fields fall through to init_cfg
        got = guest_meta.get(field)
        if str(got) != str(want):
            _fail(
                "SONiC preconfigured apply did not take effect",
                node,
                f"the guest reports {field}={got!r}; the declared artifact "
                f"carries {want!r}",
                "R12 measured that the operator's value survives a reload, so "
                "a disagreement means the artifact was not applied; the reload "
                "exit code cannot report this (LD-45C-R17 R5)",
                "confirm the artifact declares this platform's values, then "
                "re-run",
            )
            return


def _provision_preconfigured(rt: "Runtime", lab: str, node: str,
                             node_d: dict) -> "dict[str, Any] | None":
    """Apply the operator's complete `config_db.json` (REQ-45C-4/-26/-27).

    NO GENERATION IS INVOKED (REQ-45C-26). Neither `probe_facts` nor
    `gen_node_config` is called on this path. That is asserted by CALL COUNT
    rather than by absence of an error, with a non-vacuity control proving the
    generated path does invoke both.

    RE-READ, NOT A CARRIED OBJECT. `resolve_topology` parses and validates the
    artifact at resolve time (LD-45C-R17 R9) but carries only the resolved PATH
    into the node -- the parsed mapping is local to that block and is
    discarded. This function re-reads the file. An artifact removed or
    corrupted between resolve and provision therefore fails loud HERE; that
    window is unmeasured (LD-45C-R22 §8) and is refused rather than navigated.

    APPLY MECHANISM: `sudo config reload -y -f <path>` (LD-45C-R17 R3). NOT
    `config load`, which merges at field level and so cannot deliver a complete
    file. NOT `-l/--load-sysinfo` (R10): under R7 an omitted table is a
    DEFECTIVE OPERATOR FILE, and `-l` would repair it invisibly, converting a
    detectable fault into a silent one. R9 catches it loudly instead.

    TRANSPORT IS NOT THE ARTIFACT. The staged text is the operator's own file
    with line endings normalised; the authoritative artifact is this function's
    return value, which core serializes through `write_json_canonical`
    (PBE-P2-7, REQ-45C-42). No serialization is authored here.

    RETURN VALUE (LD-45C-R24 R1/R2): `{"config_db.json": <the operator's
    artifact>}`. `cassian_engine.py:290-296` writes one file per key, so the
    run directory carries what was applied, exactly as for a generated node.
    Returning None would leave the directory silent about a node that WAS
    provisioned -- absence implying pass, which Doctrine §1.11 `:267` forbids.
    """
    declared_path = str(node_d.get("sonic_config_db") or "")
    if not declared_path:
        _fail(
            "SONiC preconfigured node carries no resolved artifact path",
            node,
            "sonic_mode is 'preconfigured' but the resolved node has no "
            "sonic_config_db value",
            "resolve-time validation sets this path (LD-45C-R17 R1); its "
            "absence means the node reached provisioning unresolved",
            "report this with the topology that produced it",
        )
        return None

    try:
        with open(declared_path, encoding="utf-8") as fh:
            raw_text = fh.read()
    except OSError as exc:
        _fail(
            "SONiC preconfigured artifact is not readable at provision time",
            node,
            f"{declared_path} could not be read ({exc})",
            "the artifact satisfied the completeness precondition at resolve "
            "time and is unreadable now; applying a partial configuration is "
            "not offered",
            "restore the artifact at that path, or set sonic_mode: generated",
        )
        return None

    try:
        declared = json.loads(raw_text)
    except ValueError as exc:
        _fail(
            "SONiC preconfigured artifact is no longer valid JSON",
            node,
            f"{declared_path} did not parse ({exc})",
            "the artifact parsed at resolve time and does not now; the "
            "declared configuration cannot be applied",
            "restore the artifact at that path, or set sonic_mode: generated",
        )
        return None

    if not isinstance(declared, dict):
        _fail(
            "SONiC preconfigured artifact is not a JSON object",
            node,
            f"{declared_path} parsed as {type(declared).__name__}, not a "
            "mapping",
            "config_db.json is a table-keyed object; a non-object carries no "
            "tables to apply",
            "supply a complete config_db.json, or set sonic_mode: generated",
        )
        return None

    payload = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    payload = payload.rstrip("\n") + "\n"
    # REQ-45F-6 (BL-P2-4.5c-13): the payload travels on stdin through the
    # runtime's write_bytes_to_node, never in an argument, and is verified by the
    # guest's sha256sum. A failed transfer exits 2 there (B6; BR-6), so a failed
    # supply is a failed provision and nothing below runs.
    rt.write_bytes_to_node(lab, node, payload.encode("utf-8"),
                           _PRECONFIGURED_GUEST_PATH)

    # LD-45C-R17 R3/R10: `config reload -y -f`, never `-l`, never `config load`.
    # LD-45C-R17 R5: the returncode is deliberately NOT consulted -- it
    # discriminates applied from not-applied in neither direction. The
    # read-back below is the check.
    rt.exec(lab, node,
            ["sudo", "config", "reload", "-y", "-f",
             _PRECONFIGURED_GUEST_PATH],
            check=False, capture_output=True)

    _verify_preconfigured_applied(rt, lab, node, declared)

    # REQ-PMR-8 (B08): the reload restarted `bgpd` too. After the read-back, so that a file that was not applied is
    # reported as before.
    if _bgp_declared(node_d, declared):
        _await_bgpd(rt, lab, node)

    return {"config_db.json": declared}


# §4.5-e addendum 01, rule B21 (REQ-45E-65 to -71; rulings 45E-S11-R1 to -R4). After the routing-daemon wait and,
# by 45E-S24-R1, a bounded wait for the session peers' neighbours in that same running configuration,
# `provision` pushes an EVPN participant's FRR fragment (rule B20) through `vtysh`, reads it back once, and waits,
# bounded, until each session-set peer has negotiated the EVPN family. Single-sourced argv (PBE-P2-6): the proofs
# import these rather than restating the commands. The forms are the ones probe record 01 measured: the push (§5,
# call [039]), the `bgpd` running configuration (§7; SA2-O4), the EVPN summary (§6.1) and the neighbour read (§6.3).
_EVPN_RUNNING_CONFIG_ARGV = ("vtysh", "-c", "show running-config bgpd")
_EVPN_SUMMARY_ARGV = ("vtysh", "-c", "show bgp l2vpn evpn summary json")
# The capability values a neighbour read can give (REQ-45E-84): the name of the one key that reads true under
# `neighborCapabilities.multiprotocolExtensions.l2VpnEvpn`; `absent` when the read shows no EVPN family; and
# `not-read` when no neighbour read was made (45E-S11-R1).
_EVPN_CAPABILITY_VALUES = ("advertisedAndReceived", "advertised", "received")
_EVPN_NEGOTIATED = "advertisedAndReceived"
# 45E-S11-R4 (row 86, L183; D24, L536): a read that gives no answer is reported as no answer, never as `absent`,
# `not-present` or "not found". In the session wait it stands as a peer's state (a summary read with no answer) or
# as its capability value (a neighbour read with no answer).
_EVPN_NO_ANSWER = "no-answer"


def _evpn_json_answer(rc: "Any", raw: str) -> "dict | None":
    """The JSON object one of B21's JSON reads answered with, or None when it gave no answer (45E-S11-R4; row 86):
    a non-zero exit, or output not in the reader's format -- nothing printed, output that is not JSON, or JSON that
    is not an object (rulings note 2 §5). An object is an answer, whatever it lists."""
    if rc != 0:
        return None
    try:
        doc = json.loads((raw or "").strip())
    except Exception:
        return None
    return doc if isinstance(doc, dict) else None


def _evpn_neighbor_argv(peer_ip: str) -> "list[str]":
    """The neighbour read for one peer (REQ-45E-72): `show bgp neighbors <ip> json`."""
    return ["vtysh", "-c", f"show bgp neighbors {peer_ip} json"]


def _evpn_capability_value(raw: str, peer_ip: str) -> str:
    """The EVPN capability value of one neighbour read (REQ-45E-84; 45E-S11-R1).

    SHAPE, measured on the guest (probe record 01 §6.3, batch C call [028]; the probe's own reader, batch C
    L62-L69): the read is an object keyed by the peer's address; under
    `neighborCapabilities.multiprotocolExtensions` each address family is an object whose one key reads true --
    `{"advertisedAndReceived": true}` for a negotiated family, `{"advertised": true}` when only this node sends it.
    Read at that path only: the same read carries a second `l2VpnEvpn` object under another capability (batch C
    L568), which is not the signal.

    Returns that key's name, or `absent` when the read answered and shows no EVPN family at that path. Output that
    is not a JSON object is no answer and returns `no-answer`, never `absent` (45E-S11-R4; row 86); a non-zero
    exit is told apart by the caller, which reads the return code (`_evpn_session_reads`).

    COVERAGE LIMIT (PBE-P2-8): the shape is FRR 8.5.4's on sonic-vm:202405 (D26). Another FRR may print another
    shape; it would read `absent`, and the wait would fail loudly with U7 rather than pass.
    """
    doc = _evpn_json_answer(0, raw)
    if doc is None:
        return _EVPN_NO_ANSWER
    entry = doc.get(peer_ip)
    caps = entry.get("neighborCapabilities") if isinstance(entry, dict) else None
    fams = caps.get("multiprotocolExtensions") if isinstance(caps, dict) else None
    fam = fams.get("l2VpnEvpn") if isinstance(fams, dict) else None
    if isinstance(fam, dict):
        for value in _EVPN_CAPABILITY_VALUES:
            if fam.get(value) is True:
                return value
    return "absent"


def _evpn_session_reads(rt: "Runtime", lab: str, node: str,
                        peer_ips: "list[str] | tuple[str, ...]", peer_name: str = "",
                        detail: bool = False) -> "tuple":
    """REQ-45E-72's signal for each of `peer_ips` (45E-S11-R1): ({peer: FSM state}, {peer: capability value}).

    One read of the EVPN summary first; then the neighbour read only for a peer that reads `Established`. A peer
    with no neighbour read carries `not-read`. A peer the summary does not list has no entry in the first
    mapping. This is the reader rule B23's session check reads the same signal with. STDOUT only (F-45C-C3-20).

    NO ANSWER (45E-S11-R4; row 86; D24). Each read's return code is read, never discarded. A summary read with no
    answer (`_evpn_json_answer`) gives every one of `peer_ips` the state `no-answer`, and no neighbour read is made;
    a summary that answered and does not list a peer leaves it out, as before (`not-present` in U7). A neighbour
    read with no answer gives the capability value `no-answer`. `_peers_from_summary`, which `convergence_wait`
    shares, is not changed: the distinction is made here, before it is called.

    DETAIL (rule B23; rider rev 15 §4, a Chat-3-tier choice under 45E-S11-R1 and 45E-S14-R1). With `detail`, a third
    item hands back what B23's handler needs from the same reads, so that a session check makes one summary read:
    the summary read's return code, whether it answered and whether it printed anything; each listed peer's
    `peerName`; and, for each neighbour read with no answer, its return code and whether it printed anything.
    `peer_name` adds FRR's first match arm to the neighbour reads: a listed peer whose `peerName` equals it is read
    as a peer of `peer_ips` is. The session wait passes neither, so its reads and its two items are as before.
    """
    rc, raw = _sonic_read(rt, lab, node, _EVPN_SUMMARY_ARGV)
    info = {"rc": rc, "answered": False, "printed": bool((raw or "").strip()), "names": {}, "no_answer": {}}
    if _evpn_json_answer(rc, raw) is None:
        out = ({str(ip): _EVPN_NO_ANSWER for ip in peer_ips}, {str(ip): "not-read" for ip in peer_ips})
        return out + (info,) if detail else out
    states = _peers_from_summary(raw)
    info["answered"] = True
    info["names"] = _peer_names_from_summary(raw)
    want = list(peer_ips)
    if peer_name:
        want += [ip for ip in sorted(info["names"]) if info["names"][ip] == peer_name and ip not in want]
    caps: "dict[str, str]" = {}
    for ip in want:
        if states.get(ip) == "Established":
            nrc, nraw = _sonic_read(rt, lab, node, tuple(_evpn_neighbor_argv(ip)))
            if _evpn_json_answer(nrc, nraw) is None:
                caps[ip] = _EVPN_NO_ANSWER
                info["no_answer"][ip] = {"rc": nrc, "printed": bool((nraw or "").strip())}
            else:
                caps[ip] = _evpn_capability_value(nraw, ip)
        else:
            caps[ip] = "not-read"
    return (states, caps, info) if detail else (states, caps)


def _peers_without_neighbor(running: str, head: str, peer_ips: "list[str]") -> "list[str]":
    """The session-set peers, in the order given, for which a `show running-config bgpd` read carries no
    `neighbor <ip> remote-as` line inside the top-level `router bgp <asn>` block (45E-S24-R1). `head` is the
    fragment's first line, `router bgp <asn>`; the block is delimited as `_absent_fragment_lines` delimits it (a
    line without an indent starts or ends a block), and each of its indented lines is matched by whole words:
    `neighbor`, the peer's address, `remote-as`. A line in another block (another `router bgp`, a VRF's) does not
    count, nor does a `neighbor <ip>` line of another kind.
    """
    in_router = False
    seen: "set[str]" = set()
    for text in (running or "").splitlines():
        if not text.startswith(" "):
            in_router = text.strip() == head
            continue
        if in_router:
            words = text.split()
            if len(words) >= 3 and words[0] == "neighbor" and words[2] == "remote-as":
                seen.add(words[1])
    return [ip for ip in peer_ips if ip not in seen]


def _await_session_peer_neighbors(rt: "Runtime", lab: str, node: str, head: str, peer_ips: "list[str]",
                                  timeout: int = _ROUTING_DAEMON_WAIT_S) -> None:
    """45E-S24-R1 to -R4: before the push, a bounded wait until the guest's `show running-config bgpd` -- the
    read-backs' own read, `_EVPN_RUNNING_CONFIG_ARGV` -- carries, inside the `router bgp <asn>` block, a
    `neighbor <ip> remote-as` line for each session-set peer the engine handed this node (`_peers_without_neighbor`).
    Called for an EVPN participant only: a node with no fragment issues no added read (REQ-45E-64). No start of
    `bgp` is added (REQ-45E-70); the push, its argv and its at-once failure are unchanged (REQ-45E-65, -66).

    WHY THIS EXISTS. The fragment's `neighbor <ip> activate` needs the neighbour to exist in bgpd, and bgpd takes it
    when bgpcfgd renders ConfigDB's BGP_NEIGHBOR after the reconcile restart -- which `_await_routing_daemon` does
    not see (its coverage limit 1). Measured 2026-12-02 on ai-netsim at cassian-gate@511d379 (session-24 rulings
    notes 1 to 3): four of seven `up`s of an LD-1 lab stopped at U5. At the stops read, the block held
    `router bgp <asn>` and no `neighbor` line; the push re-issued at once printed `% Specify remote-as or peer-group
    commands first`; re-issued about 10 s later it exited 0, and 15 s later the block held
    ` neighbor <ip> remote-as <asn>`.

    NO ANSWER (45E-S24-R1, -R4; row 86; 45E-S11-R4). A read that exits non-zero, or prints nothing (empty, or white
    space only), is "not yet" and is polled again like any other.

    BOUND: `timeout` seconds (`_ROUTING_DAEMON_WAIT_S`, 30 s), polled every `_CONVERGENCE_POLL_INTERVAL_S` (1 s); at
    least one read is always issued. On the bound `up` fails, exit 2 (45E-S24-R2), reporting the wait's last read
    (45E-S24-R4): a read that answered names each peer without a neighbour, in the order handed (R2's reason, R3's
    detail); a read with no answer gives its own reason and detail, never "no neighbor" -- never a hang, never
    silence (Doctrine 1.11).

    COVERAGE LIMITS (PBE-P2-8): the wait sees each peer's neighbour line in bgpd's running configuration once; it
    does not see a session, which the session wait after the push sees (REQ-45E-68). The 30 s bound is the
    routing-daemon wait's, not a measured distribution: at the three stops read, the neighbour was taken within
    10 to 15 s.
    """
    want = [str(p) for p in peer_ips]
    bound = max(int(timeout), 0)
    start = time.time()
    deadline = start + bound
    while True:
        rc, running = _sonic_read(rt, lab, node, _EVPN_RUNNING_CONFIG_ARGV)
        answered = rc == 0 and bool((running or "").strip())
        missing = _peers_without_neighbor(running, head, want) if answered else list(want)
        if answered and not missing:
            return
        if time.time() >= deadline:
            break
        time.sleep(_CONVERGENCE_POLL_INTERVAL_S)
    elapsed = int(time.time() - start)
    if answered:
        reason = (f"{len(missing)} of {len(want)} session peers have no neighbor in the running configuration "
                  f"after {elapsed}s (bound {bound}s): " + ", ".join(missing))
        detail = ("the EVPN lines activate these peers and were not pushed, so this node takes no part in the EVPN "
                  "control plane")
    else:
        reason = (f"the running configuration read gave no answer after {elapsed}s (bound {bound}s): "
                  + (f"`vtysh` exited {rc}" if rc != 0 else "it printed nothing"))
        detail = ("nothing was read, so whether BGP holds the session peers is not known; the EVPN lines were not "
                  "pushed, so this node takes no part in the EVPN control plane")
    _fail(
        "SONiC BGP did not take the session peers before the EVPN push",
        node,
        reason,
        detail,
        "report this with the guest's running configuration, then run cassian up again",
    )


def _push_evpn_fragment(rt: "Runtime", lab: str, node: str, lines: "list[str]") -> None:
    """REQ-45E-65, -66: one `rt.exec` whose argv is `vtysh`, `-c`, `configure terminal`, then `-c` and one fragment
    line for each line in order (probe record 01 §5, call [039]). Nothing is written to the guest's filesystem.
    The push is the provider's own call: the operator's `exec` rule (`_sonic_exec_command_rule`) is unchanged and
    does not admit it. A non-zero return code fails at once with U5.
    """
    argv = ["vtysh", "-c", "configure terminal"]
    for line in lines:
        argv += ["-c", line]
    cp = rt.exec(lab, node, argv, check=False, capture_output=True)
    rc = getattr(cp, "returncode", 1)
    if rc != 0:
        _fail(
            "SONiC EVPN configuration push failed",
            node,
            f"`vtysh` exited {rc} while applying the EVPN lines",
            "the EVPN lines were not applied, so this node takes no part in the EVPN control plane",
            "report this with the guest's running configuration, then run cassian up again",
        )


def _absent_fragment_lines(running: str, lines: "list[str]") -> "list[str]":
    """The fragment lines a `show running-config bgpd` read does not carry where they belong (REQ-45E-67; D23).

    `lines` is the fragment REQ-45E-62 fixes: `router bgp <asn>`, `address-family l2vpn evpn`, then the lines
    inside that block. Each is matched as a whole line, stripped of its indentation, inside its block -- never as
    bytes or a position in the file. The block is the `address-family l2vpn evpn` lines of the top-level
    `router bgp <asn>` block, as the guest prints them (probe record 01 §7: one space before `address-family`, two
    before each line inside it, then ` exit-address-family`). A line elsewhere in the file does not count.

    COVERAGE LIMIT (PBE-P2-8): this sees that a line is in the running configuration, not that FRR acted on it;
    the session wait that follows is what sees the family negotiate.
    """
    head = lines[0] if len(lines) > 0 else None
    family = lines[1] if len(lines) > 1 else None
    in_router = in_family = found_head = found_family = False
    block: "set[str]" = set()
    for text in (running or "").splitlines():
        stripped = text.strip()
        if not text.startswith(" "):
            in_router = stripped == head
            found_head = found_head or in_router
            in_family = False
            continue
        if not in_router:
            continue
        if not text.startswith("  "):
            in_family = stripped == family
            found_family = found_family or in_family
            continue
        if in_family:
            block.add(stripped)
    absent = []
    for i, line in enumerate(lines):
        if i == 0:
            present = found_head
        elif i == 1:
            present = found_family
        else:
            present = found_family and line.strip() in block
        if not present:
            absent.append(line)
    return absent


def _read_back_evpn_fragment(rt: "Runtime", lab: str, node: str, lines: "list[str]") -> None:
    """REQ-45E-67: the first read-back, straight after a push that returned 0. One read of
    `_EVPN_RUNNING_CONFIG_ARGV`; every fragment line must be in its block (`_absent_fragment_lines`). Presence is
    immediate, so nothing is polled (D24). If a line is absent, U6 names each absent line.

    NO ANSWER (45E-S11-R4; row 86; D24). A read that exits non-zero, or prints nothing (empty, or white space only),
    is not read as a configuration without the lines: it fails at once with its own text, whatever it printed.
    """
    rc, running = _sonic_read(rt, lab, node, _EVPN_RUNNING_CONFIG_ARGV)
    if rc != 0 or not (running or "").strip():
        _fail(
            "SONiC EVPN configuration could not be read back",
            node,
            (f"`vtysh` exited {rc} reading the running configuration after the push" if rc != 0
             else "the running configuration read after the push printed nothing"),
            "nothing was read, so whether the EVPN lines are in force is not known",
            "report this with the guest's running configuration, then run cassian up again",
        )
    absent = _absent_fragment_lines(running, lines)
    if absent:
        _fail(
            "SONiC EVPN configuration is not in force",
            node,
            f"{len(absent)} of {len(lines)} EVPN lines are absent from the running configuration after the push",
            "absent: " + "; ".join(absent),
            "report this with the guest's running configuration, then run cassian up again",
        )


def _await_evpn_sessions(rt: "Runtime", lab: str, node: str, peer_ips: "list[str]",
                         timeout: int = _ROUTING_DAEMON_WAIT_S) -> None:
    """REQ-45E-68, -69: bounded wait, after the first read-back, until each session-set peer reads `Established`
    in the EVPN summary and its neighbour read shows the EVPN family negotiated -- REQ-45E-72's signal, read as
    `_evpn_session_reads` reads it (45E-S11-R1).

    WHY THIS EXISTS. The push resets the BGP session to the activated peer: `Idle`, then `Established` about 3 s
    later (probe record 01 §5; D30). A guest whose session never negotiates the family would otherwise leave
    `up` clean while every EVPN read on it finds nothing.

    BOUND: `timeout` seconds (`_ROUTING_DAEMON_WAIT_S`, 30 s), polled every `_CONVERGENCE_POLL_INTERVAL_S` (1 s);
    at least one read is always issued. Nothing new is recorded at `up` (R.2 ruling 2). On the bound, U7 names
    each peer not negotiated with its state (`not-present` when a summary that answered does not list it,
    `no-answer` when the summary read gave no answer), its capability value (`no-answer` when the neighbour read
    gave none), and the whole elapsed seconds (45E-S11-R2 to -R4) -- never a hang, never silence (Doctrine 1.11).
    A read with no answer is polled again like any other, up to the bound (45E-S11-R4).

    COVERAGE LIMIT (PBE-P2-8): the wait sees each peer negotiate once. A loss after `up` returns is reported by the
    next EVPN read on this node (U8, U11), not here.
    """
    want = [str(p) for p in peer_ips]
    start = time.time()
    deadline = start + max(int(timeout), 0)
    while True:
        states, caps = _evpn_session_reads(rt, lab, node, want)
        pending = [ip for ip in want
                   if not (states.get(ip) == "Established" and caps.get(ip) == _EVPN_NEGOTIATED)]
        if not pending:
            return
        if time.time() >= deadline:
            break
        time.sleep(_CONVERGENCE_POLL_INTERVAL_S)
    elapsed = int(time.time() - start)
    _fail(
        "SONiC EVPN session did not negotiate after the push",
        node,
        "; ".join(f"{ip}: {states.get(ip) or 'not-present'}, EVPN family {caps.get(ip, 'not-read')}"
                  for ip in pending) + f"; after {elapsed}s (bound {max(int(timeout), 0)}s)",
        "the EVPN lines are in force, but the EVPN family did not negotiate with these peers, so EVPN checks on "
        "this node would read no routes from them",
        "check the peer's EVPN configuration for this node, then run cassian up again",
    )


def provision(rt: "Runtime", lab: str, node: str, node_d: dict,
              topo: dict) -> "dict[str, Any] | None":
    """Probe, generate, supply, and return what was applied (R-C3-12/-14).

    TWO PATHS (LD-45C-R17 R1; LD-45C-R20 R1). A `sonic-vm` node declares
    `sonic_mode: generated` (the default) or `sonic_mode: preconfigured`. The
    routing-mode precondition below runs for BOTH -- it is a lifecycle
    precondition, not a generation one (LD-45C-R22 R1) -- and the fork is taken
    after it. Everything from SUPPLY PATH down describes the GENERATED path
    ONLY; `_provision_preconfigured` documents the other.

    SUPPLY PATH -- GENERATED PATH ONLY (R-C3-12, founder ruling): the overlay
    reaches the guest through the runtime's `write_bytes_to_node` (REQ-45F-6)
    -- write, then
    `config load -y`, which
    dispatches to `sonic-cfggen --write-to-db` and MERGES at field level.
    Measured by tests/sonic_within_boot_reprovision_proof.py on sonic-vm:202405
    (REQ-45D-30), re-injecting the overlay into an already-booted guest with a
    changed router_id as the sentinel: PORT count unchanged, hwsku unchanged,
    platform unchanged, mac unchanged, /etc/sonic/config_db.json md5
    unchanged. A first injection onto a stock guest is not measured by that
    proof. The first injection's PORT count, hwsku, platform and mac are
    compared, persisted file against running database after `up`'s apply, by
    the `:490` leg of tests/sonic_routing_mode_precondition_proof.py. The
    containerlab boot
    mount is NOT used: vrnetlab resolves it to `config replace` + `config save`,
    which is wholesale replacement and is what LD-45C-2 forbids.

    The overlay's bytes reach the guest through the runtime's
    `write_bytes_to_node` (REQ-45F-6): on stdin, verified by the guest's
    sha256sum, never in an argument.

    SERIALIZATION: the string built here is the TRANSPORT payload, not the
    authoritative artifact. Core writes the artifact from this function's
    return value via `write_json_canonical` (PBE-P2-7, REQ-45C-42). The policy
    below is byte-identical to that serializer's, and the supply proof asserts
    the equality rather than assuming it.
    """
    # REQ-45C-44(b): precondition before anything is generated or supplied.
    # Ordered first deliberately -- probing and generating for a guest we
    # will refuse to provision wastes two guest reads and reports the
    # failure later than it is knowable.
    assert_routing_mode_clean(rt, lab, node)

    # LD-45C-R22 R1: the fork lands AFTER the precondition, never before.
    # LD-45C-R20 R1 places the preconfigured branch in packet 1.
    if str(node_d.get("sonic_mode") or "generated") == "preconfigured":
        return _provision_preconfigured(rt, lab, node, node_d)

    facts = probe_facts(rt, lab, node)
    out = gen_node_config(node_d, topo, facts)
    if not out:
        return None

    overlay = out.get("config_db.json")
    if overlay is None:
        _fail(
            "SONiC generation returned no overlay",
            node,
            "gen_node_config returned a mapping without 'config_db.json'",
            "the supply path has nothing to apply; this is a generation defect",
            "report this with the topology that produced it",
        )

    payload = json.dumps(overlay, indent=2, sort_keys=True, ensure_ascii=False)
    payload = payload.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n") + "\n"

    # REQ-45F-6 (BL-P2-4.5c-13): the payload travels on stdin through the
    # runtime's write_bytes_to_node, never in an argument, and is verified by the
    # guest's sha256sum. A failed transfer exits 2 there (B6; BR-6).
    rt.write_bytes_to_node(lab, node, payload.encode("utf-8"), _OVERLAY_GUEST_PATH)

    cp = rt.exec(lab, node,
                 ["sudo", "config", "load", _OVERLAY_GUEST_PATH, "-y"],
                 check=False, capture_output=True)
    if getattr(cp, "returncode", 1) != 0:
        _fail(
            "SONiC overlay apply failed",
            node,
            f"`config load` exited {getattr(cp, 'returncode', '?')}",
            "the generated overlay was staged but not merged into ConfigDB; "
            "the node's declared addressing is therefore absent",
            "report this with the staged overlay and the command output",
        )

    # REQ-45C-2 / BR-2: ConfigDB is written, but `bgpcfgd` refuses most of it on
    # the update path. Rebuild FRR from ConfigDB so the declared configuration is
    # actually in force (BL-P2-4.5c-58, founder ruling 2026-08-25).
    _reconcile_bgp(rt, lab, node)

    # S29-R7 (founder ruling 2026-10-13, amending 2026-08-25 forward;
    # BL-P2-4.5c-224): the restart returns before the routing daemons answer.
    # Wait, bounded, until the RIB read the route tests make is served -- and,
    # by S37-R9 (2026-10-21; BL-P2-4.5c-236), until it carries every connected
    # prefix this overlay declares, which the stock routes alone do not.
    _await_routing_daemon(rt, lab, node,
                          expected=_declared_connected_prefixes(overlay))

    # REQ-PMR-8 (B08; BL-P2-4.5c-320): the routing table can answer before `bgpd` does. Where BGP is declared, wait,
    # bounded, until `bgpd` has answered too; no other node gets a read.
    if _bgp_declared(node_d):
        _await_bgpd(rt, lab, node)

    # §4.5-e addendum 01, rule B21 (REQ-45E-65 to -71; 45E-S11-R1 to -R3): an EVPN participant's mapping holds the
    # fragment's entry (rule B20). Wait until bgpd holds a neighbour for each of the node's session-set peers, which
    # the engine handed it (rule B18; 45E-S24-R1 to -R4), push the fragment, read it back once, and wait for those
    # peers' sessions. Every call does this, a second `provision` of a live guest included (REQ-45E-71). No start of
    # `bgp` is added (REQ-45E-70): the push resets the session, it does not restart the unit. A mapping without the
    # entry returns here as before, with no added read (REQ-45E-64).
    fragment = out.get(_FRR_EVPN_FRAGMENT_FILE)
    if fragment is not None:
        lines = [str(line) for line in (fragment.get("lines") or [])]
        peer_ips = [str(ip) for _peer, ip in (node_d.get(_EVPN_SESSION_PEERS_KEY) or [])]
        _await_session_peer_neighbors(rt, lab, node, lines[0] if lines else "", peer_ips)
        _push_evpn_fragment(rt, lab, node, lines)
        _read_back_evpn_fragment(rt, lab, node, lines)
        _await_evpn_sessions(rt, lab, node, peer_ips)

    return out


def _sonic_exec_command_rule(argv: "list[str]") -> "tuple[bool, str]":
    """SONiC read-only exec allow-list (REQ-45D-5; LD-45D-5, D2, D4).

    Two accepted forms, default-deny otherwise:

    * ``show \u2026`` -- ``argv[0] == "show"``, excluding ``show`` followed by
      any leading part of ``techsupport``, from ``t`` to ``techsupport``, in
      any letter case (founder ruling D4, 2026-09-24; every leading part by
      BL-P2-4.5c-239, REQ-45E-1). ``show techsupport`` interrupts the device and
      writes a dump. ``show auto-techsupport`` is a different subcommand, not a
      leading part, and stays accepted. D4 narrows this form only.
    * ``vtysh -c "show \u2026"`` -- EXACTLY three arguments (founder ruling D2,
      2026-09-24). The guest's ``/usr/bin/vtysh`` is a wrapper that passes every
      argument to FRR's vtysh, which honours repeated ``-c`` and ``-b`` / ``-f``
      / ``-w``; any other arity therefore reaches a configuration path.

    The generic metacharacter / ``shlex`` / empty checks stay at the single
    decision site in the model (REQ-45D-6); this rule decides only the SONiC
    form and owns its own operator-facing text (DC v2.1 \u00a713(a)). One reason
    string for every refusal, as D4 directs ("the standard refusal message");
    the excluded subcommand is surfaced to the operator by the registry-derived
    ``Allowed:`` clause, which carries ``exec_allowed_forms``.
    """
    _reason = (
        "sonic-vm exec commands must be read-only "
        "'show \u2026' or 'vtysh -c \"show \u2026\"'"
    )
    if argv[0] == "show":
        # BL-P2-4.5c-239 (REQ-45E-1, rule B01): refuse ``show`` followed by any
        # non-empty leading part of ``techsupport``, in any letter case. Decided
        # from argv alone -- no help text is read and no guest is called.
        if len(argv) > 1 and argv[1] != "" and "techsupport".startswith(argv[1].lower()):
            return (False, _reason)
        return (True, "")
    if argv[0] != "vtysh" or len(argv) != 3 or argv[1] != "-c":
        return (False, _reason)
    _vc = argv[2].strip().lower()
    if _vc != "show" and not _vc.startswith("show "):
        return (False, _reason)
    return (True, "")


# -- §4.5-d H1-b1 (script 1): observation collection, six BGP-family kinds --
#
# REQ-45D-1, -8, -9, -10, -15, -16; founder rulings A (2026-09-25) and D1 (2026-09-26).
# Each handler returns an Observation whose `data` / `evidence` keys are the
# result format FRR's handler for the same kind fills (REQ-45D-21, handover
# §15.2 L463: "keys = FRR's" is the shared result format ONLY). The values are
# parsed from SONiC's own vtysh output; nothing here reads, imports or compares
# against FRR's parser (founder statement, 2026-09-26). Core keeps the retry
# driver, the verdict and the record; no handler decides a verdict.
#
# A read that fails, or output that does not carry what the kind needs, is a
# COLLECTION FAILURE: `evidence["parse_error"]` names it and every `data` key is
# still present with its not-observed value -- never a partial `data`
# (handover §15.2, -1 negative row).
#
# SHAPE COVERAGE LIMIT (PBE-P2-8). Two SONiC output shapes are read, both as
# captured from `local/sonic-vm:202405` (FRR 8.5.4):
#   * `show bgp summary json`: a `peers` mapping at the top level or one level
#     down (the capture nests it under `ipv4Unicast`), each peer carrying
#     `state`;
#   * `show ip bgp <prefix> json`: one prefix object, `prefix` + `paths`, or
#     `{}` when the prefix is absent. The path read is the one FRR marks
#     `bestpath.overall`, else the first.
# Any other shape is a collection failure, not a guess. `paths[*].lastUpdate`
# is never read: FRR recomputes it at every read (session-9 ruling (1)).
#
# Capability tokens for these kinds are NOT declared here: they flip in H1-b1
# script 2 (ruling D1). Until then `_nos_collect` raises UNSUP before
# `provider.collect` is reached (engine `_nos_collect`), so wiring `collect=`
# below opens no path to these handlers from `cassian test`.


def _sonic_read(rt: "Runtime", lab: str, node: str, argv: tuple) -> "tuple[Any, str]":
    """One guest read for the collection seam: (returncode, stdout).

    Unlike `_guest_stdout`, never dies -- a failed read is an observation
    (probe_ok False), not a provisioning error. STDOUT only: the guest's SSH
    banner lands on STDERR (F-45C-C3-20).
    """
    cp = rt.exec(lab, node, list(argv), check=False, capture_output=True)
    rc = getattr(cp, "returncode", None)
    out = getattr(cp, "stdout", "") or ""
    if isinstance(out, (bytes, bytearray)):
        out = out.decode("utf-8", errors="replace")
    return rc, str(out)


def _summary_peer(raw: str, neighbor: str) -> "tuple[Any, str]":
    """(peer mapping or None, parse_error) for one neighbor in a summary read."""
    try:
        doc = json.loads((raw or "").strip() or "{}")
    except Exception:
        return None, "vtysh output not parseable as JSON"
    if not isinstance(doc, dict):
        return None, "peers not found in summary"
    peers = doc.get("peers")
    if not isinstance(peers, dict):
        peers = None
        for key in sorted(doc):
            value = doc[key]
            if isinstance(value, dict) and isinstance(value.get("peers"), dict):
                peers = value["peers"]
                break
    if peers is None:
        return None, "peers not found in summary"
    peer = peers.get(neighbor)
    if not isinstance(peer, dict):
        return None, "neighbor not present in summary"
    return peer, ""


def _output_is_not_json(out) -> bool:
    """Stage-1 gap item (d)(2) WI-15 scripts 1a and 1a-ii (S1D2-S9-R1, -R2; S1D2-S10-R3, -R6;
    S1D2-S11-R3, -R4).

    A JSON reader whose output is not JSON produced no answer: the reader reports it with
    probe_ok False, and the core decides. Empty output is not JSON either, so it is no
    answer (S1D2-S10-R6 (i)); a text reader does not call this helper.
    """
    text = str(out or "").strip()
    if not text:
        return True
    try:
        json.loads(text)
    except ValueError:
        return True
    return False


def _sonic_collect_bgp_session_up(rt, lab, node, req: "ObservationRequest") -> "Observation":
    """REQ-45D-8: one declared neighbor's session state from the BGP summary."""
    neighbor = str(req.params.get("neighbor") or "").strip()
    rc, out = _sonic_read(rt, lab, node, _BGP_SUMMARY_ARGV)
    probe_ok = (rc == 0)
    peer_present, state, last_error, parse_error = False, "Unknown", "", ""
    if not probe_ok:
        last_error = parse_error = "vtysh command failed"
    else:
        peer, parse_error = _summary_peer(out, neighbor)
        if peer is None:
            if parse_error == "neighbor not present in summary":
                state = "NotConfigured"
            last_error = parse_error
        else:
            peer_present = True
            raw_state = peer.get("state")
            if isinstance(raw_state, str) and raw_state.strip():
                state = raw_state.strip()
                reset = peer.get("lastResetReason")
                last_error = str(reset) if reset else ""
            else:
                last_error = parse_error = "state not present for neighbor"
    # S1D2-S9-R2: output that is not JSON is no answer (probe_ok False).
    if _output_is_not_json(out):
        probe_ok = False
    return Observation(
        kind="bgp_session_up",
        data={"peer_present": peer_present, "state": state, "last_error": last_error},
        evidence={
            "cmd": "vtysh -c 'show bgp summary json'",
            "parse_error": parse_error,
            "returncode": rc,
            "probe_ok": probe_ok,
        },
    )


def _sonic_collect_bgp_neighbor(rt, lab, node, req: "ObservationRequest") -> "Observation":
    """REQ-45D-1: `bgp_neighbor` -- up iff the neighbor's state is Established."""
    neighbor = str(req.params.get("neighbor") or "").strip()
    rc, out = _sonic_read(rt, lab, node, _BGP_SUMMARY_ARGV)
    probe_ok = (rc == 0)
    observed, state, parse_error = "down", None, ""
    if not probe_ok:
        parse_error = "vtysh command failed"
    else:
        peer, parse_error = _summary_peer(out, neighbor)
        if peer is not None:
            raw_state = peer.get("state")
            if isinstance(raw_state, str) and raw_state.strip():
                state = raw_state.strip()
                observed = "up" if state.lower() == "established" else "down"
            else:
                parse_error = "state not present for neighbor"
    # S1D2-S9-R2: output that is not JSON is no answer (probe_ok False).
    if _output_is_not_json(out):
        probe_ok = False
    return Observation(
        kind="bgp_neighbor",
        data={"observed": observed, "state": state},
        evidence={
            "cmd": "vtysh -c 'show bgp summary json'",
            "parse_error": parse_error,
            "returncode": rc,
            "probe_ok": probe_ok,
        },
    )


def _prefix_argv(prefix: str) -> tuple:
    return ("vtysh", "-c", f"show ip bgp {prefix} json")


def _prefix_path(raw: str, prefix: str) -> "tuple[Any, str, bool]":
    """(selected path or None, parse_error, empty_first_doc) for one prefix read."""
    text = (raw or "").strip()
    try:
        doc = json.loads(text) if text else {}
    except Exception:
        return None, "vtysh output not parseable as JSON", False
    if not isinstance(doc, dict):
        return None, "unexpected bgp prefix json shape", False
    if not doc:
        return None, "prefix not present in bgp json", True
    want = _normalize_prefix(prefix) or prefix
    got = doc.get("prefix")
    if got is None:
        return None, "prefix not present in bgp json", False
    if (_normalize_prefix(str(got)) or str(got)) != want:
        return None, "bgp json names a different prefix", False
    paths = doc.get("paths")
    if not isinstance(paths, list) or not paths or not all(isinstance(p, dict) for p in paths):
        return None, "paths not present in bgp json", False
    for path in paths:
        best = path.get("bestpath")
        if isinstance(best, dict) and best.get("overall") is True:
            return path, "", False
    return paths[0], "", False


def _int_or_none(value: Any) -> "int | None":
    if isinstance(value, bool) or value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _sonic_collect_bgp_localpref_equals(rt, lab, node, req: "ObservationRequest") -> "Observation":
    """REQ-45D-9: the selected path's local preference (`locPrf`)."""
    prefix = str(req.params.get("prefix") or "").strip()
    rc, out = _sonic_read(rt, lab, node, _prefix_argv(prefix))
    probe_ok = (rc == 0)
    observed = None
    path, parse_error, _empty = _prefix_path(out, prefix)
    if path is not None:
        observed = _int_or_none(path.get("locPrf"))
        if observed is None:
            parse_error = "localpref not present in bgp json"
    # S1D2-S9-R2: output that is not JSON is no answer (probe_ok False).
    if _output_is_not_json(out):
        probe_ok = False
    return Observation(
        kind="bgp_localpref_equals",
        data={"norm_prefix": prefix, "observed_localpref": observed},
        evidence=dict(
            {"cmd": f"vtysh -c 'show ip bgp {prefix} json'", "rc": rc, "parse_error": parse_error},
            probe_ok=probe_ok,
        ),
    )


def _sonic_collect_bgp_med_equals(rt, lab, node, req: "ObservationRequest") -> "Observation":
    """REQ-45D-10: the selected path's MED (`metric`)."""
    prefix = str(req.params.get("prefix") or "").strip()
    rc, out = _sonic_read(rt, lab, node, _prefix_argv(prefix))
    probe_ok = (rc in (0, None))
    observed = None
    path, parse_error, empty = _prefix_path(out, prefix)
    if path is not None:
        observed = _int_or_none(path.get("metric"))
        if observed is None:
            parse_error = "med not present in bgp json"
    # S1D2-S9-R2: output that is not JSON is no answer (probe_ok False).
    if _output_is_not_json(out):
        probe_ok = False
    return Observation(
        kind="bgp_med_equals",
        data={"norm_prefix": prefix, "observed_med": observed},
        evidence=dict(
            {"cmd": f"vtysh -c 'show ip bgp {prefix} json'", "rc": rc,
             "parse_error": parse_error, "empty_first_doc": empty},
            probe_ok=probe_ok,
        ),
    )


def _sonic_collect_bgp_community(rt, lab, node, req: "ObservationRequest") -> "Observation":
    """REQ-45D-15: the selected path's communities, canonical tokens, sorted.

    A present route with no `community` key has no communities -- an
    observation, not a failure.
    """
    prefix = str(req.params.get("prefix") or "").strip()
    rc, out = _sonic_read(rt, lab, node, _prefix_argv(prefix))
    probe_ok = (rc == 0)
    tokens: "list[str]" = []
    path, parse_error, empty = _prefix_path(out, prefix)
    if path is not None:
        comm = path.get("community")
        if isinstance(comm, dict) and isinstance(comm.get("list"), list):
            tokens = [str(t) for t in comm["list"]]
        elif comm is not None:
            parse_error = "community not readable in bgp json"
    # S1D2-S9-R2: output that is not JSON is no answer (probe_ok False).
    if _output_is_not_json(out):
        probe_ok = False
    return Observation(
        kind="bgp_community",
        data={
            "norm_prefix": prefix,
            "route_present": path is not None,
            "observed_communities": sorted({_canonical_community_token(t) for t in tokens}),
        },
        evidence=dict(
            {"cmd": f"vtysh -c 'show ip bgp {prefix} json'", "rc": rc,
             "parse_error": parse_error, "empty_first_doc": empty},
            probe_ok=probe_ok,
        ),
    )


def _sonic_collect_bgp_as_path(rt, lab, node, req: "ObservationRequest") -> "Observation":
    """REQ-45D-16: the selected path's AS path, path-ordered, space-joined."""
    prefix = str(req.params.get("prefix") or "").strip()
    rc, out = _sonic_read(rt, lab, node, _prefix_argv(prefix))
    probe_ok = (rc == 0)
    observed = ""
    path, parse_error, empty = _prefix_path(out, prefix)
    if path is not None:
        asp = path.get("aspath")
        text = asp.get("string") if isinstance(asp, dict) else None
        if isinstance(text, str) and text.strip():
            observed = " ".join(text.split())
        else:
            parse_error = "as path not present in bgp json"
    # S1D2-S9-R2: output that is not JSON is no answer (probe_ok False).
    if _output_is_not_json(out):
        probe_ok = False
    return Observation(
        kind="bgp_as_path",
        data={"norm_prefix": prefix, "route_present": path is not None, "observed_as_path": observed},
        evidence=dict(
            {"cmd": f"vtysh -c 'show ip bgp {prefix} json'", "rc": rc,
             "parse_error": parse_error, "empty_first_doc": empty},
            probe_ok=probe_ok,
        ),
    )


# -- §4.5-d H1-b2 (script 1): advertised-routes collection, two kinds --
#
# REQ-45D-13 route_advertised_to, REQ-45D-14 route_not_advertised_to; founder
# rulings A (2026-09-25: H1-b2 is the advertised family) and D1 = P1
# (2026-09-29: the evidence is a peered SONiC capture). One handler serves both
# kinds, as FRR's does; the result format is FRR's for the same kinds
# (REQ-45D-21: "keys = FRR's" is the shared result FORMAT only). The values come
# from SONiC's own `show ip bgp neighbor <peer> advertised-routes json`; nothing
# here reads, imports or compares against FRR's parser (founder statement,
# 2026-09-26). Core keeps the verdict and the record.
#
# SHAPE COVERAGE LIMIT (PBE-P2-8). One SONiC output shape is read, as captured
# from `local/sonic-vm:202405` (FRR 8.5.4) on the committed pair topology: a
# top-level object whose `advertisedRoutes` maps each advertised prefix to an
# entry object. The advertised set is that mapping's keys, each normalized; a
# key that does not normalize to an IPv4 prefix is a collection failure (the
# capture is IPv4 unicast, one neighbour, no outbound filter). An absent
# neighbour reads rc 0 with a top-level `warning` object and no
# `advertisedRoutes`: that, like any other shape, is a COLLECTION FAILURE --
# `evidence["parse_error"]` named, the advertised set empty -- and never an
# empty advertised set, which would let route_not_advertised_to pass against a
# neighbour that does not exist (session-14 rulings note §3). The reader says so
# itself: `probe_ok` False, and `list_state` for what it got (REQ-PMR-10, -12).
#
# Capability tokens for these two kinds are declared IMPL in
# _SONIC_CAPABILITIES since H1-b2 script 2 (founder ruling 1 of 2026-09-29).
# `_nos_collect` reads that declaration before `provider.collect`, so
# `cassian test` reaches this handler only through it (PBE-P2-6).


def _advertised_argv(peer_ip: str) -> tuple:
    """The advertised-routes read for one neighbour, as a vtysh argv."""
    return ("vtysh", "-c", f"show ip bgp neighbor {peer_ip} advertised-routes json")


def _advertised_reply(rc, out) -> "tuple[str, list, str]":
    """(list_state, sorted prefixes, parse_error) of one advertised-routes read (Phase 2 pre-main repairs WI-3; REQ-PMR-10,
    -12; ruling 26). `list`: a JSON object under `advertisedRoutes`, an empty one included, whose every key is a prefix.
    `no-list`: a JSON object without one, as for a neighbour the daemon cannot speak for; its `warning` goes into the
    reason. `failed`: every other reply. Only `list` is an answer. The other provider's reader holds this same text."""
    if rc != 0:
        return "failed", [], f"vtysh exited {rc}"
    text = str(out or "").strip()
    if not text:
        return "failed", [], "vtysh printed nothing"
    try:
        doc = json.loads(text)
    except Exception:
        return "failed", [], "vtysh output not parseable as JSON"
    if not isinstance(doc, dict):
        return "failed", [], "vtysh output is not a JSON object"
    routes = doc.get("advertisedRoutes")
    if not isinstance(routes, dict):
        warning = str(doc.get("warning") or "").strip()
        return "no-list", [], ("advertisedRoutes not present in advertised-routes json"
                               + (f" (device warning: {warning})" if warning else ""))
    for key in sorted(routes):
        if not _normalize_prefix(key):
            return "failed", [], f"advertised route key is not an IPv4 prefix: {key!r}"
    return "list", sorted({_normalize_prefix(key) for key in routes}), ""


def _established_sessions(rc, out) -> "tuple[list, str]":
    """(sorted keys, parse_error) of the Established sessions in one `show bgp summary json` read: those of the IPv4 unicast
    family's own list (Phase 2 pre-main repairs WI-7; REQ-PMR-38; B23, B24; change 5, ruling 32). A key is a neighbour's
    address, or an interface name. A JSON object without that family is an answer: no such session. With a parse_error the
    read gave no answer. The other provider's reader holds this same text.

    COVERAGE LIMIT (PBE-P2-8): the family is read under `ipv4Unicast`, where FRR 8.4, 8.5.4 (sonic-vm:202405) and 10.7.1 print
    it. Its list must be a `peers` object whose every entry has a `state`; any other form is no answer."""
    if rc != 0:
        return [], f"vtysh exited {rc}"
    text = str(out or "").strip()
    if not text:
        return [], "vtysh printed nothing"
    try:
        doc = json.loads(text)
    except Exception:
        return [], "vtysh output not parseable as JSON"
    if not isinstance(doc, dict):
        return [], "vtysh output is not a JSON object"
    if "ipv4Unicast" not in doc:
        return [], ""
    family = doc["ipv4Unicast"]
    peers = family.get("peers") if isinstance(family, dict) else None
    if not isinstance(peers, dict):
        return [], "the IPv4 unicast family of the BGP summary has no list of peers"
    for key in sorted(peers):
        if not isinstance(peers[key], dict) or not isinstance(peers[key].get("state"), str):
            return [], f"the BGP summary gives no state for the peer {key!r}"
    return sorted(key for key in peers if peers[key]["state"].strip().lower() == "established"), ""


def _sonic_collect_advertised_routes(rt, lab, node, req: "ObservationRequest") -> "Observation":
    """REQ-45D-13 / REQ-45D-14: the prefixes advertised to one neighbour.

    With `sessions` in the request, which core puts there for a must-not only (LD-I), the read is the node's session list
    and not a neighbour's advertised routes."""
    if req.params.get("sessions"):
        rc, out = _sonic_read(rt, lab, node, _BGP_SUMMARY_ARGV)
        established, parse_error = _established_sessions(rc, out)
        return Observation(
            kind=req.kind,
            data={"established": established},
            evidence={"cmd": "vtysh -c 'show bgp summary json'", "rc": rc, "parse_error": parse_error,
                      "probe_ok": not parse_error},
        )
    peer_ip = str(req.params.get("peer_ip") or "").strip()
    prefix = str(req.params.get("prefix") or "").strip()
    rc, out = _sonic_read(rt, lab, node, _advertised_argv(peer_ip))
    list_state, advertised, parse_error = _advertised_reply(rc, out)
    return Observation(
        kind=req.kind,
        data={"norm_prefix": prefix, "present": prefix in advertised, "advertised_prefixes": advertised},
        evidence=dict(
            {"cmd": f"vtysh -c 'show ip bgp neighbor {peer_ip} advertised-routes json'", "rc": rc,
             "parse_error": parse_error},
            probe_ok=(list_state == "list"),
            list_state=list_state,
        ),
    )


# -- §4.5-d H1-b3 script 1a: the shared RIB read (route_present, route_absent) --
# Founder ruling A of 2026-09-25 (H1-b3 = REQ-45D-2, -11, -12); D-3 and D-4 of
# 2026-09-30 (evidence form C1; the split); Q13 (a), IPv6 (I) and (B) of
# 2026-10-01. One full-table read, `show ip route json`, is SONiC's single RIB
# read (REQ-45D-11: shares the RIB read with REQ-45D-2). SONiC owns its parse
# and its failure detection; the shared result format is the core's (ruling
# (B)), and the core's own route-kind evidence carries `parse_error`, so this
# evidence does too. A read SONiC cannot vouch for -- an IPv6 prefix (ruling
# (I)), a non-zero rc, unparseable or empty output, a key that is not an IPv4
# prefix -- is a collection failure (probe_ok False, parse_error named), never
# "absent". No route entry's value is read, so `uptime` is never read
# (session-17 capture ruling). No capability token is declared here: the flip
# is H1-b3 script 2 (D-4), so `_nos_collect` refuses both kinds with UNSUP
# before this handler is reached.
_RIB_ARGV = ("vtysh", "-c", "show ip route json")


def _rib_prefixes(raw: str) -> "tuple[list, str]":
    """(sorted IPv4 prefixes, parse_error) from one full-table RIB read."""
    text = (raw or "").strip()
    if not text:
        return [], "empty RIB read"
    try:
        doc = json.loads(text)
    except Exception:
        return [], "vtysh output not parseable as JSON"
    if not isinstance(doc, dict):
        return [], "RIB json is not an object keyed by prefix"
    if not doc:
        return [], "empty RIB read"
    found = set()
    for key in doc:
        norm = _normalize_prefix(str(key))
        if not norm:
            return [], "RIB key is not an IPv4 prefix"
        found.add(norm)
    return sorted(found), ""


def _sonic_collect_route_table(rt, lab, node, req: "ObservationRequest") -> "Observation":
    """REQ-45D-11 / REQ-45D-12: one full-table RIB read serves both kinds."""
    prefix = str(req.params.get("prefix") or "").strip()
    norm = _normalize_prefix(prefix)
    if norm is None:
        reason = ("IPv6 prefix unsupported on sonic-vm (IPv4 RIB read only)" if ":" in prefix
                  else "prefix is not an IPv4 prefix")
        return Observation(
            kind=req.kind,
            data={"norm_prefix": prefix, "present": False, "observed_prefixes": []},
            evidence=dict({"cmd": "", "rc": None, "parse_error": reason}, probe_ok=False),
        )
    rc, out = _sonic_read(rt, lab, node, _RIB_ARGV)
    # BL-P2-4.5c-225 (S29-R9): the return code is tested FIRST. A read that
    # exits non-zero is a failed read whatever stdout holds; tested after the
    # output, an rc-1 read with empty stdout carried "empty RIB read" and named
    # the wrong cause (measured 2026-10-13: vtysh had printed "Exiting: failed
    # to connect to any daemons.").
    if rc != 0:
        observed, parse_error = [], f"RIB read failed (rc {rc})"
    else:
        observed, parse_error = _rib_prefixes(out)
    if parse_error:
        observed = []
    return Observation(
        kind=req.kind,
        data={"norm_prefix": prefix, "present": (not parse_error) and norm in observed,
              "observed_prefixes": observed},
        evidence=dict(
            {"cmd": "vtysh -c 'show ip route json'", "rc": rc, "parse_error": parse_error},
            probe_ok=(rc == 0 and not parse_error),
        ),
    )


def _sonic_collect_route_prefix(rt, lab, node, req: "ObservationRequest") -> "Observation":
    """REQ-45D-2: route_prefix answered from the one full-table RIB read 1a wired.

    The same argv, reader and parser as route_present / route_absent (_RIB_ARGV,
    _sonic_read, _rib_prefixes; session-19 note §2), so no second RIB read. data
    hands the core the matching RIB key, [prefix] or [], and the core keeps the
    presence rule (present <=> non-empty). A read SONiC cannot vouch for -- an
    IPv6 prefix (no read issued, ruling (I)), a non-zero rc, empty, unparseable
    or non-object output, a non-IPv4 key -- is a collection failure: probe_ok
    False, parse_error named, no routes; never an absent answer (ruling (B)).
    The keys are the core's route_prefix contract, equal to FRR's handler's.
    Route entries' values (uptime) are never read.
    """
    prefix = str(req.params.get("prefix") or "").strip()
    norm = _normalize_prefix(prefix)
    if norm is None:
        reason = ("IPv6 prefix unsupported on sonic-vm (IPv4 RIB read only)" if ":" in prefix
                  else "prefix is not an IPv4 prefix")
        return Observation(
            kind=req.kind,
            data={"prefix": prefix, "routes": []},
            evidence=dict({"cmd": "", "rc": None, "parse_error": reason}, probe_ok=False),
        )
    rc, out = _sonic_read(rt, lab, node, _RIB_ARGV)
    # BL-P2-4.5c-225 (S29-R9): the return code is tested FIRST. A read that
    # exits non-zero is a failed read whatever stdout holds; tested after the
    # output, an rc-1 read with empty stdout carried "empty RIB read" and named
    # the wrong cause (measured 2026-10-13: vtysh had printed "Exiting: failed
    # to connect to any daemons.").
    if rc != 0:
        observed, parse_error = [], f"RIB read failed (rc {rc})"
    else:
        observed, parse_error = _rib_prefixes(out)
    return Observation(
        kind=req.kind,
        data={"prefix": prefix, "routes": [] if parse_error else [p for p in observed if p == norm]},
        evidence=dict(
            {"cmd": "vtysh -c 'show ip route json'", "rc": rc, "parse_error": parse_error},
            probe_ok=(rc == 0 and not parse_error),
        ),
    )


# §4.5-e addendum 01, rule B23 (REQ-45E-72, -84; §2 rows 72, 84 and 86; rulings 45E-S11-R1, 45E-S12-R2, 45E-S13-R1,
# 45E-S14-R1 to -R3). Wired below with no capability token in its own packet (45E-S13-R1); rule B26 declares it, in one
# commit with rule B22's read-back, which `collect` runs before this handler.
_EVPN_SUMMARY_CMD = "vtysh -c 'show bgp l2vpn evpn summary json'"


def _evpn_neighbor_no_answer(nbr: str, rc: "Any", printed: bool) -> str:
    """The reason of a neighbour read that gave no answer (row 86; 45E-S14-R2): it names the read and the peer."""
    if rc != 0:
        return f"`vtysh` exited {rc} reading the EVPN neighbour {nbr}"
    if not printed:
        return f"the EVPN neighbour read for {nbr} printed nothing"
    return f"the EVPN neighbour read for {nbr} printed output that is not a JSON object"


def _sonic_collect_evpn_bgp_session_up(rt, lab, node, req: "ObservationRequest") -> "Observation":
    """Rule B23: `evpn_bgp_session_up` on a SONiC vantage, read as FRR's handler reads it, plus the negotiated family.

    One EVPN summary read, through the reader the session wait shares (`_evpn_session_reads`, 45E-S11-R1): one entry
    per listed peer with FRR's keys (`neighbor`, `peerName`, `state`, `node`) and `l2VpnEvpn`. The requested peer is
    matched as FRR's handler matches it (`cassian_nos_frr` L1124-L1126): an entry whose `peerName` equals `peer`, else
    one whose `neighbor` is in `peer_ips`. For a matched entry whose `state` is `Established` the reader makes the
    neighbour read for the address the summary keys it by; `present` is true only when that read's `l2VpnEvpn` is
    `advertisedAndReceived` (row 72). Every other entry carries `not-read` (row 84). An entry's `state` is the
    summary's FSM state, unchanged. `failedPeers`, `pfxRcd`, `addressFamilyInfo` and the text summary are never read
    as the signal (SA2-6.2). The keys and value types of `data` and `evidence` are FRR's handler's (row 77).

    NO ANSWER. The summary read follows FRR's handling of the same read (45E-S14-R1): a non-zero exit is carried in
    `evidence.rc`; output that is empty or not a JSON object gives `parse_error` with no entries; either way the
    engine's misuse checks, unedited, end the run at exit 2. A neighbour read with no answer (row 86) is a collection
    failure (45E-S14-R2): `probe_ok` False, `present` False, `evidence.rc` the summary read's, the entries kept, the
    entry's `l2VpnEvpn` `no-answer` (45E-S14-R3), and a reason that names the read and the peer.

    ONE NEIGHBOUR (Phase 2 pre-main repairs WI-8, REQ-PMR-14; B27; LD-K). A request with `neighbor`, an address or an
    interface name that a summary gave, makes that one neighbour read and no other, as FRR's handler does: `present`
    where it shows the family negotiated, `l2VpnEvpn` the value read.

    COVERAGE LIMIT (PBE-P2-8): the shapes are FRR 8.5.4's on sonic-vm:202405 (D26; probe record 01 §6.1, §6.3; the
    session-15 capture record §3). A read that exits 0 printing nothing is not told apart from one that printed only
    white space. A summary read that exits non-zero gives no entries, whatever it printed. STDOUT only (F-45C-C3-20).
    """
    neighbor = str(req.params.get("neighbor") or "").strip()
    if neighbor:
        rc, raw = _sonic_read(rt, lab, node, tuple(_evpn_neighbor_argv(neighbor)))
        answered = _evpn_json_answer(rc, raw) is not None
        value = _evpn_capability_value(raw, neighbor) if answered else _EVPN_NO_ANSWER
        return Observation(
            kind=req.kind,
            data={"neighbor": neighbor, "present": value == _EVPN_NEGOTIATED, "l2VpnEvpn": value},
            evidence={"cmd": f"vtysh -c 'show bgp neighbors {neighbor} json'", "rc": rc, "probe_ok": answered,
                      "parse_error": "" if answered else _evpn_neighbor_no_answer(neighbor, rc, bool((raw or "").strip()))},
        )
    peer = str(req.params.get("peer") or "").strip()
    peer_ips = sorted({str(ip).strip() for ip in (req.params.get("peer_ips") or []) if str(ip).strip()})
    states, caps, info = _evpn_session_reads(rt, lab, node, peer_ips, peer_name=peer, detail=True)
    rc = info["rc"]
    entries: list = []
    present = False
    parse_error = ""
    if not info["answered"]:
        if rc == 0:
            parse_error = ("the EVPN summary read printed output that is not a JSON object" if info["printed"]
                           else "the EVPN summary read printed nothing")
    else:
        names = info["names"]
        for nbr in states:
            matched = (bool(peer) and names.get(nbr, "") == peer) or nbr in peer_ips
            entries.append({
                "neighbor": nbr,
                "peerName": names.get(nbr, ""),
                "state": states[nbr],
                "node": node,
                "l2VpnEvpn": caps.get(nbr, "not-read") if matched else "not-read",
            })
            if matched and states[nbr] == "Established" and caps.get(nbr) == _EVPN_NEGOTIATED:
                present = True
        entries.sort(key=lambda e: (e["neighbor"], e["peerName"], e["state"], e["node"]))
        for nbr in sorted(info["no_answer"]):
            parse_error = _evpn_neighbor_no_answer(nbr, **info["no_answer"][nbr])
            present = False
            break
    probe_ok = bool(info["answered"]) and not info["no_answer"]
    return Observation(
        kind=req.kind,
        data={"peer": peer, "present": present, "neighbors": entries},
        evidence=dict({"cmd": _EVPN_SUMMARY_CMD, "rc": rc, "parse_error": parse_error, "neighbors": entries},
                      probe_ok=probe_ok),
    )


# §4.5-e addendum 01, rule B24 (REQ-45E-73 to -75, -77; §2 rows 73 to 75 and 77; ruling 45E-S13-R1). Wired below with
# no capability token in its own packet (45E-S13-R1); rule B26 declares the three kinds, in one commit with rule B22's
# read-back, which `collect` runs before this handler.
_EVPN_ROUTE_ARGV = ("vtysh", "-c", "show bgp l2vpn evpn route json")
_EVPN_ROUTE_CMD = "vtysh -c 'show bgp l2vpn evpn route json'"
_EVPN_MAC_ROUTE_KINDS = ("evpn_mac_route_present", "evpn_mac_route_absent")
_RE_EVPN_ROUTE_TYPE_DIGITS = re.compile(r"[0-9]+")


def _evpn_route_type_int(value):
    """The canonical `route_type` of an EVPN route entry, as FRR's provider gives it (rule B07 of the base,
    REQ-45E-21): an int is used as is; a string of ASCII digits is converted with int(); any other value stays as
    received."""
    if isinstance(value, str) and _RE_EVPN_ROUTE_TYPE_DIGITS.fullmatch(value):
        return int(value)
    return value


def _sonic_collect_evpn_routes(rt, lab, node, req: "ObservationRequest") -> "Observation":
    """Rule B24: `evpn_vni_route_present`, `evpn_mac_route_present` and `evpn_mac_route_absent` on a SONiC vantage.

    One read of `show bgp l2vpn evpn route json` on the guest (rows 73 to 75), parsed as FRR's handler parses the same
    read (`cassian_nos_frr._collect_evpn_routes`), with FRR's keys and value types (row 77): `data` is `mac`, `vni_i`,
    `present` and `evidence_entries`, each entry `mac`, `vni`, `route_type` (an int, rule B07 of the base) and
    `node`; `evidence` is `cmd`, `rc`, `parse_error` and `probe_ok`.

    SHAPE, measured on the guest (probe record 01 §6.1 to §6.3): the read is one object per route distinguisher, plus
    `numPrefix` and `numPaths`; an RD object holds `rd` and one object per prefix, whose `paths` is a list of lists
    of paths. A path carries `mac` and `routeType` (an int) and no `vni`, so the VNI is the RD's route target
    (`RT:<asn>:<vni>`), taken as FRR's handler takes it. The guest leaves out FRR 10.7.1's per-RD and per-prefix
    counters; nothing here reads them.

    MATCH, as FRR's: `evpn_vni_route_present` is present when an entry carries the requested VNI; the two MAC kinds
    when an entry carries the requested MAC and VNI with route type 2. Entries are deduplicated by (mac, vni,
    route_type, node) in the order read, and the MAC kinds keep only entries that carry a MAC.

    NO ANSWER. "A read with no answer follows FRR's handling of the same read" (rule B24): the return code is carried
    in `evidence.rc`; `probe_ok` is false for a non-zero exit, or for output that is not JSON, empty output included
    (`_output_is_not_json`); output that does not parse gives the parser's own message as `parse_error`, and JSON
    that is not an object gives `unexpected_evpn_json_shape`. The engine decides from there, as it does for FRR.

    It asserts nothing about forwarding and takes no value from an FRR peer's output (rule B24). It reads no
    validity: `evpn_mac_route_valid` has no handler here and stays undeclared on SONiC (rule B25).

    COVERAGE LIMIT (PBE-P2-8): the shape is FRR 8.5.4's on sonic-vm:202405 (D26). The VNI is the first route target
    an RD object carries, as in FRR's handler: an RD whose routes carried route targets for two VNIs would give every
    entry under it the first. STDOUT only (F-45C-C3-20).
    """
    mac = str(req.params.get("mac") or "").strip().lower()
    vni_i = req.params.get("vni_i")
    rc, out = _sonic_read(rt, lab, node, _EVPN_ROUTE_ARGV)
    probe_ok = (rc in (0, None))
    raw = str(out or "").strip()
    evidence_entries: list = []
    present = False
    parse_error = ""

    def _append_entry(mac_val, vni_val, state_val):
        nonlocal present
        rec = {
            "mac": str(mac_val or "").strip().lower(),
            "vni": vni_val,
            "route_type": state_val,
            "node": node,
        }
        if req.kind in _EVPN_MAC_ROUTE_KINDS and not rec["mac"]:
            return
        evidence_entries.append(rec)
        if req.kind == "evpn_vni_route_present":
            if rec["vni"] == vni_i:
                present = True
        elif rec["mac"] == mac and rec["vni"] == vni_i:
            if state_val is None or str(state_val).lower() in ("2", "2-evpn", "macip", "type2"):
                present = True

    try:
        doc = json.loads(raw) if raw else {}
        seen = set()
        if not isinstance(doc, dict):
            raise ValueError("unexpected_evpn_json_shape")
        for rd_key, rd_val in doc.items():
            if rd_key in ("numPrefix", "numPaths") or not isinstance(rd_val, dict):
                continue
            vni_ctx = None
            m_rt = re.search(r"RT:\d+:(\d+)", json.dumps(rd_val), flags=re.IGNORECASE)
            if m_rt:
                try:
                    vni_ctx = int(m_rt.group(1))
                except Exception:
                    vni_ctx = None
            for prefix_key, prefix_val in rd_val.items():
                if prefix_key == "rd" or not isinstance(prefix_val, dict):
                    continue
                for path_group in list(prefix_val.get("paths") or []):
                    if not isinstance(path_group, list):
                        continue
                    for entry in path_group:
                        if not isinstance(entry, dict):
                            continue
                        mac_val = None
                        for key in ("mac", "macAddr", "macaddr"):
                            val = entry.get(key)
                            if isinstance(val, str) and val.strip():
                                mac_val = val.strip().lower()
                                break
                        vni_val = None
                        val = entry.get("vni")
                        if val is not None and str(val).strip() != "":
                            try:
                                vni_val = int(val)
                            except Exception:
                                vni_val = None
                        if vni_val is None:
                            vni_val = vni_ctx
                        state_val = entry.get("routeType")
                        if state_val is None:
                            state_val = entry.get("type")
                        if isinstance(state_val, str):
                            state_val = state_val.strip()
                        state_val = _evpn_route_type_int(state_val)
                        if req.kind == "evpn_vni_route_present" and vni_val is None:
                            continue
                        if req.kind in _EVPN_MAC_ROUTE_KINDS and not mac_val:
                            continue
                        sig = (mac_val, vni_val, state_val, node)
                        if sig in seen:
                            continue
                        seen.add(sig)
                        _append_entry(mac_val, vni_val, state_val)
    except Exception as e:
        parse_error = str(e)

    if _output_is_not_json(out):
        probe_ok = False
    return Observation(
        kind=req.kind,
        data={"mac": mac, "vni_i": vni_i, "present": present, "evidence_entries": evidence_entries},
        evidence=dict({"cmd": _EVPN_ROUTE_CMD, "rc": rc, "parse_error": parse_error}, probe_ok=probe_ok),
    )


# §4.5-e addendum 01, rule B25 (REQ-45E-78; §2 row 78; rulings 45E-S13-R1, 45E-S19-R1). Wired below with no capability
# token in its own packet (45E-S13-R1); rule B26 declares `evpn_mac_route_text`, in one commit with rule B22's
# read-back, which `collect` runs before this handler.
_EVPN_ROUTE_TEXT_ARGV = ("vtysh", "-c", "show bgp l2vpn evpn route")
_EVPN_ROUTE_TEXT_CMD = "vtysh -c 'show bgp l2vpn evpn route'"
_EVPN_ROUTE_TEXT_EXCERPT_CHARS = 2000
# The guest's route line (probe record 01 §6.1 to §6.3): the status column, then the prefix, with no space after an
# internal route's status (` *>i[2]:...`; a local route's column ends in a space, ` *> [2]:...`) and no ` RD <rd>`
# suffix. A type-2 MAC prefix is `[2]:[0]:[48]:[<mac>]`, with or without an IP suffix (`:[32]:[<ip>]`).
_RE_SONIC_EVPN_MAC_ROUTE_LINE = re.compile(
    r"^[ \t*>=sdhirSR]*\[2\]:\[0\]:\[48\]:\[([0-9a-f:]{17})\]", re.IGNORECASE
)


def _sonic_collect_evpn_routes_text(rt, lab, node, req: "ObservationRequest") -> "Observation":
    """Rule B25: the supplementary text leg, `evpn_mac_route_text`, on a SONiC vantage (REQ-45E-78; row 78).

    The engine issues it only when the JSON leg found no matching route (`cassian_engine.py`, the
    `kind="evpn_mac_route_text"` request). One read of `show bgp l2vpn evpn route` on the guest, parsed in the guest's
    own form (probe record 01 §6.1 to §6.3): a route line is the status column, then the prefix, with no space after an
    internal route's status (` *>i[2]:...`) and no ` RD <rd>` suffix; the lines under it (the next hop, the
    communities) carry no prefix. Each type-2 MAC prefix, `[2]:[0]:[48]:[<mac>]` with or without an IP suffix, is one
    record with FRR's keys (row 77): `mac` (lower case), `vni` (the test's, as FRR's text leg gives it), `route_type`
    2 (an int, rule B07 of the base) and `node`. `data` is `records` and `parse_error`; `evidence` is `cmd`, `excerpt`
    and `returncode`, as FRR's text handler gives them (`cassian_nos_frr._collect_evpn_routes_text`). It decides
    nothing: the composition, the parse_error merge and the return-code misuse exit stay core.

    NO ANSWER (45E-S19-R1): the read follows FRR's handling of the same read. The return code travels in
    `evidence.returncode`, so a non-zero exit ends the run through the engine's unedited misuse check (exit 2); output
    with no route line gives no records and no `parse_error`, so the JSON leg's answer stands; a parse exception gives
    `parse_error` `text_parse=<e>`. With the handler's token removed the engine's misuse exit applies, as for any
    provider without it (rule B25); that leg lands with rule B26, which declares the token (45E-S19-R2).

    It reads no validity: no `valid_macs` key, whatever the request asks, and `evpn_mac_route_valid` stays undeclared
    on SONiC (rule B25).

    COVERAGE LIMIT (PBE-P2-8): the form is FRR 8.5.4's on sonic-vm:202405 (D26). Route type 2 only, as FRR's text leg:
    type-3 and type-5 lines give no record. A line on which the prefix does not follow the status column is not
    read. STDOUT only (F-45C-C3-20).
    """
    vni_i = req.params.get("vni_i")
    rc, out = _sonic_read(rt, lab, node, _EVPN_ROUTE_TEXT_ARGV)
    records: list = []
    parse_error = ""
    try:
        for line in str(out or "").splitlines():
            m = _RE_SONIC_EVPN_MAC_ROUTE_LINE.match(line)
            if not m:
                continue
            mac_val = str(m.group(1) or "").strip().lower()
            if not mac_val:
                continue
            records.append({"mac": mac_val, "vni": vni_i, "route_type": 2, "node": node})
    except Exception as e:
        parse_error = f"text_parse={e}"
    return Observation(
        kind=req.kind,
        data={"records": records, "parse_error": parse_error},
        evidence={
            "cmd": _EVPN_ROUTE_TEXT_CMD,
            "excerpt": str(out or "")[:_EVPN_ROUTE_TEXT_EXCERPT_CHARS],
            "returncode": rc,
        },
    )


_SONIC_COLLECT_HANDLERS = {
    "bgp_neighbor": _sonic_collect_bgp_neighbor,
    "bgp_session_up": _sonic_collect_bgp_session_up,
    "bgp_localpref_equals": _sonic_collect_bgp_localpref_equals,
    "bgp_med_equals": _sonic_collect_bgp_med_equals,
    "bgp_community": _sonic_collect_bgp_community,
    "bgp_as_path": _sonic_collect_bgp_as_path,
    "route_advertised_to": _sonic_collect_advertised_routes,
    "route_not_advertised_to": _sonic_collect_advertised_routes,
    # H1-b3 script 1a: wired with no capability token (D-4; Q13 (a)).
    "route_present": _sonic_collect_route_table,
    "route_absent": _sonic_collect_route_table,
    # H1-b3 script 1b: wired with no capability token (D-4; Q13 (a)).
    "route_prefix": _sonic_collect_route_prefix,
    # §4.5-e addendum 01, rule B23 (packet 5); declared by rule B26 (packet 8). `collect` reads back first (rule B22).
    "evpn_bgp_session_up": _sonic_collect_evpn_bgp_session_up,
    # §4.5-e addendum 01, rule B24 (packet 6); declared by rule B26 (packet 8). `collect` reads back first (rule B22).
    "evpn_vni_route_present": _sonic_collect_evpn_routes,
    "evpn_mac_route_present": _sonic_collect_evpn_routes,
    "evpn_mac_route_absent": _sonic_collect_evpn_routes,
    # §4.5-e addendum 01, rule B25 (packet 7); declared by rule B26 (packet 8). `collect` reads back first (rule B22).
    "evpn_mac_route_text": _sonic_collect_evpn_routes_text,
}


# §4.5-e addendum 01, rule B22 (REQ-45E-79 to -81, -86, -104; §2 rows 79 to 81, 86 and 104; §6.6 row U8; LD-5 as
# narrowed by D-5; rulings 45E-S13-R1 to -R3). The second read-back: before each of the four EVPN kinds and the text
# leg, `collect` reads the guest's `bgpd` running configuration and passes the request to its handler only when the
# EVPN block is there. A restart of `bgp` removes the lines the push applied (U11), and the EVPN reads would then
# answer from a guest that takes no part in the EVPN control plane.
_EVPN_READ_BACK_KINDS = (
    "evpn_bgp_session_up", "evpn_vni_route_present", "evpn_mac_route_present", "evpn_mac_route_absent",
    "evpn_mac_route_text",
)
_EVPN_RUNNING_CONFIG_CMD = "vtysh -c 'show running-config bgpd'"
# U8 (§6.6, row U8; REQ-45E-80): the reason a not-found read-back gives, word for word.
_EVPN_NOT_IN_RUNNING_CONFIG = (
    "the EVPN lines are not in the guest's running configuration (a restart of bgp removes them); run cassian up again"
)
# REQ-45E-104: the value of the marker's `read_back_marker` key. It names the marker as one; nothing reads the value.
_EVPN_READ_BACK_MARKER = "the EVPN block is not in the guest's running configuration"
_RE_EVPN_ROUTER_BGP = re.compile(r"router bgp [0-9]+")
_RE_EVPN_ACTIVATE = re.compile(r"neighbor (\S+) activate")


def _evpn_block_lines(running: str) -> "set[str] | None":
    """The lines, stripped of their indentation, inside the `address-family l2vpn evpn` block of a top-level
    `router bgp <asn>` block (no `vrf`), or None when there is no such block.

    Parsed as `_absent_fragment_lines` parses the guest's form (probe record 01 §7: one space before
    `address-family`, two before each line inside it, then ` exit-address-family`): lines inside the block, never
    whole-file bytes or positions (D23). The request carries no ASN, so any top-level `router bgp <asn>` line opens
    the block it is looked for in.
    """
    in_router = in_family = found = False
    block: "set[str]" = set()
    for text in (running or "").splitlines():
        stripped = text.strip()
        if not text.startswith(" "):
            in_router = bool(_RE_EVPN_ROUTER_BGP.fullmatch(stripped))
            in_family = False
            continue
        if not in_router:
            continue
        if not text.startswith("  "):
            in_family = stripped == "address-family l2vpn evpn"
            found = found or in_family
            continue
        if in_family:
            block.add(stripped)
    return block if found else None


def _evpn_block_found(running: str, peer_ips: "list[str] | tuple[str, ...]") -> bool:
    """REQ-45E-79's "found": the `address-family l2vpn evpn` line, `advertise-all-vni` and at least one
    `neighbor <ip> activate` in the block, and, where the request carries a peer address, that peer's line: a
    `neighbor <ip> activate` for an address of `peer_ips`, the addresses the session check matches its peer by
    (rule B23; `cassian_nos_frr` L1124-L1126). The neighbour is taken as the guest prints it and compared as text:
    the engine derives `peer_ips` in canonical form, as FRR prints an address (probe record 01 §7).

    WHEN THE PEER'S LINE IS ASKED FOR (PMR-S5-R1, which reads REQ-45E-79 so): where `peer_ips` holds an address, which
    `_evpn_read_back` hands over only for a peer whose EVPN session with the node the topology declares. The line may
    stand at any of them: the peer's link addresses toward the node, or its `router_id`. With none, the block alone is
    found. LIMIT: if a session that the topology does not declare loses its line, this does not see it."""
    block = _evpn_block_lines(running)
    if block is None or "advertise-all-vni" not in block:
        return False
    activated = {m.group(1) for m in (_RE_EVPN_ACTIVATE.fullmatch(line) for line in block) if m}
    if not activated:
        return False
    wanted = {str(ip).strip() for ip in (peer_ips or []) if str(ip).strip()}
    return not wanted or bool(wanted & activated)


def _evpn_read_back_marker() -> dict:
    """REQ-45E-104: named as a marker (`read_back_marker`), no route and no session; `mac` and `vni` are None, so it
    matches no MAC, no VNI and no peer. It lives in memory only: the engine's collection-failure record does not
    carry it, and it is written to no artifact."""
    return {"read_back_marker": _EVPN_READ_BACK_MARKER, "mac": None, "vni": None}


def _evpn_read_back_failed(req: "ObservationRequest", rc: "Any", reason: str) -> "Observation":
    """The observation a read-back that did not find the block, or got no answer, gives in place of the handler's
    (rule B22; LD-5 as narrowed by D-5): `probe_ok` False; `reason` as `parse_error`, where the engine reads it --
    `evidence` for the session kind and the three JSON route kinds, `data` for the text leg (S2-9); a return code of
    0 or none; the read-back's command as `cmd`; and, for the session kind and the three JSON route kinds only, one
    read-back marker in the list the engine reads for that kind (`evidence.neighbors`, `data.evidence_entries`), so
    that the engine reaches its collection-failure record (`<kind> collection failed on '<node>': <reason>`) and the
    run continues. The text leg carries no marker (D-5): its `records` stay empty. Each keeps its handler's keys."""
    if req.kind == "evpn_mac_route_text":
        return Observation(
            kind=req.kind,
            data={"records": [], "parse_error": reason},
            evidence={"cmd": _EVPN_RUNNING_CONFIG_CMD, "excerpt": "", "returncode": rc},
        )
    if req.kind == "evpn_bgp_session_up":
        return Observation(
            kind=req.kind,
            data={"peer": str(req.params.get("peer") or "").strip(), "present": False, "neighbors": []},
            evidence=dict({"cmd": _EVPN_RUNNING_CONFIG_CMD, "rc": rc, "parse_error": reason,
                           "neighbors": [_evpn_read_back_marker()]}, probe_ok=False),
        )
    return Observation(
        kind=req.kind,
        data={"mac": str(req.params.get("mac") or "").strip().lower(), "vni_i": req.params.get("vni_i"),
              "present": False, "evidence_entries": [_evpn_read_back_marker()]},
        evidence=dict({"cmd": _EVPN_RUNNING_CONFIG_CMD, "rc": rc, "parse_error": reason}, probe_ok=False),
    )


def _evpn_read_back(rt: "Runtime", lab: str, node: str, req: "ObservationRequest") -> "Observation | None":
    """Rule B22: one read of `show running-config bgpd` before the request's handler. None when the block is found;
    otherwise the observation `_evpn_read_back_failed` gives.

    NO ANSWER (row 86; 45E-S13-R2, -R3). A non-zero exit, or output that is empty or only white space, is no answer:
    a collection failure with this read's own reason, `` `vtysh` exited <rc> reading the running configuration `` or
    `the running configuration read printed nothing`, in the not-found observation's shape. A non-zero exit's code
    travels in the reason; `rc` is None, so the engine's return-code misuse check is not what reports it. An answer
    without the block gives the not-found observation with U8 as its reason (REQ-45E-79, -80).

    THE PEER'S OWN LINE (PMR-S5-R1). A session check asks for it only where the topology declares an EVPN session
    between the node and the peer, which the request says with `session_declared`; for any other peer the block alone is
    enough. A request that does not say keeps the earlier rule: the line of an address the request carries. A request for
    one neighbour's read carries no address of the peer, and asks for the block alone.

    It never pushes, restarts or waits (REQ-45E-81): a read-back that does not find the lines never re-applies them.

    COVERAGE LIMITS (PBE-P2-8). It sees that the lines are in the running configuration, not that FRR acted on them.
    It does not see a change that removes one peer's line and leaves the block, except the requested peer's line of
    a session check on a session that the topology declares: if a session that it does not declare loses its line,
    the read-back does not see it.
    It does not see a loss between this read and the read it guards, within one test: with an empty
    JSON list the run then ends in the engine's misuse exit (exit 2, attributed to normalisation), and otherwise the
    test reads the JSON answer (S2-4); the next EVPN read reports the loss (U11). The engine never reads the text
    leg's own usability flag, so the text leg's read-back cannot fail a record by itself: for the MAC kinds the
    record comes from the JSON leg's read-back, which runs first in the same test. STDOUT only (F-45C-C3-20).
    """
    rc, running = _sonic_read(rt, lab, node, _EVPN_RUNNING_CONFIG_ARGV)
    if rc != 0:
        return _evpn_read_back_failed(req, None, f"`vtysh` exited {rc} reading the running configuration")
    if not (running or "").strip():
        return _evpn_read_back_failed(req, 0, "the running configuration read printed nothing")
    declared = req.kind == "evpn_bgp_session_up" and req.params.get("session_declared", True)
    peer_ips = req.params.get("peer_ips") if declared else ()
    if _evpn_block_found(running, peer_ips or ()):
        return None
    return _evpn_read_back_failed(req, 0, _EVPN_NOT_IN_RUNNING_CONFIG)


def collect(rt, lab, node, req: "ObservationRequest") -> "Observation":
    """The single SONiC collection entry. A kind with no handler is refused. Before the four EVPN kinds and the text
    leg, rule B22's read-back runs first (`_evpn_read_back`)."""
    handler = _SONIC_COLLECT_HANDLERS.get(req.kind)
    if handler is None:
        return deferred_leg(f"collect:{req.kind}", "§4.5-d/-e")()
    if req.kind in _EVPN_READ_BACK_KINDS:
        failed = _evpn_read_back(rt, lab, node, req)
        if failed is not None:
            return failed
    return handler(rt, lab, node, req)


# -------------------------
# Operational status and collect legs (§4.5-d REQ-45D-19 / REQ-45D-20)
# -------------------------
# Founder rulings S27-R9, S27-R10 and S27-R12 (2026-10-09). The legs mirror FRR's
# (`cassian_nos_frr._status_bgp_summary`, `_status_routes`,
# `_collect_bgp_summary_artifact`) in data shape and probe sequence: the summary leg
# is born 1/2/2/2 (REQ-45C-38), counted by tests/sonic_status_probe_sequence_proof.py
# (S27-R11). The JSON paths reuse this module's own readers (_peers_from_summary,
# _rib_prefixes) mapped to FRR's shape; the text paths use the copies below.
# Probes read STDOUT only -- the guest's SSH banner lands on stderr (F-45C-C3-20).
# A failed probe yields an empty read, never an exit: `cassian status` must not
# stop on a guest probe (REQ-45D-19), so these legs do not use _guest_stdout.

_BGP_SUMMARY_TEXT_ARGV = ("vtysh", "-c", "show bgp summary")
_RIB_TEXT_ARGV = ("vtysh", "-c", "show ip route")


def _status_stdout(rt, lab, node, argv) -> str:
    """One read probe: STDOUT only, decoded and stripped, never an exit."""
    cp = rt.exec(lab, node, list(argv), check=False, capture_output=True)
    out = cp.stdout.decode("utf-8", errors="replace") if isinstance(cp.stdout, bytes) else cp.stdout
    return (out or "").strip()


# Copy of cassian_nos_frr.parse_frr_bgp_summary_neighbors, body unchanged (founder ruling S27-R12): the
# SONiC import floor forbids importing the FRR provider. Text fallback of the summary leg.
# tests/sonic_status_collect_proof.py proves the output identical to FRR's.
def _sonic_parse_bgp_summary_text(out: str) -> dict[str, dict[str, Any]]:
    """
    Parse `show bgp summary` and return:
      { "<neighbor_ip>": {"established": bool, "raw": "<line>"} }

    Robust logic:
      - Find the table header and locate the 'State/PfxRcd' column index.
      - Neighbor rows start with an IPv4 address.
      - Established if State/PfxRcd token is numeric OR equals 'Established' (case-insensitive).
    """
    obs: dict[str, dict[str, Any]] = {}
    if not out:
        return obs
    if "No BGP neighbors found" in out:
        return obs

    lines = out.splitlines()

    # 1) Find header and determine column index for State/PfxRcd
    state_idx: int | None = None
    for line in lines:
        if "Neighbor" in line and "State/PfxRcd" in line:
            cols = line.split()
            # Example header tokens:
            # Neighbor V AS MsgRcvd MsgSent TblVer InQ OutQ Up/Down State/PfxRcd PfxSnt Desc
            for i, c in enumerate(cols):
                if c == "State/PfxRcd":
                    state_idx = i
                    break
            break

    # Fallback: if we can't find header, keep a safe heuristic:
    # treat as established if ANY token is exactly 'Established' OR ANY token is purely numeric
    fallback = (state_idx is None)

    for line in lines:
        m = _RE_NEIGH_LINE.match(line)
        if not m:
            continue

        ip = m.group(1)
        cols = line.split()

        established = False
        if fallback:
            if any(c.lower() == "established" for c in cols):
                established = True
            else:
                # In established rows there is typically at least one numeric token at State/PfxRcd,
                # but fallback is less precise; still better than "last token".
                established = any(c.isdigit() for c in cols)
        else:
            if len(cols) > state_idx:
                state = cols[state_idx]
                if state.isdigit() or state.lower() == "established":
                    established = True

        obs[ip] = {"established": established, "raw": line.rstrip("\n")}

    return obs


# Copy of cassian_nos_frr.parse_frr_show_ip_route_prefixes, body unchanged (founder ruling S27-R12): the
# SONiC import floor forbids importing the FRR provider. Text fallback of the routes leg.
# tests/sonic_status_collect_proof.py proves the output identical to FRR's.
def _sonic_parse_ip_route_text(text: str) -> set[str]:
    """
    Parse `vtysh -c "show ip route"` and extract IPv4 prefixes.
    This avoids fragile column indexes.
    """
    out: set[str] = set()
    if not text:
        return out

    for line in text.splitlines():
        m = _RE_IPV4_PREFIX.search(line)
        if not m:
            continue
        p = _normalize_prefix(m.group(1))
        if p:
            out.add(p)
    return out


# Copy of cassian_nos_frr.normalize_bgp_summary, body unchanged (founder ruling S27-R12): the
# SONiC import floor forbids importing the FRR provider. Content of the bgp-summary.txt collect artifact (S27-R10).
# tests/sonic_status_collect_proof.py proves the output identical to FRR's.
def _sonic_normalize_bgp_summary(text: str) -> str:
    """
    Deterministic BGP neighbor snapshot from `show bgp summary`.

    We intentionally discard volatile counters/timers and keep only:
    - neighbor address
    - ASN (the column the header line names `AS`)
    - state (the column the header line names `State/PfxRcd`; a numeric
      value means Established, otherwise Idle/Active/etc.)

    Output format (one per neighbor):
      <NEIGHBOR> AS=<ASN or ?> STATE=<STATE>
    """
    lines = (text or "").splitlines()
    out: list[str] = []
    in_table = False
    # BL-P2-4.5c-234 (REQ-45E-3, rule B02): AS and STATE are read from the columns
    # the header line names, located by the header's own tokens. None when the
    # header carries no such token.
    as_col: int | None = None
    state_col: int | None = None

    for line in lines:
        # Detect the table header
        if ("Neighbor" in line) and ("Up/Down" in line):
            in_table = True
            header = line.split()
            as_col = next((i for i, tok in enumerate(header) if tok == "AS"), None)
            state_col = next((i for i, tok in enumerate(header) if tok == "State/PfxRcd"), None)
            out.append(line.rstrip())
            continue

        if not in_table:
            # Keep pre-table lines as-is (usually stable)
            out.append(line.rstrip())
            continue

        if not line.strip():
            out.append("")
            continue

        parts = line.split()
        if len(parts) < 2:
            out.append(line.rstrip())
            continue

        nbr = parts[0]
        # Neighbor column must look like an IP (v4/v6) to be a row
        if not re.match(r"^[0-9A-Fa-f:.]+$", nbr):
            out.append(line.rstrip())
            continue

        # AS: the row's token in the header's AS column, when it is all digits.
        asn: str | None = None
        if as_col is not None and as_col < len(parts) and parts[as_col].isdigit():
            asn = parts[as_col]

        # STATE: the row's token in the header's State/PfxRcd column; numeric =>
        # Established. Without that column, the last token, as before.
        if state_col is not None and state_col < len(parts):
            st = parts[state_col]
        else:
            st = parts[-1]
        state = "Established" if st.isdigit() else st

        out.append(f"{nbr} AS={asn or '?'} STATE={state}")

    return "\n".join(out).rstrip() + "\n"


def _status_peers_json(raw: str) -> "dict[str, dict[str, Any]]":
    """FRR's status shape, {peer: {"established": bool, "raw": state}}, from the
    `show bgp summary json` read _peers_from_summary already parses. Peers are kept
    where FRR's JSON parser keeps them (an IPv4 neighbour address).

    COVERAGE LIMIT (PBE-P2-8): FRR falls back to `peerState` / `pfxRcd` when a peer
    carries no `state`; _peers_from_summary reads `state` only, so such a peer reads
    not established here. The captured guest output carries `state` on every peer.
    """
    out: "dict[str, dict[str, Any]]" = {}
    for peer, state in _peers_from_summary(raw).items():
        if not _RE_NEIGH_LINE.match(peer + " "):
            continue
        st = (state or "").strip()
        out[peer] = {"established": st.lower().startswith("estab"), "raw": st}
    return out


def _sonic_status_bgp_summary(rt, lab, node, want_raw: bool = False) -> StatusObservation:
    """BGP summary status leg: JSON first, text fallback, raw text reused (1/2/2/2)."""
    out_json = _status_stdout(rt, lab, node, _BGP_SUMMARY_ARGV)
    observed = _status_peers_json(out_json)
    out_text = None
    if observed:
        parser_mode = "json"
    else:
        out_text = _status_stdout(rt, lab, node, _BGP_SUMMARY_TEXT_ARGV)
        observed = _sonic_parse_bgp_summary_text(out_text)
        parser_mode = "text"

    raw_text = None
    if want_raw:
        # REQ-45C-38: the text fallback already fetched this exact command, so its
        # output IS the raw text; a second fetch would be the 1/2/2/3 defect.
        raw_text = (out_text if out_text is not None
                    else _status_stdout(rt, lab, node, _BGP_SUMMARY_TEXT_ARGV))

    return StatusObservation(
        returncode=None,
        stdout="",
        stderr="",
        data={"observed": observed, "parser_mode": parser_mode, "raw_text": raw_text},
        evidence={"cmd": "vtysh -c 'show bgp summary json'"},
    )


def _sonic_status_routes(rt, lab, node) -> StatusObservation:
    """Route-table status leg: the full-table RIB read, text fallback."""
    rt_json = _status_stdout(rt, lab, node, _RIB_ARGV)
    observed = set(_rib_prefixes(rt_json)[0])
    rt_text = ""
    if observed:
        parser_mode = "json"
    else:
        rt_text = _status_stdout(rt, lab, node, _RIB_TEXT_ARGV)
        observed = _sonic_parse_ip_route_text(rt_text)
        parser_mode = "text"

    return StatusObservation(
        returncode=None,
        stdout="",
        stderr="",
        data={
            "observed": observed,
            "parser_mode": parser_mode,
            "rt_text": rt_text,
            "rt_json": rt_json,
        },
        evidence={"cmd": "vtysh -c 'show ip route json'"},
    )


def _sonic_collect_artifact_stdout(rt, lab, node, argv) -> "tuple[Any, str]":
    cp = rt.exec(lab, node, list(argv), check=False, capture_output=True)
    out = cp.stdout.decode("utf-8", errors="replace") if isinstance(cp.stdout, bytes) else cp.stdout
    return getattr(cp, "returncode", None), out or ""


def _sonic_collect_bgp_summary_artifact(rt, lab, node) -> StatusObservation:
    """Content probe for `<node>.bgp-summary.txt` (S27-R10): FRR's artifact name and
    normalisation, over the guest's STDOUT only. Core writes it."""
    rc, out = _sonic_collect_artifact_stdout(rt, lab, node, _BGP_SUMMARY_TEXT_ARGV)
    return StatusObservation(
        returncode=rc,
        stdout=_sonic_normalize_bgp_summary(out),
        stderr="",
        evidence={"cmd": "vtysh -c 'show bgp summary'"},
    )


def _sonic_collect_vtysh_ip_route_artifact(rt, lab, node) -> StatusObservation:
    """Content probe for `<node>.vtysh-ip-route.txt` (S27-R10): the routing daemon's
    table, distinct from the kernel table core writes as `<node>.ip-route.txt`.
    Core writes it."""
    rc, out = _sonic_collect_artifact_stdout(rt, lab, node, _RIB_TEXT_ARGV)
    return StatusObservation(
        returncode=rc,
        stdout=out.rstrip() + "\n",
        stderr="",
        evidence={"cmd": "vtysh -c 'show ip route'"},
    )


SONIC_COLLECT_TARGETS = (
    CollectTarget(artifact_name="bgp-summary.txt", run=_sonic_collect_bgp_summary_artifact),
    CollectTarget(artifact_name="vtysh-ip-route.txt", run=_sonic_collect_vtysh_ip_route_artifact),
)


# -------------------------
# Candidate config: the `validate` leg (REQ-45F-9 to -11, -53, -58)
# -------------------------

_CANDIDATE_VALID_DOC = ("a SONiC candidate is a config_db.json document: a JSON object "
                        "keyed by ConfigDB table")
_JSON_TYPE_NAMES = {list: "array", str: "string", int: "number", float: "number",
                    bool: "boolean", type(None): "null"}


def candidate_validate(file: "Path", node_d: dict) -> None:
    """The candidate leg `validate(file, node_d)` (REQ-45F-9 to -11, -58).

    Called by the parser at every parse site with the node's declaration as
    that site holds it -- resolved on every entry path (REQ-45F-12, -13) --
    before any runtime action of its path. It reads the file and nothing
    else. Each refusal exits 2 through `_fail` and states what was wrong,
    where (the file's path and the table or key) and what would be valid
    (REQ-45F-53). Order: JSON (B2), object (B3), a routing-mode key in either
    mode (B17), then the mode's own rule: a generated node refuses
    platform-owned content (B4); a preconfigured node's candidate must carry
    PORT and DEVICE_METADATA (B5), the completeness the resolver requires of
    the operator's artifact. The mode is read as provisioning reads it.
    """
    node = str(node_d.get("name") or "")
    try:
        doc = json.loads(file.read_bytes())
    except ValueError as exc:
        _fail(
            "SONiC candidate is not valid JSON",
            node,
            "%s: %s" % (file, exc),
            "the candidate cannot be read as a config_db.json document",
            _CANDIDATE_VALID_DOC,
        )
        return
    if not isinstance(doc, dict):
        _fail(
            "SONiC candidate is not a JSON object",
            node,
            "%s: the top level is a JSON %s, not an object"
            % (file, _JSON_TYPE_NAMES.get(type(doc), type(doc).__name__)),
            "a config_db.json document is keyed by ConfigDB table",
            _CANDIDATE_VALID_DOC,
        )
        return
    meta = doc.get("DEVICE_METADATA")
    localhost = meta.get("localhost") if isinstance(meta, dict) else None
    if not isinstance(localhost, dict):
        localhost = {}
    # REQ-45F-58 / BR-22: the provisioning guard's keys and its presence
    # predicate (assert_routing_mode_clean), so the keys have one source.
    present = [k for k in _FORBIDDEN_MODE_KEYS if k in localhost]
    if present:
        _fail(
            "SONiC candidate sets the routing configuration mode",
            node,
            "%s: %s" % (file, ", ".join("DEVICE_METADATA.localhost." + k for k in present)),
            "the guest would source its routing configuration somewhere other "
            "than the tables the candidate lands in, so the candidate would be "
            "applied but not honoured",
            "a candidate whose DEVICE_METADATA.localhost sets neither "
            + " nor ".join(_FORBIDDEN_MODE_KEYS),
        )
        return
    if str(node_d.get("sonic_mode") or "generated") == "preconfigured":
        missing = [t for t in ("PORT", "DEVICE_METADATA") if t not in doc]
        if missing:
            _fail(
                "SONiC candidate is not a complete config_db.json",
                node,
                "%s: no %s table" % (file, " and no ".join(missing)),
                "on a preconfigured node the candidate is reloaded as the whole "
                "configuration",
                "a preconfigured node's candidate replaces the whole configuration "
                "and carries both PORT and DEVICE_METADATA; or set sonic_mode: "
                "generated to apply an overlay",
            )
        return
    owned = []
    for k in _PLATFORM_OWNED:
        if k == "PORT":
            if k in doc:
                owned.append(k)
        elif k in localhost:
            owned.append("DEVICE_METADATA.localhost." + k)
    if owned:
        _fail(
            "SONiC candidate carries platform-owned data",
            node,
            "%s: %s" % (file, ", ".join(owned)),
            "on a generated node the platform owns the PORT table and "
            "DEVICE_METADATA.localhost hwsku, platform and mac; the guest's own "
            "values are kept",
            # §4.5-g WI-15 (REQ-45G-57; T-24): an EVPN leaf cannot be preconfigured, so the text does not offer it. This
            # leg is given the node alone, so it goes by the node's role (amendment 02 §3, row 6).
            "remove it" if node_d.get("role") == "leaf" else
            "remove it, or set sonic_mode: preconfigured and supply a complete "
            "config_db.json",
        )


# -------------------------
# Candidate config: the `compose` and `apply` legs (REQ-45F-17 to -31)
# -------------------------
# Product constants (REQ-45F-3): the guest path core sends the candidate's bytes
# to, the persisted base `compose` reads, the reload, and the one read of the
# `bgp` unit's result (lab probe record 01 §5.1, §5.3, §6.2). The running
# database is read with the shipped read, `sonic-cfggen -d --var-json <table>`
# (`probe_facts`, `_verify_preconfigured_applied`): ConfigDB answering is its
# PORT read returning a JSON object; the read-back reads each table it compares.

_CANDIDATE_GUEST_PATH = "/tmp/cassian-candidate.json"
_PERSISTED_CONFIG_ARGV = ("cat", "/etc/sonic/config_db.json")
_SENT_CANDIDATE_ARGV = ("cat", _CANDIDATE_GUEST_PATH)
_CONFIGDB_READY_ARGV = ("sonic-cfggen", "-d", "--var-json", "PORT")
_CANDIDATE_RELOAD_ARGV = ("sudo", "config", "reload", "-y", "-f", _CANDIDATE_GUEST_PATH)
_BGP_UNIT_RESULT_ARGV = ("systemctl", "show", "bgp", "-p", "Result", "--value")
_START_LIMIT_RESULT = "start-limit-hit"

_B7_SUMMARY = "SONiC candidate could not be composed"
_B7_REQUIRED = "re-run on a fresh `up`; the product never composes from a partial base"
_B8_SUMMARY = "SONiC candidate was loaded but the guest did not become ready"
_B8_REQUIRED = ("check the candidate's INTERFACE and LOOPBACK_INTERFACE entries against the topology's "
                "links, then bring the lab up again")
# B8's texts for `_await_routing_daemon`'s keyword parameter (R-B): the reason,
# with the bound and the last result, stays the helper's own.
_B8_TEXTS = {
    "summary": _B8_SUMMARY,
    "daemons_detail": ("case: vtysh did not answer. The reload returned, but the routing daemons never "
                       "served the routing-table read within the bound"),
    "prefixes_detail": ("case: a connected prefix the candidate declares is not in the routing table. "
                        "The routing daemons answer, but the address is not installed"),
    "required": _B8_REQUIRED,
}


def _captured(fn: Any, *args: Any, **kwargs: Any) -> "tuple[Any, str | None]":
    """Run a leg that fails through `_fail`; return (its value, None) or (None, its failure text).

    The text is held back so the apply decides what the operator reads (B12
    replaces B8 on a refused start) and keeps it in the apply record. On
    success anything the leg printed is passed on to stderr unchanged.
    """
    buf = io.StringIO()
    try:
        with contextlib.redirect_stderr(buf):
            value = fn(*args, **kwargs)
    except SystemExit as exc:
        return None, (buf.getvalue() or "exit %s\n" % (exc.code,))
    sys.stderr.write(buf.getvalue())
    return value, None


def _fail_text(summary: str, node: str, reason: str, detail: str, required: str) -> str:
    """`_fail`'s message, as `_fail` writes it, without exiting."""
    return _captured(_fail, summary, node, reason, detail, required)[1] or ""


def _merge_field_level(base: dict, cand: dict) -> dict:
    """§5 "Field-level merge": for each table, key and field the candidate names,
    the candidate's value replaces the base's; anything the candidate does not
    name keeps the base's value; where either side's value at a level is not an
    object, the candidate's value replaces the base's at that level."""
    out = json.loads(json.dumps(base))
    for table, keys in cand.items():
        if not isinstance(keys, dict) or not isinstance(out.get(table), dict):
            out[table] = json.loads(json.dumps(keys))
            continue
        for key, fields in keys.items():
            if not isinstance(fields, dict) or not isinstance(out[table].get(key), dict):
                out[table][key] = json.loads(json.dumps(fields))
                continue
            for field, value in fields.items():
                out[table][key][field] = json.loads(json.dumps(value))
    return out


def _neighbor_address(key: Any) -> str:
    """A `BGP_NEIGHBOR` key's address: `<ip>`, or `<vrf>|<ip>`."""
    return str(key).rsplit("|", 1)[-1]


def _address_order(addr: str) -> "tuple":
    try:
        ip = ipaddress.ip_address(addr)
        return (0, ip.version, int(ip), addr)
    except ValueError:
        return (1, 0, 0, addr)


def candidate_compose(rt: "Runtime", lab: str, node: str, node_d: dict, topo: dict,
                      file: "Path") -> "dict | None":
    """The candidate leg `compose` (REQ-45F-17, -18, -28).

    Preconfigured mode: `None`; core sends the operator's file unchanged
    (REQ-45F-20). Generated mode: the guest's `/etc/sonic/config_db.json`, read
    in this boot (record §5.1: rewritten at every boot from the image's stock
    configuration, byte-stable across boots except `mac`; provisioning never
    rewrites it), with the candidate merged onto it at field level. A base that
    cannot be read, does not parse or is not an object fails here (B7): the
    product never composes from a partial base (BR-7).

    On a generated EVPN participant, before any bytes are sent and so before any
    `bgp` start is spent (REQ-45F-28, BR-13): every session-set peer the engine
    handed this node must be a key of the candidate's `BGP_NEIGHBOR` (B10), and
    the composed `DEVICE_METADATA.localhost.bgp_asn` must equal the fabric's ASN
    the fragment is generated under (B18). A generated node that is not an EVPN
    participant may change its ASN: the tests judge it.
    """
    if str(node_d.get("sonic_mode") or "generated") == "preconfigured":
        return None
    cand = json.loads(file.read_bytes())
    rc, raw = _sonic_read(rt, lab, node, _PERSISTED_CONFIG_ARGV)
    base = None
    if rc != 0:
        why = "%s could not be read (`%s` exited %s)" % (_PERSISTED_CONFIG_ARGV[1], " ".join(_PERSISTED_CONFIG_ARGV), rc)
    else:
        try:
            base = json.loads(raw)
            why = "" if isinstance(base, dict) else "%s is not a JSON object" % _PERSISTED_CONFIG_ARGV[1]
        except ValueError as exc:
            why = "%s did not parse (%s)" % (_PERSISTED_CONFIG_ARGV[1], exc)
    if why:
        _fail(
            _B7_SUMMARY,
            node,
            why,
            "a generated candidate is composed onto the guest's own persisted base, read in this boot; "
            "without a whole base there is nothing to compose onto, and no bytes were sent",
            _B7_REQUIRED,
        )
        return None
    composed = _merge_field_level(base, cand)
    session_peers = [str(ip) for _peer, ip in (node_d.get(_EVPN_SESSION_PEERS_KEY) or [])]
    if session_peers:
        declared = {_neighbor_address(k) for k in ((cand.get("BGP_NEIGHBOR") or {})
                                                    if isinstance(cand.get("BGP_NEIGHBOR"), dict) else {})}
        missing = [ip for ip in session_peers if ip not in declared]
        if missing:
            _fail(
                "SONiC candidate leaves out an EVPN session peer the topology declares",
                node,
                "%s: BGP_NEIGHBOR has no key for %s" % (file, ", ".join(missing)),
                "the EVPN fragment is generated from the topology and activates this neighbour; without the "
                "neighbour in the candidate it cannot be pushed",
                "keep every EVPN session peer the topology declares in the candidate's BGP_NEIGHBOR table",
            )
            return None
        fabric = topo.get("fabric") if isinstance(topo.get("fabric"), dict) else {}
        evpn = fabric.get("evpn") if isinstance(fabric.get("evpn"), dict) else {}
        try:
            topo_asn = str(int(evpn.get("asn")))
        except (TypeError, ValueError):
            topo_asn = ""
        meta = composed.get("DEVICE_METADATA") if isinstance(composed.get("DEVICE_METADATA"), dict) else {}
        local = meta.get("localhost") if isinstance(meta.get("localhost"), dict) else {}
        composed_asn = str(local.get("bgp_asn", ""))
        if composed_asn != topo_asn:
            _fail(
                "SONiC candidate changes the ASN of an EVPN participant",
                node,
                "the composed DEVICE_METADATA.localhost.bgp_asn is %r; the topology declares %r"
                % (composed_asn, topo_asn),
                "the EVPN fragment is generated from the topology under its ASN; a generated candidate that "
                "does not restate bgp_asn takes the image's stock value",
                "set DEVICE_METADATA.localhost.bgp_asn in the candidate to the ASN the topology declares",
            )
            return None
    return composed


def _strings_equal(a: Any, b: Any) -> bool:
    """§5 "Compared as strings": scalars by their `str()` forms; lists of equal
    length element by element (the list clause is I, confirmed in Chat 3's
    first live packet)."""
    if isinstance(a, list) or isinstance(b, list):
        return (isinstance(a, list) and isinstance(b, list) and len(a) == len(b)
                and all(_strings_equal(x, y) for x, y in zip(a, b)))
    return str(a) == str(b)


def _first_difference(sent: dict, running: dict, overlay: dict) -> "str | None":
    """REQ-45F-23's two clauses, first difference first (sorted, deterministic):
    (1) every table, key and field of the sent file is in the running database
    with an equal value; (2) every key of the provisioned overlay that the sent
    file leaves out is absent from the running database."""
    for table in sorted(sent):
        keys = sent[table]
        have = running.get(table)
        if not isinstance(keys, dict):
            if not _strings_equal(keys, have):
                return "%s: sent %r, running %r" % (table, keys, have)
            continue
        if not isinstance(have, dict):
            return "%s: sent, not in the running database" % table
        for key in sorted(keys):
            fields = keys[key]
            got = have.get(key)
            if not isinstance(fields, dict):
                if not _strings_equal(fields, got):
                    return "%s|%s: sent %r, running %r" % (table, key, fields, got)
                continue
            if not isinstance(got, dict):
                return "%s|%s: sent, not in the running database" % (table, key)
            for field in sorted(fields):
                if field not in got:
                    return "%s|%s.%s: sent %r, not in the running database" % (table, key, field, fields[field])
                if not _strings_equal(fields[field], got[field]):
                    return "%s|%s.%s: sent %r, running %r" % (table, key, field, fields[field], got[field])
    for table in sorted(overlay or {}):
        keys = overlay[table]
        if not isinstance(keys, dict):
            continue
        sent_keys = sent.get(table) if isinstance(sent.get(table), dict) else {}
        run_keys = running.get(table) if isinstance(running.get(table), dict) else {}
        for key in sorted(keys):
            if key not in sent_keys and key in run_keys:
                return ("%s|%s: provisioned, left out of the sent file, still in the running database"
                        % (table, key))
    return None


def _read_json_object(rt: "Runtime", lab: str, node: str, argv: tuple) -> "tuple[dict | None, str]":
    rc, raw = _sonic_read(rt, lab, node, argv)
    if rc != 0:
        return None, "`%s` exited %s" % (" ".join(argv), rc)
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        return None, "`%s` did not print JSON (%s)" % (" ".join(argv), exc)
    if not isinstance(doc, dict):
        return None, "`%s` did not print a JSON object" % " ".join(argv)
    return doc, ""


def _running_tables(rt: "Runtime", lab: str, node: str, tables: "list[str]") -> "tuple[dict | None, str]":
    """The running database's tables the read-back compares, one shipped read per
    table. A table the database does not hold reads as empty (`{}` or nothing
    printed); a read that fails or prints something else is a failed read-back,
    never a pass (BR-9)."""
    out: "dict[str, Any]" = {}
    for table in sorted(set(tables)):
        argv = ("sonic-cfggen", "-d", "--var-json", str(table))
        rc, raw = _sonic_read(rt, lab, node, argv)
        text = (raw or "").strip()
        if rc != 0:
            return None, "`%s` exited %s" % (" ".join(argv), rc)
        if not text or text == "null":
            out[table] = {}
            continue
        try:
            value = json.loads(text)
        except ValueError as exc:
            return None, "`%s` did not print JSON (%s)" % (" ".join(argv), exc)
        out[table] = value
    return out, ""


def candidate_apply(rt: "Runtime", lab: str, node: str, node_d: dict, topo: dict,
                    file: "Path") -> dict:
    """The candidate leg `apply` (REQ-45F-21 to -27, -29 to -31), after core has
    sent the bytes to `_CANDIDATE_GUEST_PATH` (REQ-45F-19, -20).

    Order (§4, fixed): (generated) `probe_facts` and `gen_node_config` in this
    boot, before the reload (LD-15) -> `sudo config reload -y -f` (never `config
    load`, never `-l`; the return code is recorded and decides nothing alone,
    LD-11) -> ConfigDB answering -> the routing daemons answering
    (`_await_routing_daemon`, `expected` = the candidate's declared connected
    prefixes in generated mode, `()` in preconfigured mode), and `bgpd` where
    BGP is declared (`_await_bgpd`; REQ-PMR-9) -> the read-back
    (generated: the two clauses against the file on the guest; preconfigured:
    `_verify_preconfigured_applied`) -> (EVPN participant) the first wait with
    its shipped text, the push and the fragment's read-back -> the session step,
    evidence only. On a readiness failure, and only then, one read of the `bgp`
    unit's result decides between B12 and B8. `_reconcile_bgp` is not called.

    Returns the apply record in the shipped keys (REQ-45F-29, LD-14). A failure
    is `result.applied_ok: false` with its text in `stderr` (and on the
    operator's stderr); core's hard gate fails the run and no test runs.
    """
    started = time.time()
    mode = "preconfigured" if str(node_d.get("sonic_mode") or "generated") == "preconfigured" else "generated"
    raw = file.read_bytes()
    doc = json.loads(raw)
    post: "list[dict[str, Any]]" = [{"name": "sonic_mode", "value": mode}]
    rec: "dict[str, Any]" = {
        "node": node,
        "node_type": SONIC_NODE_TYPE,
        "method": "sonic_config_reload",
        "input": {"source_path": str(file), "sha256": hashlib.sha256(raw).hexdigest()},
        "attempt": {"started_at_epoch_ms": int(started * 1000), "duration_ms": 0},
        "result": {"applied_ok": False, "exit_code": 2},
        "stdout": "",
        "stderr": "",
        "post_checks": post,
    }

    def done(failure: "str | None") -> dict:
        rec["attempt"]["duration_ms"] = int((time.time() - started) * 1000)
        if failure is None:
            rec["result"] = {"applied_ok": True, "exit_code": 0}
        else:
            sys.stderr.write(failure)
            rec["stderr"] = str(rec["stderr"]) + failure
            rec["result"] = {"applied_ok": False, "exit_code": 2}
        return rec

    # LD-15: the provisioned overlay and the fragment, regenerated in this boot, before the reload.
    overlay: dict = {}
    fragment = None
    if mode == "generated":
        out, failure = _captured(lambda: gen_node_config(node_d, topo, probe_facts(rt, lab, node)))
        if failure is not None:
            return done(failure)
        out = out or {}
        overlay = out.get("config_db.json") or {}
        fragment = out.get(_FRR_EVPN_FRAGMENT_FILE)

    # REQ-45F-21: the reload. A reload the runtime could not run to completion is a failed apply (B8).
    try:
        cp = rt.exec(lab, node, list(_CANDIDATE_RELOAD_ARGV), check=False, capture_output=True)
    except (Exception, SystemExit) as exc:
        post.append({"name": "reload_rc", "value": None})
        return done(_fail_text(
            _B8_SUMMARY, node,
            "case: the reload did not run to completion. `%s` raised %s" % (" ".join(_CANDIDATE_RELOAD_ARGV), exc),
            "the candidate was sent but the configuration reload was not carried out to its end, so what the "
            "guest runs is not known", _B8_REQUIRED))
    rec["stdout"] = str(getattr(cp, "stdout", "") or "")
    rec["stderr"] = str(getattr(cp, "stderr", "") or "")
    post.append({"name": "reload_rc", "value": getattr(cp, "returncode", None)})

    readiness: "dict[str, Any]" = {"name": "readiness", "configdb": "bound", "vtysh": None}
    post.append(readiness)

    def not_ready(failure: str) -> dict:
        # REQ-45F-31 (R-3): in this branch only, one read of the `bgp` unit's result.
        _rc, out = _sonic_read(rt, lab, node, _BGP_UNIT_RESULT_ARGV)
        readiness["unit_result"] = out.strip()
        if out.strip() == _START_LIMIT_RESULT:
            # B12 as applied under 45F-S1-R1: no per-boot apply limit is stated (REQ-45F-56's measurement:
            # on the pinned image a `config reload` resets the unit's start counter).
            return done(_fail_text(
                "SONiC routing daemon was refused a start by its start limit",
                node,
                "the bgp unit's result is %s (`%s`)" % (_START_LIMIT_RESULT, " ".join(_BGP_UNIT_RESULT_ARGV)),
                "the bgp unit's systemd start limit refused the start",
                "bring the lab up again",
            ))
        return done(failure)

    # REQ-45F-22: ConfigDB answering, bounded, polled.
    deadline = time.time() + _ROUTING_DAEMON_WAIT_S
    last = "no read issued"
    while True:
        db, last = _read_json_object(rt, lab, node, _CONFIGDB_READY_ARGV)
        if db is not None or time.time() >= deadline:
            break
        time.sleep(_CONVERGENCE_POLL_INTERVAL_S)
    if db is None:
        return not_ready(_fail_text(
            _B8_SUMMARY, node,
            "case: ConfigDB did not answer within %ss; last result: %s" % (_ROUTING_DAEMON_WAIT_S, last),
            "the reload returned, but the running database never answered its read", _B8_REQUIRED))
    readiness["configdb"] = "ok"

    # REQ-45F-22: the routing daemons answering (R-B: B8's texts through the keyword parameter).
    expected = _declared_connected_prefixes(doc) if mode == "generated" else ()
    _value, failure = _captured(_await_routing_daemon, rt, lab, node, expected=expected, texts=_B8_TEXTS)
    if failure is not None:
        readiness["vtysh"] = "bound"
        marker = "declared prefix(es) not in the table: "
        if marker in failure:
            readiness["missing_prefixes"] = failure.split(marker, 1)[1].split("\n", 1)[0].strip().split(", ")
        return not_ready(failure)
    # REQ-PMR-9 (B09, B10): `bgpd` too, where the topology, the file `up` was given or the candidate declares BGP.
    if _bgp_declared(node_d, doc, _given_config_db(node_d)):
        _value, failure = _captured(_await_bgpd, rt, lab, node, after="the candidate apply")
        if failure is not None:
            readiness["vtysh"] = "bound"
            return not_ready(failure)
    readiness["vtysh"] = "ok"

    # REQ-45F-23, -24: the read-back.
    read_back: "dict[str, Any]" = {"name": "read_back", "value": "ok"}
    post.append(read_back)
    if mode == "preconfigured":
        _value, failure = _captured(_verify_preconfigured_applied, rt, lab, node, doc)
        if failure is not None:
            read_back["value"] = "the shipped preconfigured verification failed"
            return done(failure)
    else:
        sent, why = _read_json_object(rt, lab, node, _SENT_CANDIDATE_ARGV)
        running = None
        if sent is not None:
            running, why = _running_tables(rt, lab, node, list(sent) + list(overlay))
        diff = why or _first_difference(sent or {}, running or {}, overlay)
        if diff:
            read_back["value"] = diff
            return done(_fail_text(
                "SONiC candidate was not applied as sent",
                node,
                diff,
                "the running database must hold every field of the file sent to %s, and none of the "
                "provisioned keys that file leaves out; values are compared as strings" % _CANDIDATE_GUEST_PATH,
                "report this with the guest's `sonic-cfggen -d --var-json <table>` output for the table named",
            ))

    # REQ-45F-26, -27: an EVPN participant's fragment, from the topology, with the shipped functions.
    evpn: "dict[str, Any]" = {"name": "evpn_fragment", "value": "not_applicable"}
    post.append(evpn)
    session_set = [str(ip) for _peer, ip in (node_d.get(_EVPN_SESSION_PEERS_KEY) or [])]
    if fragment is not None:
        lines = [str(line) for line in (fragment.get("lines") or [])]
        for leg, args in ((_await_session_peer_neighbors, (lines[0] if lines else "", session_set)),
                          (_push_evpn_fragment, (lines,)),
                          (_read_back_evpn_fragment, (lines,))):
            _value, failure = _captured(leg, rt, lab, node, *args)
            if failure is not None:
                evpn["value"] = failure.splitlines()[0] if failure.strip() else "failed"
                return done(failure)
        evpn["value"] = "ok"

    # REQ-45F-25: the session step, evidence only. Its peers are the candidate's BGP_NEIGHBOR keys.
    table = doc.get("BGP_NEIGHBOR") if isinstance(doc.get("BGP_NEIGHBOR"), dict) else {}
    peers = sorted({_neighbor_address(k) for k in table}, key=_address_order)
    step: "dict[str, Any]" = {"name": "session_step", "bound_s": _ROUTING_DAEMON_WAIT_S, "peers": []}
    post.append(step)
    if peers:
        evpn_peers = [ip for ip in peers if ip in set(session_set)]
        deadline = time.time() + _ROUTING_DAEMON_WAIT_S
        while True:
            _rc, raw_summary = _sonic_read(rt, lab, node, _BGP_SUMMARY_ARGV)
            states = _peers_from_summary(raw_summary)
            caps: "dict[str, str]" = _evpn_session_reads(rt, lab, node, evpn_peers)[1] if evpn_peers else {}
            up = [states.get(ip) == "Established" and (ip not in evpn_peers or caps.get(ip) == _EVPN_NEGOTIATED)
                  for ip in peers]
            if all(up) or time.time() >= deadline:
                break
            time.sleep(_CONVERGENCE_POLL_INTERVAL_S)
        step["peers"] = [{"peer": ip, "established": states.get(ip) == "Established",
                          "evpn_negotiated": (caps.get(ip) == _EVPN_NEGOTIATED) if ip in evpn_peers else None}
                         for ip in peers]
    return done(None)


# -------------------------
# State capture (§4.5-f WI-3): three profiles and their argv rule
# -------------------------
# REQ-45F-35: the three profiles, with exactly these commands (lab probe record
# 01 §9). Every routing and BGP command carries timers or stock-peer state, so
# a capture is supporting evidence only and is never compared across runs
# (REQ-45F-38; handover D08).
SONIC_STATE_PROFILES: "dict[str, StateProfile]" = {
    "sonic-routing-basic": StateProfile(
        name="sonic-routing-basic",
        node_types=(SONIC_NODE_TYPE,),
        commands=(
            ("vtysh", "-c", "show ip route json"),
            ("vtysh", "-c", "show ipv6 route json"),
        ),
    ),
    "sonic-bgp-basic": StateProfile(
        name="sonic-bgp-basic",
        node_types=(SONIC_NODE_TYPE,),
        commands=(
            ("vtysh", "-c", "show bgp summary json"),
            ("vtysh", "-c", "show bgp ipv4 unicast json"),
        ),
    ),
    "sonic-interfaces-basic": StateProfile(
        name="sonic-interfaces-basic",
        node_types=(SONIC_NODE_TYPE,),
        commands=(
            ("show", "interfaces", "status"),
            ("show", "ip", "interfaces"),
        ),
    ),
}

# REQ-45F-37: the rule admits exactly the six argv forms above and refuses every
# other (B13), in the form of FRR's refusals: the rule, then the profile and the
# node, then the refused argv. The rule names the six forms it admits.
_SONIC_STATE_ARGV_FORMS: "tuple[tuple[str, ...], ...]" = tuple(
    argv for _profile in SONIC_STATE_PROFILES.values() for argv in _profile.commands)
_SONIC_STATE_ARGV_RULE = (
    "SONiC commands must be one of the six commands of the SONiC profiles ("
    + "; ".join(shlex.join(argv) for argv in _SONIC_STATE_ARGV_FORMS) + ")")


def _sonic_state_argv_allow(profile: str, node: str, argv: "list[str]") -> "tuple[bool, str]":
    """SONiC state-capture argv rule (REQ-45F-37).

    Returns the complete operator-facing refusal, which the single decision
    site in `cassian_state` renders byte for byte (`die(why, code=2)`); the
    global deny-token floor stays at that site.
    """
    if tuple(argv) in _SONIC_STATE_ARGV_FORMS:
        return (True, "")
    return (False, f"state-capture: {_SONIC_STATE_ARGV_RULE} (profile '{profile}' node '{node}'): {argv!r}")


SONIC_PROVIDER = NosProvider(
    node_type=SONIC_NODE_TYPE,
    default_image=SONIC_DEFAULT_IMAGE,
    runtime_requirement="vm",
    capabilities=_SONIC_CAPABILITIES,
    # -- lifecycle legs the ratified design assigns to SONiC (design :240) --
    gen_node_config=gen_node_config,
    provision=provision,
    # nos_ready lands here (§4.5-c, founder ruling 2026-08-20); design :228
    # and :240 assign it to SONiC, and RG-45C-P7 / NG-9 require it wired before
    # closure. convergence_wait remains a transient placeholder, replaced
    # before closure by the convergence leg. Provider-scoped, per the HALT-1
    # note above.
    nos_ready=nos_ready,
    convergence_wait=convergence_wait,
    # -- validation seam: SONiC collection lands at §4.5-d/-e --
    collect=collect,
    # -- change workflow: the candidate legs validate, compose and apply, wired (BL-P2-4.5b-2 shape) --
    candidate=CandidateSpec(
        subdir="sonic",
        extensions=(".json",),
        validate=candidate_validate,
        apply=candidate_apply,
        compose=candidate_compose,
        guest_path=_CANDIDATE_GUEST_PATH,
    ),
    # -- operational legs: §4.5-d REQ-45D-19 / REQ-45D-20 (S27-R9, S27-R10) --
    status_bgp_summary=_sonic_status_bgp_summary,
    status_routes=_sonic_status_routes,
    collect_targets=SONIC_COLLECT_TARGETS,
    # -- legs the ratified design does NOT assign to SONiC (NG-9) --
    doctor_checks=deferred_leg("doctor_checks", "unassigned"),
    exec_command_rule=_sonic_exec_command_rule,
    exec_allowed_forms=("show \u2026 or vtysh -c \"show \u2026\" (refused: show followed by any "
                        "leading part of \"techsupport\", from \"t\" to \"techsupport\", in any letter case)"),
    # -- state capture: three profiles and their argv rule (§4.5-f WI-3; REQ-45F-35, -37) --
    state_profiles=SONIC_STATE_PROFILES,
    state_argv_allow=_sonic_state_argv_allow,
)
