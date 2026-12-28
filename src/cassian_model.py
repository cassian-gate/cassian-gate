#!/usr/bin/env python3
from __future__ import annotations

from typing import Any

import hashlib
import json
from pathlib import Path
import re
import shlex

import ipaddress
import yaml

import cassian_common  # LD-45C-R17/-R21: model-homed errors are read back
                       # through cassian_common.LAST_ERROR_MSG by the
                       # §4.5-c preconfigured proof; §14.4 unrestricted.
from cassian_common import (
    DEFAULT_IMAGES,
    _normalize_prefix,
    assert_vm_runtime_supported,
    die,
    is_ip_literal,
    validate_ip_literal,
)

from cassian_artifacts import (
    node_cfg_dir,
    write_file,
    load_yaml,
)

from types import MappingProxyType

from cassian_nos_types import (
    CAP_IMPL,
    CandidateSpec,
    NosProvider,
    capability_for,
    deferred_leg,
    is_deferred,
    validate_provider,
)
from cassian_nos_frr import FRR_PROVIDER
from cassian_nos_sonic import SONIC_PROVIDER, SONIC_STOCK_PREFIXES

# -------------------------
# NOS provider registry (Phase 2 §4.5-b, REQ-45b-1; design §3.3)
# -------------------------
# Model-homed frozen mapping node.type -> NosProvider: the SINGLE source from
# which the candidate subdir mapping (REQ-45b-8), the known-type tuple
# (REQ-45b-9), and the frr default image (REQ-45b-11/-11-ext) derive.
# Dispatch is deny-by-default (B01): unknown types get the deterministic
# §13-grade UNSUP below -- no fallback chains, no environment probing, no
# partial support.

# LD-H1: nft-fw registry entry -- a minimal in-registry provider instance
# (no new src module; roster stays ruled-17 and nft-fw stays NOS-orthogonal
# per PBE-P2-1). Carries its candidate subdir ('nft' <-> node type 'nft-fw';
# vocabularies mapped, never unified, REQ-45b-8), its known-type membership,
# and LD-H2 placeholders for every content leg. default_image=None: nft-fw
# image defaults STAY at the existing model/common maps untouched -- only the
# frr entry is REGISTRY-DERIVED (LD-H1 / REQ-45b-11 / P5).


def _nft_fw_state_argv_allow(profile: str, node: str, argv: "list[str]") -> "tuple[bool, str]":
    """nft-fw state-capture argv allow-list (REQ-45D-7).

    Relocated verbatim in behaviour from
    `cassian_state._state_capture_validate_argv_or_die`'s inline
    `node_type == "nft-fw"` branch. Returns the complete operator-facing
    message on refusal (§13(a) text owned by the provider).
    """
    allowed = {
        ("nft", "list", "ruleset"),
        ("sysctl", "-n", "net.ipv4.ip_forward"),
        ("sysctl", "-n", "net.ipv4.conf.all.rp_filter"),
        ("sysctl", "-n", "net.ipv4.conf.default.rp_filter"),
    }
    tup = tuple(argv)
    if tup not in allowed:
        return (False,
                f"state-capture: nft-fw command not allowlisted "
                f"(profile '{profile}' node '{node}'): {argv!r}")
    # extra hard deny for mutation verbs if someone tries to sneak them in
    joined_l = " ".join(argv).lower()
    if "flush" in joined_l or "add" in joined_l or "delete" in joined_l or " -w " in joined_l or "sysctl -w" in joined_l:
        return (False,
                f"state-capture: mutation command denied "
                f"(profile '{profile}' node '{node}'): {argv!r}")
    return (True, "")

def _nft_fw_exec_command_rule(argv: "list[str]") -> "tuple[bool, str]":
    """nft-fw read-only exec allow-list (REQ-45D-6).

    Relocated verbatim in behaviour from `_exec_command_allowed`'s inline
    `derived_type == "nft-fw"` branch. Homed on this provider's own record
    (the provider is defined here), so the model holds no per-type rule.
    """
    if argv[0] != "nft" or len(argv) < 2 or argv[1] != "list":
        return (False, "nft-fw exec commands must be read-only 'nft list \u2026' (mutation subcommands denied)")
    return (True, "")

_NFT_FW_PROVIDER = NosProvider(
    node_type="nft-fw",
    default_image=None,
    runtime_requirement=None,
    capabilities={},  # deny-by-default: no content leg lands here (PBE-P2-1)
    gen_node_config=deferred_leg("gen_node_config", "nft-fw content handover (unassigned)"),
    provision=deferred_leg("provision", "nft-fw content handover (unassigned)"),
    nos_ready=deferred_leg("nos_ready", "nft-fw content handover (unassigned)"),
    convergence_wait=deferred_leg("convergence_wait", "nft-fw content handover (unassigned)"),
    collect=deferred_leg("collect", "nft-fw content handover (unassigned)"),
    candidate=CandidateSpec(
        subdir="nft",
        extensions=(".nft", ".ruleset"),
        validate=deferred_leg("candidate.validate", "nft-fw content handover (unassigned)"),
        apply=deferred_leg("candidate.apply", "nft-fw content handover (unassigned)"),
    ),
    status_bgp_summary=None,  # design §3.3: None => explicit UNSUP
    status_routes=None,
    collect_targets=(),
    doctor_checks=deferred_leg("doctor_checks", "nft-fw content handover (unassigned)"),
    exec_command_rule=_nft_fw_exec_command_rule,
    exec_allowed_forms="nft list \u2026",
    state_profiles={},
    state_argv_allow=_nft_fw_state_argv_allow,
)

NOS_PROVIDERS = MappingProxyType({
    "frr": FRR_PROVIDER,
    "nft-fw": _NFT_FW_PROVIDER,
    # §4.5-c REQ-45C-1: SONiC provider leaf. Registration is inert for
    # dispatch -- no decision site calls gen_node_config/provision yet
    # (LD-H2 point 2); it wires identity, default_image and capabilities.
    "sonic-vm": SONIC_PROVIDER,
})

# Import-time completeness + key coherence (B10): every registered provider
# passes the contract-completeness check; a registry key must equal its
# provider's node_type (dispatch-key coherence). Fails loud at import.
for _nos_key, _nos_p in NOS_PROVIDERS.items():
    if _nos_key != _nos_p.node_type:
        die(
            f"NOS_PROVIDERS registry key {_nos_key!r} != provider.node_type "
            f"{_nos_p.node_type!r} (dispatch-key coherence)"
        )
    validate_provider(_nos_p)
del _nos_key, _nos_p


# -------------------------
# Node -> runtime derivation (WI-D2; REQ-45b-12, PBE-1b-9, PBE-P2-6)
# -------------------------
# Model-homed single source for {node_name: resolved_runtime}. Previously
# defined in cassian_runtime_vm and independently re-derived inline by the
# model's exec-into gate; both now read this one helper. Per PBE-P2-6 the two
# checks still corroborate independently -- neither is dropped -- they just
# stop deriving the mapping twice. Relocated byte-identically from
# cassian_runtime_vm (def-site v34 L401).

def node_runtime_map(topo: dict[str, Any] | None) -> dict[str, str]:
    """
    Derive {node_name: resolved_runtime} from a resolved topology.

    Same shape as the model's exec-into gate derivation (cassian_model.py:2874-2878)
    and reads the same resolved field; no normalization helper is introduced and no
    model semantics are keyed on transport (PBE-1b-9 inert; DC v2.1 §10).
    """
    out: dict[str, str] = {}
    if not isinstance(topo, dict):
        return out
    for n in (topo.get("nodes") or []):
        if not isinstance(n, dict):
            continue
        name = str(n.get("name") or "").strip()
        if not name:
            continue
        out[name] = str(n.get("runtime") or "").strip().lower()
    return out


# -------------------------
# Registry-derived vocabularies (WI-D; REQ-45b-8/-9/-11, PBE-P2-6)
# -------------------------
# One source (NOS_PROVIDERS), several readers. Every derivation is sorted so
# ordering is deterministic (Doctrine §1.4).


def nos_known_types() -> tuple[str, ...]:
    """Registry-derived node types, sorted (REQ-45b-9)."""
    return tuple(sorted(NOS_PROVIDERS))


def nos_candidate_subdirs() -> dict[str, str]:
    """Explicit candidate-subdir <-> node-type mapping, registry-derived.

    Returns subdir -> node_type (REQ-45b-8). The mapping is carried, never
    inferred: `nft` maps to node type `nft-fw`; the vocabularies are mapped,
    never silently unified.
    """
    out: dict[str, str] = {}
    for _t in sorted(NOS_PROVIDERS):
        _c = NOS_PROVIDERS[_t].candidate
        if _c is not None:
            out[_c.subdir] = _t
    return out


def nos_default_image(ntype: str) -> "str | None":
    """Provider-declared default image for a node type (REQ-45b-11/-11-ext).

    None when the provider declares none -- non-frr image defaults stay in
    their existing maps untouched (LD-H1 / P5).
    """
    _p = NOS_PROVIDERS.get(ntype)
    return _p.default_image if _p is not None else None


def nos_provider_for(ntype: str, seam: str) -> NosProvider:
    """Deny-by-default provider dispatch (REQ-45b-1, B01).

    The single lookup every provider seam uses. Unknown type -> the exact
    §6.6 registry UNSUP (deterministic; supported set rendered sorted, D06),
    exit-2 band. No fallback chains; no environment probing.
    """
    p = NOS_PROVIDERS.get(ntype)
    if p is None:
        supported = ", ".join(sorted(NOS_PROVIDERS))
        die(
            f"ERROR: unsupported node type '{ntype}' at {seam}: no NOS "
            "provider is registered for it.\n"
            f"Supported: {supported}.\n"
            "Next:\n"
            "  Extension route: add src/cassian_nos_<token>.py and register "
            "it in NOS_PROVIDERS\n"
            "  (see the NOS expansion structure design).",
            code=2,
        )
    return p


# Admitted invariant types -- the validator's own closed vocabulary, named once
# (phase2 §4.5-d, founder ruling A-prime of 2026-09-28, SP #1). Content and order
# are the pre-hoist admission tuple's, unchanged; the admission check reads this
# constant, and the R-O1 gate derives its un-flipped list from it minus the
# provider's IMPL declarations (LD-45D-4). Coverage limit (PBE-P2-8): this is an
# enumerated domain maintained by hand, as the inline tuple was; a type admitted
# here but absent from a provider's capability table is reported as deferred,
# never as supported.
_INVARIANT_TYPES: tuple[str, ...] = (
    "bgp_session_up",
    "route_present",
    "route_absent",
    "bgp_med_equals",
    "bgp_localpref_equals",
    "bgp_community",
    "bgp_as_path",
    "route_advertised_to",
    "route_not_advertised_to",
    "evpn_mac_route_present",
    "evpn_mac_route_absent",
    "evpn_mac_route_valid",
    "evpn_vni_route_present",
    "evpn_bgp_session_up",
    "ospf_neighbor_up",
    "interface_state",
)


# -------------------------
# `wait_for_bgp` scenario-step admissibility (REQ-45C-10/-30; LD-45C-R11)
# -------------------------
# Registry-derived, deny-by-default. One source (NOS_PROVIDERS), one reader.
#
# LD-45C-R11 R3 -- `frr` is admissible although FRR's provider binds
# `convergence_wait` to a deliberate placeholder (`cassian_nos_frr.py:1703`):
# the engine serves FRR through the inline wait and keeps that leg deferred
# by design (NG-9 note, `cassian_engine.py:10349-10357`). The placeholder is
# a statement about the LEG, not about the capability.
#
# REMOVAL CONDITION (LD-45C-R11 R3): when §4.5-d/-f wires FRR's
# `convergence_wait`, delete `_INLINE_BGP_WAIT` and its use below -- the
# placeholder test then admits `frr` unaided. Nothing enforces that
# deletion automatically (LD-45C-R11 §9).
#
# PBE-P2-6 exposure -- a second site holding "frr"; the engine holds the
# first at `cassian_engine.py:10360` -- recorded at LD-45C-R11 R6(a).
_INLINE_BGP_WAIT = ("frr",)


def nos_wait_for_bgp_rejection(ntype: str) -> "str | None":
    """Reason a `wait_for_bgp` scenario step may not name `ntype`, or None.

    Deny-by-default (LD-45C-R11 R2): a type absent from `NOS_PROVIDERS` --
    which includes the empty string the caller passes for a missing
    type/kind -- is inadmissible.

    Returns the DC v2.1 §13 reason clause ONLY; the caller supplies its own
    context prefix so the caller's `die` stays the single rejection point
    (LD-45C-R11 R5). The admissible set is enumerated per §13(c)(i) and
    sorted for determinism (Doctrine §1.4).
    """
    admissible = tuple(sorted(
        _t for _t, _p in NOS_PROVIDERS.items()
        if _t in _INLINE_BGP_WAIT or not is_deferred(_p.convergence_wait)
    ))
    if ntype in admissible:
        return None
    return (
        f"is type/kind {ntype!r}, which has no BGP convergence support. "
        f"Supported: {', '.join(admissible)}."
    )


def nos_vm_node_refusal(node: "dict[str, Any] | None", token: str) -> "str | None":
    """Reason a vm-runtime node refuses `token`, or None (§4.5-g WI-14; REQ-45G-51 to -54; BR-23).

    The answer is the node's provider's own declaration, read through
    `capability_for`: None when it declares the token implemented, else its
    message -- a generated one for a token it does not declare (deny-by-default).
    A node whose resolved runtime is not `vm` is not asked: container providers do
    not declare these tokens, so the same read would refuse them.

    Returns the reason ONLY; the caller supplies its own context, as for
    `nos_wait_for_bgp_rejection`.
    """
    if not isinstance(node, dict) or str(node.get("runtime") or "").strip().lower() != "vm":
        return None
    ntype = str(node.get("type") or "").strip().lower()
    provider = NOS_PROVIDERS.get(ntype)
    if provider is None:
        return f"no NOS provider is registered for node type {ntype!r}"
    declared = capability_for(provider, token)
    if declared.state == CAP_IMPL:
        return None
    return declared.message or f"node type {ntype!r} does not implement {token}"


# -------------------------
# Input adapters (read-only, advisory-only)
# -------------------------

def adapt_terraform_plan_json(plan_path: Path) -> dict[str, Any]:
    """
    Read-only adapter: Terraform plan JSON (terraform show -json).
    Contract:
      - advisory-only (no authority transfer)
      - offline-only (no subprocess, no network)
      - deterministic ordering and IDs
      - no timestamps in output
    """
    out: dict[str, Any] = {
        "schema_version": "adapters.v1",
        "authority": "advisory",
        "source_type": "terraform_plan_json",
        "source_path": str(plan_path),
        "summary": {
            "items_total": 0,
            "items_changed": 0,
            "items_added": 0,
            "items_removed": 0,
        },
        "items": [],
        "parse_warnings": [],
        "parse_errors": [],
    }

    try:
        raw = plan_path.read_text(encoding="utf-8", errors="strict")
    except Exception as e:
        out["parse_errors"].append(f"read_error: {e}")
        return out

    try:
        doc = json.loads(raw)
    except Exception as e:
        out["parse_errors"].append(f"json_error: {e}")
        return out

    rc = doc.get("resource_changes")
    if rc is None:
        out["parse_warnings"].append("missing: resource_changes (no resources discovered)")
        rc = []
    if not isinstance(rc, list):
        out["parse_errors"].append("invalid: resource_changes must be a list")
        rc = []

    items: list[dict[str, Any]] = []

    for idx, r in enumerate(rc, start=1):
        if not isinstance(r, dict):
            out["parse_warnings"].append(f"resource_changes[{idx}]: not a dict (skipped)")
            continue

        addr = r.get("address")
        if not isinstance(addr, str) or not addr.strip():
            out["parse_warnings"].append(f"resource_changes[{idx}]: missing/invalid address (skipped)")
            continue
        addr = addr.strip()

        # action
        action = "unknown"
        change = r.get("change")
        actions = None
        if isinstance(change, dict):
            actions = change.get("actions")
        if isinstance(actions, list) and actions and all(isinstance(a, str) for a in actions):
            # Terraform commonly uses ["create"], ["update"], ["delete"], or ["delete","create"] (replace).
            # Deterministic mapping: if single action, use it; else unknown (do not infer).
            if len(actions) == 1:
                a0 = actions[0].strip().lower()
                if a0 in ("create", "update", "delete"):
                    action = a0
                else:
                    action = "unknown"
            else:
                action = "unknown"
                out["parse_warnings"].append(f"{addr}: actions={actions} treated as unknown (no inference)")
        else:
            out["parse_warnings"].append(f"{addr}: missing/invalid change.actions (unknown)")

        details: dict[str, Any] = {}
        rtype = r.get("type")
        if isinstance(rtype, str) and rtype.strip():
            details["resource_type"] = rtype.strip()
        mpath = r.get("module_address")
        if isinstance(mpath, str) and mpath.strip():
            details["module_path"] = mpath.strip()

        item = {
            "id": f"terraform:resource:{addr}:{action}",
            "kind": "resource",
            "action": action,
            "address": addr,
            "provider": "terraform",
            "details": details,
        }
        items.append(item)

    # Stable ordering: kind, address, action
    items.sort(key=lambda it: (str(it.get("kind")), str(it.get("address")), str(it.get("action"))))

    # Summary counts
    added = sum(1 for it in items if it.get("action") == "create")
    removed = sum(1 for it in items if it.get("action") == "delete")
    changed = sum(1 for it in items if it.get("action") in ("create", "update", "delete"))

    out["items"] = items
    out["summary"]["items_total"] = len(items)
    out["summary"]["items_changed"] = changed
    out["summary"]["items_added"] = added
    out["summary"]["items_removed"] = removed

    # Deterministic ordering for warnings/errors
    out["parse_warnings"] = sorted([str(x) for x in out.get("parse_warnings", [])])
    out["parse_errors"] = sorted([str(x) for x in out.get("parse_errors", [])])

    return out

def adapt_ansible_rendered_dir(root_dir: Path) -> dict[str, Any]:
    """
    Read-only adapter: rendered Ansible output directory -> normalized advisory JSON.
    Contract:
      - advisory-only (no authority transfer)
      - offline-only (no subprocess, no network)
      - deterministic ordering and IDs
      - no timestamps in output
      - explicit allowlist (no heuristics)
    """
    out: dict[str, Any] = {
        "schema_version": "adapters.v1",
        "authority": "advisory",
        "source_type": "ansible_rendered_dir",
        "source_path": str(root_dir),
        "summary": {
            "items_total": 0,
            "items_changed": 0,
            "items_added": 0,
            "items_removed": 0,
        },
        "items": [],
        "parse_warnings": [],
        "parse_errors": [],
    }

    # Explicit allowlist (deterministic; no heuristics)
    allow_ext = {
        ".conf", ".cfg", ".ini",
        ".yaml", ".yml", ".json",
        ".txt", ".j2",
    }

    items: list[dict[str, Any]] = []

    try:
        all_files = [p for p in root_dir.rglob("*") if p.is_file()]
    except Exception as e:
        out["parse_errors"].append(f"walk_error: {e}")
        all_files = []

    # Deterministic traversal order: stable relative POSIX path
    def relposix(p: Path) -> str:
        try:
            return p.relative_to(root_dir).as_posix()
        except Exception:
            return p.as_posix()

    all_files.sort(key=lambda p: relposix(p))

    matched = 0
    for p in all_files:
        rel = relposix(p)
        ext = p.suffix.lower()

        if ext not in allow_ext:
            continue

        matched += 1

        # role inference (deterministic, layout-based only)
        role: str | None = None
        parts = [x for x in rel.split("/") if x]
        if "roles" in parts:
            i = parts.index("roles")
            if i + 1 < len(parts):
                maybe = parts[i + 1].strip()
                if maybe:
                    role = maybe

        file_hash = ""
        try:
            file_hash = hashlib.sha256(p.read_bytes()).hexdigest()
        except Exception as e:
            out["parse_errors"].append(f"{rel}: read_error: {e}")
            file_hash = ""

        details: dict[str, Any] = {}
        if role:
            details["role"] = role
        if file_hash:
            details["file_hash"] = file_hash

        item = {
            "id": f"ansible:file:{rel}:unknown",
            "kind": "file",
            "action": "unknown",
            "address": rel,
            "provider": "ansible",
            "details": details,
        }
        items.append(item)

    if matched == 0:
        out["parse_warnings"].append("no matching files found (allowlist filtered everything)")

    # Stable ordering: kind, address, action
    items.sort(key=lambda it: (str(it.get("kind")), str(it.get("address")), str(it.get("action"))))

    out["items"] = items
    out["summary"]["items_total"] = len(items)

    # Deterministic ordering for warnings/errors
    out["parse_warnings"] = sorted([str(x) for x in out.get("parse_warnings", [])])
    out["parse_errors"] = sorted([str(x) for x in out.get("parse_errors", [])])

    return out

# -------------------------
# YAML + validation
# -------------------------
def validate_contrib_path(path: Path) -> None:
    """
    Deterministic structural-only contrib validation.

    Supported roots:
      - contrib/topologies/...
      - contrib/packs/...
      - contrib/state-profiles/...

    Rules are structural only:
      - required files / required top-level keys
      - forbidden/unexpected structure
      - valid YAML shape where applicable

    No runtime/lifecycle/artifact coupling.
    """
    p = Path(path)
    if not p.exists():
        die(f"contrib path not found: {p}", code=2)

    parts = list(p.parts)
    try:
        contrib_i = parts.index("contrib")
    except ValueError:
        die(f"unsupported contrib path (must be under contrib/): {p}", code=2)

    rel_parts = parts[contrib_i:]
    if len(rel_parts) < 2:
        supported_roots = []
        for child in sorted(p.iterdir(), key=lambda x: x.name):
            if child.is_dir() and child.name in ("topologies", "packs", "state-profiles"):
                supported_roots.append(child)

        if not supported_roots:
            die(f"unsupported contrib path (must target a supported contrib type): {p}", code=2)

        for child in supported_roots:
            if child.name == "topologies":
                _validate_contrib_topologies_path(child)
                continue
            if child.name == "packs":
                _validate_contrib_pack_path(child)
                continue
            if child.name == "state-profiles":
                _validate_contrib_state_profile_path(child)
        return

    kind = rel_parts[1]

    if kind == "topologies":
        _validate_contrib_topologies_path(p)
        return
    if kind == "packs":
        _validate_contrib_pack_path(p)
        return
    if kind == "state-profiles":
        _validate_contrib_state_profile_path(p)
        return

    die(f"unsupported contrib path type under contrib/: {kind}", code=2)


def _validate_contrib_topologies_path(path: Path) -> None:
    """
    Structural-only validation for contrib/topologies paths.

    Supported shapes:
      - contrib/topologies/                    -> validate supported children
      - contrib/topologies/<recipe>/          -> recipe directory
      - contrib/topologies/recipes/           -> validate recipe children
      - contrib/topologies/recipes/<recipe>/  -> recipe directory
    """
    p = Path(path)

    if p.is_file():
        die(f"topology contrib path must be a directory, not a file: {p}", code=2)

    rel = p.as_posix()
    if rel.endswith("/contrib/topologies") or rel == "contrib/topologies":
        allowed_child_dirs = {"recipes"}
        allowed_root_files = {"README.md"}

        recipe_dirs: list[Path] = []
        for child in sorted(p.iterdir(), key=lambda x: x.name):
            name = child.name
            if child.is_file():
                if name not in allowed_root_files:
                    die(f"unexpected file {name}", code=2)
                continue
            if not child.is_dir():
                die(f"unexpected path {name}", code=2)
            if name in allowed_child_dirs:
                _validate_contrib_topologies_path(child)
                continue
            recipe_dirs.append(child)

        for recipe_dir in sorted(recipe_dirs, key=lambda x: x.as_posix()):
            _validate_contrib_topologies_path(recipe_dir)
        return

    if rel.endswith("/contrib/topologies/recipes") or rel == "contrib/topologies/recipes":
        allowed_root_files = {"README.md"}
        recipe_dirs: list[Path] = []
        for child in sorted(p.iterdir(), key=lambda x: x.name):
            name = child.name
            if child.is_file():
                if name not in allowed_root_files:
                    die(f"unexpected file {name}", code=2)
                continue
            if not child.is_dir():
                die(f"unexpected path {name}", code=2)
            recipe_dirs.append(child)

        for recipe_dir in sorted(recipe_dirs, key=lambda x: x.as_posix()):
            _validate_contrib_topologies_path(recipe_dir)
        return

    required = [
        p / "README.md",
        p / "passing" / "topology.yaml",
        p / "failing" / "topology.yaml",
    ]
    for req in required:
        if not req.exists() or not req.is_file():
            rel_req = req.relative_to(p)
            die(f"missing required file {rel_req.as_posix()}", code=2)

    allowed_files = {
        "README.md",
        "passing/topology.yaml",
        "failing/topology.yaml",
    }

    for item in sorted(p.rglob("*"), key=lambda x: x.as_posix()):
        rel_item = item.relative_to(p).as_posix()
        if item.is_dir():
            if rel_item not in ("passing", "failing"):
                die(f"unexpected directory {rel_item}", code=2)
            continue
        if rel_item not in allowed_files:
            die(f"unexpected file {rel_item}", code=2)

    for topo_file in [p / "passing" / "topology.yaml", p / "failing" / "topology.yaml"]:
        topo = load_yaml(topo_file)
        if not isinstance(topo, dict):
            die(f"invalid topology YAML structure in {topo_file}", code=2)


def _validate_contrib_pack_path(path: Path) -> None:
    """
    Structural-only pack validation:
      - path may be a YAML file or directory containing YAML files
      - each YAML document must be a mapping
      - required top-level keys are limited to the minimal supported pack shape
    """
    p = Path(path)

    if p.is_dir():
        readme = p / "README.md"
        if readme.exists():
            if not readme.is_file():
                die(f"unexpected path {readme.relative_to(p).as_posix()}", code=2)
        yaml_files: list[Path] = []
        for item in sorted(p.rglob("*"), key=lambda x: x.as_posix()):
            if item.is_dir():
                continue
            if item.name == "README.md" and item.parent == p:
                continue
            if item.suffix.lower() not in (".yaml", ".yml"):
                die(f"unexpected file {item.relative_to(p).as_posix()}", code=2)
            yaml_files.append(item)
    else:
        if p.suffix.lower() not in (".yaml", ".yml"):
            die(f"unsupported pack file type: {p.name}", code=2)
        yaml_files = [p]

    if not yaml_files:
        die(f"no pack YAML files found under {p}", code=2)

    for yf in yaml_files:
        doc = load_yaml(yf)
        if not isinstance(doc, dict):
            die(f"pack YAML must be a mapping: {yf}", code=2)
        for key in ("name", "tests"):
            if key not in doc:
                die(f"pack missing required top-level key '{key}': {yf}", code=2)


def _validate_contrib_state_profile_path(path: Path) -> None:
    """
    Structural-only state-profile validation:
      - path may be a YAML file or directory containing YAML files
      - each YAML document must be a mapping
      - required top-level key: commands
      - commands must be a non-empty list
    """
    p = Path(path)

    if p.is_dir():
        readme = p / "README.md"
        if readme.exists():
            if not readme.is_file():
                die(f"unexpected path {readme.relative_to(p).as_posix()}", code=2)
        yaml_files: list[Path] = []
        for item in sorted(p.rglob("*"), key=lambda x: x.as_posix()):
            if item.is_dir():
                continue
            if item.name == "README.md" and item.parent == p:
                continue
            if item.suffix.lower() not in (".yaml", ".yml"):
                die(f"unexpected file {item.relative_to(p).as_posix()}", code=2)
            yaml_files.append(item)
    else:
        if p.suffix.lower() not in (".yaml", ".yml"):
            die(f"unsupported state-profile file type: {p.name}", code=2)
        yaml_files = [p]

    if not yaml_files:
        die(f"no state-profile YAML files found under {p}", code=2)

    for yf in yaml_files:
        doc = load_yaml(yf)
        if not isinstance(doc, dict):
            die(f"state-profile YAML must be a mapping: {yf}", code=2)
        if "commands" not in doc:
            die(f"state-profile missing required top-level key 'commands': {yf}", code=2)
        commands = doc.get("commands")
        if not isinstance(commands, list) or not commands:
            die(f"state-profile 'commands' must be a non-empty list: {yf}", code=2)


def _is_direct_link(topo: dict, a: str, b: str) -> bool:
    for link in topo.get("links", []) or []:
        eps = link.get("endpoints") or []
        if not isinstance(eps, list) or len(eps) != 2:
            continue
        try:
            n1 = str(eps[0]).split(":", 1)[0]
            n2 = str(eps[1]).split(":", 1)[0]
        except Exception:
            continue
        if (n1 == a and n2 == b) or (n1 == b and n2 == a):
            return True
    return False

def _has_candidate_context(topo: dict) -> bool:
    cc = topo.get("candidate_changes")
    return isinstance(cc, list) and len(cc) > 0

def _is_multihop_ping_test(topo: dict, test: dict) -> bool:
    # v1 scope: only ping kind
    if test.get("kind") != "ping":
        return False
    src = test.get("src")
    dst = test.get("dst")
    if not (isinstance(src, str) and isinstance(dst, str) and src and dst):
        return False
    # If directly linked, it is not multi-hop.
    return not _is_direct_link(topo, src, dst)

def _validate_fabric_evpn_presence_only(topo: dict) -> dict[str, Any] | None:
    """
    v2 EVPN topology/config generation support:
      - Only allowed declaration location: fabric.evpn
      - Allowed keys under fabric.evpn: enabled, mode, asn
      - Supported mode: vlan-aware
      - Validates deterministic leaf/spine RR shape, VLAN↔VNI mapping, and
        explicit host attachment semantics required for MAC learning proof.
    Returns:
      - normalized evpn dict if present and enabled
      - None if not present or explicitly disabled
    """

    def _scan_for_evpn_keys(obj: Any, path: str) -> list[str]:
        hits: list[str] = []
        allowed_node_keys = {"evpn_rr"}
        if isinstance(obj, dict):
            for k, v in obj.items():
                k_str = str(k)
                p = f"{path}.{k_str}" if path else k_str
                if "evpn" in k_str.lower():
                    if not (
                        p == "fabric.evpn"
                        or p.startswith("fabric.evpn.")
                        or k_str in allowed_node_keys
                    ):
                        hits.append(p)
                hits.extend(_scan_for_evpn_keys(v, p))
        elif isinstance(obj, list):
            for i, it in enumerate(obj, start=0):
                hits.extend(_scan_for_evpn_keys(it, f"{path}[{i}]"))
        return hits

    def _parse_vlan_id(raw: Any, field: str) -> int:
        try:
            vlan_id = int(str(raw).strip())
        except Exception:
            die(f"Topology invalid: {field} must be an integer VLAN id")
        if vlan_id < 1 or vlan_id > 4094:
            die(f"Topology invalid: {field} must be in range 1..4094")
        return vlan_id

    def _parse_vni(raw: Any, field: str) -> int:
        try:
            vni = int(raw)
        except Exception:
            die(f"Topology invalid: {field} must be an integer VNI")
        if vni < 1 or vni > 16777215:
            die(f"Topology invalid: {field} must be in range 1..16777215")
        return vni

    def _valid_mac(raw: Any) -> bool:
        if not isinstance(raw, str):
            return False
        parts = raw.split(":")
        if len(parts) != 6:
            return False
        for part in parts:
            if len(part) != 2:
                return False
            try:
                int(part, 16)
            except Exception:
                return False
        return True

    def _link_interfaces(links: list[Any], left: str, right: str) -> list[tuple[str, str]]:
        pairs: list[tuple[str, str]] = []
        for link in links:
            if not isinstance(link, dict):
                continue
            eps = link.get("endpoints") or []
            if not isinstance(eps, list) or len(eps) != 2:
                continue
            try:
                n1, if1 = str(eps[0]).split(":", 1)
                n2, if2 = str(eps[1]).split(":", 1)
            except ValueError:
                continue
            if n1 == left and n2 == right:
                pairs.append((if1, if2))
            elif n1 == right and n2 == left:
                pairs.append((if2, if1))
        return pairs

    hits = _scan_for_evpn_keys(topo, "")
    if hits:
        hits_sorted = sorted(set(hits))
        die(
            "Topology invalid: EVPN must be declared only at 'fabric.evpn'. "
            f"Found evpn-shaped keys at: {', '.join(hits_sorted)}"
        )

    fabric = topo.get("fabric")
    if fabric is None:
        return None
    if not isinstance(fabric, dict):
        die("Topology invalid: 'fabric' must be a dict when provided")

    evpn = fabric.get("evpn")
    if evpn is None:
        return None
    if not isinstance(evpn, dict):
        die("Topology invalid: 'fabric.evpn' must be a dict when provided")

    allowed = {"enabled", "mode", "asn", "rr_nodes", "leaf_nodes", "vlans", "host_attachments"}
    unknown = sorted([k for k in evpn.keys() if str(k) not in allowed])
    if unknown:
        die(
            "Topology invalid: fabric.evpn contains unsupported key(s): "
            + ", ".join(unknown)
            + ". Supported keys are {enabled, mode, asn, rr_nodes, leaf_nodes, vlans, host_attachments}."
        )

    enabled = evpn.get("enabled", True)
    if not isinstance(enabled, bool):
        die("Topology invalid: fabric.evpn.enabled must be boolean if provided")
    if not enabled:
        return None

    mode = evpn.get("mode")
    if not isinstance(mode, str) or mode.strip() != "vlan-aware":
        die("Topology invalid: fabric.evpn.mode must be 'vlan-aware'")

    asn = evpn.get("asn")
    if not isinstance(asn, int) or asn < 1 or asn > 4294967295:
        die("Topology invalid: fabric.evpn.asn must be an integer in range 1..4294967295")

    vlans = topo.get("vlans")
    if not isinstance(vlans, dict) or not vlans:
        die("Topology invalid: EVPN requires a non-empty top-level 'vlans' mapping")

    vlan_to_vni: dict[int, int] = {}
    seen_vnis: dict[int, int] = {}
    for raw_vlan, raw_cfg in vlans.items():
        vlan_id = _parse_vlan_id(raw_vlan, f"vlans.{raw_vlan}")
        if not isinstance(raw_cfg, dict):
            die(f"Topology invalid: vlans.{vlan_id} must be a mapping")
        unknown_vlan_keys = sorted([k for k in raw_cfg.keys() if str(k) not in {"vni"}])
        if unknown_vlan_keys:
            die(
                f"Topology invalid: vlans.{vlan_id} contains unsupported key(s): "
                + ", ".join(unknown_vlan_keys)
            )
        if "vni" not in raw_cfg:
            die(f"Topology invalid: vlans.{vlan_id}.vni is required")
        vni = _parse_vni(raw_cfg.get("vni"), f"vlans.{vlan_id}.vni")
        if vni in seen_vnis:
            die(
                "Topology invalid: duplicate VNI mapping is not allowed: "
                f"VNI {vni} used by VLAN {seen_vnis[vni]} and VLAN {vlan_id}"
            )
        vlan_to_vni[vlan_id] = vni
        seen_vnis[vni] = vlan_id

    nodes = topo.get("nodes")
    if not isinstance(nodes, list) or not nodes:
        die("Topology invalid: EVPN requires a non-empty 'nodes' list")

    links = topo.get("links")
    if not isinstance(links, list):
        die("Topology invalid: EVPN requires 'links' to be a list")

    nodes_by_name: dict[str, dict[str, Any]] = {}
    rr_names: list[str] = []
    leaf_names: list[str] = []

    for idx, node in enumerate(nodes, start=0):
        if not isinstance(node, dict):
            die(f"Topology invalid: nodes[{idx}] must be a mapping")
        name = node.get("name")
        ntype = node.get("type")
        if not isinstance(name, str) or not name.strip():
            die(f"Topology invalid: nodes[{idx}].name is required for EVPN")
        if not isinstance(ntype, str) or not ntype.strip():
            die(f"Topology invalid: nodes[{idx}].type is required for EVPN")
        nodes_by_name[name] = node

        role = node.get("role")
        evpn_rr = node.get("evpn_rr", False)
        if evpn_rr not in (True, False):
            die(f"Topology invalid: node '{name}': evpn_rr must be boolean if provided")

        if role is None:
            if evpn_rr:
                die(f"Topology invalid: node '{name}': evpn_rr requires role: spine")
            continue

        if not isinstance(role, str) or role not in {"spine", "leaf"}:
            die(f"Topology invalid: node '{name}': role must be 'spine' or 'leaf'")
        # §4.5-e addendum 01, rule B15 (REQ-45E-49 to -52, -54): FRR spines and leaves, and SONiC leaves.
        if ntype == "sonic-vm":
            if role == "spine":
                die(f"Topology invalid: node '{name}': a sonic-vm node cannot be an EVPN spine; use role: leaf, or type: frr for the route reflector")
            if str(node.get("sonic_mode") or "generated").strip().lower() == "preconfigured":
                die(f"Topology invalid: node '{name}': a sonic-vm node with sonic_mode: preconfigured cannot be an EVPN participant; use sonic_mode: generated")
        elif ntype != "frr":
            die(f"Topology invalid: node '{name}': EVPN participant nodes must use type: frr, or type: sonic-vm with role: leaf")

        router_id = node.get("router_id")
        if not isinstance(router_id, str) or not router_id.strip():
            die(f"Topology invalid: node '{name}': router_id is required for EVPN participants")
        try:
            ipaddress.ip_address(router_id.strip())
        except Exception:
            die(f"Topology invalid: node '{name}': router_id must be a valid IP literal")

        if role == "spine":
            if not evpn_rr:
                die(f"Topology invalid: node '{name}': spine nodes must set evpn_rr: true")
            rr_names.append(name)
        else:
            if evpn_rr:
                die(f"Topology invalid: node '{name}': evpn_rr is only allowed on spine nodes")
            leaf_names.append(name)

    rr_names = sorted(rr_names)
    leaf_names = sorted(leaf_names)

    if not rr_names:
        die("Topology invalid: EVPN requires at least one spine node with evpn_rr: true")
    if not leaf_names:
        die("Topology invalid: EVPN requires at least one leaf node")

    for leaf in leaf_names:
        linked_rrs = [rr for rr in rr_names if _link_interfaces(links, leaf, rr)]
        if not linked_rrs:
            die(
                f"Topology invalid: EVPN leaf '{leaf}' must have an explicit direct link to at least one EVPN RR spine"
            )

    host_attachments: list[dict[str, Any]] = []
    for name, node in sorted(nodes_by_name.items()):
        if node.get("type") != "host":
            continue

        attach = node.get("attach")
        if not isinstance(attach, str) or not attach.strip():
            die(f"Topology invalid: host '{name}': attach is required for EVPN MAC-route proof")
        attach = attach.strip()
        if attach not in leaf_names:
            die(f"Topology invalid: host '{name}': attach must reference an EVPN leaf")
        # §4.5-e addendum 01, rule B15 (REQ-45E-53, -54): no declared host on a SONiC leaf (SA2-LD-1).
        if nodes_by_name[attach].get("type") == "sonic-vm":
            die(f"Topology invalid: host '{name}': attach names a sonic-vm EVPN leaf; attach hosts to frr leaves (a SONiC leaf takes part in the EVPN control plane and carries no declared host)")

        vlan_id = _parse_vlan_id(node.get("vlan"), f"host '{name}' vlan")
        if vlan_id not in vlan_to_vni:
            die(f"Topology invalid: host '{name}': vlan {vlan_id} has no declared VLAN↔VNI mapping")

        mac = node.get("mac")
        if not _valid_mac(mac):
            die(f"Topology invalid: host '{name}': mac must be an explicit 6-octet MAC address")

        host_ip = node.get("ip")
        if not isinstance(host_ip, str) or not host_ip.strip():
            die(f"Topology invalid: host '{name}': ip is required for deterministic host presence")
        try:
            ipaddress.ip_interface(host_ip.strip())
        except Exception:
            die(f"Topology invalid: host '{name}': ip must be a valid interface literal")

        host_links = _link_interfaces(links, name, attach)
        if len(host_links) != 1:
            die(
                f"Topology invalid: host '{name}' must have exactly one explicit link to attached leaf '{attach}'"
            )

        host_attachments.append(
            {
                "host": name,
                "attach": attach,
                "vlan": vlan_id,
                "mac": str(mac).lower(),
                "ip": host_ip.strip(),
                "leaf_iface": host_links[0][1],
                "host_iface": host_links[0][0],
            }
        )

    if not host_attachments:
        die("Topology invalid: EVPN MAC-route proof requires at least one explicitly attached host")

    host_attachments.sort(key=lambda item: (item["attach"], item["leaf_iface"], item["host"]))

    return {
        "enabled": True,
        "mode": "vlan-aware",
        "asn": asn,
        "rr_nodes": rr_names,
        "leaf_nodes": leaf_names,
        "vlans": {str(k): {"vni": vlan_to_vni[k]} for k in sorted(vlan_to_vni)},
        "host_attachments": host_attachments,
    }

# The invariant types that take a `prefix`. With the test kind `route_prefix` they are the nine checks of REQ-PMR-1.
# tests/prefix_canonical_rejection_proof.py holds this set equal to the catalogue's `cidr` parameters.
_PREFIX_INVARIANT_TYPES = frozenset({
    "bgp_as_path", "bgp_community", "bgp_localpref_equals", "bgp_med_equals",
    "route_absent", "route_advertised_to", "route_not_advertised_to", "route_present",
})


def _prefix_check_type(test: dict) -> "str | None":
    """The check's name if `test` is one of the nine that take a `prefix`, else None. Read as resolve_topology reads it."""
    kind = str(test.get("kind") or "").strip().lower()
    typ = str(test.get("type") or "").strip().lower()
    if kind == "invariant":
        return typ if typ in _PREFIX_INVARIANT_TYPES else None
    return "route_prefix" if (kind or typ) == "route_prefix" else None


def refuse_noncanonical_prefix(value: Any, place: str, ipv4_only: "str | None" = None) -> None:
    """Refuse, exit 2, a prefix whose text is not the canonical form of its network (REQ-PMR-1 to -5; B01 to B04).

    The one definition of the rule (PBE-1b-9): `T` is canonical when it equals the text `ip_network(T)` prints, mask
    written. Strict parsing alone is not the rule: it takes an address without a mask for a /32.

    `place` is the key path, as the operator finds it in the file. `ipv4_only` is the reason a place takes IPv4 only:
    an IPv6 value is then refused with it, or left to the caller's own text where the reason is empty. A value that is
    no prefix at all is left to the caller's own text too (U-4, U-19).
    """
    if not isinstance(value, str):
        return
    text = value.strip()
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return
    if net.version == 6 and ipv4_only is not None:
        if ipv4_only:
            die(
                f"{place}: '{value}' is an IPv6 prefix. Why: {ipv4_only}. "
                "Valid: an IPv4 prefix with its mask, for example '192.0.2.0/24'.",
                code=2,
            )
        return
    if value == str(net):
        return
    addr = ipaddress.ip_address(text.split("/", 1)[0])
    one = f"{addr}/{net.max_prefixlen}"
    if "/" not in text:
        wider = ipaddress.ip_network((addr, 24 if net.version == 4 else 64), strict=False)
        die(
            f"{place}: '{value}' has no mask. Why: without a mask it would be read as one address, not as a network. "
            f"Valid: '{one}' for that one address, or the network with its mask, for example '{wider}'.",
            code=2,
        )
    if addr != net.network_address:
        die(
            f"{place}: '{value}' has host bits set. Why: it names an address inside a network, so either could be "
            f"meant. Valid: '{net}' for the network, or '{one}' for that one address.",
            code=2,
        )
    die(
        f"{place}: '{value}' is not in canonical form. Why: a prefix has one valid spelling, so that what the file "
        f"says is what is checked. Valid: '{net}'.",
        code=2,
    )


def _refuse_non_ipv4_router_id(node: dict, i: int, name: str) -> None:
    """`router_id` is optional metadata; if present, it must be an IPv4 literal. One text for `frr` and `sonic-vm` nodes."""
    if node.get("router_id") is None:
        return
    rid = str(node.get("router_id") or "").strip()
    try:
        ip = ipaddress.ip_address(rid)
        if ip.version != 4:
            raise ValueError("router_id must be IPv4")
    except Exception:
        die(
            f"Topology invalid: nodes[{i}] '{name}': field 'router_id' must be an IPv4 literal if provided "
            f"(e.g. 1.1.1.1)."
        )


def ensure_valid_topology(topo: dict) -> None:
    if not isinstance(topo, dict):
        die("Topology YAML must be a mapping.", code=2)
    for k in ("name", "nodes", "links"):
        if k not in topo:
            die(f"Missing required key: '{k}'", code=2)

    allowed_top_level_keys = {
        "name",
        "nodes",
        "links",
        "tests",
        "scenarios",
        "packs",
        "fabric",
        "candidate_changes",
        "vlans",
        "intent",
    }
    unknown_top_level_keys = sorted(k for k in topo.keys() if k not in allowed_top_level_keys)
    if unknown_top_level_keys:
        die(
            "Topology invalid: unknown top-level key(s): "
            + ", ".join(repr(k) for k in unknown_top_level_keys),
            code=2,
        )

    packs = topo.get("packs", [])
    if packs is None:
        packs = []
    if not isinstance(packs, list):
        die("packs: must be a list", code=2)
    for i, pack_name in enumerate(packs, start=1):
        if not isinstance(pack_name, str) or not pack_name.strip():
            die(f"packs[{i}]: must be a non-empty string", code=2)

    # v1.5 EVPN Awareness (presence-only): validate canonical fabric.evpn shape (fail-fast).
    # This MUST NOT change execution semantics; it only validates declared intent.
    _validate_fabric_evpn_presence_only(topo)

    # §4.13 REQ-413-4-VAL: validate operator-declared intent input under §13(a).
    # Intent is a single declarative string (echoed verbatim into the evidence
    # bundle); a malformed (non-string) intent is hard-failed, never silently accepted.
    _intent = topo.get("intent")
    if _intent is not None and not isinstance(_intent, str):
        if isinstance(_intent, dict) and _intent:
            _bad = sorted(repr(k) for k in _intent.keys())[0]
            die(
                f"Invalid 'intent' declaration: unknown key {_bad} "
                "(allowed: a single declarative string). "
                "Remove or correct the field and re-run.",
                code=2,
            )
        die(
            "Topology invalid: 'intent' must be a single declarative string "
            "(the operator's stated purpose for the run). "
            "Remove or correct the field and re-run.",
            code=2,
        )

    if not isinstance(topo["nodes"], list) or not topo["nodes"]:
        die("'nodes' must be a non-empty list.")
    if not isinstance(topo["links"], list):
        die("'links' must be a list.")

    names = set()
    for n in topo["nodes"]:
        if "name" not in n or "type" not in n:
            die("Each node must have 'name' and 'type'.")
        if n["name"] in names:
            die(f"Duplicate node name: {n['name']}")
        names.add(n["name"])

        # v1.5 VM Runtime Backend (foundational):
        # - runtime is execution substrate only; must not change authority model.
        # - runtime must be explicit in resolved topology; defaulting happens in resolve_topology().
        runtime = (n.get("runtime") or "").strip().lower()
        if runtime and runtime not in ("container", "vm"):
            die(
                f"Topology invalid: node '{n.get('name')}': "
                f"runtime must be 'container' or 'vm' if provided"
            )

        # REQ-45D-24 (item 5, BL-P2-4.5c-46): the converse of the VM runtime contract
        # below. A sonic-vm node declared with runtime: container is refused; resolve
        # defaults sonic-vm to vm only when runtime is omitted. Reads the same
        # resolved `runtime` field the contract check reads (PBE-P2-6).
        if runtime == "container" and (n.get("type") or "").strip().lower() == "sonic-vm":
            die(
                f"Topology invalid: node {str(n.get('name') or '<unnamed>').strip()}: "
                "type sonic-vm requires runtime vm; explicit runtime: container is "
                "not permitted for this type.\n"
                "Valid: set runtime: vm on this node, or omit runtime (sonic-vm "
                "resolves to vm)."
            )

        if runtime == "vm":
            # For v1.5 foundation, support SONiC VM via containerlab's 'sonic-vm' kind.
            # Contract: node.image MUST be an explicit container image reference (vrnetlab-built or equivalent).
            # Contract: filesystem paths are forbidden; Cassian Gate does not auto-build/convert/import VM images.
            node_name = str(n.get("name") or "<unnamed>").strip()

            if (n.get("type") or "").strip().lower() != "sonic-vm":
                die(
                    "VM runtime contract violation\n"
                    f"node: {node_name}\n"
                    "reason: unsupported VM node type\n"
                    f"detail: type={str(n.get('type') or '').strip()!r} (runtime=vm)\n"
                    "required: set node.type to 'sonic-vm' for runtime: vm (v1.5 foundation)\n"
                    "notes: VM runtime must use an explicit user-supplied VM container image (vrnetlab-built)."
                )

            img = n.get("image")
            img_s = str(img).strip() if isinstance(img, str) else ""

            if not img_s:
                die(
                    "VM runtime contract violation\n"
                    f"node: {node_name}\n"
                    "reason: missing required image reference\n"
                    "detail: image is missing or empty\n"
                    "required: set node.image to a container image reference (vrnetlab-built or equivalent)\n"
                    "notes: Filesystem paths are not supported for VM node.image. Cassian Gate will not auto-build or convert VM images."
                )

            # Reject filesystem paths (absolute/relative/file:///tilde/Windows drive forms) deterministically.
            is_path = False
            if img_s.startswith(("/", "./", "../", "~", "file://")):
                is_path = True
            if len(img_s) >= 2 and img_s[1] == ":" and img_s[0].isalpha():
                # Windows drive path (e.g., C:\...)
                is_path = True
            if "\\" in img_s:
                # Common Windows path separator; treat as filesystem path
                is_path = True

            if is_path:
                die(
                    "VM runtime contract violation\n"
                    f"node: {node_name}\n"
                    "reason: image must be a container image reference (not a filesystem path)\n"
                    f"detail: image={img_s!r}\n"
                    "required: set node.image to a vrnetlab-built container image reference (e.g., ghcr.io/org/sonic-vm:tag)\n"
                    "notes: Filesystem paths are not supported for VM node.image. Cassian Gate will not auto-build or convert VM images."
                )

            # Plausible container image reference check (format gate only; do NOT probe pull/existence).
            # Deterministic minimal rule: no whitespace; only common OCI reference characters.
            if any(ch.isspace() for ch in img_s):
                die(
                    "VM runtime contract violation\n"
                    f"node: {node_name}\n"
                    "reason: invalid container image reference (whitespace)\n"
                    f"detail: image={img_s!r}\n"
                    "required: set node.image to a valid OCI image reference (no whitespace)\n"
                    "notes: Cassian Gate validates format only; image pull/existence is handled by the runtime."
                )

            allowed_chars = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-/:@")
            bad = sorted({ch for ch in img_s if ch not in allowed_chars})
            if bad:
                die(
                    "VM runtime contract violation\n"
                    f"node: {node_name}\n"
                    "reason: invalid container image reference (unsupported characters)\n"
                    f"detail: image={img_s!r} bad_chars={bad!r}\n"
                    "required: set node.image to a valid OCI image reference using only [A-Za-z0-9._-/:@]\n"
                    "notes: Cassian Gate does not auto-fix or rewrite image references."
                )

            # Reject any fields that would imply auto-build/import/conversion (if present).
            forbidden_build_keys = {
                "build", "qcow2", "disk", "disk_path", "image_path", "download", "url", "source",
            }
            for k in sorted(forbidden_build_keys):
                if k in n and n.get(k) not in (None, "", [], {}):
                    die(
                        "VM runtime contract violation\n"
                        f"node: {node_name}\n"
                        "reason: implicit VM image build/import is not supported\n"
                        f"detail: forbidden_field={k!r} value={n.get(k)!r}\n"
                        "required: provide a pre-built VM container image and reference it via node.image\n"
                        "notes: Cassian Gate must never auto-build, download, convert, or import VM images during deploy."
                    )

    # v1.x guardrail hardening (clarified):
    # - Topology MUST NOT encode routing mechanics (protocols/metrics/policy).
    # - FRR nodes MAY include metadata like asn/router_id, but these do not imply routing.
    # - If present, validate types deterministically.

    for i, n in enumerate(topo["nodes"], start=1):
        if not isinstance(n, dict):
            continue
        name = n.get("name") or f"nodes[{i}]"
        if n.get("type") == "sonic-vm":
            # REQ-PMR-6 (row BL-P2-4.5c-348): in a fabric and outside one, in both sonic_modes, as on an frr node.
            _refuse_non_ipv4_router_id(n, i, name)
        if n.get("type") != "frr":
            continue

        # Reject topology-encoded routing mechanics (locked boundary)
        if "static_routes" in n and n.get("static_routes") not in (None, [], {}):
            die(
                f"Topology invalid: nodes[{i}] '{name}': 'static_routes' is not allowed. "
                f"v1 boundary: routing mechanics must come from device configuration outside Cassian Gate v1 "
                f"(preconfigured images/config or manual exploration), and must be proven via tests."
            )

        # asn is optional metadata; if present, must be int-coercible
        if "asn" in n and n.get("asn") is not None:
            try:
                int(n.get("asn"))
            except Exception:
                die(
                    f"Topology invalid: nodes[{i}] '{name}': field 'asn' must be int-coercible if provided "
                    f"(e.g. 65001)."
                )

        _refuse_non_ipv4_router_id(n, i, name)

        # H4: node-level 'ospf:' schema validation (FRR-only by virtue of the
        # enclosing 'if n.get("type") != "frr": continue' guard at the start of
        # this loop).
        # LD-3: 'ospf:' carries exactly two keys, 'area' (int >= 0) and
        #       'networks' (list of >= 1 canonical IPv4 CIDR strings); top-level
        #       node.router_id is reused as the OSPF router-ID.
        # LD-6: no timer customisation keys (hello/dead/SPF intervals).
        # DC 2.7: unknown keys under 'ospf:' are hard-fail.
        if "ospf" in n and n.get("ospf") is not None:
            ospf = n.get("ospf")
            if not isinstance(ospf, dict):
                die(
                    f"Topology invalid: nodes[{i}] '{name}': 'ospf:' must be a mapping "
                    f"(allowed keys: 'area', 'networks')"
                )

            # LD-3: top-level node.router_id is required when 'ospf:' is declared.
            if "router_id" not in n or n.get("router_id") is None or not str(n.get("router_id") or "").strip():
                die(
                    f"Topology invalid: nodes[{i}] '{name}': declares 'ospf:' but is missing required "
                    f"top-level 'router_id' (OSPF requires a router-ID; reuse the node's top-level "
                    f"'router_id' field)"
                )

            # DC 2.7: reject unknown keys under 'ospf:' (Unknown-Key Strictness).
            allowed_ospf_keys = {"area", "networks"}
            for k in ospf.keys():
                if k not in allowed_ospf_keys:
                    die(
                        f"Topology invalid: nodes[{i}] '{name}': declares unknown key {k!r} under 'ospf:' "
                        f"(allowed keys: 'area', 'networks')"
                    )

            # area: required, int >= 0.
            if "area" not in ospf:
                die(
                    f"Topology invalid: nodes[{i}] '{name}': declares 'ospf:' but is missing required key "
                    f"'area' (expected: int >= 0)"
                )
            area_raw = ospf.get("area")
            if isinstance(area_raw, bool) or not isinstance(area_raw, int):
                die(
                    f"Topology invalid: nodes[{i}] '{name}': 'ospf.area' must be an integer "
                    f"(got {area_raw!r}, expected: int >= 0)"
                )
            if area_raw < 0:
                die(
                    f"Topology invalid: nodes[{i}] '{name}': 'ospf.area' must be >= 0 "
                    f"(got {area_raw!r}, expected: int >= 0)"
                )

            # networks: required, list of >= 1 canonical IPv4 CIDR strings.
            if "networks" not in ospf:
                die(
                    f"Topology invalid: nodes[{i}] '{name}': declares 'ospf:' but is missing required key "
                    f"'networks' (expected: list of canonical IPv4 CIDR strings, e.g. ['10.0.0.0/24'])"
                )
            networks_raw = ospf.get("networks")
            if not isinstance(networks_raw, list) or len(networks_raw) < 1:
                die(
                    f"Topology invalid: nodes[{i}] '{name}': 'ospf.networks' must be a non-empty list of "
                    f"canonical IPv4 CIDR strings (e.g. ['10.0.0.0/24'])"
                )
            for cidr_raw in networks_raw:
                if not isinstance(cidr_raw, str) or not cidr_raw.strip():
                    die(
                        f"Topology invalid: nodes[{i}] '{name}': has invalid CIDR {cidr_raw!r} in "
                        f"'ospf.networks' (expected: canonical IPv4 CIDR, e.g. '10.0.0.0/24')"
                    )
                # REQ-PMR-4 (B03): the one prefix rule. IPv6, and text that is no prefix, keep the refusal below.
                refuse_noncanonical_prefix(
                    cidr_raw, f"Topology invalid: nodes[{i}] '{name}': 'ospf.networks'", ipv4_only=""
                )
                cidr_s = cidr_raw.strip()
                try:
                    _net = ipaddress.IPv4Network(cidr_s, strict=True)
                except Exception:
                    die(
                        f"Topology invalid: nodes[{i}] '{name}': has invalid CIDR {cidr_s!r} in "
                        f"'ospf.networks' (expected: canonical IPv4 CIDR, e.g. '10.0.0.0/24')"
                    )

    for i, link in enumerate(topo["links"], start=1):
        eps = link.get("endpoints")
        if not isinstance(eps, list) or len(eps) != 2:
            die(f"Link #{i} must have exactly 2 endpoints.")
        for ep in eps:
            if not isinstance(ep, str) or ":" not in ep:
                die(f"Invalid endpoint '{ep}' in link #{i}. Use 'node:iface'.")
            node, _iface = ep.split(":", 1)
            if node not in names:
                die(f"Endpoint references unknown node '{node}' in link #{i}.")

    # ----------------------------
    # v1: Change Context (Step 1) — candidate_changes declaration validation
    #   - context only; never consumed by runtime
    #   - no file reads here
    # ----------------------------
    if "candidate_changes" in topo and topo["candidate_changes"] is not None:
        cc = topo["candidate_changes"]
        if not isinstance(cc, list):
            die("'candidate_changes' must be a list.")

        allowed_keys = {"id", "description", "scope", "file", "inline", "format"}
        seen_ids: set[str] = set()

        for idx, item in enumerate(cc, start=1):
            if not isinstance(item, dict):
                die(f"candidate_changes[{idx}]: must be a dict")

            extra = sorted(set(item.keys()) - allowed_keys)
            if extra:
                die(f"candidate_changes[{idx}]: unknown keys: {extra} (allowed: {sorted(allowed_keys)})")

            cid = item.get("id")
            if not isinstance(cid, str) or not cid.strip():
                die(f"candidate_changes[{idx}].id: must be a non-empty string")
            cid = cid.strip()
            if cid in seen_ids:
                die(f"candidate_changes[{idx}].id: duplicate id '{cid}'")
            seen_ids.add(cid)

            # Exactly one source: file OR inline
            has_file = "file" in item and item.get("file") is not None
            has_inline = "inline" in item and item.get("inline") is not None
            if has_file and has_inline:
                die(f"candidate_changes[{idx}] ({cid}): choose only one of 'file' or 'inline'")
            if not has_file and not has_inline:
                die(f"candidate_changes[{idx}] ({cid}): missing source: provide 'file' or 'inline'")

            if has_file:
                f = item.get("file")
                if not isinstance(f, str) or not f.strip():
                    die(f"candidate_changes[{idx}] ({cid}).file: must be a non-empty string")

            if has_inline:
                s = item.get("inline")
                if not isinstance(s, str) or not s.strip():
                    die(f"candidate_changes[{idx}] ({cid}).inline: must be a non-empty string")

            # Optional description
            if "description" in item and item.get("description") is not None:
                d = item.get("description")
                if not isinstance(d, str) or not d.strip():
                    die(f"candidate_changes[{idx}] ({cid}).description: must be a non-empty string if provided")

            # Optional format
            if "format" in item and item.get("format") is not None:
                fmt = item.get("format")
                if not isinstance(fmt, str) or not fmt.strip():
                    die(f"candidate_changes[{idx}] ({cid}).format: must be a non-empty string if provided")

            # Optional scope: list of node names (must exist)
            if "scope" in item and item.get("scope") is not None:
                scope = item.get("scope")
                if not isinstance(scope, list):
                    die(f"candidate_changes[{idx}] ({cid}).scope: must be a list of node names")
                for j, nname in enumerate(scope, start=1):
                    if not isinstance(nname, str) or not nname.strip():
                        die(f"candidate_changes[{idx}] ({cid}).scope[{j}]: must be a non-empty string")
                    if nname.strip() not in names:
                        die(f"candidate_changes[{idx}] ({cid}).scope[{j}]: unknown node '{nname.strip()}'")

    # ----------------------------
    # v1 gate semantics guardrails (tests)
    # ----------------------------
    tests = topo.get("tests") or []
    if isinstance(tests, list) and tests:
        for idx, t in enumerate(tests, start=1):
            if not isinstance(t, dict):
                continue

            kind = (t.get("kind") or t.get("type") or "").strip().lower()
            nm = t.get("name")
            label = nm.strip() if isinstance(nm, str) and nm.strip() else f"tests[{idx}]"

            # REQ-PMR-1 (B01; ruling 30): the prefix of the nine checks, judged here once, for `validate` and for every
            # command that runs a topology, a topology.resolved.yaml too.
            _ptype = _prefix_check_type(t)
            if _ptype is not None:
                refuse_noncanonical_prefix(
                    t.get("prefix"), f"tests[{idx}] ({t.get('name', '<unnamed>')}): {_ptype}.prefix"
                )

            # §4.8 WI-1: optional declarative 'tags' (kind-agnostic; REQ-TAG-SCHEMA-1/2,
            # REQ-TAG-VALIDATE-1). Declarative metadata only; never an authority axis
            # (REQ-TAG-SCHEMA-3). Validated structurally here; admission for exec tests is
            # via allowed_exec_keys in resolve_topology (REQ-TAG-SCHEMA-2).
            if "tags" in t and t.get("tags") is not None:
                _tags_loc = (
                    f"tests[{idx}] {nm.strip()!r}"
                    if isinstance(nm, str) and nm.strip()
                    else f"tests[{idx}]"
                )
                _tags_val = t.get("tags")
                if not isinstance(_tags_val, list):
                    die(
                        f"Topology invalid: {_tags_loc}: 'tags' must be a list of strings "
                        f"matching [a-z0-9_-] (got {_tags_val!r})",
                        code=2,
                    )
                for _tag in _tags_val:
                    if not isinstance(_tag, str) or not re.match(r"^[a-z0-9_-]+$", _tag):
                        die(
                            f"Topology invalid: {_tags_loc}: 'tags' must be a list of strings "
                            f"matching [a-z0-9_-] (got {_tag!r})",
                            code=2,
                        )

            exp = t.get("expect") or "pass"
            exp = exp.strip().lower() if isinstance(exp, str) else exp
            if exp not in ("pass", "fail"):
                exp = "pass"

            # Ping: count must be int >= 1 if provided
            if kind == "ping" and "count" in t and t.get("count") is not None:
                try:
                    c = int(t.get("count"))
                    if c < 1:
                        raise ValueError()
                except Exception:
                    die(f"Topology invalid: {label}: ping count must be an integer >= 1")

            # Ping: expected FAIL must be fail-fast (no retries/timeouts)
            if kind == "ping" and exp == "fail":
                if "timeout_s" in t and t.get("timeout_s") is not None:
                    die(
                        f"Topology invalid: {label}: ping expect: fail must not set timeout_s "
                        f"(v1 fail-fast semantics)"
                    )
                if "retry_interval_s" in t and t.get("retry_interval_s") is not None:
                    die(
                        f"Topology invalid: {label}: ping expect: fail must not set retry_interval_s "
                        f"(v1 fail-fast semantics)"
                    )

    # v1.x fail-fast educational guardrail (v1-truthful):
    # - Cassian Gate v1 does NOT infer routing intent and does NOT auto-configure routing protocols.
    # - Therefore, multi-hop reachability cannot be *proven* to pass from topology alone.
    # - If a multi-hop test expects PASS, it must rely on an equivalent pre-configured device image/config
    #   outside Cassian Gate v1, otherwise the expectation is invalid and should be changed.
    #
    # v1.x exception:
    # - If ALL FRR nodes in the topology are explicitly declared as frr_mode: preconfigured,
    #   then multi-hop expect: pass is allowed (routing comes from the image/config outside v1).
    tests = topo.get("tests") or []
    if isinstance(tests, list) and tests:
        offenders: list[str] = []

        # Determine whether the topology explicitly declares preconfigured routing on all FRR nodes.
        nodes = topo.get("nodes") or []
        all_frr_preconfigured = True
        saw_frr = False

        if isinstance(nodes, list):
            for n in nodes:
                if not isinstance(n, dict):
                    continue
                if n.get("type") != "frr":
                    continue
                saw_frr = True
                mode = n.get("frr_mode")
                mode_norm = str(mode).strip().lower() if mode is not None else "generated"
                if mode_norm != "preconfigured":
                    all_frr_preconfigured = False
                    break
        else:
            all_frr_preconfigured = False

        # Only enforce the fail-fast rule when we are NOT explicitly in "preconfigured routing" mode.
        if not (saw_frr and all_frr_preconfigured):
            for idx, t in enumerate(tests, start=1):
                if not isinstance(t, dict):
                    continue
                if not _is_multihop_ping_test(topo, t):
                    continue

                exp = (t.get("expect") or "").strip().lower() if isinstance(t.get("expect"), str) else t.get("expect")
                if exp == "pass":
                    nm = t.get("name")
                    label = nm.strip() if isinstance(nm, str) and nm.strip() else f"tests[{idx}]"
                    offenders.append(label)

            if offenders:
                die(
                    "Topology invalid: multi-hop ping test(s) declare expect: pass, but Cassian Gate v1 does not infer routing "
                    "intent or auto-configure routing protocols, so multi-hop pass cannot be proven from topology alone. "
                    "Fix: either (a) change these tests to expect: fail, (b) limit tests to directly-connected reachability, "
                    "or (c) run with an equivalent pre-configured device image/config outside Cassian Gate v1. "
                    f"Affected tests: {', '.join(offenders)}"
                )

def gen_frr_daemons(topo: dict | None = None) -> str:
    # H4: topology-aware emission of the 'ospfd' line (REQ-H4-5 / B05).
    # Default ('ospfd=no') is byte-identical to pre-H4 rendering for any
    # topology that declares no 'ospf:' on any FRR node, preserving the
    # daemons-file byte-stability surface (D-5 / P1).
    # 'ospfd=yes' is emitted iff at least one FRR node in the resolved
    # topology declares an 'ospf:' section. Only the 'ospfd' line is
    # affected; all other lines are byte-identical to pre-H4.
    # Backward-compat: the no-arg call (topo is None) continues to return
    # the original 'ospfd=no' content byte-identically.
    ospfd_value = "no"
    if isinstance(topo, dict):
        for n in (topo.get("nodes") or []):
            if not isinstance(n, dict):
                continue
            if str(n.get("type") or "").strip().lower() != "frr":
                continue
            if n.get("ospf"):
                ospfd_value = "yes"
                break
    return f"""zebra=yes
bgpd=yes
ospfd={ospfd_value}
ospf6d=no
ripd=no
ripngd=no
isisd=no
pimd=no
ldpd=no
nhrpd=no
eigrpd=no
babeld=no
sharpd=no
pbrd=no
bfdd=no
fabricd=no
vrrpd=no
"""

def gen_vtysh_conf() -> str:
    # removes "Can't open /etc/frr/vtysh.conf"
    return "service integrated-vtysh-config\n"

def build_node_links(topo: dict) -> dict:
    """
    Build per-node link info from topo['links'].

    Returns:
      {
        "r1": [
          {"iface": "eth1", "peer": "r2", "ip": "10.0.0.0/31", "peer_ip": "10.0.0.1"},
          ...
        ],
        ...
      }
    """
    links_by_node: dict[str, list[dict]] = {}

    for link in topo.get("links", []):
        eps = link.get("endpoints", [])
        ips = link.get("ipv4", [])
        if len(eps) != 2 or len(ips) != 2:
            die("Each link must have exactly 2 endpoints and 2 IPv4 addresses")

        (n1, if1) = eps[0].split(":", 1)
        (n2, if2) = eps[1].split(":", 1)
        ip1, ip2 = ips[0], ips[1]

        links_by_node.setdefault(n1, []).append({
            "iface": if1,
            "peer": n2,
            "ip": ip1,
            "peer_ip": ip2.split("/")[0],
        })
        links_by_node.setdefault(n2, []).append({
            "iface": if2,
            "peer": n1,
            "ip": ip2,
            "peer_ip": ip1.split("/")[0],
        })

    return links_by_node

def fabric_evpn_session_set(topo: dict) -> "dict[str, list[tuple[str, str, bool]]] | None":
    """The BGP session set of a `fabric.evpn` topology, derived once.

    §4.5-e WI-4 (REQ-45E-17, REQ-45E-18; BL-P2-4.5c-227; scope S-7, E-LD-9, D-E-10;
    PBE-1b-9). `gen_frr_conf` renders these peers and `cmd_test`'s precheck takes
    these participants; neither walks the links for them itself.

    Returns None when `fabric.evpn` is absent or not enabled. Otherwise a dict, in
    topology node order, from each EVPN participant (an `frr` node whose role is
    `spine` or `leaf`) to its peers as (peer name, peer IP, route-reflector
    client), sorted by peer name, then peer IP. A leaf peers with each linked spine
    that sets `evpn_rr`; a spine that sets `evpn_rr` peers with each linked leaf,
    as its route-reflector client.
    """
    evpn = _validate_fabric_evpn_presence_only(topo)
    if not evpn:
        return None

    nodes_by_name: dict[str, dict[str, Any]] = {}
    for topo_node in topo.get("nodes", []) or []:
        if isinstance(topo_node, dict):
            topo_name = topo_node.get("name")
            if isinstance(topo_name, str) and topo_name:
                nodes_by_name[topo_name] = topo_node

    links_by_node = build_node_links(topo)
    sessions: dict[str, list[tuple[str, str, bool]]] = {}
    for node in topo.get("nodes", []) or []:
        if not isinstance(node, dict):
            continue
        name = node.get("name")
        role = node.get("role")
        if not isinstance(name, str) or not name:
            continue
        # §4.5-e addendum 01, rule B16 (REQ-45E-55, -56): an FRR spine or leaf as before, and a sonic-vm leaf.
        if not isinstance(role, str) or not (
            (node.get("type") == "frr" and role in {"spine", "leaf"})
            or (node.get("type") == "sonic-vm" and role == "leaf")
        ):
            continue
        peer_entries: list[tuple[str, str, bool]] = []
        for l in links_by_node.get(name, []):
            peer_name = l["peer"]
            peer_node = nodes_by_name.get(peer_name) or {}
            peer_role = peer_node.get("role")
            if role == "leaf":
                if peer_role == "spine" and bool(peer_node.get("evpn_rr")):
                    peer_entries.append((peer_name, l["peer_ip"], False))
            elif role == "spine" and bool(node.get("evpn_rr")):
                if peer_role == "leaf":
                    peer_entries.append((peer_name, l["peer_ip"], True))
        peer_entries.sort(key=lambda item: (item[0], item[1]))
        sessions[name] = peer_entries
    return sessions


def gen_frr_conf(node: dict, topo: dict) -> str:
    """
    Generate FRR integrated config.

    Default behavior remains routing-neutral for non-EVPN nodes.
    When fabric.evpn is enabled and the node is an EVPN participant, render a
    deterministic iBGP EVPN configuration for the supported leaf/spine RR shape.
    """
    name = node["name"]

    rid = node.get("router_id")
    rid = str(rid).strip() if rid is not None else ""

    evpn = _validate_fabric_evpn_presence_only(topo)
    role = node.get("role")
    is_evpn_participant = bool(
        evpn
        and node.get("type") == "frr"
        and isinstance(role, str)
        and role in {"spine", "leaf"}
    )

    links_by_node = build_node_links(topo)
    node_links = links_by_node.get(name, [])

    access_ifaces: set[str] = set()
    if is_evpn_participant and role == "leaf":
        for topo_node in topo.get("nodes", []) or []:
            if not isinstance(topo_node, dict):
                continue
            if topo_node.get("type") != "host":
                continue
            if str(topo_node.get("attach") or "").strip() != name:
                continue
            host_name = topo_node.get("name")
            if not isinstance(host_name, str) or not host_name:
                continue
            for link in topo.get("links", []) or []:
                if not isinstance(link, dict):
                    continue
                eps = link.get("endpoints") or []
                if not isinstance(eps, list) or len(eps) != 2:
                    continue
                try:
                    n1, if1 = str(eps[0]).split(":", 1)
                    n2, if2 = str(eps[1]).split(":", 1)
                except ValueError:
                    continue
                if n1 == host_name and n2 == name:
                    access_ifaces.add(if2)
                elif n1 == name and n2 == host_name:
                    access_ifaces.add(if1)

    bgp = node.get("bgp") if isinstance(node.get("bgp"), dict) else {}
    asn = node.get("asn")
    neighbors = bgp.get("neighbors") if isinstance(bgp.get("neighbors"), list) else []
    route_maps = bgp.get("route_maps") if isinstance(bgp.get("route_maps"), list) else []
    is_generic_bgp_participant = bool(
        node.get("type") == "frr"
        and not is_evpn_participant
        and asn is not None
        and rid
        and (neighbors or route_maps or (node.get("networks") if isinstance(node.get("networks"), list) else []))
    )

    cfg: list[str] = []
    cfg.append("frr version 8")
    cfg.append("frr defaults traditional")
    cfg.append(f"hostname {name}")
    cfg.append("no ipv6 forwarding")
    cfg.append("service integrated-vtysh-config")
    cfg.append("!")

    if rid:
        cfg.append("interface lo")
        cfg.append(f" ip address {rid}/32")
        cfg.append("!")

    for l in node_links:
        cfg.append(f"interface {l['iface']}")
        if l["iface"] in access_ifaces:
            pass
        else:
            cfg.append(f" ip address {l['ip']}")
        cfg.append("!")

    if is_evpn_participant:
        # §4.5-e WI-4, rule B09 (REQ-45E-17): the EVPN peers come from the one derivation of the
        # fabric session set; this function no longer walks the links for them.
        peer_entries = fabric_evpn_session_set(topo)[name]

        cfg.append(f"router bgp {evpn['asn']}")
        cfg.append(f" bgp router-id {rid}")
        cfg.append(" no bgp ebgp-requires-policy")
        cfg.append(" no bgp default ipv4-unicast")
        cfg.append(" neighbor EVPN peer-group")
        cfg.append(f" neighbor EVPN remote-as {evpn['asn']}")
        for peer_name, peer_ip, rr_client in peer_entries:
            cfg.append(f" neighbor {peer_ip} peer-group EVPN")
        cfg.append(" !")
        cfg.append(" address-family ipv4 unicast")
        for peer_name, peer_ip, rr_client in peer_entries:
            cfg.append(f"  neighbor {peer_ip} activate")
            if rr_client:
                cfg.append(f"  neighbor {peer_ip} route-reflector-client")
                cfg.append(f"  neighbor {peer_ip} next-hop-self force")
        cfg.append(f"  network {rid}/32")
        cfg.append(" exit-address-family")
        cfg.append(" !")
        cfg.append(" address-family l2vpn evpn")
        cfg.append("  neighbor EVPN activate")
        for peer_name, peer_ip, rr_client in peer_entries:
            if rr_client:
                cfg.append(f"  neighbor {peer_ip} route-reflector-client")
        cfg.append("  advertise-all-vni")
        if role == "leaf":
            for vlan_id, vlan_data in sorted((evpn.get("vlans") or {}).items(), key=lambda item: int(str(item[0]))):
                vni = int(vlan_data["vni"])
                cfg.append(f"  vni {vni}")
                cfg.append("   advertise-svi-ip")
                cfg.append("  exit-vni")
        cfg.append(" exit-address-family")
        cfg.append("!")

    elif is_generic_bgp_participant:
        neighbor_entries: list[tuple[str, str, int, str]] = []
        for nbr in neighbors:
            if not isinstance(nbr, dict):
                continue
            peer_name = str(nbr.get("peer") or "").strip()
            if not peer_name:
                continue
            link_match = None
            for l in node_links:
                if l["peer"] == peer_name:
                    link_match = l
                    break
            if not link_match:
                continue
            try:
                remote_as = int(nbr.get("remote_as"))
            except Exception:
                continue
            route_map_in = ""
            ipv4u = nbr.get("ipv4_unicast")
            if isinstance(ipv4u, dict):
                route_map_in = str(ipv4u.get("route_map_in") or "").strip()
            neighbor_entries.append((peer_name, link_match["peer_ip"], remote_as, route_map_in))

        neighbor_entries.sort(key=lambda item: (item[0], item[1], item[2], item[3]))

        cfg.append(f"router bgp {int(asn)}")
        cfg.append(f" bgp router-id {rid}")
        cfg.append(" no bgp ebgp-requires-policy")
        for peer_name, peer_ip, remote_as, route_map_in in neighbor_entries:
            cfg.append(f" neighbor {peer_ip} remote-as {remote_as}")
        cfg.append(" !")
        cfg.append(" address-family ipv4 unicast")
        for peer_name, peer_ip, remote_as, route_map_in in neighbor_entries:
            cfg.append(f"  neighbor {peer_ip} activate")
            if route_map_in:
                cfg.append(f"  neighbor {peer_ip} route-map {route_map_in} in")
        for network in node.get("networks", []) or []:
            if isinstance(network, str) and network.strip():
                cfg.append(f"  network {network.strip()}")
        cfg.append(" exit-address-family")
        cfg.append("!")

        for rm in route_maps:
            if not isinstance(rm, dict):
                continue
            rm_name = str(rm.get("name") or "").strip()
            if not rm_name:
                continue
            entries = rm.get("entries") if isinstance(rm.get("entries"), list) else []
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                try:
                    seq = int(entry.get("seq"))
                except Exception:
                    continue
                action = str(entry.get("action") or "").strip()
                if action not in ("permit", "deny"):
                    continue
                cfg.append(f"route-map {rm_name} {action} {seq}")
                set_block = entry.get("set") if isinstance(entry.get("set"), dict) else {}
                if "med" in set_block:
                    try:
                        cfg.append(f" set metric {int(set_block.get('med'))}")
                    except Exception:
                        pass
                if "localpref" in set_block:
                    try:
                        cfg.append(f" set local-preference {int(set_block.get('localpref'))}")
                    except Exception:
                        pass
                if "community" in set_block:
                    community_raw = set_block.get("community")
                    if isinstance(community_raw, str):
                        community_tokens = [community_raw.strip()] if community_raw.strip() else []
                    elif isinstance(community_raw, (list, tuple)):
                        community_tokens = [str(tok).strip() for tok in community_raw if str(tok).strip()]
                    else:
                        community_tokens = []
                    if community_tokens:
                        cfg.append(f" set community {' '.join(community_tokens)}")
        if route_maps:
            cfg.append("!")

    # H4: OSPF rendering (REQ-H4-6 / B06).
    # Emit a deterministic 'router ospf' block when the node declares
    # 'ospf:'. Per LD-5: no passive-interface logic. Per LD-6: no timer
    # customisation keys. Per D-4: 'network <cidr> area <area>' lines are
    # sorted in canonical IPv4-CIDR ascending order. Single-area-per-node
    # in H4 (NG-3); multi-area is OOS.
    ospf_section = node.get("ospf")
    if isinstance(ospf_section, dict):
        ospf_area = ospf_section.get("area")
        ospf_networks_raw = ospf_section.get("networks") or []
        # WI-2 schema validation guarantees: area is int >= 0; networks is
        # a non-empty list of canonical IPv4 CIDR strings; top-level
        # node.router_id is present and is an IPv4 literal.
        if isinstance(ospf_area, int) and isinstance(ospf_networks_raw, list) and ospf_networks_raw:
            try:
                ospf_networks_sorted = sorted(
                    (str(c).strip() for c in ospf_networks_raw if isinstance(c, str) and str(c).strip()),
                    key=lambda c: ipaddress.IPv4Network(c, strict=True),
                )
            except Exception:
                # Defensive: schema validation should have rejected any
                # non-canonical CIDR earlier; if it slips through, fall
                # back to declaration-order to avoid a non-deterministic
                # crash here. This branch is unreachable from validated
                # input.
                ospf_networks_sorted = [
                    str(c).strip() for c in ospf_networks_raw if isinstance(c, str) and str(c).strip()
                ]
            cfg.append("router ospf")
            if rid:
                cfg.append(f" ospf router-id {rid}")
            for cidr in ospf_networks_sorted:
                cfg.append(f" network {cidr} area {int(ospf_area)}")
            cfg.append("!")

    cfg.append("line vty")
    cfg.append("!")
    return "\n".join(cfg) + "\n"

def topo_to_containerlab(topo: dict) -> dict:
    clab = {
        "name": topo["name"],
        "topology": {"nodes": {}, "links": []},
    }

    hard_defaults = {
        "host": "wbitt/network-multitool:latest",
        "nft-fw": "ghcr.io/cassian-gate/nft-fw:latest",
        # REQ-45b-11: registry-derived from the FRR provider's default_image.
        # Non-frr entries are untouched (P5).
        "frr": nos_default_image("frr"),
        # §4.5-c REQ-45C-1: registry-derived, mirroring the FRR shape.
        "sonic-vm": nos_default_image("sonic-vm"),
    }

    evpn = _validate_fabric_evpn_presence_only(topo)
    evpn_leaf_access: dict[str, dict[str, Any]] = {}
    if isinstance(evpn, dict):
        for item in evpn.get("host_attachments", []) or []:
            if not isinstance(item, dict):
                continue
            key = f"{item['attach']}:{item['leaf_iface']}"
            evpn_leaf_access[key] = item

    for n in topo["nodes"]:
        ntype = n["type"]

        image = n.get("image") or hard_defaults.get(ntype) or DEFAULT_IMAGES.get(ntype)
        if not image:
            die(f"No default image for node type '{ntype}'. Set node.image explicitly.")

        rt = (n.get("runtime") or "container").strip().lower()

        if rt == "vm":
            if ntype != "sonic-vm":
                die(f"VM runtime currently supports only type 'sonic-vm' (got {ntype!r})")
            node_def = {"kind": "sonic-vm", "image": image}
        else:
            node_def = {"kind": "linux", "image": image}

        binds: list[str] = []

        if ntype == "frr":
            frr_mode = (n.get("frr_mode") or "generated").strip().lower()
            if frr_mode not in ("generated", "preconfigured"):
                die(
                    f"Topology invalid: node '{n.get('name')}': "
                    f"frr_mode must be 'generated' or 'preconfigured'"
                )

            if frr_mode == "generated":
                cfgdir = node_cfg_dir(topo["name"], n["name"])
                write_file(cfgdir / "daemons", gen_frr_daemons(topo))
                write_file(cfgdir / "vtysh.conf", gen_vtysh_conf())
                write_file(cfgdir / "frr.conf", gen_frr_conf(n, topo))

                binds = [
                    f"{cfgdir}/daemons:/etc/frr/daemons:ro",
                    f"{cfgdir}/vtysh.conf:/etc/frr/vtysh.conf:ro",
                    f"{cfgdir}/frr.conf:/etc/frr/frr.conf:ro",
                ]
            else:
                binds = []

        if ntype == "host":
            node_def["cmd"] = "sleep infinity"

        if ntype == "nft-fw":
            node_def["cmd"] = "sleep infinity"
            node_def["sysctls"] = {
                "net.ipv4.ip_forward": "1",
                "net.ipv4.conf.all.rp_filter": "0",
                "net.ipv4.conf.default.rp_filter": "0",
                "net.bridge.bridge-nf-call-iptables": "1",
                "net.bridge.bridge-nf-call-ip6tables": "1",
            }

        # FRR nodes should behave like routers
        if ntype == "frr":
            node_def["sysctls"] = {
                "net.ipv4.ip_forward": "1",
                "net.ipv4.conf.all.rp_filter": "0",
                "net.ipv4.conf.default.rp_filter": "0",
            }

        if binds:
            node_def["binds"] = binds

        clab["topology"]["nodes"][n["name"]] = node_def

    for link in topo["links"]:
        clab["topology"]["links"].append({"endpoints": link["endpoints"]})

    return clab

def _exec_command_allowed(command: str, derived_type: str) -> tuple[bool, str]:
    """Single canonical read-only allow-list decision site for exec commands
    (LD-B; DOCTRINE-1). Default-deny; raw shell closed. Returns (allowed, reason).

    REQ-45D-6: the generic checks stay here; the per-type rule is dispatched to
    `provider.exec_command_rule(argv)`. The decision site does not move or
    fragment -- it stops enumerating node types. A type with no registered
    provider still falls to the default-deny floor below, byte-unchanged.
    """
    cmd = str(command or "").strip()
    if not cmd:
        return (False, "command is empty")
    for _ch in (";", "|", "&", "$", "`", "<", ">", "(", ")", "{", "}", "\n", "\\"):
        if _ch in cmd:
            return (False, "raw shell / shell metacharacters are not an accepted exec command form")
    try:
        argv = shlex.split(cmd)
    except ValueError:
        return (False, "command is not a well-formed single command")
    if not argv:
        return (False, "command is empty")
    _provider = NOS_PROVIDERS.get(derived_type)
    if _provider is not None and not is_deferred(_provider.exec_command_rule):
        return _provider.exec_command_rule(argv)
    return (False, f"no read-only allow-list for node type {derived_type!r}")


def _validate_exec_assertion(assertion, ctx: str) -> None:
    """Validate a typed-predicate exec assertion (LD-C; VALIDATE-2/DOCTRINE-2).
    Freeform grep impossible by construction; raises via die() on any non-typed/malformed form."""
    _ops = ("contains", "not_contains", "equals", "matches", "count", "field")
    if assertion is None:
        die(f"{ctx}: exec test requires an 'assertion' (a typed predicate, e.g. {{contains: \"...\"}}); allowed operators: {', '.join(_ops)}")
    if not isinstance(assertion, dict):
        die(f"{ctx}: exec 'assertion' must be a typed predicate ({{<op>: ...}}), not freeform text; allowed operators: {', '.join(_ops)}")
    _keys = list(assertion.keys())
    if len(_keys) != 1 or _keys[0] not in _ops:
        die(f"{ctx}: exec 'assertion' must declare exactly one typed operator from {{{', '.join(_ops)}}} (got {_keys!r})")
    _op = _keys[0]
    _val = assertion[_op]
    if _op in ("contains", "not_contains", "equals", "matches"):
        if not isinstance(_val, str) or not _val.strip():
            die(f"{ctx}: exec assertion {_op!r} requires a non-empty string value")
        if _op == "matches":
            try:
                re.compile(_val)
            except re.error as _e:
                die(f"{ctx}: exec assertion 'matches' is not a valid regex: {_e}")
        return
    if not isinstance(_val, dict):
        die(f"{ctx}: exec assertion {_op!r} requires a typed mapping with 'op' in {{==,>=,<=}} and 'value'")
    if _val.get("op") not in ("==", ">=", "<="):
        die(f"{ctx}: exec assertion {_op!r} requires 'op' in {{==, >=, <=}} (got {_val.get('op')!r})")
    if "value" not in _val:
        die(f"{ctx}: exec assertion {_op!r} requires a 'value'")
    if _op == "count":
        if not isinstance(_val.get("pattern"), str) or not _val["pattern"].strip():
            die(f"{ctx}: exec assertion 'count' requires a non-empty string 'pattern'")
        try:
            re.compile(_val["pattern"])
        except re.error as _e:
            die(f"{ctx}: exec assertion 'count' 'pattern' is not a valid regex: {_e}")
        if not isinstance(_val.get("value"), int) or isinstance(_val.get("value"), bool):
            die(f"{ctx}: exec assertion 'count' requires an integer 'value'")
        _extra = set(_val.keys()) - {"pattern", "op", "value"}
        if _extra:
            die(f"{ctx}: exec assertion 'count' has unknown key(s) {sorted(_extra)!r} (allowed: pattern, op, value)")
    else:
        _path = _val.get("path")
        if not isinstance(_path, list) or not _path:
            die(f"{ctx}: exec assertion 'field' requires a non-empty list 'path' of literal key segments (e.g. [peers, '10.0.0.1', state])")
        for _seg in _path:
            if not isinstance(_seg, str) or not _seg.strip():
                die(f"{ctx}: exec assertion 'field' 'path' segments must be non-empty strings")
        if isinstance(_val.get("value"), (dict, list)):
            die(f"{ctx}: exec assertion 'field' requires a scalar 'value'")
        _extra = set(_val.keys()) - {"path", "op", "value"}
        if _extra:
            die(f"{ctx}: exec assertion 'field' has unknown key(s) {sorted(_extra)!r} (allowed: path, op, value)")


def _is_valid_community_specifier(value):
    """True iff value is a valid BGP community specifier: a literal AS:VAL
    (two colon-separated integer parts) or a well-known token
    (no-export, no-advertise, local-AS, internet; case-insensitive).

    Shared by the bgp_community invariant validation (REQ-BGPCOM-SCHEMA-1 /
    VALIDATE) and the route-map set.community validation
    (REQ-BGPCOM-GEN-2, Amendment A1) -- single source of community grammar.
    """
    if not isinstance(value, str):
        return False
    _s = value.strip()
    if _s.lower() in {"no-export", "no-advertise", "local-as", "internet"}:
        return True
    _parts = _s.split(":")
    return len(_parts) == 2 and all(_p.isdigit() for _p in _parts)


def _compile_frr_as_path_regex(pattern):
    """Translate an FRR-native AS-path regex to a Python regex and compile it.

    LD-C (§4.11): the FRR ``_`` idiom denotes an AS-path delimiter -- the start
    of the path, a space between AS numbers, or the end of the path. Cassian's
    canonical AS-path string is space-separated AS numbers in path order
    (AS-confederation / AS-SET notation is out of scope, §4.11), so ``_``
    translates deterministically to the non-capturing alternation ``(?:^| |$)``;
    all other characters (including operator-supplied ``^``/``$`` anchors) are
    preserved verbatim. Returns the compiled pattern; raises ``re.error`` if the
    translated pattern does not compile. Single canonical transform shared by
    validate-time (this module) and gate-time (cassian_engine).
    """
    translated = str(pattern).replace("_", "(?:^| |$)")
    return re.compile(translated)


builtin_invariant_packs = {
    "datacenter-bgp-safety": {
        "pack_id": "datacenter-bgp-safety",
        "invariants": [
            {
                "name": "leaf1_evpn_session_to_spine1_up",
                "kind": "invariant",
                "type": "evpn_bgp_session_up",
                "node": "leaf1",
                "peer": "spine1",
                "expect": "pass",
            },
            {
                "name": "leaf2_evpn_session_to_spine1_up",
                "kind": "invariant",
                "type": "evpn_bgp_session_up",
                "node": "leaf2",
                "peer": "spine1",
                "expect": "pass",
            },
        ],
    },
    "pack_incompatible_fixture": {
        "pack_id": "pack_incompatible_fixture",
        "invariants": [
            {
                "name": "invalid_pack_entry",
                "kind": "invariant",
                "type": "not_a_supported_invariant_type",
                "node": "leaf1",
                "expect": "pass",
            }
        ],
    },
    # §4.5-g WI-8 (REQ-45G-3; R-6; BR-20): the SONiC base pack, on the nodes of
    # contrib/topologies/sonic-proof/ (lab probe record 01 §3.4, E-3).
    "sonic-bgp-base": {
        "pack_id": "sonic-bgp-base",
        "invariants": [
            {
                "name": "s1_advertises_loopback_to_r1",
                "kind": "invariant",
                "type": "route_advertised_to",
                "node": "s1",
                "peer": "r1",
                "prefix": "192.0.2.95/32",
                "expect": "pass",
            },
            {
                "name": "s1_not_advertising_unused",
                "kind": "invariant",
                "type": "route_not_advertised_to",
                "node": "s1",
                "peer": "r1",
                "prefix": "203.0.113.95/32",
                "expect": "pass",
            },
        ],
    },
}

supported_pack_invariant_types = {
    "evpn_bgp_session_up",
    "evpn_mac_route_present",
    "evpn_mac_route_absent",
    "evpn_vni_route_present",
    "bgp_localpref_equals",
    "route_advertised_to",
    "route_not_advertised_to",
}


def resolve_topology(topo: dict, topo_path: "Path | None" = None) -> dict:
    """
    Return a copy of topo with missing link IPv4 addresses allocated.
    For now: allocate /31s sequentially from 10.0.0.0/16 in link order.

    Also normalizes schema for resolved output:
    - tests[].kind is canonical
    - accept legacy tests[].type, rewriting it to kind
    - fail fast if both kind and type are present in a test
    """
    resolved = yaml.safe_load(yaml.safe_dump(topo))  # simple deep copy

    # §4.5-g WI-15 (REQ-45G-56, -57): the fabric as declared, for a SONiC leaf's checks in the node loop. Its shape is
    # `_validate_fabric_evpn_presence_only`'s to refuse.
    _fab = resolved.get("fabric")
    _fab_evpn = _fab.get("evpn") if isinstance(_fab, dict) else None
    if not isinstance(_fab_evpn, dict) or _fab_evpn.get("enabled", True) is not True:
        _fab_evpn = None

    # ----------------------------
    # 0a) Normalize node runtime (resolved output must be explicit)
    # ----------------------------
    for n in resolved.get("nodes", []) or []:
        if not isinstance(n, dict):
            continue

        ntype = str(n.get("type") or "").strip().lower()

        # Default runtime stays container (existing behavior).
        rt = str(n.get("runtime") or "").strip().lower()

        # v1.5 foundation default: sonic-vm implies runtime vm if omitted (visible in resolved output).
        if not rt and ntype == "sonic-vm":
            rt = "vm"

        if not rt:
            rt = "container"

        if rt not in ("container", "vm"):
            die(f"Topology invalid: node '{n.get('name')}': runtime must be 'container' or 'vm'")

        n["runtime"] = rt
        n["_runtime"] = rt

        # ----------------------------
        # 0b) SONiC provisioning mode (REQ-45C-4/-26/-27).
        # LD-45C-R17 R1: two keys only -- sonic_mode is an enum defaulting to
        # `generated` and visible in the resolved output exactly as runtime is
        # above; sonic_config_db is required iff preconfigured and rejected
        # otherwise. LD-45C-R21 R1/R3: a relative value resolves against the
        # TOPOLOGY FILE'S directory, never the process CWD, and is refused
        # where no topology path is available.
        #
        # Every die() below passes code=2 EXPLICITLY. die()'s default is 1
        # (cassian_common.py:137) and REQ-45C-27 requires exit 2; the frr_mode
        # parity block at topo_to_containerlab() passes no code, so copying it
        # verbatim would ship the anti-requirement.
        # ----------------------------
        if ntype == "sonic-vm":
            _sm_raw = n.get("sonic_mode")
            sonic_mode = str(_sm_raw or "generated").strip().lower()
            # §4.5-g WI-15 (45G-S15-R1; REQ-45G-57; BR-29; T-24): a SONiC leaf of `fabric.evpn` is generated only
            # (§4.5-e rule B15), so no refusal below offers it the other mode.
            _fabric_leaf = _fab_evpn is not None and n.get("role") == "leaf"
            if sonic_mode not in ("generated", "preconfigured"):
                _modes = "'generated' on a leaf of 'fabric.evpn'" if _fabric_leaf else "'generated' or 'preconfigured'"
                die(
                    f"Topology invalid: node '{n.get('name')}': "
                    f"sonic_mode must be {_modes} "
                    f"(got {_sm_raw!r})",
                    code=2,
                )
            n["sonic_mode"] = sonic_mode

            _cfg_raw = n.get("sonic_config_db")
            _cfg_declared = _cfg_raw is not None and str(_cfg_raw).strip() != ""

            if sonic_mode != "preconfigured":
                if _cfg_declared and _fabric_leaf:
                    die(
                        f"Topology invalid: node '{n.get('name')}': "
                        f"sonic_config_db is declared on a leaf of "
                        f"'fabric.evpn', whose configuration Cassian Gate "
                        f"generates. Remove sonic_config_db.",
                        code=2,
                    )
                if _cfg_declared:
                    die(
                        f"Topology invalid: node '{n.get('name')}': "
                        f"sonic_config_db is declared but sonic_mode is "
                        f"'{sonic_mode}'. Either set sonic_mode: preconfigured "
                        f"to supply that artifact, or remove sonic_config_db.",
                        code=2,
                    )

                # §4.5-g WI-14 (amendment 01; 45G-S13-R4, 45G-S14-R2, -R3; REQ-45G-53; BR-23, BR-24; T-17): a routing key
                # Cassian Gate does not render on this node is refused, never dropped in silence (v8 L203). The reason is
                # the provider's, by the token. An absent or empty key declares nothing. A networks entry is admitted only
                # as the node's own loopback, compared as a network. A preconfigured node is not read here: its file is the
                # configuration. The first offender is named, in this order (D20).
                _rk_bgp = n.get("bgp") if isinstance(n.get("bgp"), dict) else {}
                if _fabric_leaf:
                    # §4.5-g WI-15 (amendment 02; 45G-S15-R1, -R6; DC v2.1 §2; REQ-45G-56; BR-27, BR-28; T-22, T-23): a
                    # fabric leaf's BGP is rendered from the fabric alone, so its own neighbours, and an asn that is not
                    # the fabric's, are refused, never dropped in silence. Read before the keys below (D22).
                    _fl_asn, _fl_own = _fab_evpn.get("asn"), n.get("asn")
                    try:
                        _fl_same = int(str(_fl_own).strip()) == int(str(_fl_asn).strip())
                    except ValueError:
                        _fl_same = False
                    _fl_why = nos_vm_node_refusal(n, "fabric_leaf_bgp")
                    for _fl_key, _fl_val, _fl_fix in (
                        ("bgp.neighbors", _rk_bgp.get("neighbors"), "declare that session on a node outside the fabric"),
                        (f"asn: {_fl_own}", None if _fl_same else _fl_own, f"give the fabric's, {_fl_asn}"),
                    ):
                        if _fl_why is None or _fl_val is None or str(_fl_val).strip() in ("", "[]", "{}"):
                            continue
                        die(
                            f"Topology invalid: node '{n.get('name')}': '{_fl_key}' is refused on a '{ntype}' node that is "
                            f"a leaf of 'fabric.evpn'. Why: {_fl_why}. Valid: remove it, or {_fl_fix}.",
                            code=2,
                        )
                _rk_nbrs = _rk_bgp.get("neighbors") if isinstance(_rk_bgp.get("neighbors"), list) else []
                _rk_nets = n.get("networks")
                _rk_rid = str(n.get("router_id") or "").strip()
                _rk_keys = [("bgp.route_maps", "route_maps", _rk_bgp.get("route_maps"))]
                for _rk_i, _rk_nbr in enumerate(_rk_nbrs, start=1):
                    _rk_af = _rk_nbr.get("ipv4_unicast") if isinstance(_rk_nbr, dict) else None
                    if isinstance(_rk_af, dict):
                        _rk_keys.append(
                            (f"bgp.neighbors[{_rk_i}].ipv4_unicast.route_map_in", "route_maps", _rk_af.get("route_map_in"))
                        )
                _rk_keys += [(_rk_k, _rk_k, n.get(_rk_k)) for _rk_k in ("ospf", "static_routes")]
                _rk_keys += [
                    (f"networks: {_rk_net}", "networks", _rk_net)
                    for _rk_net in (_rk_nets if isinstance(_rk_nets, list) else [_rk_nets])
                ]
                for _rk_key, _rk_token, _rk_val in _rk_keys:
                    if _rk_val is None or str(_rk_val).strip() in ("", "[]", "{}"):
                        continue
                    _rk_valid = "remove it." if _fabric_leaf else (
                        "remove it, or set sonic_mode: preconfigured and supply the node's complete config_db.json."
                    )
                    if _rk_token == "networks":
                        try:
                            if ipaddress.IPv4Network(str(_rk_val).strip()) == ipaddress.IPv4Network(f"{_rk_rid}/32"):
                                continue
                        except ValueError:
                            pass  # not a network, or no router_id: not the node's own loopback
                        _rk_valid = (
                            f"list only the node's own loopback, {_rk_rid or '<router_id>'}/32, or {_rk_valid}"
                        )
                    _rk_why = nos_vm_node_refusal(n, _rk_token)
                    if _rk_why is not None:
                        die(
                            f"Topology invalid: node '{n.get('name')}': '{_rk_key}' is refused on a '{ntype}' node whose "
                            f"configuration Cassian Gate generates. Why: {_rk_why}. Valid: {_rk_valid}",
                            code=2,
                        )
            else:
                if not _cfg_declared:
                    die(
                        f"Topology invalid: node '{n.get('name')}': "
                        f"sonic_mode is 'preconfigured' but sonic_config_db is "
                        f"not declared. Either supply sonic_config_db naming a "
                        f"complete config_db.json, or set sonic_mode: generated.",
                        code=2,
                    )

                _p = Path(str(_cfg_raw).strip()).expanduser()
                if not _p.is_absolute():
                    if topo_path is None:
                        die(
                            f"Topology invalid: node '{n.get('name')}': "
                            f"sonic_config_db {str(_cfg_raw)!r} is relative and "
                            f"no topology file path is available to resolve it "
                            f"against. A relative value is never resolved "
                            f"against the working directory. Either supply an "
                            f"absolute path, or run this against a topology "
                            f"file on disk.",
                            code=2,
                        )
                    _base = Path(str(topo_path)).expanduser()
                    if not _base.is_absolute():
                        _base = _base.resolve()
                    _p = _base.parent / _p

                if not _p.is_file():
                    die(
                        f"Topology invalid: node '{n.get('name')}': "
                        f"sonic_mode is 'preconfigured' and sonic_config_db "
                        f"names {str(_p)}, which does not exist. Either supply "
                        f"the artifact at that path, or set sonic_mode: "
                        f"generated to have Cassian generate the configuration.",
                        code=2,
                    )

                # LD-45C-R17 R9: completeness precondition, host-side, before
                # any guest is touched. Parses as JSON, and carries PORT and
                # DEVICE_METADATA. Named by measurement, not by a schema.
                try:
                    _cfg = json.loads(_p.read_text(encoding="utf-8"))
                except (ValueError, OSError) as _e:
                    die(
                        f"Topology invalid: node '{n.get('name')}': "
                        f"sonic_config_db {str(_p)} is not readable as JSON "
                        f"({_e}). Supply a complete config_db.json, or set "
                        f"sonic_mode: generated.",
                        code=2,
                    )
                    _cfg = None
                if not isinstance(_cfg, dict):
                    die(
                        f"Topology invalid: node '{n.get('name')}': "
                        f"sonic_config_db {str(_p)} does not contain a JSON "
                        f"object. Supply a complete config_db.json, or set "
                        f"sonic_mode: generated.",
                        code=2,
                    )
                for _tbl in ("PORT", "DEVICE_METADATA"):
                    if _tbl not in _cfg:
                        die(
                            f"Topology invalid: node '{n.get('name')}': "
                            f"sonic_config_db {str(_p)} is missing the "
                            f"{_tbl} table. A complete config_db.json carries "
                            f"both PORT and DEVICE_METADATA. Supply a complete "
                            f"artifact, or set sonic_mode: generated.",
                            code=2,
                        )

                n["sonic_config_db"] = str(_p)

    # ----------------------------
    # 0c) §4.10 GEN-2 (Amendment A1): route-map set.community syntax validation.
    # First validation on the route-map `set` block; community-key only
    # (set.med / set.localpref retrofit is out of scope -- BL-1b10-2).
    # Reuses the shared community-specifier validator (single source of grammar).
    # ----------------------------
    for _n in (resolved.get("nodes") or []):
        if not isinstance(_n, dict):
            continue
        _bgp = _n.get("bgp") if isinstance(_n.get("bgp"), dict) else {}
        _rmaps = _bgp.get("route_maps") if isinstance(_bgp.get("route_maps"), list) else []
        for _rm in _rmaps:
            if not isinstance(_rm, dict):
                continue
            _rm_name = str(_rm.get("name") or "").strip()
            _entries = _rm.get("entries") if isinstance(_rm.get("entries"), list) else []
            for _entry in _entries:
                if not isinstance(_entry, dict):
                    continue
                _setblk = _entry.get("set") if isinstance(_entry.get("set"), dict) else {}
                if "community" not in _setblk:
                    continue
                _comm = _setblk.get("community")
                if isinstance(_comm, str):
                    _comm_items = [_comm]
                elif isinstance(_comm, list):
                    _comm_items = list(_comm)
                else:
                    die(
                        f"Topology invalid: node {_n.get('name')!r} route-map {_rm_name!r}: "
                        f"set.community must be a community string or a list of community strings"
                    )
                for _c in _comm_items:
                    if not _is_valid_community_specifier(_c):
                        die(
                            f"Topology invalid: node {_n.get('name')!r} route-map {_rm_name!r}: "
                            f"set.community value {_c!r} is malformed "
                            f"(expected AS:VAL or one of no-export, no-advertise, local-AS, internet)"
                        )

    # ----------------------------
    # 0) v1.5 EVPN Awareness (presence-only): normalize fabric.evpn into resolved output
    # ----------------------------
    evpn_norm = _validate_fabric_evpn_presence_only(resolved)
    if evpn_norm is not None:
        fabric = resolved.get("fabric")
        if fabric is None or not isinstance(fabric, dict):
            fabric = {}
            resolved["fabric"] = fabric
        fabric["evpn"] = dict(evpn_norm)

    # ----------------------------
    # 0b) Deterministic host<->nft-fw link ipv4 synthesis (explicit intent precedence)
    #
    # If the user omits link.ipv4 for a host<->nft-fw point-to-point link, but declares:
    #   - host: ip + gw
    #   - nft-fw: interfaces[<ifname>]
    # then synthesize link.ipv4 deterministically in Resolve, preserving endpoint order.
    #
    # Fail-fast (no silent defaults):
    #   - host has ip/gw but fw.interfaces[if] missing -> die
    #   - fw.interfaces[if] present but host.ip missing -> die
    # ----------------------------
    nodes_by_name = {}
    for n in (resolved.get("nodes") or []):
        if isinstance(n, dict):
            nm = n.get("name")
            if isinstance(nm, str) and nm:
                nodes_by_name[nm] = n

    for link in (resolved.get("links") or []):
        if not isinstance(link, dict):
            continue
        if link.get("ipv4"):
            continue  # explicit link intent always wins
        eps = link.get("endpoints") or []
        if not (isinstance(eps, list) and len(eps) == 2):
            continue

        def _split(ep: str):
            if not (isinstance(ep, str) and ":" in ep):
                return None, None
            return ep.split(":", 1)

        a_ep, b_ep = eps
        a_node, a_if = _split(a_ep)
        b_node, b_if = _split(b_ep)
        if not a_node or not b_node:
            continue

        a = nodes_by_name.get(a_node) or {}
        b = nodes_by_name.get(b_node) or {}
        a_type = str(a.get("type") or "").strip().lower()
        b_type = str(b.get("type") or "").strip().lower()

        def _synth(host_node: str, host_if: str, host_rec: dict, fw_node: str, fw_if: str, fw_rec: dict):
            hip = host_rec.get("ip")
            hgw = host_rec.get("gw")
            fw_intfs = fw_rec.get("interfaces") or {}
            fip = fw_intfs.get(fw_if) if isinstance(fw_intfs, dict) else None

            host_has = isinstance(hip, str) and hip.strip() and isinstance(hgw, str) and hgw.strip()
            fw_has = isinstance(fip, str) and fip.strip()

            if host_has and not fw_has:
                die(
                    f"Topology invalid: link {host_node}:{host_if} <-> {fw_node}:{fw_if}: "
                    f"host has ip/gw but {fw_node}.interfaces missing '{fw_if}'"
                )
            if fw_has and not (isinstance(hip, str) and hip.strip()):
                die(
                    f"Topology invalid: link {host_node}:{host_if} <-> {fw_node}:{fw_if}: "
                    f"{fw_node}.interfaces has '{fw_if}' but host '{host_node}' is missing node.ip"
                )

            if host_has and fw_has:
                # Preserve the original endpoint order for link['ipv4']
                if eps[0].startswith(host_node + ":"):
                    link["ipv4"] = [hip.strip(), fip.strip()]
                else:
                    link["ipv4"] = [fip.strip(), hip.strip()]

        if a_type == "host" and b_type == "nft-fw":
            _synth(a_node, a_if, a, b_node, b_if, b)
        elif b_type == "host" and a_type == "nft-fw":
            _synth(b_node, b_if, b, a_node, a_if, a)

    # ----------------------------
    # 1) Auto-address point-to-point links (10.0.0.0/16, sequential /31s)
    # ----------------------------
    evpn_host_links = set()
    fabric_evpn = (((resolved.get("fabric") or {}).get("evpn")) or {})
    if fabric_evpn.get("enabled"):
        for att in list((fabric_evpn.get("host_attachments") or [])):
            leaf = str(att.get("attach") or att.get("leaf") or att.get("node") or "").strip()
            host = str(att.get("host") or "").strip()
            if leaf and host:
                evpn_host_links.add(tuple(sorted((f"{host}:eth1", att.get("leaf_iface") and f"{leaf}:{att.get('leaf_iface')}" or f"{leaf}:eth2"))))

    next_host = 0  # host index inside 10.0.0.0/16
    for link in resolved.get("links", []):
        if "ipv4" in link and link["ipv4"]:
            continue  # user already specified

        eps = link["endpoints"]
        if len(eps) != 2:
            die("Auto-IP currently supports only point-to-point links with 2 endpoints")

        if tuple(sorted(eps)) in evpn_host_links:
            host_name = None
            for ep in eps:
                node_name = ep.split(":", 1)[0].strip()
                for n in resolved.get("nodes", []):
                    if str(n.get("name") or "").strip() == node_name:
                        if str(n.get("type") or "").strip() == "host":
                            host_name = node_name
                        break

            host_node = {}
            for n in resolved.get("nodes", []):
                if str(n.get("name") or "").strip() == str(host_name or "").strip():
                    host_node = n
                    break

            host_ip = str(host_node.get("ip") or "").strip()
            host_gw = str(host_node.get("gw") or "").strip()
            if not host_ip or not host_gw:
                die("EVPN host attachment requires host ip and gw for resolved access-link addressing")
            link["ipv4"] = [host_ip, f"{host_gw}/24"]
            continue  # EVPN access-side attachment: preserve non-/31 access-link addressing

        # Allocate a /31: two addresses
        a = next_host
        b = next_host + 1
        next_host += 2

        def ip(n: int) -> str:
            # 10.0.(n//256).(n%256)
            return f"10.0.{n//256}.{n%256}"

        link["ipv4"] = [f"{ip(a)}/31", f"{ip(b)}/31"]

    # ----------------------------
    # 2) Normalize tests schema (v1)
    #    - 'kind' is canonical for tests
    #    - accept legacy 'type' but rewrite to 'kind'
    #    - fail fast if both are present
    # ----------------------------
    tests = resolved.get("tests", []) or []
    packs = resolved.get("packs", []) or []
    if not isinstance(packs, list):
        die("packs: must be a list")

    expanded_pack_tests = []
    for i, pack_name in enumerate(packs, start=1):
        if not isinstance(pack_name, str) or not pack_name.strip():
            die(f"packs[{i}]: must be a non-empty string", code=2)
        if pack_name not in builtin_invariant_packs:
            die(f"Unknown invariant pack: {pack_name}", code=2)

        pack_def = builtin_invariant_packs[pack_name]
        if not isinstance(pack_def, dict):
            die(f"Invariant pack '{pack_name}' has invalid local definition", code=2)

        allowed_pack_keys = {"pack_id", "invariants"}
        unknown_pack_keys = sorted(set(pack_def.keys()) - allowed_pack_keys)
        if unknown_pack_keys:
            die(
                f"Invariant pack '{pack_name}' contains unsupported keys: {', '.join(unknown_pack_keys)}",
                code=2,
            )

        pack_id = pack_def.get("pack_id")
        if pack_id != pack_name:
            die(f"Invariant pack '{pack_name}' has mismatched local identity", code=2)

        pack_tests = pack_def.get("invariants")
        if not isinstance(pack_tests, list) or not pack_tests:
            die(f"Invariant pack '{pack_name}' has invalid invariant list", code=2)

        for test_def in pack_tests:
            if not isinstance(test_def, dict):
                die(f"Invariant pack '{pack_name}' contains invalid invariant declaration", code=2)
            if test_def.get("kind") != "invariant":
                die(f"Invariant pack '{pack_name}' contains non-invariant content", code=2)
            if test_def.get("type") not in supported_pack_invariant_types:
                die(
                    f"Invariant pack '{pack_name}' contains unsupported invariant type: {test_def.get('type')}",
                    code=2,
                )
            if "run" in test_def or "command" in test_def or "steps" in test_def:
                die(f"Invariant pack '{pack_name}' contains non-declarative content", code=2)
            expanded_pack_tests.append(dict(test_def))

    tests = expanded_pack_tests + tests
    resolved["tests"] = tests

    for idx, t in enumerate(tests):
        i = idx + 1

        if not isinstance(t, dict):
            die(f"tests[{i}]: must be a dict")

        kind_raw = t.get("kind")
        type_raw = t.get("type")

        # v2 routing invariants reserve:
        #   kind: invariant
        #   type: <invariant subtype>
        # For all other tests, legacy type->kind aliasing remains unchanged.
        if kind_raw is not None:
            kind_norm = str(kind_raw).strip().lower()
            t["kind"] = kind_norm
        else:
            kind_norm = ""

        if kind_norm == "invariant":
            if type_raw is None:
                die(f"tests[{i}]: invariant test requires 'type'")
            inv_type = str(type_raw).strip().lower()
            if not inv_type:
                die(f"tests[{i}]: invariant test requires non-empty 'type'")
            if inv_type not in _INVARIANT_TYPES:
                die(
                    f"tests[{i}]: invariant.type unsupported ({inv_type!r}) "
                    f"(supported: bgp_session_up, route_present, route_absent, "
                    f"bgp_med_equals, bgp_localpref_equals, bgp_community, bgp_as_path, route_advertised_to, route_not_advertised_to, "
                    f"evpn_mac_route_present, evpn_mac_route_absent, evpn_mac_route_valid, "
                    f"evpn_vni_route_present, evpn_bgp_session_up, ospf_neighbor_up, interface_state)"
                )
            t["type"] = inv_type
        elif kind_norm == "exec":
            ctx = f"tests[{i}] ({t.get('name', '<unnamed>')})"
            for _alias in ("node", "on", "from"):
                if _alias in t:
                    _av = str(t.get(_alias) or "").strip()
                    if "src" in t:
                        _sv = str(t.get("src") or "").strip()
                        if _av and _sv and _av != _sv:
                            die(f"{ctx}: exec target {_alias!r} and 'src' disagree ({_av!r} vs {_sv!r})")
                    elif _av:
                        t["src"] = _av
                    t.pop(_alias, None)
            allowed_exec_keys = {"name", "kind", "src", "command", "assertion", "expect", "tags"}
            for _k in list(t.keys()):
                if _k not in allowed_exec_keys:
                    die(
                        f"{ctx}: exec test declares unknown key {_k!r} "
                        f"(allowed: name, kind, src, command, assertion, expect, tags)"
                    )
            src_val = t.get("src")
            if not isinstance(src_val, str) or not src_val.strip():
                die(f"{ctx}: exec test requires a target node ('src', or alias 'node'/'on'/'from')")
            src_node = src_val.strip()
            _exec_node_types = {
                str(_n.get("name") or "").strip(): str(_n.get("type") or "").strip().lower()
                for _n in (resolved.get("nodes") or [])
                if isinstance(_n, dict) and str(_n.get("name") or "").strip()
            }
            if src_node not in _exec_node_types:
                die(f"{ctx}: exec test target node {src_node!r} is not declared in topology 'nodes:'")
            derived_type = _exec_node_types[src_node]
            # REQ-45b-9: registry-derived, sorted -> ("frr", "nft-fw").
            _known = nos_known_types()
            if derived_type not in _known:
                die(
                    f"{ctx}: exec test target node {src_node!r} has node type "
                    f"{derived_type!r}; exec supports only node types "
                    + ", ".join(repr(_k) for _k in _known)
                )
            t["src"] = src_node
            cmd_raw = t.get("command")
            if not isinstance(cmd_raw, str) or not cmd_raw.strip():
                die(f"{ctx}: exec test requires a 'command' (a read-only command for node type {derived_type!r})")
            _allowed, _why = _exec_command_allowed(cmd_raw, derived_type)
            if not _allowed:
                die(
                    f"{ctx}: exec command rejected \u2014 {cmd_raw.strip()!r} is not read-only "
                    f"for node {src_node!r} (type {derived_type!r}): {_why}. "
                    + "Allowed: "
                    + "; ".join(
                        f"{_k} -> {NOS_PROVIDERS[_k].exec_allowed_forms}"
                        for _k in nos_known_types()
                        if not is_deferred(NOS_PROVIDERS[_k].exec_command_rule)
                    )
                )
            t["command"] = cmd_raw.strip()
            _validate_exec_assertion(t.get("assertion"), ctx)
        else:
            if "kind" in t and "type" in t:
                die(f"tests[{i}]: has both 'kind' and 'type' (use only 'kind')")

            if "type" in t and "kind" not in t:
                t["kind"] = str(t.pop("type")).strip().lower()

        # ----------------------------
        # v2: invariant alias normalization + schema validation (resolve-time only)
        # Canonical form:
        #   kind: invariant
        #   type: bgp_session_up|route_present|route_absent
        #   node: <node name>
        # Normalized aliases:
        #   node -> src
        #   neighbor -> dst   (bgp_session_up invariants; bgp_neighbor tests)
        # ----------------------------
        if (t.get("kind") or "").strip() == "invariant":
            ctx = f"tests[{i}] ({t.get('name', '<unnamed>')})"

            if "node" in t and "src" in t:
                a = str(t.get("node") or "").strip()
                b = str(t.get("src") or "").strip()
                if a and b and a != b:
                    die(f"{ctx}: 'node' and 'src' disagree ({a!r} vs {b!r})")

            if "src" not in t and "node" in t:
                t["src"] = t.get("node")

            if (t.get("type") or "").strip().lower() == "bgp_session_up":
                if "neighbor" in t and "dst" in t:
                    a = str(t.get("neighbor") or "").strip()
                    b = str(t.get("dst") or "").strip()
                    if a and b and a != b:
                        die(f"{ctx}: 'neighbor' and 'dst' disagree ({a!r} vs {b!r})")

                if "neighbor" in t:
                    if "dst" not in t:
                        t["dst"] = str(t.get("neighbor") or "").strip()
                    t.pop("neighbor", None)

            inv_type = str(t.get("type") or "").strip().lower()
            src = t.get("src")
            if not isinstance(src, str) or not src.strip():
                die(f"{ctx}: invariant test requires 'node/src' as a node name")

            exp = t.get("expect")
            if exp is None:
                exp = "pass"
            exp_s = str(exp).strip().lower()
            if exp_s not in ("pass", "fail"):
                die(f"{ctx}: invariant.expect must be pass|fail if provided")
            t["expect"] = exp_s

            if inv_type in ("route_present", "route_absent", "bgp_med_equals", "bgp_localpref_equals", "route_advertised_to", "route_not_advertised_to"):
                pfx = t.get("prefix")
                if not isinstance(pfx, str) or not pfx.strip():
                    die(f"{ctx}: {inv_type} requires 'prefix' as CIDR (e.g. 10.0.0.0/24)")
                try:
                    _ = ipaddress.ip_network(pfx.strip(), strict=False)
                except Exception:
                    die(f"{ctx}: {inv_type}.prefix must be a valid CIDR (e.g. 10.0.0.0/24)")

                if inv_type == "route_absent":
                    # Founder ruling D-2 = A (2026-09-30, SP #1; LD-45D-2(a)): route_absent
                    # on a prefix the src node's provider declares STOCK is a declaration
                    # error -- the image carries that route on every boot and Cassian never
                    # removes it, so the assertion can never pass. The set is SONiC's own
                    # evidence, read through this module's import of the provider module
                    # (no contract field); normalisation is the helper SONiC's RIB reader
                    # uses (PBE-1b-9). A src whose type has no stock set -- every other
                    # provider, or an unregistered type -- is not affected here.
                    _stock_by_type = {SONIC_PROVIDER.node_type: SONIC_STOCK_PREFIXES}
                    _ra_node = next((_n for _n in (resolved.get("nodes") or [])
                                     if isinstance(_n, dict)
                                     and str(_n.get("name") or "").strip() == src.strip()), None)
                    _ra_type = str((_ra_node or {}).get("type") or "").strip().lower()
                    _ra_norm = _normalize_prefix(pfx)
                    if _ra_norm is not None and _ra_norm in _stock_by_type.get(_ra_type, ()):
                        die(
                            f"{ctx}: route_absent.prefix {_ra_norm!r} is a stock route of node "
                            f"{src.strip()!r} (type {_ra_type!r}): the image installs it at boot and "
                            f"Cassian never removes it, so route_absent on it can never pass; "
                            f"assert route_absent on a prefix outside the image's stock routes, "
                            f"or route_present if the stock route is what you mean to check"
                        )

                if inv_type in ("route_advertised_to", "route_not_advertised_to"):
                    peer = t.get("peer")
                    if not isinstance(peer, str) or not peer.strip():
                        die(f"{ctx}: {inv_type} requires 'peer'")

                if inv_type in ("bgp_med_equals", "bgp_localpref_equals"):
                    expv = t.get("expected")
                    if expv is None or str(expv).strip() == "":
                        die(f"{ctx}: {inv_type} requires 'expected'")
                    try:
                        t["expected"] = int(expv)
                    except Exception:
                        die(f"{ctx}: {inv_type}.expected must be an integer")

            elif inv_type == "bgp_community":
                # §4.10 bgp_community resolve-time schema + field validation
                # (SCHEMA-1 / VALIDATE-1..6); each rejection is §13(a)-sufficient
                # (names field / offending value / corrective action).
                pfx = t.get("prefix")
                if not isinstance(pfx, str) or not pfx.strip():
                    die(f"{ctx}: bgp_community requires 'prefix' as CIDR (e.g. 10.0.0.0/24)")
                try:
                    _ = ipaddress.ip_network(pfx.strip(), strict=False)
                except Exception:
                    die(f"{ctx}: bgp_community.prefix must be a valid CIDR (e.g. 10.0.0.0/24)")

                expv = t.get("expected")
                mt = t.get("match")
                if isinstance(expv, list):
                    if mt is None or str(mt).strip().lower() not in ("any", "all"):
                        die(f"{ctx}: bgp_community.match must be one of {{any, all}} and is required when 'expected' is a list")
                    if not expv:
                        die(f"{ctx}: bgp_community requires a non-empty 'expected' (a community or a list of communities)")
                    _exp_items = list(expv)
                    t["match"] = str(mt).strip().lower()
                elif isinstance(expv, str) and expv.strip():
                    if mt is not None:
                        die(f"{ctx}: bgp_community.match is not permitted when 'expected' is a single community")
                    _exp_items = [expv]
                else:
                    die(f"{ctx}: bgp_community requires 'expected' (a community string or a list of community strings)")

                for _c in _exp_items:
                    if not _is_valid_community_specifier(_c):
                        die(f"{ctx}: bgp_community.expected community {_c!r} is malformed (expected AS:VAL or one of no-export, no-advertise, local-AS, internet)")

                _nodes_for_lookup = {
                    str(_n.get("name") or "").strip(): _n
                    for _n in (resolved.get("nodes") or [])
                    if isinstance(_n, dict)
                    and isinstance(_n.get("name"), str)
                    and str(_n.get("name") or "").strip()
                }
                _src_node = _nodes_for_lookup.get(src.strip())
                if _src_node is None:
                    die(
                        f"{ctx}: invariant 'bgp_community' references src "
                        f"{src!r} but no node by that name exists in the topology"
                    )
                _src_kind = str(_src_node.get("type") or "").strip().lower()
                # Ruling alpha (2026-09-25, SP #1): accepted iff the src type has a
                # registered provider declaring IMPL for 'bgp_community' -- the same
                # capability read the R-O1 gate uses (PBE-P2-6). An unregistered type
                # is never routed through nos_provider_for (its registry UNSUP would
                # replace this message); it keeps the existing refusal, byte-identical.
                _src_prov = NOS_PROVIDERS.get(_src_kind)
                if _src_prov is None or capability_for(_src_prov, "bgp_community").state != CAP_IMPL:
                    die(
                        f"{ctx}: invariant 'bgp_community' references src "
                        f"{src!r} of type {_src_kind!r}; this invariant requires "
                        f"src to be a node of type 'frr'"
                    )

            elif inv_type == "bgp_as_path":
                # §4.11 bgp_as_path resolve-time schema + field validation
                # (SCHEMA-1 / VALIDATE-1..5); each rejection is §13(a)-sufficient
                # (names field / offending value / corrective action).
                pfx = t.get("prefix")
                if not isinstance(pfx, str) or not pfx.strip():
                    die(f"{ctx}: bgp_as_path requires 'prefix' as CIDR (e.g. 10.0.0.0/24)")
                try:
                    _ = ipaddress.ip_network(pfx.strip(), strict=False)
                except Exception:
                    die(f"{ctx}: bgp_as_path.prefix must be a valid CIDR (e.g. 10.0.0.0/24)")

                ap = t.get("as_path")
                if not isinstance(ap, str) or not ap.strip():
                    die(f"{ctx}: bgp_as_path requires 'as_path' as a non-empty AS-path regex")
                try:
                    _compile_frr_as_path_regex(ap)
                except re.error as _e:
                    die(f"{ctx}: bgp_as_path.as_path {ap!r} is not a valid AS-path regex: {_e}")

                _nodes_for_lookup = {
                    str(_n.get("name") or "").strip(): _n
                    for _n in (resolved.get("nodes") or [])
                    if isinstance(_n, dict)
                    and isinstance(_n.get("name"), str)
                    and str(_n.get("name") or "").strip()
                }
                _src_node = _nodes_for_lookup.get(src.strip())
                if _src_node is None:
                    die(
                        f"{ctx}: invariant 'bgp_as_path' references src "
                        f"{src!r} but no node by that name exists in the topology"
                    )
                _src_kind = str(_src_node.get("type") or "").strip().lower()
                # Ruling alpha (2026-09-25, SP #1): accepted iff the src type has a
                # registered provider declaring IMPL for 'bgp_as_path' -- the same
                # capability read the R-O1 gate uses (PBE-P2-6). An unregistered type
                # is never routed through nos_provider_for (its registry UNSUP would
                # replace this message); it keeps the existing refusal, byte-identical.
                _src_prov = NOS_PROVIDERS.get(_src_kind)
                if _src_prov is None or capability_for(_src_prov, "bgp_as_path").state != CAP_IMPL:
                    die(
                        f"{ctx}: invariant 'bgp_as_path' references src "
                        f"{src!r} of type {_src_kind!r}; this invariant requires "
                        f"src to be a node of type 'frr'"
                    )

            elif inv_type in ("evpn_mac_route_present", "evpn_mac_route_absent", "evpn_mac_route_valid"):
                mac = t.get("mac")
                if not isinstance(mac, str) or not mac.strip():
                    die(f"{ctx}: {inv_type} requires 'mac'")
                mac_s = mac.strip().lower()
                if not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac_s):
                    die(f"{ctx}: {inv_type}.mac must be a valid MAC address")
                t["mac"] = mac_s

                vni = t.get("vni")
                if vni is None or str(vni).strip() == "":
                    die(f"{ctx}: {inv_type} requires 'vni'")
                try:
                    vni_i = int(vni)
                except Exception:
                    die(f"{ctx}: {inv_type}.vni must be an integer")
                if vni_i < 1:
                    die(f"{ctx}: {inv_type}.vni must be >= 1")
                t["vni"] = vni_i

            elif inv_type == "evpn_vni_route_present":
                vni = t.get("vni")
                if vni is None or str(vni).strip() == "":
                    die(f"{ctx}: {inv_type} requires 'vni'")
                try:
                    vni_i = int(vni)
                except Exception:
                    die(f"{ctx}: {inv_type}.vni must be an integer")
                if vni_i < 1:
                    die(f"{ctx}: {inv_type}.vni must be >= 1")
                t["vni"] = vni_i

            elif inv_type == "evpn_bgp_session_up":
                peer = t.get("peer")
                if not isinstance(peer, str) or not peer.strip():
                    die(f"{ctx}: evpn_bgp_session_up requires non-empty 'peer'")
                t["peer"] = peer.strip()
                if t["peer"] not in nodes_by_name:
                    die(
                        f"{ctx}: invariant 'evpn_bgp_session_up' references unknown 'peer' value "
                        f"{t['peer']!r} (node not declared in topology 'nodes:' section)"
                    )
                if t["peer"] == src.strip():
                    die(
                        f"{ctx}: invariant 'evpn_bgp_session_up' 'peer' value "
                        f"{t['peer']!r} is the test's own 'node' (an EVPN session needs a different node)"
                    )

            elif inv_type == "ospf_neighbor_up":
                # H4: OSPF neighbor-state invariant (FRR-only NOS-tag).
                # LD-1: 'neighbor' is IPv4 literal of peer's router-ID.
                # LD-2: declarable 'state' set is the closed FSM set
                #       {Down, Attempt, Init, 2-Way, ExStart, Exchange, Loading, Full};
                #       'NotConfigured' and 'Unknown' are observed-only (D-1).
                #       Default "Full" is materialised at Resolve in a later WI per DC §2.6.
                # REQ-H4-3 / B03: src must reference a node of type "frr".
                neighbor = t.get("neighbor")
                if not isinstance(neighbor, str) or not neighbor.strip():
                    die(
                        f"{ctx}: invariant 'ospf_neighbor_up' requires 'neighbor' "
                        f"(IPv4 literal of the peer's router-ID, e.g. '2.2.2.2')"
                    )
                neighbor_s = neighbor.strip()
                try:
                    _addr = ipaddress.IPv4Address(neighbor_s)
                except Exception:
                    die(
                        f"{ctx}: invariant 'ospf_neighbor_up' has invalid 'neighbor' value "
                        f"{neighbor_s!r} (expected: IPv4 literal of the peer's router-ID, "
                        f"e.g. '2.2.2.2')"
                    )
                t["neighbor"] = neighbor_s

                state = t.get("state")
                if state is not None:
                    if not isinstance(state, str) or not state.strip():
                        die(
                            f"{ctx}: invariant 'ospf_neighbor_up' has invalid 'state' value "
                            f"{state!r} (expected one of: Down, Attempt, Init, 2-Way, "
                            f"ExStart, Exchange, Loading, Full)"
                        )
                    state_s = state.strip()
                    if state_s not in (
                        "Down",
                        "Attempt",
                        "Init",
                        "2-Way",
                        "ExStart",
                        "Exchange",
                        "Loading",
                        "Full",
                    ):
                        die(
                            f"{ctx}: invariant 'ospf_neighbor_up' has invalid 'state' value "
                            f"{state_s!r} (expected one of: Down, Attempt, Init, 2-Way, "
                            f"ExStart, Exchange, Loading, Full)"
                        )
                    t["state"] = state_s

                # FRR-only NOS-tag enforcement (REQ-H4-3 / B03).
                # Build a local node-name -> node lookup from the resolved nodes
                # list; resolved["nodes"] is fully populated at this point of
                # resolve_topology() per the deep-copy at function entry.
                _nodes_for_lookup = {
                    str(_n.get("name") or "").strip(): _n
                    for _n in (resolved.get("nodes") or [])
                    if isinstance(_n, dict)
                    and isinstance(_n.get("name"), str)
                    and str(_n.get("name") or "").strip()
                }
                _src_node = _nodes_for_lookup.get(src.strip())
                if _src_node is None:
                    die(
                        f"{ctx}: invariant 'ospf_neighbor_up' references src "
                        f"{src!r} but no node by that name exists in the topology"
                    )
                _src_kind = str(_src_node.get("type") or "").strip().lower()
                # REQ-45D-17 (D-047.VAL; the OSPF governance anchor): OSPF on SONiC
                # is UNSUPPORTED in this release (IMPL deferred to §4.12), so a
                # sonic-vm src meets a deterministic UNSUPPORTED message at exit 2 --
                # handover §6.6's template plus the corrective line the item-5
                # message carries -- ahead of the frr-only gate below. Every other
                # non-frr src keeps that gate's message byte-for-byte. SONiC's
                # capability table does not declare ospf_neighbor_up (the
                # deny-by-default backstop at exec). tests/sonic_ospf_unsupported_proof.py
                # pins the bytes.
                if _src_kind == "sonic-vm":
                    die(
                        "Topology invalid: invariant "
                        f"{str(t.get('name') or '<unnamed>').strip()}: "
                        "type ospf_neighbor_up is unsupported on node "
                        f"{src.strip()} (type sonic-vm) \u2014 OSPF on SONiC is not "
                        "supported in this release; see docs/cli-reference-v1.md\n"
                        "Valid: point src at a node of type frr, or remove this invariant."
                    )
                if _src_kind != "frr":
                    die(
                        f"{ctx}: invariant 'ospf_neighbor_up' references src "
                        f"{src!r} of type {_src_kind!r}; this invariant requires "
                        f"src to be a node of type 'frr'"
                    )

                # H4: Resolve-time default materialisation (REQ-H4-24 / B11).
                # DC 2.6: defaults must be visible in topology.resolved.yaml; no
                # concealed defaults. LD-2: when 'state' is omitted, materialise
                # 'Full' explicitly. D-8: identical input -> byte-identical
                # resolved-form output.
                if "state" not in t:
                    t["state"] = "Full"

            elif inv_type == "interface_state":
                # H5: interface state invariant (NOS-agnostic, ip -j link show).
                # LD-1 ruling C: 'node' is the canonical operator key for this
                # invariant; 'src' is engine-internal alias from L2040
                # normalization. Field-name harmonisation deferred to BL-H5-1.
                # LD-3 ruling B: 'state' default 'up' materialised at Resolve
                # (DC 2.6 — defaults must be visible in topology.resolved.yaml).
                # LD-4.b ruling A: predicate is asymmetric (state: down is
                # disjunction, state: up is conjunction); evaluator owns the
                # predicate; this branch is schema-only.
                # LD-delta (closure-report finding): missing/null/empty 'node'
                # is structurally caught by the shared pre-dispatch check at
                # L2055-2057 ("invariant test requires 'node/src' as a node
                # name") before this branch is reached. Wording deviates from
                # handover §16.1 first clause but satisfies Doctrine §1.13
                # (Engineer-First Safety) — names the field, identifies
                # operator-friendly remediation. Restructuring the shared
                # pre-dispatch check is out of scope for H5.

                # REQ-H5-3 / B-V01: defensive 'node' presence re-statement.
                # Practically unreachable behind L2055-2057; kept for clarity
                # if a future refactor moves that check.
                if "node" not in t:
                    die(
                        f"{ctx}: invariant 'interface_state' requires 'node' "
                        f"(the node whose interface state is being asserted, e.g. 'r1')"
                    )

                # REQ-H5-5 / B-V03: 'interface' required, non-empty after .strip().
                if "interface" not in t:
                    die(
                        f"{ctx}: invariant 'interface_state' requires 'interface' "
                        f"(the interface name as seen inside the node namespace, e.g. 'eth1')"
                    )
                iface = t.get("interface")
                if not isinstance(iface, str) or not iface.strip():
                    die(
                        f"{ctx}: invariant 'interface_state' has invalid 'interface' value "
                        f"{iface!r} (expected: non-empty interface name string)"
                    )
                t["interface"] = iface.strip()

                # REQ-H5-6 / B-V04: 'state' optional; if present must be in
                # {up, down}. 'state: null' (None) is invalid per REQ-H5-6 —
                # distinguish "key absent" from "key present with null value".
                if "state" in t:
                    state = t.get("state")
                    if not isinstance(state, str) or state not in ("up", "down"):
                        die(
                            f"{ctx}: invariant 'interface_state' has invalid 'state' value "
                            f"{state!r} (expected one of: up, down)"
                        )

                # REQ-H5-8 / B-V06: 'timeout_s' optional; if present positive integer.
                if "timeout_s" in t:
                    timeout_s = t.get("timeout_s")
                    if (
                        isinstance(timeout_s, bool)
                        or not isinstance(timeout_s, int)
                        or timeout_s <= 0
                    ):
                        die(
                            f"{ctx}: invariant 'interface_state' has invalid 'timeout_s' value "
                            f"{timeout_s!r} (expected: positive integer)"
                        )

                # REQ-H5-9 / B-V07: 'retry_interval_s' optional; if present
                # positive number > 0.
                if "retry_interval_s" in t:
                    rinterval = t.get("retry_interval_s")
                    if (
                        isinstance(rinterval, bool)
                        or not isinstance(rinterval, (int, float))
                        or rinterval <= 0
                    ):
                        die(
                            f"{ctx}: invariant 'interface_state' has invalid 'retry_interval_s' value "
                            f"{rinterval!r} (expected: positive number)"
                        )

                # REQ-H5-10 / B-V08: Unknown-Key Strictness (DC 2.7).
                # Engine-internal allowed set includes 'src' (alias-normalized
                # from 'node' at L2040); user-facing message lists 'node' per
                # LD-1 ruling C.
                allowed_iface_state_keys = {
                    "name",
                    "kind",
                    "type",
                    "node",
                    "src",
                    "interface",
                    "state",
                    "expect",
                    "timeout_s",
                    "retry_interval_s",
                }
                for k in t.keys():
                    if k not in allowed_iface_state_keys:
                        die(
                            f"{ctx}: invariant 'interface_state' declares unknown key {k!r} "
                            f"(allowed keys: 'name', 'kind', 'type', 'node', 'interface', "
                            f"'state', 'expect', 'timeout_s', 'retry_interval_s')"
                        )

                # REQ-H5-4 / B-V02: 'node' must reference a node in topology.
                # LD-alpha: explicit text, parallel to OSPF L2191-2195 (no
                # canonical blast-radius validator exists for invariant
                # unknown-node references in cassian_model.py).
                _nodes_for_lookup = {
                    str(_n.get("name") or "").strip(): _n
                    for _n in (resolved.get("nodes") or [])
                    if isinstance(_n, dict)
                    and isinstance(_n.get("name"), str)
                    and str(_n.get("name") or "").strip()
                }
                node_s = str(t.get("node") or "").strip()
                if node_s not in _nodes_for_lookup:
                    die(
                        f"{ctx}: invariant 'interface_state' references unknown 'node' value "
                        f"{node_s!r} (node not declared in topology 'nodes:' section)"
                    )

                # REQ-ENGVAL-H53-1/-2/-3 / B04-B06 (§4.4 BL-H5-3): the
                # referenced interface must exist in node_s's resolved
                # interface set, parallel to the node-existence check above.
                # Resolved interface set (LD-2): link interfaces + 'lo' +
                # fw/host interfaces. Assembled here (no pre-existing per-node
                # interface structure exists). Link node:iface endpoints
                # (~L1085-1086) and fw.interfaces (~L1781-1795) are the source
                # of names, not re-validated here (B06 "Not").
                _declared_ifaces = {"lo"}
                for _link in (resolved.get("links") or []):
                    for _ep in (_link.get("endpoints") or []):
                        if isinstance(_ep, str) and ":" in _ep:
                            _ep_node, _ep_iface = _ep.split(":", 1)
                            if _ep_node.strip() == node_s and _ep_iface.strip():
                                _declared_ifaces.add(_ep_iface.strip())
                _node_intfs = _nodes_for_lookup[node_s].get("interfaces")
                if isinstance(_node_intfs, dict):
                    for _ifname in _node_intfs.keys():
                        if isinstance(_ifname, str) and _ifname.strip():
                            _declared_ifaces.add(_ifname.strip())
                if t["interface"] not in _declared_ifaces:
                    die(
                        f"{ctx}: invariant 'interface_state' references unknown 'interface' "
                        f"value {t['interface']!r} on node {node_s!r} "
                        f"(declared interfaces: {', '.join(sorted(_declared_ifaces))})"
                    )

                # REQ-H5-7 / B-V05: state default 'up' materialised at Resolve
                # (LD-3 ruling B). DC 2.6: defaults must be visible in
                # topology.resolved.yaml.
                if "state" not in t:
                    t["state"] = "up"

        # ----------------------------
        # v1.5: route_prefix alias normalization
        # Accept 'on' as an alias for 'src' (vantage node), with strict disagreement checks.
        # ----------------------------
        if "on" in t and "src" in t:
            a = str(t.get("on") or "").strip()
            b = str(t.get("src") or "").strip()
            if a and b and a != b:
                die(f"tests[{i}]: 'on' and 'src' disagree ({a!r} vs {b!r})")

        if "src" not in t and "on" in t:
            t["src"] = t.get("on")

        # ----------------------------
        # v1.5: route_prefix schema validation (fail-fast, deterministic)
        # Required: kind=route_prefix, name, src(vantage), prefix(CIDR), expect(pass|fail optional)
        # ----------------------------
        if (t.get("kind") or "").strip() == "route_prefix":
            ctx = f"tests[{i}] ({t.get('name', '<unnamed>')})"

            src = t.get("src")
            if not isinstance(src, str) or not src.strip():
                die(f"{ctx}: route_prefix test requires 'on/src' as a node name")

            pfx = t.get("prefix")
            if not isinstance(pfx, str) or not pfx.strip():
                die(f"{ctx}: route_prefix test requires 'prefix' as CIDR (e.g. 10.0.0.0/24)")

            try:
                _ = ipaddress.ip_network(pfx.strip(), strict=False)
            except Exception:
                die(f"{ctx}: route_prefix.prefix must be a valid CIDR (e.g. 10.0.0.0/24)")

            exp = t.get("expect")
            if exp is None:
                exp = "pass"
            exp_s = str(exp).strip().lower()
            if exp_s not in ("pass", "fail"):
                die(f"{ctx}: route_prefix.expect must be pass|fail if provided")
            t["expect"] = exp_s

        # Stage-1 gap item (d)(2) WI-12 (founder ruling R2.2, 2026-10-27; F-S1D2-C3-2):
        # ping, tcp, bgp_neighbor and exec read 'expect' at run and treat any value other
        # than pass/fail as pass, so a mistyped must-not test would run as a must-reach
        # test. Reject it here, in the form of the invariant and route_prefix rules: the
        # value is trimmed and lower-cased; an accepted value is written back normalized
        # (visible in topology.resolved.yaml); an absent or null 'expect' is left as it is.
        if (t.get("kind") or "").strip() in ("ping", "tcp", "bgp_neighbor", "exec"):
            _wi12_exp = t.get("expect")
            if _wi12_exp is not None:
                _wi12_exp_s = str(_wi12_exp).strip().lower()
                if _wi12_exp_s not in ("pass", "fail"):
                    die(
                        f"tests[{i}] ({t.get('name', '<unnamed>')}): "
                        f"{t.get('kind')}.expect must be pass|fail if provided (got {_wi12_exp!r})"
                    )
                t["expect"] = _wi12_exp_s

        # WI-12 (F-S1D2-C3-4): the run reads bool(listener), so a quoted "false" would start
        # Cassian's own listener and a check of a real service could pass with it down.
        if (t.get("kind") or "").strip() == "tcp" and "listener" in t:
            if not isinstance(t.get("listener"), bool):
                die(
                    f"tests[{i}] ({t.get('name', '<unnamed>')}): "
                    f"tcp.listener must be true|false if provided (got {t.get('listener')!r})"
                )

        # ----------------------------
        # v1: normalize test field aliases
        # Accept 'from'/'to' as aliases for 'src'/'dst' with strict disagreement checks.
        # ----------------------------
        if t.get("kind") == "bgp_neighbor":
            ctx = f"tests[{i}] ({t.get('name', '<unnamed>')})"
            if "neighbor" in t and "dst" in t:
                a = str(t.get("neighbor") or "").strip()
                b = str(t.get("dst") or "").strip()
                if a and b and a != b:
                    die(f"{ctx}: 'neighbor' and 'dst' disagree ({a!r} vs {b!r})")

            if "neighbor" in t:
                if "dst" not in t:
                    t["dst"] = str(t.get("neighbor") or "").strip()
                t.pop("neighbor", None)

        if "from" in t and "src" in t:
            a = str(t.get("from") or "").strip()
            b = str(t.get("src") or "").strip()
            if a and b and a != b:
                die(f"tests[{i}]: 'from' and 'src' disagree ({a!r} vs {b!r})")

        if "to" in t and "dst" in t:
            a = str(t.get("to") or "").strip()
            b = str(t.get("dst") or "").strip()
            if a and b and a != b:
                die(f"tests[{i}]: 'to' and 'dst' disagree ({a!r} vs {b!r})")

        if "src" not in t and "from" in t:
            t["src"] = t.get("from")

        if "dst" not in t and "to" in t:
            # IMPORTANT (v1): for ping tests, do NOT alias 'to' into 'dst'.
            # Ping normalization below treats 'to'/'to_ip' as IP-literal targets.
            if t.get("kind") != "ping":
                t["dst"] = t.get("to")

        # ----------------------------
        # R-O1 exec-into gate: validate-time explicit-UNSUP for vm-runtime nodes.
        #
        # Authority: sonic-vm-open-questions-ruling-record (d9850b4), as extended by
        # the H-1..H-5 carry-forward note (the exec-into principle, Rev-3).
        #
        # WHAT: every test kind whose evaluation EXECS INTO a referenced node is gated
        # on runtime == "vm" at validate time, under that kind's own alias vocabulary.
        # The kind set below is the CLOSED SET of exec-into kinds, enumerated against
        # the engine's own universe check --
        #   if kind not in ("ping","tcp","bgp_neighbor","route_prefix","invariant","exec")
        # -- not a hand-maintained list. Gated references:
        #   tcp           src (or from) + dst (or to)  -- dst is the listener
        #   bgp_neighbor  src (or from)
        #   invariant     src (or from), all types, via the node->src backfill
        #   route_prefix  src (or on)  -- the vantage node
        # HANDOFF (REQ-45a-6a): 'ping' WAS gated here. The VM runtime backend
        # (§4.5-a) now executes ping against the guest over the delivered
        # dispatch, so ping-on-vm validate-accepts. ping remains an exec-into
        # kind in the engine's universe; it is simply no longer in THIS gate's
        # set. Removing any further kind requires the same discharge -- a
        # working guest path -- never a silent deletion (v8 §15).
        # 'exec' is the sixth exec-into kind and is deliberately absent: its own
        # per-type rule (provider.exec_command_rule, REQ-45D-6; sonic-vm's read-only
        # allowlist since 7b65ee9) decides exec on every node type, so a gate here
        # would be a second source for the same decision. Adding a seventh kind to the engine's universe check without
        # adding it here re-opens R-O1; the proof carries a case per kind.
        # Container exec against a vm-runtime node reaches the vrnetlab launcher, not
        # the guest NOS, so any verdict produced would describe the wrong entity.
        # Refusing at validate time is the honest disposition until the VM runtime
        # backend lands (§4.5). This is an UNSUPPORTED-capability gate, not a defect
        # report.
        #
        # NOT gated (deliberate): references resolving to an address without exec --
        # ping 'dst' / 'to' / 'to_ip' (dataplane ICMP via the vrnetlab bridge
        # legitimately interrogates the guest), bgp_neighbor peer-IP, route_prefix
        # 'prefix', and any IP-literal 'dst'. Scenario fault actions are stimulus, not
        # verdict, and reach a vm node's dataplane for real via the vrnetlab bridge;
        # they are out of the form by ruling, and verify_phase1.sh 4d proves them
        # working against a live SONiC guest.
        #
        # Map-resolved references only: a name absent from the topology keeps its
        # existing behaviour. No new declaration hard-fail is introduced here.
        #
        # PLACEMENT (binding -- anchored by structure, not line number): this pass must
        # stay AFTER the generic test-reference normalization above ('on'->'src',
        # 'from'->'src', non-ping 'to'->'dst', and their disagree-checks) and
        # immediately BEFORE the ping validation block.
        #
        # ALIAS-COVERAGE DEPENDENCY (do not break): 'node:'-declared invariants and
        # 'on:'-declared route_prefix tests are visible here ONLY because their
        # backfills run earlier in this same loop iteration -- 'node'->'src' inside the
        # invariant block, 'on'->'src' in the generic normalization above. Both fall
        # through (no 'continue') and arrive with 'src' populated. The alias read below
        # does NOT include 'node' or 'on'. Any reorganisation that moves this pass
        # ahead of either backfill SILENTLY loses that kind's coverage.
        # tests/vm_runtime_validate_rejection_proof.py cases (a) and (f) exist to
        # catch exactly that.
        #
        # ORDERING (accepted): for ospf_neighbor_up the src type checks fire earlier
        # (D-047): a sonic-vm src meets the REQ-45D-17 UNSUPPORTED message, any other
        # non-frr src the frr-only message, which stands. The bgp_community /
        # bgp_as_path src gates are capability-derived since ruling alpha
        # (2026-09-25): a sonic-vm src passes them exactly when its provider declares
        # the type IMPL, the same read this gate makes. Those gates are loud, so no
        # silent path survives; this gate is their backstop, not their first line.
        #
        # PER-KIND DISCHARGE (REQ-45D-23, LD-45D-4): a reference resolving to a
        # vm-runtime node is refused unless that node's NOS provider -- read through
        # the closed coupling runtime vm <=> type sonic-vm -- declares IMPL for the
        # kind's capability token (the invariant's own type for kind 'invariant').
        # Validate and exec read the same declaration: _nos_collect refuses an
        # undeclared token before provider.collect (PBE-1b-9 / PBE-P2-6). The
        # rejection text lists the kinds and invariant types still deferred on that
        # node type by derivation -- this gate's closed set and _INVARIANT_TYPES,
        # each minus the provider's IMPL declarations -- never by hand.
        #
        # Authority: sonic-vm-open-questions-ruling-record (d9850b4), the H-1..H-5
        # carry-forward note (exec-into principle, Rev-3), and Addendum #2 (form
        # re-derived to the principle's own boundary; closure by enumeration).
        # ----------------------------
        _eig_kind = str(t.get("kind") or "").strip().lower()
        _eig_set = ("tcp", "bgp_neighbor", "invariant", "route_prefix")
        if _eig_kind in _eig_set:
            # REQ-45b-12 / PBE-P2-6: read the model-homed shared source instead
            # of re-deriving. This check remains an independent corroborating
            # gate -- it is not dropped, it just stops being a second
            # derivation of the same mapping.
            _eig_runtimes = node_runtime_map(resolved)
            _eig_ctx = f"tests[{i}] ({t.get('name', '<unnamed>')})"
            _eig_types = {
                str(_n.get("name") or "").strip(): str(_n.get("type") or "").strip().lower()
                for _n in (resolved.get("nodes") or [])
                if isinstance(_n, dict)
            }
            _eig_token = (
                str(t.get("type") or "").strip().lower()
                if _eig_kind == "invariant" else _eig_kind
            )
            _eig_refs = [("src", t.get("src") or t.get("from"))]
            if _eig_kind == "tcp":
                _eig_refs.append(("dst", t.get("dst") or t.get("to")))
            for _eig_field, _eig_val in _eig_refs:
                if not isinstance(_eig_val, str) or not _eig_val.strip():
                    continue
                _eig_name = _eig_val.strip()
                if is_ip_literal(_eig_name):
                    continue
                if _eig_runtimes.get(_eig_name) != "vm":
                    continue
                _eig_ntype = _eig_types.get(_eig_name, "")
                _eig_prov = NOS_PROVIDERS.get(_eig_ntype)

                def _eig_impl(_tok, _p=_eig_prov):
                    return _p is not None and capability_for(_p, _tok).state == CAP_IMPL

                # §4.5-g WI-12 (BR-16; R-1, R-2; REQ-45G-42, -43): a tcp source is admitted when the provider declares
                # tcp or its source-role token tcp_src implemented, a tcp destination only when it declares tcp, and
                # every other reference by its own token, as before.
                _eig_src_ok = _eig_impl("tcp") or _eig_impl("tcp_src")
                if _eig_impl(_eig_token) or (_eig_kind == "tcp" and _eig_field == "src" and _eig_src_ok):
                    continue
                # §4.5-g WI-12 (T-5, BR-17; R-7; REQ-45G-44): one message with DC §13's (a) what was wrong, (b) where in
                # the input, as the test and the field as the operator wrote it (the alias the backfill read, else the
                # field), and (c) what would be valid; the reason is the provider's own message for the token, or a
                # generated one for a token it does not declare; the refused lists derive from its declarations, tcp
                # read as a destination-only refusal where the type admits a tcp source.
                _eig_wrote = next(
                    (_a for _a in (("node", "on", "from") if _eig_field == "src" else ("to",))
                     if _a in t and str(t.get(_a) or "").strip() == _eig_name),
                    _eig_field,
                )
                _eig_decl = _eig_prov.capabilities.get(_eig_token) if _eig_prov is not None else None
                _eig_why = (
                    _eig_decl.message if _eig_decl is not None and _eig_decl.message
                    else f"node type {_eig_ntype!r} does not implement {_eig_token}"
                )
                _eig_def_kinds = [
                    "tcp to a node of this type" if _k == "tcp" and _eig_src_ok else _k
                    for _k in _eig_set if _k != "invariant" and not _eig_impl(_k)
                ]
                _eig_def_types = [_ty for _ty in _INVARIANT_TYPES if not _eig_impl(_ty)]
                _eig_art = "an" if _eig_kind[:1] in ("a", "e", "i", "o", "u") else "a"
                _eig_of = f" of type {_eig_token!r}" if _eig_kind == "invariant" else ""
                _eig_role = (
                    f"; a {_eig_ntype!r} node may be the test's src"
                    if _eig_kind == "tcp" and _eig_field == "dst" and _eig_src_ok else ""
                )
                die(
                    f"{_eig_ctx}: {_eig_art} {_eig_kind} test{_eig_of} has '{_eig_wrote}: {_eig_name}', and "
                    f"{_eig_name!r} is a vm-runtime node of type {_eig_ntype!r}; this is refused. Why: {_eig_why}. "
                    f"Valid: give '{_eig_wrote}' a node whose resolved runtime is 'container'{_eig_role}. "
                    f"Node type {_eig_ntype!r} refuses, per its provider's declarations: tests "
                    f"{', '.join(_eig_def_kinds) or 'none'}; invariant types {', '.join(_eig_def_types) or 'none'} "
                    f"(DC v2.1 §10, 'Model vs runtime backend')."
                )

        # ----------------------------
        # v1 ping destination normalization
        # ----------------------------
        # ----------------------------
        # v1 ping destination normalization (strict)
        #   - dst: node name
        #   - to/to_ip: IP literal
        #   - fail-fast on ambiguity
        # ----------------------------
        if t.get("kind") == "ping":
            ctx = f"tests[{i}] ({t.get('name', '<unnamed>')})"

            src = t.get("src") or t.get("from")
            if not src or not isinstance(src, str):
                die(f"{ctx}: ping test requires 'from/src' as a node name")

            # Target forms
            has_dst = "dst" in t and t.get("dst") is not None
            has_to = "to" in t and t.get("to") is not None
            has_to_ip = "to_ip" in t and t.get("to_ip") is not None

            # Disallow ambiguous targets (v1 contract)
            #   - dst (node) OR to/to_ip (ip) but not both
            if has_dst and (has_to or has_to_ip):
                die(f"{ctx}: ping test target is ambiguous: use 'dst' (node) OR 'to'/'to_ip' (ip literal), not both")
            if has_to and has_to_ip:
                die(f"{ctx}: ping test target is ambiguous: use only one of 'to' or 'to_ip'")

            # IP-literal target path
            if has_to or has_to_ip:
                ip_val = t.get("to") if has_to else t.get("to_ip")
                if not isinstance(ip_val, str) or not is_ip_literal(ip_val.strip()):
                    die(f"{ctx}: ping test: 'to'/'to_ip' must be a valid IPv4/IPv6 literal")
                ip_val = ip_val.strip()
                validate_ip_literal(ip_val, ctx)
                t["_dst_kind"] = "ip"
                t["_dst_value"] = ip_val
                continue

            # Node-name target path (dst required)
            dst = t.get("dst")
            if not dst or not isinstance(dst, str):
                die(f"{ctx}: ping test requires 'dst' as a node name (or use 'to'/'to_ip' for an IP literal)")

            dst = dst.strip()
            if is_ip_literal(dst):
                t["_dst_kind"] = "ip"
                t["_dst_value"] = dst
                continue

            nodes = {n.get("name") for n in resolved.get("nodes", []) or []}
            if dst not in nodes:
                die(f"{ctx}: 'dst' must be a valid node name")

            t["_dst_kind"] = "node"
            t["_dst_value"] = dst

    # ----------------------------
    # 3) v1.x ergonomics: scenario run include expansion
    #    - Supports:  run: { include: all }
    #    - Expands deterministically at resolve time into multiple run steps
    #    - Uses declared tests order (as written in topology)
    # ----------------------------
    scenarios = resolved.get("scenarios", []) or []
    if scenarios:
        # Precompute ordered test names (declared order)
        ordered_test_names: list[str] = []
        unnamed_tests: list[str] = []
        for idx, t in enumerate(tests):
            if not isinstance(t, dict):
                # already rejected above, but keep deterministic
                continue
            nm = t.get("name")
            if isinstance(nm, str) and nm.strip():
                ordered_test_names.append(nm.strip())
            else:
                unnamed_tests.append(f"tests[{idx+1}]")

        for sidx, s in enumerate(scenarios):
            if not isinstance(s, dict):
                continue
            sid = s.get("id")
            sid_label = str(sid) if isinstance(sid, str) and sid.strip() else f"scenarios[{sidx+1}]"

            steps = s.get("steps")
            if not isinstance(steps, list):
                continue

            new_steps: list[dict] = []
            for step_i, step in enumerate(steps, start=1):
                # Only transform steps shaped like: {run: {include: all}}
                if isinstance(step, dict) and "run" in step and isinstance(step.get("run"), dict):
                    run_spec = step.get("run") or {}
                    extra_keys = sorted(set(run_spec.keys()) - {"include"})
                    if extra_keys:
                        die(
                            f"{sid_label}: steps[{step_i}].run: unsupported keys {extra_keys} "
                            f"(v1 supports only: include)"
                        )

                    inc = run_spec.get("include")
                    if not (isinstance(inc, str) and inc.strip().lower() == "all"):
                        die(
                            f"{sid_label}: steps[{step_i}].run.include: only 'all' is supported in v1 "
                            f"(got {inc!r})"
                        )

                    # include: all requires every declared test to have a name,
                    # because scenario run refs are name-based and must be auditable.
                    if unnamed_tests:
                        die(
                            f"{sid_label}: steps[{step_i}]: run include: all requires every test to have a non-empty "
                            f"'name' (missing for: {', '.join(unnamed_tests)})"
                        )

                    for tn in ordered_test_names:
                        new_steps.append({"run": tn})
                    continue

                # default: keep step as-is
                if isinstance(step, dict):
                    new_steps.append(step)
                else:
                    # keep non-dict as-is; validate_scenarios will reject deterministically
                    new_steps.append(step)

            s["steps"] = new_steps

    # ----------------------------
    # v1: Change Context (Step 1) — candidate_changes declaration validation
    #   - context only; never consumed by runtime
    #   - no file reads here
    # ----------------------------
    if "candidate_changes" in topo and topo["candidate_changes"] is not None:
        cc = topo["candidate_changes"]
        if not isinstance(cc, list):
            die("'candidate_changes' must be a list.")

        allowed_keys = {"id", "description", "scope", "file", "inline", "format"}
        seen_ids: set[str] = set()

        for idx, item in enumerate(cc, start=1):
            if not isinstance(item, dict):
                die(f"candidate_changes[{idx}]: must be a dict")

            extra = sorted(set(item.keys()) - allowed_keys)
            if extra:
                die(f"candidate_changes[{idx}]: unknown keys: {extra} (allowed: {sorted(allowed_keys)})")

            cid = item.get("id")
            if not isinstance(cid, str) or not cid.strip():
                die(f"candidate_changes[{idx}].id: must be a non-empty string")
            cid = cid.strip()
            if cid in seen_ids:
                die(f"candidate_changes[{idx}].id: duplicate id '{cid}'")
            seen_ids.add(cid)

            # Exactly one source: file OR inline
            has_file = "file" in item and item.get("file") is not None
            has_inline = "inline" in item and item.get("inline") is not None
            if has_file and has_inline:
                die(f"candidate_changes[{idx}] ({cid}): choose only one of 'file' or 'inline'")
            if not has_file and not has_inline:
                die(f"candidate_changes[{idx}] ({cid}): missing source: provide 'file' or 'inline'")

            if has_file:
                f = item.get("file")
                if not isinstance(f, str) or not f.strip():
                    die(f"candidate_changes[{idx}] ({cid}).file: must be a non-empty string")

            if has_inline:
                s = item.get("inline")
                if not isinstance(s, str) or not s.strip():
                    die(f"candidate_changes[{idx}] ({cid}).inline: must be a non-empty string")

            # Optional description
            if "description" in item and item.get("description") is not None:
                d = item.get("description")
                if not isinstance(d, str) or not d.strip():
                    die(f"candidate_changes[{idx}] ({cid}).description: must be a non-empty string if provided")

            # Optional format
            if "format" in item and item.get("format") is not None:
                fmt = item.get("format")
                if not isinstance(fmt, str) or not fmt.strip():
                    die(f"candidate_changes[{idx}] ({cid}).format: must be a non-empty string if provided")

            # Optional scope: list of node names (must exist)
            if "scope" in item and item.get("scope") is not None:
                scope = item.get("scope")
                if not isinstance(scope, list):
                    die(f"candidate_changes[{idx}] ({cid}).scope: must be a list of node names")
                for j, nname in enumerate(scope, start=1):
                    if not isinstance(nname, str) or not nname.strip():
                        die(f"candidate_changes[{idx}] ({cid}).scope[{j}]: must be a non-empty string")
                    # UNDEF remediation: `names` was unbound in this scope, so
                    # EVERY candidate_changes[*].scope entry raised NameError --
                    # valid or not -- and the shipped rejection below never
                    # rendered (REQ-UNDEF-7, -8, -9). Bound to nodes_by_name
                    # (assigned unconditionally at the top level of this
                    # function), NOT to `nodes`, which is conditionally bound
                    # inside the ping branch and which Python itself suggests.
                    if nname.strip() not in nodes_by_name:
                        die(f"candidate_changes[{idx}] ({cid}).scope[{j}]: unknown node '{nname.strip()}'")

    return resolved
