"""FRR NOS provider (Phase 2 §4.5-b, REQ-45b-3; design §3.3).

Carries FRR's NOS content behind the provider contract: identity, capability
declarations, the candidate-surface declaration, and -- as the §4.5-b
extraction lands -- the collection seam (`collect`), the status legs, and the
`cassian collect` target set. Core owns invariants, predicate evaluation,
verdicts, rendering, and artifacts (design §5); this module never decides
pass/fail.

Import floor (REQ-45b-3/-17): stdlib + the types leaf, plus `cassian_common`
for the ruled shared helpers only (A-H3/A-H4: `_canonical_community_token`,
`_BGP_COMMUNITY_CANON`, `_normalize_prefix` -- admitted when the extraction
wires them). Never engine, model, or runtime_container.

Unshipped legs (REQ-45b-3 deferral list) carry the LD-H2 phased-instantiation
placeholder: present (completeness check passes), loud §13-grade if reached,
never a silent no-op. Wiring status per leg:

  gen_node_config    -> deferred (config-generation leg; §4.5-d/-f)
  provision          -> deferred (provisioning leg; §4.5-d/-f)
  nos_ready          -> wired (S30-R5 daemon readiness; §4.5-d, S31-R10 to
                        S31-R12, S31-R18)
  convergence_wait   -> deferred (convergence leg; §4.5-d/-f)
  exec_command_rule  -> deferred (§4.5-d; LD-45b-6 / BL-P2-4.5b-1 -- the
                        decision site `_exec_command_allowed` stays inline
                        this handover and NEVER consults this field,
                        REQ-45b-10)
  state_profiles     -> empty (state leg; §4.5-d)
  state_argv_allow   -> deferred (state leg; §4.5-d)
  doctor_checks      -> deferred (per-NOS doctor leg; post-§4.5-b sub-handover,
                        unassigned -- cmd_doctor's image literal derives from
                        `default_image`, not from this leg, REQ-45b-11-ext)
  candidate.validate -> deferred (candidate-apply leg; BL-P2-4.5b-2)
  candidate.apply    -> deferred (candidate-apply leg; BL-P2-4.5b-2 -- the
                        FRR apply machinery stays in cassian_candidate)

Capability note: `interface_state` is deliberately NOT declared here -- its
collection is NOS-agnostic (Linux `ip -j link show` primitives) and stays
core; deny-by-default makes any accidental provider dispatch for it fail
loud. Token vocabulary below = the observation-seam kinds + operational
legs shipped by §4.5-b; alignment with the full §6-checklist token map
matures with the SONiC provider (§4.5-c onward).
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
from typing import TYPE_CHECKING, Any

# Justified `cassian_common` leg (REQ-45b-17): the ruled acyclic floor
# (design §3.2) hosting the NOS-neutral helpers the relocated FRR parse
# family reaches -- admitted symbols named here and asserted by
# tests/nos_leaf_import_proof.py.
from cassian_common import (
    _RE_IPV4_PREFIX,
    _RE_NEIGH_LINE,
    _canonical_community_token,
    _normalize_prefix,
)
from cassian_nos_types import (
    CandidateSpec,
    CapabilityDisposition,
    CollectTarget,
    NosProvider,
    Observation,
    ObservationRequest,
    StatusObservation,
    deferred_leg,
    impl,
)

if TYPE_CHECKING:  # annotation-only; no runtime import (REQ-45b-17)
    pass


# -------------------------
# Relocated FRR output-parse family (REQ-45b-21)
# -------------------------
# Byte-identical relocation from cassian_tests.py (v34 L433/451/487/620);
# one-line re-import shims stand at the old sites so cassian.py's facade and
# every importer are byte-untouched (shims owed removal at §4.5-c,
# BL-P2-4.5b-3). These parse NOS output into core-defined structures; they
# decide nothing (design §5).

def parse_frr_show_ip_route_prefixes(text: str) -> set[str]:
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

def parse_frr_show_ip_route_prefixes_json(raw: str) -> set[str]:
    """
    Parse `vtysh -c "show ip route json"` into a set of prefixes like "192.168.1.0/24".
    Returns empty set if raw isn't valid/expected JSON.
    """
    raw = (raw or "").strip()
    if not raw:
        return set()

    try:
        doc = json.loads(raw)
    except Exception:
        return set()

    prefixes: set[str] = set()

    # FRR typically returns keys as prefixes at the top level (e.g. "10.0.0.0/31": {...})
    # Some versions may wrap under "routes" or "routeTable"; handle a couple common shapes.
    if isinstance(doc, dict):
        if "routes" in doc and isinstance(doc["routes"], dict):
            route_dict = doc["routes"]
        else:
            route_dict = doc

        for k, v in route_dict.items():
            if not isinstance(k, str):
                continue
            # keep only things that look like prefixes
            try:
                ipaddress.ip_network(k, strict=False)
            except Exception:
                continue
            prefixes.add(k)

    return prefixes

def parse_frr_bgp_summary_neighbors_json(out: str) -> dict[str, dict[str, Any]]:
    """
    Parse FRR `show bgp summary json`.

    Observed schema (FRR):
      {
        "ipv4Unicast": {
          "peers": {
            "10.0.0.1": { "state": "Established", "pfxRcd": 1, "peerState": "OK", ... },
            ...
          }
        }
      }

    Returns:
      { "<neighbor_ip>": {"established": bool, "raw": "<state>"} }

    Notes:
      - We treat `state` as authoritative when present.
      - We only fall back to `peerState` / `pfxRcd` if `state` is missing, because
        `pfxRcd` can remain non-zero even after an admin shutdown (stale last-known).
    """
    import json

    if not out:
        return {}

    try:
        obj = json.loads(out)
    except Exception:
        return {}

    v4 = obj.get("ipv4Unicast")
    if not isinstance(v4, dict):
        return {}

    peers = v4.get("peers")
    if not isinstance(peers, dict):
        return {}

    res: dict[str, dict[str, Any]] = {}

    for nbr_ip, pdata in peers.items():
        if not isinstance(nbr_ip, str):
            continue
        if not _RE_NEIGH_LINE.match(nbr_ip + " "):
            continue

        established = False
        raw_state = ""

        if isinstance(pdata, dict):
            state = pdata.get("state")
            peer_state = pdata.get("peerState")
            pfx = pdata.get("pfxRcd")

            # Authoritative: `state` if present
            if isinstance(state, str) and state.strip():
                raw_state = state.strip()
                established = raw_state.lower().startswith("estab")
            else:
                # Fallback signals only if `state` is missing
                if isinstance(peer_state, str) and peer_state.strip().upper() == "OK":
                    established = True
                elif isinstance(pfx, int):
                    established = True
                elif isinstance(pfx, str) and pfx.isdigit():
                    established = True

        res[nbr_ip] = {"established": bool(established), "raw": raw_state}

    return res

def parse_frr_bgp_summary_neighbors(out: str) -> dict[str, dict[str, Any]]:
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


# -------------------------
# Observation collection seam (REQ-45b-4, B02)
# -------------------------
# `collect` is the ONE seam invariants/tests use to read FRR state. Each
# handler probes the NOS and normalizes its output into a core-owned
# `Observation`; none of them decides pass/fail (design §5). `data` carries
# the normalized payload core renders as `observed_state`; `evidence` carries
# the command, diagnostics, and the probe outcome (`probe_ok` -- NOS-neutral
# field name for what core's retry loops read as `vtysh_ok`).
#
# Ordering note (verified, §4.5-b): `observed_state`/`evidence` key ORDER is
# not observable -- `write_json_canonical` serializes with sort_keys=True
# (frozen policy) and `_format_observed_state_block` iterates
# sorted(observed_state.keys()). Key sets and values are what must be
# preserved byte-for-byte (REQ-45b-P2).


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


def _collect_bgp_session_up(rt, lab, node, req: ObservationRequest) -> Observation:
    """Probe + normalize FRR BGP summary for one declared neighbor."""
    neighbor = str(req.params.get("neighbor") or "").strip()
    cp = rt.exec(lab, node, ["vtysh", "-c", "show bgp summary json"], check=False)
    probe_ok = (getattr(cp, "returncode", 1) == 0)
    out = (cp.stdout or "") if hasattr(cp, "stdout") else ""

    observed_state_str: str = "Unknown"
    last_error: str = ""
    parse_error: str = ""
    peer_present: bool = False

    if probe_ok:
        try:
            data = json.loads(out or "{}")
            peers = None
            top_peers = data.get("peers")
            if isinstance(top_peers, dict):
                peers = top_peers
            else:
                v4u = data.get("ipv4Unicast")
                if isinstance(v4u, dict):
                    inner = v4u.get("peers")
                    if isinstance(inner, dict):
                        peers = inner
            if peers is None:
                for _, v in sorted(data.items()):
                    if isinstance(v, dict):
                        inner = v.get("peers")
                        if isinstance(inner, dict):
                            peers = inner
                            break
            if isinstance(peers, dict):
                p = peers.get(neighbor)
                if isinstance(p, dict):
                    peer_present = True
                    raw_state = p.get("state") or p.get("bgpState") or p.get("peerState")
                    if raw_state:
                        observed_state_str = str(raw_state)
                    reset_reason = p.get("lastResetReason")
                    if reset_reason:
                        last_error = str(reset_reason)
                else:
                    observed_state_str = "NotConfigured"
                    last_error = "neighbor not present in summary"
                    parse_error = "neighbor not present in summary"
            else:
                observed_state_str = "Unknown"
                last_error = "peers not found in summary"
                parse_error = "peers not found in summary"
        except Exception:
            observed_state_str = "Unknown"
            last_error = "vtysh output not parseable as JSON"
            parse_error = "vtysh output not parseable as JSON"
    else:
        observed_state_str = "Unknown"
        last_error = "vtysh command failed"
        parse_error = "vtysh command failed"

    # S1D2-S9-R2: output that is not JSON is no answer (probe_ok False).
    if _output_is_not_json(out):
        probe_ok = False
    return Observation(
        kind="bgp_session_up",
        data={
            "peer_present": peer_present,
            "state": observed_state_str,
            "last_error": last_error,
        },
        evidence={
            "cmd": "vtysh -c 'show bgp summary json'",
            "parse_error": parse_error,
            "returncode": getattr(cp, "returncode", None),
            "probe_ok": probe_ok,
        },
    )


# Kind -> handler. Migrated incrementally through §4.5-b WI-C3a..C3f; a kind
# absent here is not yet routed through the seam and still runs its
# pre-existing inline core path (not a second seam -- an unmigrated one).


# -------------------------
# BGP attribute-family collection handlers (WI-C3b, REQ-45b-4)
# -------------------------


def _collect_bgp_med_equals(rt, lab, node, req: ObservationRequest) -> Observation:
    """Probe + normalize FRR `show ip bgp <prefix> json` for bgp_med_equals."""
    norm_prefix = str(req.params.get("prefix") or "").strip()
    cp = rt.exec(
        lab,
        node,
        ["vtysh", "-c", f"show ip bgp {norm_prefix} json"],
        check=False,
        capture_output=True,
    )

    if isinstance(cp, str):
        out = cp
        rc = None
    else:
        out = getattr(cp, "stdout", "") or getattr(cp, "output", "") or ""
        if isinstance(out, (bytes, bytearray)):
            try:
                out = out.decode("utf-8", errors="replace")
            except Exception:
                out = str(out)
        rc = getattr(cp, "returncode", None)

    probe_ok = (rc in (0, None))

    parse_error = ""
    observed_med = None
    empty_first_doc = (str(out or "").strip() in ("", "{}"))

    try:
        doc = json.loads(str(out or "").strip()) if str(out or "").strip() else {}
        route_obj = None

        if isinstance(doc, dict):
            cand = doc.get(norm_prefix)
            if isinstance(cand, list) and cand:
                route_obj = cand[0]
            elif isinstance(cand, dict):
                route_obj = cand
            elif (
                doc.get("prefix") is not None
                and (_normalize_prefix(str(doc.get("prefix"))) or str(doc.get("prefix"))) == norm_prefix
            ):
                route_obj = doc
            else:
                routes = doc.get("routes")
                if isinstance(routes, dict):
                    cand = routes.get(norm_prefix)
                    if isinstance(cand, list) and cand:
                        route_obj = cand[0]
                    elif isinstance(cand, dict):
                        route_obj = cand
                    else:
                        for k, v in routes.items():
                            nk = _normalize_prefix(str(k)) or str(k)
                            if nk != norm_prefix:
                                continue
                            if isinstance(v, list) and v:
                                route_obj = v[0]
                                break
                            if isinstance(v, dict):
                                route_obj = v
                                break
                if route_obj is None:
                    for k, v in doc.items():
                        nk = _normalize_prefix(str(k)) or str(k)
                        if nk != norm_prefix:
                            continue
                        if isinstance(v, list) and v:
                            route_obj = v[0]
                            break
                        if isinstance(v, dict):
                            route_obj = v
                            break
        else:
            raise ValueError("unexpected_bgp_prefix_json_shape")

        if not isinstance(route_obj, dict):
            parse_error = "prefix not present in bgp json"
        else:
            for key in ("med", "metric"):
                val = route_obj.get(key)
                if val is None or str(val).strip() == "":
                    continue
                try:
                    observed_med = int(val)
                    break
                except Exception:
                    continue

            if observed_med is None:
                paths = route_obj.get("paths")
                if isinstance(paths, list):
                    for path in paths:
                        if not isinstance(path, dict):
                            continue
                        for key in ("med", "metric"):
                            val = path.get(key)
                            if val is None or str(val).strip() == "":
                                continue
                            try:
                                observed_med = int(val)
                                break
                            except Exception:
                                continue
                        if observed_med is not None:
                            break

            if observed_med is None:
                parse_error = "med not present in bgp json"
    except Exception as e:
        parse_error = str(e)


    observed_state = {
        "norm_prefix": norm_prefix,
        "observed_med": observed_med,
    }
    evidence = {
        "cmd": f"vtysh -c 'show ip bgp {norm_prefix} json'",
        "rc": rc,
        "parse_error": parse_error,
        "empty_first_doc": empty_first_doc,
    }

    # S1D2-S9-R2: output that is not JSON is no answer (probe_ok False).
    if _output_is_not_json(out):
        probe_ok = False
    return Observation(
        kind="bgp_med_equals",
        data=observed_state,
        evidence=dict(evidence, probe_ok=probe_ok),
    )


def _collect_bgp_localpref_equals(rt, lab, node, req: ObservationRequest) -> Observation:
    """Probe + normalize FRR `show ip bgp <prefix> json` for bgp_localpref_equals."""
    prefix = str(req.params.get("prefix") or "").strip()

    cp = rt.exec(lab, node, ["vtysh", "-c", f"show ip bgp {prefix} json"], check=False)
    out = cp.stdout or ""
    rc = cp.returncode
    if isinstance(out, (bytes, bytearray)):
        try:
            out = out.decode("utf-8", errors="replace")
        except Exception:
            out = str(out)

    probe_ok = (rc == 0)

    parse_error = ""
    observed_localpref = None
    try:
        doc = json.loads(str(out or "").strip()) if str(out or "").strip() else {}
        route_obj = None
        if isinstance(doc, dict):
            cand = doc.get(prefix)
            if isinstance(cand, list) and cand:
                route_obj = cand[0]
            elif isinstance(cand, dict):
                route_obj = cand
            elif (
                doc.get("prefix") is not None
                and (_normalize_prefix(str(doc.get("prefix"))) or str(doc.get("prefix"))) == prefix
            ):
                route_obj = doc
            else:
                routes = doc.get("routes")
                if isinstance(routes, dict):
                    cand = routes.get(prefix)
                    if isinstance(cand, list) and cand:
                        route_obj = cand[0]
                    elif isinstance(cand, dict):
                        route_obj = cand
                    else:
                        for k, v in routes.items():
                            nk = _normalize_prefix(str(k)) or str(k)
                            if nk != prefix:
                                continue
                            if isinstance(v, list) and v:
                                route_obj = v[0]
                                break
                            if isinstance(v, dict):
                                route_obj = v
                                break
                if route_obj is None:
                    for k, v in doc.items():
                        nk = _normalize_prefix(str(k)) or str(k)
                        if nk != prefix:
                            continue
                        if isinstance(v, list) and v:
                            route_obj = v[0]
                            break
                        if isinstance(v, dict):
                            route_obj = v
                            break
        else:
            raise ValueError("unexpected_bgp_prefix_json_shape")

        if not isinstance(route_obj, dict):
            parse_error = "prefix not present in bgp json"
        else:
            for key in ("locPrf", "localpref", "localPref", "local_preference"):
                val = route_obj.get(key)
                if val is None or str(val).strip() == "":
                    continue
                try:
                    observed_localpref = int(val)
                    break
                except Exception:
                    continue

            if observed_localpref is None:
                paths = route_obj.get("paths")
                if isinstance(paths, list):
                    for path in paths:
                        if not isinstance(path, dict):
                            continue
                        for key in ("locPrf", "localpref", "localPref", "local_preference"):
                            val = path.get(key)
                            if val is None or str(val).strip() == "":
                                continue
                            try:
                                observed_localpref = int(val)
                                break
                            except Exception:
                                continue
                        if observed_localpref is not None:
                            break

            if observed_localpref is None:
                parse_error = "localpref not present in bgp json"
    except Exception as e:
        parse_error = str(e)


    observed_state = {
        "norm_prefix": prefix,
        "observed_localpref": observed_localpref,
    }
    evidence = {
        "cmd": f"vtysh -c 'show ip bgp {prefix} json'",
        "rc": rc,
        "parse_error": parse_error,
    }

    # S1D2-S9-R2: output that is not JSON is no answer (probe_ok False).
    if _output_is_not_json(out):
        probe_ok = False
    return Observation(
        kind="bgp_localpref_equals",
        data=observed_state,
        evidence=dict(evidence, probe_ok=probe_ok),
    )


def _collect_bgp_community(rt, lab, node, req: ObservationRequest) -> Observation:
    """Probe + normalize FRR `show ip bgp <prefix> json` for bgp_community."""
    prefix = str(req.params.get("prefix") or "").strip()

    cp = rt.exec(lab, node, ["vtysh", "-c", f"show ip bgp {prefix} json"], check=False)
    out = cp.stdout or ""
    rc = cp.returncode
    if isinstance(out, (bytes, bytearray)):
        try:
            out = out.decode("utf-8", errors="replace")
        except Exception:
            out = str(out)

    probe_ok = (rc == 0)

    parse_error = ""
    route_present = False
    observed_tokens = []
    empty_first_doc = False
    try:
        _s = str(out or "").strip()
        doc = json.loads(_s) if _s else {}
        if isinstance(doc, dict) and not doc:
            empty_first_doc = True
        route_obj = None
        if isinstance(doc, dict):
            cand = doc.get(prefix)
            if isinstance(cand, list) and cand:
                route_obj = cand[0]
            elif isinstance(cand, dict):
                route_obj = cand
            elif (
                doc.get("prefix") is not None
                and (_normalize_prefix(str(doc.get("prefix"))) or str(doc.get("prefix"))) == prefix
            ):
                route_obj = doc
            else:
                routes = doc.get("routes")
                if isinstance(routes, dict):
                    cand = routes.get(prefix)
                    if isinstance(cand, list) and cand:
                        route_obj = cand[0]
                    elif isinstance(cand, dict):
                        route_obj = cand
                    else:
                        for k, v in routes.items():
                            nk = _normalize_prefix(str(k)) or str(k)
                            if nk != prefix:
                                continue
                            if isinstance(v, list) and v:
                                route_obj = v[0]
                                break
                            if isinstance(v, dict):
                                route_obj = v
                                break
                if route_obj is None:
                    for k, v in doc.items():
                        nk = _normalize_prefix(str(k)) or str(k)
                        if nk != prefix:
                            continue
                        if isinstance(v, list) and v:
                            route_obj = v[0]
                            break
                        if isinstance(v, dict):
                            route_obj = v
                            break
        else:
            raise ValueError("unexpected_bgp_prefix_json_shape")

        if isinstance(route_obj, dict):
            route_present = True
            observed_tokens = _route_communities(route_obj)
    except Exception as e:
        parse_error = str(e)


    observed_state = {
        "norm_prefix": prefix,
        "route_present": route_present,
        "observed_communities": sorted({_canonical_community_token(t) for t in observed_tokens}),
    }
    evidence = {
        "cmd": f"vtysh -c 'show ip bgp {prefix} json'",
        "rc": rc,
        "parse_error": parse_error,
        "empty_first_doc": empty_first_doc,
    }

    # S1D2-S9-R2: output that is not JSON is no answer (probe_ok False).
    if _output_is_not_json(out):
        probe_ok = False
    return Observation(
        kind="bgp_community",
        data=observed_state,
        evidence=dict(evidence, probe_ok=probe_ok),
    )


def _collect_bgp_as_path(rt, lab, node, req: ObservationRequest) -> Observation:
    """Probe + normalize FRR `show ip bgp <prefix> json` for bgp_as_path."""
    prefix = str(req.params.get("prefix") or "").strip()

    cp = rt.exec(lab, node, ["vtysh", "-c", f"show ip bgp {prefix} json"], check=False)
    out = cp.stdout or ""
    rc = cp.returncode
    if isinstance(out, (bytes, bytearray)):
        try:
            out = out.decode("utf-8", errors="replace")
        except Exception:
            out = str(out)

    probe_ok = (rc == 0)

    parse_error = ""
    route_present = False
    observed_path = ""
    empty_first_doc = False
    try:
        _s = str(out or "").strip()
        doc = json.loads(_s) if _s else {}
        if isinstance(doc, dict) and not doc:
            empty_first_doc = True
        route_obj = None
        if isinstance(doc, dict):
            cand = doc.get(prefix)
            if isinstance(cand, list) and cand:
                route_obj = cand[0]
            elif isinstance(cand, dict):
                route_obj = cand
            elif (
                doc.get("prefix") is not None
                and (_normalize_prefix(str(doc.get("prefix"))) or str(doc.get("prefix"))) == prefix
            ):
                route_obj = doc
            else:
                routes = doc.get("routes")
                if isinstance(routes, dict):
                    cand = routes.get(prefix)
                    if isinstance(cand, list) and cand:
                        route_obj = cand[0]
                    elif isinstance(cand, dict):
                        route_obj = cand
                    else:
                        for k, v in routes.items():
                            nk = _normalize_prefix(str(k)) or str(k)
                            if nk != prefix:
                                continue
                            if isinstance(v, list) and v:
                                route_obj = v[0]
                                break
                            if isinstance(v, dict):
                                route_obj = v
                                break
                if route_obj is None:
                    for k, v in doc.items():
                        nk = _normalize_prefix(str(k)) or str(k)
                        if nk != prefix:
                            continue
                        if isinstance(v, list) and v:
                            route_obj = v[0]
                            break
                        if isinstance(v, dict):
                            route_obj = v
                            break
        else:
            raise ValueError("unexpected_bgp_prefix_json_shape")

        if isinstance(route_obj, dict):
            route_present = True
            observed_path = _route_as_path(route_obj)
    except Exception as e:
        parse_error = str(e)


    observed_state = {
        "norm_prefix": prefix,
        "route_present": route_present,
        "observed_as_path": observed_path,
    }
    evidence = {
        "cmd": f"vtysh -c 'show ip bgp {prefix} json'",
        "rc": rc,
        "parse_error": parse_error,
        "empty_first_doc": empty_first_doc,
    }

    # S1D2-S9-R2: output that is not JSON is no answer (probe_ok False).
    if _output_is_not_json(out):
        probe_ok = False
    return Observation(
        kind="bgp_as_path",
        data=observed_state,
        evidence=dict(evidence, probe_ok=probe_ok),
    )




# -------------------------
# Route-family collection handlers (WI-C3c, REQ-45b-4)
# -------------------------
# One observation serves both members of each pair; the present/absent flip is
# a core predicate decision, never a provider one (design §5).


def _collect_route_prefix_table(rt, lab, node, req: ObservationRequest) -> Observation:
    """Probe + normalize FRR routing state for route_present, route_absent."""
    norm_prefix = str(req.params.get("prefix") or "").strip()
    # BL-P2-4.5c-244 (REQ-45E-9, rule B04): FRR's read is the IPv4 RIB only. An IPv6
    # prefix is an explicit collection failure, as on SONiC (cassian_nos_sonic
    # _sonic_collect_route_table): no read is issued and the read is not vouched for.
    try:
        _is_v6 = ipaddress.ip_network(norm_prefix, strict=False).version == 6
    except ValueError:
        _is_v6 = False
    if _is_v6:
        return Observation(
            kind=req.kind,
            data={"norm_prefix": norm_prefix, "present": False, "observed_prefixes": []},
            evidence=dict({"cmd": "", "rc": None,
                           "parse_error": "IPv6 prefix unsupported on frr (IPv4 RIB read only)"},
                          probe_ok=False),
        )
    cp = rt.exec(
        lab,
        node,
        ["vtysh", "-c", "show ip route json"],
        check=False,
        capture_output=True,
    )

    if isinstance(cp, str):
        out = cp
        rc = None
    else:
        out = getattr(cp, "stdout", "") or getattr(cp, "output", "") or ""
        if isinstance(out, (bytes, bytearray)):
            try:
                out = out.decode("utf-8", errors="replace")
            except Exception:
                out = str(out)
        rc = getattr(cp, "returncode", None)

    probe_ok = (rc in (0, None))

    observed_prefixes = parse_frr_show_ip_route_prefixes_json(str(out or ""))
    present = norm_prefix in set(observed_prefixes or [])


    observed_state = {
        "norm_prefix": norm_prefix,
        "present": present,
        "observed_prefixes": list(observed_prefixes or []),
    }
    evidence = {
        "cmd": "vtysh -c 'show ip route json'",
        "rc": rc,
    }

    # S1D2-S9-R2: output that is not JSON is no answer (probe_ok False).
    if _output_is_not_json(out):
        probe_ok = False
    return Observation(
        kind=req.kind,
        data=observed_state,
        evidence=dict(evidence, probe_ok=probe_ok),
    )


def _collect_route_prefix(rt, lab, node, req: ObservationRequest) -> Observation:
    """REQ-45D-2 / LD-45D-1: FRR's route_prefix read, moved out of the engine.

    The read and its output handling are the engine's former run_route_prefix_test
    lines, unchanged in behaviour: the kernel FIB read for the prefix, the IP
    version taken from the prefix (4 when it does not parse), str / bytes /
    stdout / output normalisation as before. The presence rule (present <=>
    non-empty) stays core: this handler hands core the non-empty output lines.
    probe_ok is False when `ip` exits non-zero, which is no answer (S1D2-S9-R1;
    Stage-1 gap item (d)(2) WI-15 script 1a); until then it was True on every
    completed read, as REQ-45D-2 moved it from the engine. parse_error is "" on
    an answer and names the exit otherwise: FRR's route_prefix output is not
    parsed. The keys
    are the core's route_prefix contract (ruling (B) of 2026-10-01), shared with
    SONiC's handler.
    """
    prefix = str(req.params.get("prefix") or "").strip()
    try:
        ipver = ipaddress.ip_network(prefix, strict=False).version
    except Exception:
        ipver = 4

    ip_cmd = ["ip", f"-{ipver}", "route", "show", prefix]
    cp = rt.exec(lab, node, ip_cmd, check=False, capture_output=True)

    if isinstance(cp, str):
        out = cp
        rc = None
    else:
        out = ""
        if hasattr(cp, "stdout") and cp.stdout is not None:
            out = cp.stdout
        elif hasattr(cp, "output") and cp.output is not None:
            out = cp.output
        if isinstance(out, (bytes, bytearray)):
            try:
                out = out.decode("utf-8", errors="replace")
            except Exception:
                out = str(out)
        rc = getattr(cp, "returncode", None)

    out = str(out or "")
    routes = [ln.strip() for ln in out.splitlines() if ln.strip()]
    return Observation(
        kind=req.kind,
        data={"prefix": prefix, "routes": routes},
        evidence=dict({"cmd": " ".join(ip_cmd), "rc": rc,
                       "parse_error": "" if rc in (0, None) else f"ip exited {rc}"},
                      probe_ok=(rc in (0, None))),
    )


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


def _collect_advertised_routes(rt, lab, node, req: ObservationRequest) -> Observation:
    """Probe + normalize FRR routing state for route_advertised_to, route_not_advertised_to.

    With `sessions` in the request, which core puts there for a must-not only (LD-I), the read is the node's session list
    and not a neighbour's advertised routes."""
    if req.params.get("sessions"):
        cp = rt.exec(lab, node, ["vtysh", "-c", "show bgp summary json"], check=False)
        out = cp.stdout or ""
        if isinstance(out, (bytes, bytearray)):
            out = out.decode("utf-8", errors="replace")
        established, parse_error = _established_sessions(cp.returncode, out)
        return Observation(
            kind=req.kind,
            data={"established": established},
            evidence={"cmd": "vtysh -c 'show bgp summary json'", "rc": cp.returncode, "parse_error": parse_error,
                      "probe_ok": not parse_error},
        )
    peer_ip = str(req.params.get("peer_ip") or "").strip()
    prefix = str(req.params.get("prefix") or "").strip()

    cp = rt.exec(
        lab,
        node,
        ["vtysh", "-c", f"show ip bgp neighbor {peer_ip} advertised-routes json"],
        check=False,
    )
    out = cp.stdout or ""
    rc = cp.returncode
    if isinstance(out, (bytes, bytearray)):
        try:
            out = out.decode("utf-8", errors="replace")
        except Exception:
            out = str(out)

    list_state, advertised_prefixes, parse_error = _advertised_reply(rc, out)

    present = prefix in advertised_prefixes


    observed_state = {
        "norm_prefix": prefix,
        "present": present,
        "advertised_prefixes": advertised_prefixes,
    }
    evidence = {
        "cmd": f"vtysh -c 'show ip bgp neighbor {peer_ip} advertised-routes json'",
        "rc": rc,
        "parse_error": parse_error,
    }

    return Observation(
        kind=req.kind,
        data=observed_state,
        evidence=dict(evidence, probe_ok=(list_state == "list"), list_state=list_state),
    )




# -------------------------
# EVPN-family collection handlers (WI-C3d, REQ-45b-4)
# -------------------------


# §4.5-e addendum 01, rule B27 (REQ-45E-82, -84, -86; ruling 45E-S23-R3): FRR's EVPN neighbour read, defined once.
# The session check below and `wait_for_bgp`'s EVPN leg (`cassian_tests`, rule B28) both take a peer as up only when
# this read shows the EVPN family negotiated; both import the argv and the reader from here.
_FRR_EVPN_NEGOTIATED = "advertisedAndReceived"
# The capability values a neighbour read can give (row 84): the name of the one key that reads true under
# `neighborCapabilities.multiprotocolExtensions.l2VpnEvpn`; `absent` when the read answered and shows no EVPN family
# there; `no-answer` when the read gave no answer (row 86). An entry with no neighbour read carries `not-read`.
_FRR_EVPN_CAPABILITY_VALUES = ("advertisedAndReceived", "advertised", "received")
_FRR_EVPN_NO_ANSWER = "no-answer"


def _frr_evpn_neighbor_argv(peer_ip: str) -> "list[str]":
    """The neighbour read for one peer (REQ-45E-82): `show bgp neighbors <ip> json`."""
    return ["vtysh", "-c", f"show bgp neighbors {peer_ip} json"]


def _frr_evpn_capability_value(rc: "Any", raw: "Any", peer_ip: str) -> str:
    """The EVPN capability value of one neighbour read (REQ-45E-82, -84; rule B27; 45E-S23-R3).

    NO ANSWER (row 86): a return code other than 0 or None, or output that is not a JSON object (nothing printed,
    only white space, output that is not JSON, or JSON that is not an object) gives `no-answer`, never `absent`.
    As FRR's collector reads a return code of None (an `exec` that returned text) as an answer, so does this.

    SHAPE: the read is an object keyed by the peer's address; under `neighborCapabilities.multiprotocolExtensions`
    each address family is an object whose one key reads true -- `{"advertisedAndReceived": true}` for a negotiated
    family, `{"advertised": true}` when only this node sends it. Read at that path only: the same read carries a
    second `l2VpnEvpn` object under another capability, which is not the signal. Returns that key's name, or
    `absent` when the read answered and shows no EVPN family at that path.

    COVERAGE LIMIT (PBE-P2-8; 45E-S21-R7): the lab-free legs give this reader the shape the SONiC guest's FRR 8.5.4
    printed (tests/fixtures/sonic-4_5e-add01/, probe record 01 §6.3); FRR 10.7.1's own shape is read by the live
    proof (rows 82, 101). Another shape would read `absent`, and the check would fail loudly rather than pass.
    """
    if rc not in (0, None):
        return _FRR_EVPN_NO_ANSWER
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", errors="replace")
    try:
        doc = json.loads(str(raw or "").strip())
    except Exception:
        return _FRR_EVPN_NO_ANSWER
    if not isinstance(doc, dict):
        return _FRR_EVPN_NO_ANSWER
    entry = doc.get(peer_ip)
    caps = entry.get("neighborCapabilities") if isinstance(entry, dict) else None
    fams = caps.get("multiprotocolExtensions") if isinstance(caps, dict) else None
    fam = fams.get("l2VpnEvpn") if isinstance(fams, dict) else None
    if isinstance(fam, dict):
        for value in _FRR_EVPN_CAPABILITY_VALUES:
            if fam.get(value) is True:
                return value
    return "absent"


def _frr_exec_output(cp: "Any") -> "tuple[Any, str]":
    """(return code, stdout) of one `rt.exec`, as `_collect_evpn_bgp_summary` reads its summary read."""
    if isinstance(cp, str):
        return None, cp
    out = getattr(cp, "stdout", "") or getattr(cp, "output", "") or ""
    if isinstance(out, (bytes, bytearray)):
        try:
            out = out.decode("utf-8", errors="replace")
        except Exception:
            out = str(out)
    return getattr(cp, "returncode", None), out


def _frr_evpn_neighbor_read(rt, lab, node, peer_ip: str) -> "tuple[Any, str, str]":
    """Rule B27's neighbour read (REQ-45E-82) for the address or interface name `peer_ip`, as the summary keys it: (its
    return code, the capability value, and, where it gave no answer, a reason that names the read and the peer)."""
    rc, out = _frr_exec_output(rt.exec(
        lab,
        node,
        _frr_evpn_neighbor_argv(peer_ip),
        check=False,
        capture_output=True,
    ))
    value = _frr_evpn_capability_value(rc, out, peer_ip)
    if value != _FRR_EVPN_NO_ANSWER:
        return rc, value, ""
    if rc not in (0, None):
        return rc, value, f"`vtysh` exited {rc} reading the EVPN neighbour {peer_ip}"
    if not str(out or "").strip():
        return rc, value, f"the EVPN neighbour read for {peer_ip} printed nothing"
    return rc, value, f"the EVPN neighbour read for {peer_ip} printed output that is not a JSON object"


def _collect_evpn_bgp_summary(rt, lab, node, req: ObservationRequest) -> Observation:
    """Probe + normalize FRR EVPN state for evpn_bgp_session_up.

    §4.5-e addendum 01, rule B27 (REQ-45E-82, -84, -86; 45E-S23-R3), as rule B23 reads it on SONiC: one entry per
    listed peer, FRR's keys (`neighbor`, `peerName`, `state`, `node`) and `l2VpnEvpn`. The requested peer is matched
    as before: an entry whose `peerName` equals `peer`, else one whose `neighbor` is in `peer_ips`. For a matched entry
    whose `state` is `Established` the collector makes the neighbour read for the address the summary keys it by;
    `present` is true only when that read shows `advertisedAndReceived` (row 82). Every other entry carries `not-read`
    (row 84). An entry's `state` is the summary's FSM state, unchanged. No neighbour read is made unless the summary
    read's return code is 0 or None.

    NO ANSWER (row 86; 45E-S14-R2, -R3 applied to FRR's half): a neighbour read with no answer is a collection
    failure -- `probe_ok` False, `present` False, `evidence.rc` the summary read's, the entries kept, the entry's
    `l2VpnEvpn` `no-answer`, and a reason that names the read and the peer. The summary read's handling is unchanged.

    ONE NEIGHBOUR (Phase 2 pre-main repairs WI-8, REQ-PMR-14; B27; LD-K). A request with `neighbor`, an address or an
    interface name that a summary gave, makes that one neighbour read and no other: `present` where it shows the family
    negotiated, `l2VpnEvpn` the value read. Core asks so for a must-not only, and decides for which sessions.
    """
    _neighbor = str(req.params.get("neighbor") or "").strip()
    if _neighbor:
        _rc, _value, _why = _frr_evpn_neighbor_read(rt, lab, node, _neighbor)
        return Observation(
            kind=req.kind,
            data={"neighbor": _neighbor, "present": _value == _FRR_EVPN_NEGOTIATED, "l2VpnEvpn": _value},
            evidence={"cmd": f"vtysh -c 'show bgp neighbors {_neighbor} json'", "rc": _rc, "parse_error": _why,
                      "probe_ok": not _why},
        )
    _peer_ips = set(req.params.get("peer_ips") or [])
    # Expectation set derived CORE-side from topology fields (design §5:
    # expectation-derivation is the invariant side and stays core); the
    # provider only parses NOS output and matches against it.
    peer = str(req.params.get("peer") or "").strip()
    cp = rt.exec(
        lab,
        node,
        ["vtysh", "-c", "show bgp l2vpn evpn summary json"],
        check=False,
        capture_output=True,
    )

    if isinstance(cp, str):
        out = cp
        rc = None
    else:
        out = getattr(cp, "stdout", "") or getattr(cp, "output", "") or ""
        if isinstance(out, (bytes, bytearray)):
            try:
                out = out.decode("utf-8", errors="replace")
            except Exception:
                out = str(out)
        rc = getattr(cp, "returncode", None)

    probe_ok = (rc in (0, None))

    evidence_entries: list = []
    parse_error: str = ""
    present: bool = False
    _no_answer: dict = {}

    try:
        doc = json.loads(str(out or "").strip()) if str(out or "").strip() else {}
        peers = {}
        if isinstance(doc, dict):
            peers = doc.get("peers", {})
            if not isinstance(peers, dict):
                peers = {}
        else:
            raise ValueError("unexpected_evpn_bgp_summary_json_shape")

        for nbr_ip, pdata in peers.items():
            if not isinstance(pdata, dict):
                continue
            rec = {
                "neighbor": str(nbr_ip or "").strip(),
                "peerName": str(pdata.get("peerName") or "").strip(),
                "state": str(pdata.get("state") or "").strip(),
                "node": node,
                "l2VpnEvpn": "not-read",
            }
            evidence_entries.append(rec)
            if rec["state"].lower() != "established":
                continue
            if rec["peerName"] == peer:
                matched = True
            elif rec["neighbor"] in _peer_ips:
                matched = True
            else:
                matched = False
            if matched and probe_ok:
                # Rule B27 (REQ-45E-82): the family must be negotiated, read for the address the summary keys it by.
                _, rec["l2VpnEvpn"], _why = _frr_evpn_neighbor_read(rt, lab, node, rec["neighbor"])
                if _why:
                    _no_answer[rec["neighbor"]] = _why
                elif rec["l2VpnEvpn"] == _FRR_EVPN_NEGOTIATED:
                    present = True
    except Exception as e:
        parse_error = str(e)

    # Row 86 (45E-S14-R2): a neighbour read with no answer is a collection failure with its own reason.
    for _nbr in sorted(_no_answer):
        parse_error = _no_answer[_nbr]
        present = False
        probe_ok = False
        break

    evidence_entries = sorted(
        evidence_entries,
        key=lambda x: (
            str(x.get("neighbor") or ""),
            str(x.get("peerName") or ""),
            str(x.get("state") or ""),
            str(x.get("node") or ""),
        ),
    )


    observed_state = {
        "peer": peer,
        "present": present,
        "neighbors": evidence_entries,
    }
    evidence = {
        "cmd": "vtysh -c 'show bgp l2vpn evpn summary json'",
        "rc": rc,
        "parse_error": parse_error,
        "neighbors": evidence_entries,
    }

    # S1D2-S9-R2: output that is not JSON is no answer (probe_ok False).
    if _output_is_not_json(out):
        probe_ok = False
    return Observation(
        kind=req.kind,
        data=observed_state,
        evidence=dict(evidence, probe_ok=probe_ok),
    )


_RE_EVPN_ROUTE_TYPE_DIGITS = re.compile(r"[0-9]+")


def _evpn_route_type_int(value):
    """§4.5-e WI-5, rule B07 (REQ-45E-21): the canonical `route_type` of an EVPN route entry.

    An int is used as is; a string of ASCII digits is converted with int(); any other
    value stays as received. The provider normalises; the engine's dedup and sort code
    is unchanged (scope rule 3).
    """
    if isinstance(value, str) and _RE_EVPN_ROUTE_TYPE_DIGITS.fullmatch(value):
        return int(value)
    return value


def _collect_evpn_routes(rt, lab, node, req: ObservationRequest) -> Observation:
    """Probe + normalize FRR EVPN state for evpn_mac_route_present, evpn_mac_route_absent, evpn_mac_route_valid,
    evpn_vni_route_present.

    §4.5-e WI-5, rule B08 (REQ-45E-25): for `evpn_mac_route_valid` the observation also carries `valid`, true iff
    some path of a type-2 route matching the test's (`mac`, `vni`) has `valid` true. The other kinds' observation
    is unchanged (REQ-45E-47).
    """
    mac = str(req.params.get("mac") or "").strip().lower()
    vni_i = req.params.get("vni_i")
    cp = rt.exec(
        lab,
        node,
        ["vtysh", "-c", "show bgp l2vpn evpn route json"],
        check=False,
        capture_output=True,
    )

    if isinstance(cp, str):
        out = cp
        rc = None
    else:
        out = getattr(cp, "stdout", "") or getattr(cp, "output", "") or ""
        if isinstance(out, (bytes, bytearray)):
            try:
                out = out.decode("utf-8", errors="replace")
            except Exception:
                out = str(out)
        rc = getattr(cp, "returncode", None)

    probe_ok = (rc in (0, None))

    raw = str(out or "").strip()
    evidence_entries: list = []
    present = False
    valid = False
    parse_error = ""

    def _append_entry(mac_val, vni_val, state_val):
        nonlocal present
        rec = {
            "mac": str(mac_val or "").strip().lower(),
            "vni": vni_val,
            "route_type": state_val,
            "node": node,
        }
        if req.kind in ("evpn_mac_route_present", "evpn_mac_route_absent", "evpn_mac_route_valid") and not rec["mac"]:
            return
        evidence_entries.append(rec)
        if req.kind == "evpn_vni_route_present":
            if rec["vni"] == vni_i:
                present = True
        else:
            if rec["mac"] == mac and rec["vni"] == vni_i:
                if state_val is None or str(state_val).lower() in ("2", "2-evpn", "macip", "type2"):
                    present = True

    try:
        doc = json.loads(raw) if raw else {}
        seen = set()

        if isinstance(doc, dict):
            for rd_key, rd_val in doc.items():
                if rd_key in ("numPrefix", "numPaths"):
                    continue
                if not isinstance(rd_val, dict):
                    continue

                vni_ctx = None
                m_rt = re.search(r"RT:\d+:(\d+)", json.dumps(rd_val), flags=re.IGNORECASE)
                if m_rt:
                    try:
                        vni_ctx = int(m_rt.group(1))
                    except Exception:
                        vni_ctx = None

                for prefix_key, prefix_val in rd_val.items():
                    if prefix_key == "rd":
                        continue
                    if not isinstance(prefix_val, dict):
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
                            for key in ("vni",):
                                val = entry.get(key)
                                if val is None or str(val).strip() == "":
                                    continue
                                try:
                                    vni_val = int(val)
                                    break
                                except Exception:
                                    continue
                            if vni_val is None:
                                vni_val = vni_ctx

                            state_val = entry.get("routeType")
                            if state_val is None:
                                state_val = entry.get("type")
                            if isinstance(state_val, str):
                                state_val = state_val.strip()
                            # §4.5-e WI-5, rule B07 (REQ-45E-21; BL-P2-4.5c-43): `route_type` is an int.
                            # A string of digits is converted; any other value stays as received.
                            state_val = _evpn_route_type_int(state_val)

                            if req.kind == "evpn_vni_route_present" and vni_val is None:
                                continue
                            if req.kind in ("evpn_mac_route_present", "evpn_mac_route_absent", "evpn_mac_route_valid") and not mac_val:
                                continue

                            # §4.5-e WI-5, rule B08 (REQ-45E-25): a path marked valid on a type-2 route matching the
                            # test's (mac, vni). Read before the per-route dedup below: one route's paths share a signature.
                            if (
                                req.kind == "evpn_mac_route_valid"
                                and mac_val == mac
                                and vni_val == vni_i
                                and (state_val is None or str(state_val).lower() in ("2", "2-evpn", "macip", "type2"))
                                and entry.get("valid") is True
                            ):
                                valid = True

                            sig = (mac_val, vni_val, state_val, node)
                            if sig in seen:
                                continue
                            seen.add(sig)
                            _append_entry(mac_val, vni_val, state_val)
        else:
            raise ValueError("unexpected_evpn_json_shape")

    except Exception as e:
        parse_error = str(e)


    observed_state = {
        "mac": mac,
        "vni_i": vni_i,
        "present": present,
        "evidence_entries": evidence_entries,
    }
    if req.kind == "evpn_mac_route_valid":
        observed_state["valid"] = valid
    evidence = {
        "cmd": "vtysh -c 'show bgp l2vpn evpn route json'",
        "rc": rc,
        "parse_error": parse_error,
    }

    # S1D2-S9-R2: output that is not JSON is no answer (probe_ok False).
    if _output_is_not_json(out):
        probe_ok = False
    return Observation(
        kind=req.kind,
        data=observed_state,
        evidence=dict(evidence, probe_ok=probe_ok),
    )




# -------------------------
# Supplementary EVPN text-mode collection handler (§4.5-c WI-7, REQ-45C-14)
# -------------------------
# Migrated out of `run_invariant_test` under the LD-45C-1 ruling: a second
# ObservationRequest of a distinct kind, issued core-side only when the JSON
# leg yields no matching route. Composition and the misuse exit stay core.

_EVPN_TEXT_EXCERPT_CHARS = 2000

_RE_EVPN_MAC_ROUTE_TEXT = re.compile(
    r"\[2\]:\[0\]:\[48\]:\[([0-9a-f:]{17})\]", re.IGNORECASE
)

# §4.5-e WI-5, rule B08 (REQ-45E-25): an EVPN prefix on a text line, and a type-2 MAC prefix with or without an
# IP suffix. FRR 10.7.1 prints the prefix on every path line (session-5 capture; 45E-S5-R1).
_RE_EVPN_PREFIX_TEXT = re.compile(r"\[[0-9]+\]:\S*")
_RE_EVPN_MAC_PREFIX_TEXT = re.compile(r"\[2\]:\[0\]:\[48\]:\[([0-9a-f:]{17})\](?::\[|$)", re.IGNORECASE)


def _collect_evpn_routes_text(rt, lab, node, req: ObservationRequest) -> Observation:
    """Supplementary text-mode EVPN MAC-route probe (REQ-45C-14, LD-45C-1).

    Issued core-side only when the JSON leg yields no matching route. Parses
    the text form into NOS-neutral records and decides nothing: composition of
    `evidence_entries` / `present`, the `parse_error` merge, and the rc-gated
    misuse exit all stay core (design §5). The probe returncode travels in
    `evidence`; this leg raises no control-flow exit.

    Coverage limit (PBE-P2-8): the pattern recognises EVPN route-type 2 (MAC)
    entries only. Route-type 3/5 text forms are not parsed here, and
    `evpn_vni_route_present` does not route to this leg -- it has no text
    fallback, matching the pre-migration core block, which gated on
    `inv_type in ("evpn_mac_route_present", "evpn_mac_route_absent")`.

    §4.5-e WI-5, rule B08 (REQ-45E-25): when the request asks for validity (`evpn_mac_route_valid`), the leg also
    returns `valid_macs`, the MACs of `[2]:[0]:[48]:[<mac>]` prefixes, with or without an IP suffix, that hold a
    valid path. A line whose first four characters contain `*` is a valid path; it belongs to the prefix on that
    line or, when the line carries none, to the last prefix above it in the same `Route Distinguisher:` block.
    The VNI is the test's. A request without validity is answered as before (REQ-45E-47).
    """
    vni_i = req.params.get("vni_i")
    want_valid = bool(req.params.get("validity"))
    cp = rt.exec(
        lab,
        node,
        ["vtysh", "-c", "show bgp l2vpn evpn route"],
        check=False,
        capture_output=True,
    )

    if isinstance(cp, str):
        out = cp
        rc = None
    else:
        out = getattr(cp, "stdout", "") or getattr(cp, "output", "") or ""
        if isinstance(out, (bytes, bytearray)):
            try:
                out = out.decode("utf-8", errors="replace")
            except Exception:
                out = str(out)
        rc = getattr(cp, "returncode", None)

    records: list[dict] = []
    valid_macs: set = set()
    parse_error = ""
    try:
        text = str(out or "")
        last_prefix = None
        for line in text.splitlines():
            if want_valid:
                if line.startswith("Route Distinguisher:"):
                    last_prefix = None
                mp = _RE_EVPN_PREFIX_TEXT.search(line)
                if mp:
                    last_prefix = mp.group(0)
                if "*" in line[:4] and last_prefix:
                    mv = _RE_EVPN_MAC_PREFIX_TEXT.match(last_prefix)
                    if mv:
                        valid_macs.add(mv.group(1).lower())
            m = _RE_EVPN_MAC_ROUTE_TEXT.search(line)
            if not m:
                continue
            rec = {
                "mac": str(m.group(1).lower() or "").strip().lower(),
                "vni": vni_i,
                "route_type": 2,  # §4.5-e WI-5, rule B07 (REQ-45E-21): an int, as the JSON leg's
                "node": node,
            }
            if not rec["mac"]:
                continue
            records.append(rec)
    except Exception as e:
        parse_error = f"text_parse={e}"

    data = {"records": records, "parse_error": parse_error}
    if want_valid:
        data["valid_macs"] = sorted(valid_macs)
    return Observation(
        kind=req.kind,
        data=data,
        evidence={
            "cmd": "vtysh -c 'show bgp l2vpn evpn route'",
            "excerpt": str(out or "")[:_EVPN_TEXT_EXCERPT_CHARS],
            "returncode": rc,
        },
    )


# -------------------------
# OSPF collection handler (WI-C3e, REQ-45b-4)
# -------------------------
# The declared expected FSM state is an expectation, not an observation --
# it stays core (design §5) and is merged into observed_state there.


def _collect_ospf_neighbors(rt, lab, node, req: ObservationRequest) -> Observation:
    """Probe + normalize FRR OSPF neighbor state for ospf_neighbor_up."""
    # H4: OSPF neighbor-state evaluator (REQ-H4-7 / B07).
    # FRR JSON shape: {"neighbors": {"<router-id>": [{"nbrState": ...}]}}.
    # Neighbor key is the OSPF router-ID literal (validated as IPv4
    # at WI-1). FSM state may carry a role qualifier suffix
    # ("Full/DR", "Full/Backup", "Full/DROther", "2-Way/DROther");
    # the parser splits on '/' and maps to D-1's closed declarable
    # set, with any outside-set literal mapped to "Unknown" with
    # empty last_error per B07.
    neighbor = str(req.params.get("neighbor") or "").strip()
    cp = rt.exec(lab, node, ["vtysh", "-c", "show ip ospf neighbor json"], check=False)
    probe_ok = (getattr(cp, "returncode", 1) == 0)
    out = (cp.stdout or "") if hasattr(cp, "stdout") else ""

    declarable_states = (
        "Down",
        "Attempt",
        "Init",
        "2-Way",
        "ExStart",
        "Exchange",
        "Loading",
        "Full",
    )
    observed_state_str: str = "Unknown"
    last_error: str = ""
    parse_error: str = ""
    neighbor_present: bool = False

    if probe_ok:
        try:
            data = json.loads(out or "{}")
            nbrs = data.get("neighbors")
            if isinstance(nbrs, dict):
                if not nbrs:
                    observed_state_str = "NotConfigured"
                    last_error = "ospf neighbor table empty"
                    parse_error = "ospf neighbor table empty"
                else:
                    entries = nbrs.get(neighbor)
                    if isinstance(entries, list) and entries:
                        first = entries[0] if isinstance(entries[0], dict) else None
                        if isinstance(first, dict):
                            neighbor_present = True
                            raw_state = first.get("nbrState")
                            if raw_state:
                                base = str(raw_state).split("/", 1)[0].strip()
                                if base in declarable_states:
                                    observed_state_str = base
                                else:
                                    observed_state_str = "Unknown"
                                    last_error = ""
                    else:
                        observed_state_str = "NotConfigured"
                        last_error = "neighbor not present in ospf neighbor table"
                        parse_error = "neighbor not present in ospf neighbor table"
            else:
                observed_state_str = "NotConfigured"
                last_error = "ospf neighbor table empty"
                parse_error = "ospf neighbor table empty"
        except Exception:
            observed_state_str = "Unknown"
            last_error = "vtysh output not parseable as JSON"
            parse_error = "vtysh output not parseable as JSON"
    else:
        observed_state_str = "Unknown"
        last_error = "vtysh command failed"
        parse_error = "vtysh command failed"

    # Predicate: neighbor present AND observed FSM state matches the
    # declared expected state. Test record's 'state' is defaulted to
    # "Full" by WI-2 per LD-2 if omitted.

    observed_state = {
        "neighbor_present": neighbor_present,
        "state": observed_state_str,
        "last_error": last_error,
    }
    evidence = {
        "cmd": "vtysh -c 'show ip ospf neighbor json'",
        "parse_error": parse_error,
        "returncode": getattr(cp, "returncode", None),
    }

    # S1D2-S9-R2: output that is not JSON is no answer (probe_ok False).
    if _output_is_not_json(out):
        probe_ok = False
    return Observation(
        kind=req.kind,
        data=observed_state,
        evidence=dict(evidence, probe_ok=probe_ok),
    )




def _collect_bgp_neighbor(rt, lab, node, req: ObservationRequest) -> Observation:
    """Probe + normalize FRR BGP summary for a bgp_neighbor step.

    Parse text relocated verbatim from run_bgp_neighbor_test (WI-C3f); only the
    probe-result names change (`last_out` -> `out`, `ok` -> `probe_ok`). Core
    keeps the retry driver, the verdict, and the record.
    """
    neighbor = str(req.params.get("neighbor") or "").strip()
    cp = rt.exec(lab, node, ["vtysh", "-c", "show bgp summary json"], check=False)
    probe_ok = (getattr(cp, "returncode", 1) == 0)
    out = (cp.stdout or "") if hasattr(cp, "stdout") else ""

    observed = "down"
    state = None
    parse_error = ""

    if probe_ok:
        try:
            data = json.loads(out or "{}")

            def _extract_peers(obj: dict) -> dict | None:
                # 1) Some FRR builds: peers at top-level
                peers = obj.get("peers")
                if isinstance(peers, dict):
                    return peers

                # 2) Common FRR: peers under address-family key, e.g. ipv4Unicast.peers
                v4u = obj.get("ipv4Unicast")
                if isinstance(v4u, dict):
                    peers = v4u.get("peers")
                    if isinstance(peers, dict):
                        return peers

                # 3) Defensive: scan 1 level deep for any dict that contains a peers dict
                for _, v in obj.items():
                    if isinstance(v, dict):
                        peers = v.get("peers")
                        if isinstance(peers, dict):
                            return peers

                return None

            peers = _extract_peers(data)
            if not isinstance(peers, dict):
                peers = {}
                parse_error = "peers not found in summary"

            p = peers.get(neighbor)

            if isinstance(p, dict):
                # FRR fields vary; prefer "state" when present
                state = p.get("state") or p.get("bgpState") or p.get("peerState")
                st = (state or "").strip().lower()
                observed = "up" if st == "established" else "down"
            else:
                observed = "down"
                if not parse_error:
                    parse_error = "neighbor not present in summary"

        except Exception as e:
            observed = "down"
            parse_error = f"json parse error: {e.__class__.__name__}"
    else:
        parse_error = "vtysh command failed"

    # S1D2-S9-R2: output that is not JSON is no answer (probe_ok False).
    if _output_is_not_json(out):
        probe_ok = False
    return Observation(
        kind="bgp_neighbor",
        data={"observed": observed, "state": state},
        evidence={
            "cmd": "vtysh -c 'show bgp summary json'",
            "parse_error": parse_error,
            "returncode": getattr(cp, "returncode", None),
            "probe_ok": probe_ok,
        },
    )


_COLLECT_HANDLERS = {
    "bgp_session_up": _collect_bgp_session_up,
    "bgp_med_equals": _collect_bgp_med_equals,
    "bgp_localpref_equals": _collect_bgp_localpref_equals,
    "bgp_community": _collect_bgp_community,
    "bgp_as_path": _collect_bgp_as_path,
    "route_present": _collect_route_prefix_table,
    "route_absent": _collect_route_prefix_table,
    "route_prefix": _collect_route_prefix,
    "route_advertised_to": _collect_advertised_routes,
    "route_not_advertised_to": _collect_advertised_routes,
    "evpn_bgp_session_up": _collect_evpn_bgp_summary,
    "evpn_mac_route_present": _collect_evpn_routes,
    "evpn_mac_route_absent": _collect_evpn_routes,
    "evpn_mac_route_valid": _collect_evpn_routes,
    "evpn_vni_route_present": _collect_evpn_routes,
    "evpn_mac_route_text": _collect_evpn_routes_text,
    "ospf_neighbor_up": _collect_ospf_neighbors,
    "bgp_neighbor": _collect_bgp_neighbor,
}


def collect(rt, lab, node, req: ObservationRequest) -> Observation:
    """The single provider-side collection entry (REQ-45b-4)."""
    handler = _COLLECT_HANDLERS.get(req.kind)
    if handler is None:
        return deferred_leg(f"collect:{req.kind}", "§4.5-b WI-C3b..C3f")()
    return handler(rt, lab, node, req)


FRR_NODE_TYPE = "frr"

# REQ-45b-11 single source: the model's effective-image default for frr
# derives from this value (one source, two readers with cmd_doctor per
# REQ-45b-11-ext). Value unchanged through the extraction (P2).
FRR_DEFAULT_IMAGE = "quay.io/frrouting/frr:10.7.1@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2"


# Capability declarations (design §3.4): the (kind, node-type) pairs FRR
# supports through the §4.5-b seams. Deny-by-default -- an absent token is
# UNSUP with a generated message; dispatch sites check before dispatching.
_FRR_CAPABILITIES: dict[str, CapabilityDisposition] = {
    # observation seam -- invariant kinds (model-validated vocabulary)
    "bgp_session_up": impl(),
    "route_present": impl(),
    "route_absent": impl(),
    "bgp_med_equals": impl(),
    "bgp_localpref_equals": impl(),
    "bgp_community": impl(),
    "bgp_as_path": impl(),
    "route_advertised_to": impl(),
    "route_not_advertised_to": impl(),
    "evpn_mac_route_present": impl(),
    "evpn_mac_route_absent": impl(),
    "evpn_mac_route_valid": impl(),
    "evpn_vni_route_present": impl(),
    "evpn_bgp_session_up": impl(),
    "ospf_neighbor_up": impl(),
    # observation seam -- test/step kinds routed through the same seam
    "bgp_neighbor": impl(),
    "route_prefix": impl(),
    # supplementary EVPN text leg (§4.5-c WI-7, REQ-45C-14) -- not a
    # model-validated invariant kind; issued core-side after the JSON leg
    "evpn_mac_route_text": impl(),
    # operational legs shipped by §4.5-b
    "status_bgp_summary": impl(),
    "status_routes": impl(),
    "collect_bgp_summary": impl(),
    "candidate": impl(),
}



# -------------------------
# `cassian collect` artifact targets (WI-C4a, REQ-45b-6 / A-H5-A-S5)
# -------------------------
# The FRR text-table normalizer relocates here byte-identically from its nested
# definition in cmd_collect (census-invisible, stdlib-self-contained). Artifact
# mechanics -- output paths, writing, recording -- stay core; the provider
# supplies only the artifact's content.

def normalize_bgp_summary(text: str) -> str:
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


def _collect_bgp_summary_artifact(rt, lab, node) -> StatusObservation:
    """Content probe for `<node>.bgp-summary.txt`.

    Reproduces cmd_collect's shipped call exactly: one `show bgp summary` with
    check=False / capture_output=True, then the relocated normalizer over
    `stdout or stderr or ""`. `stdout` carries the finished artifact content;
    core writes it.
    """
    cp = rt.exec(lab, node, ["vtysh", "-c", "show bgp summary"], check=False, capture_output=True)
    return StatusObservation(
        returncode=getattr(cp, "returncode", None),
        stdout=normalize_bgp_summary(cp.stdout or cp.stderr or ""),
        stderr="",
        evidence={"cmd": "vtysh -c 'show bgp summary'"},
    )


FRR_COLLECT_TARGETS = (
    CollectTarget(artifact_name="bgp-summary.txt", run=_collect_bgp_summary_artifact),
)



# -------------------------
# Operational status legs (WI-C4b, REQ-45b-5 / B03)
# -------------------------
# `_node_exec` mirrors cmd_status's nested helper exactly (rt.exec with
# check=False/capture_output=True, bytes-decoded, stripped) so the probe
# sequence and the strings fed to the parsers are unchanged.
#
# Probe sequence per mode is 1/2/2/2 (REQ-45C-16). The double-fetch that
# text-mode + want_raw formerly performed (json, text, text again) is repaired
# by reuse: when the text fallback already ran, its output IS the raw text.
# The routes block never double-fetched -- it derives raw text from data already
# returned -- and the summary leg now mirrors it, closing the asymmetry §4.5-b
# preserved and recorded for later deliberate repair (REQ-45b-P2). Counts are
# enforced by tests/sonic_status_probe_sequence_proof.py, not by this comment.


def _node_exec(rt, lab, node, cmd: list) -> str:
    cp = rt.exec(lab, node, cmd, check=False, capture_output=True)
    out = cp.stdout.decode("utf-8", errors="replace") if isinstance(cp.stdout, bytes) else cp.stdout
    return (out or "").strip()


def _status_bgp_summary(rt, lab, node, want_raw: bool = False) -> StatusObservation:
    """BGP summary status leg. `want_raw` is the ratified §3.3 extension."""
    out_json = _node_exec(rt, lab, node, ["vtysh", "-c", "show bgp summary json"])
    observed = parse_frr_bgp_summary_neighbors_json(out_json)
    out_text = None
    if observed:
        parser_mode = "json"
    else:
        out_text = _node_exec(rt, lab, node, ["vtysh", "-c", "show bgp summary"])
        observed = parse_frr_bgp_summary_neighbors(out_text)
        parser_mode = "text"

    raw_text = None
    if want_raw:
        # REQ-45C-16 reuse: the text fallback already fetched this exact
        # command, so re-issuing it would be a second probe for the same bytes.
        raw_text = (out_text if out_text is not None
                    else _node_exec(rt, lab, node,
                                    ["vtysh", "-c", "show bgp summary"]))

    return StatusObservation(
        returncode=None,
        stdout="",
        stderr="",
        data={"observed": observed, "parser_mode": parser_mode, "raw_text": raw_text},
        evidence={"cmd": "vtysh -c 'show bgp summary json'"},
    )


def _status_routes(rt, lab, node) -> StatusObservation:
    """Route-table status leg. Signature per design §3.3, unextended."""
    rt_json = _node_exec(rt, lab, node, ["vtysh", "-c", "show ip route json"])
    observed = parse_frr_show_ip_route_prefixes_json(rt_json)
    rt_text = ""
    if observed:
        parser_mode = "json"
    else:
        rt_text = _node_exec(rt, lab, node, ["vtysh", "-c", "show ip route"])
        observed = parse_frr_show_ip_route_prefixes(rt_text)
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




def _frr_state_argv_allow(profile: str, node: str, argv: "list[str]") -> "tuple[bool, str]":
    """FRR state-capture argv allow-list (REQ-45D-7).

    Relocated verbatim in behaviour from
    `cassian_state._state_capture_validate_argv_or_die`'s inline
    `node_type == "frr"` branch. The global deny-token floor and the
    unsupported-type floor stay at the single decision site in
    `cassian_state`; this rule decides only the FRR-specific form.

    Returns the COMPLETE operator-facing message on refusal, so the §13(a)
    text this provider owns lives in one file and the caller renders it
    byte-identically (`die(why, code=2)`).
    """
    # Bounded allowlist extension (Phase 1a H6, LD-3 ruled (a)):
    # permit two exact ip -j argv tuples for frr-interfaces-basic and
    # frr-comprehensive Linux-primitive interface-state probes.
    # All other argv on FRR node type continues through the vtysh-only
    # allowlist below; default-deny floor preserved.
    _frr_ip_j_allowed = {
        ("ip", "-j", "link", "show"),
        ("ip", "-j", "addr", "show"),
    }
    if tuple(argv) in _frr_ip_j_allowed:
        return (True, "")
    # Only: vtysh -c "show ..."
    if not (len(argv) == 3 and argv[0] == "vtysh" and argv[1] == "-c"):
        return (False,
                f"state-capture: FRR commands must be 'vtysh -c <cmd>' "
                f"(profile '{profile}' node '{node}'): {argv!r}")
    cmd = argv[2].strip()
    cmd_l = cmd.lower()
    # Must start with "show "
    if not cmd_l.startswith("show "):
        return (False,
                f"state-capture: FRR command must start with 'show ' "
                f"(profile '{profile}' node '{node}'): {cmd!r}")
    # Deny obvious mutation / risky subcommands
    deny_words = ["configure", "conf t", "write", "clear", "debug", "terminal", "end", "exit", "|"]
    for w in deny_words:
        if w in cmd_l:
            return (False,
                    f"state-capture: FRR command denied by allowlist rule ({w!r}) "
                    f"(profile '{profile}' node '{node}'): {cmd!r}")
    return (True, "")

def _frr_exec_command_rule(argv: "list[str]") -> "tuple[bool, str]":
    """FRR read-only exec allow-list (REQ-45D-6).

    Relocated verbatim in behaviour from `cassian_model._exec_command_allowed`'s
    inline `derived_type == "frr"` branch. Generic metacharacter / shlex /
    empty checks stay at the single decision site in the model; this rule
    decides only the FRR-specific form. Accept/reject sets and reason bytes
    are unchanged (extraction bar, §3 row 1).
    """
    if argv[0] != "vtysh" or "-c" not in argv:
        return (False, "frr exec commands must be read-only 'vtysh -c \"show \u2026\"'")
    _ci = argv.index("-c")
    if _ci + 1 >= len(argv):
        return (False, "frr exec commands must be read-only 'vtysh -c \"show \u2026\"'")
    _vc = argv[_ci + 1].strip().lower()
    if _vc != "show" and not _vc.startswith("show "):
        return (False, "frr exec commands must be read-only 'vtysh -c \"show \u2026\"'")
    return (True, "")

# -------------------------
# NOS readiness (S30-R5; founder rulings S31-R10 to S31-R12 and S31-R18,
# the fourth and fifth session-31 rulings notes)
# -------------------------
# Every daemon the node's generated `daemons` file enables must be running
# before the lab is used, or the lab fails as a provision failure naming the
# node and the daemons. "Running" is what vtysh can reach: `show daemons`
# lists the daemons vtysh is connected to, and it agreed with watchfrr's own
# Up/Down at every read of the session-31 probes, including a running zebra
# killed (the fourth session-31 rulings note §3.3). The pid file and the vty
# socket are not used: on FRR 8.4 both outlived a dead zebra.
#
# COVERAGE LIMIT (PBE-P2-8): this checks the daemons once, when the lab comes
# up. A daemon that dies later is not detected here, and a daemon this file
# does not enable (staticd, mgmtd, which FRR's start script always runs) is
# not checked. The wait is not recorded in results.json: S31-R13 routes the
# readiness waits to the §4.5-e scope document.

FRR_DAEMONS_FILE = "/etc/frr/daemons"
_DAEMONS_READ_ARGV = ("cat", FRR_DAEMONS_FILE)
_SHOW_DAEMONS_ARGV = ("vtysh", "-c", "show daemons")
# S31-R10: poll every second, for up to 30 s. The bound is shorter than
# watchfrr's 60 s minimum restart interval, so a daemon that failed to start
# is reported rather than restarted in time and passed.
NOS_READY_BOUND_S = 30
NOS_READY_POLL_S = 1
# S31-R18: a daemon line is `<name>=yes`, the name lowercase letters and
# digits. FRR's option keys (`vtysh_enable`, `<daemon>_options`) carry an
# underscore and are not daemons; the file Cassian generates has none.
_DAEMON_LINE = re.compile(r"([a-z0-9]+)=yes")


def enabled_daemons(daemons_text: str) -> "tuple[str, ...]":
    """The daemons a `daemons` file enables, in file order, once each."""
    out: "list[str]" = []
    for line in daemons_text.splitlines():
        m = _DAEMON_LINE.fullmatch(line.strip())
        if m and m.group(1) not in out:
            out.append(m.group(1))
    return tuple(out)


def listed_daemons(show_daemons_stdout: str) -> "frozenset[str]":
    """The daemons `show daemons` lists. Standard output only: vtysh writes
    its start-up notices to standard error (the fourth session-31 rulings note
    §3.3)."""
    return frozenset(show_daemons_stdout.split())


def _not_ready(node: str, detail: str) -> None:
    """Fail the readiness leg with S31-R12's message.

    The message is handed to core as the exit's string code: the engine's
    dispatch renders it through `die` with the hard-failure exit code, which
    also records it for the gate's hard-failure record (design :67 -- core
    owns exit codes and rendering; this provider imports no core module).
    Uncaught, Python prints the message and exits 1.
    """
    raise SystemExit("provision: %s: %s" % (node, detail))


def nos_ready(rt, lab: str, node: str) -> None:
    """NOS-readiness leg (design :149-151): every daemon the node's `daemons`
    file enables is listed by `show daemons` within NOS_READY_BOUND_S."""
    cp = rt.exec(lab, node, list(_DAEMONS_READ_ARGV), check=False, capture_output=True)
    if getattr(cp, "returncode", 1) != 0:
        _not_ready(node, "FRR daemons file not readable: %s" % FRR_DAEMONS_FILE)
    want = enabled_daemons(cp.stdout or "")
    if not want:
        _not_ready(node, "no FRR daemon enabled in %s" % FRR_DAEMONS_FILE)
    deadline = time.monotonic() + NOS_READY_BOUND_S
    while True:
        cp = rt.exec(lab, node, list(_SHOW_DAEMONS_ARGV), check=False, capture_output=True)
        listed = (listed_daemons(cp.stdout or "")
                  if getattr(cp, "returncode", 1) == 0 else frozenset())
        missing = [d for d in want if d not in listed]
        if not missing:
            return
        if time.monotonic() >= deadline:
            break
        time.sleep(NOS_READY_POLL_S)
    _not_ready(node, "FRR daemon not running after %ds: %s"
               % (NOS_READY_BOUND_S, ", ".join(missing)))


FRR_PROVIDER = NosProvider(
    node_type=FRR_NODE_TYPE,
    default_image=FRR_DEFAULT_IMAGE,
    runtime_requirement=None,
    capabilities=_FRR_CAPABILITIES,
    # -- lifecycle legs: deferred (REQ-45b-3 deferral list), except
    #    nos_ready, wired by the S30-R5 readiness packet (S31-R10) --
    gen_node_config=deferred_leg("gen_node_config", "§4.5-d/-f"),
    provision=deferred_leg("provision", "§4.5-d/-f"),
    nos_ready=nos_ready,
    convergence_wait=deferred_leg("convergence_wait", "§4.5-d/-f"),
    # -- validation seam: wired by this handover's extraction WI --
    collect=collect,
    # -- change workflow: subdir/extensions ship (REQ-45b-8 derivation
    #    source); validate/apply legs are BL-P2-4.5b-2 NON-GOALs here --
    candidate=CandidateSpec(
        subdir="frr",
        extensions=(".conf",),
        validate=deferred_leg("candidate.validate", "BL-P2-4.5b-2 destination"),
        apply=deferred_leg("candidate.apply", "BL-P2-4.5b-2 destination"),
    ),
    # -- operational legs: wired by this handover's status/collect WIs --
    status_bgp_summary=_status_bgp_summary,
    status_routes=_status_routes,
    collect_targets=FRR_COLLECT_TARGETS,
    doctor_checks=deferred_leg("doctor_checks", "post-§4.5-b (unassigned)"),
    # -- bounded per-type rules: exec wired by §4.5-d REQ-45D-6 --
    exec_command_rule=_frr_exec_command_rule,
    exec_allowed_forms="vtysh -c \"show \u2026\"",
    state_profiles={},
    state_argv_allow=_frr_state_argv_allow,
)


# -------------------------
# FRR route-attribute extractors (scope §2.0 MOVE; founder ruling B' on
# F-45b-C3b-1)
# -------------------------
# Relocated byte-identical from cassian_engine. One-line re-import shims stand
# at the engine sites so `cassian_engine.__dict__` still binds both names --
# four CI-gated proofs outside the §14.4 whitelist read them there
# (bgp_{as_path,community}_{eval_match,replay_determinism}_proof). Shims owed
# removal at §4.5-c (BL-P2-4.5b-3, fourth family).

def _route_communities(route_obj):
    """Extract raw BGP community tokens from a vtysh route object:
    route_obj['community'] {'list'|'string'} (preferred), else the per-path
    paths[].community (the FRR per-path location). Returns a list of raw token
    strings (possibly empty)."""
    def _from_comm(comm):
        if isinstance(comm, dict):
            lst = comm.get("list")
            if isinstance(lst, list) and lst:
                return [str(x) for x in lst]
            s = comm.get("string")
            if isinstance(s, str) and s.strip():
                return [tok for tok in s.split() if tok]
        elif isinstance(comm, str) and comm.strip():
            return [tok for tok in comm.split() if tok]
        return []

    if not isinstance(route_obj, dict):
        return []
    toks = _from_comm(route_obj.get("community"))
    if toks:
        return toks
    paths = route_obj.get("paths")
    if isinstance(paths, list):
        for path in paths:
            if isinstance(path, dict):
                toks = _from_comm(path.get("community"))
                if toks:
                    return toks
    return []


def _route_as_path(route_obj):
    """Extract the AS_PATH from a vtysh route object (`show ip bgp <prefix>
    json`) as a canonical asplain, path-ordered, space-joined string. Read from
    route_obj['aspath']['string'] (defensive top-level mirror) else the per-path
    paths[].aspath.string (the FRR per-path location, real-capture confirmed).
    Returns '' if absent. Order is preserved verbatim -- never sorted (AS_PATH is
    order-significant)."""
    def _from_aspath(asp):
        if isinstance(asp, dict):
            s = asp.get("string")
            if isinstance(s, str) and s.strip():
                return " ".join(tok for tok in s.split() if tok)
        elif isinstance(asp, str) and asp.strip():
            return " ".join(tok for tok in asp.split() if tok)
        return ""

    if not isinstance(route_obj, dict):
        return ""
    s = _from_aspath(route_obj.get("aspath"))
    if s:
        return s
    paths = route_obj.get("paths")
    if isinstance(paths, list):
        for path in paths:
            if isinstance(path, dict):
                s = _from_aspath(path.get("aspath"))
                if s:
                    return s
    return ""
