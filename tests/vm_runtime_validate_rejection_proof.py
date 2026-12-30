#!/usr/bin/env python3
"""
R-O1 exec-into gate -- vm-runtime rejection proof (lab-free, CI-safe).

Authority: sonic-vm-open-questions-ruling-record (`d9850b4`), as extended by the
H-1..H-5 carry-forward note (the exec-into principle, Rev-3). Authors no
governance; numbers no precedent.

Proves that every node reference the framework EXECS INTO -- `src` (or `from`) on
ping / tcp / bgp_neighbor / all invariant types, and `dst` (or `to`) on tcp -- is
hard-failed at validation time (exit 2) with DC v2.1 §13-grade content when it
resolves to a node whose runtime is `vm`, and that the deliberate carve-outs are
NOT gated.

Harness pattern mirrors the established validate-rejection proofs (udi_*, tag_*,
bgp_community_*, bgp_as_path_*): synthetic in-code topologies fed through the real
seams (`ensure_valid_topology` -> `resolve_topology`) in cmd_validate's call order,
WITHOUT a deployed lab. cassian validate's quiet-die mode is mirrored
(cassian_common._QUIET_DIE = True) so the deterministic rejection message is
captured from SystemExit exactly as cmd_validate captures it.

Ruled cases (carry-forward note §5):
  (a) interface_state declared via `node:` on a vm node -> RUNTIME-gate message.
      Also proves the placement clause's invariant-coverage dependency: the gate
      sees `node:`-declared invariants ONLY because the invariant block's own
      node->src backfill runs earlier in the same loop iteration. A gate moved
      ahead of that backfill silently loses invariant coverage; this case reds.
  (b) [FLIPPED, ruling alpha 2026-09-25] bgp_community with `src` on a vm node
      now VALIDATES: its src gate is capability-derived and sonic-vm declares the
      type IMPL (H1-b1). Type-gate-first ordering stays pinned by case (g).
  (c) ping `src` on a vm node   -> RUNTIME-gate message.
  (d) [FLIPPED, §4.5-g WI-12, R-1, H-5] tcp `src` on a vm node now VALIDATES:
      the provider declares the source-role token tcp_src (PO-19).
  (e) tcp `dst` on a vm node    -> RUNTIME-gate message (the listener; C-4 leg),
      carrying the provider's tcp message (R-2).
  (f) route_prefix via `on:`    -> RUNTIME-gate message. Addendum #2. Pins the
      on->src backfill dependency, as (a) pins node->src. Since H1-b3 script 2b-i
      the case un-declares route_prefix on sonic-vm for its own duration (founder
      ruling Decision 3 = (i), 2026-10-05); (f') asserts ACCEPT on the shipped
      declaration. route_prefix is the
      sixth exec-into kind; the closed set is enumerated against the engine's own
      universe check, so no seventh can sit outside the form.

Additional obligations:
  P-13     each runtime-gate rejection carries DC §13 (a) what / (b) where /
           (c) what-would-be-valid, names the kind and the node, and states it
           is refused, with a reason (not broken).
  P-CARVE  ping `dst` / `to` / `to_ip` against a vm node are NOT gated.
  P-IP     IP-literal references are never gated.
  P-MAP    map-resolved references only: an undeclared name is not gated here
           (no new declaration hard-fail -- carry-forward note §3).
  P-ALIAS  `from` and `to` alias forms are read.
  P-NR     container-runtime topologies still validate (no false-fail).
  P-DET    identical input -> byte-identical rejection message.
  D-2      REQ-45D-12 (founder ruling D-2 = A, 2026-09-30, SP #1; LD-45D-2(a)):
           route_absent on a prefix the src node's provider declares STOCK is
           rejected at validate with DC §13(a) content; the stock set equals
           SONiC's own BEFORE full-table read minus the pair topology's declared
           prefixes; FRR, route_present, non-stock and IPv6 prefixes unaffected;
           the decision moves with the declaration; the committed fixture
           topologies/sonic-route-absent-stock.yaml is what fires.
  PO-19    §4.5-g WI-12 (R-1, R-2, R-7, H-5; REQ-45G-42 to -44; handover
           §15.1): the gate reads tcp by role -- a sonic-vm `src` is admitted
           on tcp_src; a `dst` (and its alias `to`) is refused with the
           provider's tcp message; interface_state written with `node:` is
           refused naming `node`, reading "an invariant" and carrying the
           provider's message; an undeclared type is refused with the
           generated reason; no message carries the launcher sentence; the
           derived list reads tcp as a destination-only refusal; a provider
           planted in memory with tcp implemented admits both roles, and one
           without tcp_src refuses a tcp source. Coverage limit (PBE-P2-8):
           the text legs read the message validate raises; a paraphrase of a
           reason elsewhere is not read.
  PO-21    §4.5-g WI-14 (amendment 01; 45G-S13-R2 to -R4, 45G-S14-R2, -R3;
           REQ-45G-51 to -53; BR-23, BR-24): outside the tests, a sonic-vm
           node refuses the fault prefix_blackhole, a packet capture whose
           target names it (`node`, `a` or `b`; pcap_start and pcap_stop), and,
           in generated mode, each routing key Cassian does not render there
           (bgp.route_maps, a neighbour's route_map_in, ospf, static_routes,
           every networks entry but the node's own loopback). Each refusal
           exits 2 and is T-15's, T-16's or T-17's text whole, with the ratified
           reason, pinned here as a literal; the same input on a container
           node is admitted; a token planted as implemented admits its forms,
           and one taken away still refuses them. A packet capture is the
           exception since Phase 2 pre-main repairs WI-10 (REQ-PMR-19; B36):
           it is admitted on a host by `node` and `iface` only, so that is
           its control, and the planted token changes its reason and not the
           refusal. Admitted: the own loopback
           in three spellings, empty keys, a preconfigured node with every
           key, a pcap_stop with no target. Three forms also run through
           `cassian validate`. Coverage limits (PBE-P2-8): the forms are the
           ones the amendment names, listed by hand; a routing key added to the
           FRR generator later is not found here. That a refusal precedes
           `up`'s destroy step (BR-25) is read from the code, not run.
  PO-23    §4.5-g WI-15 (amendment 02; 45G-S15-R1, -R10, -R12; REQ-45G-56, -57;
           S-22; BR-27 to -29; D22): a sonic-vm leaf of `fabric.evpn` refuses its
           own bgp.neighbors and an asn that is not the fabric's, exit 2, with
           T-22's or T-23's text whole and the ratified reason, pinned here as
           a literal. Admitted: the fabric's own asn as a number and as text,
           empty and null keys, and the same keys on an frr leaf, on an frr
           spine, on a sonic-vm node outside the fabric and on the leaf once
           the fabric is off or the token is planted as implemented; without
           the token they are still refused. On the leaf none of the four
           messages that name the other mode elsewhere offers it (T-24), each
           compared whole, and on a sonic-vm node that is no fabric leaf each
           is the text that shipped; the leaf with sonic_mode: preconfigured
           is refused. Two forms also run through `cassian validate`. Coverage
           limits (PBE-P2-8): the four messages were found by reading the
           source for the mode's name; one added later is not found here.
  PO-3     Phase 2 pre-main repairs WI-2 (REQ-PMR-6, -7; B06, B07; row
           BL-P2-4.5c-348): a router_id that is not an IPv4 literal is
           refused on a sonic-vm node with the text and the exit code an frr
           node gets in the same place. Seven forms: the six the scope names
           (IPv6, a /32, 300.1.1.1, abc, an empty text, a number) and a blank
           text. The places: a node outside a fabric, a leaf of
           `fabric.evpn`, and a node beside the fabric, the first and the
           last in both sonic_modes; a preconfigured leaf is refused for its
           mode. The texts are pinned as literals, frr's too (PB-3). One form
           runs through every command that reads a topology, on both types,
           at the exits handover §6.2 gives for frr. A router_id that is
           admitted has its own loopback, `<router_id>/32`, admitted in
           `networks`; an absent or null one stays admitted outside a fabric.
           Coverage limits (PBE-P2-8): the forms and the commands are lists
           by hand, and `replay` is not among the commands run.

Exit 0 on all-pass; exit 1 on any failed assertion.
"""
import contextlib
import copy
import io
import os
import subprocess
import sys
import tempfile

_HERE = os.path.dirname(os.path.abspath(__file__))
_SRC = os.path.join(os.path.dirname(_HERE), "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import cassian_common as _cc
_cc._QUIET_DIE = True  # mirror cmd_validate: die raises SystemExit(str(msg))
import cassian_model as cm

_VM_IMAGE = "ghcr.io/cassian-gate/sonic-vm:202405"

_NODES = [
    {"name": "r1", "type": "frr"},
    {"name": "r2", "type": "frr"},
    {"name": "s1", "type": "sonic-vm", "runtime": "vm", "image": _VM_IMAGE},
]


def _topo(test):
    return {
        "name": "vm-runtime-reject-proof",
        "nodes": [dict(n) for n in _NODES],
        # s1 is linked so that case (a)'s interface_state names a DECLARED interface.
        # The invariant block's own interface check fires before the runtime gate; an
        # undeclared interface would red case (a) for the wrong reason.
        "links": [
            {"endpoints": ["r1:eth1", "r2:eth1"]},
            {"endpoints": ["r1:eth2", "s1:eth1"]},
        ],
        "tests": [test],
    }


def _validate(test):
    """Mirror cmd_validate: ensure_valid_topology then resolve_topology."""
    td = copy.deepcopy(_topo(test))
    try:
        cm.ensure_valid_topology(td)
        cm.resolve_topology(td)
        return ("ok", "")
    except SystemExit as e:
        return ("die", str(e))


checks = []


def check(name, cond):
    checks.append((name, bool(cond)))


def _is_runtime_gate(msg):
    """The runtime gate's identifying content (not the frr type gate's): T-5's template (§4.5-g WI-12)."""
    return "is a vm-runtime node of type" in msg and "; this is refused. Why: " in msg


# ---------------------------------------------------------------- PO-21 (§4.5-g WI-14)
# The ratified reasons (amendment 01 §6), one per token. Literals: the provider is held to them, not read for them.
W14_REASONS = {
    "prefix_blackhole": "the fault installs a kernel blackhole route on the node, and the SONiC guest does not permit "
                        "that to the account Cassian Gate uses",
    "packet_capture": "Cassian Gate runs tcpdump in the node's launcher container, and the SONiC launcher has no tcpdump, "
                      "so nothing would be captured",
    "networks": "Cassian Gate renders no networks entry on a SONiC node; the guest advertises the node's own loopback by "
                "itself, so only that entry is accepted",
    "route_maps": "Cassian Gate renders no route map on a SONiC node",
    "ospf": "OSPF on SONiC is not supported in this release",
    "static_routes": "Cassian Gate renders no static route on a SONiC node",
}
_W14_RM = [{"name": "RM1", "entries": [{"seq": 10, "action": "permit", "set": {"med": 50}}]}]
_W14_ROUTE = [{"prefix": "203.0.113.0/24", "via": "10.0.0.1"}]


def _w14_topo(scenario=None, on="s1", **keys):
    """r1 (frr) -- s1 (sonic-vm), r1 -- h1 (host), s1 -- h2 (host); `keys` go on the node named `on`."""
    td = {
        "name": "w14-refusals",
        "nodes": [
            {"name": "r1", "type": "frr", "asn": 65071, "router_id": "192.0.2.71",
             "bgp": {"neighbors": [{"peer": "s1", "remote_as": 65072}]}},
            {"name": "s1", "type": "sonic-vm", "runtime": "vm", "image": _VM_IMAGE, "asn": 65072,
             "router_id": "192.0.2.72", "bgp": {"neighbors": [{"peer": "r1", "remote_as": 65071}]}},
            {"name": "h1", "type": "host"},
            {"name": "h2", "type": "host"},
        ],
        "links": [{"endpoints": ["r1:eth1", "s1:eth1"]}, {"endpoints": ["r1:eth2", "h1:eth1"]},
                  {"endpoints": ["h2:eth1", "s1:eth2"]}],
        "tests": [],
    }
    if scenario is not None:
        td["scenarios"] = [{"id": "w14", "steps": [scenario]}]
    node = next(n for n in td["nodes"] if n["name"] == on)
    for k, v in keys.items():
        if v is _DROP:
            node.pop(k, None)
        elif k == "bgp":
            node["bgp"] = dict(node.get("bgp") or {}, **v)
        else:
            node[k] = v
    return td


_DROP = object()


def _w14(td, topo_path=None):
    """(exit code or None, what validate prints): cmd_validate's three seams in its order, die() printing as it does
    outside --json, so the code each die passes is read (cmd_validate itself maps 1 to 2; `up` does not)."""
    import cassian_tests as _ct
    td = copy.deepcopy(td)
    prev, _cc._QUIET_DIE = _cc._QUIET_DIE, False
    err = io.StringIO()
    try:
        with contextlib.redirect_stderr(err):
            cm.ensure_valid_topology(td)
            _ct.validate_scenarios(cm.resolve_topology(td, topo_path=topo_path))
        return (None, "")
    except SystemExit as e:
        return (e.code, err.getvalue())
    finally:
        _cc._QUIET_DIE = prev


def _w14_scenario_cases():
    """(label, step on the sonic-vm node, the step that is admitted, token, the message whole). The admitted step is the same
    one between container nodes; for a capture it is the one on a host, by `node` and `iface` (REQ-PMR-19)."""
    def t15(ref):
        return ("ERROR: scenario 'w14' step[1].fault.prefix_blackhole: '%s' names a node of type 'sonic-vm', where this "
                "fault is refused. Why: %s. Valid: give 'node' a node whose resolved runtime is 'container'.\n"
                % (ref, W14_REASONS["prefix_blackhole"]))

    def t16(action, ref):
        return ("ERROR: scenario 'w14' step[1].%s.target: '%s' names a node of type 'sonic-vm', where packet capture is "
                "refused. Why: %s. Valid: capture on a 'host' node, by 'node' and 'iface'.\n"
                % (action, ref, W14_REASONS["packet_capture"]))
    hole = lambda n: {"fault": {"prefix_blackhole": {"node": n, "prefix": "203.0.113.0/24"}}}
    yield ("fault prefix_blackhole", hole("s1"), hole("r1"), "prefix_blackhole", t15("node: s1"))
    for act in ("pcap_start", "pcap_stop"):
        cap = lambda _act=act, **target: {_act: {"target": target}}
        host = cap(node="h1", iface="eth1")
        yield (act + " by node", cap(node="s1", iface="eth1"), host, "packet_capture",
               t16(act, "node: s1"))
        yield (act + " by link, end a", cap(a="s1", b="r1"), host, "packet_capture", t16(act, "a: s1"))
        yield (act + " by link, end b", cap(a="r1", b="s1"), host, "packet_capture", t16(act, "b: s1"))
        yield (act + " by link with interfaces", cap(a="r1", b="s1", a_if="eth1", b_if="eth1"), host, "packet_capture",
               t16(act, "b: s1"))


# U-8 (Phase 2 pre-main repairs WI-10; REQ-PMR-19): the reasons that are not a provider's own. tests/scenario_isolation_proof.py
# reads them here.
PMR_CAPTURE_VALID = "Valid: capture on a 'host' node, by 'node' and 'iface'."
PMR_CAPTURE_NODE = ("'node: %s' names a node of type '%s', where packet capture is refused. Why: a capture needs tcpdump on the "
                    "node, and Cassian Gate counts on it on 'host' nodes only, whatever image the node uses. " + PMR_CAPTURE_VALID)
PMR_CAPTURE_LINK = ("'a: %s, b: %s' names a link, where packet capture is refused. Why: a capture runs on one node's interface, "
                    "and a link names two. " + PMR_CAPTURE_VALID)


def _w14_key_cases():
    """(label, keys on the sonic-vm node, the same keys on a container node, token, the message whole)."""
    fix = "remove it, or set sonic_mode: preconfigured and supply the node's complete config_db.json."

    def t17(key, token, valid=fix):
        return ("ERROR: Topology invalid: node 's1': '%s' is refused on a 'sonic-vm' node whose configuration Cassian Gate "
                "generates. Why: %s. Valid: %s\n" % (key, W14_REASONS[token], valid))
    own = "list only the node's own loopback, 192.0.2.72/32, or " + fix
    ospf = {"area": 0, "networks": ["10.0.0.0/24"]}
    maps_in = lambda peer, asn: {"neighbors": [{"peer": peer, "remote_as": asn},
                                               {"peer": peer, "remote_as": asn, "ipv4_unicast": {"route_map_in": "RM1"}}]}
    yield ("bgp.route_maps", dict(bgp={"route_maps": _W14_RM}), dict(on="r1", bgp={"route_maps": _W14_RM}), "route_maps",
           t17("bgp.route_maps", "route_maps"))
    yield ("a neighbour's route_map_in", dict(bgp=maps_in("r1", 65071)), dict(on="r1", bgp=maps_in("s1", 65072)),
           "route_maps", t17("bgp.neighbors[2].ipv4_unicast.route_map_in", "route_maps"))
    yield ("ospf", dict(ospf=ospf), dict(on="r1", ospf=ospf), "ospf", t17("ospf", "ospf"))
    yield ("static_routes", dict(static_routes=_W14_ROUTE), dict(on="h1", static_routes=_W14_ROUTE), "static_routes",
           t17("static_routes", "static_routes"))
    yield ("a networks entry beyond the loopback", dict(networks=["192.0.2.72/32", "203.0.113.0/24"]),
           dict(on="r1", networks=["192.0.2.71/32", "203.0.113.0/24"]), "networks",
           t17("networks: 203.0.113.0/24", "networks", own))


def po21():
    sp = cm.NOS_PROVIDERS["sonic-vm"]
    from cassian_nos_types import impl as _impl_tok
    cases = [(l, _w14_topo(s), _w14_topo(c), tok, m) for l, s, c, tok, m in _w14_scenario_cases()]
    cases += [(l, _w14_topo(**k), _w14_topo(**c), tok, m) for l, k, c, tok, m in _w14_key_cases()]
    check("PO-21 the forms cover every token pinned here, and the provider declares each with its ratified reason",
          {c[3] for c in cases} == set(W14_REASONS)
          and all(sp.capabilities.get(t) is not None and sp.capabilities[t].message == m for t, m in W14_REASONS.items()))
    check("PO-21 the topology the forms are put on is admitted without them", _w14(_w14_topo()) == (None, ""))
    saved = dict(sp.capabilities)
    for label, vm, container, tok, want in cases:
        got = _w14(vm)
        check("PO-21 %s on the sonic-vm node: refused, exit 2, the ratified text whole" % label, got == (2, want))
        check("PO-21 %s %s: admitted (the controlled difference)"
              % (label, "moved to a host, by node and iface" if tok == "packet_capture" else "between container nodes"),
              _w14(container) == (None, ""))
        try:
            sp.capabilities[tok] = _impl_tok()
            planted = _w14(vm)
            sp.capabilities.pop(tok)
            undeclared = _w14(vm)
        finally:
            sp.capabilities.clear()
            sp.capabilities.update(saved)
        if tok == "packet_capture":  # B36: the type of the node decides, and not what its provider declares
            (act, spec), = vm["scenarios"][0]["steps"][0].items()
            t = spec["target"]
            text = PMR_CAPTURE_NODE % ("s1", "sonic-vm") if "node" in t else PMR_CAPTURE_LINK % (t["a"], t["b"])
            check("PO-21 %s: still refused once the provider declares %s implemented, by the node's type or the link form" % (label, tok),
                  planted == (2, "ERROR: scenario 'w14' step[1].%s.target: %s\n" % (act, text)))
        else:
            check("PO-21 %s: admitted once the provider declares %s implemented" % (label, tok), planted == (None, ""))
        check("PO-21 %s: still refused, exit 2, when the provider does not declare %s (deny-by-default)" % (label, tok),
              undeclared[0] == 2 and "capability '%s' is not declared by NOS provider 'sonic-vm'" % tok in undeclared[1])
    check("PO-21 provider capabilities restored", dict(sp.capabilities) == saved)

    for entry in ("192.0.2.72/32", " 192.0.2.72/32 ", "192.0.2.72"):
        check("PO-21 the node's own loopback as %r is admitted (BR-24: compared as a network)" % entry,
              _w14(_w14_topo(networks=[entry])) == (None, ""))
    for entry in ("192.0.2.73/32", "192.0.2.72/24", "192.0.2.0/24", "nonsense", 0):
        code, msg = _w14(_w14_topo(networks=[entry]))
        check("PO-21 the networks entry %r is refused and named" % (entry,), code == 2 and "'networks: %s'" % entry in msg)
    code, msg = _w14(_w14_topo(networks=["192.0.2.72/32"], router_id=_DROP))
    check("PO-21 a node with no router_id has no own loopback: the entry is refused",
          code == 2 and "own loopback, <router_id>/32, or remove it" in msg)
    for k, v in (("networks", []), ("networks", None), ("bgp", {"route_maps": []}), ("ospf", {}), ("static_routes", []),
                 ("bgp", {"neighbors": [{"peer": "r1", "remote_as": 65071, "ipv4_unicast": {"route_map_in": ""}}]})):
        check("PO-21 an empty key declares nothing: %s %r is admitted" % (k, v), _w14(_w14_topo(**{k: v})) == (None, ""))
    check("PO-21 a pcap_stop with no target names no node: admitted", _w14(_w14_topo({"pcap_stop": {}})) == (None, ""))

    every = dict(bgp={"route_maps": _W14_RM, "neighbors": [{"peer": "r1", "remote_as": 65071,
                                                            "ipv4_unicast": {"route_map_in": "RM1"}}]},
                 ospf={"area": 0, "networks": ["10.0.0.0/24"]}, static_routes=_W14_ROUTE, networks=["203.0.113.0/24"])
    cfg = os.path.join(os.path.dirname(_HERE), "topologies", "sonic-preconfigured-boot-config-db.json")
    check("PO-21 a preconfigured node with every key is admitted (45G-S14-R3)",
          _w14(_w14_topo(sonic_mode="preconfigured", sonic_config_db=cfg, **every)) == (None, ""))
    left, order = copy.deepcopy(every), []
    drop = {"bgp.route_maps": lambda: left["bgp"].pop("route_maps"),
            "bgp.neighbors[1].ipv4_unicast.route_map_in": lambda: left["bgp"].pop("neighbors"),
            "ospf": lambda: left.pop("ospf"), "static_routes": lambda: left.pop("static_routes"),
            "networks: 203.0.113.0/24": lambda: left.pop("networks")}
    for _ in drop:
        msg = _w14(_w14_topo(sonic_mode="generated", **left))[1]
        named = next((k for k in drop if "node 's1': '%s' is refused" % k in msg), None)
        order.append(named)
        if named is None:
            break
        drop[named]()
    check("PO-21 with every key at once, sonic_mode written, the first offender is named in the declared order (D20)",
          order == list(drop) and _w14(_w14_topo(sonic_mode="generated", **left)) == (None, ""))

    import yaml as _yaml
    with tempfile.TemporaryDirectory(prefix="w14-") as tmp:
        for label, vm, _c, _tok, want in (cases[0], cases[1], cases[-1]):
            path = os.path.join(tmp, "w14.yaml")
            with open(path, "w", encoding="utf-8") as fh:
                _yaml.safe_dump(vm, fh, sort_keys=False)
            r1, r2 = (subprocess.run([sys.executable, "-B", os.path.join(_SRC, "cassian.py"), "validate", path],
                                     cwd=tmp, capture_output=True, text=True, timeout=120) for _ in range(2))
            check("PO-21 `cassian validate`, %s: exit 2, the same text, the same bytes twice" % label,
                  r1.returncode == 2 and r1.stderr == want
                  and (r1.returncode, r1.stdout, r1.stderr) == (r2.returncode, r2.stdout, r2.stderr))


# ---------------------------------------------------------------- PO-23 (§4.5-g WI-15)
W15_REASON = ("Cassian Gate builds a fabric leaf's BGP from the fabric alone: the fabric's AS number, and a session with each "
              "peer the fabric gives it")
_W15_FABRIC = "ERROR: Topology invalid: node 'leaf1': '%s' is refused on a 'sonic-vm' node that is a leaf of 'fabric.evpn'. "
_W15_OTHER_MODE = "or set sonic_mode: preconfigured and supply the node's complete config_db.json.\n"


def _w15_topo(on="leaf1", fabric=True, **keys):
    """spine1 (frr) -- leaf1 (sonic-vm), spine1 -- leaf2 (frr) -- h2 (host); outside the fabric ext1 (frr) -- leaf1 and
    ext1 -- s9 (sonic-vm). `keys` go on the node named `on`; _DROP removes one."""
    vm = {"type": "sonic-vm", "runtime": "vm", "image": _VM_IMAGE}
    td = {
        "name": "w15-refusals",
        "fabric": {"evpn": {"enabled": fabric, "mode": "vlan-aware", "asn": 65100}},
        "vlans": {10: {"vni": 10100}},
        "nodes": [
            {"name": "spine1", "type": "frr", "role": "spine", "evpn_rr": True, "router_id": "192.0.2.81"},
            dict(vm, name="leaf1", role="leaf", router_id="192.0.2.82"),
            {"name": "leaf2", "type": "frr", "role": "leaf", "router_id": "192.0.2.83"},
            {"name": "h2", "type": "host", "attach": "leaf2", "vlan": 10, "ip": "10.10.10.12/24", "gw": "10.10.10.1",
             "mac": "00:11:22:33:44:66"},
            {"name": "ext1", "type": "frr", "asn": 65198, "router_id": "192.0.2.84",
             "bgp": {"neighbors": [{"peer": "s9", "remote_as": 65109}]}},
            dict(vm, name="s9", router_id="192.0.2.85"),
        ],
        "links": [{"endpoints": ["spine1:eth1", "leaf1:eth1"]}, {"endpoints": ["spine1:eth2", "leaf2:eth1"]},
                  {"endpoints": ["h2:eth1", "leaf2:eth2"]}, {"endpoints": ["ext1:eth1", "leaf1:eth2"]},
                  {"endpoints": ["ext1:eth2", "s9:eth1"]}],
        "tests": [],
    }
    next(n for n in td["nodes"] if n["name"] == on).update(keys)
    return td


def _w15_candidate(role):
    """The five lines a candidate with a PORT table is refused with, on a generated node of `role` (or none)."""
    import json as _json
    from pathlib import Path as _Path
    import cassian_nos_sonic as _ns
    err = io.StringIO()
    with tempfile.TemporaryDirectory(prefix="w15-") as tmp:
        path = _Path(tmp) / "leaf1.json"
        path.write_text(_json.dumps({"PORT": {}}), encoding="utf-8")
        node = dict({"name": "leaf1", "sonic_mode": "generated"}, **({"role": role} if role else {}))
        try:
            with contextlib.redirect_stderr(err):
                _ns.candidate_validate(path, node)
            return None
        except SystemExit:
            return err.getvalue().replace(str(path), "<file>").splitlines()


def po23():
    from cassian_nos_types import impl as _impl_tok
    sp, saved = cm.NOS_PROVIDERS["sonic-vm"], dict(cm.NOS_PROVIDERS["sonic-vm"].capabilities)
    out = lambda **more: {"neighbors": [dict({"peer": "ext1", "remote_as": 65198}, **more)]}
    t22 = (_W15_FABRIC % "bgp.neighbors" + "Why: %s. Valid: remove it, or declare that session on a node outside the "
           "fabric.\n" % W15_REASON)
    t23 = lambda v: (_W15_FABRIC % ("asn: %s" % v) + "Why: %s. Valid: remove it, or give the fabric's, 65100.\n" % W15_REASON)
    check("PO-23 the provider declares fabric_leaf_bgp with the ratified reason",
          "fabric_leaf_bgp" in saved and saved["fabric_leaf_bgp"].message == W15_REASON)
    check("PO-23 the topology the forms are put on is admitted without them", _w14(_w15_topo()) == (None, ""))
    every = dict(networks=["203.0.113.0/24"], static_routes=_W14_ROUTE, ospf={"area": 0})
    forms = (
        ("a neighbour outside the fabric", dict(bgp=out()), t22),
        ("the leaf's own spine as a neighbour", dict(bgp={"neighbors": [{"peer": "spine1", "remote_as": 65100}]}), t22),
        ("a neighbour that carries a route_map_in (D22)", dict(bgp=out(ipv4_unicast={"route_map_in": "RM1"})), t22),
        ("another asn", dict(asn=65199), t23(65199)),
        ("an asn that is not a number", dict(asn="x"), t23("x")),
        ("both keys, the neighbour first (D22)", dict(asn=65199, bgp=out()), t22),
        ("another asn before the keys of D20 (D22)", dict(asn=65199, **every), t23(65199)),
    )
    for label, keys, want in forms:
        check("PO-23 %s on the SONiC leaf: refused, exit 2, the ratified text whole" % label,
              _w14(_w15_topo(**keys)) == (2, want))
    for label, keys in (("the fabric's asn as a number", dict(asn=65100)), ("the fabric's asn as text", dict(asn="65100")),
                        ("the fabric's asn, padded", dict(asn=" 65100 ")), ("an empty neighbour list", dict(bgp={"neighbors": []})),
                        ("a null neighbour list", dict(bgp={"neighbors": None})), ("a null asn", dict(asn=None)),
                        ("an empty asn", dict(asn=""))):
        check("PO-23 %s on the SONiC leaf: admitted" % label, _w14(_w15_topo(**keys)) == (None, ""))
    both = dict(asn=65199, bgp=out())
    for on, what in (("leaf2", "the frr leaf"), ("spine1", "the frr spine"), ("s9", "a sonic-vm node outside the fabric")):
        check("PO-23 both keys on %s: admitted (the controlled difference)" % what, _w14(_w15_topo(on, **both)) == (None, ""))
    check("PO-23 both keys on the same node with the fabric off: admitted", _w14(_w15_topo(fabric=False, **both)) == (None, ""))
    try:
        sp.capabilities["fabric_leaf_bgp"] = _impl_tok()
        planted = _w14(_w15_topo(**both))
        sp.capabilities.pop("fabric_leaf_bgp")
        undeclared = [_w14(_w15_topo(**k)) for k in (dict(bgp=out()), dict(asn=65199))]
    finally:
        sp.capabilities.clear()
        sp.capabilities.update(saved)
    check("PO-23 both keys admitted once the provider declares fabric_leaf_bgp implemented", planted == (None, ""))
    check("PO-23 each key still refused, exit 2, when the provider does not declare it (deny-by-default)",
          all(c == 2 and "capability 'fabric_leaf_bgp' is not declared by NOS provider 'sonic-vm'" in m for c, m in undeclared))
    check("PO-23 provider capabilities restored", dict(sp.capabilities) == saved)

    # T-24: the messages that offer the other mode elsewhere, on the leaf and on a sonic-vm node that is no fabric leaf.
    def t17(node, key, token, valid):
        return ("ERROR: Topology invalid: node '%s': '%s' is refused on a 'sonic-vm' node whose configuration Cassian Gate "
                "generates. Why: %s. Valid: %s" % (node, key, W14_REASONS[token], valid))
    offered = []
    for key, token, keys in (("bgp.route_maps", "route_maps", dict(bgp={"route_maps": _W14_RM})), ("ospf", "ospf", dict(ospf={"area": 0})),
                             ("static_routes", "static_routes", dict(static_routes=_W14_ROUTE)),
                             ("networks: 203.0.113.0/24", "networks", dict(networks=["203.0.113.0/24"]))):
        own = "list only the node's own loopback, %s/32, or " if token == "networks" else ""
        leaf, other = _w14(_w15_topo(**keys)), _w14(_w15_topo("s9", **keys))
        offered.append(leaf[1])
        check("PO-23 %s on the SONiC leaf: the text offers no other mode" % key,
              leaf == (2, t17("leaf1", key, token, (own and own % "192.0.2.82") + "remove it.\n")))
        check("PO-23 %s on a sonic-vm node outside the fabric: the text as it shipped" % key,
              other == (2, t17("s9", key, token, (own and own % "192.0.2.85") + "remove it, " + _W15_OTHER_MODE)))
    head = "ERROR: Topology invalid: node '%s': "
    for what, keys, leaf_text, other_text in (
            ("sonic_config_db declared", dict(sonic_config_db="/x/config_db.json"),
             "sonic_config_db is declared on a leaf of 'fabric.evpn', whose configuration Cassian Gate generates. Remove "
             "sonic_config_db.\n",
             "sonic_config_db is declared but sonic_mode is 'generated'. Either set sonic_mode: preconfigured to supply that "
             "artifact, or remove sonic_config_db.\n"),
            ("an unknown sonic_mode", dict(sonic_mode="x"), "sonic_mode must be 'generated' on a leaf of 'fabric.evpn' (got 'x')\n",
             "sonic_mode must be 'generated' or 'preconfigured' (got 'x')\n")):
        leaf, other = _w14(_w15_topo(**keys)), _w14(_w15_topo("s9", **keys))
        offered.append(leaf[1])
        check("PO-23 %s on the SONiC leaf: the text offers no other mode" % what, leaf == (2, head % "leaf1" + leaf_text))
        check("PO-23 %s on a sonic-vm node outside the fabric: the text as it shipped" % what,
              other == (2, head % "s9" + other_text))
        check("PO-23 %s on the same node with the fabric off: the text as it shipped" % what,
              _w14(_w15_topo(fabric=False, **keys)) == (2, head % "leaf1" + other_text))
    leaf, other = _w15_candidate("leaf"), _w15_candidate(None)
    check("PO-23 a candidate with platform-owned data: the leaf's text says only to remove it, the other node's is as shipped",
          leaf is not None and other is not None and leaf[:-1] == other[:-1] and leaf[-1] == "required: remove it"
          and other[-1] == "required: remove it, or set sonic_mode: preconfigured and supply a complete config_db.json")
    check("PO-23 no message of T-24 on the leaf names the other mode",
          not any("preconfigured" in m for m in offered + (leaf or ["preconfigured"])))
    code, msg = _w14(_w15_topo(sonic_mode="preconfigured", sonic_config_db="/x/config_db.json"))
    check("PO-23 the SONiC leaf with sonic_mode: preconfigured is refused (T-25's last sentence)",
          code not in (None, 0) and "cannot be an EVPN participant; use sonic_mode: generated" in msg)

    import yaml as _yaml
    with tempfile.TemporaryDirectory(prefix="w15-") as tmp:
        for label, keys, want in (forms[0], forms[3]):
            path = os.path.join(tmp, "w15.yaml")
            with open(path, "w", encoding="utf-8") as fh:
                _yaml.safe_dump(_w15_topo(**keys), fh, sort_keys=False)
            r1, r2 = (subprocess.run([sys.executable, "-B", os.path.join(_SRC, "cassian.py"), "validate", path],
                                     cwd=tmp, capture_output=True, text=True, timeout=120) for _ in range(2))
            check("PO-23 `cassian validate`, %s: exit 2, the same text, the same bytes twice" % label,
                  r1.returncode == 2 and r1.stderr == want
                  and (r1.returncode, r1.stdout, r1.stderr) == (r2.returncode, r2.stdout, r2.stderr))


# ---------------------------------------------------------------- PO-3 (Phase 2 pre-main repairs WI-2)
PMR_BAD_IDS = ("2001:db8::1", "192.0.2.1/32", "300.1.1.1", "abc", "", 7, " ")
_PMR_NODE = "ERROR: Topology invalid: nodes[%d] '%s': field 'router_id' must be an IPv4 literal if provided (e.g. 1.1.1.1).\n"
_PMR_LEAF = "ERROR: Topology invalid: node '%s': router_id must be a valid IP literal\n"
_PMR_NONE = "ERROR: Topology invalid: node '%s': router_id is required for EVPN participants\n"


# What an frr node's wrong router_id ends each command at (handover §6.2, measured at ed80003), and so a sonic-vm node's.
PMR_FRR_EXITS = {"validate": 2, "test <topology>": 2, "run": 2, "test --two-run, two topologies": 2, "up": 1,
                 "up <topology.resolved.yaml>": 1, "gen": 1, "preflight": 1, "test <lab>": 1, "collect": 1,
                 "test --two-run, one topology": 1}


def pmr_commands(bad, good, only=None):
    """Every command that reads a topology, or those named in `only`, on `bad`, through the CLI: {command: (exit, what it
    printed, what it touched)}. `good` is the baseline of the two-run with two topologies. No lab can start: `sudo`,
    `containerlab` and `docker` are stand-ins that write their call down and fail, so a command that is not refused ends
    there. What it touched: those calls, and the files that changed."""
    import yaml as _yaml
    out = {}
    with tempfile.TemporaryDirectory(prefix="pmr-") as tmp:
        lab = os.path.join(tmp, "labs", "clab-" + bad["name"])
        for d in (lab, os.path.join(tmp, "kept"), os.path.join(tmp, "candidate", "frr")):
            os.makedirs(d)
        f, g, kept = (os.path.join(tmp, n) for n in ("bad.yaml", "good.yaml", os.path.join("kept", "topology.resolved.yaml")))
        for path, td in ((f, bad), (g, good), (kept, bad), (os.path.join(lab, "topology.resolved.yaml"), bad)):
            with open(path, "w", encoding="utf-8") as fh:
                _yaml.safe_dump(td, fh, sort_keys=False)
        with open(os.path.join(tmp, "candidate", "frr", "r1.conf"), "w", encoding="utf-8") as fh:
            fh.write("hostname r1\n")
        os.makedirs(os.path.join(tmp, "bin"))
        for tool in ("sudo", "containerlab", "docker"):
            with open(os.path.join(tmp, "bin", tool), "w", encoding="utf-8") as fh:
                fh.write('#!/bin/sh\necho "%s $*" >> "$PMR_CALLED"\nexit 97\n' % tool)
            os.chmod(os.path.join(tmp, "bin", tool), 0o755)
        called = os.path.join(tmp, "called")
        env = dict(os.environ, PMR_CALLED=called, PATH=os.path.join(tmp, "bin") + os.pathsep + os.environ.get("PATH", ""))
        two = ["test", "--two-run", "--two-run-topology", f]
        files = lambda: {os.path.join(d, n): os.path.getmtime(os.path.join(d, n)) for d, _s, ns in os.walk(tmp) for n in ns}
        for cmd, argv in (("validate", ["validate", f]), ("test <topology>", ["test", f]), ("run", ["run", f]),
                          ("test --two-run, two topologies", two + ["--two-run-baseline-topology", g]), ("up", ["up", f]),
                          ("up <topology.resolved.yaml>", ["up", kept]), ("gen", ["gen", f]), ("preflight", ["preflight", f]),
                          ("test <lab>", ["test", bad["name"]]), ("collect", ["collect", bad["name"]]),
                          ("test --two-run, one topology", two + ["--candidate-config", os.path.join(tmp, "candidate")])):
            if only and cmd not in only:
                continue
            before = files()
            r = subprocess.run([sys.executable, "-B", os.path.join(_SRC, "cassian.py")] + argv, cwd=tmp, env=env,
                               capture_output=True, text=True, timeout=120)
            calls = open(called, encoding="utf-8").read().splitlines() if os.path.exists(called) else []
            if calls:
                os.remove(called)
            after = files()
            out[cmd] = (r.returncode, r.stdout + r.stderr,
                        calls + sorted(os.path.relpath(n, tmp) for n in set(before) | set(after) if before.get(n) != after.get(n)))
    return out


def po3():
    cfg = os.path.join(os.path.dirname(_HERE), "topologies", "sonic-preconfigured-boot-config-db.json")
    modes = (("generated", {}), ("preconfigured", dict(sonic_mode="preconfigured", sonic_config_db=cfg)))
    places = [("outside a fabric", _w14_topo, "r1", 1, "s1", 2), ("beside a fabric", _w15_topo, "ext1", 5, "s9", 6)]
    for where, topo, frr, i, vm, j in places:
        for rid in PMR_BAD_IDS:
            check("PO-3 router_id %r on an frr node %s: frr's text, code 1 (PB-3)" % (rid, where),
                  _w14(topo(on=frr, router_id=rid)) == (1, _PMR_NODE % (i, frr)))
        for mode, keys in modes:
            check("PO-3 a %s sonic-vm node %s with an IPv4 router_id is admitted (the control)" % (mode, where),
                  _w14(topo(on=vm, **keys)) == (None, ""))
            for rid in PMR_BAD_IDS:
                check("PO-3 router_id %r on a %s sonic-vm node %s: frr's text, frr's code" % (rid, mode, where),
                      _w14(topo(on=vm, router_id=rid, **keys)) == (1, _PMR_NODE % (j, vm)))
            for rid in (None, _DROP):
                td = topo(on=vm, **dict(keys, router_id=rid))
                for n in td["nodes"]:
                    if n.get("router_id") is _DROP:
                        n.pop("router_id")
                check("PO-3 %s router_id on a %s sonic-vm node %s is admitted: it stays optional"
                      % ("a null" if rid is None else "no", mode, where), _w14(td) == (None, ""))
    for rid in PMR_BAD_IDS:
        want = _PMR_NONE if not str(rid).strip() or not isinstance(rid, str) else _PMR_LEAF
        both = [(1, _PMR_NODE % (i, on)) if rid == "2001:db8::1" else (1, want % on) for i, on in ((3, "leaf2"), (2, "leaf1"))]
        check("PO-3 router_id %r on the frr leaf and on the SONiC leaf: one text, one code" % (rid,),
              [_w14(_w15_topo(on, router_id=rid)) for on in ("leaf2", "leaf1")] == both)
        check("PO-3 router_id %r on a preconfigured SONiC leaf: refused" % (rid,),
              _w14(_w15_topo("leaf1", router_id=rid, **modes[1][1]))[0] is not None)
    for rid in ("192.0.2.72", " 192.0.2.72 ", "0.0.0.1", "255.255.255.255"):
        for mode, keys in modes:
            check("PO-3 router_id %r on a %s sonic-vm node: admitted, and its own loopback with it" % (rid, mode),
                  _w14(_w14_topo(router_id=rid, networks=["%s/32" % rid.strip()], **keys)) == (None, ""))
        check("PO-3 router_id %r on the SONiC leaf: admitted, and its own loopback with it" % rid,
              _w14(_w15_topo(router_id=rid, networks=["%s/32" % rid.strip()])) == (None, ""))
    for on, i in (("r1", 1), ("s1", 2)):
        got = pmr_commands(_w14_topo(on=on, router_id="2001:db8::1"), _w14_topo())
        for cmd, (code, said, touched) in got.items():
            check("PO-3 `%s` with an IPv6 router_id on %s: exit %d, the text whole, nothing touched" % (cmd, on, PMR_FRR_EXITS[cmd]),
                  code == PMR_FRR_EXITS[cmd] and _PMR_NODE % (i, on) in said and not touched)


def main():
    # ---------------------------------------------------------------- ruled case (a)
    # interface_state declared via `node:` -- no frr gate intervenes; reaches the
    # runtime gate only via the invariant block's node->src backfill.
    a_o, a_m = _validate({
        "name": "ifs-vm", "kind": "invariant", "type": "interface_state",
        "node": "s1", "interface": "eth1",
    })
    check("(a) interface_state via node: on vm node rejected", a_o == "die")
    check("(a) rejection is the RUNTIME gate (proves node->src backfill dependency)",
          _is_runtime_gate(a_m))
    check("(a) message names the kind, reading 'an invariant' (REQ-45G-44)",
          "an invariant test of type 'interface_state' has" in a_m)
    check("(a) PO-19 the field is the one the operator wrote, node, not the back-filled src (REQ-45G-44)",
          "has 'node: s1'" in a_m and "Valid: give 'node' a node" in a_m and "'src: s1'" not in a_m)
    check("(a) message names the node", "'s1'" in a_m)

    # ---------------------------------------------------------------- ruled case (b) [FLIPPED]
    # Ruling alpha (2026-09-25, SP #1): the bgp_community src gate reads the src
    # type's provider capability (PBE-P2-6); sonic-vm declares bgp_community IMPL
    # (H1-b1), so bgp_community on a vm node now VALIDATES -- REQ-45D-25(a)'s case
    # for that kind, in the shape of case (c). Case (g) keeps type-gate-first.
    b_o, _b_m = _validate({
        "name": "bc-vm", "kind": "invariant", "type": "bgp_community",
        "src": "s1", "prefix": "10.0.0.0/24", "expected": "65000:100",
    })
    check("(b) bgp_community src on vm node now VALIDATES (ruling alpha)", b_o == "ok")

    # ---------------------------------------------------------------- ruled case (c) [FLIPPED]
    # REQ-45a-6a: ping left the exec-into gate. The VM runtime backend now executes
    # ping against the guest via the delivered dispatch, so ping-on-vm VALIDATES.
    # The one-template §13 assertions move to a still-gated kind (P-13, tcp).
    c_o, _c_m = _validate({
        "name": "ping-vm-src", "kind": "ping", "src": "s1", "dst": "r1",
    })
    check("(c) ping src on vm node now VALIDATES (handoff to delivered dispatch)", c_o == "ok")

    # ---------------------------------------------------------------- ruled case (d)
    # §4.5-g WI-12 (R-1, H-5; REQ-45G-42): FLIPPED. The provider declares the source-role token tcp_src, so a
    # tcp test from the vm node validates; the engine runs it by the guest probe.
    d_o, d_m = _validate({
        "name": "tcp-vm-src", "kind": "tcp", "src": "s1", "dst": "r1", "port": 443,
    })
    check("(d) PO-19 tcp src on vm node now VALIDATES (tcp_src declared)", d_o == "ok")

    # ---------------------------------------------------------------- ruled case (e)
    e_o, e_m = _validate({
        "name": "tcp-vm-dst", "kind": "tcp", "src": "r1", "dst": "s1", "port": 443,
    })
    check("(e) tcp dst (listener) on vm node rejected", e_o == "die")
    check("(e) rejection is the RUNTIME gate", _is_runtime_gate(e_m))
    check("(e) message names dst", "has 'dst: s1'" in e_m and "Valid: give 'dst' a node" in e_m)
    check("(e) PO-19 the source role is named as valid for the node type",
          "Valid: give 'dst' a node whose resolved runtime is 'container'; a 'sonic-vm' node may be "
          "the test's src. " in e_m)

    # ---------------------------------------------------------------- ruled case (f)
    # route_prefix declared via `on:` -- the alias the shipped gate's (src|from) read
    # would not see without the generic on->src backfill running earlier in the same
    # loop iteration. Same shape as case (a), different backfill. Addendum #2.
    # H1-b3 script 2b-i (founder ruling Decision 3 = (i), 2026-10-05): sonic-vm now
    # declares route_prefix IMPL, so the case un-declares it on the provider for its
    # own duration -- the (b)-NV pattern -- and keeps its REJECT expectation; (f')
    # asserts ACCEPT on the shipped declaration.
    _f_sp = cm.NOS_PROVIDERS["sonic-vm"]
    _f_saved = dict(_f_sp.capabilities)
    try:
        _f_sp.capabilities.pop("route_prefix", None)
        f_o, f_m = _validate({
            "name": "rp-vm", "kind": "route_prefix", "on": "s1", "prefix": "10.0.0.0/24",
        })
    finally:
        _f_sp.capabilities.clear()
        _f_sp.capabilities.update(_f_saved)
    check("(f) the case un-declared a shipped IMPL token (route_prefix declared outside it)",
          "route_prefix" in _f_saved)
    check("(f) provider capabilities restored after the case", dict(_f_sp.capabilities) == _f_saved)
    check("(f) route_prefix via on: on vm node rejected", f_o == "die")
    check("(f) rejection is the RUNTIME gate (proves on->src backfill dependency)",
          _is_runtime_gate(f_m))
    check("(f) message names the kind and the field written (on)", "a route_prefix test has 'on: s1'" in f_m)
    check("(f) message names the node", "'s1'" in f_m)
    fa_o, fa_m = _validate({
        "name": "rp-vm-ok", "kind": "route_prefix", "on": "s1", "prefix": "10.0.0.0/24",
    })
    check("(f') route_prefix via on: on vm node VALIDATES on the shipped declaration "
          "(Decision 3 = (i))", fa_o == "ok")

    # ---------------------------------------------------------------- ruled case (g)
    # ospf_neighbor_up: the src type check fires FIRST, ahead of the runtime gate
    # -- type-gate-first ordering (REQ-45a-7; OSPF anchor; Pin-2). Since REQ-45D-17
    # (D-047.VAL, the anchor's UNSUP-with-clear-error disposition) a sonic-vm src
    # meets the deterministic UNSUPPORTED message at that check, not the frr-only
    # message; the case still REJECTs, which is what handover §3 reads
    # "unweakened" to require (no REJECT case turned ACCEPT). 'neighbor' is
    # required or an earlier field check pre-empts, so the test is well-formed to
    # reach the type check.
    g_o, g_m = _validate({
        "name": "ospf-vm-src", "kind": "invariant", "type": "ospf_neighbor_up",
        "src": "s1", "neighbor": "2.2.2.2",
    })
    check("(g) ospf_neighbor_up src on vm node rejected", g_o == "die")
    check("(g) rejection carries the REQ-45D-17 UNSUPPORTED text, not the runtime gate's "
          "(type-gate-first)",
          "type ospf_neighbor_up is unsupported on node s1 (type sonic-vm)" in g_m
          and not _is_runtime_gate(g_m))

    # ---------------------------------------------------------------- P-13
    # DC v2.1 §13 (a)/(b)/(c) are non-negotiable for hard-fail rejection of
    # authoritative input. Asserted on the tcp case (e): since §4.5-g WI-12 a tcp
    # source on a sonic-vm node runs (case (d)), and the destination stays refused,
    # with T-5's one template.
    check("P-13 (a) what: names the offending reference and its runtime",
          "has 'dst: s1', and 's1' is a vm-runtime node of type 'sonic-vm'" in e_m)
    check("P-13 (a) what: states it is refused, with a reason, not broken",
          "; this is refused. Why: " in e_m and "broken" not in e_m)
    check("P-13 (b) where: names the input locus",
          "tests[1] (tcp-vm-dst)" in e_m)
    check("P-13 (c) valid: names the corrective action",
          "Valid: give 'dst' a node whose resolved runtime is 'container'" in e_m)
    check("P-13 (c) valid: cites the contract clause defining validity",
          "DC v2.1 §10" in e_m)
    check("P-13 explains WHY in the provider's words, not the launcher sentence (R-7)",
          "Why: a tcp test runs from a sonic-vm node" in e_m and "vrnetlab launcher" not in e_m
          and "wrong entity" not in e_m)

    # ---------------------------------------------------------------- P-CARVE
    # ping dst/to/to_ip are addressing only -- dataplane ICMP to a vm node is
    # legitimate evidence and must NOT be gated.
    pc1_o, _ = _validate({"name": "ping-dst-vm", "kind": "ping", "src": "r1", "dst": "s1"})
    check("P-CARVE ping dst on vm node NOT gated", pc1_o == "ok")
    pc2_o, _ = _validate({"name": "ping-to-ip", "kind": "ping", "src": "r1", "to_ip": "10.0.0.2"})
    check("P-CARVE ping to_ip NOT gated", pc2_o == "ok")
    pc3_o, _ = _validate({"name": "ping-to", "kind": "ping", "src": "r1", "to": "10.0.0.2"})
    check("P-CARVE ping to NOT gated", pc3_o == "ok")

    # ---------------------------------------------------------------- P-IP
    ip_o, _ = _validate({"name": "tcp-ip-dst", "kind": "tcp", "src": "r1",
                         "dst": "10.0.0.2", "port": 443})
    check("P-IP IP-literal tcp dst not gated (only node names resolve to a runtime)",
          ip_o == "ok")

    # ---------------------------------------------------------------- P-MAP
    # Undeclared names keep existing behaviour: this gate introduces no new
    # declaration hard-fail (carry-forward note §3). Whatever happens to an
    # undeclared tcp src, it must not be THIS gate.
    map_o, map_m = _validate({"name": "tcp-undeclared", "kind": "tcp",
                              "src": "nosuchnode", "dst": "r1", "port": 443})
    check("P-MAP undeclared src not rejected by the runtime gate",
          not (map_o == "die" and _is_runtime_gate(map_m)))

    # ---------------------------------------------------------------- P-ALIAS
    al1_o, _al1_m = _validate({"name": "ping-from-vm", "kind": "ping",
                               "from": "s1", "dst": "r1"})
    check("P-ALIAS ping 'from' on vm now validates (ping left the gate)", al1_o == "ok")
    al2_o, al2_m = _validate({"name": "tcp-to-vm", "kind": "tcp", "src": "r1",
                              "to": "s1", "port": 443})
    check("P-ALIAS tcp 'to' alias is read, and named as the operator wrote it (PO-19)",
          al2_o == "die" and _is_runtime_gate(al2_m) and "has 'to: s1'" in al2_m
          and "Valid: give 'to' a node" in al2_m)

    # ---------------------------------------------------------------- P-NR
    nr1_o, _ = _validate({"name": "ping-ok", "kind": "ping", "src": "r1", "dst": "r2"})
    check("P-NR container ping still validates", nr1_o == "ok")
    nr2_o, _ = _validate({"name": "tcp-ok", "kind": "tcp", "src": "r1", "dst": "r2",
                          "port": 443})
    check("P-NR container tcp still validates", nr2_o == "ok")
    nr3_o, _ = _validate({"name": "ifs-ok", "kind": "invariant", "type": "interface_state",
                          "node": "r1", "interface": "eth1"})
    check("P-NR container interface_state still validates", nr3_o == "ok")
    nr4_o, _ = _validate({"name": "rp-ok", "kind": "route_prefix", "on": "r1",
                          "prefix": "10.0.0.0/24"})
    check("P-NR container route_prefix via on: still validates", nr4_o == "ok")

    # ---------------------------------------------------------------- P-DET
    dt1_o, dt1_m = _validate({"name": "tcp-vm-dst", "kind": "tcp", "src": "r1", "dst": "s1", "port": 443})
    dt2_o, dt2_m = _validate({"name": "tcp-vm-dst", "kind": "tcp", "src": "r1", "dst": "s1", "port": 443})
    check("P-DET deterministic rejection message", dt1_o == "die" and dt1_m == dt2_m and dt1_m == e_m)

    # ---------------------------------------------------------------- PO-19
    # §4.5-g WI-12 (R-1, R-2, R-7, H-5; REQ-45G-42 to -44; handover §15.1): the gate reads tcp by role, and its one
    # message gives the provider's own reason. Coverage limit (PBE-P2-8): the text legs read the message validate
    # raises; a paraphrase of a reason elsewhere is not read.
    from cassian_nos_types import CAP_IMPL as _P19_IMPL, CAP_UNSUP as _P19_UNSUP
    from cassian_nos_types import capability_for as _p19_cap, impl as _p19_impl
    _p19 = cm.NOS_PROVIDERS["sonic-vm"]
    # The declarations themselves: capability_for answers UNSUP with a generated message for a token the provider
    # does not declare, so it cannot tell a declared refusal from an undeclared one.
    _p19_dt, _p19_di = _p19.capabilities.get("tcp"), _p19.capabilities.get("interface_state")
    _p19_tcp = (_p19_dt.message if _p19_dt is not None else "") or ""
    _p19_ifs = (_p19_di.message if _p19_di is not None else "") or ""
    check("PO-19 the provider declares tcp and interface_state unsupported with a message, and tcp_src implemented",
          bool(_p19_tcp) and bool(_p19_ifs) and _p19_dt.state == _P19_UNSUP and _p19_di.state == _P19_UNSUP
          and _p19_cap(_p19, "tcp_src").state == _P19_IMPL)
    check("PO-19 a tcp dst refusal carries the provider's tcp message (R-2; REQ-45G-43)",
          bool(_p19_tcp) and ("Why: %s. " % _p19_tcp) in e_m)
    check("PO-19 the alias 'to' refusal carries the provider's tcp message",
          bool(_p19_tcp) and ("Why: %s. " % _p19_tcp) in al2_m)
    check("PO-19 interface_state via node: carries the provider's interface_state message (REQ-45G-44)",
          bool(_p19_ifs) and ("Why: %s. " % _p19_ifs) in a_m)
    _p19_u_o, _p19_u_m = _validate({"name": "emv-vm", "kind": "invariant", "type": "evpn_mac_route_valid",
                                    "src": "s1", "prefix": "10.0.0.0/24", "dst": "10.0.0.1",
                                    "neighbor": "2.2.2.2", "interface": "eth1", "peer": "r1",
                                    "mac": "aa:bb:cc:dd:ee:ff", "vni": 100, "vtep": "10.0.0.9"})
    check("PO-19 a type the provider does not declare is refused with the generated reason",
          "evpn_mac_route_valid" not in _p19.capabilities and _p19_u_o == "die" and _is_runtime_gate(_p19_u_m)
          and "Why: node type 'sonic-vm' does not implement evpn_mac_route_valid. " in _p19_u_m
          and "an invariant test of type 'evpn_mac_route_valid' has 'src: s1'" in _p19_u_m)
    check("PO-19 no refusal carries the launcher sentence (R-7)",
          all("vrnetlab launcher" not in _m and "Container exec reaches" not in _m and "wrong entity" not in _m
              for _m in (a_m, e_m, f_m, al2_m, _p19_u_m)))
    check("PO-19 the derived list reads tcp as a destination-only refusal",
          "refuses, per its provider's declarations: tests tcp to a node of this type;" in e_m)
    _p19_saved = dict(_p19.capabilities)
    _p19_both = _p19_nosrc = False
    try:
        _p19.capabilities["tcp"] = _p19_impl()  # a provider with tcp implemented admits both roles
        _p19_s = _validate({"name": "p19-src", "kind": "tcp", "src": "s1", "dst": "r1", "port": 443})[0]
        _p19_d = _validate({"name": "p19-dst", "kind": "tcp", "src": "r1", "dst": "s1", "port": 443})[0]
        _p19_both = _p19_s == "ok" and _p19_d == "ok"
        _p19.capabilities.clear()
        _p19.capabilities.update(_p19_saved)
        _p19.capabilities.pop("tcp_src", None)  # without tcp_src a tcp source is refused again
        _p19_n_o, _p19_n_m = _validate({"name": "p19-nosrc", "kind": "tcp", "src": "s1", "dst": "r1",
                                        "port": 443})
        _p19_nosrc = (_p19_n_o == "die" and _is_runtime_gate(_p19_n_m) and "has 'src: s1'" in _p19_n_m
                      and "declarations: tests tcp;" in _p19_n_m)
    finally:
        _p19.capabilities.clear()
        _p19.capabilities.update(_p19_saved)
    check("PO-19 a provider planted with tcp implemented admits a tcp test in both roles", _p19_both)
    check("PO-19 without tcp_src a tcp source is refused, and the derived list reads plain tcp", _p19_nosrc)
    check("PO-19 provider capabilities restored", dict(_p19.capabilities) == _p19_saved)

    # ---------------------------------------------------------------- P-EC (error content)
    # REQ-45a-4b/-8: the readiness error classes and the copy-UNSUP text shipped in
    # the Finding-C commit are §13(a)(b)(c) surfaces; assert their corrected content.
    import cassian_runtime_vm as _rv
    # D-i (founder ruling 2026-09-24, BL-P2-4.5c-32): rc=5 is transient before the
    # deadline; the (b) text is emitted by the deadline classifier, byte-identical.
    check("P-EC (b) readiness rc=5 is transient before the deadline (D-i)",
          _rv.classify_guest_probe_rc("s1", _rv.VM_SSHPASS_RC_AUTH_FAIL) is None)
    _ec_b = _rv.guest_probe_deadline_error("s1", _rv.VM_SSHPASS_RC_AUTH_FAIL, 300)
    check("P-EC (b) readiness auth-fail names boot-time provenance (default: admin)",
          bool(_ec_b) and "default: admin" in _ec_b and "contrib/sonic-image-build/" in _ec_b)
    check("P-EC (b) readiness auth-fail cites the capabilities doc",
          bool(_ec_b) and "docs/vm-runtime-capabilities.md" in _ec_b)
    _ec_a = _rv.guest_probe_deadline_error("s1", _rv.VM_SSH_RC_CONNECT_FAIL, 300)
    check("P-EC (a) readiness connect-fail has a Valid: clause (no dangling fragment)",
          "Valid: a booted guest whose SSH service is listening" in _ec_a)
    _ec_c = _rv.guest_probe_deadline_error("s1", 1, 300)
    check("P-EC (c) readiness timeout has a Valid: clause",
          "Valid: a booted guest that executes commands" in _ec_c)
    try:
        _rv.VmRuntime().copy_from_node("lab", "s1", "/a", "/b")
        _ec_cu = ""
    except SystemExit as _e:
        _ec_cu = str(_e)
    check("P-EC copy-UNSUP is direction-accurate (from the guest NOS), not the falsified 'wrong entity'",
          "copying files from the guest NOS" in _ec_cu and "wrong entity" not in _ec_cu)
    check("P-EC copy-UNSUP names substrate_copy_from as the valid substrate-side surface",
          "substrate_copy_from" in _ec_cu)
    check("P-EC copy-UNSUP names no owning item (REQ-45F-5): copy to the guest is built, reading back is not",
          "4.5-f" not in _ec_cu
          and "Reading a guest file back to the host is not built: no product path needs it." in _ec_cu)

    # ---------------------------------------------------------------- P-ROUTE (dispatch (d)(v))
    # A substrate op reaches the substrate (bare argv into the wrapper); a NOS op
    # reaches the guest (ssh argv). Both traverse the wrapped ContainerRuntime.exec,
    # distinguished by argv shape -- lab-free, asserted on the dispatch facade.
    import subprocess as _sp
    class _RecWrapped(_rv.ContainerRuntime):
        def __init__(self):
            self.calls = []
        def node_id(self, lab, node):
            return "10.255.0.9"
        def exec(self, lab, node, cmd, *, check=False, capture_output=True,
                 interactive=False, timeout_s=None):
            self.calls.append(list(cmd))
            return _sp.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")
    _rec = _RecWrapped()
    _vm = _rv.VmRuntime(_rec)
    _vm.substrate_exec("lab", "s1", ["tc", "qdisc", "show"])
    _sub_argv = _rec.calls[-1]
    check("P-ROUTE substrate op reaches the substrate (bare argv, no ssh wrap)",
          _sub_argv[:3] == ["tc", "qdisc", "show"] and not any("ssh" in x for x in _sub_argv))
    _vm.exec("lab", "s1", ["show", "version"])
    _nos_argv = _rec.calls[-1]
    check("P-ROUTE NOS op reaches the guest (ssh argv into the guest)",
          any("ssh" in x for x in _nos_argv) and _nos_argv[:3] != ["show", "version"])
    _ndr = _rv.NodeDispatchingRuntime({"s1": "vm", "c1": "container"})
    check("P-ROUTE dispatch facade routes vm node -> VmRuntime",
          type(_ndr._for("s1")).__name__ == "VmRuntime")
    check("P-ROUTE dispatch facade routes container node -> ContainerRuntime",
          type(_ndr._for("c1")).__name__ == "ContainerRuntime")

    # ================================================================ REQ-45D-25
    # §4.5-d H1-b1 script 2 (founder rulings A, alpha, D1, A-prime); H1-b2 script 2
    # (founder ruling 1 of 2026-09-29) adds the advertised pair. Cases grow per
    # flip; existing cases (a)-(g) are not weakened ((b) re-targeted by ruling
    # alpha). The CI step that runs this file is unchanged.
    from cassian_nos_types import CAP_IMPL, capability_for
    _sp = cm.NOS_PROVIDERS["sonic-vm"]
    _impl = lambda tok: capability_for(_sp, tok).state == CAP_IMPL
    _flip = {
        "bgp_neighbor": {"kind": "bgp_neighbor", "src": "s1", "dst": "10.0.0.1"},
        "bgp_session_up": {"kind": "invariant", "type": "bgp_session_up",
                           "src": "s1", "dst": "10.0.0.1"},
        "bgp_localpref_equals": {"kind": "invariant", "type": "bgp_localpref_equals",
                                 "src": "s1", "prefix": "198.51.100.0/24", "expected": 250},
        "bgp_med_equals": {"kind": "invariant", "type": "bgp_med_equals",
                           "src": "s1", "prefix": "198.51.100.0/24", "expected": 4321},
        "bgp_community": {"kind": "invariant", "type": "bgp_community",
                          "src": "s1", "prefix": "10.0.0.0/24", "expected": "65000:100"},
        "bgp_as_path": {"kind": "invariant", "type": "bgp_as_path",
                        "src": "s1", "prefix": "198.51.100.0/24", "as_path": "^64999 64998"},
        # H1-b2 script 2: prefix from capture procedure rev 2 §1; peer r1 is s1's
        # declared link peer in this proof's topology.
        "route_advertised_to": {"kind": "invariant", "type": "route_advertised_to",
                                "src": "s1", "prefix": "203.0.113.0/24", "peer": "r1"},
        "route_not_advertised_to": {"kind": "invariant", "type": "route_not_advertised_to",
                                    "src": "s1", "prefix": "203.0.113.0/24", "peer": "r1"},
        # H1-b3 script 2b-i (founder rulings R2 of 2026-10-03, Decision 2 of 2026-10-05):
        # the three route kinds; prefixes from capture procedure 4_5d-h1b3-rib rev 1 §1.
        "route_prefix": {"kind": "route_prefix", "src": "s1", "prefix": "198.18.0.0/24"},
        "route_present": {"kind": "invariant", "type": "route_present",
                          "src": "s1", "prefix": "198.18.0.0/24"},
        "route_absent": {"kind": "invariant", "type": "route_absent",
                         "src": "s1", "prefix": "198.18.1.0/24"},
        # §4.5-e addendum 01, rule B26 (REQ-45E-76; ruling 45E-S13-R5): the four EVPN kinds SONiC declares, one
        # ACCEPT case each. The text-leg token is not a check kind. evpn_mac_route_valid stays undeclared and stays
        # in (b)'s still-gated set (rule B31: refused as today).
        "evpn_bgp_session_up": {"kind": "invariant", "type": "evpn_bgp_session_up",
                                "src": "s1", "peer": "r1"},
        "evpn_vni_route_present": {"kind": "invariant", "type": "evpn_vni_route_present",
                                   "src": "s1", "vni": 100},
        "evpn_mac_route_present": {"kind": "invariant", "type": "evpn_mac_route_present",
                                   "src": "s1", "mac": "aa:bb:cc:dd:ee:ff", "vni": 100},
        "evpn_mac_route_absent": {"kind": "invariant", "type": "evpn_mac_route_absent",
                                  "src": "s1", "mac": "aa:bb:cc:dd:ee:ff", "vni": 100},
    }
    # (a) one case per flipped kind: validate-ACCEPT on a vm node.
    for _k, _t in _flip.items():
        _o, _m = _validate(dict(_t, name="q25a-" + _k))
        check("Q25 (a) %s on vm node VALIDATES (declared IMPL)" % _k, _o == "ok" and _impl(_k))

    # (b) one case per still-gated kind: REJECT with the DERIVED text.
    # §4.5-g WI-12 (T-5): the list reads "Node type '<type>' refuses, per its provider's declarations", and tcp
    # reads "tcp to a node of this type" when the type admits a tcp source (tcp or tcp_src declared IMPL).
    _def_kinds = [k for k in ("tcp", "bgp_neighbor", "route_prefix") if not _impl(k)]
    _src_ok = _impl("tcp") or _impl("tcp_src")
    def _shown(ks):
        return [("tcp to a node of this type" if k == "tcp" and _src_ok else k) for k in ks]
    _def_types = [ty for ty in cm._INVARIANT_TYPES if not _impl(ty)]
    _clause = ("Node type 'sonic-vm' refuses, per its provider's declarations: tests %s; invariant types %s "
               % (", ".join(_shown(_def_kinds)), ", ".join(_def_types)))
    check("Q25 (b) still-gated set is non-empty and excludes every flipped kind",
          _def_kinds and _def_types and not (set(_flip) & set(_def_kinds + _def_types)))
    for _ty in _def_types:
        if _ty in ("ospf_neighbor_up",):  # its src type check fires first -- case (g)
            continue
        _o, _m = _validate({"name": "q25b-" + _ty, "kind": "invariant", "type": _ty,
                            "src": "s1", "prefix": "10.0.0.0/24", "dst": "10.0.0.1",
                            "neighbor": "2.2.2.2", "interface": "eth1", "peer": "r1",
                            "mac": "aa:bb:cc:dd:ee:ff", "vni": 100, "vtep": "10.0.0.9"})
        check("Q25 (b) %s on vm node REJECTED" % _ty,
              _o == "die" and ((_is_runtime_gate(_m) and _clause in _m) or "requires" in _m))
    for _nm, _m in (("tcp (e)", e_m), ("interface_state (a)", a_m)):
        check("Q25 (b) %s carries the derived deferred clause" % _nm, _clause in _m)
    # Case (f) ran with route_prefix un-declared (Decision 3 = (i)): its clause is the
    # one derived under that declaration -- the text moves with the declaration.
    _def_kinds_f = [k for k in ("tcp", "bgp_neighbor", "route_prefix")
                    if not _impl(k) or k == "route_prefix"]
    _clause_f = ("Node type 'sonic-vm' refuses, per its provider's declarations: tests %s; invariant types %s "
                 % (", ".join(_shown(_def_kinds_f)), ", ".join(_def_types)))
    check("Q25 (b) route_prefix (f) carries the clause derived under its in-case declaration",
          _clause_f in f_m)
    def _listed(msg):
        """Parse the derived clause into tokens -- never a substring test
        ('route_present' is a substring of 'evpn_mac_route_present')."""
        tail = msg.split("refuses, per its provider's declarations: tests ", 1)[-1].split(" (DC v2.1", 1)[0]
        kinds, _, types = tail.partition("; invariant types ")
        return ([x.strip() for x in kinds.split(",")], [x.strip() for x in types.split(",")])
    _lk, _lt = _listed(e_m)
    check("Q25 (b) derived clause names no flipped kind (token-parsed)",
          _lk == _shown(_def_kinds) and _lt == _def_types and not (set(_flip) & set(_lk + _lt)))

    # (b)-NV: the text and the decision move WITH the declaration, both directions.
    _tm_pool = [ty for ty in cm._INVARIANT_TYPES if not _impl(ty) and ty != "ospf_neighbor_up"]
    _tm_univ = {"src": "s1", "prefix": "10.0.0.0/24", "dst": "10.0.0.1", "neighbor": "2.2.2.2",
                "interface": "eth1", "peer": "r1", "mac": "aa:bb:cc:dd:ee:ff", "vni": 100,
                "vtep": "10.0.0.9"}

    # §4.5-e addendum 01, rule B26: once the four EVPN kinds are declared, the derived pool is evpn_mac_route_valid
    # and interface_state. interface_state takes a closed key set and wants `node`, so the universe above is refused
    # by its own input check before the runtime gate; it is declared as case (a) declares it, which reaches the gate.
    def _tm_decl(ty):
        if ty == "interface_state":
            return {"node": "s1", "interface": "eth1"}
        return dict(_tm_univ)
    check("Q25 (b)-NV too-much pool: at least two un-flipped invariant types (derived)",
          len(_tm_pool) >= 2)
    _saved = dict(_sp.capabilities)
    try:
        _sp.capabilities.pop("bgp_med_equals")          # too-little: un-declare a flip
        _o, _m = _validate(dict(_flip["bgp_med_equals"], name="nv-med"))
        _ok1 = _o == "die" and _is_runtime_gate(_m) and "bgp_med_equals" in _m
        _sp.capabilities["bgp_med_equals"] = _saved["bgp_med_equals"]
        _sp.capabilities.pop("bgp_neighbor")            # too-little: a test kind
        _o4, _m4 = _validate(dict(_flip["bgp_neighbor"], name="nv-bn"))
        _ok4 = (_o4 == "die" and _is_runtime_gate(_m4)
                and "bgp_neighbor" in _listed(_m4)[0])
        _sp.capabilities["bgp_neighbor"] = _saved["bgp_neighbor"]
        from cassian_nos_types import impl as _impl_tok
        # Since H1-b3 script 2b-i route_present / route_absent are flipped; the too-much
        # vehicles are the first two un-flipped types, derived at run time (founder ruling
        # Decision 3 = (i), 2026-10-05; ospf_neighbor_up excluded -- its src type check
        # fires first, case (g)).
        _tm_a, _tm_b = (_tm_pool + [None, None])[:2]
        _sp.capabilities[_tm_a] = _impl_tok()  # too-much: declare an un-flipped
        _o2, _m2 = _validate(dict(_tm_decl(_tm_a), name="nv-tm-a", kind="invariant", type=_tm_a))
        _ok2 = _o2 == "ok"
        _o3, _m3 = _validate(dict(_tm_decl(_tm_b), name="nv-tm-b", kind="invariant", type=_tm_b))
        _ok3 = _o3 == "die" and _tm_a not in _listed(_m3)[1] \
            and _tm_b in _listed(_m3)[1]
    finally:
        _sp.capabilities.clear(); _sp.capabilities.update(_saved)
    for _lbl, _ok in (("un-declaring a flipped type re-gates it and lists it", _ok1),
                      ("declaring an un-flipped type discharges it", _ok2),
                      ("a newly declared type leaves the derived list", _ok3),
                      ("un-declaring a flipped test kind re-gates it and lists it", _ok4)):
        print("  MUTATION-FAIL: %s" % _lbl if _ok else "  MUTATION-UNDETECTED: %s" % _lbl)
        check("Q25 (b)-NV %s" % _lbl, _ok)
    check("Q25 (b)-NV provider capabilities restored", dict(_sp.capabilities) == _saved)

    # (c) item 5: type sonic-vm + explicit runtime: container -> REJECT, distinct.
    def _validate_nodes(nodes, test):
        td = {"name": "q25c", "nodes": nodes,
              "links": [{"endpoints": ["r1:eth1", "s1:eth1"]}], "tests": [test]}
        try:
            cm.ensure_valid_topology(td); cm.resolve_topology(td); return ("ok", "")
        except SystemExit as e:
            return ("die", str(e))
    _ping = {"name": "p", "kind": "ping", "src": "r1", "dst": "s1"}
    _c_nodes = [{"name": "r1", "type": "frr"},
                {"name": "s1", "type": "sonic-vm", "runtime": "container", "image": _VM_IMAGE}]
    c5_o, c5_m = _validate_nodes([dict(n) for n in _c_nodes], _ping)
    c5b_o, c5b_m = _validate_nodes([dict(n) for n in _c_nodes], _ping)
    check("Q25 (c) sonic-vm + runtime: container REJECTED", c5_o == "die")
    check("Q25 (c) message is distinct from the VM-runtime-contract message",
          "VM runtime contract violation" not in c5_m)
    check("Q25 (c) names node, field and value; states the fix (vm, or omit)",
          "node s1" in c5_m and "runtime: container" in c5_m and "runtime: vm" in c5_m
          and "omit runtime" in c5_m and "Valid:" in c5_m)
    check("Q25 (c) deterministic bytes", c5_m == c5b_m)
    _om_o, _ = _validate_nodes([{"name": "r1", "type": "frr"},
                                {"name": "s1", "type": "sonic-vm", "image": _VM_IMAGE}], _ping)
    check("Q25 (c) control: sonic-vm with runtime omitted still validates (resolves to vm)",
          _om_o == "ok")
    _vm_o, _ = _validate_nodes([{"name": "r1", "type": "frr"},
                                {"name": "s1", "type": "sonic-vm", "runtime": "vm",
                                 "image": _VM_IMAGE}], _ping)
    check("Q25 (c) control: sonic-vm with runtime: vm still validates", _vm_o == "ok")

    # (d) exec on sonic-vm: allowed command ACCEPTED, refused command REJECTED.
    _xa_o, _ = _validate({"name": "q25d-ok", "kind": "exec", "src": "s1",
                          "command": "show version", "assertion": {"contains": "SONiC"}})
    _xr_o, _xr_m = _validate({"name": "q25d-no", "kind": "exec", "src": "s1",
                              "command": "config save -y", "assertion": {"contains": "x"}})
    check("Q25 (d) exec 'show version' on sonic-vm ACCEPTED", _xa_o == "ok")
    check("Q25 (d) exec 'config save -y' on sonic-vm REJECTED by the exec rule",
          _xr_o == "die" and "exec command rejected" in _xr_m and not _is_runtime_gate(_xr_m))

    # ================================================================ REQ-45D-12 (D-2)
    # H1-b3 script 2b-ii (founder ruling D-2 = A of 2026-09-30, SP #1; LD-45D-2(a);
    # Decision 2 of 2026-10-05). route_absent on a prefix the src node's provider
    # declares STOCK is a declaration error at validate. The set is SONiC's own
    # evidence (founder statement 2026-09-26): it must equal the committed BEFORE
    # full-table read minus s1's declared prefixes in the pair topology (capture
    # procedure 4_5d-h1b3-rib rev 1 §1; session-21 note §5 row 2).
    import json as _json
    import yaml as _yaml
    _root = os.path.dirname(_HERE)
    with open(os.path.join(_root, "tests", "fixtures", "sonic-4_5d-h1b3",
                           "h1b3_rib_table_before.out"), encoding="utf-8") as _fh:
        _before = _json.load(_fh)
    with open(os.path.join(_root, "topologies", "probe-sonic-bgp-pair.yaml"),
              encoding="utf-8") as _fh:
        _pair = _yaml.safe_load(_fh)
    _s1 = [_n for _n in _pair["nodes"] if _n.get("name") == "s1"][0]
    _decl = {_cc._normalize_prefix(_p) for _p in (_s1.get("networks") or [])}
    for _l in _pair.get("links") or []:
        for _ep, _a in zip(_l.get("endpoints") or [], _l.get("ipv4") or []):
            if str(_ep).startswith("s1:"):
                _decl.add(_cc._normalize_prefix(_a))
    _derived = frozenset(_k for _k, _v in _before.items()
                         if {_e.get("protocol") for _e in _v} <= {"connected", "kernel"}) - _decl
    _stock = cm.SONIC_STOCK_PREFIXES
    print("D-2 stock set: %d prefixes; derived from SONiC's BEFORE read: %d"
          % (len(_stock), len(_derived)))
    check("D-2 stock set equals SONiC's own BEFORE read minus s1's declared prefixes (non-empty)",
          len(_derived) > 0 and _stock == _derived)
    check("D-2 the model reads the provider module's declaration (one object, no copy)",
          cm.SONIC_STOCK_PREFIXES is __import__("cassian_nos_sonic").SONIC_STOCK_PREFIXES)

    def _ra(prefix, src="s1", name="d2", ty="route_absent"):
        return {"name": name, "kind": "invariant", "type": ty, "src": src, "prefix": prefix}

    def _is_stock_reject(msg, norm):
        return (("route_absent.prefix %r is a stock route of node 's1' (type 'sonic-vm')" % norm) in msg
                and "can never pass" in msg and "outside the image's stock routes" in msg
                and "route_present" in msg and not _is_runtime_gate(msg))

    _each = []
    for _p in sorted(_stock):
        _o, _m = _validate(_ra(_p, name="d2-" + _p))
        _each.append(_o == "die" and _is_stock_reject(_m, _p))
    check("D-2 every stock prefix as route_absent on sonic-vm REJECTED with the stock-route text",
          _each and all(_each))
    _o1, _m1 = _validate(_ra("10.1.0.1/32"))
    _o2, _m2 = _validate(_ra("10.1.0.1/32"))
    check("D-2 deterministic bytes", _o1 == "die" and _m1 == _m2)
    # Phase 2 pre-main repairs WI-1 (REQ-PMR-1): the one prefix rule refuses both before the stock check is reached.
    _oh, _mh = _validate(_ra("10.0.0.1/31"))
    check("D-2 host bits do not evade the check: refused by the prefix rule, naming the stock network",
          _oh == "die" and "route_absent.prefix: '10.0.0.1/31' has host bits set." in _mh and "Valid: '10.0.0.0/31'" in _mh)
    _ow, _mw = _validate(_ra(" 10.1.0.1/32 "))
    check("D-2 surrounding whitespace does not evade the check: refused by the prefix rule", _ow == "die"
          and "route_absent.prefix: ' 10.1.0.1/32 ' is not in canonical form." in _mw and _mw.endswith("Valid: '10.1.0.1/32'."))
    for _lbl, _t in (("non-stock absent control 198.18.1.0/24 (capture §1)", _ra("198.18.1.0/24")),
                     ("route_present on a stock prefix", _ra("10.1.0.1/32", ty="route_present")),
                     ("route_absent on an frr src, stock-shaped prefix (no FRR delta)",
                      _ra("10.1.0.1/32", src="r1")),
                     ("route_absent on an IPv6 prefix (collection-time failure, IPv6 (I))",
                      _ra("2001:db8::/32"))):
        _o, _m = _validate(dict(_t, name="d2-ctl"))
        check("D-2 control: %s VALIDATES" % _lbl, _o == "ok")
    # Placement: D-2 sits in the route-family validation, ahead of the R-O1 gate
    # (session-21 note §5 row 4) -- with route_absent un-declared, the stock text wins.
    _saved2 = dict(_sp.capabilities)
    try:
        _sp.capabilities.pop("route_absent")
        _og, _mg = _validate(_ra("10.1.0.1/32"))
        _ok_place = _og == "die" and _is_stock_reject(_mg, "10.1.0.1/32")
    finally:
        _sp.capabilities.clear(); _sp.capabilities.update(_saved2)
    check("D-2 fires ahead of the R-O1 gate (route_absent un-declared, stock text wins)", _ok_place)
    # Non-vacuity: the decision moves WITH the declaration, both directions.
    _saved_stock = cm.SONIC_STOCK_PREFIXES
    try:
        cm.SONIC_STOCK_PREFIXES = frozenset()
        _on, _ = _validate(_ra("10.1.0.1/32"))
        _nv_empty = _on == "ok"
        cm.SONIC_STOCK_PREFIXES = frozenset(_saved_stock | {"198.18.1.0/24"})
        _oa, _ma = _validate(_ra("198.18.1.0/24"))
        _nv_add = _oa == "die" and _is_stock_reject(_ma, "198.18.1.0/24")
    finally:
        cm.SONIC_STOCK_PREFIXES = _saved_stock
    for _lbl, _ok in (("an empty stock set admits the stock prefix", _nv_empty),
                      ("a prefix added to the stock set is rejected", _nv_add)):
        print("  MUTATION-FAIL: %s" % _lbl if _ok else "  MUTATION-UNDETECTED: %s" % _lbl)
        check("D-2-NV %s" % _lbl, _ok)
    check("D-2-NV stock set and capabilities restored",
          cm.SONIC_STOCK_PREFIXES is _saved_stock and dict(_sp.capabilities) == _saved2)
    # The committed fixture named by handover §18 (-11/-12 row) is what fires.
    with open(os.path.join(_root, "topologies", "sonic-route-absent-stock.yaml"),
              encoding="utf-8") as _fh:
        _fx = _yaml.safe_load(_fh)
    try:
        cm.ensure_valid_topology(_fx); cm.resolve_topology(_fx); _fo, _fm = "ok", ""
    except SystemExit as _e:
        _fo, _fm = "die", str(_e)
    check("D-2 topologies/sonic-route-absent-stock.yaml is rejected by the stock-route check",
          _fo == "die" and _is_stock_reject(_fm, "10.1.0.1/32"))

    # Ruling A-prime: the admission vocabulary is the pre-hoist tuple, unchanged in
    # content and order, and the admission rejection is byte-identical. §4.5-e admits
    # evpn_mac_route_valid after evpn_mac_route_absent in both (REQ-45E-26; handover
    # §6.7.2 L390; 45E-S4-R1); nothing else in either changes.
    _pre_hoist = ("bgp_session_up", "route_present", "route_absent", "bgp_med_equals",
                  "bgp_localpref_equals", "bgp_community", "bgp_as_path",
                  "route_advertised_to", "route_not_advertised_to",
                  "evpn_mac_route_present", "evpn_mac_route_absent", "evpn_mac_route_valid",
                  "evpn_vni_route_present", "evpn_bgp_session_up", "ospf_neighbor_up",
                  "interface_state")
    check("A-prime admitted vocabulary equals the pre-hoist tuple (content and order)",
          cm._INVARIANT_TYPES == _pre_hoist)
    _u_o, _u_m = _validate({"name": "q-unknown", "kind": "invariant", "type": "nope", "src": "r1"})
    check("A-prime unknown type: admission rejection bytes unchanged",
          _u_o == "die" and _u_m == (
              "tests[1]: invariant.type unsupported ('nope') (supported: bgp_session_up, "
              "route_present, route_absent, bgp_med_equals, bgp_localpref_equals, "
              "bgp_community, bgp_as_path, route_advertised_to, route_not_advertised_to, "
              "evpn_mac_route_present, evpn_mac_route_absent, evpn_mac_route_valid, "
              "evpn_vni_route_present, evpn_bgp_session_up, ospf_neighbor_up, interface_state)"))

    po21()
    po23()
    po3()

    failed = [n for n, ok in checks if not ok]
    for n, ok in checks:
        print(("  PASS " if ok else "  FAIL ") + n)
    if failed:
        print("\nFAILED %d/%d: %s" % (len(failed), len(checks), "; ".join(failed)))
        sys.exit(1)
    print("\nAll %d checks passed." % len(checks))
    sys.exit(0)


if __name__ == "__main__":
    main()
