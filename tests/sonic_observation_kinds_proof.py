#!/usr/bin/env python3
"""SONiC observation-kinds proof, H1-b1 script 1 (§4.5-d; handover §6.7.2, §15.2).

Kinds under test (founder ruling A, 2026-09-25; session-9 corrected invariant):
  REQ-45D-1  bgp_neighbor            REQ-45D-9   bgp_localpref_equals
  REQ-45D-8  bgp_session_up          REQ-45D-10  bgp_med_equals
  REQ-45D-15 bgp_community           REQ-45D-16  bgp_as_path
H1-b2 script 1 (founder rulings A, 2026-09-25, and D1 = P1, 2026-09-29):
  REQ-45D-13 route_advertised_to     REQ-45D-14  route_not_advertised_to
H1-b3 script 1a (founder rulings A, 2026-09-25; D-3 and D-4, 2026-09-30;
Q13 (a), IPv6 (I) and (B), 2026-10-01):
  REQ-45D-11 route_present           REQ-45D-12  route_absent

Evidence rule (founder statement, 2026-09-26): SONiC's correctness is proven
from SONiC's own evidence. The inputs are captured SONiC guest output,
committed byte-exact under tests/fixtures/sonic-4_5d-h1b1/ (D4: .out only):
  bgp_summary.out           cap-45d-h1b1.tar  (session-8 note §5)
  ip_bgp_10.1.0.1_32.out    cap-45d-h1b1.tar  stock prefix: no locPrf, no community
  ip_bgp_192.0.2.1_32.out   cap-45d-h1b1.tar  absent-prefix control
  h1b1v_prefix_after.out    cap-45d-h1b1v.tar (session-9 note §4)
The expected VALUES cite capture-procedure-4_5d-h1b1-values.md §1 (CONFIGURED
below), never the capture. "keys = FRR's" (handover §15.2 L463) is the shared
result FORMAT only: FRR's key sets are derived here at run time by running
FRR's own handler over the same bytes and reading its KEYS -- no FRR value is
read or compared.

H1-b3 script 1b: route_prefix on SONiC from the same full-table read
(founder ruling Q20-1 (A), 2026-10-02), wired with no capability token
(K-CAP); script 2 declares it. Its keys are STRICTLY equal to FRR's
_collect_route_prefix, which carries parse_error itself, so the
ruling (B) exception stays limited to route_present / route_absent.

Sections:
  K-DISPATCH  collect() is wired and routes each kind to its handler; an
              undeclared kind is refused loudly (SystemExit 2).
  K-CAP       re-authored in H1-b1 script 2 (ruling D1), in H1-b2 script 2
              (ruling 1 of 2026-09-29) and in H1-b3 script 2b-i (Decision 2 of
              2026-10-05): the six H1-b1 kinds, the two H1-b2 kinds and the three
              H1-b3 route kinds are declared IMPL, exactly the handler table's
              keys -- handler-to-token consistency, both directions (the check
              nos_deny_by_default's leg (i) makes for FRR only) -- and an
              undeclared kind stays UNSUP.
  K-<kind>    parse on captured output: configured values (per-prefix kinds),
              recorded facts (summary kinds), and the collection-failure shape.
  K-KEYS      data/evidence key sets equal FRR's, per kind.
  K-LASTUPD   paths[*].lastUpdate is never read (session-9 ruling (1)).
  K-NV        two-directional non-vacuity: every value / key / failure-shape
              predicate above is re-run on a mutated capture and must fail.

H1-b2 inputs: tests/fixtures/sonic-4_5d-h1b2/ from cap-45d-h1b2.tar
(session-14 rulings note §3), a peered capture on the committed pair topology;
the values cite capture-procedure-4_5d-h1b2-advertised.md rev 2 §1
(CONFIGURED_ADV), never the capture. H1-b2 script 1 wired the two kinds with
no capability token; H1-b2 script 2 declares both IMPL (K-CAP). Advertised
entries carry no lastUpdate, so K-LASTUPD does not apply to them. H1-b2 limits
(procedure rev 2 §6): IPv4 unicast, one eBGP neighbour, no outbound filter.

H1-b3 inputs: tests/fixtures/sonic-4_5d-h1b3/ from cap-45d-h1b3.tar
(session-17 rulings note §5), the full-table RIB read on the committed pair
topology; values cite capture-procedure-4_5d-h1b3-rib.md rev 1 §1
(CONFIGURED_RIB), never the capture. Script 1a wires both kinds with no
capability token (K-CAP); script 2 declares them. Ruling (B): the shared result
format is the core's, and the core's own route-kind evidence carries
parse_error (K-KEYS grounds this in the engine source), so the RIB kinds'
evidence is FRR's key set plus exactly parse_error; every other kind stays
strictly equal. Route entries' values are never read (K-UPTIME). H1-b3 limits
(procedure §6): IPv4 default table only -- an IPv6 prefix is a collection
failure (ruling (I)); no ECMP, no VRF; one image.

§4.5-e addendum 01, rule B23 (packet 5; REQ-45E-72, -84; rulings 45E-S13-R1,
45E-S14-R1 to -R3): evpn_bgp_session_up on a SONiC vantage (COLL, handover
§15.1). Inputs: tests/fixtures/sonic-4_5e-add01/, four guest captures, each
committed against the digest its record prints (45E-S15-R2): the converged
EVPN summary and neighbour read, calls [029] and [030] of the session-15
capture record (batch 20261127-073102-a0e3ef); the not-negotiated pair,
calls [024] and [028] of probe record 01 §6.3 (batch C 20261123-133444-31f68d).
The handler was wired with no capability token (45E-S13-R1) until rule B26
(packet 8, below), which declares it. K-KEYS at B23:
data and evidence keys and value types equal FRR's handler's on the same
summary bytes, and each entry carries FRR's entry keys, l2VpnEvpn among them
(row 84), which FRR's entries carry from rule B27 (rider rev 15 §4; FRR's
neighbour read answered by capture [030]). B23 limits:
provider level only -- the engine path (the misuse exit, the collection-
failure record) is SWEEP's at rule B26; one image (FRR 8.5.4 on
sonic-vm:202405); one peer per captured summary (a second is added by
mutation).

§4.5-e addendum 01, rule B24 (packet 6; REQ-45E-73 to -75, -77; ruling
45E-S13-R1): evpn_vni_route_present, evpn_mac_route_present and
evpn_mac_route_absent on a SONiC vantage (COLL). Inputs: three captures of
`show bgp l2vpn evpn route json` on s1 in the same folder, each committed
against the digest probe record 01 prints: calls [005] of batch B
(20261123-133223-0bd160, state 1), [014] and [026] of batch C (state 2,
h1's MAC withdrawn; state 3, the session down). The three kinds share one
handler, wired with no capability token (45E-S13-R1) until rule B26 declares
them. K-KEYS at B24: data, evidence and entry keys
and value types equal FRR's handler's on the same capture bytes, route_type
an int (row 77). A read with no answer follows FRR's handling of the same
read (rule B24), so those legs compare the observation with FRR's handler's
on the same synthetic input (never a capture), beside the expected shape.
B24 limits: provider level only -- the engine path, the RENDER legs of rows
73 and 74 and the LIVE legs are not here (the text leg is rule B25's,
below); one image; the VNI is read from the route target, as FRR's handler
reads it.

§4.5-e addendum 01, rule B25 (packet 7; REQ-45E-78, -77; rulings 45E-S13-R1,
45E-S19-R1, -R2): the supplementary text leg evpn_mac_route_text on a SONiC
vantage (COLL, SA2-P8). Inputs: three captures of `show bgp l2vpn evpn
route` on s1 in the same folder, each committed against the digest probe
record 01 prints: calls [006] of batch B (state 1), [015] and [027] of
batch C (states 2 and 3). The handler was wired with no capability token
(45E-S13-R1) until rule B26 declares it. K-KEYS at
B25: data, evidence and record keys and value types equal FRR's text
handler's on the same capture bytes, route_type an int (row 77), and on the
three captures the whole observation equals FRR's. A read with no answer
follows FRR's handling of the same read (45E-S19-R1), compared on the same
synthetic input. B25 limits: provider level only -- the engine path and the
LIVE leg are not here, and row 78's token-removed leg lands with rule B26,
which declares the token (45E-S19-R2); validity is not read (no
valid_macs); one image.

§4.5-e addendum 01, rules B22 and B26 (packet 8; REQ-45E-76, -79, -81, -104;
rulings 45E-S13-R1 to -R6, 45E-S19-R2; S2-4, D-5). B26 declares the five
tokens: K-CAP is strict again -- every handler has an IMPL token, and the
EVPN tokens are exactly B26's five, evpn_mac_route_valid and
ospf_neighbor_up undeclared (row 76). B22 puts the read-back of `show
running-config bgpd` in `collect`, in front of the five EVPN handlers: from
this packet the B23 to B25 legs call each handler from
_SONIC_COLLECT_HANDLERS (what they prove is the handler's parsing), and
K-DISPATCH goes through `collect`, the running configuration answered by
capture [017]: the read-back first, then the handler's reads. K-B22 (rows
79, 81, 104): through `collect`, on two captures of that read in the same
folder -- [017] of batch B (the block present; printed truncated, its bytes
those of [018], the same read printed whole, L538 to L803 of the batch's
log) and [037] of batch C (the block absent; printed truncated only, its
bytes rebuilt from [018] without the five lines of the block and the `!`
before it, and equal to the digest the probe printed for [037],
a8d2a040..., batch C log L709) -- the found case reaches the handler; the
not-found observation for each of the four kinds carries U8, rc 0, the
read-back's command and one marker in the list the engine reads, with the
handler's keys; the text leg's carries U8 in data.parse_error, no record
and no marker (D-5); a read with no answer gives the shape with the read's
own reason (45E-S13-R2, -R3); a requested peer's line is required for the
session kind only; the block counts only inside a top-level `router bgp
<asn>` (D23); no `configure terminal` argv is issued (row 81). B22 limits:
provider level -- the engine path is SWEEP's leg B; one image.

Coverage limits (PBE-P2-8): lab-free, no guest contacted; one image
(local/sonic-vm:202405, FRR 8.5.4); the summary capture has no Established
session and no received route, so -1/-8's up path and -16's received-path
semantics are the (VM) legs' (handover §18), not asserted here.
Exit 0 on all-pass; exit 1 on any failure.
"""
import inspect
import json
import os
import re
import sys
from types import SimpleNamespace

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_HERE, "..", "src"))

import cassian_nos_frr as FRR  # noqa: E402
import cassian_nos_sonic as S  # noqa: E402
from cassian_nos_types import CAP_IMPL, CAP_UNSUP, ObservationRequest, capability_for  # noqa: E402

FIX = os.path.join(_HERE, "fixtures", "sonic-4_5d-h1b1")

# capture-procedure-4_5d-h1b1-values.md §1 -- the configured values, fixed
# before capture (sha256 f87f87d1…ba35a). Never read from the capture.
CONFIGURED = {
    "prefix": "198.51.100.0/24",
    "locPrf": 250,
    "metric": 4321,
    "community": "64512:4242",
    "aspath": "64999 64998",
}
# Session-8 note §5 (committed record): the stock guest's summary carries
# neighbour 10.0.0.1 and no Established session. 192.0.2.99 is TEST-NET-1 and
# absent from the capture (measured when this proof was authored).
STOCK_NEIGHBOR = "10.0.0.1"
ABSENT_NEIGHBOR = "192.0.2.99"
STOCK_PREFIX = "10.1.0.1/32"
ABSENT_PREFIX = "192.0.2.1/32"

KINDS = ("bgp_neighbor", "bgp_session_up", "bgp_localpref_equals",
         "bgp_med_equals", "bgp_community", "bgp_as_path")
SUMMARY_KINDS = ("bgp_neighbor", "bgp_session_up")
PREFIX_KINDS = ("bgp_localpref_equals", "bgp_med_equals", "bgp_community", "bgp_as_path")

checks = []


def check(name, cond):
    checks.append((name, bool(cond)))


def guarded(name, thunk):
    """A check whose evaluation may raise: an exception is a FAIL, recorded."""
    try:
        check(name, thunk())
    except BaseException as exc:  # SystemExit included: deferred_leg exits 2
        check(f"{name} [raised {type(exc).__name__}]", False)


def load(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as fh:
        return fh.read()


class FakeRt:
    """Answers every exec with one captured stdout; records the argv. `by_argv` ({argv: (rc, stdout)}) answers the
    reads it names first (§4.5-e addendum 01: the running-configuration read of rule B22)."""

    def __init__(self, stdout, rc=0, by_argv=None):
        self.stdout, self.rc, self.argvs = stdout, rc, []
        self.by_argv = {tuple(k): v for k, v in (by_argv or {}).items()}

    def exec(self, lab, node, argv, check=False, **_kw):
        self.argvs.append(list(argv))
        if tuple(argv) in self.by_argv:
            rc, out = self.by_argv[tuple(argv)]
            return SimpleNamespace(returncode=rc, stdout=out, stderr="banner")
        return SimpleNamespace(returncode=self.rc, stdout=self.stdout, stderr="banner")


def req(kind):
    params = {"neighbor": STOCK_NEIGHBOR} if kind in SUMMARY_KINDS else {"prefix": CONFIGURED["prefix"]}
    return ObservationRequest(kind=kind, params=params)


def run(kind, stdout, rc=0, params=None, provider_collect=None):
    r = ObservationRequest(kind=kind, params=params) if params is not None else req(kind)
    fn = provider_collect or S.collect
    rt = FakeRt(stdout, rc)
    return fn(rt, "lab", "s1", r), rt


def frr_keys(kind, stdout, params=None):
    r = ObservationRequest(kind=kind, params=params) if params is not None else req(kind)
    o = FRR._COLLECT_HANDLERS[kind](FakeRt(stdout), "lab", "s1", r)
    return sorted(o.data), sorted(o.evidence)


SUMMARY = load("bgp_summary.out")
AFTER = load("h1b1v_prefix_after.out")
STOCK = load("ip_bgp_10.1.0.1_32.out")
ABSENT = load("ip_bgp_192.0.2.1_32.out")

# -- H1-b2 (script 1): route_advertised_to / route_not_advertised_to --------
# capture-procedure-4_5d-h1b2-advertised.md rev 2 §1 -- the configured values,
# fixed before capture (sha256 2e7ca8bd…2e68f). Never read from the capture,
# which is committed byte-exact under tests/fixtures/sonic-4_5d-h1b2/ (D4):
#   h1b2_adv_after.out       Established neighbour, test prefix advertised
#   h1b2_adv_before.out      Established neighbour, before configuration
#   h1b2_adv_noneighbor.out  the absent-neighbour read (rc 0, warning object)
FIX2 = os.path.join(_HERE, "fixtures", "sonic-4_5d-h1b2")
CONFIGURED_ADV = {
    "peer_ip": "198.51.100.1",      # s2, as s1 sees it on the pair link
    "prefix": "203.0.113.0/24",     # the test prefix s1 originates
    "control": "192.0.2.1/32",      # absent control: never a key
    "absent_peer": "203.0.113.99",  # no such neighbour
}
ADV_KINDS = ("route_advertised_to", "route_not_advertised_to")


def load2(name):
    with open(os.path.join(FIX2, name), encoding="utf-8") as fh:
        return fh.read()


ADV_AFTER = load2("h1b2_adv_after.out")
ADV_BEFORE = load2("h1b2_adv_before.out")
ADV_NONEIGHBOR = load2("h1b2_adv_noneighbor.out")


def adv_params(peer=None):
    return {"peer_ip": peer or CONFIGURED_ADV["peer_ip"], "prefix": CONFIGURED_ADV["prefix"]}


# -- H1-b3 (script 1a): route_present / route_absent --------------------------
# capture-procedure-4_5d-h1b3-rib.md rev 1 §1 -- the configured values, fixed
# before capture (sha256 d89089c9…296ca). Never read from the capture, which is
# committed byte-exact under tests/fixtures/sonic-4_5d-h1b3/ (D4):
#   h1b3_rib_table_after.out   full table after the static route was configured
#   h1b3_rib_table_before.out  full table before any configuration
FIX3 = os.path.join(_HERE, "fixtures", "sonic-4_5d-h1b3")
CONFIGURED_RIB = {
    "connected": "198.51.100.0/31",  # s1's end of the declared pair link
    "static": "198.18.0.0/24",      # configured blackhole static route
    "absent": "198.18.1.0/24",      # absent control: never configured
}
RIB_KINDS = ("route_present", "route_absent")
RIB_ARGV = ["vtysh", "-c", "show ip route json"]
IPV6_PREFIX = "2001:db8::/32"   # RFC 3849 documentation range


def load3(name):
    with open(os.path.join(FIX3, name), encoding="utf-8") as fh:
        return fh.read()


RIB_AFTER = load3("h1b3_rib_table_after.out")
RIB_BEFORE = load3("h1b3_rib_table_before.out")

# -- §4.5-e addendum 01, rule B23 (packet 5): evpn_bgp_session_up -------------
# Guest captures committed byte-exact under tests/fixtures/sonic-4_5e-add01/, each
# checked against the digest its record prints when the packet committed it
# (45E-S15-R2; addendum 01 §14.2):
#   evpn_summary_negotiated.out       call [029], session-15 capture record §3
#   evpn_neighbor_negotiated.out      call [030], the same: the read L453 names
#   evpn_summary_not_negotiated.out   call [024], probe record 01 §6.3
#   evpn_neighbor_not_negotiated.out  call [028], the same: l2VpnEvpn advertised only
# The facts cite those records, never the captures: the guest's BGP neighbour
# 198.51.100.60 is sp1, the route reflector (capture record §4, calls [005], [006]).
FIX4 = os.path.join(_HERE, "fixtures", "sonic-4_5e-add01")
CONFIGURED_EVPN = {
    "peer": "sp1",                 # the route reflector, s1's session-set peer
    "peer_ip": "198.51.100.60",    # its address on the s1 link, as the summary keys it
    "other_ip": "192.0.2.250",     # TEST-NET-1: a second listed peer, added by mutation
}
EVPN_KIND = "evpn_bgp_session_up"
EVPN_ROUTE_KINDS = ("evpn_vni_route_present", "evpn_mac_route_present", "evpn_mac_route_absent")   # rule B24
EVPN_TEXT_KIND = "evpn_mac_route_text"   # rule B25
# Rule B26 (REQ-45E-76): the five tokens SONiC declares -- rule B23's kind, rule B24's three and rule B25's text leg,
# wired with no token (45E-S13-R1) until this packet.
EVPN_B26 = (EVPN_KIND,) + EVPN_ROUTE_KINDS + (EVPN_TEXT_KIND,)
EVPN_SUMMARY_ARGV = ["vtysh", "-c", "show bgp l2vpn evpn summary json"]
EVPN_ENTRY_KEYS = ["l2VpnEvpn", "neighbor", "node", "peerName", "state"]   # row 84


def load4(name):
    with open(os.path.join(FIX4, name), encoding="utf-8") as fh:
        return fh.read()


EVPN_SUM_NEG = load4("evpn_summary_negotiated.out")
EVPN_NBR_NEG = load4("evpn_neighbor_negotiated.out")
EVPN_SUM_NOT = load4("evpn_summary_not_negotiated.out")
EVPN_NBR_NOT = load4("evpn_neighbor_not_negotiated.out")

# -- §4.5-e addendum 01, rule B24 (packet 6): the three EVPN route kinds ------
# Three guest captures of `show bgp l2vpn evpn route json` on s1, committed byte-exact in the same folder, each
# checked against the digest probe record 01 prints (addendum 01 §14.2 L672):
#   evpn_route_converged.out      call [005] of batch B, state 1 (probe record 01 §6.1)
#   evpn_route_mac_withdrawn.out  call [014] of batch C, state 2: h1's MAC withdrawn at the FRR leaf (§6.2)
#   evpn_route_session_down.out   call [026] of batch C, state 3: the EVPN session down at the spine (§6.3)
# The facts cite probe record 01, never the captures: h1's MAC behind the FRR leaf and its VNI (§6.1: the route
# JSON excerpt; RT:65100:10100), h2's MAC behind s1 (§6.2), and which of them s1 holds in each state (§6.1 to §6.3,
# the "FRR parsers" rows). 10200 is a VNI the records never configure (absent from all three captures, measured
# when this proof was authored).
CONFIGURED_EVPN_ROUTE = {
    "mac": "00:11:22:33:48:01",        # h1, behind the FRR leaf l2 (probe record 01 §6.1)
    "local_mac": "00:11:22:33:48:02",  # h2, behind s1 itself (§6.2: s1's own type-2)
    "vni": 10100,                      # the declared VNI (§6.1: RT:65100:10100)
    "absent_vni": 10200,               # never configured
}
EVPN_ROUTE_ARGV = ["vtysh", "-c", "show bgp l2vpn evpn route json"]
EVPN_ROUTE_ENTRY_KEYS = ["mac", "node", "route_type", "vni"]
EVPN_RT_CONV = load4("evpn_route_converged.out")
EVPN_RT_WDRN = load4("evpn_route_mac_withdrawn.out")
EVPN_RT_DOWN = load4("evpn_route_session_down.out")

# -- §4.5-e addendum 01, rule B25 (packet 7): the text leg evpn_mac_route_text --
# Three guest captures of `show bgp l2vpn evpn route` on s1, committed byte-exact in the same folder, each checked
# against the digest probe record 01 prints (addendum 01 §14.2 L672; 45E-S15-R2):
#   evpn_route_text_converged.out      call [006] of batch B, state 1 (probe record 01 §6.1)
#   evpn_route_text_mac_withdrawn.out  call [015] of batch C, state 2: h1's MAC withdrawn at the FRR leaf (§6.2)
#   evpn_route_text_session_down.out   call [027] of batch C, state 3: the EVPN session down at the spine (§6.3)
# The facts cite probe record 01 (CONFIGURED_EVPN_ROUTE above), never the captures: s1 holds h1's MAC in state 1 only,
# and h2's, behind s1 itself, in states 2 and 3 (§6.1 to §6.3, the "FRR parsers" rows).
EVPN_ROUTE_TEXT_ARGV = ["vtysh", "-c", "show bgp l2vpn evpn route"]
EVPN_TXT_CONV = load4("evpn_route_text_converged.out")
EVPN_TXT_WDRN = load4("evpn_route_text_mac_withdrawn.out")
EVPN_TXT_DOWN = load4("evpn_route_text_session_down.out")
# Rule B22 (packet 8): the read-back `collect` makes before each EVPN handler. [017] the block present, [037] absent
# (header; probe record 01 §7, §8).
EVPN_RUNCFG_ARGV = ["vtysh", "-c", "show running-config bgpd"]
EVPN_RUNCFG_CMD = "vtysh -c 'show running-config bgpd'"
EVPN_RUNCFG_BLOCK = load4("evpn_running_config_block.out")
EVPN_RUNCFG_NO_BLOCK = load4("evpn_running_config_no_block.out")
RUNCFG_OK = {tuple(EVPN_RUNCFG_ARGV): (0, EVPN_RUNCFG_BLOCK)}
# U8, word for word (addendum 01 §6.6; REQ-45E-80): written here, not read from the provider.
U8 = ("the EVPN lines are not in the guest's running configuration (a restart of bgp removes them); "
      "run cassian up again")


class ArgvRt:
    """Answers each exec by its argv, {argv: (rc, stdout)}, and records every argv. An argv it has no answer for
    raises KeyError: a failed leg, never a silent empty read."""

    def __init__(self, answers):
        self.answers, self.argvs = {tuple(k): v for k, v in answers.items()}, []

    def exec(self, lab, node, argv, check=False, **_kw):
        self.argvs.append(list(argv))
        rc, out = self.answers[tuple(argv)]
        return SimpleNamespace(returncode=rc, stdout=out, stderr="banner")


def nbr_argv(ip):
    return ["vtysh", "-c", f"show bgp neighbors {ip} json"]


def evpn_params(peer=None, peer_ips=None):
    return {"peer": CONFIGURED_EVPN["peer"] if peer is None else peer,
            "peer_ips": [CONFIGURED_EVPN["peer_ip"]] if peer_ips is None else peer_ips}


def run_evpn(summary, neighbor=None, rc=0, nrc=0, params=None, via_collect=False):
    """Rule B23's handler on the answers given. From rule B22 (packet 8) the handler is called from the handler table;
    with `via_collect`, `collect` is called and the read-back is answered by capture [017]."""
    answers = {tuple(EVPN_SUMMARY_ARGV): (rc, summary)}
    if neighbor is not None:
        answers[tuple(nbr_argv(CONFIGURED_EVPN["peer_ip"]))] = (nrc, neighbor)
    if via_collect:
        answers.update(RUNCFG_OK)
    rt = ArgvRt(answers)
    r = ObservationRequest(kind=EVPN_KIND, params=params if params is not None else evpn_params())
    return (S.collect if via_collect else S._SONIC_COLLECT_HANDLERS[EVPN_KIND])(rt, "lab", "s1", r), rt


def evpn_entry(o, ip):
    return next((e for e in o.data.get("neighbors", []) if e.get("neighbor") == ip), None)


def evpn_answered(o):
    return (o.evidence.get("probe_ok") is True and o.evidence.get("parse_error") == ""
            and o.evidence.get("rc") == 0)


def evpn_frr():
    r = ObservationRequest(kind=EVPN_KIND, params=evpn_params())
    # Rule B27 (REQ-45E-82): FRR's handler makes the neighbour read too; capture [030] answers it.
    rt = FakeRt(EVPN_SUM_NEG, by_argv={tuple(nbr_argv(CONFIGURED_EVPN["peer_ip"])): (0, EVPN_NBR_NEG)})
    return FRR._COLLECT_HANDLERS[EVPN_KIND](rt, "lab", "s1", r)


def evpn_keyset(o):
    f = evpn_frr()
    return sorted(o.data) == sorted(f.data) and sorted(o.evidence) == sorted(f.evidence)


def evpn_keys(o):
    """Row 77 at B23: data and evidence keys and value types equal FRR's handler's on the same summary bytes;
    row 84: each entry carries FRR's entry keys, l2VpnEvpn among them since rule B27, every value a str (rider
    rev 15 §4)."""
    f = evpn_frr()
    if not evpn_keyset(o):
        return False
    if any(type(o.data[k]) is not type(f.data[k]) for k in f.data):
        return False
    if any(type(o.evidence[k]) is not type(f.evidence[k]) for k in f.evidence):
        return False
    if not f.data["neighbors"] or not o.data["neighbors"]:
        return False
    frr_entry = f.data["neighbors"][0]
    return (sorted(frr_entry) == EVPN_ENTRY_KEYS
            and all(type(v) is str for v in frr_entry.values())
            and all(sorted(e) == EVPN_ENTRY_KEYS and all(type(v) is str for v in e.values())
                    for e in o.data["neighbors"])
            and o.evidence["neighbors"] == o.data["neighbors"])


def evpn_sum_failed(o, rt, rc, reason):
    """45E-S14-R1: the summary read gave no answer -- evidence.rc carried, parse_error as ruled, no entries, no
    neighbour read, probe_ok False, keys FRR's."""
    return (o.evidence.get("probe_ok") is False and o.evidence.get("rc") == rc and o.data.get("present") is False
            and o.data.get("neighbors") == [] and o.evidence.get("neighbors") == []
            and o.evidence.get("parse_error") == reason and rt.argvs == [EVPN_SUMMARY_ARGV] and evpn_keyset(o))


def evpn_nbr_failed(o, rt, reason):
    """45E-S14-R2, -R3: the neighbour read gave no answer -- a collection failure; the summary's rc; entries kept;
    the entry's l2VpnEvpn no-answer and its state the summary's."""
    e = evpn_entry(o, CONFIGURED_EVPN["peer_ip"])
    return (o.evidence.get("probe_ok") is False and o.evidence.get("rc") == 0 and o.data.get("present") is False
            and o.evidence.get("parse_error") == reason and e is not None and e.get("l2VpnEvpn") == "no-answer"
            and e.get("state") == "Established" and o.evidence.get("neighbors") == o.data.get("neighbors")
            and rt.argvs == [EVPN_SUMMARY_ARGV, nbr_argv(CONFIGURED_EVPN["peer_ip"])] and evpn_keyset(o))


def set_l2vpn(value):
    def fn(doc):
        doc[CONFIGURED_EVPN["peer_ip"]]["neighborCapabilities"]["multiprotocolExtensions"]["l2VpnEvpn"] = {value: True}
    return fn


def mutate_json(text, fn):
    doc = json.loads(text)
    fn(doc)
    return json.dumps(doc)


# ---------------------------------------------------------------- predicates
def full_keys(obs, kind, stdout, params=None):
    dk, ek = frr_keys(kind, stdout, params)
    return sorted(obs.data) == dk and sorted(obs.evidence) == ek


def failed_collection(obs, kind, stdout, params=None):
    """A collection failure: parse_error named, every key still present."""
    return bool(obs.evidence.get("parse_error")) and full_keys(obs, kind, stdout, params)


def configured_value(kind, obs):
    d, e = obs.data, obs.evidence
    if e.get("parse_error") or e.get("probe_ok") is not True:
        return False
    if d.get("norm_prefix") != CONFIGURED["prefix"]:
        return False
    if kind == "bgp_localpref_equals":
        return d.get("observed_localpref") == CONFIGURED["locPrf"]
    if kind == "bgp_med_equals":
        return d.get("observed_med") == CONFIGURED["metric"]
    if kind == "bgp_community":
        return d.get("route_present") is True and d.get("observed_communities") == [CONFIGURED["community"]]
    if kind == "bgp_as_path":
        return d.get("route_present") is True and d.get("observed_as_path") == CONFIGURED["aspath"]
    return False


def stock_neighbor_fact(kind, obs):
    d, e = obs.data, obs.evidence
    if e.get("parse_error") or e.get("probe_ok") is not True:
        return False
    state = d.get("state")
    if not (isinstance(state, str) and state and state.lower() != "established"):
        return False
    if kind == "bgp_neighbor":
        return d.get("observed") == "down"
    return d.get("peer_present") is True and d.get("last_error") == ""


try:
    # -------------------------------------------------------------- K-DISPATCH
    check("K-DISPATCH collect is wired (no longer the deferred placeholder)",
          S.SONIC_PROVIDER.collect is S.collect and not hasattr(S.collect, "cassian_deferred_leg"))
    check("K-DISPATCH handler table holds exactly the six H1-b1 kinds, the two H1-b2 kinds, "
          "the three H1-b3 route kinds (route_prefix wired in script 1b), addendum 01 rule B23's "
          "evpn_bgp_session_up, rule B24's three EVPN route kinds and rule B25's evpn_mac_route_text "
          "(45E-S13-R1)",
          sorted(S._SONIC_COLLECT_HANDLERS) == sorted(KINDS + ADV_KINDS + RIB_KINDS + ("route_prefix",)
                                                      + EVPN_B26))
    for k in KINDS:
        want = list(S._BGP_SUMMARY_ARGV) if k in SUMMARY_KINDS else ["vtysh", "-c", f"show ip bgp {CONFIGURED['prefix']} json"]

        def _dispatch(k=k, want=want):
            o, rt = run(k, SUMMARY if k in SUMMARY_KINDS else AFTER)
            return o.kind == k and rt.argvs == [want]
        guarded(f"K-DISPATCH {k}: Observation.kind == {k!r}, exactly one guest read, argv {want!r}", _dispatch)
    try:
        run("ospf_neighbor_up", AFTER, params={"prefix": CONFIGURED["prefix"]})
        refused = False
    except SystemExit as e:
        refused = (e.code == 2)
    # Re-targeted in script 1b: route_prefix is now wired; ospf_neighbor_up is never
    # declared on SONiC (REQ-45D-17), so it stays the undeclared-kind example.
    check("K-DISPATCH an undeclared kind (ospf_neighbor_up, never declared on SONiC, REQ-45D-17) "
          "is refused loudly (SystemExit 2)", refused)

    # ------------------------------------------------------------------- K-CAP
    for k in KINDS:
        check(f"K-CAP {k}: declared IMPL (script 2, ruling D1)",
              capability_for(S.SONIC_PROVIDER, k).state == CAP_IMPL)
    # Coverage limit (PBE-P2-8): the two §4.5-c lifecycle legs and the two §4.5-d
    # status legs (REQ-45D-19, founder ruling S27-R12) are named here by hand; any
    # further IMPL token without a collect handler reds this check for review.
    _impl_toks = {tok for tok, d in S.SONIC_PROVIDER.capabilities.items() if d.state == CAP_IMPL}
    # Addendum 01 rule B26 (packet 8; REQ-45E-76): strict again, with no EVPN exception.
    # §4.5-g WI-12 (H-5; PO-19): tcp_src is a token the vm-node gate reads and no handler collects -- a tcp test
    # from a sonic-vm node runs by the engine's guest probe, not by collect -- so it joins the set by name.
    check("K-CAP every handler has an IMPL token (the three H1-b3 route handlers declared in "
          "script 2b-i, Decision 2 of 2026-10-05; the two H1-b2 handlers and rule B26's five EVPN handlers "
          "included); IMPL tokens without a handler are exactly the §4.5-c legs gen_node_config, provision and the "
          "§4.5-d status legs status_bgp_summary, status_routes, and §4.5-g's tcp_src (read by the gate only)",
          set(S._SONIC_COLLECT_HANDLERS) <= _impl_toks
          and set(ADV_KINDS) <= _impl_toks
          and _impl_toks - set(S._SONIC_COLLECT_HANDLERS) == {"gen_node_config", "provision",
                                                              "status_bgp_summary", "status_routes",
                                                              "tcp_src"})
    check("K-CAP rule B26: SONiC's EVPN tokens are exactly the five of REQ-45E-76, each IMPL with a handler; "
          "evpn_mac_route_valid and ospf_neighbor_up stay undeclared (row 76)",
          {tok for tok in S.SONIC_PROVIDER.capabilities if tok.startswith("evpn")} == set(EVPN_B26)
          and all(capability_for(S.SONIC_PROVIDER, k).state == CAP_IMPL and k in S._SONIC_COLLECT_HANDLERS
                  for k in EVPN_B26)
          and capability_for(S.SONIC_PROVIDER, "evpn_mac_route_valid").state == CAP_UNSUP
          and capability_for(S.SONIC_PROVIDER, "ospf_neighbor_up").state == CAP_UNSUP)
    for k in RIB_KINDS:
        check(f"K-CAP {k}: declared IMPL (H1-b3 script 2b-i)",
              capability_for(S.SONIC_PROVIDER, k).state == CAP_IMPL)

    # -------------------------------------------------------- K-<kind> (values)
    for k in SUMMARY_KINDS:
        o, _ = run(k, SUMMARY)
        check(f"K-{k} stock neighbour {STOCK_NEIGHBOR}: present, not Established, no parse error",
              stock_neighbor_fact(k, o))
        o, _ = run(k, SUMMARY, params={"neighbor": ABSENT_NEIGHBOR})
        check(f"K-{k} absent neighbour: collection failure naming absence",
              failed_collection(o, k, SUMMARY, {"neighbor": ABSENT_NEIGHBOR})
              and o.evidence["parse_error"] == "neighbor not present in summary")
    o, _ = run("bgp_session_up", SUMMARY, params={"neighbor": ABSENT_NEIGHBOR})
    check("K-bgp_session_up absent neighbour: peer_present False, state NotConfigured",
          o.data["peer_present"] is False and o.data["state"] == "NotConfigured")

    for k in PREFIX_KINDS:
        o, _ = run(k, AFTER)
        check(f"K-{k} configured value on {CONFIGURED['prefix']} (procedure §1)", configured_value(k, o))
        o, _ = run(k, ABSENT, params={"prefix": ABSENT_PREFIX})
        check(f"K-{k} absent prefix {ABSENT_PREFIX}: collection failure",
              failed_collection(o, k, ABSENT, {"prefix": ABSENT_PREFIX})
              and o.evidence["parse_error"] == "prefix not present in bgp json")
        o, _ = run(k, AFTER, rc=1)
        check(f"K-{k} failed read (rc 1): probe_ok False", o.evidence["probe_ok"] is False)

    o, _ = run("bgp_localpref_equals", STOCK, params={"prefix": STOCK_PREFIX})
    check("K-bgp_localpref_equals stock prefix (no locPrf, session-8 note §5): collection failure",
          o.data["observed_localpref"] is None and o.evidence["parse_error"] == "localpref not present in bgp json")
    o, _ = run("bgp_community", STOCK, params={"prefix": STOCK_PREFIX})
    check("K-bgp_community stock prefix (no community): route present, no communities, no failure",
          o.data["route_present"] is True and o.data["observed_communities"] == [] and not o.evidence["parse_error"])

    # ------------------------------------------------------------------ K-KEYS
    for k in KINDS:
        stdout = SUMMARY if k in SUMMARY_KINDS else AFTER
        o, _ = run(k, stdout)
        check(f"K-KEYS {k}: data and evidence keys equal FRR's (derived at run time)",
              full_keys(o, k, stdout))

    # --------------------------------------------------------------- K-LASTUPD
    def _scramble_lastupdate(doc):
        for p in doc["paths"]:
            p["lastUpdate"] = {"epoch": "not-a-number", "string": None}


    SCRAMBLED = mutate_json(AFTER, _scramble_lastupdate)
    for k in PREFIX_KINDS:
        def _same(k=k):
            a, _ = run(k, AFTER)
            b, _ = run(k, SCRAMBLED)
            return a.data == b.data and a.evidence == b.evidence
        guarded(f"K-LASTUPD {k}: observation identical with lastUpdate scrambled", _same)

    # ---------------------------------------------------------------------- K-NV
    # Direction 1: each value predicate FAILS on a capture whose value moved.
    MOVED = {
        "bgp_localpref_equals": lambda d: d["paths"][0].__setitem__("locPrf", 251),
        "bgp_med_equals": lambda d: d["paths"][0].__setitem__("metric", 4322),
        "bgp_community": lambda d: d["paths"][0].__setitem__("community", {"string": "64512:4243", "list": ["64512:4243"]}),
        "bgp_as_path": lambda d: d["paths"][0]["aspath"].__setitem__("string", "64998 64999"),
    }
    for k, fn in MOVED.items():
        o, _ = run(k, mutate_json(AFTER, fn))
        check(f"K-NV {k}: a moved value is detected (predicate fails)", not configured_value(k, o))

    # Direction 2: each key-drop / malformed capture is a collection failure, and
    # the "present value" predicate fails on it.
    DROPPED = {
        "bgp_localpref_equals": lambda d: d["paths"][0].pop("locPrf"),
        "bgp_med_equals": lambda d: d["paths"][0].pop("metric"),
        "bgp_community": lambda d: d["paths"][0].__setitem__("community", "64512:4242"),
        "bgp_as_path": lambda d: d["paths"][0].pop("aspath"),
    }
    for k, fn in DROPPED.items():
        bad = mutate_json(AFTER, fn)
        o, _ = run(k, bad)
        check(f"K-NV {k}: key-drop is a collection failure, never a partial data",
              failed_collection(o, k, bad) and not configured_value(k, o))
    NOPATHS = mutate_json(AFTER, lambda d: d.pop("paths"))
    for k in PREFIX_KINDS:
        o, _ = run(k, NOPATHS)
        check(f"K-NV {k}: paths removed is a collection failure", failed_collection(o, k, NOPATHS))
        o, _ = run(k, "{ not json")
        check(f"K-NV {k}: malformed output is a collection failure",
              o.evidence["parse_error"] == "vtysh output not parseable as JSON")


    def _drop_state(doc):
        doc["ipv4Unicast"]["peers"][STOCK_NEIGHBOR].pop("state")


    NOSTATE = mutate_json(SUMMARY, _drop_state)
    for k in SUMMARY_KINDS:
        o, _ = run(k, NOSTATE)
        check(f"K-NV {k}: neighbour state dropped is a collection failure, predicate fails",
              failed_collection(o, k, NOSTATE) and not stock_neighbor_fact(k, o))
    EST = mutate_json(SUMMARY, lambda d: d["ipv4Unicast"]["peers"][STOCK_NEIGHBOR].__setitem__("state", "Established"))
    o, _ = run("bgp_neighbor", EST)
    check("K-NV bgp_neighbor: an Established neighbour reads up, so the stock fact fails",
          o.data["observed"] == "up" and not stock_neighbor_fact("bgp_neighbor", o))

    # The key-parity predicate itself can fail: drop one data key.
    o, _ = run("bgp_as_path", AFTER)
    short = SimpleNamespace(kind=o.kind, data={k: v for k, v in o.data.items() if k != "route_present"},
                            evidence=o.evidence)
    check("K-NV K-KEYS detects a dropped data key", not full_keys(short, "bgp_as_path", AFTER))


    # ================================================ H1-b2 script 1 (-13, -14)
    # K-DISPATCH: both kinds route to the one advertised-routes handler, one
    # guest read, the advertised-routes argv for the requested neighbour.
    ADV_ARGV = ["vtysh", "-c", f"show ip bgp neighbor {CONFIGURED_ADV['peer_ip']} advertised-routes json"]
    for k in ADV_KINDS:
        def _adv_dispatch(k=k):
            o, rt = run(k, ADV_AFTER, params=adv_params())
            return o.kind == k and rt.argvs == [ADV_ARGV]
        guarded(f"K-DISPATCH {k}: Observation.kind == {k!r}, exactly one guest read, argv {ADV_ARGV!r}",
                _adv_dispatch)
    check("K-DISPATCH both advertised kinds share one handler (as FRR's do)",
          S._SONIC_COLLECT_HANDLERS["route_advertised_to"] is S._SONIC_COLLECT_HANDLERS["route_not_advertised_to"])

    # K-CAP (H1-b2 script 2, founder ruling 1 of 2026-09-29): declared IMPL.
    for k in ADV_KINDS:
        check(f"K-CAP {k}: declared IMPL (H1-b2 script 2)",
              capability_for(S.SONIC_PROVIDER, k).state == CAP_IMPL)

    def adv_ok(o):
        return (o.evidence.get("probe_ok") is True and o.evidence.get("parse_error") == ""
                and o.evidence.get("list_state") == "list")

    def advertised_configured(o):
        d = o.data
        return (adv_ok(o) and d.get("norm_prefix") == CONFIGURED_ADV["prefix"]
                and CONFIGURED_ADV["prefix"] in d.get("advertised_prefixes", [])
                and d.get("present") is True)

    def control_absent(o):
        return adv_ok(o) and CONFIGURED_ADV["control"] not in o.data.get("advertised_prefixes", [])

    def not_yet_advertised(o):
        d = o.data
        return (adv_ok(o) and d.get("present") is False
                and CONFIGURED_ADV["prefix"] not in d.get("advertised_prefixes", [])
                and len(d.get("advertised_prefixes", [])) > 0)

    def adv_failed(o, stdout, params, state):
        """`state`: the read's list_state, "no-list" or "failed" (Phase 2 pre-main repairs, REQ-PMR-10, -12)."""
        return (failed_collection(o, o.kind, stdout, params) and o.evidence.get("list_state") == state
                and o.evidence.get("probe_ok") is False
                and o.data.get("advertised_prefixes") == [] and o.data.get("present") is False)

    # K-<kind>: parse on captured output. Values cite procedure rev 2 §1; the
    # non-empty BEFORE set is the recorded fact of session-14 note §3.
    _absent = adv_params(CONFIGURED_ADV["absent_peer"])
    for k in ADV_KINDS:
        o, _ = run(k, ADV_AFTER, params=adv_params())
        check(f"K-{k} after configuration: {CONFIGURED_ADV['prefix']} advertised to "
              f"{CONFIGURED_ADV['peer_ip']} (procedure §1)", advertised_configured(o))
        check(f"K-{k} after configuration: control {CONFIGURED_ADV['control']} not advertised (procedure §1)",
              control_absent(o))
        o, _ = run(k, ADV_BEFORE, params=adv_params())
        check(f"K-{k} before configuration: test prefix not advertised, set non-empty (session-14 note §3)",
              not_yet_advertised(o))
        o, _rt = run(k, ADV_NONEIGHBOR, params=_absent)
        check(f"K-{k} absent neighbour {CONFIGURED_ADV['absent_peer']}: collection failure, "
              "never an empty advertised set",
              adv_failed(o, ADV_NONEIGHBOR, _absent, "no-list")
              and o.evidence["parse_error"].startswith("advertisedRoutes not present in advertised-routes json"))
        check(f"K-DISPATCH {k}: the requested neighbour {CONFIGURED_ADV['absent_peer']} is the one read",
              _rt.argvs == [["vtysh", "-c",
                             f"show ip bgp neighbor {CONFIGURED_ADV['absent_peer']} advertised-routes json"]])
        o, _ = run(k, ADV_AFTER, rc=1, params=adv_params())
        check(f"K-{k} failed read (rc 1): probe_ok False, list_state failed, no prefix taken from its output",
              o.evidence["probe_ok"] is False and o.evidence.get("list_state") == "failed" and o.data["advertised_prefixes"] == [])
        o, _ = run(k, ADV_AFTER, params=adv_params())
        check(f"K-KEYS {k}: data and evidence keys equal FRR's (derived at run time)",
              full_keys(o, k, ADV_AFTER, adv_params()))

    # K-NV direction 1: each value predicate fails on a capture whose value moved.
    _nv = mutate_json(ADV_AFTER, lambda d: d["advertisedRoutes"].pop(CONFIGURED_ADV["prefix"]))
    o, _ = run("route_advertised_to", _nv, params=adv_params())
    check("K-NV advertised: the test prefix removed from the capture is detected", not advertised_configured(o))
    _nv = mutate_json(ADV_AFTER, lambda d: d["advertisedRoutes"].__setitem__(CONFIGURED_ADV["control"], {}))
    o, _ = run("route_not_advertised_to", _nv, params=adv_params())
    check("K-NV advertised: the control added to the capture is detected", not control_absent(o))
    _nv = mutate_json(ADV_BEFORE, lambda d: d["advertisedRoutes"].__setitem__(CONFIGURED_ADV["prefix"], {}))
    o, _ = run("route_not_advertised_to", _nv, params=adv_params())
    check("K-NV advertised: the test prefix added to the before capture is detected", not not_yet_advertised(o))
    _nv = mutate_json(ADV_BEFORE, lambda d: d["advertisedRoutes"].clear())
    o, _ = run("route_not_advertised_to", _nv, params=adv_params())
    check("K-NV advertised: an empty advertised set fails the non-empty before fact", not not_yet_advertised(o))
    # Direction 2: a key-drop or malformed capture is a collection failure.
    _bad = (
        ("advertisedRoutes removed", mutate_json(ADV_AFTER, lambda d: d.pop("advertisedRoutes")), "no-list"),
        ("a key that is not a prefix", mutate_json(ADV_AFTER, lambda d: d["advertisedRoutes"].__setitem__("not-a-prefix", {})), "failed"),
        ("advertisedRoutes not a mapping", mutate_json(ADV_AFTER, lambda d: d.__setitem__("advertisedRoutes", [CONFIGURED_ADV["prefix"]])), "no-list"),
        ("malformed output", "{ not json", "failed"),
    )
    for name, bad, state in _bad:
        for k in ADV_KINDS:
            o, _ = run(k, bad, params=adv_params())
            check(f"K-NV {k}: {name} is a collection failure, never a partial set",
                  adv_failed(o, bad, adv_params(), state) and not advertised_configured(o))
    # The absent-neighbour predicate itself can fail: a good read is not a failure.
    o, _ = run("route_not_advertised_to", ADV_AFTER, params=adv_params())
    check("K-NV the collection-failure predicate fails on a good read",
          not any(adv_failed(o, ADV_AFTER, adv_params(), state) for state in ("list", "no-list", "failed")))

    # ======================================================= H1-b3 script 1a
    def rib_params(prefix):
        return {"prefix": prefix}

    def rib_keys(o, prefix):
        """Ruling (B): data keys equal FRR's; evidence = FRR's keys plus exactly parse_error.
        FRR's IPv6 branch carries parse_error itself since BL-P2-4.5c-244 (REQ-45E-9; 45E-S1-R6),
        so parse_error is counted once."""
        dk, ek = frr_keys(o.kind, RIB_AFTER, rib_params(prefix))
        return sorted(o.data) == dk and sorted(o.evidence) == sorted(set(ek) | {"parse_error"})

    def rib_good(o):
        return o.evidence.get("probe_ok") is True and o.evidence.get("parse_error") == ""

    def rib_present(o, prefix):
        return (rib_good(o) and o.data.get("present") is True and o.data.get("norm_prefix") == prefix
                and prefix in o.data.get("observed_prefixes", []))

    def rib_absent(o, prefix):
        return (rib_good(o) and o.data.get("present") is False
                and prefix not in o.data.get("observed_prefixes", []))

    def rib_failed(o, prefix):
        """Never 'absent': probe_ok False, parse_error named, present False, no observed
        prefixes (a read SONiC cannot vouch for reports no state), keys per (B)."""
        return (o.evidence.get("probe_ok") is False and bool(o.evidence.get("parse_error"))
                and o.data.get("present") is False and o.data.get("observed_prefixes") == []
                and rib_keys(o, prefix))

    def core_route_evidence_carries_parse_error(engine_src):
        """Ruling (B) item 6: the core's own route_present/route_absent evidence carries parse_error."""
        head = '        if inv_type in ("route_present", "route_absent"):\n'
        if engine_src.count(head) != 1:
            return False
        body = engine_src.split(head, 1)[1].split("            return vtysh_ok, predicate_ok", 1)[0]
        return '"parse_error": _unsup.message' in body

    for k in RIB_KINDS:
        def _rib_dispatch(k=k):
            o, rt = run(k, RIB_AFTER, params=rib_params(CONFIGURED_RIB["static"]))
            return o.kind == k and rt.argvs == [RIB_ARGV]
        guarded(f"K-DISPATCH {k}: Observation.kind == {k!r}, exactly one guest read, argv {RIB_ARGV!r}",
                _rib_dispatch)
    check("K-DISPATCH both RIB kinds share one handler (one shared RIB read, REQ-45D-11)",
          S._SONIC_COLLECT_HANDLERS["route_present"] is S._SONIC_COLLECT_HANDLERS["route_absent"])

    for k in RIB_KINDS:
        o, _ = run(k, RIB_AFTER, params=rib_params(CONFIGURED_RIB["connected"]))
        check(f"K-{k} after configuration: connected {CONFIGURED_RIB['connected']} present (procedure §1)",
              rib_present(o, CONFIGURED_RIB["connected"]))
        o, _ = run(k, RIB_AFTER, params=rib_params(CONFIGURED_RIB["static"]))
        check(f"K-{k} after configuration: static {CONFIGURED_RIB['static']} present (procedure §1)",
              rib_present(o, CONFIGURED_RIB["static"]))
        o, _ = run(k, RIB_AFTER, params=rib_params(CONFIGURED_RIB["absent"]))
        check(f"K-{k} after configuration: control {CONFIGURED_RIB['absent']} absent on a good read (procedure §1)",
              rib_absent(o, CONFIGURED_RIB["absent"]))
        o, _ = run(k, RIB_BEFORE, params=rib_params(CONFIGURED_RIB["static"]))
        check(f"K-{k} before configuration: static {CONFIGURED_RIB['static']} absent on a good read",
              rib_absent(o, CONFIGURED_RIB["static"]))
        o, _ = run(k, RIB_BEFORE, params=rib_params(CONFIGURED_RIB["connected"]))
        check(f"K-{k} before configuration: connected {CONFIGURED_RIB['connected']} present (procedure §1)",
              rib_present(o, CONFIGURED_RIB["connected"]))
        o, _ = run(k, RIB_AFTER, params=rib_params(CONFIGURED_RIB["static"]))
        check(f"K-KEYS {k}: data keys equal FRR's; evidence keys FRR's plus exactly parse_error (ruling (B))",
              rib_keys(o, CONFIGURED_RIB["static"]))

    with open(os.path.join(_HERE, "..", "src", "cassian_engine.py"), encoding="utf-8") as fh:
        _ENGINE_SRC = fh.read()
    check("K-KEYS ruling (B) grounding: the core's own route_present/route_absent evidence carries parse_error",
          core_route_evidence_carries_parse_error(_ENGINE_SRC))

    # K-UPTIME: route entries' values are never read (session-17 capture ruling).
    def _scramble_uptime(doc):
        for entries in doc.values():
            for e in entries:
                e["uptime"] = "not-a-time"
    _scr = mutate_json(RIB_AFTER, _scramble_uptime)
    for k in RIB_KINDS:
        a, _ = run(k, RIB_AFTER, params=rib_params(CONFIGURED_RIB["static"]))
        b, _ = run(k, _scr, params=rib_params(CONFIGURED_RIB["static"]))
        check(f"K-UPTIME {k}: observation identical with uptime scrambled", a.data == b.data and a.evidence == b.evidence)

    # Collection failures: never an answer (REQ-45D-12; rulings (I) and (B)).
    for k in RIB_KINDS:
        o, rt = run(k, RIB_AFTER, params=rib_params(IPV6_PREFIX))
        check(f"K-{k} IPv6 prefix {IPV6_PREFIX}: collection failure naming IPv6 on sonic-vm, no read issued (ruling (I))",
              rib_failed(o, IPV6_PREFIX) and "IPv6" in o.evidence["parse_error"]
              and "sonic-vm" in o.evidence["parse_error"] and rt.argvs == [])
        o, _ = run(k, RIB_AFTER, rc=1, params=rib_params(CONFIGURED_RIB["static"]))
        check(f"K-{k} failed read (rc 1): collection failure, never present", rib_failed(o, CONFIGURED_RIB["static"]))
    _rib_bad = (
        ("empty output", ""),
        ("an empty table", "{}"),
        ("malformed output", "{ not json"),
        ("a table that is not an object", json.dumps([CONFIGURED_RIB["static"]])),
        ("a key that is not an IPv4 prefix", mutate_json(RIB_AFTER, lambda d: d.__setitem__("not-a-prefix", []))),
    )
    for name, bad in _rib_bad:
        for k in RIB_KINDS:
            o, _ = run(k, bad, params=rib_params(CONFIGURED_RIB["absent"]))
            check(f"K-{k} {name}: collection failure, never an absent answer",
                  rib_failed(o, CONFIGURED_RIB["absent"]))

    # K-NV: every predicate above is shown able to fail.
    _nv = mutate_json(RIB_AFTER, lambda d: d.pop(CONFIGURED_RIB["static"]))
    o, _ = run("route_present", _nv, params=rib_params(CONFIGURED_RIB["static"]))
    check("K-NV RIB: the static prefix removed from the capture is detected", not rib_present(o, CONFIGURED_RIB["static"]))
    _nv = mutate_json(RIB_AFTER, lambda d: d.pop(CONFIGURED_RIB["connected"]))
    o, _ = run("route_present", _nv, params=rib_params(CONFIGURED_RIB["connected"]))
    check("K-NV RIB: the connected prefix removed from the capture is detected",
          not rib_present(o, CONFIGURED_RIB["connected"]))
    _nv = mutate_json(RIB_AFTER, lambda d: d.__setitem__(CONFIGURED_RIB["absent"], []))
    o, _ = run("route_absent", _nv, params=rib_params(CONFIGURED_RIB["absent"]))
    check("K-NV RIB: the absent control added to the capture is detected", not rib_absent(o, CONFIGURED_RIB["absent"]))
    o, _ = run("route_absent", RIB_AFTER, params=rib_params(CONFIGURED_RIB["absent"]))
    check("K-NV RIB: the collection-failure predicate fails on a good read", not rib_failed(o, CONFIGURED_RIB["absent"]))
    _dropped = SimpleNamespace(kind=o.kind, data={k: v for k, v in o.data.items() if k != "observed_prefixes"},
                               evidence=o.evidence)
    check("K-NV RIB: K-KEYS detects a dropped data key", not rib_keys(_dropped, CONFIGURED_RIB["absent"]))
    _extra = SimpleNamespace(kind=o.kind, data=o.data, evidence=dict(o.evidence, reason="x"))
    check("K-NV RIB: K-KEYS detects an evidence key beyond FRR's plus parse_error", not rib_keys(_extra, CONFIGURED_RIB["absent"]))
    # Mutate inside the route branch only: the same text occurs in earlier branches, and
    # a replace at the first occurrence would leave this branch intact (a vacuous mutant).
    _head = '        if inv_type in ("route_present", "route_absent"):\n'
    _pre, _post = _ENGINE_SRC.split(_head, 1)
    _no_pe = _pre + _head + _post.replace('"parse_error": _unsup.message', '"error": _unsup.message', 1)
    check("K-NV RIB: the ruling (B) grounding fails when the core drops parse_error",
          not core_route_evidence_carries_parse_error(_no_pe))

    # ======================================================= H1-b3 script 1b
    # REQ-45D-2: route_prefix on SONiC, answered from 1a's one full-table read.
    # Founder ruling Q20-1 (A), 2026-10-02: this section lands with script 1b.
    # K-KEYS is STRICT for route_prefix: FRR's _collect_route_prefix (script 1b)
    # carries parse_error itself, so the core's route_prefix contract needs no
    # exception (ruling (B) item 5 is not extended). Values cite capture
    # procedure rev 1 §1 (CONFIGURED_RIB), never the capture.
    PFX = "route_prefix"

    def pfx_keys(o, prefix):
        dk, ek = frr_keys(PFX, RIB_AFTER, rib_params(prefix))
        return sorted(o.data) == dk and sorted(o.evidence) == ek

    def pfx_good(o):
        return o.evidence.get("probe_ok") is True and o.evidence.get("parse_error") == ""

    def pfx_present(o, prefix):
        return pfx_good(o) and o.data.get("prefix") == prefix and o.data.get("routes") == [prefix]

    def pfx_absent(o, prefix):
        return pfx_good(o) and o.data.get("prefix") == prefix and o.data.get("routes") == []

    def pfx_failed(o, prefix):
        """Never 'absent': probe_ok False, parse_error named, no routes, keys per K-KEYS."""
        return (o.evidence.get("probe_ok") is False and bool(o.evidence.get("parse_error"))
                and o.data.get("routes") == [] and pfx_keys(o, prefix))

    def _pfx_dispatch():
        o, rt = run(PFX, RIB_AFTER, params=rib_params(CONFIGURED_RIB["static"]))
        return o.kind == PFX and rt.argvs == [RIB_ARGV]
    guarded(f"K-DISPATCH {PFX}: Observation.kind == {PFX!r}, exactly one guest read, argv {RIB_ARGV!r}",
            _pfx_dispatch)
    _pfx_src = inspect.getsource(S._sonic_collect_route_prefix)
    check(f"K-DISPATCH {PFX} reads through 1a's reader (_RIB_ARGV, _sonic_read, _rib_prefixes): "
          "no second RIB read (REQ-45D-11)",
          "_sonic_read(rt, lab, node, _RIB_ARGV)" in _pfx_src and "_rib_prefixes(out)" in _pfx_src
          and _pfx_src.count("_sonic_read(") == 1)
    check(f"K-CAP {PFX}: declared IMPL (H1-b3 script 2b-i)",
          capability_for(S.SONIC_PROVIDER, PFX).state == CAP_IMPL)

    o, _ = run(PFX, RIB_AFTER, params=rib_params(CONFIGURED_RIB["connected"]))
    check(f"K-{PFX} after configuration: connected {CONFIGURED_RIB['connected']} present (procedure §1)",
          pfx_present(o, CONFIGURED_RIB["connected"]))
    o, _ = run(PFX, RIB_AFTER, params=rib_params(CONFIGURED_RIB["static"]))
    check(f"K-{PFX} after configuration: static {CONFIGURED_RIB['static']} present (procedure §1)",
          pfx_present(o, CONFIGURED_RIB["static"]))
    o, _ = run(PFX, RIB_AFTER, params=rib_params(CONFIGURED_RIB["absent"]))
    check(f"K-{PFX} after configuration: control {CONFIGURED_RIB['absent']} absent on a good read (procedure §1)",
          pfx_absent(o, CONFIGURED_RIB["absent"]))
    o, _ = run(PFX, RIB_BEFORE, params=rib_params(CONFIGURED_RIB["static"]))
    check(f"K-{PFX} before configuration: static {CONFIGURED_RIB['static']} absent on a good read",
          pfx_absent(o, CONFIGURED_RIB["static"]))
    o, _ = run(PFX, RIB_BEFORE, params=rib_params(CONFIGURED_RIB["connected"]))
    check(f"K-{PFX} before configuration: connected {CONFIGURED_RIB['connected']} present (procedure §1)",
          pfx_present(o, CONFIGURED_RIB["connected"]))
    o, _ = run(PFX, RIB_AFTER, params=rib_params(CONFIGURED_RIB["static"]))
    check(f"K-KEYS {PFX}: data and evidence keys STRICTLY equal FRR's (derived at run time)",
          pfx_keys(o, CONFIGURED_RIB["static"]))
    check(f"K-KEYS {PFX}: FRR's own route_prefix evidence carries parse_error (why strict equality holds)",
          "parse_error" in frr_keys(PFX, RIB_AFTER, rib_params(CONFIGURED_RIB["static"]))[1])

    a, _ = run(PFX, RIB_AFTER, params=rib_params(CONFIGURED_RIB["static"]))
    b, _ = run(PFX, _scr, params=rib_params(CONFIGURED_RIB["static"]))
    check(f"K-UPTIME {PFX}: observation identical with uptime scrambled", a.data == b.data and a.evidence == b.evidence)

    o, rt = run(PFX, RIB_AFTER, params=rib_params(IPV6_PREFIX))
    check(f"K-{PFX} IPv6 prefix {IPV6_PREFIX}: collection failure naming IPv6 on sonic-vm, no read issued (ruling (I))",
          pfx_failed(o, IPV6_PREFIX) and "IPv6" in o.evidence["parse_error"]
          and "sonic-vm" in o.evidence["parse_error"] and rt.argvs == [])
    o, _ = run(PFX, RIB_AFTER, rc=1, params=rib_params(CONFIGURED_RIB["static"]))
    check(f"K-{PFX} failed read (rc 1): collection failure, never present", pfx_failed(o, CONFIGURED_RIB["static"]))
    for name, bad in _rib_bad:
        o, _ = run(PFX, bad, params=rib_params(CONFIGURED_RIB["absent"]))
        check(f"K-{PFX} {name}: collection failure, never an absent answer", pfx_failed(o, CONFIGURED_RIB["absent"]))

    # BL-P2-4.5c-225 (founder ruling S29-R9, 2026-10-13): a read that exits
    # non-zero is named a FAILED read whatever stdout holds; "empty RIB read" is
    # kept for a read that exited 0 with nothing on stdout. The row's measured
    # case: rc 1, 0 B stdout, vtysh "Exiting: failed to connect to any daemons.".
    for k in RIB_KINDS + (PFX,):
        o, _ = run(k, "", rc=1, params=rib_params(CONFIGURED_RIB["static"]))
        check(f"K-225 {k} rc 1 with empty stdout: parse_error names the failed read, not an empty RIB",
              o.evidence.get("parse_error") == "RIB read failed (rc 1)" and o.evidence.get("probe_ok") is False)
        o, _ = run(k, RIB_AFTER, rc=1, params=rib_params(CONFIGURED_RIB["static"]))
        check(f"K-225 {k} rc 1 with a well-formed table on stdout: still a failed read",
              o.evidence.get("parse_error") == "RIB read failed (rc 1)" and o.evidence.get("probe_ok") is False)
        o, _ = run(k, "", rc=0, params=rib_params(CONFIGURED_RIB["static"]))
        check(f"K-225 {k} NON-VACUITY: rc 0 with empty stdout keeps 'empty RIB read'",
              o.evidence.get("parse_error") == "empty RIB read" and o.evidence.get("probe_ok") is False)

    # K-NV: every route_prefix predicate above is shown able to fail.
    _nv = mutate_json(RIB_AFTER, lambda d: d.pop(CONFIGURED_RIB["static"]))
    o, _ = run(PFX, _nv, params=rib_params(CONFIGURED_RIB["static"]))
    check(f"K-NV {PFX}: the static prefix removed from the capture is detected",
          not pfx_present(o, CONFIGURED_RIB["static"]))
    _nv = mutate_json(RIB_AFTER, lambda d: d.__setitem__(CONFIGURED_RIB["absent"], []))
    o, _ = run(PFX, _nv, params=rib_params(CONFIGURED_RIB["absent"]))
    check(f"K-NV {PFX}: the absent control added to the capture is detected",
          not pfx_absent(o, CONFIGURED_RIB["absent"]))
    o, _ = run(PFX, RIB_AFTER, params=rib_params(CONFIGURED_RIB["absent"]))
    check(f"K-NV {PFX}: the collection-failure predicate fails on a good read",
          not pfx_failed(o, CONFIGURED_RIB["absent"]))
    _dropped = SimpleNamespace(kind=o.kind, data={k: v for k, v in o.data.items() if k != "routes"},
                               evidence=o.evidence)
    check(f"K-NV {PFX}: K-KEYS detects a dropped data key", not pfx_keys(_dropped, CONFIGURED_RIB["absent"]))
    _no_pe = SimpleNamespace(kind=o.kind, data=o.data,
                             evidence={k: v for k, v in o.evidence.items() if k != "parse_error"})
    check(f"K-NV {PFX}: strict K-KEYS detects a missing parse_error", not pfx_keys(_no_pe, CONFIGURED_RIB["absent"]))
    _extra = SimpleNamespace(kind=o.kind, data=o.data, evidence=dict(o.evidence, reason="x"))
    check(f"K-NV {PFX}: strict K-KEYS detects an extra evidence key", not pfx_keys(_extra, CONFIGURED_RIB["absent"]))

    # ============================================ addendum 01 rule B23 (packet 5)
    # evpn_bgp_session_up on a SONiC vantage (REQ-45E-72, -84; COLL, handover §15.1 and §15.2 rows 72, 77, 84 and
    # 86; rulings 45E-S13-R1, 45E-S14-R1 to -R3). The facts cite the capture records, never the captures.
    _EP = CONFIGURED_EVPN["peer_ip"]

    def _b23_dispatch():
        o, rt = run_evpn(EVPN_SUM_NEG, EVPN_NBR_NEG, via_collect=True)
        return (S._SONIC_COLLECT_HANDLERS.get(EVPN_KIND) is S._sonic_collect_evpn_bgp_session_up
                and o.kind == EVPN_KIND and rt.argvs == [EVPN_RUNCFG_ARGV, EVPN_SUMMARY_ARGV, nbr_argv(_EP)])
    guarded(f"K-DISPATCH {EVPN_KIND}: Observation.kind == {EVPN_KIND!r}; through collect, rule B22's read-back of the "
            f"running configuration first ([017]), then one summary read, then one neighbour read for {_EP}, the "
            "address the summary keys the requested peer by (D25)", _b23_dispatch)

    def _b23_positive():
        o, _ = run_evpn(EVPN_SUM_NEG, EVPN_NBR_NEG)
        e = evpn_entry(o, _EP)
        return (evpn_answered(o) and o.data["present"] is True and e is not None
                and e["state"] == "Established" and e["l2VpnEvpn"] == "advertisedAndReceived")
    guarded(f"K-{EVPN_KIND} the negotiated captures [029], [030] (capture record §3): present; the entry's state "
            "Established, l2VpnEvpn advertisedAndReceived (row 72 positive, SA2-P11)", _b23_positive)

    def _b23_negative():
        o, _ = run_evpn(EVPN_SUM_NOT, EVPN_NBR_NOT)
        e = evpn_entry(o, _EP)
        return (evpn_answered(o) and o.data["present"] is False and e is not None
                and e["state"] == "Established" and e["l2VpnEvpn"] == "advertised")
    guarded(f"K-{EVPN_KIND} the not-negotiated captures [024], [028] (probe record 01 §6.3): not present; the entry "
            "keeps the summary's FSM state Established, l2VpnEvpn advertised (rows 72 negative, 84)", _b23_negative)

    _two = mutate_json(EVPN_SUM_NEG, lambda d: d["peers"].__setitem__(CONFIGURED_EVPN["other_ip"],
                                                                      dict(d["peers"][_EP])))

    def _b23_other_peer():
        o, rt = run_evpn(_two, EVPN_NBR_NEG)
        mine, other = evpn_entry(o, _EP), evpn_entry(o, CONFIGURED_EVPN["other_ip"])
        order = [e["neighbor"] for e in o.data["neighbors"]]
        return (evpn_answered(o) and o.data["present"] is True and mine is not None and other is not None
                and mine["l2VpnEvpn"] == "advertisedAndReceived" and other["state"] == "Established"
                and other["l2VpnEvpn"] == "not-read" and rt.argvs == [EVPN_SUMMARY_ARGV, nbr_argv(_EP)]
                and order == sorted(order))
    guarded(f"K-{EVPN_KIND} a second listed peer the request does not name: its entry carries not-read and gets "
            "no neighbour read (row 84); entries sorted as FRR's", _b23_other_peer)

    def _b23_absent():
        o, rt = run_evpn(EVPN_SUM_NEG, None, params=evpn_params(peer="sp9", peer_ips=[CONFIGURED_EVPN["other_ip"]]))
        return (evpn_answered(o) and o.data["present"] is False and rt.argvs == [EVPN_SUMMARY_ARGV]
                and len(o.data["neighbors"]) == 1 and o.data["neighbors"][0]["l2VpnEvpn"] == "not-read")
    guarded(f"K-{EVPN_KIND} a peer the summary does not list: not present, no neighbour read, the listed entry "
            "not-read (B23's other case)", _b23_absent)

    _idle = mutate_json(EVPN_SUM_NEG, lambda d: d["peers"][_EP].__setitem__("state", "Idle"))

    def _b23_idle():
        o, rt = run_evpn(_idle, None)
        e = evpn_entry(o, _EP)
        return (evpn_answered(o) and o.data["present"] is False and rt.argvs == [EVPN_SUMMARY_ARGV]
                and e is not None and e["state"] == "Idle" and e["l2VpnEvpn"] == "not-read")
    guarded(f"K-{EVPN_KIND} the requested peer not Established (Idle): not present, no neighbour read, state Idle "
            "kept, l2VpnEvpn not-read (B23's other case)", _b23_idle)

    _named = mutate_json(EVPN_SUM_NEG, lambda d: d["peers"][_EP].__setitem__("peerName", CONFIGURED_EVPN["peer"]))

    def _b23_peername():
        o, rt = run_evpn(_named, EVPN_NBR_NEG, params=evpn_params(peer_ips=[]))
        e = evpn_entry(o, _EP)
        return (evpn_answered(o) and o.data["present"] is True and e is not None
                and e["peerName"] == CONFIGURED_EVPN["peer"] and e["l2VpnEvpn"] == "advertisedAndReceived"
                and rt.argvs == [EVPN_SUMMARY_ARGV, nbr_argv(_EP)])
    guarded(f"K-{EVPN_KIND} FRR's first match arm: with no peer_ips, an entry whose peerName is the peer is matched "
            "and read (cassian_nos_frr L1124)", _b23_peername)

    def _b23_no_arm():
        o, rt = run_evpn(EVPN_SUM_NEG, None, params=evpn_params(peer_ips=[]))
        return evpn_answered(o) and o.data["present"] is False and rt.argvs == [EVPN_SUMMARY_ARGV]
    guarded(f"K-{EVPN_KIND} neither arm finds the peer (no peerName in the capture, no peer_ips): not present, no "
            "neighbour read", _b23_no_arm)

    def _sig_down(doc):
        doc["failedPeers"] = 1
        doc["peers"][_EP]["pfxRcd"] = 0

    def _sig_up(doc):
        doc["failedPeers"] = 0
        doc["peers"][_EP]["pfxRcd"] = 3

    _nbr_noafi = mutate_json(EVPN_NBR_NEG, lambda d: d[_EP].pop("addressFamilyInfo"))

    def _b23_signal():
        a, _ = run_evpn(mutate_json(EVPN_SUM_NEG, _sig_down), EVPN_NBR_NEG)
        b, _ = run_evpn(mutate_json(EVPN_SUM_NOT, _sig_up), EVPN_NBR_NOT)
        c, _ = run_evpn(EVPN_SUM_NEG, _nbr_noafi)
        return a.data["present"] is True and b.data["present"] is False and c.data["present"] is True
    guarded(f"K-{EVPN_KIND} failedPeers, pfxRcd and addressFamilyInfo are not the signal: moved both ways, the "
            "verdicts hold (SA2-6.2)", _b23_signal)

    def _b23_keys():
        o, _ = run_evpn(EVPN_SUM_NEG, EVPN_NBR_NEG)
        return evpn_keys(o)
    guarded(f"K-KEYS {EVPN_KIND}: data and evidence keys and value types equal FRR's handler's on summary [029]; "
            "each entry carries FRR's entry keys, l2VpnEvpn among them (rows 77, 84; FRR's since rule B27)", _b23_keys)

    _sum_bad = (
        ("a non-zero exit", 1, EVPN_SUM_NEG, ""),
        ("empty output", 0, "", "the EVPN summary read printed nothing"),
        ("output that is only white space", 0, "\n  \n", "the EVPN summary read printed nothing"),
        ("output that is not JSON", 0, "{ not json", "the EVPN summary read printed output that is not a JSON object"),
        ("JSON that is not an object", 0, "[]", "the EVPN summary read printed output that is not a JSON object"),
    )
    for _name, _rc, _out, _reason in _sum_bad:
        def _b23_sum(rc=_rc, out=_out, reason=_reason):
            o, rt = run_evpn(out, EVPN_NBR_NEG, rc=rc)
            return evpn_sum_failed(o, rt, rc, reason)
        guarded(f"K-{EVPN_KIND} summary read with {_name}: rc {_rc} carried, parse_error {_reason!r}, no entries, no "
                "neighbour read; the engine's unedited misuse checks end the run at exit 2 (45E-S14-R1)", _b23_sum)

    _nbr_bad = (
        ("a non-zero exit", 1, EVPN_NBR_NEG, f"`vtysh` exited 1 reading the EVPN neighbour {_EP}"),
        ("empty output", 0, "", f"the EVPN neighbour read for {_EP} printed nothing"),
        ("output that is only white space", 0, " \n", f"the EVPN neighbour read for {_EP} printed nothing"),
        ("output that is not JSON", 0, "{ not json",
         f"the EVPN neighbour read for {_EP} printed output that is not a JSON object"),
        ("JSON that is not an object", 0, "[]",
         f"the EVPN neighbour read for {_EP} printed output that is not a JSON object"),
    )
    for _name, _nrc, _out, _reason in _nbr_bad:
        def _b23_nbr(nrc=_nrc, out=_out, reason=_reason):
            o, rt = run_evpn(EVPN_SUM_NEG, out, nrc=nrc)
            return evpn_nbr_failed(o, rt, reason)
        guarded(f"K-{EVPN_KIND} neighbour read with {_name}: a collection failure, {_reason!r}; the summary's rc; "
                "entries kept, the entry's l2VpnEvpn no-answer (row 86; 45E-S14-R2, -R3)", _b23_nbr)

    # K-NV: every B23 predicate above is shown able to fail.
    def _nv_pos():
        o, _ = run_evpn(EVPN_SUM_NEG, mutate_json(EVPN_NBR_NEG, set_l2vpn("advertised")))
        return o.data["present"] is False
    guarded(f"K-NV {EVPN_KIND}: the negotiated neighbour read moved to advertised is detected (not present)", _nv_pos)

    def _nv_neg():
        o, _ = run_evpn(EVPN_SUM_NOT, mutate_json(EVPN_NBR_NOT, set_l2vpn("advertisedAndReceived")))
        return o.data["present"] is True
    guarded(f"K-NV {EVPN_KIND}: the not-negotiated neighbour read moved to advertisedAndReceived is detected "
            "(present)", _nv_neg)

    def _nv_state_only():
        real = S._evpn_capability_value
        try:
            S._evpn_capability_value = lambda raw, ip: S._EVPN_NEGOTIATED
            o, _ = run_evpn(EVPN_SUM_NOT, EVPN_NBR_NOT)
        finally:
            S._evpn_capability_value = real
        return o.data["present"] is True
    guarded(f"K-NV {EVPN_KIND}: a reader that takes every Established peer as negotiated reads the not-negotiated "
            "captures present, so the negative leg is load-bearing (the defect of BL-P2-4.5c-261)", _nv_state_only)

    def _nv_keys():
        o, _ = run_evpn(EVPN_SUM_NEG, EVPN_NBR_NEG)
        ents = [{k: v for k, v in e.items() if k != "l2VpnEvpn"} for e in o.data["neighbors"]]
        a = SimpleNamespace(kind=o.kind, data=dict(o.data, neighbors=ents), evidence=dict(o.evidence, neighbors=ents))
        b = SimpleNamespace(kind=o.kind, data={k: v for k, v in o.data.items() if k != "present"}, evidence=o.evidence)
        c = SimpleNamespace(kind=o.kind, data=dict(o.data, present="yes"), evidence=o.evidence)
        return not evpn_keys(a) and not evpn_keys(b) and not evpn_keys(c)
    guarded(f"K-NV {EVPN_KIND}: K-KEYS detects a missing l2VpnEvpn, a dropped data key and a changed value type",
            _nv_keys)

    def _nv_failed():
        o, rt = run_evpn(EVPN_SUM_NEG, EVPN_NBR_NEG)
        return (not evpn_sum_failed(o, rt, 0, "the EVPN summary read printed nothing")
                and not evpn_nbr_failed(o, rt, f"the EVPN neighbour read for {_EP} printed nothing"))
    guarded(f"K-NV {EVPN_KIND}: both no-answer predicates fail on a good read", _nv_failed)

    # ============================================ addendum 01 rule B24 (packet 6)
    # evpn_vni_route_present, evpn_mac_route_present and evpn_mac_route_absent on a SONiC vantage (REQ-45E-73 to -75,
    # -77; COLL, handover §15.1; ruling 45E-S13-R1). The facts cite probe record 01, never the captures.
    _H1, _H2 = CONFIGURED_EVPN_ROUTE["mac"], CONFIGURED_EVPN_ROUTE["local_mac"]
    _VNI, _NOVNI = CONFIGURED_EVPN_ROUTE["vni"], CONFIGURED_EVPN_ROUTE["absent_vni"]

    def route_params(kind, mac=None, vni=None):
        vni_i = _VNI if vni is None else vni
        return {"vni_i": vni_i} if kind == "evpn_vni_route_present" else {"mac": mac or _H1, "vni_i": vni_i}

    def run_route(kind, stdout, rc=0, mac=None, vni=None, collect=None, via_collect=False):
        # From rule B22 (packet 8): the handler from the handler table; with `via_collect`, `collect`, the read-back
        # answered by capture [017].
        rt = FakeRt(stdout, rc, by_argv=RUNCFG_OK if via_collect else None)
        r = ObservationRequest(kind=kind, params=route_params(kind, mac, vni))
        fn = collect or (S.collect if via_collect else S._SONIC_COLLECT_HANDLERS[kind])
        return fn(rt, "lab", "s1", r), rt

    def frr_route(kind, stdout, rc=0, mac=None, vni=None):
        r = ObservationRequest(kind=kind, params=route_params(kind, mac, vni))
        return FRR._COLLECT_HANDLERS[kind](FakeRt(stdout, rc), "lab", "s1", r)

    def route_answered(o):
        return (o.evidence.get("probe_ok") is True and o.evidence.get("parse_error") == ""
                and o.evidence.get("rc") == 0 and o.evidence.get("cmd") == "vtysh -c 'show bgp l2vpn evpn route json'")

    def route_entry(o, mac, vni, rtype):
        return {"mac": mac, "vni": vni, "route_type": rtype, "node": "s1"} in o.data.get("evidence_entries", [])

    def route_keys(o, kind, stdout):
        """Row 77: data, evidence and entry keys and value types equal FRR's handler's on the same capture bytes, and
        route_type an int (rule B07 of the base). FRR's KEYS and TYPES are read here, never its values."""
        f = frr_route(kind, stdout)
        if sorted(o.data) != sorted(f.data) or sorted(o.evidence) != sorted(f.evidence):
            return False
        if any(type(o.data[k]) is not type(f.data[k]) for k in f.data):
            return False
        if any(type(o.evidence[k]) is not type(f.evidence[k]) for k in f.evidence):
            return False
        ents, fents = o.data["evidence_entries"], f.data["evidence_entries"]
        if not ents or not fents:
            return False
        ftypes = {k: type(v) for k, v in fents[0].items()}
        return (sorted(ftypes) == EVPN_ROUTE_ENTRY_KEYS
                and all(sorted(e) == EVPN_ROUTE_ENTRY_KEYS and all(type(e[k]) is ftypes[k] for k in e) for e in ents)
                and all(type(e["route_type"]) is int for e in ents))

    def route_follows_frr(o, kind, stdout, rc):
        """Rule B24: "A read with no answer follows FRR's handling of the same read". The observation equals FRR's
        handler's on the same return code and bytes (synthetic input, not a capture)."""
        f = frr_route(kind, stdout, rc)
        return o.kind == f.kind and o.data == f.data and o.evidence == f.evidence

    for k in EVPN_ROUTE_KINDS:
        def _b24_dispatch(k=k):
            o, rt = run_route(k, EVPN_RT_CONV, via_collect=True)
            return (S._SONIC_COLLECT_HANDLERS.get(k) is S._sonic_collect_evpn_routes
                    and o.kind == k and rt.argvs == [EVPN_RUNCFG_ARGV, EVPN_ROUTE_ARGV])
        guarded(f"K-DISPATCH {k}: Observation.kind == {k!r}; through collect, rule B22's read-back first ([017]), "
                f"then exactly one guest read, argv {EVPN_ROUTE_ARGV!r}", _b24_dispatch)
    _route_handlers = {S._SONIC_COLLECT_HANDLERS.get(k) for k in EVPN_ROUTE_KINDS}
    check("K-DISPATCH the three EVPN route kinds share one wired handler (as FRR's do)",
          len(_route_handlers) == 1 and None not in _route_handlers)

    def _b24_mac_conv():
        a, _ = run_route("evpn_mac_route_present", EVPN_RT_CONV)
        b, _ = run_route("evpn_mac_route_absent", EVPN_RT_CONV)
        return (route_answered(a) and route_answered(b) and a.data["present"] is True and b.data["present"] is True
                and a.data["evidence_entries"] == [{"mac": _H1, "vni": _VNI, "route_type": 2, "node": "s1"}]
                and b.data["evidence_entries"] == a.data["evidence_entries"])
    guarded("K-evpn_mac_route_present / _absent the converged capture [005] (probe record 01 §6.1): h1's MAC is "
            "present in its VNI, one type-2 entry (its MAC-only and MAC+IP prefixes deduplicated), so the present "
            "kind reads present and the absent kind reads present too (rows 74, 75)", _b24_mac_conv)

    def _b24_mac_withdrawn():
        out = []
        for cap in (EVPN_RT_WDRN, EVPN_RT_DOWN):
            for k in ("evpn_mac_route_present", "evpn_mac_route_absent"):
                o, _ = run_route(k, cap)
                out.append(route_answered(o) and o.data["present"] is False
                           and o.data["evidence_entries"] == [{"mac": _H2, "vni": _VNI, "route_type": 2, "node": "s1"}])
        return all(out) and len(out) == 4
    guarded("K-evpn_mac_route_present / _absent h1's MAC withdrawn [014] and the session down [026] (probe record 01 "
            "§6.2, §6.3): not present for h1; the one MAC entry is h2's, behind s1 itself (rows 74, 75)",
            _b24_mac_withdrawn)

    def _b24_vni():
        out = []
        for cap in (EVPN_RT_CONV, EVPN_RT_WDRN, EVPN_RT_DOWN):
            o, _ = run_route("evpn_vni_route_present", cap)
            n, _ = run_route("evpn_vni_route_present", cap, vni=_NOVNI)
            out.append(route_answered(o) and o.data["present"] is True and route_entry(o, "", _VNI, 3)
                       and route_answered(n) and n.data["present"] is False)
        return all(out) and len(out) == 3
    guarded("K-evpn_vni_route_present in all three captures [005], [014], [026] (probe record 01 §6.1 to §6.3): the "
            "declared VNI 10100 is present, s1's own type-3 among its entries; VNI 10200, never configured, is not "
            "(row 73)", _b24_vni)

    def _b24_route_type():
        str2 = EVPN_RT_CONV.replace('"routeType":2', '"routeType":"2"')
        o, _ = run_route("evpn_mac_route_present", str2)
        return (str2 != EVPN_RT_CONV and o.data["present"] is True
                and o.data["evidence_entries"] == [{"mac": _H1, "vni": _VNI, "route_type": 2, "node": "s1"}])
    guarded("K-evpn_mac_route_present route_type is an int: a capture whose routeType is the string \"2\" still gives "
            "route_type 2 and present (rule B07 of the base; row 77)", _b24_route_type)

    for k in EVPN_ROUTE_KINDS:
        def _b24_keys(k=k):
            return all(route_keys(run_route(k, cap)[0], k, cap) for cap in (EVPN_RT_CONV, EVPN_RT_WDRN, EVPN_RT_DOWN))
        guarded(f"K-KEYS {k}: data, evidence and entry keys and value types equal FRR's handler's on the same "
                "captures [005], [014], [026]; route_type an int (row 77)", _b24_keys)

    _route_bad = (
        ("a non-zero exit", 1, EVPN_RT_CONV),
        ("empty output", 0, ""),
        ("output that is only white space", 0, "\n  \n"),
        ("output that is not JSON", 0, "{ not json"),
        ("JSON that is not an object", 0, "[]"),
    )
    _route_expect = {
        "a non-zero exit": lambda o: o.evidence["rc"] == 1 and o.evidence["probe_ok"] is False,
        "empty output": lambda o: (o.evidence["probe_ok"] is False and o.evidence["parse_error"] == ""
                                   and o.data["evidence_entries"] == [] and o.data["present"] is False),
        "output that is only white space": lambda o: (o.evidence["probe_ok"] is False
                                                      and o.evidence["parse_error"] == ""
                                                      and o.data["evidence_entries"] == []),
        "output that is not JSON": lambda o: (o.evidence["probe_ok"] is False and bool(o.evidence["parse_error"])
                                              and o.data["evidence_entries"] == []),
        "JSON that is not an object": lambda o: (o.evidence["parse_error"] == "unexpected_evpn_json_shape"
                                                 and o.data["evidence_entries"] == []),
    }
    for _name, _rc, _out in _route_bad:
        def _b24_bad(name=_name, rc=_rc, out=_out):
            return all(route_follows_frr(o, k, out, rc) and _route_expect[name](o) and rt.argvs == [EVPN_ROUTE_ARGV]
                       for k in EVPN_ROUTE_KINDS for o, rt in [run_route(k, out, rc)])
        guarded(f"K-evpn routes, a read with {_name}: each kind's observation equals FRR's handler's on the same "
                "return code and bytes (rule B24: it follows FRR's handling of the same read)", _b24_bad)

    # K-NV: every B24 predicate above is shown able to fail.
    def _nv_b24_mac():
        o, _ = run_route("evpn_mac_route_present", EVPN_RT_CONV.replace(_H1, "00:11:22:33:48:0f"))
        return o.data["present"] is False
    guarded("K-NV evpn_mac_route_present: h1's MAC changed in the converged capture is detected (not present)",
            _nv_b24_mac)

    def _nv_b24_vni():
        o, _ = run_route("evpn_vni_route_present", EVPN_RT_CONV.replace("RT:65100:10100", "RT:65100:10200"))
        return o.data["present"] is False
    guarded("K-NV evpn_vni_route_present: the route target moved to another VNI is detected (VNI 10100 not present)",
            _nv_b24_vni)

    def _nv_b24_keys():
        o, _ = run_route("evpn_mac_route_present", EVPN_RT_CONV)
        k = "evpn_mac_route_present"
        a = SimpleNamespace(kind=o.kind, data={x: v for x, v in o.data.items() if x != "present"}, evidence=o.evidence)
        b = SimpleNamespace(kind=o.kind, data=o.data, evidence=dict(o.evidence, reason="x"))
        c = SimpleNamespace(kind=o.kind, data=dict(o.data, evidence_entries=[dict(e, route_type="2")
                                                                            for e in o.data["evidence_entries"]]),
                            evidence=o.evidence)
        return (not route_keys(a, k, EVPN_RT_CONV) and not route_keys(b, k, EVPN_RT_CONV)
                and not route_keys(c, k, EVPN_RT_CONV))
    guarded("K-NV evpn_mac_route_present: K-KEYS detects a dropped data key, an extra evidence key and a route_type "
            "that is a string", _nv_b24_keys)

    def _nv_b24_follows():
        real = S._sonic_read
        try:
            S._sonic_read = lambda rt, lab, node, argv: (0, real(rt, lab, node, argv)[1])   # drops the return code
            o, _ = run_route("evpn_mac_route_present", EVPN_RT_CONV, rc=1)
        finally:
            S._sonic_read = real
        return not route_follows_frr(o, "evpn_mac_route_present", EVPN_RT_CONV, 1)
    guarded("K-NV evpn routes: a reader that drops the return code is detected by the follows-FRR predicate",
            _nv_b24_follows)

    def _nv_b24_answered():
        o, _ = run_route("evpn_mac_route_present", "{ not json")
        return not route_answered(o)
    guarded("K-NV evpn routes: the answered predicate fails on a read with no answer", _nv_b24_answered)

    # ============================================ addendum 01 rule B25 (packet 7)
    # evpn_mac_route_text, the supplementary text leg, on a SONiC vantage (REQ-45E-78, -77; COLL, SA2-P8; rulings
    # 45E-S13-R1, 45E-S19-R1, -R2). The facts cite probe record 01, never the captures. Row 78's token-removed leg lands
    # with rule B26, which declares the token (45E-S19-R2); it is not here.
    _TXT_CAPS = (EVPN_TXT_CONV, EVPN_TXT_WDRN, EVPN_TXT_DOWN)
    _H1_REC = {"mac": _H1, "vni": _VNI, "route_type": 2, "node": "s1"}
    _H2_REC = {"mac": _H2, "vni": _VNI, "route_type": 2, "node": "s1"}

    def run_text(stdout, rc=0, params=None, via_collect=False):
        # From rule B22 (packet 8): the handler from the handler table; with `via_collect`, `collect` ([017]).
        rt = FakeRt(stdout, rc, by_argv=RUNCFG_OK if via_collect else None)
        r = ObservationRequest(kind=EVPN_TEXT_KIND, params=params if params is not None else {"vni_i": _VNI})
        fn = S.collect if via_collect else S._SONIC_COLLECT_HANDLERS[EVPN_TEXT_KIND]
        return fn(rt, "lab", "s1", r), rt

    def frr_text(stdout, rc=0, params=None):
        r = ObservationRequest(kind=EVPN_TEXT_KIND, params=params if params is not None else {"vni_i": _VNI})
        return FRR._COLLECT_HANDLERS[EVPN_TEXT_KIND](FakeRt(stdout, rc), "lab", "s1", r)

    def text_answered(o, stdout):
        return (o.data.get("parse_error") == "" and o.evidence.get("returncode") == 0
                and o.evidence.get("cmd") == "vtysh -c 'show bgp l2vpn evpn route'"
                and o.evidence.get("excerpt") == stdout[:2000])

    def text_keys(o, stdout):
        """Row 77: data, evidence and record keys and value types equal FRR's text handler's on the same capture bytes,
        and route_type an int (rule B07 of the base). FRR's KEYS and TYPES are read here, never its values."""
        f = frr_text(stdout)
        if sorted(o.data) != sorted(f.data) or sorted(o.evidence) != sorted(f.evidence):
            return False
        if any(type(o.data[k]) is not type(f.data[k]) for k in f.data):
            return False
        if any(type(o.evidence[k]) is not type(f.evidence[k]) for k in f.evidence):
            return False
        recs, frecs = o.data["records"], f.data["records"]
        if not recs or not frecs:
            return False
        ftypes = {k: type(v) for k, v in frecs[0].items()}
        return (sorted(ftypes) == EVPN_ROUTE_ENTRY_KEYS
                and all(sorted(e) == EVPN_ROUTE_ENTRY_KEYS and all(type(e[k]) is ftypes[k] for k in e) for e in recs)
                and all(type(e["route_type"]) is int for e in recs))

    def text_follows_frr(o, stdout, rc):
        """45E-S19-R1: the text read follows FRR's handling of the same read. The observation equals FRR's text
        handler's on the same return code and bytes."""
        f = frr_text(stdout, rc)
        return o.kind == f.kind and o.data == f.data and o.evidence == f.evidence

    def _b25_dispatch():
        o, rt = run_text(EVPN_TXT_CONV, via_collect=True)
        return (S._SONIC_COLLECT_HANDLERS.get(EVPN_TEXT_KIND) is S._sonic_collect_evpn_routes_text
                and o.kind == EVPN_TEXT_KIND and rt.argvs == [EVPN_RUNCFG_ARGV, EVPN_ROUTE_TEXT_ARGV])
    guarded(f"K-DISPATCH {EVPN_TEXT_KIND}: Observation.kind == {EVPN_TEXT_KIND!r}; through collect, rule B22's "
            f"read-back first ([017]), then exactly one guest read, argv {EVPN_ROUTE_TEXT_ARGV!r}; its own handler, "
            "not rule B24's", _b25_dispatch)

    def _b25_conv():
        o, _ = run_text(EVPN_TXT_CONV)
        return text_answered(o, EVPN_TXT_CONV) and o.data["records"] == [_H1_REC, _H1_REC]
    guarded(f"K-{EVPN_TEXT_KIND} the converged capture [006] (probe record 01 §6.1; SA2-P8): the parser finds h1's MAC "
            "on its two internal route lines, MAC-only and MAC+IP, written with no space after the status column; one "
            "record each, the test's VNI, route_type 2 (row 78)", _b25_conv)

    def _b25_withdrawn():
        out = []
        for cap in (EVPN_TXT_WDRN, EVPN_TXT_DOWN):
            o, _ = run_text(cap)
            out.append(text_answered(o, cap) and o.data["records"] == [_H2_REC])
        return all(out) and len(out) == 2
    guarded(f"K-{EVPN_TEXT_KIND} h1's MAC withdrawn [015] and the session down [027] (probe record 01 §6.2, §6.3): "
            "no record for h1; the one record is h2's, on its local route line, whose status column ends in a space "
            "(row 78)", _b25_withdrawn)

    def _b25_keys():
        return all(text_keys(run_text(cap)[0], cap) for cap in _TXT_CAPS)
    guarded(f"K-KEYS {EVPN_TEXT_KIND}: data, evidence and record keys and value types equal FRR's text handler's on "
            "the same captures [006], [015], [027]; route_type an int (row 77)", _b25_keys)

    def _b25_equal_frr():
        return all(text_follows_frr(run_text(cap)[0], cap, 0) for cap in _TXT_CAPS)
    guarded(f"K-{EVPN_TEXT_KIND} on each of the three captures the whole observation equals FRR's text handler's on "
            "the same bytes (probe record 01 §6.1: FRR's parser reads the guest's text as it reads FRR's)",
            _b25_equal_frr)

    def _b25_no_validity():
        o, _ = run_text(EVPN_TXT_CONV, params={"vni_i": _VNI, "validity": True})
        return (sorted(o.data) == ["parse_error", "records"] and o.data["records"] == [_H1_REC, _H1_REC]
                and capability_for(S.SONIC_PROVIDER, "evpn_mac_route_valid").state == CAP_UNSUP)
    guarded(f"K-{EVPN_TEXT_KIND} reads no validity: asked for it, the handler still returns only records and "
            "parse_error (no valid_macs), and evpn_mac_route_valid stays undeclared on SONiC (rule B25)",
            _b25_no_validity)

    _text_bad = (
        ("a non-zero exit", 1, EVPN_TXT_CONV),
        ("empty output", 0, ""),
        ("output that is only white space", 0, "\n  \n"),
        ("output with no route line", 0, "BGP table version is 1, local router ID is 192.0.2.132\n\n"
                                         "Displayed 0 prefixes (0 paths)\n"),
    )
    _text_expect = {
        "a non-zero exit": lambda o: o.evidence["returncode"] == 1 and o.data["records"] == [_H1_REC, _H1_REC],
        "empty output": lambda o: (o.evidence["returncode"] == 0 and o.data["records"] == []
                                   and o.data["parse_error"] == ""),
        "output that is only white space": lambda o: o.data["records"] == [] and o.data["parse_error"] == "",
        "output with no route line": lambda o: o.data["records"] == [] and o.data["parse_error"] == "",
    }
    for _name, _rc, _out in _text_bad:
        def _b25_bad(name=_name, rc=_rc, out=_out):
            o, rt = run_text(out, rc)
            return text_follows_frr(o, out, rc) and _text_expect[name](o) and rt.argvs == [EVPN_ROUTE_TEXT_ARGV]
        guarded(f"K-{EVPN_TEXT_KIND} a read with {_name}: the observation equals FRR's text handler's on the same "
                "return code and bytes (45E-S19-R1: the return code travels in evidence.returncode for the engine's "
                "misuse check; no route line gives no records and no parse_error)", _b25_bad)

    def _b25_parse_raises():
        real = S._RE_SONIC_EVPN_MAC_ROUTE_LINE
        try:
            S._RE_SONIC_EVPN_MAC_ROUTE_LINE = SimpleNamespace(match=lambda _l: (_ for _ in ()).throw(ValueError("x")))
            o, _ = run_text(EVPN_TXT_CONV)
        finally:
            S._RE_SONIC_EVPN_MAC_ROUTE_LINE = real
        return o.data["parse_error"] == "text_parse=x" and o.data["records"] == []
    guarded(f"K-{EVPN_TEXT_KIND} a parse that raises gives parse_error text_parse=<e> and no records, as FRR's text "
            "handler does (45E-S19-R1)", _b25_parse_raises)

    # K-NV: every B25 predicate above is shown able to fail.
    def _nv_b25_mac():
        o, _ = run_text(EVPN_TXT_CONV.replace(_H1, "00:11:22:33:48:0f"))
        return _H1_REC not in o.data["records"] and len(o.data["records"]) == 2
    guarded(f"K-NV {EVPN_TEXT_KIND}: h1's MAC changed in the converged capture is detected (no record for h1)",
            _nv_b25_mac)

    def _nv_b25_form():
        real = S._RE_SONIC_EVPN_MAC_ROUTE_LINE
        try:
            # A reader that wants a space between the status column and the prefix, as an FRR 10.7.1 local route
            # prints it: on the guest's internal route lines it finds nothing.
            S._RE_SONIC_EVPN_MAC_ROUTE_LINE = re.compile(r"^ \S+ \[2\]:\[0\]:\[48\]:\[([0-9a-f:]{17})\]")
            o, _ = run_text(EVPN_TXT_CONV)
        finally:
            S._RE_SONIC_EVPN_MAC_ROUTE_LINE = real
        return o.data["records"] != [_H1_REC, _H1_REC]
    guarded(f"K-NV {EVPN_TEXT_KIND}: a reader that wants a space after the status column misses h1 in [006], so the "
            "converged leg's predicate fails (the guest's form is load-bearing)", _nv_b25_form)

    def _nv_b25_keys():
        o, _ = run_text(EVPN_TXT_CONV)
        a = SimpleNamespace(kind=o.kind, data={x: v for x, v in o.data.items() if x != "parse_error"},
                            evidence=o.evidence)
        b = SimpleNamespace(kind=o.kind, data=o.data, evidence=dict(o.evidence, probe_ok=True))
        c = SimpleNamespace(kind=o.kind, data=dict(o.data, records=[dict(e, route_type="2") for e in o.data["records"]]),
                            evidence=o.evidence)
        return (not text_keys(a, EVPN_TXT_CONV) and not text_keys(b, EVPN_TXT_CONV)
                and not text_keys(c, EVPN_TXT_CONV))
    guarded(f"K-NV {EVPN_TEXT_KIND}: K-KEYS detects a dropped data key, an extra evidence key and a route_type that "
            "is a string", _nv_b25_keys)

    def _nv_b25_follows():
        real = S._sonic_read
        try:
            S._sonic_read = lambda rt, lab, node, argv: (0, real(rt, lab, node, argv)[1])   # drops the return code
            o, _ = run_text(EVPN_TXT_CONV, rc=1)
        finally:
            S._sonic_read = real
        return not text_follows_frr(o, EVPN_TXT_CONV, 1)
    guarded(f"K-NV {EVPN_TEXT_KIND}: a reader that drops the return code is detected by the follows-FRR predicate",
            _nv_b25_follows)

    def _nv_b25_answered():
        o, _ = run_text(EVPN_TXT_CONV, rc=1)
        return not text_answered(o, EVPN_TXT_CONV)
    guarded(f"K-NV {EVPN_TEXT_KIND}: the answered predicate fails on a non-zero exit", _nv_b25_answered)

    def _nv_b25_validity():
        o, _ = run_text(EVPN_TXT_CONV, params={"vni_i": _VNI, "validity": True})
        f = frr_text(EVPN_TXT_CONV, params={"vni_i": _VNI, "validity": True})
        return sorted(f.data) != sorted(o.data) and "valid_macs" in f.data
    guarded(f"K-NV {EVPN_TEXT_KIND}: the no-validity leg can fail: FRR's text handler, asked for validity, returns "
            "valid_macs", _nv_b25_validity)

    # ============================================ addendum 01 rules B22 and B26 (packet 8)
    # Rule B22's read-back in `collect` (REQ-45E-79, -81, -104; COLL, handover §15.2 rows 79, 81 and 104; rulings
    # 45E-S13-R2, -R3; S2-4, D-5). Through `collect`, on captures [017] and [037] (header).
    import hashlib
    _B22_ARGVS = []   # every argv the K-B22 legs issue (row 81)

    check("K-B22 the two running-configuration captures are the bytes probe record 01 prints: [017] "
          "d39d9d83...d734d4 (264 lines; the block in `router bgp 65100`) and [037] a8d2a040...9c5 (259 lines; no "
          "`address-family l2vpn evpn` line)",
          hashlib.sha256(EVPN_RUNCFG_BLOCK.encode("utf-8")).hexdigest()
          == "d39d9d839dbfa39360d1dd91843db6d7cd331b0a3faa72c0f475491a17d734d4"
          and hashlib.sha256(EVPN_RUNCFG_NO_BLOCK.encode("utf-8")).hexdigest()
          == "a8d2a040a1c0cab915c0e494866e857518fc35a78ab09591de36a45c449069c5"
          and " address-family l2vpn evpn\n  neighbor 198.51.100.60 activate\n  advertise-all-vni\n" in EVPN_RUNCFG_BLOCK
          and "address-family l2vpn evpn" not in EVPN_RUNCFG_NO_BLOCK)

    def b22_params(kind):
        if kind == EVPN_KIND:
            return evpn_params()
        if kind == EVPN_TEXT_KIND:
            return {"vni_i": _VNI}
        return route_params(kind)

    def b22_run(kind, running, rc=0, params=None, extra=None):
        answers = {tuple(EVPN_RUNCFG_ARGV): (rc, running)}
        answers.update(extra or {})
        rt = ArgvRt(answers)
        o = S.collect(rt, "lab", "s1", ObservationRequest(kind=kind, params=params if params is not None else b22_params(kind)))
        _B22_ARGVS.extend(rt.argvs)
        return o, rt

    def b22_marker_ok(m):
        """REQ-45E-104: named as a marker, no route and no session; mac and vni None, so it matches nothing declared."""
        return (isinstance(m, dict) and sorted(m) == ["mac", "read_back_marker", "vni"] and m["mac"] is None
                and m["vni"] is None and isinstance(m["read_back_marker"], str) and bool(m["read_back_marker"])
                and m["read_back_marker"] not in (CONFIGURED_EVPN["peer"], CONFIGURED_EVPN["peer_ip"], _H1, str(_VNI)))

    def b22_shape(o, kind, reason, rc):
        """Rule B22's not-found observation (and a no-answer one, in the same shape): the handler's keys; probe_ok
        False, `reason` as parse_error, `rc`, the read-back's command; one marker in the list the engine reads for
        the four kinds; for the text leg, the reason in data.parse_error, no record and no marker (D-5)."""
        if kind == EVPN_TEXT_KIND:
            f = frr_text(EVPN_TXT_CONV)
            return (o.kind == kind and o.data == {"records": [], "parse_error": reason}
                    and dict(o.evidence) == {"cmd": EVPN_RUNCFG_CMD, "excerpt": "", "returncode": rc}
                    and "read_back_marker" not in repr(o)
                    and sorted(o.data) == sorted(f.data) and sorted(o.evidence) == sorted(f.evidence))
        ev = o.evidence
        if not (o.kind == kind and ev.get("probe_ok") is False and ev.get("parse_error") == reason
                and ev.get("rc") == rc and ev.get("cmd") == EVPN_RUNCFG_CMD and o.data.get("present") is False):
            return False
        if kind == EVPN_KIND:
            marks = list(ev.get("neighbors") or [])
            return (o.data.get("neighbors") == [] and o.data.get("peer") == CONFIGURED_EVPN["peer"]
                    and len(marks) == 1 and b22_marker_ok(marks[0]) and evpn_keyset(o))
        f = frr_route(kind, EVPN_RT_CONV)
        marks = list(o.data.get("evidence_entries") or [])
        return (len(marks) == 1 and b22_marker_ok(marks[0]) and o.data.get("vni_i") == _VNI
                and sorted(o.data) == sorted(f.data) and sorted(o.evidence) == sorted(f.evidence))

    _B22_KINDS = (EVPN_KIND,) + EVPN_ROUTE_KINDS + (EVPN_TEXT_KIND,)
    for k in _B22_KINDS:
        def _b22_not_found(k=k):
            o, rt = b22_run(k, EVPN_RUNCFG_NO_BLOCK)
            return b22_shape(o, k, U8, 0) and rt.argvs == [EVPN_RUNCFG_ARGV]
        guarded(f"K-B22 {k}: [037] (no block) -> the not-found observation: U8, rc 0, the read-back's command, "
                + ("no record and no marker, U8 in data.parse_error (D-5; S2-4)" if k == EVPN_TEXT_KIND else
                   "one marker in " + ("evidence.neighbors" if k == EVPN_KIND else "data.evidence_entries")
                   + " (REQ-45E-104)") + "; the handler's keys; only the read-back read (rows 79, 104)", _b22_not_found)

        def _b22_no_answer(k=k):
            ok = True
            for rc, out, reason, want_rc in (
                    (1, EVPN_RUNCFG_BLOCK, "`vtysh` exited 1 reading the running configuration", None),
                    (0, "", "the running configuration read printed nothing", 0),
                    (0, " \n\t\n", "the running configuration read printed nothing", 0)):
                o, rt = b22_run(k, out, rc=rc)
                ok = ok and b22_shape(o, k, reason, want_rc) and rt.argvs == [EVPN_RUNCFG_ARGV]
            return ok
        guarded(f"K-B22 {k}: a read-back with no answer (a non-zero exit, even with the block printed; nothing "
                "printed; white space only) has the not-found shape with the read's own reason, rc None for the "
                "non-zero exit and 0 otherwise (45E-S13-R2, -R3; rows 86, 104)", _b22_no_answer)

    def _b22_found_all():
        ok = True
        for k in _B22_KINDS:
            extra = ({tuple(EVPN_SUMMARY_ARGV): (0, EVPN_SUM_NEG), tuple(nbr_argv(CONFIGURED_EVPN["peer_ip"])): (0, EVPN_NBR_NEG)}
                     if k == EVPN_KIND else {tuple(EVPN_ROUTE_TEXT_ARGV if k == EVPN_TEXT_KIND else EVPN_ROUTE_ARGV):
                                             (0, EVPN_TXT_CONV if k == EVPN_TEXT_KIND else EVPN_RT_CONV)})
            o, rt = b22_run(k, EVPN_RUNCFG_BLOCK, extra=extra)
            want = S._SONIC_COLLECT_HANDLERS[k](ArgvRt({kk: v for kk, v in extra.items()}), "lab", "s1",
                                                ObservationRequest(kind=k, params=b22_params(k)))
            ok = ok and rt.argvs[0] == EVPN_RUNCFG_ARGV and len(rt.argvs) > 1 and o == want \
                and "read_back_marker" not in repr(o)
        return ok
    guarded("K-B22 [017] (the block present): each of the five passes the request to its handler, whose observation "
            "is returned unchanged, with no marker (row 79's positive)", _b22_found_all)

    def _b22_mutations():
        lost_adv = EVPN_RUNCFG_BLOCK.replace("  advertise-all-vni\n", "", 1)
        lost_act = EVPN_RUNCFG_BLOCK.replace(" address-family l2vpn evpn\n  neighbor 198.51.100.60 activate\n",
                                             " address-family l2vpn evpn\n", 1)
        in_vrf = EVPN_RUNCFG_BLOCK.replace("router bgp 65100\n", "router bgp 65100 vrf Vrf1\n", 1)
        ok = all(x != EVPN_RUNCFG_BLOCK for x in (lost_adv, lost_act, in_vrf))
        for k in _B22_KINDS:
            for running in (lost_adv, lost_act, in_vrf):
                o, _ = b22_run(k, running)
                ok = ok and b22_shape(o, k, U8, 0)
        return ok
    guarded("K-B22 found needs `advertise-all-vni` and at least one `neighbor <ip> activate` inside the "
            "`address-family l2vpn evpn` block of a top-level `router bgp <asn>`: [017] without either line, or with "
            "its `router bgp` in a vrf, is not found for each of the five (row 79; D23)", _b22_mutations)

    def _b22_peer_line():
        other = evpn_params(peer_ips=[CONFIGURED_EVPN["other_ip"]])
        o, rt = b22_run(EVPN_KIND, EVPN_RUNCFG_BLOCK, params=other)
        missing = b22_shape(o, EVPN_KIND, U8, 0) and rt.argvs == [EVPN_RUNCFG_ARGV]
        o2, rt2 = b22_run(EVPN_KIND, EVPN_RUNCFG_BLOCK, params=evpn_params(peer_ips=[]),
                          extra={tuple(EVPN_SUMMARY_ARGV): (0, EVPN_SUM_NEG)})
        no_ips = rt2.argvs[:2] == [EVPN_RUNCFG_ARGV, EVPN_SUMMARY_ARGV]
        return missing and no_ips
    guarded("K-B22 the requested peer's line: a session check whose peer address has no `neighbor <ip> activate` in "
            "the block is not found; with no peer address the block alone is found (row 79; Chat-3-tier, rider §4)",
            _b22_peer_line)

    check("K-B22 no `configure terminal` argv is issued from collect in any K-B22 leg (row 81)",
          bool(_B22_ARGVS) and not any("configure terminal" in a for argv in _B22_ARGVS for a in argv))

    # K-NV for rule B22
    def _nv_b22_found():
        real = S._evpn_block_found
        try:
            S._evpn_block_found = lambda running, peer_ips: True
            o, _ = b22_run(EVPN_ROUTE_KINDS[0], EVPN_RUNCFG_NO_BLOCK, extra={tuple(EVPN_ROUTE_ARGV): (0, EVPN_RT_CONV)})
        finally:
            S._evpn_block_found = real
        return not b22_shape(o, EVPN_ROUTE_KINDS[0], U8, 0)
    guarded("K-NV B22: a read-back that finds every running configuration is detected: [037] reaches the handler "
            "and the not-found predicate fails", _nv_b22_found)

    def _nv_b22_marker():
        real = S._evpn_read_back_marker
        bad = 0
        for fake in (lambda: {"read_back_marker": "x", "mac": None},
                     lambda: {"read_back_marker": "x", "mac": None, "vni": _VNI},
                     lambda: {"mac": None, "vni": None}):
            try:
                S._evpn_read_back_marker = fake
                o, _ = b22_run(EVPN_KIND, EVPN_RUNCFG_NO_BLOCK)
                o2, _ = b22_run(EVPN_ROUTE_KINDS[0], EVPN_RUNCFG_NO_BLOCK)
            finally:
                S._evpn_read_back_marker = real
            bad += (not b22_shape(o, EVPN_KIND, U8, 0)) and (not b22_shape(o2, EVPN_ROUTE_KINDS[0], U8, 0))
        return bad == 3
    guarded("K-NV B22: a marker without vni, one whose vni equals the declared VNI, and one without "
            "read_back_marker are each detected, for the session kind and a route kind", _nv_b22_marker)

    def _nv_b22_text_marker():
        from cassian_nos_types import Observation
        o, _ = b22_run(EVPN_TEXT_KIND, EVPN_RUNCFG_NO_BLOCK)
        marked = Observation(kind=o.kind, data=dict(o.data, records=[S._evpn_read_back_marker()]), evidence=o.evidence)
        reason = Observation(kind=o.kind, data=dict(o.data, parse_error=U8[:-1]), evidence=o.evidence)
        return not b22_shape(marked, EVPN_TEXT_KIND, U8, 0) and not b22_shape(reason, EVPN_TEXT_KIND, U8, 0)
    guarded("K-NV B22: a text-leg observation carrying the marker, or a reason one character short of U8, is "
            "detected (D-5; row 80)", _nv_b22_text_marker)

except BaseException as _exc:  # a section aborted: record it, never exit silently
    check(f"proof aborted in a section [raised {type(_exc).__name__}: {_exc}]", False)

ok = True
for name, passed in checks:
    print("[%s] %s" % ("PASS" if passed else "FAIL", name))
    ok = ok and passed
print("=" * 60)
print("cases:", len(checks))
print("RESULT:", "PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
