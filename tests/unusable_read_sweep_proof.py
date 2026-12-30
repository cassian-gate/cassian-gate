#!/usr/bin/env python3
"""HS-8 -- unusable-read sweep proof (Stage-1 gap item (d)(2), WI-15 script 2; PO-32, REQ-S1D2-42, C-32).

Founder rulings: S1D2-S9-R1 to -R6 (rulings note 17); S1D2-S10-R6 (rulings note 21); S1D2-S18-R1 to -R5
(rulings note 31); the shared unusable-read rule of S1D2-S1-R18 (rulings note 4).

REQ-S1D2-42 (S1D2-S18-R2: the text of rulings note 17 section 4 reading 4, where `-R1` is S1D2-S9-R1): "on every
check and node type the catalogue marks implemented, on the test path and in scenario `wait_for`, a read that
produced no answer (`-R1`) fails whatever `expect` says and carries evidence `read_unusable`; an answer in the
reader's format keeps its verdict. Failure: any such cell passes, or an answering read changes verdict."

Legs
  F  FORMAT   the in-file FORMAT table declares the reader's format of exactly the cells the catalogue marks
              implemented: a cell missing from it, or an entry for a cell that is not implemented, fails the proof.
  S  SWEEP    every implemented (check, node type) cell on the test path, under both expects, in each failure mode
              its declared format admits: the read raised; it exited 255 with a stderr line; and, for a JSON reader
              only, output that is not JSON and empty output (S1D2-S9-R4; S1D2-S10-R6 (i), (iii)). A cell that
              PASSES is a silent false pass and fails the proof. A raise or a non-zero exit is loud: counted, not
              judged (S1D2-S9-R4). A cell the harness cannot drive fails the proof.
  W  WAIT     every type wait_for_predicate dispatches (read from its source), on every node type where that check
              is implemented, the same modes, under both expects: a step that PASSES fails the proof.
  U  UNUSABLE every test-path cell recorded `fail` carries evidence `read_unusable`.
  A  ANSWER   every answer the in-file ANSWERS table gives a json or text cell (output in that reader's own format,
              which the reader classifies as answered), on the test path and in wait_for, under both expects: the
              outcome on the live code equals the outcome with `_read_unusable` disabled, no record carries
              `read_unusable`, and every cell reaches a verdict on at least one of its answers (S1D2-S18-R3).
  A2 SHAPE    S1D2-S18-R5: on every implemented interface_state cell, valid JSON outside that reader's own format
              (`{}`, `[]`, a list of two interfaces, an operstate outside the seven kernel values) is no answer: it
              fails under both expects and carries `read_unusable`; with `_read_unusable` disabled, `expect: fail`
              passes on it (the leg's control).
  R  RENDER   every unanswered test-path cell whose record is a collection failure, rendered through the real
              cassian_tests._format_test_summary: its `<type> collection failed on '<node>': <reason>` line, and,
              for an invariant record, no observed_state and the absence block (E4; S1D2-S18-R4).
  B  READ-BACK §4.5-e addendum 01, rule B22 (rows 79, 80, 86 and 104; S2-4; D-5): through the engine's own
              evaluation, the session kind and the three JSON route kinds on sonic-vm, under both expects, with the
              guest's running configuration answered (a) without the EVPN block: a collection-failure record whose
              `error` is `<kind> collection failed on 'n1': ` and U8 (row 80), `read_unusable` in its evidence, no
              exit 2, the handler's read never issued, and the observation's one read-back marker in the list the
              engine reads (`read_back_marker`, `mac` None, `vni` None), with no marker in the record (row 104);
              (b) with the block: the handler's read follows (row 79's positive); (c) with no answer (a non-zero
              exit; nothing printed): a collection failure with that read's own reason (row 86, R3). The marker
              removed from the not-found observation, for the session kind and `evpn_vni_route_present`: the
              evaluation ends with the misuse exit, 2 -- this leg is RED if that exit does not occur (row 104's
              negative, R.4). The fifth handler, the text leg, at provider level: its running-configuration read
              without the block, or with no answer, gives no record and the read's reason in `data.parse_error`, with
              no marker (D-5); core never reads the text leg's usability flag, so it has no cell through the engine
              (S2-4). SONiC's neighbour read (row 86): with the running configuration and the summary answered,
              the neighbour read with a non-zero exit, output that is not JSON and nothing printed is a collection
              failure whose reason names the read and the peer (45E-S14-R2, -R3). FRR's neighbour read (row 86; rule
              B27, REQ-45E-82): on an frr vantage, with the summary answered, the same three modes are a collection
              failure with the same reasons, under both expects; answered with the family negotiated, it is not
              (the cell's control).
  V6 IPV6     §4.5-g WI-16 (rows BL-P2-4.5c-248, -251's IPv6 half and -252): the six check types whose reads are
              IPv4 BGP reads, on frr and on sonic-vm, under both expects, over replies that differ, with an IPv6
              prefix: a collection failure whose error and `read_unusable` name IPv6 as unsupported on that node
              type, no read sent, no exit 2, the record's prefix the declared one, no observed_state, the absence
              block rendered. The control is the same cell with an IPv4 prefix: a read is sent and nothing names
              IPv6. Then the whole command: `cmd_test` in process on a mock lab, every such test declared, ends
              with exit 1 and writes a results.json that holds each of them as failed. The other three types that take
              a prefix, each with an IPv6 one: `route_present` and `route_absent` refuse it by name on both node types
              and `route_prefix` on sonic-vm, no read sent; on frr, `route_prefix` reads IPv6 itself, and that read
              is sent. And in a scenario: validation refuses an IPv6 prefix in each of the three wait types that
              take one, on both node types, under both expects, and admits the same wait with an IPv4 prefix.
  X2 EXIT 2   §4.5-g WI-16 (rows BL-P2-4.5c-251's IPv4 half and BL-P2-S1D2-53; the limitations page's sentence):
              what stays a stop at exit 2 on a sonic-vm node, with an IPv4 prefix. `bgp_med_equals` and
              `bgp_localpref_equals` on a missing route and on a route without the value: each stops the evaluation,
              and the whole command ends with exit 2 and writes no results.json. The control is an answer that holds
              the value: a verdict. If one of these becomes a failed record, the page's sentence changes with it.
              `route_advertised_to` and `route_not_advertised_to` left this leg for leg ADV (REQ-PMR-11).
  X3 EVERY READ §4.5-g WI-17 (T-36; the limitations page's "Other stops of that kind"; rows BL-P2-4.5c-251,
              BL-P2-S1D2-45 and -53): every check that reads routing state on a sonic-vm node, each read it makes
              failed in turn with the reads before it answered: the command fails; it prints nothing; it prints
              something that is not JSON. Each is driven with what it looks for there and with it not there, because
              the two MAC checks send their text read only when the JSON reply lacks the route. The cells that stop
              the run are exactly X3_STOPS, and every other cell is a failed record under both expects, but for
              X3_NO_ROUTE: that text read's empty output, or output with no route in it, is its answer "no route".
              Then the whole command on each stop, on each of leg X2's, and on a peer that shares no link with the
              node and has no router_id: exit 2, no results.json, and not one character printed. Legs S and X2 fail the first read only,
              so they do not meet the EVPN checks' later reads. A stop that becomes a record, or a new one, turns
              this leg red, and the page's sentence changes with it.
  K  KNOWN    §4.5-g WI-17 (T-37 and T-39). These cells held KNOWN DEFECTS, as the documents stated them. ADDRESS, WAIT,
              LIST and MASK are repaired, and hold the repair.
              ADDRESS  (C4-F13; row BL-P2-4.5c-353; Phase 2 pre-main repairs, REQ-PMR-13, PO-7) on frr and on sonic-vm,
                       the EVPN session up between loopbacks: no link between the two nodes, a link, a link with an idle
                       session on it. The topology gives the peer its router_id, and `evpn_bgp_session_up` sees the
                       session there, as a test and in wait_for: with expect: fail it fails. The controls: the session on
                       the link; and no router_id in the topology, where a must-not fails all the same, at an address that
                       the topology gives no node. Every network is in tests/evpn_eval_match_proof.py, leg EM-PEER.
              WAIT     (row BL-P2-4.5c-320) a sonic-vm guest whose routing table answers and whose bgpd does not yet:
                       the provider's wait for the table returns, and its wait for bgpd, which `up` makes next where
                       BGP is declared, polls on until bgpd answers, so that a wait_for of type bgp_session_up passes
                       at its first read (Phase 2 pre-main repairs, REQ-PMR-8; that `up` makes the two waits in this
                       order is tests/sonic_provision_supply_proof.py's). With bgpd silent again, that wait_for ends at
                       its first read; one of type route_advertised_to polls on and passes once bgpd answers
                       (REQ-PMR-33); the convergence wait that the engine's wait_for_bgp step calls polls on, and
                       returns once bgpd answers.
              LIST     (row BL-P2-S1D2-58; Phase 2 pre-main repairs, REQ-PMR-10) on frr and on sonic-vm, a wait_for
                       on route_advertised_to whose every reply is JSON without a list of advertised routes fails,
                       with expect: fail too.
              MASK     (row BL-P2-4.5c-249; Phase 2 pre-main repairs, REQ-PMR-1, PO-1) on frr and on sonic-vm, with
                       192.0.2.0/24 in the reply: a must-not on 192.0.2.0, which the check's own read would pass, is
                       refused by the whole command, exit 2, the missing mask named, no read sent and no
                       results.json; with the mask it fails, as it should.
  POLL       Phase 2 pre-main repairs WI-4 (REQ-PMR-33; PO-15; row BL-P2-4.5c-320): a wait_for on route_advertised_to, on
              frr and on sonic-vm, through the providers' own readers and the real retry on a clock of this file's. A
              read gives no answer in six ways: the command exits 1; it exits 1 with the route in its output; it
              prints nothing; it prints something that is not JSON; its JSON has no list of advertised routes; its
              list holds a key that is no prefix. No answer twice and then the route: judged at the
              third read. No answer twice and then an empty list: judged at the end of the window. No answer to the
              end, after an answer too: fails under both expects, with today's text. Each read comes at the step's
              interval. The control: every other wait type that has a reader ends at its first read with no answer.
  ADV        Phase 2 pre-main repairs WI-3 (REQ-PMR-10 to -12; PO-4; row BL-P2-S1D2-58): what a read of advertised
              routes is, on frr and on sonic-vm. Its replies: ADV_REPLIES, three of them as a device gave them. READER:
              the two readers give the same data and the same evidence for the same reply, `list_state`, `probe_ok`
              and the reason as the handover's §7.3 has them. TEST: the whole command, both types under both expects
              on both node types, on every reply that is no answer: exit 1, each a failed record whose error and
              `read_unusable` name the neighbour asked and the reason, with no observed_state and the absence block.
              STEP: the same in a scenario, as a test that a step runs and as a wait. ANSWER: a list, an empty one
              too, keeps its verdict, and no record holds `list_state` or `probe_ok`. OBEYS: a stand-in reader's word
              decides, against the reply, both ways: core does not look into the reply. TWICE: the records made twice
              are the same, timing apart. UNDECLARED: on an nft-fw node, whose provider does not declare the two types,
              no read is sent and the evaluation stops at exit 2, as it did (row BL-P2-4.5c-44; PB-10).
  ADDR       Phase 2 pre-main repairs WI-6 and WI-7 (REQ-PMR-35 to -39; B17 to B24; PO-17; rulings 10, 17 to 20, 27, 32, 33;
              PMR-S4-R2): the two advertised-routes checks read every address the topology gives the peer that a session with
              the node can use, its address on each link and its router_id; and a must-not, if the route is at none of them,
              reads the node's session list, then each session at another address of the peer, then, if the route is not
              there either, each at an address the topology gives no node, or under an interface name. ADDR_CASES: 17
              networks, those of ruling 10 among them; ADDR_FAR_CASES: 42 with other sessions, or with a session list that
              is none; each asked from the frr node and from the sonic-vm node, by both types, under both expects. TEST: the
              whole command; the verdict, the error, and the whole evidence and observed_state, compared with §7.1's form:
              which read decides, the order of `reads`, `sessions`, `read_unusable` only where the check has no answer, the
              address of no node in the error and in the payload. STEP and WAIT: the same as a scenario step and as a
              wait_for. READS: those reads, in that order, and no other; a must-pass reads no session list. TWICE: the
              records made twice are the same, timing apart. LIST: both readers give the same session list, by one text.
              CONFIG: an address that only a config_db.json names. NOWHERE: a peer with no addressed link and no router_id
              keeps today's stop. GENERATOR: one session with a peer, on the link the file lists first.
  M  MUTANTS  the S and W sweep again, each in a subprocess, with one decision disabled in memory:
              `_read_unusable` returns None; the providers' `_output_is_not_json` returns False; the probe
              helpers `_probe_unusable` and `_probe_exit_unexplained` return None; and FRR's route_prefix reader
              (`ip -4 route show`, a text reader no shared decision covers) declares every completed read answered,
              by an anchored one-line edit of its source. Each mutant must make named cells pass silently and its
              sweep fail; the unmutated sweep above is the control (S1D2-S18-R3, C-32).

Coverage limits (PBE-P2-8), stated so a PASS is not read as more than it is:
  1. A mock runtime and one two-node topology stub (n1 of the type under test, n2 an frr peer). No device, no
     lab; what a real device prints when a read gives no answer is not exercised here.
  2. FORMAT is a hand declaration, bound to the catalogue's implemented cells by leg F but not derived from the
     readers' code: a reader whose declared format is wrong is swept in the wrong modes.
  3. The text reader (FRR route_prefix, `ip -4 route show`) is swept for a raise and exit 255 only: for it, empty
     output is the route's absence, an answer (S1D2-S10-R6 (i)), and any text is in its format.
  4. ping, tcp and exec are swept for a raise and exit 255 only; their unusable-read texts are WI-13's and
     WI-14's, rendered by HS-7 (tests/probe_unusable_verdict_proof.py), not by leg R.
  5. Loud cells are counted, not judged: a raise escaping the check function or an exit 2 (rows BL-P2-S1D2-45 and
     -53). A wait_for with expect: pass that never succeeds no longer raises TypeError: row BL-P2-4.5c-243 is
     fixed in the 4.5-e base (REQ-45E-12, rule B06), and such a wait is a failed outcome.
  6. Each mutant shows that the sweep fails when that one decision is disabled. A future site that bypasses every
     shared decision is caught by the sweep itself on the live code, not by a mutant.
  7. Leg A's answers are the ANSWERS table's, one to three per cell, hand-written in each reader's format; other
     in-format answers (a "no BGP instance" body, a table with many rows) are not swept. A wait_for with
     expect: pass on an answer that never satisfies it is a failed outcome, no longer a TypeError (row
     BL-P2-4.5c-243, fixed by REQ-45E-12): compared, not judged.
  8. The failure modes are injected at the runtime's exec seam. A read that does not go through rt.exec is not
     reached by any mode, and is visible here only as a cell that does not fail.
  10. §4.5-e addendum 01 (rule B22): a SONiC EVPN cell's first read is the running-configuration read, a text read;
     legs S and W fail every read, so they meet that read only. The handler's own reads are met through leg B (the
     neighbour read) and leg A, where the running configuration (and, for the session kind, the summary) is
     answered from FIXED. The running configuration is hand-written in the guest's form (probe record 01 §7); the
     committed captures are COLL's. Row 86's FRR neighbour read landed with FRR's EVPN session fix (rule B27,
     REQ-45E-82 to -85), not with rule B22; it too is met in leg B only, with the summary answered.
  11. Leg V6 names its six types by hand (V6_TYPES); it checks them against the catalogue, as every implemented
     check that takes a `prefix` less the three that decide in their own reads (V6_ELSEWHERE), so a new check
     that takes a prefix fails the leg until it is placed. Its replies are stand-ins: with no read sent, the
     verdict does not depend on them.
  9. JSON in the wrong shape is not a sweep mode. Whether it is an answer is the reader's own declaration
     (probe_ok, S1D2-S18-R5); this proof meets it in leg A2 for interface_state, in leg ADV for the advertised
     routes, and where ANSWERS avoids `{}` because a reader's format rules it out.

  12. Leg X3 fails one read for good and answers the others from this file's tables. Which states of a real guest
     fail a later read and not the first is not shown. JSON of the wrong shape is not a mode (limit 9).
  13. Leg K's WAIT is on a stand-in. That a real guest's bgpd can answer after its routing table was seen in the gate (run
     50006826167, attempt 2, 2026-12-17) and in the lab, and that `up` now waits for it, on ai-netsim (Phase 2 pre-main
     repairs, lab probe record 01 §4.1, and the commit of WI-5). That the engine's step calls the provider's wait is
     tests/sonic_wait_for_bgp_proof.py's.
  14. Leg ADV's replies marked "device" were measured on FRR 10.7.1, FRR 8.4 and SONiC, at exit status 0 (Phase 2 pre-main
     repairs, lab probe record 01, §3 and §5). The others are made here: no device was seen to give them. Another
     release may word a warning otherwise: no reader looks for the words, they are only kept.
  15. Leg ADDR's networks are stand-ins that answer by address. The four of ruling 10 were run on two real FRR routers,
     10.7.1 and 8.4, before the repair and with it (WI-6's commit), and so were eight with the node's other sessions: at an
     address of no node, under an interface name, for EVPN only, with another declared node, and at another address of the
     peer (WI-7's commit); none was on a sonic-vm guest. The session lists here are made here: they hold the keys that the
     readers use, and no more. No device was seen to give no list, or to fail, on the read toward an Established session.
     An address that the topology gives the peer and another node too counts as the other node's (PMR-S4-R2): `validate`
     admits such a topology, and a route that goes to the peer there passes a must-not.

usage: python tests/unusable_read_sweep_proof.py           (the proof; PYTHONPATH=src, from the repo root)
       python tests/unusable_read_sweep_proof.py --cells   (prints the implemented cells, for FORMAT)
       python tests/unusable_read_sweep_proof.py --mutant <name>   (leg M's child; a name in MUTANTS)
"""
import ast
import collections
import contextlib
import inspect
import io
import ipaddress
import json
import os
import re
import subprocess
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
sys.path.insert(0, str(SRC))

import cassian_catalogue as C  # noqa: E402
import cassian_engine as E  # noqa: E402
import cassian_model as M  # noqa: E402
import cassian_nos_frr as NOS_FRR  # noqa: E402
import cassian_nos_sonic as NOS_SONIC  # noqa: E402
import cassian_tests as T  # noqa: E402

# The reader's format of every (check, node type) cell the catalogue marks implemented (leg F binds it).
#   json  -- a JSON reader: swept for raise, exit 255, output that is not JSON and empty output
#   text  -- a text reader: swept for raise and exit 255 (coverage limit 3)
#   probe -- the ping/tcp dataplane probe: raise and exit 255 (coverage limit 4)
#   exec  -- a user-declared command: raise and exit 255 (coverage limit 4)
FORMAT = {
    ("bgp_as_path", "frr"): "json", ("bgp_as_path", "sonic-vm"): "json",
    ("bgp_community", "frr"): "json", ("bgp_community", "sonic-vm"): "json",
    ("bgp_localpref_equals", "frr"): "json", ("bgp_localpref_equals", "sonic-vm"): "json",
    ("bgp_med_equals", "frr"): "json", ("bgp_med_equals", "sonic-vm"): "json",
    ("bgp_neighbor", "frr"): "json", ("bgp_neighbor", "sonic-vm"): "json",
    ("bgp_session_up", "frr"): "json", ("bgp_session_up", "sonic-vm"): "json",
    ("evpn_bgp_session_up", "frr"): "json",
    ("evpn_mac_route_absent", "frr"): "json",
    ("evpn_mac_route_present", "frr"): "json",
    ("evpn_mac_route_valid", "frr"): "json",
    ("evpn_vni_route_present", "frr"): "json",
    # §4.5-e addendum 01, rule B26: the four kinds SONiC declares. Each first reads the running configuration (rule
    # B22, a text read; coverage limit 10), then the handler's JSON read.
    ("evpn_bgp_session_up", "sonic-vm"): "json", ("evpn_mac_route_absent", "sonic-vm"): "json",
    ("evpn_mac_route_present", "sonic-vm"): "json", ("evpn_vni_route_present", "sonic-vm"): "json",
    ("exec", "frr"): "exec", ("exec", "nft-fw"): "exec", ("exec", "sonic-vm"): "exec",
    ("interface_state", "frr"): "json", ("interface_state", "nft-fw"): "json",
    ("ospf_neighbor_up", "frr"): "json",
    ("ping", "frr"): "probe", ("ping", "nft-fw"): "probe", ("ping", "sonic-vm"): "probe",
    ("route_absent", "frr"): "json", ("route_absent", "sonic-vm"): "json",
    ("route_advertised_to", "frr"): "json", ("route_advertised_to", "sonic-vm"): "json",
    ("route_not_advertised_to", "frr"): "json", ("route_not_advertised_to", "sonic-vm"): "json",
    ("route_prefix", "frr"): "text", ("route_prefix", "sonic-vm"): "json",
    ("route_present", "frr"): "json", ("route_present", "sonic-vm"): "json",
    ("tcp", "frr"): "probe", ("tcp", "nft-fw"): "probe",
}

MODES = {"json": ("raise", "rc255", "garbage", "empty"), "text": ("raise", "rc255"),
         "probe": ("raise", "rc255"), "exec": ("raise", "rc255")}
EXPECTS = ("pass", "fail")

# Leg A's answers: output in the reader's own format, which the reader classifies as answered (probe_ok True,
# S1D2-S9-R2). A json cell answers `{}` and the text cell empty output (the route's absence, S1D2-S10-R6 (i)),
# except where the reader's format rules `{}` out or `{}` ends before a verdict:
IFACE_UP = '[{"ifname": "eth1", "flags": ["BROADCAST", "UP", "LOWER_UP"], "operstate": "UP"}]'
RIB_HAS = '{"10.9.9.0/24": [{"prefix": "10.9.9.0/24"}]}'
RIB_OTHER = '{"10.8.8.0/24": [{"prefix": "10.8.8.0/24"}]}'
BGP_PFX = '{"prefix": "10.9.9.0/24", "paths": [{"metric": 100, "locPrf": 100, "bestpath": {"overall": true}}]}'
ADV_HAS = '{"advertisedRoutes": {"10.9.9.0/24": {"prefix": "10.9.9.0/24"}}}'
ADV_NONE = '{"advertisedRoutes": {}}'
# §4.5-e addendum 01 (rules B22 to B25). The guest's running configuration, hand-written in its form (probe record 01
# §7: one space before `address-family`, two before each line inside it).
# Corrected by §4.5-g WI-16 (row BL-P2-S1D2-38): until then the engine took a session check's requested address from
# the link's first address whichever endpoint that was. Here the vantage n1 is listed first, so this file put the
# session at n1's OWN address, 10.0.0.1, and held that defect as right. The engine now takes the address at the peer's
# own position, so the session, its neighbour reads and the block below sit at n2's address, 10.0.0.2, and only there.
RUNCFG_BLOCK = ("Building configuration...\n\nCurrent configuration:\n!\nrouter bgp 65001\n bgp router-id 10.0.0.1\n"
                " neighbor 10.0.0.2 remote-as 65002\n !\n address-family ipv4 unicast\n"
                "  neighbor 10.0.0.2 activate\n exit-address-family\n !\n address-family l2vpn evpn\n"
                "  neighbor 10.0.0.2 activate\n  advertise-all-vni\n exit-address-family\n"
                "exit\n!\nend\n")
RUNCFG_NO_BLOCK = ("Building configuration...\n\nCurrent configuration:\n!\nrouter bgp 65001\n bgp router-id 10.0.0.1\n"
                   " neighbor 10.0.0.2 remote-as 65002\n !\n address-family ipv4 unicast\n  neighbor 10.0.0.2 activate\n"
                   " exit-address-family\nexit\n!\nend\n")
SUMMARY_EST = '{"routerId": "10.0.0.1", "as": 65001, "peers": {"10.0.0.2": {"remoteAs": 65002, "state": "Established"}}}'
NEI_NEG = '{"10.0.0.2": {"neighborCapabilities": {"multiprotocolExtensions": {"l2VpnEvpn": {"advertisedAndReceived": true}}}}}'
NEI_ADV = '{"10.0.0.2": {"neighborCapabilities": {"multiprotocolExtensions": {"l2VpnEvpn": {"advertised": true}}}}}'
ROUTE_HAS = ('{"10.0.0.1:2": {"rd": "10.0.0.1:2", "[2]:[0]:[48]:[aa:bb:cc:00:00:01]": {"paths": [[{"mac": '
             '"aa:bb:cc:00:00:01", "routeType": 2, "extendedCommunity": {"string": "RT:65001:100 ET:8"}}]]}}, '
             '"numPrefix": 1, "numPaths": 1}')
ROUTE_OTHER = ('{"10.0.0.1:3": {"rd": "10.0.0.1:3", "[2]:[0]:[48]:[aa:bb:cc:00:00:99]": {"paths": [[{"mac": '
               '"aa:bb:cc:00:00:99", "routeType": 2, "extendedCommunity": {"string": "RT:65001:200 ET:8"}}]]}}, '
               '"numPrefix": 1, "numPaths": 1}')
RUNCFG_ARGV = tuple(NOS_SONIC._EVPN_RUNNING_CONFIG_ARGV)
SUMMARY_ARGV = tuple(NOS_SONIC._EVPN_SUMMARY_ARGV)
NEIGHBOR_ARGV = tuple(NOS_SONIC._evpn_neighbor_argv("10.0.0.2"))
# Rule B27 (REQ-45E-82): FRR's collector's summary read (src/cassian_nos_frr.py writes it inline; the same text as
# SONiC's) and its neighbour read for the requested address, 10.0.0.2 (the peer's, as above), as row 82 names it.
# Written here, not read from the provider, so that a wrong argv in the provider is seen.
FRR_SUMMARY_ARGV = ("vtysh", "-c", "show bgp l2vpn evpn summary json")
FRR_NEIGHBOR_ARGV = ("vtysh", "-c", "show bgp neighbors 10.0.0.2 json")
ROUTE_ARGV = tuple(NOS_SONIC._EVPN_ROUTE_ARGV)
ROUTE_TEXT_ARGV = tuple(NOS_SONIC._EVPN_ROUTE_TEXT_ARGV)
# U8, word for word (addendum 01 §6.6; REQ-45E-80): written here, not read from the provider, so that row 80 compares.
U8 = ("the EVPN lines are not in the guest's running configuration (a restart of bgp removes them); "
      "run cassian up again")
# Reads answered whatever the mode or answer, per cell: what leg A and leg B read before the read under test. The
# text read's empty output is an answer with no route (the text reader's format).
_EVPN_FIXED_ROUTE = {RUNCFG_ARGV: RUNCFG_BLOCK, ROUTE_TEXT_ARGV: ""}
FIXED = {
    ("evpn_bgp_session_up", "sonic-vm"): {RUNCFG_ARGV: RUNCFG_BLOCK, SUMMARY_ARGV: SUMMARY_EST},
    ("evpn_vni_route_present", "sonic-vm"): _EVPN_FIXED_ROUTE,
    ("evpn_mac_route_present", "sonic-vm"): _EVPN_FIXED_ROUTE,
    ("evpn_mac_route_absent", "sonic-vm"): _EVPN_FIXED_ROUTE,
}
ANSWERS = {
    # the engine's interface_state reader (`ip -j link show <if>`) takes one JSON list holding one interface
    # object with a closed-set operstate (H5 B-RT06); on `{}` it leaves probe_ok False: no answer (S1D2-S18-R5)
    ("interface_state", "frr"): (IFACE_UP,), ("interface_state", "nft-fw"): (IFACE_UP,),
    # SONiC's one RIB read takes a non-empty JSON object keyed by IPv4 prefixes; `{}` is its "empty RIB read",
    # probe_ok False (cassian_nos_sonic._rib_prefixes)
    ("route_present", "sonic-vm"): (RIB_HAS, RIB_OTHER), ("route_absent", "sonic-vm"): (RIB_HAS, RIB_OTHER),
    ("route_prefix", "sonic-vm"): (RIB_HAS, RIB_OTHER),
    ("route_present", "frr"): ("{}", RIB_HAS), ("route_absent", "frr"): ("{}", RIB_HAS),
    # `{}` is an answer here but ends in exit 2 (the evidence-normalization misuse exit); the second answer
    # reaches a verdict
    ("bgp_med_equals", "frr"): ("{}", BGP_PFX), ("bgp_med_equals", "sonic-vm"): ("{}", BGP_PFX),
    ("bgp_localpref_equals", "frr"): ("{}", BGP_PFX), ("bgp_localpref_equals", "sonic-vm"): ("{}", BGP_PFX),
    # a JSON reply without a list of advertised routes, `{}` included, is no answer (REQ-PMR-10; leg ADV)
    ("route_advertised_to", "frr"): (ADV_HAS, ADV_NONE), ("route_advertised_to", "sonic-vm"): (ADV_HAS, ADV_NONE),
    ("route_not_advertised_to", "frr"): (ADV_HAS, ADV_NONE), ("route_not_advertised_to", "sonic-vm"): (ADV_HAS, ADV_NONE),
    # §4.5-e addendum 01: the read after FIXED's (the neighbour read; the route JSON read)
    ("evpn_bgp_session_up", "sonic-vm"): (NEI_NEG, NEI_ADV),
    ("evpn_vni_route_present", "sonic-vm"): (ROUTE_HAS, ROUTE_OTHER),
    ("evpn_mac_route_present", "sonic-vm"): (ROUTE_HAS, ROUTE_OTHER),
    ("evpn_mac_route_absent", "sonic-vm"): (ROUTE_HAS, ROUTE_OTHER),
}


def answers(cid, nt, fmt):
    return ANSWERS.get((cid, nt), ("{}",) if fmt == "json" else ("",))


# Leg M's mutants. FRR's route_prefix read flag is decided from the exit code in the reader itself (WI-15 script 1a);
# its mutant edits that one line in memory, so exit 255 reads as an answer again.
MUTANTS = ("read_unusable", "output_is_not_json", "probe", "route_prefix_read_flag")
ROUTE_PREFIX_FLAG = "probe_ok=(rc in (0, None))),"

# Leg A2's outputs: valid JSON outside the interface_state reader's own format (S1D2-S18-R5).
SHAPES = ("{}", "[]", '[{"ifname": "eth1", "operstate": "UP"}, {"ifname": "eth2", "operstate": "UP"}]',
          '[{"ifname": "eth1", "flags": ["UP", "LOWER_UP"], "operstate": "SIDEWAYS"}]')
ABSENCE = "detail: (structured failure detail unavailable for this invariant type)"

ENG = (SRC / "cassian_engine.py").read_text(encoding="utf-8")
_LINES = ENG.splitlines(keepends=True)
_CT = [n for n in ast.parse(ENG).body if isinstance(n, ast.FunctionDef) and n.name == "cmd_test"][0]
CHILD = {n.name: textwrap.dedent("".join(_LINES[n.lineno - 1:n.end_lineno]))
         for n in _CT.body if isinstance(n, ast.FunctionDef)}

checks = []


def check(name, ok, detail=""):
    checks.append((name, bool(ok)))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" | {detail}" if detail else ""), flush=True)


class CP:
    def __init__(self, rc, out, err):
        self.returncode, self.stdout, self.stderr, self.args = rc, out, err, []


class ModeRT:
    """A runtime whose every read fails in one mode, or answers `answer` with exit 0.

    §4.5-e addendum 01: `fixed` maps a read's argv to the output it answers with exit 0, whatever the mode; with
    `target`, only that read takes the mode, and every other read answers from `fixed`, else `answer`."""

    def __init__(self, mode, answer=None, fixed=None, target=None):
        self.mode, self.answer, self.calls = mode, answer, []
        self.fixed, self.target = dict(fixed or {}), (tuple(target) if target else None)

    def is_running(self, *a, **k):
        return True

    def node_id(self, lab, node):
        return "clab-%s-%s" % (lab, node)

    def exists_id(self, node_id):
        return True

    def container_id(self, lab, node):
        return "id-" + node

    def exec(self, lab, node, argv, *a, **k):
        self.calls.append(argv)
        key = tuple(argv) if isinstance(argv, (list, tuple)) else argv
        if key in self.fixed and key != self.target:
            return CP(0, self.fixed[key], "")
        if self.target is not None and key != self.target:
            return CP(0, self.answer or "", "")
        if self.mode == "answer":
            return CP(0, self.answer, "")
        if self.mode == "raise":
            raise RuntimeError("HS-8 runtime: transport down")
        if self.mode == "rc255":
            return CP(255, "", "ssh: connect to host n1: Connection refused")
        if self.mode == "empty":
            return CP(0, "", "")
        return CP(0, "<<HS-8: output that is not JSON>>", "")

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        return lambda *a, **k: self.exec(None, None, [name])


def topo_for(nt):
    return {"name": "lab", "nodes": [{"name": "n1", "type": nt}, {"name": "n2", "type": "frr"}],
            "links": [{"endpoints": ["n1:eth1", "n2:eth1"], "ipv4": ["10.0.0.1/31", "10.0.0.2/31"]}]}


OVERRIDES = {}


def make_ns(rt, nt, cap, real_retry=False):
    ns = dict(E.__dict__)
    for name, text in CHILD.items():
        try:
            exec(compile(text, "<hs8:%s>" % name, "exec"), ns)
        except Exception:
            pass
    ns.update(rt=rt, lab="lab", topo=topo_for(nt), _ip_j_capability_cache={},
              node_ip_or_die=lambda n: "10.0.0.2", start_listener=lambda d, p: None,
              record_test=lambda **kw: cap.update(kw))
    if not real_retry:
        ns["retry_until"] = lambda to, iv, fn: (lambda r: (r[0], r[1], 1, 0))(fn())
    ns.update(OVERRIDES)
    return ns


VAL = {"node": "n2", "ipv4": "10.0.0.2", "ip": "10.0.0.2", "cidr": "10.9.9.0/24", "mac": "aa:bb:cc:00:00:01",
       "integer": 100, "as_path_regex": "^65002$", "community": "65000:1", "community_list": "65000:1",
       "string": "eth1", "exec_assertion": {"contains": "FRRouting"}}


def build_t(cid, kind, expect):
    t = {"name": "hs8", "kind": kind, "expect": expect, "timeout_s": 0}
    if kind == "invariant":
        t["type"] = cid
    for p in C.CHECK_PARAMETERS[cid].get("params", C.CHECK_PARAMETERS[cid].get("parameters", ())):
        if not p[4]:
            continue
        nm, ty = p[0], p[1][0]
        v = VAL.get(ty, "x")
        if nm in ("node", "src"):
            v = "n1"
        if nm == "command":
            v = 'vtysh -c "show version"'
        if nm == "port":
            v = 179
        t[nm] = v
    return t


def run_test_path(cid, kind, nt, rt, expect):
    """(outcome, record): outcome is the verdict, EXIT(n), RAISE(type), HARNESS(...) or NOREC."""
    cap = {}
    ns = make_ns(rt, nt, cap)
    t = build_t(cid, kind, expect)
    rf = lambda **kw: cap.update(kw)  # noqa: E731
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            if kind == "ping":
                t["dst"] = "10.0.0.2"
                ns["run_ping_test"](test_name="hs8", src="n1", dst="10.0.0.2", t=t, record_fn=rf)
            elif kind == "tcp":
                ns["run_tcp_test"](test_name="hs8", src="n1", dst="n2", t=t, record_fn=rf)
            elif kind == "bgp_neighbor":
                ns["run_bgp_neighbor_test"](test_name="hs8", src="n1", dst=t["dst"], t=t, record_fn=rf)
            elif kind == "route_prefix":
                ns["run_route_prefix_test"](test_name="hs8", src="n1", t=t, record_fn=rf)
            elif kind == "exec":
                ns["run_exec_test"](test_name="hs8", src="n1", t=t, record_fn=rf)
            else:
                ns["run_invariant_test"](test_name="hs8", src="n1", t=t, record_fn=rf)
    except NameError as e:
        return "HARNESS(%s)" % e, cap
    except SystemExit as e:
        return "EXIT(%s)" % e.code, cap
    except Exception as e:
        return "RAISE(%s)" % type(e).__name__, cap
    return (cap.get("verdict") or "NOREC"), cap


WF = {"ping": {"to": "10.0.0.2"}, "tcp": {"to": "n2", "port": 179}, "bgp_session_up": {"dst": "10.0.0.2"},
      "route_present": {"prefix": "10.9.9.0/24"}, "route_advertised_to": {"peer": "n2", "prefix": "10.9.9.0/24"},
      "evpn_bgp_session_up": {"peer": "n2"}, "evpn_vni_route_present": {"vni": 100},
      "evpn_mac_route_present": {"mac": "aa:bb:cc:00:00:01", "vni": 100},
      "route_prefix": {"src": "n1", "prefix": "10.9.9.0/24"}}


def wait_types():
    """The constant types wait_for_predicate compares `wtype` against, read from its source."""
    fn = ast.parse(CHILD["wait_for_predicate"])
    out = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.Compare) and isinstance(node.left, ast.Name) and node.left.id == "wtype":
            for comp in node.comparators:
                if isinstance(comp, ast.Constant) and isinstance(comp.value, str):
                    out.add(comp.value)
                elif isinstance(comp, ast.Tuple):
                    out.update(e.value for e in comp.elts if isinstance(e, ast.Constant))
    return out


def run_wait(wtype, nt, rt, expect, said=None):
    ns = make_ns(rt, nt, {}, real_retry=True)
    wf = {"type": wtype, "from": "n1", "expect": expect, "timeout": 1, "interval_s": 0.2, **WF[wtype]}
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            res = ns["wait_for_predicate"](wf)
    except NameError as e:
        return "HARNESS(%s)" % e
    except (ValueError, RuntimeError) as e:
        if said is not None:
            said.append(str(e))
        return "RAISE"
    except TypeError:
        return "TYPEERR"
    except SystemExit as e:
        return "EXIT(%s)" % e.code
    except Exception as e:
        return "RAISE(%s)" % type(e).__name__
    return res[5]


def implemented_cells():
    nts = [n["type"] for n in C._node_types()]
    status = {}
    for c in C._checks(C._node_types()):
        for nt, cell in (c.get("status") or {}).items():
            status[(c["id"], nt)] = cell.get("state") if isinstance(cell, dict) else cell
    return [(cid, kind, nt) for cid, kind in C._check_universe() for nt in nts
            if status.get((cid, nt)) == "implemented"]


def kind_of(cid):
    return dict(C._check_universe())[cid]


def sweep():
    """Legs S and W on the code as it stands (with any OVERRIDES). Returns (silent, loud, failed, gaps, records)."""
    silent, gaps, failed, records = [], [], 0, []
    loud = collections.Counter()
    for cid, kind, nt in implemented_cells():
        fmt = FORMAT.get((cid, nt))
        if fmt is None:
            continue
        for mode in MODES[fmt]:
            for exp in EXPECTS:
                out, rec = run_test_path(cid, kind, nt, ModeRT(mode), exp)
                cell = ("test", cid, nt, mode, exp)
                if out == "pass":
                    silent.append(cell)
                elif out == "fail":
                    failed += 1
                    records.append((cell, kind, rec))
                elif out.startswith("HARNESS") or out == "NOREC":
                    gaps.append(cell + (out,))
                else:
                    loud[out.split("(")[0]] += 1
    for wtype in sorted(wait_types()):
        cid = wtype
        for nt in [n["type"] for n in C._node_types()]:
            fmt = FORMAT.get((cid, nt))
            if fmt is None:
                continue
            for mode in MODES[fmt]:
                for exp in EXPECTS:
                    out = run_wait(wtype, nt, ModeRT(mode), exp)
                    cell = ("wait", wtype, nt, mode, exp)
                    if out == "pass":
                        silent.append(cell)
                    elif out == "fail":
                        failed += 1
                    elif str(out).startswith("HARNESS"):
                        gaps.append(cell + (out,))
                    else:
                        loud[str(out).split("(")[0]] += 1
    return silent, loud, failed, gaps, records


def mutant_main(name):
    if name == "read_unusable":
        OVERRIDES["_read_unusable"] = lambda read_ok, evidence: None
    elif name == "output_is_not_json":
        NOS_FRR._output_is_not_json = lambda out: False
        NOS_SONIC._output_is_not_json = lambda out: False
    elif name == "probe":
        OVERRIDES["_probe_unusable"] = lambda *a, **k: None
        OVERRIDES["_probe_exit_unexplained"] = lambda *a, **k: None
    elif name == "route_prefix_read_flag":
        text = inspect.getsource(NOS_FRR._collect_route_prefix)
        if text.count(ROUTE_PREFIX_FLAG) != 1:
            raise SystemExit("mutant route_prefix_read_flag: anchor %r not found exactly once" % ROUTE_PREFIX_FLAG)
        exec(compile(text.replace(ROUTE_PREFIX_FLAG, "probe_ok=True),"), "<hs8:mutant>", "exec"), NOS_FRR.__dict__)
        NOS_FRR._COLLECT_HANDLERS["route_prefix"] = NOS_FRR._collect_route_prefix
    else:
        raise SystemExit("unknown mutant %r" % name)
    silent, loud, failed, gaps, _ = sweep()
    for s in silent:
        print("SILENT", *s)
    print("MUTANT %s silent=%d failed=%d loud=%d gaps=%d" % (name, len(silent), failed, sum(loud.values()), len(gaps)))
    sys.exit(1 if silent else 0)


B_KINDS = ("evpn_bgp_session_up", "evpn_vni_route_present", "evpn_mac_route_present", "evpn_mac_route_absent")
B_HANDLER_READ = {"evpn_bgp_session_up": SUMMARY_ARGV, "evpn_vni_route_present": ROUTE_ARGV,
                  "evpn_mac_route_present": ROUTE_ARGV, "evpn_mac_route_absent": ROUTE_ARGV}
B_ANSWER = {"evpn_bgp_session_up": NEI_NEG, "evpn_vni_route_present": ROUTE_HAS, "evpn_mac_route_present": ROUTE_HAS,
            "evpn_mac_route_absent": ROUTE_OTHER}
# Rule B22's reasons (45E-S13-R3; U8) for the running-configuration read, by mode.
B_RUNCFG_REASON = {"rc255": "`vtysh` exited 255 reading the running configuration",
                   "empty": "the running configuration read printed nothing", "garbage": U8}
# 45E-S14-R2, -R3: the neighbour read's reasons, naming the read and the peer.
B_NEIGHBOR_REASON = {"rc255": "`vtysh` exited 255 reading the EVPN neighbour 10.0.0.2",
                     "garbage": "the EVPN neighbour read for 10.0.0.2 printed output that is not a JSON object",
                     "empty": "the EVPN neighbour read for 10.0.0.2 printed nothing"}


def _b_marker_list(cid, obs):
    """The list the engine reads for that kind: evidence.neighbors (session) or data.evidence_entries (routes)."""
    if cid == "evpn_bgp_session_up":
        return list((obs.evidence or {}).get("neighbors") or [])
    return list((obs.data or {}).get("evidence_entries") or [])


def run_b(cid, rt, exp, strip_marker=False):
    """The engine's own evaluation of one SONiC EVPN check, with every observation the provider returns kept. With
    `strip_marker`, the read-back marker is removed from the observation before the engine reads it."""
    from cassian_nos_types import Observation
    seen = []
    real = E._nos_collect

    def wrapped(rt_, lab_, node_, ntype_, request_, seam_):
        obs = real(rt_, lab_, node_, ntype_, request_, seam_)
        if strip_marker and request_.kind == cid:
            def keep(lst):
                return [e for e in (lst or []) if not (isinstance(e, dict) and "read_back_marker" in e)]
            if cid == "evpn_bgp_session_up":
                obs = Observation(kind=obs.kind, data=obs.data,
                                  evidence=dict(obs.evidence, neighbors=keep(obs.evidence.get("neighbors"))))
            else:
                obs = Observation(kind=obs.kind, data=dict(obs.data, evidence_entries=keep(obs.data.get("evidence_entries"))),
                                  evidence=obs.evidence)
        seen.append(obs)
        return obs

    OVERRIDES["_nos_collect"] = wrapped
    try:
        out, rec = run_test_path(cid, "invariant", "sonic-vm", rt, exp)
    finally:
        OVERRIDES.pop("_nos_collect", None)
    return out, rec, seen


def _b_calls(rt):
    return [tuple(c) if isinstance(c, (list, tuple)) else c for c in rt.calls]


def leg_b():
    """Leg B: rule B22's read-back (rows 79, 80, 86, 104), the RED leg (row 104's negative) and SONiC's neighbour read
    (row 86). See the header."""
    import json as _json
    from cassian_nos_types import ObservationRequest
    bad, n = [], 0
    for cid in B_KINDS:
        for exp in EXPECTS:
            # (a) an answer without the block; (c) no answer: the not-found observation, or a collection failure with
            # the read's own reason, in the same shape (rows 79, 80, 86, 104)
            for label, rt, reason in (
                    ("no block", ModeRT("answer", RUNCFG_NO_BLOCK), U8),
                    ("exit 255", ModeRT("rc255", target=RUNCFG_ARGV), B_RUNCFG_REASON["rc255"]),
                    ("nothing printed", ModeRT("empty", target=RUNCFG_ARGV), B_RUNCFG_REASON["empty"]),
                    ("output with no block", ModeRT("garbage", target=RUNCFG_ARGV), B_RUNCFG_REASON["garbage"])):
                out, rec, seen = run_b(cid, rt, exp)
                n += 1
                calls = _b_calls(rt)
                obs = seen[0] if seen else None
                marks = [e for e in (_b_marker_list(cid, obs) if obs else []) if isinstance(e, dict)
                         and "read_back_marker" in e]
                why = []
                if out != "fail":
                    why.append("outcome %s" % out)
                if str(rec.get("error") or "") != "%s collection failed on 'n1': %s" % (cid, reason):
                    why.append("error %r" % rec.get("error"))
                if "read_unusable" not in (rec.get("evidence") or {}):
                    why.append("no read_unusable")
                # Only the running-configuration read is made: for the MAC kinds the engine then asks for the text
                # leg, whose read-back reads it again and finds the same (row 79: the JSON leg's read-back decides).
                if not calls or set(calls) != {RUNCFG_ARGV}:
                    why.append("reads %s" % calls)
                later = seen[1:]
                if (len(later) > (1 if cid in ("evpn_mac_route_present", "evpn_mac_route_absent") else 0)
                        or any(o.kind != "evpn_mac_route_text" or o.data.get("records")
                               or "read_back_marker" in repr(o) for o in later)):
                    why.append("later observations %s" % later)
                if not seen or obs.kind != cid or len(marks) != 1 or len(_b_marker_list(cid, obs)) != 1 \
                        or set(marks[0]) != {"read_back_marker", "mac", "vni"} \
                        or marks[0]["mac"] is not None or marks[0]["vni"] is not None \
                        or not isinstance(marks[0]["read_back_marker"], str) or not marks[0]["read_back_marker"]:
                    why.append("marker %s" % marks)
                if "read_back_marker" in _json.dumps(rec, default=str, sort_keys=True):
                    why.append("the record holds the marker")
                if why:
                    bad.append((cid, exp, label, why))
            # (b) the block present: the handler's read follows (row 79's positive)
            rt = ModeRT("answer", B_ANSWER[cid], FIXED[(cid, "sonic-vm")])
            out, rec, _seen = run_b(cid, rt, exp)
            n += 1
            calls = _b_calls(rt)
            if out != exp or not calls or calls[0] != RUNCFG_ARGV or B_HANDLER_READ[cid] not in calls[1:]:
                bad.append((cid, exp, "block present", out, calls))
    check("B rule B22 through the engine: the session kind and the three JSON route kinds, without the block or with "
          "no answer, are a collection failure with the read's reason and one marker, under both expects; with the "
          "block the handler reads (%d runs; rows 79, 80, 86, 104)" % n, n and not bad, "bad=%s" % bad[:4])

    # row 104's negative (R.4): the marker removed -> the misuse exit. RED if that exit does not occur.
    red = []
    for cid in ("evpn_bgp_session_up", "evpn_vni_route_present"):
        for exp in EXPECTS:
            out, rec, seen = run_b(cid, ModeRT("answer", RUNCFG_NO_BLOCK), exp, strip_marker=True)
            if out != "EXIT(2)" or not seen or _b_marker_list(cid, seen[0]):
                red.append((cid, exp, out))
    check("B row 104's negative: the marker removed from the not-found observation, for the session kind and "
          "evpn_vni_route_present, ends the engine's evaluation with the misuse exit, 2 (RED if it does not)",
          not red, "did not exit 2: %s" % red)

    # The fifth handler, the text leg, at provider level (D-5; S2-4): no record, the read's reason in data.parse_error,
    # no marker, the text read never issued; with the block, the text read follows.
    tbad = []
    for label, rt, reason in (("no block", ModeRT("answer", RUNCFG_NO_BLOCK), U8),
                              ("exit 255", ModeRT("rc255", target=RUNCFG_ARGV), B_RUNCFG_REASON["rc255"]),
                              ("nothing printed", ModeRT("empty", target=RUNCFG_ARGV), B_RUNCFG_REASON["empty"])):
        obs = NOS_SONIC.collect(rt, "lab", "n1", ObservationRequest(kind="evpn_mac_route_text", params={"vni_i": 100}))
        calls = _b_calls(rt)
        if (list(obs.data.get("records") or []) != [] or obs.data.get("parse_error") != reason
                or "read_back_marker" in repr(obs) or calls != [RUNCFG_ARGV]):
            tbad.append((label, obs, calls))
    rt = ModeRT("answer", "", {RUNCFG_ARGV: RUNCFG_BLOCK})
    NOS_SONIC.collect(rt, "lab", "n1", ObservationRequest(kind="evpn_mac_route_text", params={"vni_i": 100}))
    if _b_calls(rt) != [RUNCFG_ARGV, ROUTE_TEXT_ARGV]:
        tbad.append(("block present", _b_calls(rt)))
    check("B the text leg's read-back at provider level: no record, the read's reason in data.parse_error, no marker "
          "(D-5); with the block the text read follows", not tbad, "bad=%s" % tbad[:3])

    # Row 86, SONiC's neighbour read: with the running configuration and the summary answered, a neighbour read with
    # no answer is a collection failure whose reason names the read and the peer (45E-S14-R2, -R3).
    nbad = []
    for mode, reason in sorted(B_NEIGHBOR_REASON.items()):
        for exp in EXPECTS:
            rt = ModeRT(mode, fixed=FIXED[("evpn_bgp_session_up", "sonic-vm")], target=NEIGHBOR_ARGV)
            out, rec, _seen = run_b("evpn_bgp_session_up", rt, exp)
            if (out != "fail" or "read_unusable" not in (rec.get("evidence") or {})
                    or str(rec.get("error") or "") != "evpn_bgp_session_up collection failed on 'n1': %s" % reason
                    or NEIGHBOR_ARGV not in _b_calls(rt)):
                nbad.append((mode, exp, out, rec.get("error")))
    check("B row 86: SONiC's neighbour read with a non-zero exit, output that is not JSON or nothing printed is a "
          "collection failure naming the read and the peer, under both expects", not nbad, "bad=%s" % nbad[:4])

    # Row 86, FRR's neighbour read (rule B27, REQ-45E-82): on an frr vantage, with the summary answered (the peer
    # Established, found by its address in the request's peer_ips), a neighbour read with no answer is a collection
    # failure with the reasons SONiC's gives (45E-S14-R2, -R3); answered with the family negotiated, it is not.
    fbad = []
    for mode, reason in sorted(B_NEIGHBOR_REASON.items()):
        for exp in EXPECTS:
            rt = ModeRT(mode, fixed={FRR_SUMMARY_ARGV: SUMMARY_EST}, target=FRR_NEIGHBOR_ARGV)
            out, rec = run_test_path("evpn_bgp_session_up", "invariant", "frr", rt, exp)
            if (out != "fail" or "read_unusable" not in (rec.get("evidence") or {})
                    or str(rec.get("error") or "") != "evpn_bgp_session_up collection failed on 'n1': %s" % reason
                    or FRR_NEIGHBOR_ARGV not in _b_calls(rt)):
                fbad.append((mode, exp, out, rec.get("error")))
    fctl = []
    for exp in EXPECTS:
        rt = ModeRT("answer", NEI_NEG, fixed={FRR_SUMMARY_ARGV: SUMMARY_EST}, target=FRR_NEIGHBOR_ARGV)
        out, rec = run_test_path("evpn_bgp_session_up", "invariant", "frr", rt, exp)
        if (out != exp or "read_unusable" in (rec.get("evidence") or {})
                or _b_calls(rt) != [FRR_SUMMARY_ARGV, FRR_NEIGHBOR_ARGV]):
            fctl.append((exp, out, _b_calls(rt)))
    check("B row 86: FRR's neighbour read with a non-zero exit, output that is not JSON or nothing printed is a "
          "collection failure with SONiC's reasons, under both expects (rule B27)", not fbad, "bad=%s" % fbad[:4])
    check("B row 86 control: FRR's neighbour read answered with the family negotiated is an answer: the check "
          "meets its expect, no read_unusable, the summary then the neighbour read", not fctl, "bad=%s" % fctl[:2])


# Leg V6. The six types whose reads are IPv4 BGP reads, and the three whose own reads decide about an IPv6 prefix (rule
# B04, REQ-45E-9; ruling (I) of H1-b3).
V6_TYPES = ("bgp_as_path", "bgp_community", "bgp_localpref_equals", "bgp_med_equals", "route_advertised_to",
            "route_not_advertised_to")
V6_ELSEWHERE = ("route_absent", "route_prefix", "route_present")
V6_PREFIX = "2001:db8:1::/64"
V6_REPLIES = ("{}", BGP_PFX, ADV_HAS, ADV_NONE, "% Cannot specify IPv6 address or prefix with IPv4 AFI")


def v6_reason(nt):
    return "IPv6 prefix unsupported on %s (IPv4 BGP read only)" % nt


def v6_test(cid, exp, prefix, name="hs8", node="n1", peer="n2"):
    t = dict(build_t(cid, "invariant", exp), name=name, prefix=prefix, node=node, src=node)
    if "peer" in t:
        t["peer"] = peer
    return t


def v6_run(cid, nt, rt, exp, prefix):
    """(outcome, record) of one invariant check through the engine's own run_invariant_test."""
    cap = {}
    ns = make_ns(rt, nt, cap)
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            ns["run_invariant_test"](test_name="hs8", src="n1", t=v6_test(cid, exp, prefix),
                                     record_fn=lambda **kw: cap.update(kw))
    except SystemExit as e:
        return "EXIT(%s)" % e.code, cap
    except Exception as e:  # noqa: BLE001 -- the outcome is judged below
        return "RAISE(%s)" % type(e).__name__, cap
    return cap.get("verdict") or "NOREC", cap


def v6_render(rec):
    """The lines results.summary.txt gives this record alone."""
    t = {"name": rec.get("name"), "kind": rec.get("kind"), "from": rec.get("src"), "to": rec.get("dst"),
         "expected": rec.get("expected"), "observed": rec.get("observed"), "verdict": rec.get("verdict"),
         "duration_ms": 0, "error": rec.get("error"), "evidence": rec.get("evidence"), "meta": rec.get("meta"),
         "observed_state": rec.get("observed_state")}
    return T._format_test_summary({"lab": "hs8", "result": "fail", "summary": {"total": 1, "passed": 0, "failed": 1},
                                   "tests": [t], "scenarios": [], "events": []}).splitlines()


def v6_command(tests, reply="{}", rt=None, ipv4=("10.0.0.0/31", "10.0.0.1/31"), said=None, scenarios=None, links=None, ids=None, more=None, third=()):
    """`cassian test --keep-going` in process over a mock lab of one frr and one sonic-vm node, neither declaring a
    BGP session, whose every read answers `reply`, or `rt` if one is given. Returns (exit code, results.json's document
    or None); `said`, a list, takes what the command printed. `f2` has no link (leg X3). With `scenarios`, they are
    declared too and run in place of the tests (`--all-scenarios`; leg ADV). `links`: the address pairs of the links between
    the two nodes, in the file's order, in place of `ipv4`; `ids`: the router_id of a node, by name; `more`: other keys of a
    node, by name; `third`: links with `f2`, as the file writes them (leg ADDR)."""
    import json as _json
    import shutil
    import tempfile
    import argparse
    import cassian_artifacts as A
    import cassian_common as CM
    import cassian_runtime_container as RCT
    work = Path(tempfile.mkdtemp(prefix="hs8-v6-"))
    topo = {"name": "hs8-v6",
            "nodes": [{"name": "f1", "type": "frr", "runtime": "container"},
                      {"name": "s1", "type": "sonic-vm", "runtime": "vm", "image": "local/sonic-vm:202405"},
                      {"name": "f2", "type": "frr", "runtime": "container"}],
            "links": [{"endpoints": ["f1:eth%d" % k, "s1:eth%d" % k], "ipv4": list(pair)}
                      for k, pair in enumerate((ipv4,) if links is None else links, 1)] + list(third), "tests": tests,
            **({"scenarios": scenarios} if scenarios else {})}
    for n in topo["nodes"]:
        n.update({"router_id": ids[n["name"]]} if n["name"] in (ids or {}) else {})
        n.update((more or {}).get(n["name"], {}))
    resolved = work / "topology.resolved.yaml"
    resolved.write_text(_json.dumps(topo), encoding="utf-8")   # JSON is YAML
    (work / "labs").mkdir()
    (work / "labs" / "hs8-v6.lab-mark.json").write_text(_json.dumps(  # the lab's mark, as `up` leaves it
        {"schema": 1, "deployment": {n["name"]: "id-" + n["name"] for n in topo["nodes"]}, "fault": None}), encoding="utf-8")
    names = {"topo_path_for_lab": lambda lab: resolved, "get_runtime": lambda *a, **k: rt or ModeRT("answer", reply),
             "verify_lab_ready": lambda rt, topo_, lab: None}
    kept = {k: getattr(E, k) for k in names}
    labs = {m: m.LABS_DIR for m in (CM, A, RCT, E)}
    ns = argparse.Namespace(lab="hs8-v6", candidate_config=None, capture_config=False, list_scenarios=False, name=None,
                            kind=None, tag=None, keep_going=True, json=False, scenario=None, all_scenarios=bool(scenarios),
                            scenario_verbose=False, precheck_controlplane=False, two_run=False)
    code, buf = 0, io.StringIO()
    try:
        E._bind_workspace_labs_dir(work)
        for k, v in names.items():
            setattr(E, k, v)
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            try:
                E.cmd_test(ns)
            except SystemExit as e:
                code = e.code
        if said is not None:
            said.append(buf.getvalue())
        found = sorted(work.glob("labs/**/results.json"))
        return code, (_json.loads(found[-1].read_text(encoding="utf-8")) if found else None)
    finally:
        for k, v in kept.items():
            setattr(E, k, v)
        for m, v in labs.items():
            m.LABS_DIR = v
        shutil.rmtree(work, ignore_errors=True)


def leg_v6(cells):
    """Leg V6: an IPv6 prefix on the six types is refused by name, before any read. See the header."""
    takes = {cid for cid, _k, _nt in cells
             if any(p[0] == "prefix" for p in C.CHECK_PARAMETERS[cid].get("params",
                                                                          C.CHECK_PARAMETERS[cid].get("parameters", ())))}
    check("V6 the implemented checks that take a prefix are the six of this leg and the three that decide in "
          "their own reads", takes == set(V6_TYPES) | set(V6_ELSEWHERE), "takes=%s" % sorted(takes))
    nts = ("frr", "sonic-vm")
    check("V6 every type of this leg is implemented on frr and on sonic-vm",
          {(c, nt) for c, _k, nt in cells if c in V6_TYPES} == {(c, nt) for c in V6_TYPES for nt in nts})

    global build_t
    kinds, bad, shipped = {(c, nt): k for c, k, nt in cells}, [], build_t
    build_t = lambda *a: dict(shipped(*a), prefix=V6_PREFIX)  # noqa: E731 -- the cells' own tests, with an IPv6 prefix
    try:
        for cid in V6_ELSEWHERE:
            for nt in nts:
                for exp in EXPECTS:
                    rt = ModeRT("answer", "{}")
                    out, rec = run_test_path(cid, kinds[(cid, nt)], nt, rt, exp)
                    if (cid, nt) == ("route_prefix", "frr"):
                        ok = [c[:2] for c in rt.calls] == [["ip", "-6"]] and "IPv6" not in str(rec.get("error"))
                    else:
                        why = "IPv6 prefix unsupported on %s (IPv4 RIB read only)" % nt
                        ok = (out == "fail" and not rt.calls and why in str(rec.get("error"))
                              and (rec.get("evidence") or {}).get("read_unusable") == why)
                    if not ok:
                        bad.append((cid, nt, exp, out, rt.calls))
    finally:
        build_t = shipped
    check("V6 the other three with an IPv6 prefix: route_present and route_absent on both node types, and route_prefix on "
          "sonic-vm, fail by name under both expects with no read sent; route_prefix on frr sends an IPv6 read",
          not bad, "bad=%s" % bad[:3])

    for cid in V6_TYPES:
        bad, n = [], 0
        for nt in nts:
            for exp in EXPECTS:
                for reply in V6_REPLIES:
                    rt = ModeRT("answer", reply)
                    out, rec = v6_run(cid, nt, rt, exp, V6_PREFIX)
                    n += 1
                    ev, meta = rec.get("evidence") or {}, rec.get("meta") or {}
                    why = []
                    if out != "fail" or rec.get("observed") != "fail" or rec.get("expected") != exp:
                        why.append("outcome %s" % out)
                    if rec.get("error") != "%s collection failed on 'n1': %s" % (cid, v6_reason(nt)):
                        why.append("error %r" % rec.get("error"))
                    if ev.get("read_unusable") != v6_reason(nt):
                        why.append("read_unusable %r" % ev.get("read_unusable"))
                    if rt.calls:
                        why.append("reads %s" % rt.calls[:2])
                    if meta.get("prefix") != V6_PREFIX:
                        why.append("prefix %r" % meta.get("prefix"))
                    if rec.get("observed_state") is not None:
                        why.append("observed_state")
                    lines = v6_render(rec) if rec else []
                    if not any(v6_reason(nt) in ln for ln in lines) or not any(ln.strip() == ABSENCE for ln in lines):
                        why.append("not rendered")
                    if why:
                        bad.append((nt, exp, reply[:18], why))
        check("V6 %s with an IPv6 prefix, on frr and on sonic-vm: a failure that names IPv6 as unsupported under both "
              "expects, before any read, its prefix kept (%d runs)" % (cid, n), n and not bad, "bad=%d %s" % (len(bad), bad[:2]))
        ctl = []
        for nt in nts:
            for exp in EXPECTS:
                rt = ModeRT("answer", V6_REPLIES[1])
                out, rec = v6_run(cid, nt, rt, exp, "10.9.9.0/24")
                if not rt.calls or "IPv6" in repr(rec):
                    ctl.append((nt, exp, out, len(rt.calls)))
        check("V6 control, %s with an IPv4 prefix: a read is sent, and nothing names IPv6" % cid, not ctl, "bad=%s" % ctl[:2])

    tests = [v6_test(cid, exp, V6_PREFIX, name="%s-%s-%s" % (cid, node, exp), node=node, peer=other)
             for cid in V6_TYPES for node, other in (("f1", "s1"), ("s1", "f1")) for exp in EXPECTS]
    code, doc = v6_command(tests)
    got = {t.get("name"): t for t in (doc or {}).get("tests") or []}
    wrong = [t["name"] for t in tests
             if (got.get(t["name"]) or {}).get("verdict") != "fail"
             or "IPv6 prefix unsupported on " not in str((got.get(t["name"]) or {}).get("error"))]
    check("V6 the whole command: `cassian test --keep-going` over all %d such tests ends with exit 1 and writes a "
          "results.json that holds each as failed, naming IPv6" % len(tests),
          code == 1 and doc is not None and doc.get("result") == "fail" and not wrong,
          "exit=%s results.json=%s wrong=%d %s" % (code, doc is not None, len(wrong), wrong[:3]))

    taking = sorted(w for w in WF if "prefix" in WF[w])
    wbad = []
    for wtype in taking:
        for nt in nts:
            for exp in EXPECTS:
                v6, v4 = (v6_wait_admitted(wtype, nt, exp, p) for p in (V6_PREFIX, "10.9.9.0/24"))
                if v6 != "exit 2" or v4 != "admitted":
                    wbad.append((wtype, nt, exp, v6, v4))
    check("V6 validation refuses an IPv6 prefix in each wait_for type that takes one (%s), exit 2, and admits an IPv4 one, "
          "on frr and on sonic-vm, under both expects" % ", ".join(taking), len(taking) == 3 and not wbad,
          "bad=%s" % wbad[:3])


def v6_wait_admitted(wtype, nt, exp, prefix):
    """How `cassian validate` ends on a one-step scenario waiting on `wtype` with `prefix`."""
    import argparse
    import json as _json
    import tempfile
    import cassian_artifacts as A
    import cassian_common as CM
    import cassian_runtime_container as RCT
    extra = {"sonic-vm": {"runtime": "vm", "image": "local/sonic-vm:202405"}}
    labs = {m: m.LABS_DIR for m in (CM, A, RCT, E)}
    topo = {"name": "hs8-v6w", "nodes": [dict({"name": "n1", "type": nt}, **extra.get(nt, {})), {"name": "n2", "type": "frr"}],
            "links": [{"endpoints": ["n1:eth1", "n2:eth1"]}], "tests": [],
            "scenarios": [{"id": "s", "steps": [{"wait_for": dict(WF[wtype], type=wtype, prefix=prefix, expect=exp,
                                                                  timeout=5, interval_s=1, **{"from": "n1"})}]}]}
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            with tempfile.TemporaryDirectory(prefix="hs8-v6w-") as d:
                path = Path(d) / "topology.yaml"
                path.write_text(_json.dumps(topo), encoding="utf-8")   # JSON is YAML
                E._bind_workspace_labs_dir(Path(d))                    # so that validate writes nothing in the tree
                E.cmd_validate(argparse.Namespace(topology=str(path), json=False))
        return "admitted"
    except SystemExit as e:
        return "admitted" if e.code in (0, None) else "exit %s" % e.code
    finally:
        for m, v in labs.items():
            m.LABS_DIR = v


# Leg X2. What the limitations page says still stops a run, on a sonic-vm node.
X2_NO_VALUE = '{"prefix": "10.9.9.0/24", "paths": [{"bestpath": {"overall": true}}]}'
X2_CELLS = {
    "bgp_med_equals": ((("the route is missing", "{}"), ("the route is there without the value", X2_NO_VALUE)), BGP_PFX),
    "bgp_localpref_equals": ((("the route is missing", "{}"), ("the route is there without the value", X2_NO_VALUE)), BGP_PFX),
}


def leg_x2():
    """Leg X2: the stops at exit 2 that the limitations page states. See the header."""
    for cid, (stops, answer) in sorted(X2_CELLS.items()):
        bad = []
        for label, reply in stops:
            for exp in EXPECTS:
                out, _rec = v6_run(cid, "sonic-vm", ModeRT("answer", reply), exp, "10.9.9.0/24")
                test = dict(v6_test(cid, exp, "10.9.9.0/24", node="s1", peer="f1"))
                code, doc = v6_command([test], reply)
                if out != "EXIT(2)" or code != 2 or doc is not None:
                    bad.append((label, exp, out, code, doc is not None))
        ctl = [v6_run(cid, "sonic-vm", ModeRT("answer", answer), exp, "10.9.9.0/24")[0] for exp in EXPECTS]
        check("X2 %s on sonic-vm (%s): the run stops at exit 2 and writes no results.json, under both expects; the control "
              "gives a verdict" % (cid, "; ".join(l for l, _r in stops)), not bad and set(ctl) == {"pass", "fail"},
              "bad=%s control=%s" % (bad[:2], ctl))


# Leg X3. (check, which of its reads, counted from 1): the ways that read may fail that stop the run.
X3_MODES = {"exits 1": CP(1, "", "vtysh: failed"), "empty": CP(0, "", ""), "not JSON": CP(0, "<<not JSON>>", "")}
_ALL, _LOUD = frozenset(X3_MODES), frozenset(("exits 1", "not JSON"))
X3_STOPS = {("bgp_med_equals", 1): _ALL, ("bgp_localpref_equals", 1): _ALL,
            ("bgp_community", 1): {"exits 1"}, ("bgp_as_path", 1): {"exits 1"},
            ("evpn_bgp_session_up", 2): _ALL, ("evpn_vni_route_present", 2): _LOUD,
            ("evpn_mac_route_present", 2): _LOUD, ("evpn_mac_route_absent", 2): _LOUD,
            ("evpn_mac_route_present", 3): {"exits 1"}, ("evpn_mac_route_absent", 3): {"exits 1"}}
X3_NO_ROUTE = {(cid, 3, mode) for cid in ("evpn_mac_route_present", "evpn_mac_route_absent") for mode in ("empty", "not JSON")}
SUMMARY_UP = '{"ipv4Unicast": {"peers": {"10.0.0.2": {"remoteAs": 65002, "state": "Established"}}}}'
X3_GOOD = {"bgp_neighbor": SUMMARY_UP, "bgp_session_up": SUMMARY_UP, "bgp_as_path": BGP_PFX, "bgp_community": BGP_PFX,
           "bgp_med_equals": BGP_PFX, "bgp_localpref_equals": BGP_PFX, "route_advertised_to": ADV_HAS,
           "route_not_advertised_to": ADV_HAS, "route_present": RIB_HAS, "route_absent": RIB_HAS, "route_prefix": RIB_HAS,
           "evpn_bgp_session_up": NEI_NEG, "evpn_vni_route_present": ROUTE_HAS, "evpn_mac_route_present": ROUTE_HAS,
           "evpn_mac_route_absent": ROUTE_HAS}
# What each check looks for, not there. `bgp_med_equals` and `bgp_localpref_equals` have no entry: a missing route
# stops the run by itself (leg X2).
_IDLE = SUMMARY_UP.replace("Established", "Idle")
X3_LACKS = {"bgp_neighbor": _IDLE, "bgp_session_up": _IDLE, "bgp_as_path": "{}", "bgp_community": "{}",
            "route_advertised_to": ADV_NONE, "route_not_advertised_to": ADV_NONE, "route_present": RIB_OTHER,
            "route_absent": RIB_OTHER, "route_prefix": RIB_OTHER, "evpn_bgp_session_up": NEI_ADV,
            "evpn_vni_route_present": ROUTE_OTHER, "evpn_mac_route_present": ROUTE_OTHER,
            "evpn_mac_route_absent": ROUTE_OTHER}


class OneBadRT(ModeRT):
    """Every read answers well, with `answer`, but `bad`, which gives `result` each time it is sent."""

    def __init__(self, cid, answer, bad=None, result=None):
        super().__init__("answer", answer, FIXED.get((cid, "sonic-vm")))
        self.bad, self.result = bad, result

    def exec(self, lab, node, argv, *a, **k):
        if tuple(argv) == self.bad:
            self.calls.append(argv)
            return self.result
        return super().exec(lab, node, argv, *a, **k)


def leg_x3(cells):
    """Leg X3: which failing read stops the run, over every read of every such check. See the header."""
    mine = [(cid, kind) for cid, kind, nt in cells if nt == "sonic-vm" and (kind == "invariant" or cid in X3_GOOD)]
    check("X3 the checks that read routing state on sonic-vm are the %d this leg drives" % len(X3_GOOD),
          {cid for cid, _k in mine} == set(X3_GOOD), sorted({cid for cid, _k in mine} ^ set(X3_GOOD)))
    stops, bad, n = collections.defaultdict(set), [], 0
    runs = []
    for cid, kind in mine:
        for answer in [X3_GOOD[cid]] + ([X3_LACKS[cid]] if cid in X3_LACKS else []):
            good = OneBadRT(cid, answer)
            if {run_test_path(cid, kind, "sonic-vm", good, exp)[0] for exp in EXPECTS} != {"pass", "fail"}:
                bad.append((cid, "control", answer[:40]))
            reads = list(dict.fromkeys(tuple(a) for a in good.calls))
            for i, argv in enumerate(reads, 1):
                for mode, result in X3_MODES.items():
                    outs = {run_test_path(cid, kind, "sonic-vm", OneBadRT(cid, answer, argv, result), exp)[0]
                            for exp in EXPECTS}
                    n += 1
                    if outs == {"EXIT(2)"}:
                        stops[(cid, i)].add(mode)
                        runs.append((cid, answer, argv, result, i, mode))
                    elif outs != ({"pass", "fail"} if (cid, i, mode) in X3_NO_ROUTE else {"fail"}):
                        bad.append((cid, i, mode, sorted(outs)))
    want = {k: set(v) for k, v in X3_STOPS.items()}
    check("X3 the reads that stop the run are exactly the declared ones; every other failed read is a failed record under "
          "both expects (%d cells)" % n, dict(stops) == want and not bad,
          "differ=%s bad=%s" % (sorted(k for k in set(stops) | set(want) if stops.get(k, set()) != want.get(k)), bad[:3]))
    loud = []
    for cid, answer, argv, result, i, mode in runs:
        for exp in EXPECTS:
            said = []
            t = v6_test(cid, exp, "10.9.9.0/24", node="s1", peer="f1")
            code, doc = v6_command([t], rt=OneBadRT(cid, answer, argv, result), ipv4=("10.0.0.2/31", "10.0.0.1/31"), said=said)
            if (code, doc, said) != (2, None, [""]):
                loud.append((cid, i, mode, exp, code, doc is not None, said[0][-60:]))
    others = [(cid, "no link", ADV_HAS, "f2") for cid in ("route_advertised_to", "route_not_advertised_to")]
    others += [(cid, label, reply, "f1") for cid, (x2, _a) in sorted(X2_CELLS.items()) for label, reply in x2]
    for cid, label, reply, peer in others:
        for exp in EXPECTS:
            said = []
            code, doc = v6_command([v6_test(cid, exp, "10.9.9.0/24", node="s1", peer=peer)], reply, said=said)
            if (code, doc, said) != (2, None, [""]):
                loud.append((cid, label, exp, code, doc is not None, said[0][-60:]))
    said = []
    code, doc = v6_command([v6_test("route_present", "pass", "10.9.9.0/24", node="s1")], "<<not JSON>>", said=said)
    check("X3 the whole command on each stop (%d), on leg X2's and on a peer with no link to the node (%d): exit 2, no "
          "results.json, nothing printed; the control, a failed record, is written and printed" % (len(runs), len(others)),
          runs and not loud and code == 1 and doc is not None and "collection failed" in said[0],
          "loud=%s control=%s" % (loud[:3], code))


# Leg ADV's replies: (exit code, output, list_state, the reason; "" for an answer). "device": as a device gave it
# (coverage limit 14); the first is the committed capture.
_NOLIST = "advertisedRoutes not present in advertised-routes json"
ADV_WARNINGS = ("No such neighbor in this view/vrf", "No such neighbor or address family", "Default BGP instance not found")
ADV_DEVICE = ((ROOT / "tests" / "fixtures" / "sonic-4_5d-h1b2" / "h1b2_adv_noneighbor.out").read_text(encoding="utf-8"),
              '{ "warning": "No such neighbor or address family" }', '{ "warning":"Default BGP instance not found" }')
ADV_REPLIES = {
    "device: not a neighbour": (0, ADV_DEVICE[0], "no-list", "%s (device warning: %s)" % (_NOLIST, ADV_WARNINGS[0])),
    "device: not in the family": (0, ADV_DEVICE[1], "no-list", "%s (device warning: %s)" % (_NOLIST, ADV_WARNINGS[1])),
    "device: no BGP": (0, ADV_DEVICE[2], "no-list", "%s (device warning: %s)" % (_NOLIST, ADV_WARNINGS[2])),
    "an empty object": (0, "{}", "no-list", _NOLIST),
    "a JSON list where the list belongs": (0, '{"advertisedRoutes": ["10.9.9.0/24"]}', "no-list", _NOLIST),
    "a key that is no prefix": (0, '{"advertisedRoutes": {"10.9.9.0/24": {}, "not-a-prefix": {}}}', "failed",
                                "advertised route key is not an IPv4 prefix: 'not-a-prefix'"),
    "exit 1, the route in its output": (1, ADV_HAS, "failed", "vtysh exited 1"),
    "text": (0, "<<not JSON>>", "failed", "vtysh output not parseable as JSON"),
    "nothing": (0, "", "failed", "vtysh printed nothing"),
    "a JSON array": (0, "[]", "failed", "vtysh output is not a JSON object"),
    "the route": (0, ADV_HAS, "list", ""), "an empty list": (0, ADV_NONE, "list", ""),
}


K_LOOP = "192.0.2.22"


class SessionRT(ModeRT):
    """An EVPN session, negotiated, at `up`; an idle one at each address of `idle`."""

    def __init__(self, up, idle=()):
        super().__init__("answer", "{}")
        self.up, self.peers = up, {up: "Established", **{i: "Idle" for i in idle}}

    def exec(self, lab, node, argv, *a, **k):
        import json as _json
        self.calls.append(argv)
        cmd = argv[-1]
        if "running-config" in cmd:
            lines = "".join("  neighbor %s activate\n" % p for p in sorted(set(self.peers) | {"10.0.0.2"}))
            return CP(0, RUNCFG_BLOCK.replace("l2vpn evpn\n  neighbor 10.0.0.2 activate\n", "l2vpn evpn\n" + lines), "")
        if "summary" in cmd:
            return CP(0, _json.dumps({"peers": {p: {"remoteAs": 65002, "state": s} for p, s in self.peers.items()}}), "")
        asked = [p for p in self.peers if ("neighbors %s " % p) in cmd]
        cap = {"advertisedAndReceived": True} if asked == [self.up] else {}
        return CP(0, _json.dumps({p: {"neighborCapabilities": {"multiprotocolExtensions": {"l2VpnEvpn": cap}}} for p in asked}), "")


class LateRT(ModeRT):
    """bgpd leaves the first `n` reads sent to it unanswered; the routing table answers throughout."""

    def __init__(self, n, good):
        super().__init__("answer", good, {tuple(NOS_SONIC._RIB_ARGV): RIB_HAS})
        self.left, self.bgp = n, 0

    def exec(self, lab, node, argv, *a, **k):
        if tuple(argv) not in self.fixed:
            self.bgp += 1
            if self.left:
                self.left -= 1
                return CP(1, "", "vtysh: bgpd is not running")
        return super().exec(lab, node, argv, *a, **k)


def leg_k():
    """Leg K: the known defects and limits that the documents state. See the header."""
    got = {}
    linked = {"name": "lab", "nodes": [{"name": "n1"}, {"name": "n2", "type": "frr", "router_id": K_LOOP}, {"name": "n3", "type": "frr"}],
              "links": [{"endpoints": ["n1:eth1", "n2:eth1"], "ipv4": ["10.0.0.1/31", "10.0.0.2/31"]}]}
    apart = dict(linked, links=[{"endpoints": ["n1:eth1", "n3:eth1"], "ipv4": ["10.0.0.1/31", "10.0.0.2/31"]}])
    cases = {"no link": (apart, K_LOOP, ()), "a link": (linked, K_LOOP, ()), "a link, idle": (linked, K_LOOP, ("10.0.0.2",)),
             "control": (linked, "10.0.0.2", ()),
             "no router_id": (dict(linked, nodes=[linked["nodes"][0], {"name": "n2", "type": "frr"}, linked["nodes"][2]]), K_LOOP, ())}
    try:
        for nt in ("frr", "sonic-vm"):
            for label, (topo, up, idle) in cases.items():
                OVERRIDES["topo"] = dict(topo, nodes=[dict(topo["nodes"][0], type=nt)] + topo["nodes"][1:])
                got[(nt, label)] = tuple(f(exp) for f in (
                    lambda e: run_test_path("evpn_bgp_session_up", "invariant", nt, SessionRT(up, idle), e)[0],
                    lambda e: run_wait("evpn_bgp_session_up", nt, SessionRT(up, idle), e)) for exp in EXPECTS)
    finally:
        OVERRIDES.pop("topo", None)
    want = {k: ("fail", "fail") * 2 if k[1] == "no router_id" else ("pass", "fail") * 2 for k in got}
    check("K ADDRESS an EVPN session between loopbacks is seen: evpn_bgp_session_up with expect: fail fails, as a test and in "
          "wait_for, on frr and on sonic-vm; without the peer's router_id in the topology too (row BL-P2-4.5c-353, REQ-PMR-13, -14)",
          len(got) == 10 and got == want, {k: v for k, v in got.items() if v != want[k]})
    prov, naps, nap = E.NOS_PROVIDERS["sonic-vm"], [], NOS_SONIC.time.sleep
    ends, control, after_up = {}, {}, {}
    try:
        NOS_SONIC.time.sleep = naps.append
        rib = LateRT(99, "")
        NOS_SONIC._await_routing_daemon(rib, "lab", "n1", timeout=0)
        for w, good in (("bgp_session_up", SUMMARY_UP), ("route_advertised_to", ADV_HAS)):
            late = LateRT(3, good)
            NOS_SONIC._await_routing_daemon(late, "lab", "n1", timeout=0)
            ends[w] = (late.bgp, run_wait(w, "sonic-vm", late, "pass"), late.bgp)
            late = LateRT(3, good)
            NOS_SONIC._await_routing_daemon(late, "lab", "n1", timeout=0)
            NOS_SONIC._await_bgpd(late, "lab", "n1")
            after_up[w] = (late.bgp, run_wait(w, "sonic-vm", late, "pass"), late.bgp)
            control[w] = run_wait(w, "sonic-vm", LateRT(0, good), "pass")
        polled = LateRT(3, SUMMARY_UP)
        polled_ok = prov.convergence_wait(polled, "lab", "n1", 30, ["10.0.0.2"]) is None and polled.left == 0
    finally:
        NOS_SONIC.time.sleep = nap
    check("K WAIT with the routing table answered and bgpd not yet, the wait for bgpd polls on until it answers, and a wait_for "
          "on bgp_session_up or on route_advertised_to then passes at its first read (row BL-P2-4.5c-320; REQ-PMR-8)",
          after_up == {"bgp_session_up": (4, "pass", 5), "route_advertised_to": (4, "pass", 5)}, "after_up=%s" % after_up)
    check("K WAIT with bgpd silent, a wait_for on bgp_session_up ends at its first read, one on route_advertised_to polls on and "
          "passes, and so does the convergence wait (row BL-P2-4.5c-320; REQ-PMR-33)",
          rib.bgp == 0 and ends == {"bgp_session_up": (0, "RAISE", 1), "route_advertised_to": (0, "pass", 4)}
          and set(control.values()) == {"pass"} and polled_ok,
          "ends=%s control=%s polled=%s" % (ends, control, polled_ok))
    listless = {}
    for nt in ("frr", "sonic-vm"):
        for label, (_rc, reply, _state, _why) in ADV_REPLIES.items():
            if _state == "no-list":
                with own_clock([]):
                    listless[(nt, label)] = [run_wait("route_advertised_to", nt, ModeRT("answer", reply), e) for e in EXPECTS]
    check("K LIST a wait_for on route_advertised_to whose every reply has no list of advertised routes fails, with expect: fail too "
          "(row BL-P2-S1D2-58, REQ-PMR-10)", len(listless) == 10 and all(v == ["RAISE", "RAISE"] for v in listless.values()),
          {k: v for k, v in listless.items() if v != ["RAISE", "RAISE"]})
    there = {"route_present": RIB_HAS, "route_absent": RIB_HAS, "route_advertised_to": ADV_HAS, "route_not_advertised_to": ADV_HAS}
    passes, right, refused = [], [], []
    for nt in ("frr", "sonic-vm"):
        for cid, reply in sorted(there.items()):
            rep, must_not = reply.replace("10.9.9.0", "192.0.2.0"), "pass" if "_not_" in cid or "absent" in cid else "fail"
            for prefix, into in (("192.0.2.0", passes), ("192.0.2.0/24", right)):
                into.append((nt, cid, v6_run(cid, nt, ModeRT("answer", rep), must_not, prefix)[0]))
            node, peer = ("f1", "s1") if nt == "frr" else ("s1", "f1")
            rt, said = ModeRT("answer", rep), []
            code, doc = v6_command([v6_test(cid, must_not, "192.0.2.0", node=node, peer=peer)], rt=rt, said=said)
            refused.append((nt, cid, (code, doc, len(rt.calls), "%s.prefix: '192.0.2.0' has no mask." % cid in said[0])))
    check("K MASK a must-not on 192.0.2.0, which would pass while 192.0.2.0/24 is there, is refused by the command, and with the "
          "mask it fails (%d checks; row BL-P2-4.5c-249, REQ-PMR-1)" % len(refused),
          len(refused) == 8 and all(v == (2, None, 0, True) for *_c, v in refused) and all(v == "pass" for *_c, v in passes)
          and all(v == "fail" for *_c, v in right),
          "refused=%s bare=%s masked=%s" % ([p for p in refused if p[2] != (2, None, 0, True)],
                                            [p for p in passes if p[2] != "pass"], [p for p in right if p[2] != "fail"]))


# The read of a node's session list, which a must-not on advertised routes makes (leg ADDR). Written here, not read from a
# provider, so that a wrong argv in a provider is seen.
SESSIONS_ARGV = ("vtysh", "-c", "show bgp summary json")


class SeqRT(ModeRT):
    """Its reads get `results` in turn; the last one repeats. The session list is no neighbour's read: it answers `{}`, no
    session, and does not count."""

    def __init__(self, results):
        super().__init__("answer", "{}")
        self.results = results

    def exec(self, lab, node, argv, *a, **k):
        if tuple(argv) == SESSIONS_ARGV:
            return CP(0, "{}", "")
        self.calls.append(argv)
        return self.results[min(len(self.calls), len(self.results)) - 1]


@contextlib.contextmanager
def own_clock(naps):
    """time.time() and time.sleep() on a clock that only sleeping moves; `naps` gets each sleep."""
    import time as _time
    real, now = (_time.time, _time.sleep), [1000.0]

    def nap(s):
        naps.append(s)
        now[0] += s
    _time.time, _time.sleep = (lambda: now[0]), nap
    try:
        yield
    finally:
        _time.time, _time.sleep = real


POLL_NONE = dict(X3_MODES, **{"exits 1 with the route in its output": CP(1, ADV_HAS, "vtysh: failed"),
                              "no list": CP(0, ADV_DEVICE[0], ""),
                              "a key that is no prefix": CP(0, ADV_REPLIES["a key that is no prefix"][1], "")})
# (the reads: None is one with no answer; what expect: pass and expect: fail give; how many reads: 6 is the whole window)
POLL_CASES = {"no answer, then the route": ((None, None, ADV_HAS), ("pass", "fail"), 3),
              "no answer, then an empty list": ((None, None, ADV_NONE), ("fail", "pass"), 6),
              "no answer to the end": ((None,), ("RAISE", "RAISE"), 6),
              "an empty list, then no answer to the end": ((ADV_NONE, None), ("RAISE", "RAISE"), 6)}


def leg_poll():
    """Leg POLL: a wait_for on route_advertised_to polls through a read with no answer. See the header."""
    bad, n = [], 0
    for nt in ("frr", "sonic-vm"):
        for how, none in POLL_NONE.items():
            for label, (reads, want, count) in POLL_CASES.items():
                for exp, verdict in zip(EXPECTS, want):
                    rt, said, naps = SeqRT([none if r is None else CP(0, r, "") for r in reads]), [], []
                    with own_clock(naps):
                        got = run_wait("route_advertised_to", nt, rt, exp, said)
                    n += 1
                    told = [s for s in said if s.startswith("wait_for route_advertised_to: collection failed on 'n1': ")]
                    if ((got, len(rt.calls), naps) != (verdict, count, [0.2] * (count - 1)) or len(said) != (verdict == "RAISE")
                            or told != said):
                        bad.append((nt, how, label, exp, got, len(rt.calls), said))
    check("POLL a wait_for on route_advertised_to polls through a read with no answer at its interval, is judged by an answer, "
          "and fails under both expects when its last read gave none (%d waits; REQ-PMR-33, PO-15)" % n, n == 96 and not bad, bad[:3])
    ends = {}
    for wtype in sorted(set(WF) - {"route_advertised_to"}):
        for nt in ("frr", "sonic-vm"):
            if FORMAT.get((wtype, nt)) in ("json", "text"):
                for exp in EXPECTS:
                    rt = ModeRT("rc255")
                    with own_clock([]):
                        ends[(wtype, nt, exp)] = (run_wait(wtype, nt, rt, exp), len(rt.calls))
    check("POLL control: each of the other wait types with a reader ends at its first read with no answer (%d waits; PB-7)" % len(ends),
          len(ends) == 24 and set(ends.values()) == {("RAISE", 1)}, {k: v for k, v in ends.items() if v != ("RAISE", 1)})


ADV_TYPES = ("route_advertised_to", "route_not_advertised_to")
# The two nodes of v6_command's lab, each asked about the other: (node, node type, peer, the neighbour's address).
ADV_NODES = (("f1", "frr", "s1", "10.0.0.1"), ("s1", "sonic-vm", "f1", "10.0.0.0"))
ADV_READERS = {"frr": NOS_FRR, "sonic-vm": NOS_SONIC}


def adv_tests():
    """Every (node, type, expect) of leg ADV as a declared test, by name."""
    return {"%s-%s-%s" % (n, cid, exp): v6_test(cid, exp, "10.9.9.0/24", name="%s-%s-%s" % (n, cid, exp), node=n, peer=p)
            for n, _nt, p, _a in ADV_NODES for cid in ADV_TYPES for exp in EXPECTS}


def adv_scenarios(tests):
    """One scenario per declared test, whose one step runs it, and one per wait: with --keep-going each step has its record."""
    return ([{"id": "run-" + name, "steps": [{"run": name}]} for name in tests]
            + [{"id": "wait-%s-%s" % (n, exp), "steps": [{"wait_for": {
                "type": "route_advertised_to", "from": n, "peer": p, "prefix": "10.9.9.0/24", "expect": exp, "timeout": 1,
                "interval_s": 0.5}}]}
               for n, _nt, p, _a in ADV_NODES for exp in EXPECTS])


def adv_records(doc):
    """The test records of a results.json document, by name: a declared test's, or those of the scenario steps that ran it."""
    ran = [e for e in (doc or {}).get("events") or [] if e.get("type") == "scenario_test_run"]
    return {r["name"]: r for r in ((doc or {}).get("tests") or []) + ran}


def adv_untimed(value):
    """`value` without its times: what must be the same when a record is made twice."""
    if isinstance(value, dict):
        return {k: adv_untimed(v) for k, v in value.items() if not k.endswith("_ms")}
    return [adv_untimed(v) for v in value] if isinstance(value, list) else value


ADV_CMD = "vtysh -c 'show ip bgp neighbor %s advertised-routes json'"
SESSIONS_CMD = "vtysh -c 'show bgp summary json'"


def adv_must_not(cid, exp):
    """Whether a check of the two types is a must-not (LD-H): its pass says that the route is not advertised."""
    return exp == ("pass" if cid == "route_not_advertised_to" else "fail")


def adv_read(address, rc, state, why, prefixes=(), declared=True):
    """One entry of `reads` (the handover's §7.1, ruling 27)."""
    return {"address": address, "cmd": ADV_CMD % address, "declared": declared, "list_state": state, "parse_error": why,
            "prefixes": list(prefixes), "rc": rc}


def adv_sessions(established, rc=0):
    """The key `sessions` of a must-not that read the session list (§7.1); `established` is None where it gave no answer."""
    return {"sessions": {"cmd": SESSIONS_CMD, "established": established, "rc": rc}}


def adv_record_bad(rec, node, address, cid, exp, rc, state, why):
    """What is wrong with one failed record of leg ADV, or "" (the handover's U-14; S1D2-S17-R1)."""
    reason = "neighbor %s: %s" % (address, why)
    want = {"kind": "invariant", "from": node, "expected": exp, "observed": "fail", "verdict": "fail",
            "error": "%s collection failed on '%s': %s" % (cid, node, reason),
            "evidence": {"cmd": ADV_CMD % address, "rc": rc, "parse_error": why, "read_unusable": reason,
                         "reads": [adv_read(address, rc, state, why)], **(adv_sessions([]) if adv_must_not(cid, exp) else {})}}
    wrong = [k for k in want if rec.get(k) != want[k]]
    wrong += ["observed_state"] if rec.get("observed_state") is not None else []
    wrong += ["misuse"] if (rec.get("meta") or {}).get("misuse") else []
    lines = v6_render(dict(rec, src=rec.get("from"), dst=rec.get("to")))
    wrong += ["render"] if not any(ABSENCE in line for line in lines) else []
    return "" if not wrong else "%s: %s" % (rec.get("name"), {k: rec.get(k) for k in wrong})


def leg_adv():
    """Leg ADV: a read of advertised routes that has no list is no answer, and a failed record. See the header."""
    from cassian_nos_types import ObservationRequest
    keys, bad = {"cmd", "rc", "parse_error", "probe_ok", "list_state"}, []
    for label, (rc, out, state, why) in ADV_REPLIES.items():
        got = []
        for nt in ADV_READERS:
            for cid in ADV_TYPES:
                obs = E.NOS_PROVIDERS[nt].collect(SeqRT([CP(rc, out, "")]), "lab", "n1", ObservationRequest(
                    kind=cid, params={"prefix": "10.9.9.0/24", "peer_ip": "10.0.0.2"}))
                got.append((obs.data, obs.evidence))
        data, ev = got[0]
        there = label == "the route"
        if (any(g != got[0] for g in got) or set(ev) != keys or (ev["list_state"], ev["probe_ok"], ev["parse_error"], ev["rc"])
                != (state, state == "list", why, rc)
                or data != {"norm_prefix": "10.9.9.0/24", "present": there, "advertised_prefixes": ["10.9.9.0/24"] if there else []}):
            bad.append((label, got))
    same = [getattr(m, "_advertised_reply", None) for m in ADV_READERS.values()]
    check("ADV READER the two readers give the same data and evidence for the same reply, `list_state`, `probe_ok` and the reason as "
          "§7.3 has them (%d replies; REQ-PMR-10, -12)" % len(ADV_REPLIES),
          not bad and all(same) and len({inspect.getsource(f) for f in same}) == 1, bad[:2])

    tests, bad, bad_step, n, twice = adv_tests(), [], [], 0, []
    silent = {label: r for label, r in ADV_REPLIES.items() if r[2] != "list"}
    for label, (rc, out, state, why) in silent.items():
        rt = lambda: SeqRT([CP(rc, out, "")])  # noqa: E731
        code, doc = v6_command(list(tests.values()), rt=rt())
        recs = adv_records(doc)
        with own_clock([]):
            s_code, s_doc = v6_command(list(tests.values()), rt=rt(), scenarios=adv_scenarios(tests))
        s_recs = adv_records(s_doc)
        steps = {s["id"]: s["steps"] for s in (s_doc or {}).get("scenarios") or []}
        if code != 1 or set(recs) != set(tests):
            bad.append((label, code, sorted(recs)))
        if s_code != 1 or set(s_recs) != set(tests) or len(steps) != len(tests) + 4:
            bad_step.append((label, s_code, sorted(s_recs), len(steps)))
        for node, _nt, _peer, address in ADV_NODES:
            for exp in EXPECTS:
                for cid in ADV_TYPES:
                    name = "%s-%s-%s" % (node, cid, exp)
                    n += 1
                    for got, into in ((recs, bad), (s_recs, bad_step)):
                        wrong = adv_record_bad(got.get(name) or {}, node, address, cid, exp, rc, state, why)
                        if wrong:
                            into.append((label, wrong))
                    if [s.get("verdict") for s in steps.get("run-" + name, ())] != ["fail"]:
                        bad_step.append((label, name, "step"))
                step = (steps.get("wait-%s-%s" % (node, exp)) or [{}])[0]
                if (step.get("verdict"), step.get("error")) != (
                        "fail", "wait_for route_advertised_to: collection failed on '%s': neighbor %s: %s" % (node, address, why)):
                    bad_step.append((label, node, exp, "wait", step.get("verdict"), step.get("error")))
        if label == "device: not a neighbour":
            again = v6_command(list(tests.values()), rt=rt())
            with own_clock([]):
                s_again = v6_command(list(tests.values()), rt=rt(), scenarios=adv_scenarios(tests))
            twice = [(adv_untimed((a or {}).get(k)), adv_untimed((b or {}).get(k)))
                     for a, b, keys in ((doc, again[1], ("tests",)), (s_doc, s_again[1], ("events", "scenarios"))) for k in keys]
    check("ADV TEST a read with no answer is a failed record that names the neighbour and the reason, whatever expect says, and the "
          "command ends at exit 1 (%d records; REQ-PMR-11)" % n, n == 80 and not bad, bad[:2])
    check("ADV STEP so it is in a scenario: the step that runs the test, and the wait at its end", not bad_step, bad_step[:2])
    check("ADV TWICE the records made twice are the same, timing apart (ruling 24)", len(twice) == 3 and all(a and a == b for a, b in twice),
          [k for k, (a, b) in enumerate(twice) if not a or a != b])

    bad = []
    for reply, there in ((ADV_HAS, True), (ADV_NONE, False)):
        code, doc = v6_command(list(tests.values()), reply)
        with own_clock([]):
            s_code, s_doc = v6_command(list(tests.values()), reply, scenarios=adv_scenarios(tests))
        for d in (doc, s_doc):
            if set(adv_records(d)) != set(tests):
                bad.append((reply, sorted(adv_records(d))))
            for r in adv_records(d).values():
                held = there if "-route_advertised_to-" in str(r.get("name")) else not there
                if r.get("verdict") != ("pass" if held == (r.get("expected") == "pass") else "fail") or "read_unusable" in str(r):
                    bad.append((reply, r.get("name"), r.get("verdict")))
        waits = {s["id"]: s["steps"][0]["verdict"] for s in (s_doc or {}).get("scenarios") or [] if s["id"].startswith("wait-")}
        if waits != {"wait-%s-%s" % (nd[0], exp): "pass" if there == (exp == "pass") else "fail" for nd in ADV_NODES for exp in EXPECTS}:
            bad.append((reply, waits))
        waits = [s["steps"][0]["meta"] for s in (s_doc or {}).get("scenarios") or [] if s["id"].startswith("wait-")]
        for ev in [r["evidence"] for d in (doc, s_doc) for r in adv_records(d).values()] + [m["evidence"] for m in waits]:
            if "list_state" in ev or [e["list_state"] for e in ev.get("reads") or ()] != ["list"]:
                bad.append((reply, "list_state", ev))
        bad += [(reply, "probe_ok") for d in (doc, s_doc) if "probe_ok" in str(d) or not d]
        if (code, s_code) != (1, 1):
            bad.append((reply, code, s_code))
    check("ADV ANSWER a list, an empty one too, keeps its verdict in every form; no record holds `probe_ok`, and `list_state` stands "
          "in the entry of its read alone (PB-5; REQ-PMR-12)", not bad, bad[:3])

    obeys = {}
    for says, reply in ((("list", [], ""), "{}"), (("no-list", [], "the stand-in's word"), ADV_HAS)):
        kept = {m: getattr(m, "_advertised_reply", None) for m in ADV_READERS.values()}
        try:
            for m in kept:
                m._advertised_reply = lambda rc, out, says=says: says
            for nt in ADV_READERS:
                with own_clock([]):
                    obeys[(says[0], nt)] = (tuple(v6_run(cid, nt, ModeRT("answer", reply), exp, "10.9.9.0/24")[0]
                                                  for cid in ADV_TYPES for exp in EXPECTS),
                                            tuple(run_wait("route_advertised_to", nt, ModeRT("answer", reply), exp) for exp in EXPECTS))
        finally:
            for m, f in kept.items():
                m._advertised_reply = f
    want = {"list": (("fail", "pass", "pass", "fail"), ("fail", "pass")), "no-list": (("fail",) * 4, ("RAISE", "RAISE"))}
    check("ADV OBEYS core takes the reader's word against the reply, both ways (REQ-PMR-12)",
          len(obeys) == 4 and all(v == want[k[0]] for k, v in obeys.items()), {k: v for k, v in obeys.items() if v != want[k[0]]})

    bad = []
    for cid in ADV_TYPES:
        for exp in EXPECTS:
            rt = ModeRT("answer", ADV_HAS)
            out, rec = v6_run(cid, "nft-fw", rt, exp, "10.9.9.0/24")
            if (out, rt.calls, rec.get("verdict"), rec["meta"].get("misuse")) != ("EXIT(2)", [], "fail", True):
                bad.append((cid, exp, out, rt.calls, rec.get("verdict"), rec["meta"]))
    check("ADV UNDECLARED on a node type that does not declare the two types, no read is sent and the evaluation stops at exit 2 "
          "(BL-P2-4.5c-44; PB-10)", not bad, bad[:2])


# Leg ADDR (PO-17). The links between f1 and s1 (f1's address, s1's address), and the router_ids; f2 has a link only in addr_third.
ADDR_LINKS = {"low": ("10.0.0.0/31", "10.0.0.1/31"), "high": ("10.0.0.2/31", "10.0.0.3/31"),
              "eight": ("10.0.0.8/31", "10.0.0.9/31"), "ten": ("10.0.0.10/31", "10.0.0.11/31")}
ADDR_IDS = {"f1": "192.0.2.11", "s1": "192.0.2.12", "f2": "192.0.2.13"}
# Neighbours of both nodes that are not the peer: four that the topology gives no node, one of them an interface name
# (BGP unnumbered), and f2.
ADDR_FAR = {"far": "198.51.100.9", "far ten": "198.51.100.10", "near": "10.0.0.77", "unnumbered": "eth7", "f2": ADDR_IDS["f2"]}
# Other addresses of the peer, each on a link that it has with f2 (PMR-S4-R2). The topology gives "both" to f2 as well, on
# f2's link with the other node.
ADDR_THIRD = {"third": {"f1": "10.0.1.5", "s1": "10.0.1.3"}, "third ten": {"f1": "10.0.1.15", "s1": "10.0.1.11"},
              "both": {"f1": "10.0.1.7", "s1": "10.0.1.9"}}
_ADDR_OTHER = '{"advertisedRoutes": {"%s": {"prefix": "%s"}}}'
# What a neighbour's read gives: (exit status, reply, list_state, reason, prefixes).
ADDR_SAYS = {"route": (0, ADV_HAS, "list", "", ["10.9.9.0/24"]), "none": (0, ADV_NONE, "list", "", []),
             "other": (0, _ADDR_OTHER % (("10.8.8.0/24",) * 2), "list", "", ["10.8.8.0/24"]),
             "another": (0, _ADDR_OTHER % (("10.7.7.0/24",) * 2), "list", "", ["10.7.7.0/24"]),
             "idle": (0, ADV_DEVICE[0], "no-list", ADV_REPLIES["device: not a neighbour"][3], []),
             "failed": (1, "", "failed", "vtysh exited 1", [])}
# A network: (its links in the file's order, whether the nodes have a router_id, what the read toward each of the peer's
# addresses gives, in the order of the reads, is the route advertised (None: no answer), the read that decides).
ADDR_CASES = {
    "one link, the session on it, the route": (("low",), True, (("low", "route"), ("id", "idle")), True, "low"),
    "one link, the session on it, not the route": (("low",), True, (("low", "none"), ("id", "idle")), False, "low"),
    "two links, the higher listed first and the session on it, the route":
        (("high", "low"), True, (("low", "idle"), ("high", "route"), ("id", "idle")), True, "high"),
    "two links, the higher listed first, not the route":
        (("high", "low"), True, (("low", "idle"), ("high", "none"), ("id", "idle")), False, "high"),
    "a session on each link, the export filter missing on the second":
        (("low", "high"), True, (("low", "none"), ("high", "route"), ("id", "idle")), True, "high"),
    "a session on each link, the export filter missing on the first":
        (("low", "high"), True, (("low", "route"), ("high", "none"), ("id", "idle")), True, "low"),
    "a session on each link, the route on neither":
        (("low", "high"), True, (("low", "other"), ("high", "another"), ("id", "idle")), False, "low"),
    "one link, the session between the loopbacks, the route": (("low",), True, (("low", "idle"), ("id", "route")), True, "id"),
    "one link, the session between the loopbacks, not the route": (("low",), True, (("low", "idle"), ("id", "none")), False, "id"),
    "no link, the session between the loopbacks, the route": ((), True, (("id", "route"),), True, "id"),
    "no link, no session": ((), True, (("id", "idle"),), None, "id"),
    "no router_id, two links, the route on the higher": (("low", "high"), False, (("low", "none"), ("high", "route")), True, "high"),
    "no session at any address": (("low", "high"), True, (("low", "idle"), ("high", "idle"), ("id", "idle")), None, "low"),
    "a failed read beside a list without the route":
        (("low", "high"), True, (("low", "none"), ("high", "failed"), ("id", "idle")), None, "high"),
    "a failed read after an address with no session, no list":
        (("low", "high"), False, (("low", "idle"), ("high", "failed")), None, "high"),
    "a failed read beside a list with the route":
        (("low", "high"), True, (("low", "failed"), ("high", "route"), ("id", "failed")), True, "high"),
    "read in the order of the addresses' text": (("eight", "ten"), True, (("ten", "none"), ("eight", "route"), ("id", "idle")), True, "eight"),
}
# WI-7. One link with the session on it and not the route, or no session with the peer at all; and beside it other sessions of
# the node: {neighbour: (what its read gives, its state)}, or, for a session list that is no such list, (exit status, output,
# reason; "" where the output is an answer). Then what a must-not finds, and the read that decides it ("list": the session
# list). What a must-pass finds is the peer's own two entries, whatever the other sessions are.
_ADDR_ON, _ADDR_NO = (("low",), True, (("low", "none"), ("id", "idle"))), (("low",), True, (("low", "idle"), ("id", "idle")))
_ADDR_FAMILY = '{"%s": {"peers": {"198.51.100.9": {"state": "Established"}}}}'
_HAS, _NOT = ("route", "Established"), ("none", "Established")
ADDR_FAR_CASES = {
    "another address of the peer, the route": (_ADDR_ON, False, "low", {"third": _HAS}, True, "third"),
    "another address of the peer, not the route": (_ADDR_ON, False, "low", {"third": ("other", "Established")}, False, "low"),
    "another address of the peer, the session down": (_ADDR_ON, False, "low", {"third": ("route", "Active")}, False, "low"),
    "another address of the peer that is f2's too, the route": (_ADDR_ON, False, "low", {"both": _HAS}, False, "low"),
    "two other addresses of the peer, the route on both, in the order of their text":
        (_ADDR_ON, False, "low", {"third": _HAS, "third ten": _HAS}, True, "third ten"),
    "another address of the peer, a failed read": (_ADDR_ON, False, "low", {"third": ("failed", "Established")}, None, "third"),
    "another address of the peer, a reply without a list": (_ADDR_ON, False, "low", {"third": ("idle", "Established")}, None, "third"),
    "two other addresses of the peer, a failed read at one, the route at the other":
        (_ADDR_ON, False, "low", {"third ten": ("failed", "Established"), "third": _HAS}, True, "third"),
    "no session at the peer's declared addresses, one at another, the route": (_ADDR_NO, None, "low", {"third": _HAS}, True, "third"),
    "no session at the peer's declared addresses, one at another, not the route": (_ADDR_NO, None, "low", {"third": _NOT}, False, "third"),
    "a failed read at the peer, a session at another address of it, not the route":
        ((("low",), True, (("low", "failed"), ("id", "idle"))), None, "low", {"third": _NOT}, None, "low"),
    "the route at another address of the peer, and at one no node holds": (_ADDR_ON, False, "low", {"near": _HAS, "third": _HAS}, True, "third"),
    "another address of the peer without the route, and one no node holds with it":
        (_ADDR_ON, False, "low", {"near": _HAS, "third": _NOT}, True, "near"),
    "a failed read at another address of the peer, the route at one no node holds":
        (_ADDR_ON, False, "low", {"near": _HAS, "third": ("failed", "Established")}, True, "near"),
    "a reply without a list at another address of the peer, and at one no node holds":
        (_ADDR_ON, False, "low", {"near": ("idle", "Established"), "third": ("idle", "Established")}, None, "third"),
    "an address no node holds, the route": (_ADDR_ON, False, "low", {"far": _HAS}, True, "far"),
    "an address no node holds, not the route": (_ADDR_ON, False, "low", {"far": ("other", "Established")}, False, "low"),
    "an interface name, the route": (_ADDR_ON, False, "low", {"unnumbered": _HAS}, True, "unnumbered"),
    "an interface name, not the route": (_ADDR_ON, False, "low", {"unnumbered": _NOT}, False, "low"),
    "an address no node holds, the session down": (_ADDR_ON, False, "low", {"far": ("route", "Active")}, False, "low"),
    "another declared node, the route": (_ADDR_ON, False, "low", {"f2": _HAS}, False, "low"),
    "two addresses no node holds, the route on both, in the order of their text":
        (_ADDR_ON, False, "low", {"far": _HAS, "far ten": _HAS}, True, "far ten"),
    "two addresses no node holds, the route on the second":
        (_ADDR_ON, False, "low", {"far": _HAS, "far ten": _NOT}, True, "far"),
    "an address no node holds, a failed read": (_ADDR_ON, False, "low", {"far": ("failed", "Established")}, None, "far"),
    "an address no node holds, a reply without a list": (_ADDR_ON, False, "low", {"far": ("idle", "Established")}, None, "far"),
    "a reply without a list, then a failed read":
        (_ADDR_ON, False, "low", {"far ten": ("idle", "Established"), "far": ("failed", "Established")}, None, "far"),
    "a failed read at one, the route at the other":
        (_ADDR_ON, False, "low", {"far ten": ("failed", "Established"), "far": _HAS}, True, "far"),
    "no session with the peer, an address no node holds, the route":
        (_ADDR_NO, None, "low", {"far": _HAS}, True, "far"),
    "no session with the peer, an address no node holds, not the route":
        (_ADDR_NO, None, "low", {"far": _NOT}, None, "low"),
    "a failed read at the peer, an address no node holds, the route":
        ((("low",), True, (("low", "failed"), ("id", "idle"))), None, "low", {"far": _HAS}, True, "far"),
    "a failed read at the peer, and at an address no node holds":
        ((("low",), True, (("low", "failed"), ("id", "idle"))), None, "low", {"far": ("failed", "Established")}, None, "low"),
    "a session list that is {}": (_ADDR_ON, False, "low", (0, "{}", ""), False, "low"),
    "a session list with the EVPN family only": (_ADDR_ON, False, "low", (0, _ADDR_FAMILY % "l2VpnEvpn", ""), False, "low"),
    "a session list of the IPv4 family with no peer": (_ADDR_ON, False, "low", (0, '{"ipv4Unicast": {"peers": {}}}', ""), False, "low"),
    "a session list that prints nothing": (_ADDR_ON, False, "low", (0, "", "vtysh printed nothing"), None, "list"),
    "a session list that exits 1": (_ADDR_ON, False, "low", (1, "bgpd is not running", "vtysh exited 1"), None, "list"),
    "a session list that is text": (_ADDR_ON, False, "low", (0, "% Unknown command", "vtysh output not parseable as JSON"), None, "list"),
    "a session list that is a JSON array": (_ADDR_ON, False, "low", (0, "[]", "vtysh output is not a JSON object"), None, "list"),
    "a session list whose family has no peers":
        (_ADDR_ON, False, "low", (0, '{"ipv4Unicast": {}}', "the IPv4 unicast family of the BGP summary has no list of peers"), None, "list"),
    "a session list with a peer without a state":
        (_ADDR_ON, False, "low", (0, '{"ipv4Unicast": {"peers": {"198.51.100.9": {}}}}',
                                  "the BGP summary gives no state for the peer '198.51.100.9'"), None, "list"),
    "no answer from the session list, a failed read at the peer":
        ((("low",), True, (("low", "failed"), ("id", "idle"))), None, "low", (0, "", "vtysh printed nothing"), None, "low"),
    "no answer from the session list, no session with the peer": (_ADDR_NO, None, "low", (0, "", "vtysh printed nothing"), None, "list"),
}


def addr_at(node, where):
    """The address of `node` at `where`: on that link, or its router_id; one of its others; or the neighbour of ADDR_FAR by
    that name."""
    if where in ADDR_THIRD:
        return ADDR_THIRD[where][node]
    return ADDR_FAR.get(where) or (ADDR_IDS[node] if where == "id" else ADDR_LINKS[where][node == "s1"].split("/")[0])


def addr_third(far):
    """The links with f2 that give each node the other addresses that `far` names, and f2 those that are its own too."""
    out = []
    for where in [w for w in ADDR_THIRD if not isinstance(far, tuple) and w in far]:
        for node, other in (("f1", "s1"), ("s1", "f1")):
            pairs = [(node, ADDR_THIRD[where][node], False)] + ([(other, ADDR_THIRD[where][node], True)] if where == "both" else [])
            for end, address, theirs in pairs:   # the address before it, in the same /31, is the link's other end
                ends, k = ["%s/31" % address, "%s/31" % (ipaddress.ip_address(address) - 1)], 30 + len(out)
                out.append({"endpoints": ["%s:eth%d" % (end, k), "f2:eth%d" % k], "ipv4": ends[::-1] if theirs else ends})
    return out


def addr_case(label):
    """One network: (links, ids, says, other sessions, {is it a must-not: (is the route advertised, the read that decides)})."""
    if label in ADDR_CASES:
        links, ids, says, there, decides = ADDR_CASES[label]
        return links, ids, says, {}, {True: (there, decides), False: (there, decides)}
    (links, ids, says), there, decides, far, m_there, m_decides = ADDR_FAR_CASES[label]
    return links, ids, says, far, {False: (there, decides), True: (m_there, m_decides)}


def addr_list(case, peer):
    """The session list of the node whose peer is `peer`: (exit status, output, the Established neighbours or None, reason)."""
    _links, _ids, says, far, _finds = case
    if isinstance(far, tuple):
        return far[0], far[1], None if far[2] else [], far[2]
    states = dict({addr_at(peer, w): "Established" for w, k in says if k != "idle"}, **{addr_at(peer, w): v[1] for w, v in far.items()})
    # The EVPN family's list beside it holds a session of its own, at an address no node holds: it is not the IPv4 family's.
    out = json.dumps({"ipv4Unicast": {"peers": {a: {"state": st} for a, st in states.items()}},
                      "l2VpnEvpn": {"peers": {"203.0.113.77": {"state": "Established"}}}})
    return 0, out, sorted(a for a, st in states.items() if st == "Established"), ""


class AddrRT(ModeRT):
    """Each neighbour's advertised-routes read, and each node's session list, gets the reply of `case`; `asked` lists them."""

    def __init__(self, case):
        super().__init__("answer", "{}")
        _links, _ids, says, far, _finds = case
        self.says = {addr_at(p, w): ADDR_SAYS[k] for p in ("f1", "s1") for w, k in says}
        self.says.update({addr_at(p, w): ADDR_SAYS[v[0]] for p in ("f1", "s1") for w, v in far.items()} if isinstance(far, dict) else {})
        self.lists, self.asked = {n: addr_list(case, p) for n, _nt, p, _a in ADV_NODES}, []

    def exec(self, lab, node, argv, *a, **k):
        if tuple(argv) == SESSIONS_ARGV:
            self.asked.append((node, "list"))
            return CP(self.lists[node][0], self.lists[node][1], "")
        m = re.search(r"neighbor (\S+) advertised-routes", argv[-1])
        if not m:
            return super().exec(lab, node, argv, *a, **k)
        self.asked.append((node, m[1]))
        return CP(*self.says.get(m[1], ADDR_SAYS["idle"])[:2], "")   # as a device: no neighbour there, no list


def addr_want(case, node, peer, cid, exp):
    """What the handover's §7.1 has for one check: (verdict, error, evidence, observed_state), what it reads, and the finding
    a wait records: (present, the peer's own prefixes, the undeclared address or None)."""
    _links, _ids, says, far, finds = case
    must_not = adv_must_not(cid, exp)
    there, decides = finds[must_not]
    reads = [adv_read(addr_at(peer, w), ADDR_SAYS[k][0], *ADDR_SAYS[k][2:]) for w, k in says]
    more, asked, found = {}, [e["address"] for e in reads], lambda: any("10.9.9.0/24" in e["prefixes"] for e in reads)
    if must_not and not found():
        rc, _out, up, why = addr_list(case, peer)
        more, asked = adv_sessions(up, rc), asked + ["list"]
        there_is = {w: addr_at(peer, w) for w, v in far.items() if v[1] == "Established"} if isinstance(far, dict) else {}
        for theirs, wheres in ((True, ("third", "third ten")), (False, ("far", "far ten", "near", "unnumbered"))):
            if theirs or not found():
                for w in sorted((w for w in wheres if w in there_is), key=there_is.get):
                    reads.append(adv_read(there_is[w], ADDR_SAYS[far[w][0]][0], *ADDR_SAYS[far[w][0]][2:], declared=theirs))
                    asked.append(there_is[w])
    own_prefixes = sorted({p for e in reads if e["declared"] for p in e["prefixes"]})
    own = (dict(cmd=SESSIONS_CMD, rc=rc, parse_error=why, prefixes=[]) if decides == "list"
           else next(e for e in reads if e["address"] == addr_at(peer, decides)))
    undeclared = own["address"] if there and not own["declared"] else None
    said = (bool(there), own_prefixes, undeclared)
    if there is None:
        reason = "%s: %s" % ("session list" if decides == "list" else "neighbor " + own["address"], own["parse_error"])
        return (("fail", "%s collection failed on '%s': %s" % (cid, node, reason),
                 {"cmd": own["cmd"], "rc": own["rc"], "parse_error": own["parse_error"], "read_unusable": reason, "reads": reads, **more},
                 None), asked, said)
    seen = "pass" if there == (cid == "route_advertised_to") else "fail"
    ev = {"cmd": own["cmd"], "rc": own["rc"], "prefixes": own["prefixes"], "reads": reads, **more}
    if seen == exp:
        return ("pass", "", ev, None), asked, said
    rows = own_prefixes if cid == "route_advertised_to" else ["10.9.9.0/24"] if there and not undeclared else []
    state = {"type": cid, "prefix": "10.9.9.0/24", "peer": peer, "source_node": node, "advertised_routes": [
        {"prefix": p, "next_hop": "", "protocol": "", "metric": None, "as_path": ""} for p in rows]}
    state.update({"none_advertised": not rows} if cid == "route_advertised_to" else {})
    state.update({"undeclared_address": undeclared} if undeclared else {})
    return ("fail", "%s mismatch (expected %s, observed %s)" % (cid, exp, seen) + (ADDR_SAID % undeclared if undeclared else ""),
            ev, state), asked, said


ADDR_SAID = ": advertised to %s, which the topology gives no node"


def leg_addr():
    """Leg ADDR: the two advertised-routes checks read every declared address of the peer, and a must-not reads the node's
    other sessions. See the header."""
    tests, bad, bad_step, bad_wait, bad_reads, n, twice, named = adv_tests(), [], [], [], [], 0, [], 0
    labels = list(ADDR_CASES) + list(ADDR_FAR_CASES)
    for label in labels:
        case = addr_case(label)
        links, ids = case[:2]
        kw = {"links": [ADDR_LINKS[k] for k in links], "ids": ADDR_IDS if ids else {}, "third": addr_third(case[3])}
        run = lambda r, **more: v6_command(list(tests.values()), rt=r, **kw, **more)  # noqa: E731
        asked = AddrRT(case)
        code, doc = run(asked)
        with own_clock([]):
            s_code, s_doc = run(AddrRT(case), scenarios=adv_scenarios(tests))
        steps = {s["id"]: s["steps"][0] for s in (s_doc or {}).get("scenarios") or []}
        if (code, s_code) != (1, 1):
            bad.append((label, code, s_code))
        order = []
        for node, _nt, peer, _a in ADV_NODES:
            for cid in ADV_TYPES:
                for exp in EXPECTS:
                    name, (want, reads, _said) = "%s-%s-%s" % (node, cid, exp), addr_want(case, node, peer, cid, exp)
                    n += 1
                    named += "which the topology gives no node" in want[1]
                    order += [(node, r) for r in reads]
                    for d, into in ((doc, bad), (s_doc, bad_step)):
                        rec = adv_records(d).get(name) or {}
                        got = tuple(rec.get(k) for k in ("verdict", "error", "evidence", "observed_state"))
                        if got != want:
                            into.append((label, name, got, want))
                    if (steps.get("run-" + name) or {}).get("verdict") != want[0]:
                        bad_step.append((label, name, "step"))
            for exp in EXPECTS:
                want, _reads, (there, prefixes, undeclared) = addr_want(case, node, peer, "route_advertised_to", exp)
                step = steps.get("wait-%s-%s" % (node, exp)) or {}
                if "read_unusable" in want[2]:
                    got, wanted = (step.get("verdict"), step.get("error")), (
                        "fail", "wait_for route_advertised_to: collection failed on '%s': %s" % (node, want[2]["read_unusable"]))
                else:
                    state = dict({"norm_prefix": "10.9.9.0/24", "present": there, "advertised_prefixes": prefixes},
                                 **({"undeclared_address": undeclared} if undeclared else {}))
                    got = (step.get("verdict"), step.get("error"), (step.get("meta") or {}).get("evidence"))
                    wanted = (want[0], want[1] if undeclared else None, dict(want[2], parse_error="", observed_state=state))
                if got != wanted:
                    bad_wait.append((label, node, exp, got, wanted))
        if asked.asked != order:
            bad_reads.append((label, asked.asked, order))
        if label in ("a session on each link, the route on neither", "an address no node holds, the route",
                     "another address of the peer, the route"):
            again = run(AddrRT(case))
            with own_clock([]):
                s_again = run(AddrRT(case), scenarios=adv_scenarios(tests))
            twice += [(adv_untimed((a or {}).get(k)), adv_untimed((b or {}).get(k)))
                      for a, b, keys in ((doc, again[1], ("tests",)), (s_doc, s_again[1], ("events", "scenarios"))) for k in keys]
    check("ADDR TEST the route counts as advertised if any declared address of the peer has it, and against a must-not if a session "
          "at another address of the peer, or at one the topology gives no node, has it; no answer where one is needed is a failure; "
          "the record is §7.1's (%d networks, %d records, %d of them name an address of no node; REQ-PMR-35 to -38; PMR-S4-R2)"
          % (len(labels), n, named), (len(ADDR_CASES), len(ADDR_FAR_CASES), n, named) == (17, 42, 472, 36) and not bad, bad[:2])
    check("ADDR STEP so it is in a scenario step", not bad_step, bad_step[:2])
    check("ADDR WAIT so it is in a wait_for, whose reason names the read, and whose error names such an address (B20, B24, U-14, U-15)",
          not bad_wait, bad_wait[:2])
    check("ADDR READS each check reads toward each declared address, in the order of their text; a must-not that found no route there "
          "then reads the session list, toward each session at another address of the peer and, with no route there either, toward "
          "each at an address the topology gives no node; no other read (B17, B23; DS-1, DS-8; PMR-S4-R2)", not bad_reads, bad_reads[:2])
    check("ADDR TWICE the records made twice are the same, timing apart (ruling 24)", len(twice) == 9 and all(a and a == b for a, b in twice),
          [k for k, (a, b) in enumerate(twice) if not a or a != b])

    from cassian_nos_types import ObservationRequest
    same, got = [getattr(m, "_established_sessions", None) for m in ADV_READERS.values()], {}
    for label in labels:
        for nt in ADV_READERS:
            rt = AddrRT(addr_case(label))
            obs = E.NOS_PROVIDERS[nt].collect(rt, "lab", "f1", ObservationRequest(kind=ADV_TYPES[0], params={"prefix": "10.9.9.0/24", "sessions": True}))
            rc, _out, up, why = addr_list(addr_case(label), "s1")
            if (obs.data, obs.evidence, rt.asked) != ({"established": up or []}, {"cmd": SESSIONS_CMD, "rc": rc, "parse_error": why,
                                                                                 "probe_ok": not why}, [("f1", "list")]):
                got[(label, nt)] = (obs.data, obs.evidence, rt.asked)
    check("ADDR LIST the two readers give the same session list for the same reply, by the same text: the IPv4 unicast family's own "
          "(LD-I; ruling 32)", not got and all(same) and len({inspect.getsource(f) for f in same}) == 1, got)

    # Ruling 33: s1 holds 192.0.2.77, which only its config_db.json names, and f1 has a session with it there. f1 advertises
    # the route to s1, as it may, and not to f2: the must-not toward f2 is right.
    import tempfile
    with tempfile.TemporaryDirectory(prefix="hs8-addr-") as tmp:
        config = Path(tmp) / "config_db.json"
        config.write_text(json.dumps({"DEVICE_METADATA": {"localhost": {"hostname": "s1"}},
                                      "LOOPBACK_INTERFACE": {"Loopback0|192.0.2.77/32": {}}}), encoding="utf-8")
        found = {}
        for named_, rid in (("in config_db.json only", None), ("as its router_id too", "192.0.2.77")):
            rt = AddrRT(addr_case("no link, the session between the loopbacks, the route"))
            rt.says = {ADDR_IDS["f2"]: ADDR_SAYS["none"], "192.0.2.77": ADDR_SAYS["route"], "10.0.0.1": ADDR_SAYS["idle"]}
            rt.lists = {"f1": (0, json.dumps({"ipv4Unicast": {"peers": {ADDR_IDS["f2"]: {"state": "Established"},
                                                                         "192.0.2.77": {"state": "Established"}}}}))}
            code, doc = v6_command(
                [v6_test("route_not_advertised_to", "pass", "10.9.9.0/24", name="right", node="f1", peer="f2"),
                 v6_test("route_not_advertised_to", "pass", "10.9.9.0/24", name="wrong", node="f1", peer="s1"),
                 v6_test("route_advertised_to", "pass", "10.9.9.0/24", name="there", node="f1", peer="s1")], rt=rt,
                ids=dict({"f2": ADDR_IDS["f2"]}, **({"s1": rid} if rid else {})),
                more={"s1": {"sonic_mode": "preconfigured", "sonic_config_db": str(config)}})
            found[named_] = {k: (r.get("verdict"), (r.get("observed_state") or {}).get("undeclared_address"))
                             for k, r in adv_records(doc).items()}
    check("ADDR CONFIG an address that only a config_db.json names counts as undeclared: it can fail a right must-not, and does not "
          "pass a wrong one; with the node's router_id in the topology it is judged as declared (ruling 33)",
          found == {"in config_db.json only": {"right": ("fail", "192.0.2.77"), "wrong": ("fail", "192.0.2.77"), "there": ("fail", None)},
                    "as its router_id too": {"right": ("pass", None), "wrong": ("fail", None), "there": ("pass", None)}}, found)

    rt, said = AddrRT(((), False, (), {}, {})), []
    code, doc = v6_command(list(tests.values()), rt=rt, links=(), said=said)
    with own_clock([]):
        s_code, s_doc = v6_command([], rt=rt, links=(), scenarios=adv_scenarios(tests)[len(tests):])
    errors = {s["steps"][0]["error"] for s in (s_doc or {}).get("scenarios") or []}
    want = {"wait_for route_advertised_to: unsupported peer mapping for node='%s' peer='%s' (no direct IPv4 link)" % (nd, p)
            for nd, _nt, p, _a in ADV_NODES}
    check("ADDR NOWHERE a peer with no addressed link and no router_id keeps today's stop: exit 2 and no results.json, a wait_for "
          "that fails with today's text, and no read (B22; LD-G)",
          (code, doc, s_code, errors, rt.asked) == (2, None, 1, want, []), (code, doc and sorted(doc), s_code, errors, rt.asked))

    out = {}
    for links in (("low", "high"), ("high", "low")):
        topo = {"name": "gen", "nodes": [dict({"name": x, "type": ty, "asn": a, "router_id": ADDR_IDS[x],
                                               "bgp": {"neighbors": [{"peer": q, "remote_as": b}]}})
                                         for x, ty, a, q, b in (("f1", "frr", 65001, "s1", 65002), ("s1", "sonic-vm", 65002, "f1", 65001))],
                "links": [{"endpoints": ["f1:eth%d" % k, "s1:eth%d" % k], "ipv4": list(ADDR_LINKS[w])} for k, w in enumerate(links, 1)]}
        topo = M.resolve_topology(topo, topo_path=None)
        f1, s1 = topo["nodes"]
        conf = M.gen_frr_conf(f1, topo)
        table = NOS_SONIC.gen_node_config(s1, topo, {"port_order": ("Ethernet0", "Ethernet4")})["config_db.json"]["BGP_NEIGHBOR"]
        out[links] = (sorted(set(re.findall(r"neighbor (\S+) remote-as", conf))), sorted(table))
    check("ADDR GENERATOR one session with a peer, on the link the file lists first, on frr and on sonic-vm: unchanged (REQ-PMR-39; B21)",
          out == {("low", "high"): (["10.0.0.1"], ["10.0.0.0"]), ("high", "low"): (["10.0.0.3"], ["10.0.0.2"])}, out)


def main():
    cells = implemented_cells()
    keys = {(cid, nt) for cid, _k, nt in cells}
    missing = sorted(keys - set(FORMAT))
    stale = sorted(set(FORMAT) - keys)
    bad = sorted(k for k, v in FORMAT.items() if v not in MODES)
    check("F FORMAT declares exactly the %d implemented cells (catalogue)" % len(keys),
          not missing and not stale and not bad, "missing=%s stale=%s bad=%s" % (missing, stale, bad))
    wt = wait_types()
    check("W wait_for_predicate's types are the types this proof drives", wt == set(WF),
          "engine=%s proof=%s" % (sorted(wt), sorted(WF)))

    silent, loud, failed, gaps, records = sweep()
    check("S/W no cell passes on a read that produced no answer (test path and wait_for)", not silent,
          "silent=%s" % silent[:6])
    check("S/W the harness drives every cell", not gaps, "gaps=%s" % gaps[:6])
    print("    counts: fail=%d loud=%s silent=%d gaps=%d" % (failed, dict(loud), len(silent), len(gaps)))

    no_key = [c for c, _k, r in records if "read_unusable" not in (r.get("evidence") or {})]
    check("U every test-path cell recorded fail carries evidence read_unusable", not no_key and records,
          "fail records=%d without the key=%s" % (len(records), no_key[:6]))

    diffs, keyed, unjudged, n, judged = [], [], [], 0, collections.Counter()
    a_stale = sorted(k for k in ANSWERS if FORMAT.get(k) not in ("json", "text"))
    for cid, kind, nt in cells:
        fmt = FORMAT.get((cid, nt))
        if fmt not in ("json", "text"):
            continue
        verdicts = set()
        for answer in answers(cid, nt, fmt):
            for exp in EXPECTS:
                live, rec = run_test_path(cid, kind, nt, ModeRT("answer", answer, FIXED.get((cid, nt))), exp)
                OVERRIDES["_read_unusable"] = lambda read_ok, evidence: None
                try:
                    mut, _ = run_test_path(cid, kind, nt, ModeRT("answer", answer, FIXED.get((cid, nt))), exp)
                finally:
                    OVERRIDES.pop("_read_unusable", None)
                n += 1
                judged[live.split("(")[0]] += 1
                if live in ("pass", "fail"):
                    verdicts.add(live)
                if live != mut:
                    diffs.append(("test", cid, nt, answer[:20], exp, live, mut))
                if "read_unusable" in (rec.get("evidence") or {}):
                    keyed.append(("test", cid, nt, answer[:20], exp))
        if not verdicts:
            unjudged.append(("test", cid, nt))
    for wtype in sorted(wt):
        for nt in [x["type"] for x in C._node_types()]:
            fmt = FORMAT.get((wtype, nt))
            if fmt not in ("json", "text"):
                continue
            verdicts = set()
            for answer in answers(wtype, nt, fmt):
                for exp in EXPECTS:
                    live = run_wait(wtype, nt, ModeRT("answer", answer, FIXED.get((wtype, nt))), exp)
                    OVERRIDES["_read_unusable"] = lambda read_ok, evidence: None
                    try:
                        mut = run_wait(wtype, nt, ModeRT("answer", answer, FIXED.get((wtype, nt))), exp)
                    finally:
                        OVERRIDES.pop("_read_unusable", None)
                    n += 1
                    judged["wait " + str(live).split("(")[0]] += 1
                    if live in ("pass", "fail"):
                        verdicts.add(live)
                    if live != mut:
                        diffs.append(("wait", wtype, nt, answer[:20], exp, live, mut))
            if not verdicts:
                unjudged.append(("wait", wtype, nt))
    print("    answers: reads=%d outcomes=%s" % (n, dict(sorted(judged.items()))))
    check("A ANSWERS names only json or text cells", not a_stale, "stale=%s" % a_stale)
    check("A an answer keeps its outcome with _read_unusable disabled (%d answering reads)" % n,
          n and not diffs, "differ=%s" % diffs[:6])
    check("A no answering read carries read_unusable", not keyed, "keyed=%d %s" % (len(keyed), keyed[:6]))
    check("A every answering cell reaches a verdict on one of its answers (test path and wait_for)",
          n and not unjudged, "unjudged=%s" % unjudged[:6])

    shape_bad, shape_n, shape_ctl = [], 0, 0
    for cid, kind, nt in cells:
        if cid != "interface_state":
            continue
        for answer in SHAPES:
            for exp in EXPECTS:
                live, rec = run_test_path(cid, kind, nt, ModeRT("answer", answer), exp)
                OVERRIDES["_read_unusable"] = lambda read_ok, evidence: None
                try:
                    mut, _ = run_test_path(cid, kind, nt, ModeRT("answer", answer), exp)
                finally:
                    OVERRIDES.pop("_read_unusable", None)
                shape_n += 1
                if live != "fail" or "read_unusable" not in (rec.get("evidence") or {}):
                    shape_bad.append((cid, nt, answer[:20], exp, live))
                if exp == "fail" and mut == "pass":
                    shape_ctl += 1
    check("A2 interface_state JSON outside its reader's format is no answer (S1D2-S18-R5)",
          shape_n and not shape_bad and shape_ctl == shape_n // 2,
          "reads=%d bad=%s expect-fail passes with the rule off=%d" % (shape_n, shape_bad[:6], shape_ctl))

    rendered, bad_render = 0, []
    for cell, kind, rec in records:
        err = str(rec.get("error") or "")
        if " collection failed on " not in err:
            continue
        t = {"name": rec.get("name"), "kind": rec.get("kind"), "from": rec.get("src"), "to": rec.get("dst"),
             "expected": rec.get("expected"), "observed": rec.get("observed"), "verdict": rec.get("verdict"),
             "duration_ms": 0, "error": rec.get("error"), "evidence": rec.get("evidence"), "meta": rec.get("meta"),
             "observed_state": rec.get("observed_state")}
        doc = {"lab": "hs8", "result": "fail", "summary": {"total": 1, "passed": 0, "failed": 1},
               "tests": [t], "scenarios": [], "events": []}
        lines = T._format_test_summary(doc).splitlines()
        rendered += 1
        cf = any(" collection failed on 'n1': " in ln for ln in lines)
        ok = cf
        if rec.get("kind") == "invariant":
            ok = ok and rec.get("observed_state") is None and any(ln.strip() == ABSENCE for ln in lines)
        if not ok:
            bad_render.append(cell)
    check("R each collection-failure record renders its collection failure (and, for an invariant, the absence block)",
          rendered and not bad_render, "rendered=%d bad=%s" % (rendered, bad_render[:6]))

    leg_b()
    leg_v6(cells)
    leg_x2()
    leg_x3(cells)
    leg_k()
    leg_poll()
    leg_adv()
    leg_addr()

    for name in MUTANTS:
        r = subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()), "--mutant", name],
                           capture_output=True, text=True, timeout=1800,
                           env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
        named = [ln[len("SILENT "):] for ln in r.stdout.splitlines() if ln.startswith("SILENT ")]
        tail = (r.stdout.strip().splitlines() or [""])[-1]
        check("M mutant %s: named cells pass silently and its sweep fails" % name,
              r.returncode == 1 and named, "rc=%s silent=%d e.g. %s | %s" % (r.returncode, len(named), named[:2], tail))

    fails = [n for n, ok in checks if not ok]
    print("RESULT: %s (%d checks, %d failed)" % ("PASS" if not fails else "FAIL", len(checks), len(fails)))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--cells":
        for cid, kind, nt in implemented_cells():
            print("CELL", cid, kind, nt)
        sys.exit(0)
    if len(sys.argv) > 2 and sys.argv[1] == "--mutant":
        mutant_main(sys.argv[2])
    main()
