#!/usr/bin/env python3
"""probe_unusable_verdict_proof.py -- HS-7, Stage-1 gap item (d)(2), `cassian checks`.

WI-13 (finding F-S1D2-C3-5; founder rulings of 2026-10-27: WI-13 D1 to D8, recorded in the
second session-1 rulings note, and the D3 amendment (a), recorded in the third) -- PO-30.
WI-14 (findings F-S1D2-C3-6 and F-S1D2-C3-10; founder rulings E1 to E6 of 2026-10-27, recorded in
the third session-1 rulings note, and ruling 1, recorded in the fourth) -- PO-31, below.

PO-30. A dataplane probe that cannot run is never read as the network's answer. On the ping
and tcp test paths and in scenario wait_for, a probe fails whatever `expect` says when:
  * a precondition fails -- the source node is not running; the tool is absent
    (`command -v` exits 1 or 127); `command -v` cannot run at all (any other exit, e.g. 255
    when ssh to a sonic-vm guest fails); a declared src_if is not an interface of the node;
    a declared src_ip is not one of its addresses; or
  * after a non-zero probe, the exit status is outside the tool's range (ping 0/1/2,
    nc 0/1), or the node stopped during the probe.
A network answer (reply, no reply, no route) keeps its four-quadrant verdict, unchanged.

Legs:
  O  ORACLE     each WI-13 site (run_ping_test, run_tcp_test, wait_for_predicate) is the live
                function with exactly the WI-13 edits reversed, and the reversal reproduces the
                cassian-gate@02669cd extraction byte for byte (sha256 pinned). The WI-13 edits
                are therefore the only change at these sites; wait_for_predicate also carries
                WI-15's five C3-12 collection-failure raises (S1D2-S14-R1), reversed with them, and
                Phase 2 pre-main repairs WI-4's three edits (REQ-PMR-33), reversed first.
  V  VERDICT    the live run_ping_test and run_tcp_test, executed from their source text in the
                engine's namespace against a mock runtime, for every probe outcome x expect:
                each verdict, error text and `read_unusable` evidence key is as ruled
                (WI-13's `probe_unusable`, renamed by S1D2-S9-R3).
  W  WAIT       the live wait_for_predicate's ping and tcp branches: a broken probe raises
                "wait_for <kind>: probe unusable: <reason>" for both expects; a network answer
                does not raise and keeps its verdict.
                Timed-out rows (BL-P2-4.5c-243, REQ-45E-12, rule B06): for every wait_for type,
                an expect: pass wait whose read answers but never satisfies it returns a failed
                outcome with time_to_success_ms null, and raises nothing. Before the 4.5-e base
                it raised TypeError in its meta block (F-S20-2); the O-leg forms of record keep
                that meta block (B06 reversed), so they still raise.
                Undeclared-kind rows (BL-P2-4.5c-218, REQ-45E-13, preserved): a bgp_session_up or
                route_advertised_to wait from a vantage whose provider does not declare the kind
                (nft-fw), through the live _evaluate_invariant_attempt, fails under expect: pass and
                under expect: fail: the wait raises "collection failed", which the scenario runner
                records as a failed step. bgp_session_up fails at its first read; route_advertised_to
                polls to its timeout first (REQ-PMR-33): core cannot tell a refusal from a silent read.
                With the read flag's decision bypassed in those two branches, expect: fail passes:
                the rows can fail.
                No-answer rows (Phase 2 pre-main repairs WI-4, REQ-PMR-33, PO-15): with core's read
                scripted, a route_advertised_to wait polls through reads with no answer at the step's
                interval, is judged from an answer, and fails under both expects when the last read gave
                none, an earlier "not there" or a found route in a failed read's output included; the
                reason then names the neighbour (WI-6, REQ-PMR-35). The
                control: each of the other six read-backed types ends at its first such read. The
                providers' own reads are in tests/unusable_read_sweep_proof.py, leg POLL.
                V and W also check every reason text as ruled (D3 as amended by (a)): the
                last non-empty stderr line is quoted, not the first, so a sonic-vm guest's ssh
                transport lines (written before the command's own) are never quoted as the cause.
  D  DETECTION  the 02669cd forms (the O-leg oracles) run on the same cases: a broken probe
                under expect: fail PASSES on both paths. The defect PO-30 closes is reproduced,
                so V and W are not vacuous.
  K  DOCKER     the preconditions on the container images Cassian runs (the frr default image,
                and the host and nft-fw images), each command in a throwaway container
                (--rm --pull never --network none): the live helpers return no reason for a
                healthy probe, the ruled reason for a missing tool, a missing src_if and a
                non-local src_ip, and no reason for an in-range network answer. An absent
                docker or image is a FAIL, never a skip.

PO-31. An exec whose output was not judged fails whatever `expect` says: the call raised; the
command exited non-zero; or, on exit 0, the assertion could not be evaluated (output not JSON, a
missing path, an ordering on a non-number). An answer whose assertion evaluated keeps its
four-quadrant verdict; a backend that reports no exit status is judged on its output.
  O  ORACLE     also run_exec_test: the live function with exactly the WI-14 edits reversed is
                its cassian-gate@02669cd extraction (sha256 pinned).
  X  EXEC       the live run_exec_test against a mock runtime, for seventeen outcomes (M1 to
                M17, from the measurements of 2026-10-27) x expect: each verdict, error text,
                `read_unusable` evidence key (WI-14's `exec_unusable`, renamed by S1D2-S9-R3) and
                `stderr_excerpt` (present exactly when the output
                was not judged) as ruled.
  E  DETECTION  the 02669cd form passes the five F-S1D2-C3-6 false passes, the F-S1D2-C3-10
                unevaluable assertions under expect: fail, and the two absent-object reads that
                are now failed loudly; every judged answer keeps its 02669cd verdict.
  R  RENDER     DC v2.1 section 13(b)(c) (rulings note 3 section 4, E4): a failed exec renders
                identity, expectation and observed state through the real
                cassian_tests._format_test_summary, with stderr_excerpt exactly when the output
                was not judged.

PO-33. Under expect: pass, a ping or tcp reply counts only if it came through the lab (WI-16,
finding F-S1D2-C3-8; founder ruling A of 2026-10-27, rulings note 5; S1D2-S25-R1 to -R5 of
2026-11-07, rulings note 37; S1D2-S25-R6 to -R8 of 2026-11-07, rulings note 38). After an answered
attempt the source's route to the destination (`ip route get`, with `from <src_ip>` or
`oif <src_if>` when declared) must be a local route to an address the topology declares for the
source, or leave through an interface carrying such an address (`ip -4 -o addr show dev <dev>`);
otherwise the attempt is not a success, the window goes on, and if it ends on such an answer the
test fails with the reason (a wait_for step raises).
A route read that gives no answer makes the probe unusable, with its own ending (R8). expect: fail is
never checked.
  O  ORACLE     the WI-16 edits are reversed first, then the WI-13 edits: the oracles above hold.
  G  EGRESS     the live run_ping_test, run_tcp_test and wait_for_predicate against a mock runtime
                answering `ip route get` and `ip -4 -o addr show dev` with forms measured on
                2026-11-07 (iproute2 on the frr, host, nft-fw and sonic-vm images; rulings note 37
                section 3): a reply through management and a reply aimed at an undeclared own
                address are caught; a reply through the lab and one aimed at a declared own address
                or router_id pass; expect: fail makes no route read; src_ip and src_if select
                `from` and `oif`; a route or address read with no answer fails; a management reply
                followed by a lab reply passes; a window that ends on an outside reply fails.
  N  DETECTION  the same sites with only the WI-16 edits reversed pass the outside replies under
                expect: pass: the check removed is reported, so G is not vacuous.
  KG DOCKER     the helper on the real images (as K): a declared own address (lo) passes, an
                undeclared one is caught, and a destination with no route is a read with no
                answer.
COVERAGE LIMIT (PO-33). The check is made at the source, so a reply that leaves the source through
the lab counts wherever it was answered. A transit node that answers for an address it holds but
the topology does not declare for it is not seen: produced on 2026-11-07 on
vm-three-nodes-two-hosts-fw-outcomes, where h2's ping to fw1's 10.0.0.4 was answered by s1, which
holds 10.0.0.4 as a stock port address, and passed (S1D2-S25-R7, rulings note 38). A reply that
returns through a transit node's management is not seen either (not produced, rulings note 37 P6).
The non-local route form is exercised from measured text, not live: the K containers have no
network.

COVERAGE LIMIT (sonic-vm). The guest path is not exercised here: no lab run (founder ruling
D4). It was measured on 2026-10-27 on a live sonic-vm guest (SONiC 202405.1033627-fecd4ec81,
lab s1d2-c3-measure on ai-netsim): every precondition and exit code as ruled, nc absent from
the guest. The VM CI steps run ping from a sonic-vm source (sonic-mixed-linux) through the
same helpers.
PO-18's legs (below) run the tcp guest probe against the mock runtime; its exits and line through
rt.exec were measured on a live guest before they were pinned (lab probe record 04, 2026-12-20).

PO-18 (§4.5-g WI-12; founder rulings R-1 and H-2 to H-4 of 2026-12-09; LD-1 to LD-3, LD-7, LD-8). A tcp test,
and a scenario wait_for tcp, whose source node's resolved runtime is vm (a sonic-vm guest, which has no nc)
runs the guest probe, `python3 -c <probe> <dst_ip> <port> <window_s>`. It exits 0 connected, 10 refused,
11 timed out or 12 any other OS error, and prints `cassian-tcp-probe: <class>` last on stdout. An answer is
read only when the exit is one of the four and that last line is the exit's own; any other exit, or a line that
disagrees, is "probe unusable", verdict fail whatever `expect` says. The class is recorded as `probe_class` in a
tcp test's evidence and never changes a verdict. A source of any other runtime keeps nc.
  O  ORACLE     (PO-18 a) WI-12's layer is reversed first, then the layers above: their oracles hold.
  PO-18 b to i  against the mock runtime, n1's runtime vm: b a connected answer is read, and the probe sent is
                the text measured through rt.exec (lab probe record 04, sha256 pinned); c refused, timed out
                and other OS error are answers, each class in the evidence; d an exit in the set with no line
                or another line is unusable; e an exit outside the four is unusable, even with the connected
                line; f python3 absent is unusable and no probe is sent; g a container source keeps the nc path
                and has no probe_class; h the egress check runs on a guest's connected answer; i wait_for takes
                the same probe and answer rule, fails the step as "probe unusable", and never calls ensure_nc
                for a guest.
PO-18's VM legs (j to m) run on the pair's passing lab (LD-3), not here.

Each leg runs on its own: a leg that raises is a FAIL ("<leg> leg ran to completion") and the
other legs still run and report.

Exit 0 on all-pass; exit 1 on any failure.
"""
import ast
import hashlib
import os
import subprocess
import sys
import textwrap

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
_SRC = os.path.join(_ROOT, "src")
sys.path.insert(0, _SRC)

import cassian_common as C  # noqa: E402

C._QUIET_DIE = True
import cassian_engine as E  # noqa: E402
import cassian_model as M  # noqa: E402

checks = []


def check(name, cond, detail=""):
    checks.append((name, bool(cond), detail))


def sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def leg(label, fn):
    """Run one leg. A leg that raises records a FAIL and every other leg still runs and reports,
    so a regressed engine shows which checks fail, not a traceback."""
    try:
        fn()
    except Exception as exc:  # noqa: BLE001 -- recorded as a failed check, never swallowed
        check("%s leg ran to completion" % label, False, "%s: %s" % (type(exc).__name__, exc))


CP = subprocess.CompletedProcess

# ------------------------------------------------------------------- O: oracle
# sha256 of each site's 02669cd extraction (AST line span, textwrap.dedent'ed).
ORACLE_SHA256 = {
    "run_ping_test": "8e8a903395e13533cff2261d4793c91fe00f0f70cb46ac28d93799147bdf7560",
    "run_tcp_test": "530526104b971e70bf3c4b1bc5384aaf785272f39ed616af1d5a4d17f513e0da",
    "wait_for_predicate": "a449ade439eda82b43d943085b6071ad5759a2eecbb493d2544d69a65932efaf",
}
# The WI-13 edits, as (02669cd text, WI-13 text) pairs at the engine's own indentation.
WI13_EDITS = {
    "run_ping_test": [
        (r'''        if expected == "fail":
            # v1 gate semantics: expected fail is fail-fast (single attempt)
            ok, last_cp = attempt()
            attempts = 1
            dur_ms = 0
        else:
            ok, last_cp, attempts, dur_ms = retry_until(retry_timeout_s, retry_interval_s, attempt)

        observed = "pass" if ok else "fail"
        should_succeed = (expected == "pass")
        verdict = "pass" if (ok == should_succeed) else "fail"

        err = "" if verdict == "pass" else _format_ping_ctx(expected_s=expected, observed_s=observed)
''',
         r'''        # WI-13 (F-S1D2-C3-5): a probe that cannot run is not the network's answer.
        _unusable = _probe_unusable(rt, lab, src, "ping", src_if=src_if, src_ip=src_ip)
        if _unusable is not None:
            ok, last_cp, attempts, dur_ms = False, None, 0, 0
        elif expected == "fail":
            # v1 gate semantics: expected fail is fail-fast (single attempt)
            ok, last_cp = attempt()
            attempts = 1
            dur_ms = 0
        else:
            ok, last_cp, attempts, dur_ms = retry_until(retry_timeout_s, retry_interval_s, attempt)
        if _unusable is None and not ok:
            _unusable = _probe_exit_unexplained(rt, lab, src, "ping", last_cp)

        observed = "pass" if ok else "fail"
        should_succeed = (expected == "pass")
        verdict = "pass" if (ok == should_succeed and _unusable is None) else "fail"

        if _unusable is not None:
            err = f"ping probe unusable on {src}: {_unusable}; never read as unreachable"
        else:
            err = "" if verdict == "pass" else _format_ping_ctx(expected_s=expected, observed_s=observed)
'''),
        (r'''            evidence={
                "cmd": "ping",
                "src_ip": (str(src_ip).strip() if src_ip else ""),
                "src_if": (str(src_if).strip() if src_if else ""),
                "dst_ip": str(dst_ip),
            },
''',
         r'''            evidence={
                "cmd": "ping",
                "src_ip": (str(src_ip).strip() if src_ip else ""),
                "src_if": (str(src_if).strip() if src_if else ""),
                "dst_ip": str(dst_ip),
                **({"read_unusable": _unusable} if _unusable is not None else {}),
            },
'''),
    ],
    "run_tcp_test": [
        (r'''        start = time.time()
        if expected == "pass" and timeout_s > 0:
            ok, last_cp, attempts, dur_ms = retry_until(timeout_s, interval_s, attempt)
        else:
            cp = rt.exec(lab, src, ["sh", "-lc", f"nc -z -w 2 {dst_ip} {port}"], check=False)
            ok, last_cp, attempts = (cp.returncode == 0), cp, 1
            dur_ms = int((time.time() - start) * 1000)

        observed = "pass" if ok else "fail"
        should_succeed = (expected == "pass")
        verdict = "pass" if (ok == should_succeed) else "fail"
''',
         r'''        start = time.time()
        # WI-13 (F-S1D2-C3-5): a probe that cannot run is not the network's answer.
        _unusable = _probe_unusable(rt, lab, src, "nc")
        if _unusable is not None:
            ok, last_cp, attempts, dur_ms = False, None, 0, 0
        elif expected == "pass" and timeout_s > 0:
            ok, last_cp, attempts, dur_ms = retry_until(timeout_s, interval_s, attempt)
        else:
            cp = rt.exec(lab, src, ["sh", "-lc", f"nc -z -w 2 {dst_ip} {port}"], check=False)
            ok, last_cp, attempts = (cp.returncode == 0), cp, 1
            dur_ms = int((time.time() - start) * 1000)
        if _unusable is None and not ok:
            _unusable = _probe_exit_unexplained(rt, lab, src, "nc", last_cp)

        observed = "pass" if ok else "fail"
        should_succeed = (expected == "pass")
        verdict = "pass" if (ok == should_succeed and _unusable is None) else "fail"
'''),
        (r'''            evidence={"cmd": "nc -z"},
            duration_ms=dur_ms,
            error="" if verdict == "pass" else f"tcp mismatch (expected {expected}, observed {observed})",
''',
         r'''            evidence={"cmd": "nc -z", **({"read_unusable": _unusable} if _unusable is not None else {})},
            duration_ms=dur_ms,
            error=(f"tcp probe unusable on {src}: {_unusable}; never read as unreachable" if _unusable is not None
                   else ("" if verdict == "pass" else f"tcp mismatch (expected {expected}, observed {observed})")),
'''),
    ],
    "wait_for_predicate": [
        (r'''                cp = rt.exec(lab, str(src).strip(), ping_cmd, check=False)
                last_cp = cp
                ping_ok = (cp.returncode == 0)
''',
         r'''                # WI-13 (F-S1D2-C3-5): a probe that cannot run fails the step, whatever expect says.
                _unusable = _probe_unusable(rt, lab, str(src).strip(), "ping", src_if=src_if, src_ip=src_ip)
                if _unusable is not None:
                    raise ValueError(f"wait_for ping: probe unusable: {_unusable}")
                cp = rt.exec(lab, str(src).strip(), ping_cmd, check=False)
                last_cp = cp
                ping_ok = (cp.returncode == 0)
                if not ping_ok:
                    _unusable = _probe_exit_unexplained(rt, lab, str(src).strip(), "ping", cp)
                    if _unusable is not None:
                        raise ValueError(f"wait_for ping: probe unusable: {_unusable}")
'''),
        (r'''                # Deterministic connect check; attempt timeout is explicit via -w
                cp = rt.exec(
                    lab,
                    str(src).strip(),
                    ["sh", "-lc", f"nc -z -w {per_attempt_timeout_s} {dst_ip} {port_i}"],
                    check=False,
                )
                last_cp = cp
                tcp_ok = (cp.returncode == 0)
''',
         r'''                # WI-13 (F-S1D2-C3-5): a probe that cannot run fails the step, whatever expect says.
                _unusable = _probe_unusable(rt, lab, str(src).strip(), "nc")
                if _unusable is not None:
                    raise ValueError(f"wait_for tcp: probe unusable: {_unusable}")
                # Deterministic connect check; attempt timeout is explicit via -w
                cp = rt.exec(
                    lab,
                    str(src).strip(),
                    ["sh", "-lc", f"nc -z -w {per_attempt_timeout_s} {dst_ip} {port_i}"],
                    check=False,
                )
                last_cp = cp
                tcp_ok = (cp.returncode == 0)
                if not tcp_ok:
                    _unusable = _probe_exit_unexplained(rt, lab, str(src).strip(), "nc", cp)
                    if _unusable is not None:
                        raise ValueError(f"wait_for tcp: probe unusable: {_unusable}")
'''),
    ],
}

# WI-15 script 1b-i(i) (S1D2-S9-R1 to -R3; rulings note 4 ruling 3; S1D2-S14-R1): the five C3-12
# wait_for branches raise on a read that produced no answer. Their edits are reversed with the
# WI-13 edits, so the wait_for_predicate oracle stays the 02669cd extraction.
WI13_EDITS["wait_for_predicate"] += [
    (r'''                        inv_type="bgp_session_up",
                        t=t_for_helper,
                        src=str(src).strip(),
                    )
                )
                last_cp = None
''',
     r'''                        inv_type="bgp_session_up",
                        t=t_for_helper,
                        src=str(src).strip(),
                    )
                )
                # S1D2-S9-R1 to -R3 (WI-15, F-S1D2-C3-12; rulings note 4 ruling 3): a read that produced no
                # answer fails the step whatever expect says, as route_present's does.
                _unusable = _read_unusable(vtysh_ok, evidence)
                if _unusable is not None:
                    raise RuntimeError(f"wait_for bgp_session_up: collection failed on '{str(src).strip()}': {_unusable}")
                last_cp = None
'''),
    (r'''                        inv_type="route_advertised_to",
                        t=t_for_helper,
                        src=node_s,
                    )
                )
                last_cp = None
''',
     r'''                        inv_type="route_advertised_to",
                        t=t_for_helper,
                        src=node_s,
                    )
                )
                # S1D2-S9-R1 to -R3 (WI-15, F-S1D2-C3-12; rulings note 4 ruling 3): a read that produced no
                # answer fails the step whatever expect says, as route_present's does.
                _unusable = _read_unusable(vtysh_ok, evidence)
                if _unusable is not None:
                    raise RuntimeError(f"wait_for route_advertised_to: collection failed on '{node_s}': {_unusable}")
                last_cp = None
'''),
    (r'''                        inv_type="evpn_bgp_session_up",
                        t=t_for_helper,
                        src=str(src).strip(),
                    )
                )
                last_cp = None
''',
     r'''                        inv_type="evpn_bgp_session_up",
                        t=t_for_helper,
                        src=str(src).strip(),
                    )
                )
                # S1D2-S9-R1 to -R3 (WI-15, F-S1D2-C3-12; rulings note 4 ruling 3): a read that produced no
                # answer fails the step whatever expect says, as route_present's does.
                _unusable = _read_unusable(vtysh_ok, evidence)
                if _unusable is not None:
                    raise RuntimeError(f"wait_for evpn_bgp_session_up: collection failed on '{str(src).strip()}': {_unusable}")
                last_cp = None
'''),
    (r'''                        inv_type="evpn_vni_route_present",
                        t=t_for_helper,
                        src=str(src).strip(),
                    )
                )
                last_cp = None
''',
     r'''                        inv_type="evpn_vni_route_present",
                        t=t_for_helper,
                        src=str(src).strip(),
                    )
                )
                # S1D2-S9-R1 to -R3 (WI-15, F-S1D2-C3-12; rulings note 4 ruling 3): a read that produced no
                # answer fails the step whatever expect says, as route_present's does.
                _unusable = _read_unusable(vtysh_ok, evidence)
                if _unusable is not None:
                    raise RuntimeError(f"wait_for evpn_vni_route_present: collection failed on '{str(src).strip()}': {_unusable}")
                last_cp = None
'''),
    (r'''                        inv_type="evpn_mac_route_present",
                        t=t_for_helper,
                        src=str(src).strip(),
                    )
                )
                last_cp = None
''',
     r'''                        inv_type="evpn_mac_route_present",
                        t=t_for_helper,
                        src=str(src).strip(),
                    )
                )
                # S1D2-S9-R1 to -R3 (WI-15, F-S1D2-C3-12; rulings note 4 ruling 3): a read that produced no
                # answer fails the step whatever expect says, as route_present's does.
                _unusable = _read_unusable(vtysh_ok, evidence)
                if _unusable is not None:
                    raise RuntimeError(f"wait_for evpn_mac_route_present: collection failed on '{str(src).strip()}': {_unusable}")
                last_cp = None
'''),
]

# WI-16 (S1D2-S25-R1 to -R5 and -R8, rulings notes 37 and 38): the through-the-lab check, as (WI-13/WI-15
# text, WI-16 text) pairs at the engine's own indentation. They are reversed first, so every oracle above
# holds.
WI16_EDITS = {
    "run_ping_test": [
        (r'''        def attempt():
            ping_cmd = ["ping", "-c", str(count), "-W", str(per_attempt_timeout_s)]
            if src_ip:
                ping_cmd += ["-I", str(src_ip).strip()]
            elif src_if:
                ping_cmd += ["-I", str(src_if).strip()]
            ping_cmd += [dst_ip]

            cp = rt.exec(
                lab,
                src,
                ping_cmd,
                check=False,
            )
            return (cp.returncode == 0), cp
''',
         r'''        # S1D2-S25-R1/-R2 (WI-16, F-S1D2-C3-8): the last answered attempt's reason when its answer
        # did not come through the lab; such an attempt is not a success, and the window goes on.
        _egress = [None]

        def attempt():
            ping_cmd = ["ping", "-c", str(count), "-W", str(per_attempt_timeout_s)]
            if src_ip:
                ping_cmd += ["-I", str(src_ip).strip()]
            elif src_if:
                ping_cmd += ["-I", str(src_if).strip()]
            ping_cmd += [dst_ip]

            cp = rt.exec(
                lab,
                src,
                ping_cmd,
                check=False,
            )
            if cp.returncode == 0 and expected == "pass":
                _egress[0] = _probe_egress_unusable(rt, lab, src, dst_ip, topo, src_if=src_if, src_ip=src_ip)
                if _egress[0] is not None:
                    return False, cp
            return (cp.returncode == 0), cp
'''),
        (r'''        if _unusable is None and not ok:
            _unusable = _probe_exit_unexplained(rt, lab, src, "ping", last_cp)

        observed = "pass" if ok else "fail"
        should_succeed = (expected == "pass")
        verdict = "pass" if (ok == should_succeed and _unusable is None) else "fail"

        if _unusable is not None:
            err = f"ping probe unusable on {src}: {_unusable}; never read as unreachable"
''',
         r'''        if _unusable is None and not ok:
            _unusable = _probe_exit_unexplained(rt, lab, src, "ping", last_cp)
        _from_outside = _unusable is None and not ok and _egress[0] is not None
        if _from_outside:
            _unusable = _egress[0]
        # S1D2-S25-R3, -R8: a reply whose route read gave no answer has its own ending.
        _end = ("an answer whose route cannot be read" if _from_outside and _unusable.startswith("cannot read ")
                else "an answer from outside the lab")

        observed = "pass" if ok else "fail"
        should_succeed = (expected == "pass")
        verdict = "pass" if (ok == should_succeed and _unusable is None) else "fail"

        if _from_outside:
            err = f"ping probe unusable on {src}: {_unusable}; {_end} is never read as reachable"
        elif _unusable is not None:
            err = f"ping probe unusable on {src}: {_unusable}; never read as unreachable"
'''),
    ],
    "run_tcp_test": [
        (r'''        def attempt():
            cp = rt.exec(lab, src, ["sh", "-lc", f"nc -z -w 2 {dst_ip} {port}"], check=False)
            return (cp.returncode == 0), cp
''',
         r'''        # S1D2-S25-R1/-R2 (WI-16, F-S1D2-C3-8): the last answered attempt's reason when its answer
        # did not come through the lab; such an attempt is not a success, and the window goes on.
        _egress = [None]

        def attempt():
            cp = rt.exec(lab, src, ["sh", "-lc", f"nc -z -w 2 {dst_ip} {port}"], check=False)
            if cp.returncode == 0 and expected == "pass":
                _egress[0] = _probe_egress_unusable(rt, lab, src, dst_ip, topo)
                if _egress[0] is not None:
                    return False, cp
            return (cp.returncode == 0), cp
'''),
        (r'''        else:
            cp = rt.exec(lab, src, ["sh", "-lc", f"nc -z -w 2 {dst_ip} {port}"], check=False)
            ok, last_cp, attempts = (cp.returncode == 0), cp, 1
            dur_ms = int((time.time() - start) * 1000)
        if _unusable is None and not ok:
            _unusable = _probe_exit_unexplained(rt, lab, src, "nc", last_cp)
''',
         r'''        else:
            ok, last_cp = attempt()
            attempts = 1
            dur_ms = int((time.time() - start) * 1000)
        if _unusable is None and not ok:
            _unusable = _probe_exit_unexplained(rt, lab, src, "nc", last_cp)
        _from_outside = _unusable is None and not ok and _egress[0] is not None
        if _from_outside:
            _unusable = _egress[0]
        # S1D2-S25-R3, -R8: a reply whose route read gave no answer has its own ending.
        _end = ("an answer whose route cannot be read" if _from_outside and _unusable.startswith("cannot read ")
                else "an answer from outside the lab")
'''),
        (r'''            error=(f"tcp probe unusable on {src}: {_unusable}; never read as unreachable" if _unusable is not None
''',
         r'''            error=(f"tcp probe unusable on {src}: {_unusable}; {_end} is never read as reachable"
                   if _from_outside
                   else f"tcp probe unusable on {src}: {_unusable}; never read as unreachable" if _unusable is not None
'''),
    ],
    "wait_for_predicate": [
        (r'''        first_success_ms = None
        first_success_observed = None  # "pass"|"fail" (underlying)
        last_cp = None
        last_obs = "fail"
        last_evidence: dict = {}
''',
         r'''        first_success_ms = None
        first_success_observed = None  # "pass"|"fail" (underlying)
        last_cp = None
        last_obs = "fail"
        last_evidence: dict = {}
        # S1D2-S25-R1/-R2 (WI-16, F-S1D2-C3-8): ping and tcp under expect: pass keep the last answered
        # attempt's reason when its answer did not come through the lab.
        _wf_egress = [None]
'''),
        (r'''                cp = rt.exec(lab, str(src).strip(), ping_cmd, check=False)
                last_cp = cp
                ping_ok = (cp.returncode == 0)
                if not ping_ok:
                    _unusable = _probe_exit_unexplained(rt, lab, str(src).strip(), "ping", cp)
                    if _unusable is not None:
                        raise ValueError(f"wait_for ping: probe unusable: {_unusable}")
''',
         r'''                cp = rt.exec(lab, str(src).strip(), ping_cmd, check=False)
                last_cp = cp
                ping_ok = (cp.returncode == 0)
                if not ping_ok:
                    _unusable = _probe_exit_unexplained(rt, lab, str(src).strip(), "ping", cp)
                    if _unusable is not None:
                        raise ValueError(f"wait_for ping: probe unusable: {_unusable}")
                elif expected == "pass":
                    _wf_egress[0] = _probe_egress_unusable(rt, lab, str(src).strip(), str(dst_ip), topo,
                                                           src_if=src_if, src_ip=src_ip)
                    if _wf_egress[0] is not None:
                        ping_ok = False
'''),
        (r'''                tcp_ok = (cp.returncode == 0)
                if not tcp_ok:
                    _unusable = _probe_exit_unexplained(rt, lab, str(src).strip(), "nc", cp)
                    if _unusable is not None:
                        raise ValueError(f"wait_for tcp: probe unusable: {_unusable}")
''',
         r'''                tcp_ok = (cp.returncode == 0)
                if not tcp_ok:
                    _unusable = _probe_exit_unexplained(rt, lab, str(src).strip(), "nc", cp)
                    if _unusable is not None:
                        raise ValueError(f"wait_for tcp: probe unusable: {_unusable}")
                elif expected == "pass":
                    _wf_egress[0] = _probe_egress_unusable(rt, lab, str(src).strip(), str(dst_ip), topo)
                    if _wf_egress[0] is not None:
                        tcp_ok = False
'''),
        (r'''        ok, last_val, attempts, dur_ms = retry_until(timeout_s, interval_s, attempt)
        last_cp, last_obs = last_val  # type: ignore[misc]
''',
         r'''        ok, last_val, attempts, dur_ms = retry_until(timeout_s, interval_s, attempt)
        last_cp, last_obs = last_val  # type: ignore[misc]
        if not ok and _wf_egress[0] is not None:
            raise ValueError(f"wait_for {wtype}: probe unusable: {_wf_egress[0]}")
'''),
    ],
}
for _n, _p in WI16_EDITS.items():
    WI13_EDITS[_n] = _p + WI13_EDITS[_n]

# The 4.5-e base, BL-P2-4.5c-243 (REQ-45E-12, rule B06): an expect: pass wait that never succeeds no longer
# raises in the meta block. As (WI-16 text, B06 text) at the engine's own indentation, reversed before WI-16's,
# so OLD, PRE16 and every oracle above are the forms they were before B06.
B06_EDITS = {
    "wait_for_predicate": [
        (r'''            "time_to_success_ms": (int(first_success_ms) if (expected == "pass") else None),
''',
         r'''            "time_to_success_ms": (int(first_success_ms) if (expected == "pass" and first_success_ms is not None) else None),
'''),
    ],
}
for _n, _p in B06_EDITS.items():
    WI13_EDITS[_n] = _p + WI13_EDITS[_n]

# §4.5-g WI-12 (R-1, H-2, H-4; REQ-45G-42, -45 to -48; LD-1, LD-2, LD-8; PO-18 leg a): the guest tcp probe on a
# vm-runtime source. As (6fd2f3b text, WI-12 text) pairs at the engine's own indentation, reversed first, so OLD,
# PRE16 and every oracle above are the forms they were before WI-12.
WI12_EDITS = {
    "run_tcp_test": [
        (r'''        _egress = [None]

        def attempt():
            cp = rt.exec(lab, src, ["sh", "-lc", f"nc -z -w 2 {dst_ip} {port}"], check=False)
''',
         r'''        _egress = [None]
        # §4.5-g WI-12 (REQ-45G-42, -46, -47; LD-1, LD-2, LD-8): a vm guest has no nc, so the source's resolved
        # runtime selects the guest probe, passed as arguments; its class on the last attempt is evidence only.
        _guest = node_runtime_map(topo).get(src) == "vm"
        _tool = "python3" if _guest else "nc"
        _class = [None]

        def attempt():
            if _guest:
                cp = rt.exec(lab, src, ["python3", "-c", _TCP_GUEST_PROBE, str(dst_ip), str(port), "2"], check=False)
                _class[0] = _tcp_guest_class(cp)
                if _class[0] != "connected":
                    return False, cp
            else:
                cp = rt.exec(lab, src, ["sh", "-lc", f"nc -z -w 2 {dst_ip} {port}"], check=False)
'''),
        (r'''        _unusable = _probe_unusable(rt, lab, src, "nc")
''',
         r'''        _unusable = _probe_unusable(rt, lab, src, _tool)
'''),
        (r'''        if _unusable is None and not ok:
            _unusable = _probe_exit_unexplained(rt, lab, src, "nc", last_cp)
''',
         r'''        if _unusable is None and not ok:
            _unusable = (_tcp_guest_unexplained(rt, lab, src, last_cp) if _guest
                         else _probe_exit_unexplained(rt, lab, src, "nc", last_cp))
'''),
        (r'''            evidence={"cmd": "nc -z", **({"read_unusable": _unusable} if _unusable is not None else {})},
''',
         r'''            evidence=({"cmd": "python3 tcp probe",
                       **({"read_unusable": _unusable} if _unusable is not None else {"probe_class": _class[0]})}
                      if _guest else {"cmd": "nc -z", **({"read_unusable": _unusable} if _unusable is not None else {})}),
'''),
    ],
    "wait_for_predicate": [
        (r'''                ensure_nc(rt, lab, str(src).strip())

                # WI-13 (F-S1D2-C3-5): a probe that cannot run fails the step, whatever expect says.
                _unusable = _probe_unusable(rt, lab, str(src).strip(), "nc")
''',
         r'''                # §4.5-g WI-12 (REQ-45G-45; H-4; LD-1): a vm guest has no nc; it takes the guest probe and its answer
                # rule, in the step's own per-attempt window.
                _guest = node_runtime_map(topo).get(str(src).strip()) == "vm"
                if not _guest:
                    ensure_nc(rt, lab, str(src).strip())

                # WI-13 (F-S1D2-C3-5): a probe that cannot run fails the step, whatever expect says.
                _unusable = _probe_unusable(rt, lab, str(src).strip(), "python3" if _guest else "nc")
'''),
        (r'''                    ["sh", "-lc", f"nc -z -w {per_attempt_timeout_s} {dst_ip} {port_i}"],
''',
         r'''                    (["python3", "-c", _TCP_GUEST_PROBE, str(dst_ip), str(port_i), str(per_attempt_timeout_s)] if _guest
                     else ["sh", "-lc", f"nc -z -w {per_attempt_timeout_s} {dst_ip} {port_i}"]),
'''),
        (r'''                tcp_ok = (cp.returncode == 0)
                if not tcp_ok:
                    _unusable = _probe_exit_unexplained(rt, lab, str(src).strip(), "nc", cp)
''',
         r'''                tcp_ok = (_tcp_guest_class(cp) == "connected") if _guest else (cp.returncode == 0)
                if not tcp_ok:
                    _unusable = (_tcp_guest_unexplained(rt, lab, str(src).strip(), cp) if _guest
                                 else _probe_exit_unexplained(rt, lab, str(src).strip(), "nc", cp))
'''),
        (r'''                    "cmd": "nc -z",
''',
         r'''                    "cmd": "python3 tcp probe" if _guest else "nc -z",
'''),
    ],
}
for _n, _p in WI12_EDITS.items():
    WI13_EDITS[_n] = _p + WI13_EDITS[_n]

# Phase 2 pre-main repairs WI-4 (REQ-PMR-33, B14, B15; ruling 22): a route_advertised_to wait polls through a read with
# no answer. As (bad7b98 text, WI-4 text) pairs at the engine's own indentation, reversed first, so OLD, PRE16 and every
# oracle above are the forms they were before WI-4.
PMR4_EDITS = {
    "wait_for_predicate": [
        (r'''        _wf_egress = [None]

''',
         r'''        _wf_egress = [None]
        # Phase 2 pre-main repairs WI-4 (REQ-PMR-33, B14, B15): route_advertised_to keeps the reason why its last read
        # gave no answer, for the end of the window.
        _wf_no_answer = [None]

'''),
        (r'''                # S1D2-S9-R1 to -R3 (WI-15, F-S1D2-C3-12; rulings note 4 ruling 3): a read that produced no
                # answer fails the step whatever expect says, as route_present's does.
                _unusable = _read_unusable(vtysh_ok, evidence)
                if _unusable is not None:
                    raise RuntimeError(f"wait_for route_advertised_to: collection failed on '{node_s}': {_unusable}")
                last_cp = None
                last_obs = "pass" if predicate_ok else "fail"
''',
         r'''                # S1D2-S9-R1 to -R3 (WI-15): a read that produced no answer is no verdict on the network. REQ-PMR-33
                # (B14): for this type it is "not yet", so the wait polls on; if the last read gave none, the step
                # fails at the end of the window, whatever expect says.
                _wf_no_answer[0] = _read_unusable(vtysh_ok, evidence)
                last_cp = None
                last_obs = "pass" if predicate_ok and _wf_no_answer[0] is None else "fail"
'''),
        (r'''            raise ValueError(f"wait_for {wtype}: probe unusable: {_wf_egress[0]}")
''',
         r'''            raise ValueError(f"wait_for {wtype}: probe unusable: {_wf_egress[0]}")
        if not ok and _wf_no_answer[0] is not None:
            raise RuntimeError(f"wait_for {wtype}: collection failed on '{str(src).strip()}': {_wf_no_answer[0]}")
'''),
    ],
}
for _n, _p in PMR4_EDITS.items():
    WI13_EDITS[_n] = _p + WI13_EDITS[_n]

# Phase 2 pre-main repairs WI-6 (REQ-PMR-35, B20, U-14; ruling 22): that wait asks for every declared address of the peer, and
# its reason names the neighbour. As (bbb0e8b text, WI-6 text) pairs, reversed next.
PMR6_EDITS = {
    "wait_for_predicate": [
        (r'''                # Resolve peer-IP from topology links (TEST-path-equivalent policy).
                node_s = str(src).strip()
                peer_s = peer.strip()
                peer_ips: list = []
                for link in (topo.get("links") or []):
                    endpoints = list(link.get("endpoints") or [])
                    if len(endpoints) != 2:
                        continue
                    try:
                        a_node, _ = str(endpoints[0]).split(":", 1)
                        b_node, _ = str(endpoints[1]).split(":", 1)
                    except Exception:
                        continue
                    ips = list(link.get("ipv4") or [])
                    if len(ips) != 2:
                        continue
                    if a_node == node_s and b_node == peer_s:
                        try:
                            peer_ips.append(str(ipaddress.ip_interface(ips[1]).ip))
                        except Exception:
                            continue
                    elif b_node == node_s and a_node == peer_s:
                        try:
                            peer_ips.append(str(ipaddress.ip_interface(ips[0]).ip))
                        except Exception:
                            continue
                peer_ips = sorted(set(peer_ips))
''',
         r'''                # The peer's declared addresses, as in the test form (REQ-PMR-35; B20).
                node_s = str(src).strip()
                peer_s = peer.strip()
                peer_ips = _peer_declared_ips(topo, node_s, peer_s)
'''),
        (r'''                    "node": node_s,
                    "_peer_ip": peer_ips[0],
''',
         r'''                    "node": node_s,
                    "_peer_ips": peer_ips,
                    "_peer_ip": peer_ips[0],
'''),
        (r'''                # fails at the end of the window, whatever expect says.
                _wf_no_answer[0] = _read_unusable(vtysh_ok, evidence)
''',
         r'''                # fails at the end of the window, whatever expect says. The reason begins with the neighbour whose read left
                # the step without an answer, as in the test form.
                _why = _read_unusable(vtysh_ok, evidence)
                _wf_no_answer[0] = None if _why is None else f"neighbor {t_for_helper['_peer_ip']}: {_why}"
'''),
    ],
}
for _n, _p in PMR6_EDITS.items():
    WI13_EDITS[_n] = _p + WI13_EDITS[_n]

# Phase 2 pre-main repairs WI-7 (REQ-PMR-38, B23, B24, U-14; ruling 22; PMR-S4-R2): that wait hands over the peer and whether it is
# a must-not, and its reason names the read that decided. As (118809f text, WI-7 text) pairs, reversed first of all.
PMR7_EDITS = {
    "wait_for_predicate": [
        (r'''                    "node": node_s,
                    "_peer_ips": peer_ips,
                    "_peer_ip": peer_ips[0],
                    "_norm_prefix": norm_prefix,
''',
         r'''                    "node": node_s,
                    "peer": peer_s,
                    "_peer_ips": peer_ips,
                    "_decided_by": f"neighbor {peer_ips[0]}",
                    "_norm_prefix": norm_prefix,
                    "_must_not": expected == "fail",  # LD-H, as in the test form
'''),
        (r'''The reason begins with the neighbour whose read left
                # the step without an answer, as in the test form.
''',
         r'''The reason begins with the read that left the step
                # without an answer, as in the test form.
'''),
        (r''' else f"neighbor {t_for_helper['_peer_ip']}: {_why}"
''',
         r''' else f"{t_for_helper['_decided_by']}: {_why}"
'''),
    ],
}
for _n, _p in PMR7_EDITS.items():
    WI13_EDITS[_n] = _p + WI13_EDITS[_n]

# Phase 2 pre-main repairs WI-8 (REQ-PMR-14, B26, B27; ruling 22): the evpn_bgp_session_up wait says whether it is a must-not.
# As a (c85d579 text, WI-8 text) pair, reversed first of all.
PMR8_EDITS = {
    "wait_for_predicate": [
        (r'''                    raise ValueError("wait_for evpn_bgp_session_up: requires peer as a node name")
                t_for_helper = {"peer": peer.strip()}
''',
         r'''                    raise ValueError("wait_for evpn_bgp_session_up: requires peer as a node name")
                t_for_helper = {"peer": peer.strip(), "_must_not": expected == "fail"}  # B27, as in the test form
'''),
    ],
}
for _n, _p in PMR8_EDITS.items():
    WI13_EDITS[_n] = _p + WI13_EDITS[_n]

ENG_SRC = open(os.path.join(_SRC, "cassian_engine.py"), encoding="utf-8").read()
_LINES = ENG_SRC.splitlines(keepends=True)
_FN = {n.name: n for n in ast.walk(ast.parse(ENG_SRC)) if isinstance(n, ast.FunctionDef)}


def raw(name):
    n = _FN[name]
    return "".join(_LINES[n.lineno - 1:n.end_lineno])


LIVE, OLD, PRE16 = {}, {}, {}


def _leg_o():
    for _name, _pairs in WI13_EDITS.items():
        _live = raw(_name)
        _old = _live
        _ok = True
        for _k, (_before, _after) in enumerate(_pairs):
            _ok = _ok and _old.count(_after) == 1
            _old = _old.replace(_after, _before, 1)
            if _k + 1 == len(PMR8_EDITS.get(_name, ())) + len(PMR7_EDITS.get(_name, ())) + len(PMR6_EDITS.get(_name, ())) + len(PMR4_EDITS.get(_name, ())) + len(WI12_EDITS.get(_name, ())) + len(B06_EDITS.get(_name, ())) + len(WI16_EDITS.get(_name, ())):
                PRE16[_name] = textwrap.dedent(_old)
        LIVE[_name] = textwrap.dedent(_live)
        OLD[_name] = textwrap.dedent(_old)
        check("O %s is the 02669cd extraction with exactly the WI-13 edits (and WI-15's wait_for raises, "
              "WI-16's through-the-lab check, the 4.5-e base's B06, §4.5-g WI-12's guest probe, PO-18 a, and Phase 2 "
              "pre-main repairs WI-4's, WI-6's, WI-7's and WI-8's wait) "
              "applied (sha256 pinned)" % _name,
              _ok and sha(OLD[_name]) == ORACLE_SHA256[_name], sha(OLD[_name]))


leg("O", _leg_o)


# ------------------------------------------------------------------- mock runtime
class MockRT:
    """`probe` is the (rc, stdout, stderr) the probe command returns; `running` lists successive
    is_running answers (the last repeats); `tool_rc` is `command -v`'s exit; `if_ok` is
    `ip link show dev`'s; `addrs` is `ip -o addr show`'s stdout; `tool_err` its stderr."""

    def __init__(self, probe, running=(True,), tool_rc=0, tool_err="", if_ok=True, addrs="", route=None,
                 dev_addrs=None, addr_fail=None, probes=None):
        self.probe, self.running, self.tool_rc, self.tool_err = probe, list(running), tool_rc, tool_err
        self.if_ok, self.addrs = if_ok, addrs
        # WI-16 (PO-33): `route` is `ip route get`'s answer, or a list of successive answers (the last
        # repeats; an exception is raised); `dev_addrs` is `ip -4 -o addr show`'s text, filtered by dev;
        # `addr_fail` an (rc, stderr) for that read; `probes` successive probe answers (the last repeats).
        self.route = list(route) if isinstance(route, list) else [route or ROUTE_LAB]
        self.dev_addrs = ADDRS if dev_addrs is None else dev_addrs
        self.addr_fail, self.probes, self.calls = addr_fail, list(probes or []), []

    def is_running(self, lab, node):
        return self.running[0] if len(self.running) == 1 else self.running.pop(0)

    def exec(self, lab, node, cmd, *, check=False, capture_output=True, interactive=False, timeout_s=None):
        self.calls.append(list(cmd))
        if cmd[:3] == ["ip", "route", "get"]:
            r = self.route[0] if len(self.route) == 1 else self.route.pop(0)
            if isinstance(r, Exception):
                raise r
            return CP(cmd, *r)
        if cmd[:4] == ["ip", "-4", "-o", "addr"]:
            if self.addr_fail:
                return CP(cmd, self.addr_fail[0], "", self.addr_fail[1])
            dev = cmd[cmd.index("dev") + 1]
            return CP(cmd, 0, "".join(ln + "\n" for ln in self.dev_addrs.splitlines() if ln.split()[1:2] == [dev]), "")
        if self.probes and not (cmd[:2] == ["sh", "-c"] or cmd[:3] in (["ip", "link", "show"], ["ip", "-o", "addr"])
                                or "command -v nc >/dev/null" in " ".join(cmd)):
            rc, out, err = self.probes[0] if len(self.probes) == 1 else self.probes.pop(0)
            return CP(cmd, rc, out, err)
        j = " ".join(cmd)
        if cmd[:2] == ["sh", "-c"] and cmd[2].startswith("command -v"):
            return CP(cmd, self.tool_rc, "/usr/bin/tool\n" if self.tool_rc == 0 else "", self.tool_err)
        if "command -v nc >/dev/null" in j:  # ensure_nc (scenario tcp)
            return CP(cmd, 0, "", "")
        if cmd[:3] == ["ip", "link", "show"]:
            return CP(cmd, 0 if self.if_ok else 1, "", "" if self.if_ok else 'Device "x" does not exist.')
        if cmd[:3] == ["ip", "-o", "addr"]:
            return CP(cmd, 0, self.addrs, "")
        rc, out, err = self.probe
        return CP(cmd, rc, out, err)


SONIC_PRE = ("Warning: Permanently added 'clab-lab-s1' (RSA) to the list of known hosts.\n"
             "Debian GNU/Linux 12 \\n \\l\n\n")
ADDRS = ("1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever\n"
         "2: eth1    inet 10.0.0.1/30 brd 10.0.0.3 scope global eth1\\       valid_lft forever\n")
# WI-16 (PO-33): `ip route get` answers, in the forms measured on 2026-11-07 (rulings note 37 section 3).
ROUTE_LAB = (0, "10.0.0.2 dev eth1 src 10.0.0.1 uid 0 \n    cache \n", "")
# name, mock factory, test extras, verdict wanted for expect pass / expect fail, reason (None: usable)
CASES = [
    ("reply", lambda: MockRT((0, "2 received", "")), {}, ("pass", "fail"), None),
    ("no reply", lambda: MockRT((1, "0 received", "")), {}, ("fail", "pass"), None),
    ("no route (iputils exit 2)", lambda: MockRT((2, "", "ping: connect: Network is unreachable")), {},
     ("fail", "pass"), None),
    ("node not running", lambda: MockRT((1, "", "No such container"), running=(False,)), {},
     ("fail", "fail"), "node 'n1' is not running"),
    ("tool absent (127)", lambda: MockRT((127, "", "sh: tool: not found"), tool_rc=127), {},
     ("fail", "fail"), "%s is not available on node 'n1'"),
    ("tool absent (1)", lambda: MockRT((127, "", ""), tool_rc=1), {}, ("fail", "fail"),
     "%s is not available on node 'n1'"),
    ("shell unreachable (ssh 255)", lambda: MockRT((255, "", ""), tool_rc=255,
                                                    tool_err="ssh: connect to host clab-lab-s1 port 22: Connection refused\n"),
     {}, ("fail", "fail"),
     "cannot run a command on node 'n1' (exited 255: ssh: connect to host clab-lab-s1 port 22: Connection refused)"),
    ("exit outside range (126)", lambda: MockRT((126, "", "OCI runtime exec failed")), {}, ("fail", "fail"),
     "%s exited 126 (OCI runtime exec failed)"),
    ("exit outside range on a guest (127)", lambda: MockRT((127, "", SONIC_PRE + "bash: line 1: x: command not found\n")),
     {}, ("fail", "fail"), "%s exited 127 (bash: line 1: x: command not found)"),
    ("stopped during the probe", lambda: MockRT((1, "", ""), running=(True, False)), {}, ("fail", "fail"),
     "node 'n1' stopped during the probe"),
]
PING_ONLY = [
    ("src_if missing", lambda: MockRT((2, "", "ping: SO_BINDTODEVICE nosuchif0: No such device"), if_ok=False),
     {"src_if": "nosuchif0"}, ("fail", "fail"), "src_if 'nosuchif0' is not an interface of node 'n1'"),
    ("src_if present, no reply", lambda: MockRT((1, "", "")), {"src_if": "eth1"}, ("fail", "pass"), None),
    ("src_ip not local", lambda: MockRT((2, "", "ping: bind: Cannot assign requested address"), addrs=ADDRS),
     {"src_ip": "203.0.113.77"}, ("fail", "fail"), "src_ip '203.0.113.77' is not an address of node 'n1'"),
    ("src_ip local, no reply", lambda: MockRT((1, "", ""), addrs=ADDRS), {"src_ip": "10.0.0.1"}, ("fail", "pass"), None),
]


def _tcp_case(mk):
    """nc has no exit 2: the iputils no-route case maps to nc's own 'no answer' (exit 1)."""
    rt = mk()
    if rt.probe[0] == 2:
        rt.probe = (1, "", rt.probe[2])
    return rt


# WI-16 (PO-33): n1 is declared 10.0.0.1 on its link to n2 (the address ADDRS and ROUTE_LAB give eth1).
TOPO = {"nodes": [{"name": "n1"}, {"name": "n2"}],
        "links": [{"endpoints": ["n1:eth1", "n2:eth1"], "ipv4": ["10.0.0.1/30", "10.0.0.2/30"]}]}


def ns_with(text, rt, cap):
    ns = dict(E.__dict__)
    ns.update(rt=rt, lab="lab", topo=TOPO,
              node_ip_or_die=lambda n: "10.0.0.2", start_listener=lambda d, p: None,
              retry_until=lambda to, iv, fn: (lambda r: (r[0], r[1], 1, 0))(fn()),
              record_test=lambda **kw: cap.update(kw))
    exec(compile(text, "<probe_unusable_verdict_proof>", "exec"), ns)
    return ns


def run_ping(text, rt, extras, expect):
    cap = {}
    ns = ns_with(text, rt, cap)
    t = {"expect": expect, "dst": "10.0.0.2", "timeout_s": 1, **extras}
    ns["run_ping_test"](test_name="t", src="n1", dst="10.0.0.2", t=t, record_fn=lambda **kw: cap.update(kw))
    return cap.get("verdict"), cap  # run_ping_test returns its record; the verdict is the record's


def run_tcp(text, rt, expect):
    cap = {}
    ns = ns_with(text, rt, cap)
    t = {"expect": expect, "port": 80, "listener": False, "timeout_s": 1}
    v = ns["run_tcp_test"](test_name="t", src="n1", dst="n2", t=t, record_fn=lambda **kw: cap.update(kw))
    return v, cap


def run_wait(text, rt, kind, expect, extras=None):
    ns = ns_with(text, rt, {})
    ns["retry_until"] = E.retry_until
    wf = {"type": kind, "from": "n1", "to": "10.0.0.2", "expect": expect, "timeout": 1, "interval_s": 0.05,
          **({"port": 80} if kind == "tcp" else {}), **(extras or {})}
    try:
        res = ns["wait_for_predicate"](wf)
    except ValueError as exc:
        return "raise", str(exc)
    except TypeError:
        # F-S20-2: before the 4.5-e base an expect: pass wait that timed out raised TypeError in its
        # meta block (BL-P2-4.5c-243). The O-leg forms of record keep that meta block (B06 reversed), so
        # they still raise here; the scenario runner records a raise as a failed step. The live form
        # returns its failed outcome instead (leg W's timed-out rows, REQ-45E-12).
        return "verdict", "fail (F-S20-2 timeout)"
    return "verdict", res[5]


def want_reason(reason, tool):
    return None if reason is None else (reason % tool if "%s" in reason else reason)


# BL-P2-4.5c-243 (REQ-45E-12): every type wait_for_predicate reads.
WF_TYPES = ("ping", "tcp", "route_prefix", "bgp_session_up", "route_present", "route_advertised_to",
            "evpn_bgp_session_up", "evpn_vni_route_present", "evpn_mac_route_present")


def run_wait_timeout(text, kind):
    """An expect: pass wait whose every attempt is an answer that does not satisfy it: ping and tcp get no
    reply (an in-range exit, so the probe is usable); route_prefix's seam read answers with no route; the
    invariant-backed kinds' read answers (flag True) and the predicate does not hold. Returns
    (("returned", verdict), meta), or (("raise", exception type, text), None)."""
    ns = ns_with(text, MockRT((1, "0 received", "")), {})
    ns["retry_until"] = E.retry_until
    ns["_nos_ntype"] = lambda _topo, _node: "frr"
    ns["_nos_collect"] = lambda *_a, **_k: E.Observation(
        kind="route_prefix", data={"routes": []},
        evidence={"cmd": "vtysh -c 'show ip route json'", "rc": 0, "parse_error": "", "probe_ok": True})
    ns["_evaluate_invariant_attempt"] = lambda **_kw: (True, False, {"state": "Idle"}, {"cmd": "vtysh", "rc": 0})
    wf = {"type": kind, "from": "n1", "to": "10.0.0.2", "expect": "pass", "timeout": 1, "interval_s": 0.05}
    wf.update({"tcp": {"port": 80},
               "route_prefix": {"src": "n1", "prefix": "192.0.2.0/24"},
               "bgp_session_up": {"dst": "10.0.0.2"},
               "route_present": {"prefix": "192.0.2.0/24"},
               "route_advertised_to": {"peer": "n2", "prefix": "192.0.2.0/24"},
               "evpn_bgp_session_up": {"peer": "n2"},
               "evpn_vni_route_present": {"vni": 100},
               "evpn_mac_route_present": {"mac": "00:11:22:33:44:55", "vni": 100}}.get(kind, {}))
    try:
        res = ns["wait_for_predicate"](wf)
    except Exception as exc:  # noqa: BLE001 -- reported, never swallowed
        return ("raise", type(exc).__name__, str(exc)), None
    return ("returned", res[5]), res[4]


# BL-P2-4.5c-218 (REQ-45E-13): the two consumers whose read flag the 4.5-d session-21 finding named.
UNDECLARED_KINDS = ("bgp_session_up", "route_advertised_to")
# fw is an nft-fw node, whose provider declares neither kind; r2 is its frr peer.
TOPO_FW = {"nodes": [{"name": "fw", "type": "nft-fw"}, {"name": "r2", "type": "frr"}],
           "links": [{"endpoints": ["fw:eth1", "r2:eth1"], "ipv4": ["10.0.0.1/30", "10.0.0.2/30"]}]}


def run_wait_undeclared(text, kind, expect, tries=None):
    """The wait through the live _evaluate_invariant_attempt and the real provider registry, from fw. `tries` gets one
    entry for each attempt."""
    ns = ns_with(text, MockRT((0, "", "")), {})
    ns["topo"] = TOPO_FW
    ns["retry_until"] = lambda to, iv, fn: E.retry_until(to, iv, lambda: ((tries if tries is not None else []).append(1), fn())[1])
    exec(compile(textwrap.dedent(raw("_evaluate_invariant_attempt")), "<probe_unusable_verdict_proof:EIA>", "exec"), ns)
    wf = {"type": kind, "from": "fw", "expect": expect, "timeout": 1, "interval_s": 0.05,
          **({"dst": "10.0.0.2"} if kind == "bgp_session_up" else {"peer": "r2", "prefix": "192.0.2.0/24"})}
    try:
        res = ns["wait_for_predicate"](wf)
    except Exception as exc:  # noqa: BLE001 -- the scenario runner records a raised wait as a failed step
        return "raise", type(exc).__name__, str(exc)
    return "returned", res[5]


def bypass_read_flag(text, kind):
    """The live form with the read flag's decision removed in `kind`'s branch only, or None when the line is
    not found exactly once."""
    if kind == "route_advertised_to":  # REQ-PMR-33: its raise is at the end of the window, not in the branch
        at = "_why = _read_unusable(vtysh_ok, evidence)"
        return text.replace(at, "_why = None") if text.count(at) == 1 else None
    lines = text.splitlines(keepends=True)
    hits = [i for i, ln in enumerate(lines) if ('raise RuntimeError(f"wait_for %s: collection failed' % kind) in ln]
    if len(hits) != 1 or "_unusable = _read_unusable(vtysh_ok, evidence)" not in lines[hits[0] - 2]:
        return None
    lines[hits[0] - 2] = lines[hits[0] - 2].replace("_read_unusable(vtysh_ok, evidence)", "None")
    return "".join(lines)


NO, YES, NOT = (False, False), (True, True), (True, False)  # (the read answered, the route is there)
WAIT_ARGS = {"route_prefix": {"src": "n1", "prefix": "192.0.2.0/24"}, "bgp_session_up": {"dst": "10.0.0.2"},
             "route_present": {"prefix": "192.0.2.0/24"}, "route_advertised_to": {"peer": "n2", "prefix": "192.0.2.0/24"},
             "evpn_bgp_session_up": {"peer": "n2"}, "evpn_vni_route_present": {"vni": 100},
             "evpn_mac_route_present": {"mac": "00:11:22:33:44:55", "vni": 100}}


def run_wait_scripted(kind, expect, reads, text=None):
    """(outcome, error text, attempts, pauses) of the live wait over scripted reads, six attempts at the most, without a
    clock. The last of `reads` repeats."""
    ns, seen, naps = ns_with(text or LIVE["wait_for_predicate"], MockRT((0, "", "")), {}), [], []

    def read():
        seen.append(reads[min(len(seen), len(reads) - 1)])
        return seen[-1]

    def steps(_timeout, interval, fn):
        for k in range(6):
            if k:
                naps.append(interval)
            ok, val = fn()
            if ok:
                break
        return ok, val, k + 1, 0

    def evaluate(**_kw):
        ok, there = read()
        return ok, there, {}, {"cmd": "vtysh", "rc": 0 if ok else 1, "parse_error": "" if ok else "HS-7: no answer"}

    def collect(*_a, **_k):
        ok, there = read()
        return E.Observation(kind="route_prefix", data={"routes": [1] if there else []},
                             evidence={"cmd": "vtysh", "rc": 0, "parse_error": "" if ok else "HS-7: no answer", "probe_ok": ok})

    ns.update(retry_until=steps, _evaluate_invariant_attempt=evaluate, _nos_collect=collect, _nos_ntype=lambda _t, _n: "frr")
    try:
        res = ns["wait_for_predicate"]({"type": kind, "from": "n1", "expect": expect, "timeout": 5, "interval_s": 0.7,
                                        **WAIT_ARGS[kind]})
    except Exception as exc:  # noqa: BLE001 -- the scenario runner records a raised wait as a failed step
        return type(exc).__name__, str(exc), len(seen), naps
    return res[5], "", len(seen), naps


# ------------------------------------------------------------------- V: verdicts and texts
def _leg_v():
    for name, mk, extras, (want_p, want_f), reason in CASES + PING_ONLY:
        r = want_reason(reason, "ping")
        for expect, want in (("pass", want_p), ("fail", want_f)):
            v, rec = run_ping(LIVE["run_ping_test"], mk(), extras, expect)
            ev = rec.get("evidence", {})
            ok = v == want and rec.get("verdict") == want and ev.get("read_unusable") == r
            if r is not None:
                ok = ok and rec.get("error") == "ping probe unusable on n1: %s; never read as unreachable" % r
            check("V ping %-36s expect %-4s -> %s%s" % (name, expect, want, "" if r is None else " (unusable)"), ok,
                  "%r %r" % (v, rec.get("error")))
    for name, mk, extras, (want_p, want_f), reason in CASES:
        r = want_reason(reason, "nc")
        for expect, want in (("pass", want_p), ("fail", want_f)):
            v, rec = run_tcp(LIVE["run_tcp_test"], _tcp_case(mk), expect)
            ev = rec.get("evidence", {})
            ok = v == want and rec.get("verdict") == want and ev.get("read_unusable") == r
            if r is not None:
                ok = ok and rec.get("error") == "tcp probe unusable on n1: %s; never read as unreachable" % r
            check("V tcp  %-36s expect %-4s -> %s%s" % (name, expect, want, "" if r is None else " (unusable)"), ok,
                  "%r %r" % (v, rec.get("error")))


leg("V", _leg_v)


# ------------------------------------------------------------------- W: scenario wait_for
def _leg_w():
    for kind, tool in (("ping", "ping"), ("tcp", "nc")):
        for name, mk, extras, (want_p, want_f), reason in CASES + (PING_ONLY if kind == "ping" else []):
            r = want_reason(reason, tool)
            for expect, want in (("pass", want_p), ("fail", want_f)):
                rt = mk() if kind == "ping" else _tcp_case(mk)
                got = run_wait(LIVE["wait_for_predicate"], rt, kind, expect, extras if kind == "ping" else None)
                if r is None:
                    ok = got == ("verdict", want) or (expect == "pass" and want == "fail"
                                                       and got == ("verdict", "fail (F-S20-2 timeout)"))
                else:
                    ok = got == ("raise", "wait_for %s: probe unusable: %s" % (kind, r))
                check("W wait_for %-4s %-36s expect %-4s -> %s" % (kind, name, expect,
                                                                  "raises" if r is not None else want), ok, repr(got))
    # BL-P2-4.5c-243 (REQ-45E-12, rule B06): the timed-out rows, every wait_for type.
    for kind in WF_TYPES:
        got, meta = run_wait_timeout(LIVE["wait_for_predicate"], kind)
        ok = (got == ("returned", "fail") and meta.get("succeeded") is False
              and meta.get("time_to_success_ms") is None and meta.get("time_to_first_success_ms") is None)
        check("W wait_for %-24s expect pass, never succeeds -> failed outcome, time_to_success_ms null, "
              "no exception (BL-P2-4.5c-243)" % kind, ok,
              "%r %r" % (got, None if meta is None else {k: meta.get(k) for k in ("succeeded", "time_to_success_ms")}))
    # BL-P2-4.5c-218 (REQ-45E-13, preserved): the undeclared-kind rows, then their non-vacuity.
    _bypassed = {kind: bypass_read_flag(LIVE["wait_for_predicate"], kind) for kind in UNDECLARED_KINDS}
    for kind in UNDECLARED_KINDS:
        for expect in ("pass", "fail"):
            tries = []
            got = run_wait_undeclared(LIVE["wait_for_predicate"], kind, expect, tries)
            ok = (got[0] == "raise" and got[1] == "RuntimeError"
                  and (len(tries) > 1 if kind == "route_advertised_to" else len(tries) == 1)
                  and got[2].startswith("wait_for %s: collection failed on 'fw': " % kind)
                  and "nft-fw" in got[2])
            check("W wait_for %-20s from an nft-fw vantage (kind not declared) expect %-4s -> the step fails, %s "
                  "(BL-P2-4.5c-218)" % (kind, expect, "at its timeout" if kind == "route_advertised_to" else "at its first read"),
                  ok, "%r after %d" % (got, len(tries)))
        _nv = _bypassed[kind] is not None and run_wait_undeclared(_bypassed[kind], kind, "fail") == ("returned", "pass")
        if _nv:
            print("MUTATION-FAIL: wait_for %s read flag bypassed -> expect: fail passes on an undeclared kind" % kind)
        check("W NV wait_for %s with the read flag's decision bypassed: expect: fail passes, so the row "
              "can fail (BL-P2-4.5c-218)" % kind, _nv)


leg("W", _leg_w)


def _leg_w_no_answer():
    """PO-15 (REQ-PMR-33): (the reads, what expect: pass gives, what expect: fail gives, attempts)."""
    text = "wait_for %s: collection failed on 'n1': HS-7: no answer"
    raised = ("RuntimeError", (text % "route_advertised_to").replace("HS-7", "neighbor 10.0.0.2: HS-7"))  # WI-6, U-14
    for label, reads, on_pass, on_fail, tries in (
            ("no answer, then the route is there", [NO, NO, YES], ("pass", ""), ("fail", ""), 3),
            ("no answer, then the route is not there", [NO, NO, NOT], ("fail", ""), ("pass", ""), 6),
            ("no answer to the end", [NO], raised, raised, 6),
            ("the route is not there, then no answer to the end", [NOT, NOT, NO], raised, raised, 6),
            ("the route is not there, no answer, not there", [NOT, NO, NOT], ("fail", ""), ("pass", ""), 6),
            ("a failed read whose output holds the route, to the end", [(False, True)], raised, raised, 6)):
        for expect, want in (("pass", on_pass), ("fail", on_fail)):
            got = run_wait_scripted("route_advertised_to", expect, reads)
            check("W wait_for route_advertised_to expect %-4s, %s -> %s after %d reads (REQ-PMR-33, PO-15)"
                  % (expect, label, want[0], tries), got == want + (tries, [0.7] * (tries - 1)), repr(got))
    for kind in sorted(set(WAIT_ARGS) - {"route_advertised_to"}):
        got = [run_wait_scripted(kind, expect, [NO, NO, YES]) for expect in ("pass", "fail")]
        check("W control: wait_for %s ends at its first read with no answer, under both expects (PB-7)" % kind,
              got == [("RuntimeError", text % kind, 1, [])] * 2, repr(got))


leg("W no answer", _leg_w_no_answer)


# ------------------------------------------------------------------- D: detection
def _leg_d():
    _missed = []
    for name, mk, extras, _w, reason in CASES + PING_ONLY:
        if reason is None:
            continue
        v, _rec = run_ping(OLD["run_ping_test"], mk(), extras, "fail")
        if v != "pass":
            _missed.append("ping " + name)
        if not extras:
            v, _rec = run_tcp(OLD["run_tcp_test"], _tcp_case(mk), "fail")
            if v != "pass":
                _missed.append("tcp " + name)
            for kind in ("ping", "tcp"):
                rt = mk() if kind == "ping" else _tcp_case(mk)
                if run_wait(OLD["wait_for_predicate"], rt, kind, "fail") != ("verdict", "pass"):
                    _missed.append("wait_for %s %s" % (kind, name))
    check("D the 02669cd forms pass every broken probe under expect: fail (test paths and wait_for): "
          "the defect is reproduced, so V and W are not vacuous", not _missed, ", ".join(_missed))


leg("D", _leg_d)


# ------------------------------------------------------------------- G: through the lab (PO-33)
OUT = "an answer from outside the lab is never read as reachable"
UNREAD = "an answer whose route cannot be read is never read as reachable"  # S1D2-S25-R8
NEVER = "never read as unreachable"
ETH0 = "2: eth0    inet 172.20.20.5/24 brd 172.20.20.255 scope global eth0\\       valid_lft forever preferred_lft forever\n"
GUEST_ADDRS = ("2: eth0    inet 10.0.0.15/24 scope global eth0\\       valid_lft forever preferred_lft forever\n"
               "6: Ethernet0    inet 10.0.0.0/31 scope global Ethernet0\\       valid_lft forever preferred_lft forever\n"
               "6: Ethernet0    inet 10.0.0.1/30 brd 10.0.0.3 scope global Ethernet0\\       valid_lft forever preferred_lft forever\n"
               "7: Ethernet4    inet 10.0.0.2/31 scope global Ethernet4\\       valid_lft forever preferred_lft forever\n")
R_MGMT = (0, "10.0.0.2 via 172.20.20.1 dev eth0 src 172.20.20.5 uid 0 \n    cache \n", "")
R_LOCAL = (0, "local 10.0.0.2 dev lo src 10.0.0.2 uid 0 \n    cache <local> \n", "")
R_GUEST_LAB = (0, "10.0.0.2 dev Ethernet0 src 10.0.0.1 uid 1000 \n    cache \n", SONIC_PRE)
R_GUEST_MGMT = (0, "10.0.0.2 via 10.0.0.2 dev eth0 src 10.0.0.15 uid 1000 \n    cache \n", SONIC_PRE)
R_GUEST_STOCK = (0, "local 10.0.0.2 dev lo table local src 10.0.0.2 uid 1000 \n    cache <local> \n", SONIC_PRE)
REPLY = (0, "2 received", "")
WHY_MGMT = "route to 10.0.0.2 leaves node 'n1' through eth0, which carries no address the topology declares for it"
WHY_OWN = "10.0.0.2 is an address of node 'n1' that the topology does not declare"
TOPO_RID = {"nodes": [{"name": "n1", "router_id": "10.0.0.2"}, {"name": "n2"}], "links": TOPO["links"]}
# name, mock factory, topology, and the reason under expect: pass (None: the reply counts). A reason that starts
# "cannot read" is a read that gave no answer (R8's ending); any other is a reply from outside the lab (R3's).
G_CASES = [
    ("reply through the lab", lambda: MockRT(REPLY), TOPO, None),
    ("reply through management", lambda: MockRT(REPLY, route=R_MGMT, dev_addrs=ADDRS + ETH0), TOPO, WHY_MGMT),
    ("reply to an undeclared own address", lambda: MockRT(REPLY, route=R_LOCAL), TOPO, WHY_OWN),
    ("reply to a declared own address (router_id)", lambda: MockRT(REPLY, route=R_LOCAL), TOPO_RID, None),
    ("guest reply through a lab port", lambda: MockRT(REPLY, route=R_GUEST_LAB, dev_addrs=GUEST_ADDRS), TOPO, None),
    ("guest reply through management", lambda: MockRT(REPLY, route=R_GUEST_MGMT, dev_addrs=GUEST_ADDRS), TOPO,
     WHY_MGMT),
    ("guest reply to its stock port address", lambda: MockRT(REPLY, route=R_GUEST_STOCK), TOPO, WHY_OWN),
    ("route read exits 2", lambda: MockRT(REPLY, route=(2, "", "RTNETLINK answers: Network is unreachable\n")), TOPO,
     "cannot read the route to 10.0.0.2 on node 'n1' (ip exited 2: RTNETLINK answers: Network is unreachable)"),
    ("route read not a route", lambda: MockRT(REPLY, route=(0, "garbage\n", "")), TOPO,
     "cannot read the route to 10.0.0.2 on node 'n1' (no route in the output)"),
    ("route read raised", lambda: MockRT(REPLY, route=[RuntimeError("transport down")]), TOPO,
     "cannot read the route to 10.0.0.2 on node 'n1' (transport down)"),
    ("address read exits 1", lambda: MockRT(REPLY, addr_fail=(1, 'Device "eth1" does not exist.\n')), TOPO,
     "cannot read the addresses of eth1 on node 'n1' (ip exited 1: Device \"eth1\" does not exist.)"),
]


def _route_reads(rt):
    return [c for c in rt.calls if c[:3] == ["ip", "route", "get"]]


def _g_run(kind, text, rt, topo, expect, extras=None, real_retry=False):
    """One site, one case: ("verdict", v, record) on the test path, or run_wait's pair for wait_for."""
    cap = {}
    ns = ns_with(text, rt, cap)
    ns["topo"] = topo
    if real_retry:
        ns["retry_until"] = E.retry_until
    if kind in ("ping", "tcp") and text in (LIVE.get("run_ping_test"), LIVE.get("run_tcp_test"),
                                            PRE16.get("run_ping_test"), PRE16.get("run_tcp_test")):
        if kind == "ping":
            t = {"expect": expect, "dst": "10.0.0.2", "timeout_s": 1, **(extras or {})}
            ns["run_ping_test"](test_name="t", src="n1", dst="10.0.0.2", t=t, record_fn=lambda **kw: cap.update(kw))
        else:
            t = {"expect": expect, "port": 80, "listener": False, "timeout_s": 1}
            ns["run_tcp_test"](test_name="t", src="n1", dst="n2", t=t, record_fn=lambda **kw: cap.update(kw))
        return "verdict", cap.get("verdict"), cap
    ns["retry_until"] = E.retry_until
    wf = {"type": kind, "from": "n1", "to": "10.0.0.2", "expect": expect, "timeout": 1, "interval_s": 0.05,
          **({"port": 80} if kind == "tcp" else {}), **(extras or {})}
    try:
        res = ns["wait_for_predicate"](wf)
    except ValueError as exc:
        return "raise", str(exc), {}
    except TypeError:
        # F-S20-2: only PRE16, a form of record, still raises TypeError on an expect: pass timeout; the live
        # form returns its failed outcome (BL-P2-4.5c-243, REQ-45E-12).
        return "verdict", "fail (F-S20-2 timeout)", {}
    return "verdict", res[5], {}


def _leg_g():
    for name, mk, topo, why in G_CASES:
        for kind, site in (("ping", "run_ping_test"), ("tcp", "run_tcp_test")):
            for expect in ("pass", "fail"):
                rt = mk()
                got, v, rec = _g_run(kind, LIVE[site], rt, topo, expect)
                ev = rec.get("evidence", {})
                if expect == "fail":
                    ok = v == "fail" and "read_unusable" not in ev and not _route_reads(rt)
                    want = "fail, no route read"
                elif why is None:
                    ok = v == "pass" and "read_unusable" not in ev and len(_route_reads(rt)) == 1
                    want = "pass"
                else:
                    _ending = UNREAD if why.startswith("cannot read") else OUT
                    ok = (v == "fail" and ev.get("read_unusable") == why
                          and rec.get("error") == "%s probe unusable on n1: %s; %s" % (kind, why, _ending))
                    want = "fail (route unread)" if _ending is UNREAD else "fail (outside)"
                check("G %-4s %-44s expect %-4s -> %s" % (kind, name, expect, want), ok, "%r %r" % (v, rec.get("error")))
            for expect in ("pass", "fail"):
                rt = mk()
                got = _g_run(kind, LIVE["wait_for_predicate"], rt, topo, expect)[:2]
                if expect == "fail":
                    ok, want = got == ("verdict", "fail") and not _route_reads(rt), "fail, no route read"
                elif why is None:
                    ok, want = got == ("verdict", "pass"), "pass"
                else:
                    ok, want = got == ("raise", "wait_for %s: probe unusable: %s" % (kind, why)), "raises"
                check("G wait_for %-4s %-35s expect %-4s -> %s" % (kind, name, expect, want), ok, repr(got))
    # src_ip and src_if select `from` and `oif` (ping only: tcp has neither).
    for extras, tail in (({"src_ip": "10.0.0.1"}, ["from", "10.0.0.1"]), ({"src_if": "eth1"}, ["oif", "eth1"])):
        for site in ("run_ping_test", "wait_for_predicate"):
            rt = MockRT(REPLY, addrs=ADDRS)
            got = _g_run("ping", LIVE[site], rt, TOPO, "pass", extras)
            ok = got[1] == "pass" and _route_reads(rt) == [["ip", "route", "get", "10.0.0.2"] + tail]
            check("G %s with %s reads `ip route get 10.0.0.2 %s`" % (site, list(extras)[0], " ".join(tail)), ok,
                  "%r %r" % (got[:2], _route_reads(rt)))
    # R2: a management reply followed by a lab reply passes; a window that ends on an outside reply (the
    # last answered attempt) followed by no answer fails with that reply's reason.
    for site in ("run_ping_test", "wait_for_predicate"):
        rt = MockRT(REPLY, route=[R_MGMT, ROUTE_LAB], dev_addrs=ADDRS + ETH0)
        got = _g_run("ping", LIVE[site], rt, TOPO, "pass", real_retry=True)
        check("G %s: a management reply, then a lab reply -> pass (the window goes on)" % site,
              got[1] == "pass" and len(_route_reads(rt)) == 2, "%r %r" % (got[:2], _route_reads(rt)))
        rt = MockRT(REPLY, route=R_MGMT, dev_addrs=ADDRS + ETH0, probes=[REPLY, (1, "0 received", "")])
        got = _g_run("ping", LIVE[site], rt, TOPO, "pass", real_retry=True)
        if site == "run_ping_test":
            ok = got[1] == "fail" and got[2].get("evidence", {}).get("read_unusable") == WHY_MGMT
        else:
            ok = got[:2] == ("raise", "wait_for ping: probe unusable: %s" % WHY_MGMT)
        check("G %s: an outside reply, then no answer to the end of the window -> fails with the reply's reason" % site,
              ok, repr(got[:2]))


leg("G", _leg_g)


# ------------------------------------------------------------------- N: detection (PO-33)
def _leg_n():
    _missed = []
    for name, mk, topo, why in G_CASES:
        if why is None or why.startswith("cannot read"):
            continue
        for kind, site in (("ping", "run_ping_test"), ("tcp", "run_tcp_test")):
            if _g_run(kind, PRE16[site], mk(), topo, "pass")[1] != "pass":
                _missed.append("%s %s" % (kind, name))
            if _g_run(kind, PRE16["wait_for_predicate"], mk(), topo, "pass")[:2] != ("verdict", "pass"):
                _missed.append("wait_for %s %s" % (kind, name))
    check("N the sites with the WI-16 check removed pass every reply from outside the lab under expect: pass "
          "(test paths and wait_for): the removal is reported, so G is not vacuous", not _missed, ", ".join(_missed))


leg("N", _leg_n)


# ------------------------------------------------------------------- PO-18: the guest tcp probe (§4.5-g WI-12)
# n1's resolved runtime is vm, as resolve_topology writes it for a sonic-vm node: its tcp probe is the guest's.
TOPO_VM = {"nodes": [{"name": "n1", "runtime": "vm"}, {"name": "n2"}], "links": TOPO["links"]}
# The probe's text as measured through rt.exec on a sonic-vm guest (lab probe record 04, 2026-12-20).
GUEST_PROBE_SHA256 = "70a69a008abf2148533f52ec113854e2dba762267e650171525c98aed61074ea"
GLINE = "cassian-tcp-probe: %s\n"
P18_ANSWERS = [(10, "refused"), (11, "timed_out"), (12, "os_error")]
# d: an exit in the set with no line, with another class's line, or with a last line that is not the probe's.
P18_DISAGREE = [(0, ""), (10, ""), (0, GLINE % "refused"), (10, GLINE % "connected"), (11, GLINE % "os_error"),
                (12, GLINE % "timed_out"), (10, GLINE % "refused" + "trailing text\n")]
# e: exits outside the four, each printed with the connected line, so an exit read past is a pass.
P18_OUTSIDE = (1, 2, 3, 4, 5, 6, 127, 255)


def _p18_why(rc, out):
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    return "the probe exited %d but said '%s'" % (rc, lines[-1] if lines else "")


def _p18_tcp(rt, expect, topo=None):
    cap = {}
    ns = ns_with(LIVE["run_tcp_test"], rt, cap)
    ns["topo"] = TOPO_VM if topo is None else topo
    t = {"expect": expect, "port": 80, "listener": False, "timeout_s": 1}
    v = ns["run_tcp_test"](test_name="t", src="n1", dst="n2", t=t, record_fn=lambda **kw: cap.update(kw))
    return v, cap


def _p18_wait(rt, expect):
    ns = ns_with(LIVE["wait_for_predicate"], rt, {})
    ns["topo"] = TOPO_VM
    ns["retry_until"] = E.retry_until
    wf = {"type": "tcp", "from": "n1", "to": "10.0.0.2", "port": 80, "expect": expect, "timeout": 1,
          "interval_s": 0.05}
    try:
        return "verdict", ns["wait_for_predicate"](wf)[5]
    except ValueError as exc:
        return "raise", str(exc)


def _probe_calls(rt):
    return [c for c in rt.calls if c[:1] == ["python3"]]


def _nc_calls(rt):
    return [c for c in rt.calls if c[:1] != ["python3"] and ("nc " in " ".join(c) or c[-1:] == ["command -v nc"])]


def _p18_unusable(v, rec, why):
    return (v == "fail" and rec.get("verdict") == "fail"
            and rec.get("evidence") == {"cmd": "python3 tcp probe", "read_unusable": why}
            and rec.get("error") == "tcp probe unusable on n1: %s; never read as unreachable" % why)


def _leg_p18():
    probe = getattr(E, "_TCP_GUEST_PROBE", "")
    check("PO-18 b the guest probe is the text measured through rt.exec (lab probe record 04, sha256 pinned)",
          sha(probe) == GUEST_PROBE_SHA256, sha(probe))
    for expect, want in (("pass", "pass"), ("fail", "fail")):
        rt = MockRT((0, GLINE % "connected", SONIC_PRE))
        v, rec = _p18_tcp(rt, expect)
        ok = (v == want and rec.get("observed") == "pass"
              and rec.get("evidence") == {"cmd": "python3 tcp probe", "probe_class": "connected"}
              and rec.get("meta", {}).get("rc") == 0 and ["sh", "-c", "command -v python3"] in rt.calls
              and _probe_calls(rt) == [["python3", "-c", probe, "10.0.0.2", "80", "2"]] and not _nc_calls(rt))
        check("PO-18 b guest, exit 0 with its line, expect %-4s -> observed pass, verdict %s, probe_class connected"
              % (expect, want), ok, "%r %r %r" % (v, rec.get("evidence"), [c[3:] for c in _probe_calls(rt)]))
    for rc, cls in P18_ANSWERS:
        for expect, want in (("pass", "fail"), ("fail", "pass")):
            v, rec = _p18_tcp(MockRT((rc, GLINE % cls, SONIC_PRE)), expect)
            ok = (v == want and rec.get("observed") == "fail"
                  and rec.get("evidence") == {"cmd": "python3 tcp probe", "probe_class": cls}
                  and rec.get("meta", {}).get("rc") == rc
                  and rec.get("error") == ("" if want == "pass" else "tcp mismatch (expected pass, observed fail)"))
            check("PO-18 c guest, exit %-3d with its line (%s), expect %-4s -> observed fail, verdict %s"
                  % (rc, cls, expect, want), ok, "%r %r %r" % (v, rec.get("evidence"), rec.get("error")))
    for rc, out in P18_DISAGREE:
        for expect in ("pass", "fail"):
            v, rec = _p18_tcp(MockRT((rc, out, SONIC_PRE)), expect)
            check("PO-18 d guest, exit %-3d saying %-36r expect %-4s -> unusable" % (rc, out.strip(), expect),
                  _p18_unusable(v, rec, _p18_why(rc, out)), "%r %r" % (v, rec.get("error")))
    for rc in P18_OUTSIDE:
        for expect in ("pass", "fail"):
            v, rec = _p18_tcp(MockRT((rc, GLINE % "connected", "")), expect)
            check("PO-18 e guest, exit %-3d with the connected line, expect %-4s -> unusable" % (rc, expect),
                  _p18_unusable(v, rec, "python3 exited %d" % rc), "%r %r" % (v, rec.get("error")))
    for tool_rc in (127, 1):
        for expect in ("pass", "fail"):
            rt = MockRT((127, "", "bash: line 1: python3: command not found\n"), tool_rc=tool_rc)
            v, rec = _p18_tcp(rt, expect)
            ok = (_p18_unusable(v, rec, "python3 is not available on node 'n1'")
                  and ["sh", "-c", "command -v python3"] in rt.calls and not _probe_calls(rt))
            check("PO-18 f guest, python3 absent (command -v exits %d), expect %-4s -> unusable, no probe sent"
                  % (tool_rc, expect), ok, "%r %r" % (v, rec.get("error")))
    for nc_rc, expect, want in ((0, "pass", "pass"), (1, "fail", "pass"), (1, "pass", "fail")):
        rt = MockRT((nc_rc, "", ""))
        v, rec = _p18_tcp(rt, expect, topo=TOPO)
        ok = (v == want and rec.get("evidence") == {"cmd": "nc -z"} and not _probe_calls(rt)
              and ["sh", "-c", "command -v nc"] in rt.calls and ["sh", "-lc", "nc -z -w 2 10.0.0.2 80"] in rt.calls)
        check("PO-18 g container source, nc exits %d, expect %-4s -> verdict %s, the nc path, no probe_class"
              % (nc_rc, expect, want), ok, "%r %r" % (v, rec.get("evidence")))
    rt = MockRT((0, GLINE % "connected", SONIC_PRE), route=R_GUEST_MGMT, dev_addrs=GUEST_ADDRS)
    v, rec = _p18_tcp(rt, "pass")
    ok = (v == "fail" and rec.get("evidence") == {"cmd": "python3 tcp probe", "read_unusable": WHY_MGMT}
          and rec.get("error") == "tcp probe unusable on n1: %s; %s" % (WHY_MGMT, OUT) and len(_route_reads(rt)) == 1)
    check("PO-18 h guest, connected, the route leaves through management, expect pass -> not a pass", ok,
          "%r %r" % (v, rec.get("error")))
    rt = MockRT((0, GLINE % "connected", SONIC_PRE), route=R_GUEST_MGMT, dev_addrs=GUEST_ADDRS)
    got = _p18_wait(rt, "pass")
    check("PO-18 h wait_for tcp from a guest, connected through management, expect pass -> raises",
          got == ("raise", "wait_for tcp: probe unusable: %s" % WHY_MGMT), repr(got))
    for rc, out, expect in ((0, GLINE % "connected", "pass"), (10, GLINE % "refused", "fail")):
        rt = MockRT((rc, out, SONIC_PRE))
        got = _p18_wait(rt, expect)
        calls = _probe_calls(rt)
        ok = (got == ("verdict", "pass") and bool(calls) and calls[0][:5] == ["python3", "-c", probe, "10.0.0.2", "80"]
              and not _nc_calls(rt))
        check("PO-18 i wait_for tcp from a guest, exit %d with its line, expect %-4s -> satisfied, the guest probe, "
              "no nc" % (rc, expect), ok, "%r %r" % (got, [c[3:] for c in calls[:1]]))
    for rc, out, why in ([(rc, out, _p18_why(rc, out)) for rc, out in P18_DISAGREE]
                         + [(rc, GLINE % "connected", "python3 exited %d" % rc) for rc in P18_OUTSIDE]):
        for expect in ("pass", "fail"):
            rt = MockRT((rc, out, ""))
            got = _p18_wait(rt, expect)
            check("PO-18 i wait_for tcp from a guest, exit %-3d saying %-36r expect %-4s -> raises unusable"
                  % (rc, out.strip(), expect),
                  got == ("raise", "wait_for tcp: probe unusable: %s" % why) and not _nc_calls(rt), repr(got))
    rt = MockRT((127, "", ""), tool_rc=127)
    got = _p18_wait(rt, "fail")
    check("PO-18 i wait_for tcp from a guest, python3 absent -> raises unusable, no probe sent, no nc",
          got == ("raise", "wait_for tcp: probe unusable: python3 is not available on node 'n1'")
          and not _probe_calls(rt) and not _nc_calls(rt), repr(got))


leg("PO-18", _leg_p18)


# ------------------------------------------------------------------- K: docker
class DockerRT:
    """Each command in a throwaway container of `image` (no network, no pull)."""

    def __init__(self, image):
        self.image = image

    def is_running(self, lab, node):
        return True

    def exec(self, lab, node, cmd, *, check=False, capture_output=True, interactive=False, timeout_s=None):
        argv = ["docker", "run", "--rm", "--pull", "never", "--network", "none", "--entrypoint", cmd[0],
                self.image, *cmd[1:]]
        return subprocess.run(argv, capture_output=True, text=True, timeout=120)


IMAGES = {"frr": M.nos_default_image("frr"), "host": "wbitt/network-multitool:latest",
          "nft-fw": "ghcr.io/cassian-gate/nft-fw:latest"}


def _leg_k():
    try:
        _docker = subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"],
                                 capture_output=True, text=True, timeout=60).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        _docker = False
    check("K docker is reachable (a missing docker is a FAIL, not a skip)", _docker)
    for role, image in IMAGES.items():
        present = _docker and subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode == 0
        check("K %s image present: %s" % (role, image), present)
        if present:
            leg("K %s" % role, lambda role=role, image=image: _k_image(role, image))


def _k_image(role, image):
    """The K checks on one image (its own leg, so one image that raises does not hide the others)."""
    rt = DockerRT(image)
    for tool in ("ping", "nc"):
        check("K %s: %s probe usable" % (role, tool), E._probe_unusable(rt, "lab", "n1", tool) is None)
    check("K %s: a missing tool is 'not available'" % role,
          E._probe_unusable(rt, "lab", "n1", "nosuchtool-hs7") == "nosuchtool-hs7 is not available on node 'n1'")
    check("K %s: src_if lo usable" % role, E._probe_unusable(rt, "lab", "n1", "ping", src_if="lo") is None)
    check("K %s: src_if nosuchif0 is not an interface" % role,
          E._probe_unusable(rt, "lab", "n1", "ping", src_if="nosuchif0")
          == "src_if 'nosuchif0' is not an interface of node 'n1'")
    check("K %s: src_ip 127.0.0.1 usable" % role, E._probe_unusable(rt, "lab", "n1", "ping", src_ip="127.0.0.1") is None)
    check("K %s: src_ip 203.0.113.77 is not an address" % role,
          E._probe_unusable(rt, "lab", "n1", "ping", src_ip="203.0.113.77")
          == "src_ip '203.0.113.77' is not an address of node 'n1'")
    _cp = rt.exec("lab", "n1", ["ping", "-c", "1", "-W", "1", "192.0.2.1"])
    check("K %s: ping with no route exits inside the range (rc %s) and is a network answer" % (role, _cp.returncode),
          _cp.returncode in (1, 2) and E._probe_exit_unexplained(rt, "lab", "n1", "ping", _cp) is None)
    _cp = rt.exec("lab", "n1", ["sh", "-lc", "nc -z -w 1 127.0.0.1 9"])
    check("K %s: nc to a closed port exits inside the range (rc %s) and is a network answer" % (role, _cp.returncode),
          _cp.returncode == 1 and E._probe_exit_unexplained(rt, "lab", "n1", "nc", _cp) is None)
    # KG (PO-33, WI-16): the through-the-lab check on the image's own iproute2.
    _lo = {"nodes": [{"name": "n1", "router_id": "127.0.0.1"}], "links": []}
    check("KG %s: a reply to a declared own address (lo, router_id) counts" % role,
          E._probe_egress_unusable(rt, "lab", "n1", "127.0.0.1", _lo) is None)
    check("KG %s: a reply to an undeclared own address is caught" % role,
          E._probe_egress_unusable(rt, "lab", "n1", "127.0.0.1", {"nodes": [{"name": "n1"}], "links": []})
          == "127.0.0.1 is an address of node 'n1' that the topology does not declare")
    _why = E._probe_egress_unusable(rt, "lab", "n1", "192.0.2.1", _lo)
    check("KG %s: a destination with no route is a route read with no answer" % role,
          str(_why).startswith("cannot read the route to 192.0.2.1 on node 'n1' (ip exited "), repr(_why))


leg("K", _leg_k)


# =================================================================== PO-31 (WI-14)
# WI-14 (findings F-S1D2-C3-6 and F-S1D2-C3-10; founder rulings E1 to E6 of 2026-10-27, rulings
# note 3, and ruling 1 of rulings note 4): an exec whose output was not judged -- the call
# raised, the command exited non-zero, or the assertion could not be evaluated -- fails
# whatever `expect` says. Exit 0 with an assertion that evaluated keeps its four-quadrant
# verdict; a backend that reports no exit status is judged on its output.
import json  # noqa: E402

import cassian_tests as T  # noqa: E402

ORACLE_SHA256["run_exec_test"] = "f71ebdcc0374f23d25b918e82f2558263fb9a1c3bf18854dcb6966417a659306"
# The WI-14 edits, as (02669cd text, WI-14 text) pairs at the engine's own indentation.
WI14_EDITS = [
    (r'''        verdict = "pass" if observed == expected else "fail"

''',
     r'''        verdict = "pass" if observed == expected else "fail"

        # Stage-1 gap item (d)(2) WI-14 (F-S1D2-C3-6). The command's exit status was ignored, so a
        # command that did not answer (unknown command, stopped daemon, ssh down) left empty or
        # error output that a not_contains, or any expect: fail, read as a pass; an exec that
        # raised (timeout) also passed under expect: fail. Measured 2026-10-27 on every allowed
        # exec form of every node type that has one: each answer exits 0, including the routing
        # shell's answers about absent objects; a non-zero exit is a command error, a stopped
        # daemon or a transport failure -- or, for SONiC's show CLI and nft, an absent object,
        # which the exit status cannot tell apart from a usage error. An exec that raised or
        # exited non-zero is never judged on its output: verdict fail whatever expect says. A
        # backend that reports no exit status (rt.exec returning str) is judged on its output.
        # F-S1D2-C3-10: an assertion that could not be evaluated on an answer (output not JSON,
        # a missing path, an ordering on a non-number) is not judged either; its error is the
        # evaluator's own.
        _exec_unusable = exec_error or None
        if _exec_unusable is None and isinstance(returncode, int) and not isinstance(returncode, bool) \
                and returncode != 0:
            _exec_unusable = f"exited {returncode}"
            observed = "fail"
            eval_error = f"exec command exited {returncode} on {src}; its output is not judged"
        if _exec_unusable is not None or eval_error:
            verdict = "fail"

'''),
    (r'''            "returncode": returncode,
            "truncated": _truncated,
''',
     r'''            "returncode": returncode,
            "truncated": _truncated,
            **({"read_unusable": _exec_unusable} if _exec_unusable is not None else {}),
'''),
    (r'''            if eval_error:
                observed_state_payload["eval_error"] = eval_error
''',
     r'''            if eval_error:
                observed_state_payload["eval_error"] = eval_error
            if _exec_unusable is not None:
                # WI-14: the output was not judged, so the reason is in stderr (a stopped
                # daemon, a usage error, the transport); render it in the failure block.
                observed_state_payload["stderr_excerpt"] = stderr[:_EXEC_EVIDENCE_CAP]
'''),
]


def _leg_o14():
    _live = raw("run_exec_test")
    _old = _live
    _ok = True
    for _before, _after in WI14_EDITS:
        _ok = _ok and _old.count(_after) == 1
        _old = _old.replace(_after, _before, 1)
    LIVE["run_exec_test"] = textwrap.dedent(_live)
    OLD["run_exec_test"] = textwrap.dedent(_old)
    check("O run_exec_test is the 02669cd extraction with exactly the WI-14 edits applied (sha256 pinned)",
          _ok and sha(OLD["run_exec_test"]) == ORACLE_SHA256["run_exec_test"], sha(OLD["run_exec_test"]))


leg("O", _leg_o14)


class ExecRT:
    """`r` is (rc, stdout, stderr) for a CompletedProcess, ("str", text) for a backend that
    returns a string, or "timeout" for a call that raises."""

    def __init__(self, r):
        self.r = r

    def exec(self, lab, node, cmd, *, check=False, capture_output=True, interactive=False, timeout_s=None):
        if self.r == "timeout":
            raise subprocess.TimeoutExpired(cmd, timeout_s or 30)
        if self.r[0] == "str":
            return self.r[1]
        rc, out, err = self.r
        return CP(cmd, rc, out, err)


GUEST = SONIC_PRE.rstrip("\n") + "\n"
FIELD_IDLE = {"field": {"path": ["ipv4Unicast", "peers", "10.0.0.2", "state"], "op": "==", "value": "Idle"}}
# tag, runtime outcome, assertion, verdict for expect pass / expect fail, how the output is taken:
#   "judged" (exit 0, evaluated), "exited" (non-zero exit), "raised" (the call raised),
#   "unevaluable" (exit 0, the assertion could not be evaluated: the evaluator's own text)
EXEC_CASES = [
    ("M1 answer, assertion holds", (0, "FRRouting 10.7.1", ""), {"contains": "FRRouting"}, ("pass", "fail"),
     "judged", None),
    ("M2 answer about an absent object", (0, "% Network not in table\n", ""), {"not_contains": "203.0.113.200/32"},
     ("pass", "fail"), "judged", None),
    ("M3 empty answer on a guest", (0, "", GUEST), {"not_contains": "203.0.113.200"}, ("pass", "fail"), "judged", None),
    ("M4 daemon not running", (1, "", "ospfd is not running\n"), {"not_contains": "10.0.0.1"}, ("fail", "fail"),
     "exited", None),
    ("M5 unknown command", (1, "% Unknown command: show bgp nbr\n", ""), {"contains": "Established"},
     ("fail", "fail"), "exited", None),
    ("M6 usage error on a guest", (2, "", GUEST + "Error: Got unexpected extra argument (json)\n"),
     {"not_contains": "Active"}, ("fail", "fail"), "exited", None),
    ("M7 neighbour not configured on a guest", (2, "", GUEST + "Error:  Bgp neighbor 203.0.113.200 not configured\n"),
     {"contains": "Established"}, ("fail", "fail"), "exited", None),
    ("M8 absent nft table", (1, "", "Error: No such file or directory\n"), {"contains": "table inet t"},
     ("fail", "fail"), "exited", None),
    ("M9 transport down", (255, "", "ssh: connect to host x port 22: Connection refused\n"),
     {"not_contains": "Established"}, ("fail", "fail"), "exited", None),
    ("M10 the call timed out", "timeout", {"not_contains": "x"}, ("fail", "fail"), "raised", None),
    ("M11 backend with no exit status", ("str", "FRRouting 10.7.1"), {"contains": "FRRouting"}, ("pass", "fail"),
     "judged", None),
    ("M12 empty JSON object, missing path", (0, "{}", ""), FIELD_IDLE, ("fail", "fail"), "unevaluable",
     "field: path segment 'ipv4Unicast' missing or parent not a dict"),
    ("M13 output not JSON", (0, "BGP table version is 3\n", ""), FIELD_IDLE, ("fail", "fail"), "unevaluable",
     "field: stdout is not valid JSON"),
    ("M14 ordering on a string", (0, '{"x": "abc"}', ""), {"field": {"path": ["x"], "op": ">=", "value": 1}},
     ("fail", "fail"), "unevaluable", "field: ordering comparison requires numeric operands"),
    ("M15 field evaluated, predicate false", (0, '{"ipv4Unicast": {"peers": {"10.0.0.2": {"state": "Active"}}}}', ""),
     FIELD_IDLE, ("fail", "pass"), "judged", None),
    ("M16 field == across types (judged)", (0, '{"x": 5}', ""), {"field": {"path": ["x"], "op": "==", "value": "5"}},
     ("fail", "pass"), "judged", None),
    ("M17 no exit status, missing path", ("str", "{}"), FIELD_IDLE, ("fail", "fail"), "unevaluable",
     "field: path segment 'ipv4Unicast' missing or parent not a dict"),
]


def run_exec(text, r, assertion, expect):
    cap = {}
    ns = ns_with(text, ExecRT(r), cap)
    t = {"kind": "exec", "command": "show ip route", "assertion": assertion, "expect": expect}
    v = ns["run_exec_test"](test_name="t", src="s1", t=t, record_fn=lambda **kw: cap.update(kw))
    return v, cap


def _exec_record_ok(rec, r, how, expect, want, text):
    ev = rec.get("evidence") or {}
    os_ = rec.get("observed_state") or {}
    if rec.get("verdict") != want:
        return False
    if how == "exited":
        rc = r[0]
        return (ev.get("read_unusable") == "exited %d" % rc and rec.get("observed") == "fail"
                and rec.get("error") == "exec command exited %d on s1; its output is not judged" % rc
                and os_.get("returncode") == rc and os_.get("stderr_excerpt") == r[2])
    if how == "raised":
        return (str(ev.get("read_unusable") or "").startswith("exec failed: ") and rec.get("observed") == "fail"
                and rec.get("error") == ev.get("read_unusable") and os_.get("stderr_excerpt") == "")
    if how == "unevaluable":
        return ("read_unusable" not in ev and rec.get("observed") == "fail" and rec.get("error") == text
                and os_.get("eval_error") == text and "stderr_excerpt" not in os_)
    # judged
    if "read_unusable" in ev or "stderr_excerpt" in os_:
        return False
    if want == "pass":
        return rec.get("error") == ""
    return rec.get("error") == "exec assertion not satisfied (observed %s, expected %s)" % (
        rec.get("observed"), expect)


# ------------------------------------------------------------------- X: exec verdicts and texts
def _leg_x():
    for name, r, assertion, (want_p, want_f), how, text in EXEC_CASES:
        for expect, want in (("pass", want_p), ("fail", want_f)):
            v, rec = run_exec(LIVE["run_exec_test"], r, assertion, expect)
            check("X exec %-40s expect %-4s -> %s (%s)" % (name, expect, want, how),
                  v == want and _exec_record_ok(rec, r, how, expect, want, text),
                  "%r %r %r" % (v, rec.get("error"), (rec.get("evidence") or {}).get("read_unusable")))


leg("X", _leg_x)


# ------------------------------------------------------------------- E: exec detection
def _leg_e():
    false_passes = [("M4", "pass"), ("M5", "fail"), ("M6", "pass"), ("M9", "pass"), ("M10", "fail")]
    unevaluable = [("M12", "fail"), ("M13", "fail"), ("M14", "fail"), ("M17", "fail")]
    absent_loud = [("M7", "fail"), ("M8", "fail")]
    by_tag = {c[0].split()[0]: c for c in EXEC_CASES}

    def old_verdict(tag, expect):
        c = by_tag[tag]
        return run_exec(OLD["run_exec_test"], c[1], c[2], expect)[0]

    for label, cells in (("the five F-S1D2-C3-6 false passes", false_passes),
                         ("the F-S1D2-C3-10 unevaluable assertions under expect: fail", unevaluable),
                         ("absent objects reported by a non-zero exit, now failed loudly", absent_loud)):
        missed = ["%s/%s" % c for c in cells if old_verdict(*c) != "pass"]
        check("E the 02669cd form passes %s (%s): the defect is reproduced, so X is not vacuous"
              % (label, ", ".join("%s/%s" % c for c in cells)), not missed, ", ".join(missed))
    same = []
    for name, r, assertion, _w, how, _t in EXEC_CASES:
        if how != "judged":
            continue
        for expect in ("pass", "fail"):
            if run_exec(OLD["run_exec_test"], r, assertion, expect)[0] != run_exec(LIVE["run_exec_test"], r, assertion,
                                                                                   expect)[0]:
                same.append("%s/%s" % (name.split()[0], expect))
    check("E every judged answer keeps its 02669cd verdict (M1, M2, M3, M11, M15, M16, both expects)",
          not same, ", ".join(same))


leg("E", _leg_e)


# ------------------------------------------------------------------- R: render (DC v2.1 section 13(b)(c))
def _summary_for(rec):
    t = {"name": rec["name"], "kind": rec["kind"], "from": rec["src"], "to": rec["dst"],
         "expected": rec["expected"], "observed": rec["observed"], "verdict": rec["verdict"],
         "duration_ms": rec["duration_ms"], "error": rec["error"], "evidence": rec["evidence"],
         "meta": rec.get("meta")}
    if rec.get("observed_state") is not None:
        t["observed_state"] = rec["observed_state"]
    res = {"lab": "hs7", "result": "fail", "summary": {"total": 1, "passed": 0, "failed": 1},
           "tests": [t], "scenarios": [], "events": []}
    return T._format_test_summary(res).split("\n")


def _leg_r():
    by_tag = {c[0].split()[0]: c for c in EXEC_CASES}
    for tag, expect in (("M4", "pass"), ("M6", "fail"), ("M10", "pass"), ("M12", "fail")):
        _n, r, assertion, _w, how, text = by_tag[tag]
        _v, rec = run_exec(LIVE["run_exec_test"], r, assertion, expect)
        lines = _summary_for(rec)
        os_ = rec.get("observed_state") or {}
        want = [" - t (exec) s1-> : %s" % rec["error"], "    exec:", "      command: show ip route",
                "      assertion: %s" % json.dumps(assertion, sort_keys=True),
                "      expected: %s" % expect, "    observed:", "      eval_error: %s" % os_.get("eval_error"),
                "      returncode: %s" % ("null" if os_.get("returncode") is None else os_.get("returncode"))]
        missing = [w for w in want if w not in lines]
        has_stderr = any(ln.startswith("      stderr_excerpt:") for ln in lines)
        stderr_ok = has_stderr if how in ("exited", "raised") else not has_stderr
        check("R %s expect %s renders identity, expectation and observed state (%s)" % (tag, expect, how),
              not missing and stderr_ok, "missing %r stderr_excerpt=%s" % (missing, has_stderr))


leg("R", _leg_r)


# ------------------------------------------------------------------- result
ok = True
for name, passed, detail in checks:
    print("[%s] %s%s" % ("PASS" if passed else "FAIL", name, "" if passed or not detail else "  -- " + detail))
    ok = ok and passed
print("=" * 60)
print("RESULT: %s (%d checks)" % ("PASS" if ok else "FAIL", len(checks)))
sys.exit(0 if ok else 1)
