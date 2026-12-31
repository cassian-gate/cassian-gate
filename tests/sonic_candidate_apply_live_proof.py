#!/usr/bin/env python3
"""P-3 -- SONiC candidate apply proof (phase2 §4.5-f, handover v9-rev3 §15.2).

Owns (handover §6.7.2): Doctrine §1.7 -- candidate apply on a SONiC guest.
Extension model: one leg per `sonic_mode`; one lab-free leg per decision the
apply makes.

`--lab-free` (WI-2 packet 2) runs the legs below on a scripted guest and a
virtual clock: no lab, no guest, no wait. `--vm-record <lab dir> --mode
generated|preconfigured --candidate <file>` (WI-2 packet 3) runs the VM legs: one
per `sonic_mode`, each reading the apply record a real `cassian test <lab>
--candidate-config` run wrote (S5's preconfigured apply; S6's generated apply,
read from C2's change run). They take no boot of their own (LD-16). Each also reads
the lab's apply folder: one apply record, the node's own (row 32; WI-6).

Rows (REQ-45F-n): 17 compose-merge, compose-reads-guest-base; 18 base-unreadable,
base-not-json, base-not-object; 19 core-writes-and-sends, no-reader; 20
preconfigured-bytes-unchanged; 21 reload-argv, rc-not-decisive (both
directions), reload-not-run; 22 configdb-bound, vtysh-bound, prefix-absent,
preconfigured-answering-only, keyword-default; 23 readback-clause-1,
readback-clause-2, string-compare, overlay-from-probed-facts; 24
preconfigured-verify-called; 25 session-peers-from-candidate,
session-not-a-failure, session-record, no-peers-no-wait; 26
evpn-push-and-readback, evpn-readback-fails, no-fragment-file-read; 27
evpn-family-never-negotiates, evpn-remote-as-missing (first-wait-shipped-text);
28 evpn-peer-omitted-before-send, evpn-asn-mismatch, each with its detail text exactly; 29 record-keys,
failed-apply-record, failed-apply-reaches-gate, tests-not-run; 30 placement
(in the source, and in a recorded `cassian test <lab> --candidate-config` run
through the engine's own `cmd_test`); 31 start-limit-text,
unit-read-only-on-failure, reconcile-unedited, no-per-boot-limit (45F-S1-R1: B12's
detail and required clause as ruled; no product text states a per-boot apply limit); 32 one-apply
(the VM legs); 33 no-reset;
22 no-port-without-link-claim (45F-S1-R5, -R8 (a)).

§4.5-g WI-1 (REQ-45G-19 to -22; BL-P2-4.5c-305; BL-P2-4.5c-306 and -307 in part): 19 non-ASCII
(PO-2: a generated-mode candidate holding a code point above 127, the fixture
tests/fixtures/sonic-4_5g/p3-nonascii/sonic/s1.json, reaches the canonical serializer, and its
precondition); 23 readback-clause-2 on a table the sent file does not have, and readback-failed-read
(PO-3; BR-9; their precondition); 25, 26, 28 entry-evpn (PO-1: a `cassian test <lab> --scenario <id>
--candidate-config <dir>` run through the engine's own `cmd_test` on a generated EVPN participant:
core hands the session peers on, the shipped generation renders the fragment, the apply pushes it
and reads it back, and B10 refuses before any write a candidate that leaves the peer out; and its
precondition).

§4.5-g WI-2 (REQ-45G-8, -23; S-19; BL-P2-4.5c-288; G-LD-7 (a)), through `cmd_test`: 23 refusal-record
and refusal-reason (PO-4 (a): a refusal before the reload, B10's, is recorded with the provider's own
method, exit code 2 and the five lines the operator was shown, and `candidate_apply.failed[].reason`
is their summary line; the pinned text holds the candidate file's path the harness wrote, D07; and its
precondition); 23 other-records (PO-4 (b): FRR's own refusal record, and the record of a SystemExit
from the FRR and nft-fw branches, are the shipped ones in every field but time); 8 every-node (PO-4
(c): with two planned nodes and the first refused, the second has its record and applies; and its
precondition).

Phase 2 pre-main repairs, WI-5 (REQ-PMR-9; B09, B10; PO-5; row BL-P2-4.5c-320), rows PMR: after the
reload the apply also waits until `bgpd` answers, before the read-back and so before any test, where the
topology, the `config_db.json` `up` was given or the candidate declares BGP. `bgpd` late: waited for.
Never: a failed apply with U-7's text, readiness `bound`, the unit's result read, B12 where its start was
refused. Not declared: no read of `bgpd` before the session step (the leg 25 no-peers-no-wait reads none
at all). Limit: the stand-in guest answers by a script; the lab saw one apply, on a preconfigured node
whose candidate had no neighbour, in which `bgpd` answered 0.3 s after the record (lab probe record 01
§4.3).

Coverage limit (REQ-45G-21; PBE-P2-8 as PBE-P2-14 reads it). The lab-free legs run the shipped
compose, send, apply and gate code against a scripted guest and a virtual clock. They show what that
code does with the answers the script gives; they do not show what a SONiC guest answers, how long
it takes, or that a reload brings it back. The entry-point legs also script the guest's facts and,
for the EVPN participant, the fragment's three guest legs and the session step's EVPN read; that run
is a scenario run, so the global control-plane precheck is not entered and is not covered here. The
VM legs read one recorded run per mode; they do not check the session step's peer order, the
composed record's content, or a failed `evpn_fragment` entry (BL-P2-4.5c-306's remainder, not taken
here). The legs below read the source instead of running it, and see only what they look for; a
paraphrase, a split literal, text assembled at run time or a call through another name escapes each:
  - 19 no-reader: string constants naming composed.json in src/*.py, docstrings left out; misses a
    name assembled at run time and a reader outside src/.
  - 22 keyword-default: the one `_await_routing_daemon` call in `provision`'s syntax tree; misses a
    call through another name.
  - 22 no-port-without-link-claim: three phrases, lowercased, in src/*.py; misses any other wording
    of the claim. B8's third-case detail is pinned as a constant: it shows the text, not where it
    is printed.
  - 26 no-fragment-file-read: "open(" in `candidate_apply`'s source; misses a read through another
    call (`Path.read_text`, a helper). The push legs (26, entry-evpn) show the fragment pushed is
    generation's.
  - 29/14 the deferred-leg skip: one substring in the engine's candidate block; misses the same
    test written another way.
  - 30 placement: the block's comment prefix and the order of two substrings in the engine's
    source; misses a dispatch reached another way. The recorded entry-point run (30) shows the order
    by behaviour.
  - 31 reconcile-unedited: a digest of `_reconcile_bgp`'s source; sees any edit of that function
    and nothing outside it.
  - 31 the apply never calls `_reconcile_bgp`: a name in `candidate_apply`'s syntax tree; misses a
    call through another name or a helper.
  - 31 no-per-boot-limit: three phrases, lowercased, in src/*.py, and the end of B8's required
    clause; misses any other wording of a per-boot apply limit.
  - 33 no-reset: "reset-failed" in src/*.py; misses a reset of the unit's start counter written
    another way, or made from outside src/.
PO-4's legs run the shipped engine and provider; their limits:
  - (a) pins one refusal text, B10's. B7 and B18 reach the record by the same `_fail` path; B7's is
    read in (c) by its method and summary line only, and B18's is not run here.
  - (b) replaces the FRR and nft-fw branches' apply with one that raises: it shows the record of a
    SystemExit from those branches, not that they raise one. FRR's own refusal is its `frr_mode`
    refusal; nft-fw's own failure records are not run here.
  - (c) refuses the first node by failing its persisted-base read (B7); it shows the loop goes on
    after a refusal, not after every kind of failure.

Exit 0 when every leg passes; 1 on any failure; 2 without `--lab-free` or `--vm-record`.
"""
from __future__ import annotations

import ast
import contextlib
import dataclasses
import hashlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
sys.path.insert(0, str(SRC))

VM = "--vm-record" in sys.argv[1:]
if not VM and "--lab-free" not in sys.argv[1:]:
    print("usage: sonic_candidate_apply_live_proof.py --lab-free | --vm-record <lab dir> "
          "--mode generated|preconfigured --candidate <file>")
    sys.exit(2)

import cassian  # noqa: E402,F401  (the facade the engine's helpers resolve through)
import cassian_artifacts as A  # noqa: E402
import cassian_engine as E  # noqa: E402
import cassian_model as M  # noqa: E402
import cassian_nos_sonic as S  # noqa: E402

FAILS: list = []
PASSES = 0


def check(name, cond, detail=""):
    global PASSES
    if cond:
        PASSES += 1
        print("PASS " + name)
    else:
        FAILS.append(name)
        print("FAIL " + name + (": " + str(detail)[:600] if detail else ""))


@contextlib.contextmanager
def patched(obj, name, value):
    old = getattr(obj, name)
    setattr(obj, name, value)
    try:
        yield
    finally:
        setattr(obj, name, old)


# ================================================================ the VM legs (rows 19, 20, 24, 29; S5, S6)
SECTION7 = ["guest_path", "sent_sha256", "sent_bytes", "composed_path", "sonic_mode", "reload_rc", "readiness",
            "read_back", "evpn_fragment", "session_step"]


def _arg(name):
    a = sys.argv[1:]
    return a[a.index(name) + 1] if name in a and a.index(name) + 1 < len(a) else None


if VM:
    _lab, _mode, _cand = Path(_arg("--vm-record") or "-"), _arg("--mode"), Path(_arg("--candidate") or "-")
    _rec_p = _lab / "artifacts" / "apply" / (_cand.stem + ".apply.json")
    _comp_p = _lab / "artifacts" / "apply" / (_cand.stem + ".composed.json")
    check("vm usage: --mode generated or preconfigured; the candidate file and the run's apply record exist",
          _mode in ("generated", "preconfigured") and _cand.is_file() and _rec_p.is_file(),
          (_mode, str(_cand), str(_rec_p)))
    _rec = json.loads(_rec_p.read_text(encoding="utf-8")) if _rec_p.is_file() else {}
    _pc = [p for p in _rec.get("post_checks") or [] if isinstance(p, dict)]
    _v = {p.get("name"): p for p in _pc}
    _val = (lambda n: (_v.get(n) or {}).get("value"))
    _cb = _cand.read_bytes() if _cand.is_file() else b""
    check("vm %s 29: applied_ok true, exit_code 0, method sonic_config_reload, node_type sonic-vm" % _mode,
          _rec.get("result") == {"applied_ok": True, "exit_code": 0} and _rec.get("method") == "sonic_config_reload"
          and _rec.get("node_type") == "sonic-vm" and _rec.get("input", {}).get("sha256") == hashlib.sha256(_cb).hexdigest(),
          {k: _rec.get(k) for k in ("result", "method", "node_type", "input")})
    check("vm %s 29: post_checks entries named by the \u00a77 keys, in order" % _mode,
          [p.get("name") for p in _pc] == [n for n in SECTION7 if not (_mode == "preconfigured" and n == "composed_path")],
          [p.get("name") for p in _pc])
    _rd = _v.get("readiness") or {}
    check("vm %s 22/23/24: sonic_mode, readiness (ConfigDB and vtysh ok), read_back ok, the guest path" % _mode,
          _val("sonic_mode") == _mode and _rd.get("configdb") == "ok" and _rd.get("vtysh") == "ok"
          and _val("read_back") == "ok" and _val("guest_path") == S._CANDIDATE_GUEST_PATH, _pc)
    if _mode == "generated":
        _cpb = _comp_p.read_bytes() if _comp_p.is_file() else b""
        check("vm generated 19: the guest confirmed the composed record's digest and size; the record is where the "
              "engine wrote it", _comp_p.is_file() and _val("sent_sha256") == hashlib.sha256(_cpb).hexdigest()
              and _val("sent_bytes") == len(_cpb) and Path(str(_val("composed_path"))).resolve() == _comp_p.resolve(),
              (_val("sent_sha256"), _val("composed_path")))
    else:
        check("vm preconfigured 20: the guest confirmed the candidate file's own digest and size; no composed record",
              not _comp_p.exists() and _val("sent_sha256") == hashlib.sha256(_cb).hexdigest()
              and _val("sent_bytes") == len(_cb), (_val("sent_sha256"), _comp_p.exists()))
    _st = _v.get("session_step") or {}
    _peers = [p.get("peer") for p in _st.get("peers") or []]
    check("vm %s 25: the session step is recorded (30 s bound; peers sorted by address)" % _mode,
          _st.get("bound_s") == 30 and isinstance(_st.get("peers"), list), _st)
    _ad = _lab / "artifacts" / "apply"
    _recs = sorted(p.name for p in _ad.glob("*.apply.json")) if _ad.is_dir() else []
    check("vm %s 32: one apply per boot: the lab's apply folder holds one apply record, this node's" % _mode,
          _recs == [_cand.stem + ".apply.json"], _recs)
    print("P-3 --vm-record (%s): %d passed, %d failed" % (_mode, PASSES, len(FAILS)))
    if FAILS:
        print("FAILED: " + ", ".join(FAILS))
        sys.exit(1)
    print("OK")
    sys.exit(0)


class Clock:
    """A virtual clock for the provider's bounded waits: sleep advances time."""

    def __init__(self):
        self.t = 1_000_000.0

    def time(self):
        return self.t

    def sleep(self, s):
        self.t += float(s)


TMP = Path(tempfile.mkdtemp(prefix="p3-sonic-apply-"))
GUEST = S._CANDIDATE_GUEST_PATH
# sha256 of `_reconcile_bgp`'s source segment as shipped (R-3: not edited by this item)
RECONCILE_SHA256 = "74f0f9f9fdcf3291220a5a42e6978c8839f5bfcd3c5fedfefc5475aadd4226ef"
BASE = {
    "DEVICE_METADATA": {"localhost": {"bgp_asn": "65100", "hostname": "sonic", "hwsku": "Force10-S6000",
                                      "mac": "22:cb:50:8b:aa:d2", "platform": "x86_64-kvm_x86_64-r0"}},
    "BGP_NEIGHBOR": {"10.0.0.1": {"asn": "64600", "name": "ARISTA01T2", "nhopself": 0}},
    "PORT": {"Ethernet0": {"index": "0", "lanes": "25,26,27,28"}, "Ethernet4": {"index": "1", "lanes": "29,30,31,32"}},
    "FLEX": "scalar-base",
}
CAND_GEN = {
    "BGP_NEIGHBOR": {"198.51.100.28": {"asn": "65071", "local_addr": "198.51.100.29", "name": "r1"}},
    "DEVICE_METADATA": {"localhost": {"bgp_asn": "65072", "hostname": "s1"}},
    "INTERFACE": {"Ethernet0": {}, "Ethernet0|198.51.100.29/31": {}},
    "LOOPBACK_INTERFACE": {"Loopback0": {}, "Loopback0|192.0.2.72/32": {}},
    "FLEX": {"now": "an object"},
}
OVERLAY = {  # what provisioning generated for s1: two neighbours; the candidate drops r2's
    "BGP_NEIGHBOR": {"198.51.100.28": {"asn": "65071", "local_addr": "198.51.100.29", "name": "r1"},
                     "198.51.100.180": {"asn": "65073", "local_addr": "198.51.100.181", "name": "r2"}},
    "DEVICE_METADATA": {"localhost": {"bgp_asn": "65072", "hostname": "s1"}},
}
CAND_PRE = json.loads(json.dumps(BASE))
CAND_PRE["BGP_NEIGHBOR"] = {"198.51.100.28": {"asn": "65071", "local_addr": "198.51.100.29", "name": "r1"}}
FRAG = {"lines": ["router bgp 65000", " address-family l2vpn evpn", "  neighbor 198.51.100.28 activate",
                  "  advertise-all-vni"]}


def cand_file(doc, name="s1.json"):
    d = Path(tempfile.mkdtemp(prefix="cand-", dir=TMP)) / "sonic"
    d.mkdir()
    p = d / name
    p.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return p


def cp(rc=0, out="", err=""):
    return subprocess.CompletedProcess(["fake"], rc, stdout=out, stderr=err)


class Guest:
    """A scripted guest. Healthy by default; each leg overrides what it needs."""

    def __init__(self, mode="generated", base=None, running_extra=None):
        self.mode = mode
        self.base = BASE if base is None else base
        self.calls = []
        self.files = {}
        self.running = {}
        self.running_extra = running_extra or {}
        self.reloaded = False
        self.overrides = {}

    # --- runtime surface -------------------------------------------------------------------------------------------
    def write_bytes_to_node(self, lab, node, data, dst):
        self.calls.append(("write", dst))
        self.files[dst] = bytes(data)
        return hashlib.sha256(data).hexdigest()

    def exec(self, lab, node, cmd, check=False, capture_output=True, **kw):
        argv = tuple(cmd)
        self.calls.append(("exec", argv))
        if argv in self.overrides:
            out = self.overrides[argv]
            return out(self) if callable(out) else out
        return self.default(argv)

    # --- healthy behaviour ---------------------------------------------------------------------------------------
    def default(self, argv):
        if argv == S._PERSISTED_CONFIG_ARGV:
            return cp(0, json.dumps(self.base))
        if argv == S._CANDIDATE_RELOAD_ARGV:
            self.reloaded = True
            sent = json.loads(self.files.get(GUEST, b"{}"))
            self.running = json.loads(json.dumps(sent))
            for t, keys in self.running_extra.items():
                self.running.setdefault(t, {}).update(keys)
            return cp(0, "Restarting SONiC target ...", "")
        if argv[:3] == ("sonic-cfggen", "-d", "--var-json"):
            table = argv[3]
            if not self.reloaded:
                return cp(1, "")
            return cp(0, json.dumps(self.running.get(table, {})))
        if argv == S._SENT_CANDIDATE_ARGV:
            return cp(0, self.files.get(GUEST, b"").decode("utf-8")) if GUEST in self.files else cp(1, "")
        if argv == S._RIB_ARGV:
            return cp(0, json.dumps({"192.0.2.72/32": [{}], "198.51.100.28/31": [{}], "0.0.0.0/0": [{}]}))
        if argv == S._BGP_SUMMARY_ARGV:
            peers = {ip: {"state": "Established"} for ip in (self.running.get("BGP_NEIGHBOR") or {})}
            return cp(0, json.dumps({"ipv4Unicast": {"peers": peers}}))
        if argv == S._BGP_UNIT_RESULT_ARGV:
            return cp(0, "success\n")
        return cp(0, "")

    def argvs(self):
        return [c[1] for c in self.calls if c[0] == "exec"]


def node_d(mode="generated", evpn_peers=None):
    d = {"name": "s1", "type": "sonic-vm", "runtime": "vm", "_runtime": "vm", "sonic_mode": mode}
    if evpn_peers:
        d[S._EVPN_SESSION_PEERS_KEY] = list(evpn_peers)
    return d


TOPO = {"name": "p3", "nodes": [node_d()], "links": [], "fabric": {"evpn": {"asn": 65000, "vlans": {"10": {"vni": 1010}}}}}


def gen_fake(record, overlay=OVERLAY, fragment=None, guest=None):
    def probe(rt, lab, node):
        record.append("probe_facts")
        if guest is not None:
            guest.calls.append(("fn", "probe_facts"))
        return {"hwsku": "Force10-S6000", "port_order": ("Ethernet0", "Ethernet4")}

    def gen(nd, topo, facts):
        record.append("gen_node_config")
        if guest is not None:
            guest.calls.append(("fn", "gen_node_config"))
        out = {"config_db.json": json.loads(json.dumps(overlay))}
        if fragment is not None:
            out[S._FRR_EVPN_FRAGMENT_FILE] = fragment
        return out
    return probe, gen


def run_apply(guest, cand, nd, clock=None, overlay=OVERLAY, fragment=None, stderr=None):
    """core's send (as the engine does it) then the provider's apply, on the scripted guest."""
    order = []
    probe, gen = gen_fake(order, overlay, fragment, guest)
    clock = clock or Clock()
    err = stderr if stderr is not None else io.StringIO()
    code = None
    rec = None
    with patched(S, "probe_facts", probe), patched(S, "gen_node_config", gen), patched(S, "time", clock), \
            contextlib.redirect_stderr(err):
        try:
            composed = S.candidate_compose(guest, "p3", "s1", nd, TOPO, cand)
            if composed is not None:
                out = TMP / ("composed-%d.json" % len(guest.calls))
                A.write_json_canonical(out, composed)
                data = out.read_bytes()
            else:
                data = cand.read_bytes()
            guest.write_bytes_to_node("p3", "s1", data, GUEST)
            guest.calls.append(("apply-start",))
            rec = S.candidate_apply(guest, "p3", "s1", nd, TOPO, cand)
        except SystemExit as exc:
            code = exc.code
    return rec, code, err.getvalue(), order


def post(rec, name):
    for p in (rec or {}).get("post_checks") or []:
        if p.get("name") == name:
            return p
    return None


# ================================================================ 17, 18: compose
g = Guest()
merged = S._merge_field_level(BASE, CAND_GEN)
check("17 compose-merge: a candidate field replaces the base's", merged["DEVICE_METADATA"]["localhost"]["bgp_asn"] == "65072"
      and merged["DEVICE_METADATA"]["localhost"]["hostname"] == "s1")
check("17 compose-merge: a base field the candidate does not name is kept",
      merged["DEVICE_METADATA"]["localhost"]["mac"] == "22:cb:50:8b:aa:d2" and "10.0.0.1" in merged["BGP_NEIGHBOR"]
      and merged["PORT"] == BASE["PORT"])
check("17 compose-merge: a non-object at a level is replaced at that level", merged["FLEX"] == {"now": "an object"})
check("17 compose-merge: the base is not changed", BASE["FLEX"] == "scalar-base" and "INTERFACE" not in BASE)
cf = cand_file(CAND_GEN)


def compose_or_exit(guest, nd, file):
    """`compose`'s document, or ("exit", code, stderr) when it exits."""
    err = io.StringIO()
    with patched(S, "time", Clock()), contextlib.redirect_stderr(err):
        try:
            return S.candidate_compose(guest, "p3", "s1", nd, TOPO, file)
        except SystemExit as exc:
            return ("exit", exc.code, err.getvalue())


composed = compose_or_exit(g, node_d(), cf)
check("17 compose-reads-guest-base: one read, the persisted file, no running-database read",
      g.argvs() == [S._PERSISTED_CONFIG_ARGV] and composed == merged, (g.argvs(), str(composed)[:300]))
check("17 compose: deterministic", compose_or_exit(Guest(), node_d(), cf) == composed)
check("20 compose returns None in preconfigured mode, reading nothing",
      S.candidate_compose(Guest(), "p3", "s1", node_d("preconfigured"), TOPO, cand_file(CAND_PRE)) is None)

for leg, resp in (("base-unreadable", cp(1, "")), ("base-not-json", cp(0, "{not json")),
                  ("base-not-object", cp(0, "[1, 2]"))):
    g = Guest()
    g.overrides[S._PERSISTED_CONFIG_ARGV] = resp
    err = io.StringIO()
    code = None
    with contextlib.redirect_stderr(err):
        try:
            S.candidate_compose(g, "p3", "s1", node_d(), TOPO, cf)
        except SystemExit as exc:
            code = exc.code
    check("18 %s: B7, exit 2, nothing sent" % leg, code == 2 and "ERROR: SONiC candidate could not be composed" in err.getvalue()
          and "the product never composes from a partial base" in err.getvalue()
          and not any(c[0] == "write" for c in g.calls), err.getvalue())

# ================================================================ 28: the EVPN comparison before any bytes are sent
for leg, cand, want in (
    ("evpn-peer-omitted-before-send", {"BGP_NEIGHBOR": {"198.51.100.28": {"asn": "65000"}},
                                       "DEVICE_METADATA": {"localhost": {"bgp_asn": "65000"}}},
     ("SONiC candidate leaves out an EVPN session peer the topology declares", "198.51.100.180")),
    ("evpn-asn-mismatch", {"BGP_NEIGHBOR": {"198.51.100.28": {"asn": "65000"}, "198.51.100.180": {"asn": "65000"}}},
     ("SONiC candidate changes the ASN of an EVPN participant", "'65100'", "'65000'")),
):
    g = Guest()
    rec, code, err, order = run_apply(g, cand_file(cand), node_d(evpn_peers=[("r1", "198.51.100.28"),
                                                                              ("r2", "198.51.100.180")]))
    check("28 %s: refused in compose, exit 2, before any bytes or reload" % leg,
          code == 2 and all(w in err for w in want) and not any(c[0] == "write" for c in g.calls)
          and S._CANDIDATE_RELOAD_ARGV not in g.argvs(), err)
check("28 B10's detail is the handover's text, exactly",
      "detail: the EVPN fragment is generated from the topology and activates this neighbour; without the neighbour "
      "in the candidate it cannot be pushed\n" in run_apply(Guest(), cand_file({"BGP_NEIGHBOR": {}}),
                                                           node_d(evpn_peers=[("r1", "198.51.100.28")]))[2])
check("28 B18's detail is the handover's text, exactly",
      "detail: the EVPN fragment is generated from the topology under its ASN; a generated candidate that does not "
      "restate bgp_asn takes the image's stock value\n" in run_apply(
          Guest(), cand_file({"BGP_NEIGHBOR": {"198.51.100.28": {}}}), node_d(evpn_peers=[("r1", "198.51.100.28")]))[2])
g = Guest()
rec, code, err, order = run_apply(g, cand_file({"DEVICE_METADATA": {"localhost": {"bgp_asn": "64999"}}}), node_d())
check("28 a generated node that is not an EVPN participant may change its ASN", code is None
      and rec["result"]["applied_ok"] is True, err)

# ================================================================ 19, 20: core writes and sends (the engine's helper)
for mode, cand in (("generated", CAND_GEN), ("preconfigured", CAND_PRE)):
    g = Guest(mode)
    cf = cand_file(cand)
    applied = []

    def fake_apply(rt, lab, node, nd, topo, file):
        applied.append((node, nd.get("sonic_mode"), str(file)))
        return {"node": node, "post_checks": []}
    spec = S.SONIC_PROVIDER.candidate
    fake_spec = type(spec)(subdir=spec.subdir, extensions=spec.extensions, validate=spec.validate,
                           apply=fake_apply, compose=spec.compose, guest_path=spec.guest_path)
    labdir = TMP / ("lab-" + mode)
    topo = {"name": "p3", "nodes": [node_d(mode)], "links": []}
    with patched(E, "_candidate_artifacts_dir", lambda lab: labdir / "artifacts" / "apply"), patched(S, "time", Clock()):
        try:
            rec = E._candidate_apply_via_provider(g, "p3", topo, "s1", cf, fake_spec)
        except SystemExit as exc:
            rec = {"post_checks": [], "exit": exc.code}
    sent_bytes = g.files.get(GUEST)
    composed_file = labdir / "artifacts" / "apply" / "s1.composed.json"
    if mode == "generated":
        canon = TMP / "canon.json"
        A.write_json_canonical(canon, S._merge_field_level(BASE, CAND_GEN))
        check("19 core-writes-and-sends: the bytes sent are the composed file's, written by write_json_canonical",
              composed_file.is_file() and sent_bytes == composed_file.read_bytes() == canon.read_bytes())
        _v = {p.get("name"): p.get("value") for p in rec["post_checks"]}
        check("19 the record's send entries (\u00a77): guest_path, the guest's sent_sha256, sent_bytes, composed_path",
              [p.get("name") for p in rec["post_checks"]] == ["guest_path", "sent_sha256", "sent_bytes", "composed_path"]
              and _v["guest_path"] == GUEST and _v["sent_sha256"] == hashlib.sha256(sent_bytes).hexdigest()
              and _v["sent_bytes"] == len(sent_bytes) and _v["composed_path"] == str(composed_file), rec["post_checks"])
    else:
        check("20 preconfigured-bytes-unchanged: the operator's own bytes are sent; no composed file",
              sent_bytes == cf.read_bytes() and not composed_file.exists()
              and [p.get("name") for p in rec["post_checks"]] == ["guest_path", "sent_sha256", "sent_bytes"],
              rec["post_checks"])
    check("19/20 the send comes before the provider's apply", applied and g.calls[-1][0] == "write", g.calls)

# ================================================================ 19: the canonical serializer, non-ASCII (§4.5-g)
# REQ-45G-19 (PO-2; BL-P2-4.5c-305 (2)): `write_json_canonical` writes a code point above 127 as its UTF-8 bytes;
# a hand-rolled `json.dumps(indent=2, sort_keys=True)`, or any dump with ensure_ascii=True, writes an escape. On
# ASCII content the two are byte-identical, so the leg above cannot tell them apart. The fixture is a generated-mode
# candidate: only in that mode does a candidate's content reach the serializer at the engine's send.
NONASCII = REPO / "tests" / "fixtures" / "sonic-4_5g" / "p3-nonascii" / "sonic" / "s1.json"
_na_txt = NONASCII.read_bytes().decode("utf-8") if NONASCII.is_file() else ""
_na_hi = sorted({c for c in _na_txt if ord(c) > 127})
_na_err = io.StringIO()
with contextlib.redirect_stderr(_na_err):
    try:
        S.candidate_validate(NONASCII, node_d("generated"))
        _na_valid = True
    except SystemExit:
        _na_valid = False
check("19 non-ASCII precondition (PO-2): the fixture holds a code point above 127, and a generated node's parser "
      "accepts it", bool(_na_hi) and _na_valid, (_na_hi, _na_err.getvalue()[-300:]))
g = Guest("generated")
_na_applied = []


def _na_apply(rt, lab, node, nd, topo, file):
    _na_applied.append(node)
    return {"node": node, "post_checks": []}


_na_lab = TMP / "lab-nonascii"
with patched(E, "_candidate_artifacts_dir", lambda lab: _na_lab / "artifacts" / "apply"), patched(S, "time", Clock()):
    try:
        E._candidate_apply_via_provider(g, "p3", {"name": "p3", "nodes": [node_d("generated")], "links": []}, "s1",
                                        NONASCII, dataclasses.replace(S.SONIC_PROVIDER.candidate, apply=_na_apply))
    except SystemExit as exc:
        _na_applied.append(("exit", exc.code))
_na_sent = g.files.get(GUEST) or b""
_na_composed = _na_lab / "artifacts" / "apply" / "s1.composed.json"
_na_canon = TMP / "canon-nonascii.json"
A.write_json_canonical(_na_canon, S._merge_field_level(BASE, json.loads(_na_txt or "{}")))
check("19 non-ASCII (PO-2): the bytes sent are the composed file's, as write_json_canonical writes them; each code "
      "point above 127 is sent as its UTF-8 bytes, none as an escape",
      _na_applied == ["s1"] and _na_composed.is_file() and _na_sent == _na_composed.read_bytes() == _na_canon.read_bytes()
      and bool(_na_hi) and all(c.encode("utf-8") in _na_sent for c in _na_hi) and b"\\u" not in _na_sent,
      (_na_applied, _na_sent[:300]))


def _composed_names(path):
    """[(enclosing function, line)] of every string in code (docstrings left out) naming .composed.json."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docs = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.body \
                and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant):
            docs.add(id(n.body[0].value))
    out = []

    def visit(node, fn):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                visit(child, child.name)
                continue
            if isinstance(child, ast.Constant) and isinstance(child.value, str) and id(child) not in docs \
                    and "composed.json" in child.value:
                out.append((fn, child.lineno))
            visit(child, fn)
    visit(tree, None)
    return out


_names = {p.name: _composed_names(p) for p in sorted(SRC.glob("*.py"))}
_names = {k: v for k, v in _names.items() if v}
check("19 no-reader: only core's send names <node>.composed.json in code, once, to write it",
      list(_names) == ["cassian_engine.py"] and [f for f, _l in _names["cassian_engine.py"]]
      == ["_candidate_apply_via_provider"], repr(_names))
_engine_txt = (SRC / "cassian_engine.py").read_text(encoding="utf-8")

# ================================================================ 21: the reload
g = Guest()
rec, code, err, order = run_apply(g, cand_file(CAND_GEN), node_d())
check("21 reload-argv: sudo config reload -y -f <guest path>; never config load, never -l",
      S._CANDIDATE_RELOAD_ARGV == ("sudo", "config", "reload", "-y", "-f", GUEST) and S._CANDIDATE_RELOAD_ARGV in g.argvs()
      and not any(("load" in a and "reload" not in a) or "-l" in a for a in g.argvs()), g.argvs())
check("21/29 a healthy generated apply passes, exit_code 0", code is None and rec["result"] == {"applied_ok": True,
                                                                                           "exit_code": 0}, err)
_seq = [c[1] for c in g.calls if c[0] == "fn" or (c[0] == "exec" and c[1] == S._CANDIDATE_RELOAD_ARGV)]
check("23 overlay-from-probed-facts: probe_facts and gen_node_config run before the reload, in this boot",
      order == ["probe_facts", "gen_node_config"] and _seq == ["probe_facts", "gen_node_config", S._CANDIDATE_RELOAD_ARGV],
      _seq)
check("29 record-keys: the shipped keys, method sonic_config_reload",
      sorted(rec) == sorted(["node", "node_type", "method", "input", "attempt", "result", "stdout", "stderr",
                             "post_checks"]) and rec["method"] == "sonic_config_reload" and rec["node_type"] == "sonic-vm"
      and rec["input"]["sha256"] == hashlib.sha256(Path(rec["input"]["source_path"]).read_bytes()).hexdigest(), sorted(rec))
check("21 reload_rc is recorded", post(rec, "reload_rc") == {"name": "reload_rc", "value": 0}, rec["post_checks"])

g = Guest()
g.overrides[S._CANDIDATE_RELOAD_ARGV] = lambda gg: (gg.default(S._CANDIDATE_RELOAD_ARGV), cp(1, "", "monit"))[1]
rec, code, err, order = run_apply(g, cand_file(CAND_GEN), node_d())
check("21 rc-not-decisive: rc 1 with a passing read-back passes", rec and rec["result"]["applied_ok"] is True
      and post(rec, "reload_rc")["value"] == 1, err)
g = Guest()
g.overrides[S._CANDIDATE_RELOAD_ARGV] = cp(0, "")  # rc 0, nothing applied: the database never takes the file
g.reloaded = True
rec, code, err, order = run_apply(g, cand_file(CAND_GEN), node_d())
check("21 rc-not-decisive: rc 0 with a failing read-back fails", rec and rec["result"]["applied_ok"] is False
      and "SONiC candidate was not applied as sent" in rec["stderr"], err)


def boom(gg):
    raise subprocess.TimeoutExpired(["sudo"], 120)


g = Guest()
g.overrides[S._CANDIDATE_RELOAD_ARGV] = boom
rec, code, err, order = run_apply(g, cand_file(CAND_GEN), node_d())
check("21 reload-not-run: a reload the runtime could not complete is a failed apply (B8)", rec
      and rec["result"]["applied_ok"] is False and "the reload did not run to completion" in rec["stderr"]
      and "SONiC candidate was loaded but the guest did not become ready" in err, err)

# ================================================================ 22, 31: readiness
g = Guest()
g.overrides[S._CONFIGDB_READY_ARGV] = cp(1, "")
clock = Clock()
rec, code, err, order = run_apply(g, cand_file(CAND_GEN), node_d(), clock=clock)
check("22 configdb-bound: ConfigDB not answering at 30 s is a failed apply naming its case",
      rec["result"]["applied_ok"] is False and "case: ConfigDB did not answer within 30s" in err
      and post(rec, "readiness")["configdb"] == "bound" and clock.t - 1_000_000.0 >= 30, err)
check("31 the unit's result is read in the readiness failure branch", g.argvs().count(S._BGP_UNIT_RESULT_ARGV) == 1
      and post(rec, "readiness").get("unit_result") == "success")

g = Guest()
g.overrides[S._RIB_ARGV] = cp(1, "")
rec, code, err, order = run_apply(g, cand_file(CAND_GEN), node_d())
check("22 vtysh-bound: B8 through the keyword, naming the vtysh case", rec["result"]["applied_ok"] is False
      and "ERROR: SONiC candidate was loaded but the guest did not become ready" in err and "case: vtysh did not answer" in err
      and post(rec, "readiness")["vtysh"] == "bound", err)

g = Guest()
g.overrides[S._RIB_ARGV] = cp(0, json.dumps({"198.51.100.28/31": [{}], "0.0.0.0/0": [{}]}))
rec, code, err, order = run_apply(g, cand_file(CAND_GEN), node_d())
check("22 prefix-absent: the daemons answer without a declared prefix: a failed apply naming the prefix",
      rec["result"]["applied_ok"] is False and "192.0.2.72/32" in err and "case: a connected prefix" in err
      and post(rec, "readiness").get("missing_prefixes") == ["192.0.2.72/32"], (err, post(rec, "readiness")))

g = Guest("preconfigured")
g.overrides[S._RIB_ARGV] = cp(0, json.dumps({"0.0.0.0/0": [{}]}))
_ver = []
with patched(S, "_verify_preconfigured_applied", lambda rt, lab, node, declared: _ver.append(declared)):
    rec, code, err, order = run_apply(g, cand_file(CAND_PRE), node_d("preconfigured"))
check("22 preconfigured-answering-only: readiness waits for the daemons to answer, not for prefixes",
      rec["result"]["applied_ok"] is True and order == [], err)
check("24 preconfigured-verify-called: the shipped verification, with the operator's document",
      _ver == [json.loads(json.dumps(CAND_PRE))] and not any(a == S._SENT_CANDIDATE_ARGV for a in g.argvs()), _ver)

g = Guest()
g.overrides[S._RIB_ARGV] = cp(1, "")
g.overrides[S._BGP_UNIT_RESULT_ARGV] = cp(0, "start-limit-hit\n")
rec, code, err, order = run_apply(g, cand_file(CAND_GEN), node_d())
check("31 start-limit-text: B12 names start-limit-hit and the limit; B8 is not printed",
      rec["result"]["applied_ok"] is False and "SONiC routing daemon was refused a start by its start limit" in err
      and "start-limit-hit" in err and "detail: the bgp unit's systemd start limit refused the start\n" in err
      and "required: bring the lab up again\n" in err
      and "did not become ready" not in err and post(rec, "readiness")["unit_result"] == "start-limit-hit", err)
g = Guest()
rec, code, err, order = run_apply(g, cand_file(CAND_GEN), node_d())
check("31 unit-read-only-on-failure: a guest that becomes ready gets no read of the unit's result",
      rec["result"]["applied_ok"] is True and S._BGP_UNIT_RESULT_ARGV not in g.argvs())

# keyword-default: the default texts are the shipped ones, and provision's call passes none
_kd = Guest()
_kd.overrides[S._RIB_ARGV] = cp(1, "")
_kd.reloaded = True
for texts, want in ((None, "SONiC routing daemons did not answer after the reconcile restart"),
                    (S._B8_TEXTS, "SONiC candidate was loaded but the guest did not become ready")):
    err = io.StringIO()
    with patched(S, "time", Clock()), contextlib.redirect_stderr(err):
        try:
            S._await_routing_daemon(_kd, "p3", "s1", texts=texts)
        except SystemExit:
            pass
    check("22 keyword-default: texts=%s gives %r" % ("None" if texts is None else "B8", want),
          err.getvalue().startswith("ERROR: " + want), err.getvalue())
_tree = ast.parse((SRC / "cassian_nos_sonic.py").read_text(encoding="utf-8"))
_prov = [n for n in _tree.body if isinstance(n, ast.FunctionDef) and n.name == "provision"][0]
_ard = [c for c in ast.walk(_prov) if isinstance(c, ast.Call) and getattr(c.func, "id", "") == "_await_routing_daemon"]
check("22 keyword-default: provision's call is unchanged (expected only, no texts)",
      len(_ard) == 1 and [k.arg for k in _ard[0].keywords] == ["expected"])

# ================================================================ PMR: `bgpd` answers after an apply (REQ-PMR-9; B09, B10; PO-5)
CAND_NONE = {k: v for k, v in CAND_GEN.items() if k != "BGP_NEIGHBOR"}
CAND_PRE_NONE = {k: v for k, v in CAND_PRE.items() if k != "BGP_NEIGHBOR"}
OVERLAY_NONE = {"DEVICE_METADATA": OVERLAY["DEVICE_METADATA"]}
U7_APPLY = ("ERROR: SONiC BGP daemon did not answer after the candidate apply\nnode: s1\n"
            "reason: `vtysh -c 'show bgp summary json'` gave no answer from bgpd within 30s; last result: BGP summary read "
            "failed (rc 1)\n"
            "detail: BGP is declared on this node, and bgpd did not answer, so a BGP or route test on it would read a daemon "
            "that is not answering\n"
            "required: report this with the guest's `systemctl status bgp` and `docker ps -a` output, then run `cassian up "
            "<topology.yaml> --reconfigure` again\n")


def bgpd_run(cand, nd, silent, unit=None):
    """One apply on a guest whose `bgpd` gives no answer to its first `silent` reads (None: to any):
    (record, stderr, the reads made after the reload in order, the seconds the apply waited)."""
    g, left = Guest(nd["sonic_mode"]), [10 ** 6 if silent is None else silent]

    def summary(gg):
        left[0] -= 1
        return cp(1, "", "bgpd is not running") if left[0] >= 0 else gg.default(S._BGP_SUMMARY_ARGV)

    g.overrides[S._BGP_SUMMARY_ARGV] = summary
    if unit:
        g.overrides[S._BGP_UNIT_RESULT_ARGV] = cp(0, unit)
    clock = Clock()
    with patched(S, "_verify_preconfigured_applied", lambda *a: g.calls.append(("exec", ("read-back",)))):
        rec, _code, err, _order = run_apply(g, cand_file(cand), nd, clock=clock, overlay=OVERLAY if cand is CAND_GEN else OVERLAY_NONE)
    seq = g.argvs()[g.argvs().index(S._CANDIDATE_RELOAD_ARGV) + 1:]
    back = [i for i, a in enumerate(seq) if a in (S._SENT_CANDIDATE_ARGV, ("read-back",))]
    return rec, err, seq, clock.t - 1_000_000.0, seq[:back[0]].count(S._BGP_SUMMARY_ARGV) if back else seq.count(S._BGP_SUMMARY_ARGV)


def given(doc):
    return dict(node_d("preconfigured"), sonic_config_db=str(cand_file(doc)))


DECLARED = {  # each way of LD-M to declare BGP, alone
    "the candidate, generated": (CAND_GEN, node_d()),
    "the candidate, preconfigured": (CAND_PRE, given(CAND_PRE_NONE)),
    "the file `up` was given": (CAND_PRE_NONE, given(CAND_PRE)),
    "a bgp mapping": (CAND_NONE, dict(node_d(), bgp={"neighbors": []})),
}
UNDECLARED = {
    "generated": (CAND_NONE, node_d()),
    "preconfigured": (CAND_PRE_NONE, given(CAND_PRE_NONE)),
    "preconfigured, its file gone": (CAND_PRE_NONE, dict(node_d("preconfigured"), sonic_config_db=str(TMP / "gone.json"))),
}
_late = {k: bgpd_run(c, nd, 2) for k, (c, nd) in DECLARED.items()}
check("PMR REQ-PMR-9 late: bgpd is read until it answers, after the routing table and before the read-back, whichever way "
      "BGP is declared; the apply passes",
      all(r[0]["result"]["applied_ok"] is True and r[4] == 3 and r[3] >= 2 and post(r[0], "readiness")["vtysh"] == "ok"
          and r[2].index(S._RIB_ARGV) < r[2].index(S._BGP_SUMMARY_ARGV) for r in _late.values()),
      {k: (r[0]["result"], r[4], r[3], r[1][:200]) for k, r in _late.items()})
_never = {k: bgpd_run(c, nd, None) for k, (c, nd) in DECLARED.items()}
check("PMR REQ-PMR-9 (B10, U-7) never: a failed apply at the 30 s bound with U-7's five lines, in the record as on the "
      "terminal; readiness `bound`; the unit's result read; no read-back",
      all(r[0]["result"] == {"applied_ok": False, "exit_code": 2} and r[1] == U7_APPLY and r[0]["stderr"].endswith(U7_APPLY)
          and r[4] == 31 and r[3] == 30 and post(r[0], "readiness")["vtysh"] == "bound"
          and post(r[0], "readiness")["unit_result"] == "success" and post(r[0], "read_back") is None
          for r in _never.values()), {k: (r[0]["result"], r[4], r[3], r[1][:400]) for k, r in _never.items()})
_refused = bgpd_run(CAND_GEN, node_d(), None, unit="start-limit-hit\n")
check("PMR a silent bgpd whose unit was refused a start is reported as B12, as a silent routing table is",
      "SONiC routing daemon was refused a start by its start limit" in _refused[1] and "did not answer" not in _refused[1], _refused[1])
_none = {k: bgpd_run(c, nd, None) for k, (c, nd) in UNDECLARED.items()}
check("PMR PB-4: where neither the topology, the file `up` was given nor the candidate declares BGP, a silent bgpd is not read",
      all(r[0]["result"]["applied_ok"] is True and S._BGP_SUMMARY_ARGV not in r[2] for r in _none.values()),
      {k: (r[0]["result"], r[1][:200]) for k, r in _none.items()})

# ================================================================ 23: read-back
_lh = dict(BASE["DEVICE_METADATA"]["localhost"], **CAND_GEN["DEVICE_METADATA"]["localhost"])
g = Guest(running_extra={"DEVICE_METADATA": {"localhost": dict(_lh, bgp_asn=65072)}})
rec, code, err, order = run_apply(g, cand_file(CAND_GEN), node_d())
check("23 string-compare: a number and its string are equal", rec["result"]["applied_ok"] is True, err)
check("23 string-compare: lists compare by length and element", S._strings_equal([1, "2"], ["1", 2])
      and not S._strings_equal([1], [1, 2]) and not S._strings_equal("1", ["1"]))
g = Guest(running_extra={"DEVICE_METADATA": {"localhost": dict(_lh, hostname="not-s1")}})
rec, code, err, order = run_apply(g, cand_file(CAND_GEN), node_d())
check("23 readback-clause-1: a sent field the database holds differently is a failed apply naming it",
      rec["result"]["applied_ok"] is False and "DEVICE_METADATA|localhost.hostname" in err
      and "SONiC candidate was not applied as sent" in err, err)
g = Guest(running_extra={"BGP_NEIGHBOR": {"198.51.100.180": {"asn": "65073", "name": "r2"}}})
rec, code, err, order = run_apply(g, cand_file(CAND_GEN), node_d())
check("23 readback-clause-2: a provisioned key the candidate leaves out, still running, fails naming it",
      rec["result"]["applied_ok"] is False and "BGP_NEIGHBOR|198.51.100.180" in err, err)
check("23 read-back reads the file on the guest, never the host's composed record",
      S._SENT_CANDIDATE_ARGV in g.argvs())
# §4.5-g (REQ-45G-22, PO-3; BL-P2-4.5c-306): a provisioned table the sent file does not have at all. The guest's base
# and the candidate both leave BGP_NEIGHBOR out, so only clause 2 can see the provisioned neighbour still running;
# the leg above keeps the table in the sent file. And a running-database read that fails is a failed read-back,
# never an empty table (BR-9).
_BASE_NB = {k: v for k, v in BASE.items() if k != "BGP_NEIGHBOR"}
_CAND_NB = {k: v for k, v in CAND_GEN.items() if k != "BGP_NEIGHBOR"}
g = Guest(base=_BASE_NB)
rec, code, err, order = run_apply(g, cand_file(_CAND_NB), node_d())
check("23 PO-3 precondition: the sent file has no BGP_NEIGHBOR table, the provisioned overlay has one, and with "
      "none of it running the apply passes", "BGP_NEIGHBOR" not in json.loads(g.files.get(GUEST, b"{}"))
      and "BGP_NEIGHBOR" in OVERLAY and rec["result"]["applied_ok"] is True, err)
g = Guest(base=_BASE_NB, running_extra={"BGP_NEIGHBOR": {"198.51.100.180": {"asn": "65073", "name": "r2"}}})
rec, code, err, order = run_apply(g, cand_file(_CAND_NB), node_d())
check("23 readback-clause-2, a table the sent file does not have (PO-3): a provisioned key still running fails "
      "naming it", rec["result"]["applied_ok"] is False and "BGP_NEIGHBOR|198.51.100.180: provisioned, left out of "
      "the sent file, still in the running database" in err, err)
g = Guest(base=_BASE_NB)
g.overrides[("sonic-cfggen", "-d", "--var-json", "BGP_NEIGHBOR")] = cp(1, "")
rec, code, err, order = run_apply(g, cand_file(_CAND_NB), node_d())
check("23 readback-failed-read (PO-3; BR-9): a running-database read that fails is a failed apply naming the read, "
      "not an empty table", rec["result"]["applied_ok"] is False
      and (post(rec, "read_back") or {}).get("value") == "`sonic-cfggen -d --var-json BGP_NEIGHBOR` exited 1"
      and "`sonic-cfggen -d --var-json BGP_NEIGHBOR` exited 1" in err, err)

# ================================================================ 25: the session step
g = Guest()
rec, code, err, order = run_apply(g, cand_file(CAND_GEN), node_d())
step = post(rec, "session_step")
check("25 session-peers-from-candidate: the candidate's BGP_NEIGHBOR keys, not the base's stock neighbours",
      [p["peer"] for p in step["peers"]] == ["198.51.100.28"], step)
check("25 session-record: each peer with established and evpn_negotiated (null outside the session set)",
      step["bound_s"] == 30 and step["peers"] == [{"peer": "198.51.100.28", "established": True, "evpn_negotiated": None}],
      step)
g = Guest()
g.overrides[S._BGP_SUMMARY_ARGV] = cp(0, json.dumps({"peers": {"198.51.100.28": {"state": "Active"}}}))
clock = Clock()
rec, code, err, order = run_apply(g, cand_file(CAND_GEN), node_d(), clock=clock)
check("25 session-not-a-failure: a peer down at the bound is recorded, the apply passes",
      rec["result"]["applied_ok"] is True and post(rec, "session_step")["peers"][0]["established"] is False
      and clock.t - 1_000_000.0 >= 30, rec["post_checks"])
_nopeers = {k: v for k, v in CAND_GEN.items() if k != "BGP_NEIGHBOR"}
g = Guest()
rec, code, err, order = run_apply(g, cand_file(_nopeers), node_d(), overlay={"DEVICE_METADATA": OVERLAY["DEVICE_METADATA"]})
check("25 no-peers-no-wait: an empty list at once, no summary read",
      post(rec, "session_step")["peers"] == [] and S._BGP_SUMMARY_ARGV not in g.argvs(), g.argvs())
_peers_sorted = {"BGP_NEIGHBOR": {"198.51.100.9": {}, "198.51.100.10": {}, "10.0.0.5": {}}}
g = Guest()
rec, code, err, order = run_apply(g, cand_file(dict(CAND_GEN, **_peers_sorted)), node_d(),
                                  overlay={"DEVICE_METADATA": OVERLAY["DEVICE_METADATA"]})
check("25 session-record is sorted by address", [p["peer"] for p in post(rec, "session_step")["peers"]]
      == ["10.0.0.5", "198.51.100.9", "198.51.100.10"], post(rec, "session_step"))

# ================================================================ 26, 27: an EVPN participant
EVPN_ND = node_d(evpn_peers=[("r1", "198.51.100.28")])
CAND_EVPN = {"BGP_NEIGHBOR": {"198.51.100.28": {"asn": "65000", "local_addr": "198.51.100.29", "name": "r1"}},
             "DEVICE_METADATA": {"localhost": {"bgp_asn": "65000", "hostname": "s1"}},
             "LOOPBACK_INTERFACE": {"Loopback0": {}, "Loopback0|192.0.2.72/32": {}}}
EVPN_OVERLAY = {"BGP_NEIGHBOR": CAND_EVPN["BGP_NEIGHBOR"], "DEVICE_METADATA": CAND_EVPN["DEVICE_METADATA"]}


def evpn_run(neighbors=None, push=None, readback=None, reads=None):
    seq = []
    with patched(S, "_await_session_peer_neighbors", neighbors or (lambda rt, lab, node, head, ips: seq.append(("wait", head, list(ips))))), \
            patched(S, "_push_evpn_fragment", push or (lambda rt, lab, node, lines: seq.append(("push", list(lines))))), \
            patched(S, "_read_back_evpn_fragment", readback or (lambda rt, lab, node, lines: seq.append(("readback",)))), \
            patched(S, "_evpn_session_reads", reads or (lambda rt, lab, node, ips: ({ip: "Established" for ip in ips},
                                                                                     {ip: S._EVPN_NEGOTIATED for ip in ips}))):
        g = Guest()
        rec, code, err, order = run_apply(g, cand_file(CAND_EVPN), EVPN_ND, overlay=EVPN_OVERLAY, fragment=FRAG)
    return g, rec, code, err, seq


g, rec, code, err, seq = evpn_run()
check("26 evpn-push-and-readback: after the read-back, the first wait, the push, the fragment's read-back",
      rec["result"]["applied_ok"] is True and [s[0] for s in seq] == ["wait", "push", "readback"]
      and seq[0][1] == "router bgp 65000" and seq[0][2] == ["198.51.100.28"] and seq[1][1] == FRAG["lines"]
      and post(rec, "evpn_fragment")["value"] == "ok", (seq, err))
check("26 the fragment is the topology's, from generation (no-fragment-file-read: apply reads only the candidate file)",
      "open(" not in ast.get_source_segment((SRC / "cassian_nos_sonic.py").read_text(encoding="utf-8"),
                                            [n for n in _tree.body if isinstance(n, ast.FunctionDef)
                                             and n.name == "candidate_apply"][0]))


def failing_readback(rt, lab, node, lines):
    S._fail("SONiC EVPN read-back failed", node, "x", "y", "z")


g, rec, code, err, seq = evpn_run(readback=failing_readback)
check("26 evpn-readback-fails: a failed fragment read-back is a failed apply with the shipped text (B11)",
      rec["result"]["applied_ok"] is False and "SONiC EVPN read-back failed" in rec["stderr"], err)
g, rec, code, err, seq = evpn_run(reads=lambda rt, lab, node, ips: ({ip: "Established" for ip in ips},
                                                                     {ip: "advertised" for ip in ips}))
check("27 evpn-family-never-negotiates: the apply completes; the peer is recorded evpn_negotiated false",
      rec["result"]["applied_ok"] is True and post(rec, "session_step")["peers"]
      == [{"peer": "198.51.100.28", "established": True, "evpn_negotiated": False}], post(rec, "session_step"))
# the real first wait, at its bound, with a running configuration that never takes the neighbour
g = Guest()
g.overrides[S._EVPN_RUNNING_CONFIG_ARGV] = cp(0, "router bgp 65000\n bgp router-id 192.0.2.72\n")
with patched(S, "_push_evpn_fragment", lambda *a: None), patched(S, "_read_back_evpn_fragment", lambda *a: None):
    rec, code, err, order = run_apply(g, cand_file(CAND_EVPN), EVPN_ND, overlay=EVPN_OVERLAY, fragment=FRAG)
check("27/28 evpn-remote-as-missing, first-wait-shipped-text: the first wait at its bound is a failed apply with its "
      "shipped text, no cause asserted",
      rec["result"]["applied_ok"] is False and "SONiC BGP did not take the session peers before the EVPN push" in err
      and "198.51.100.28" in err and "start limit" not in err and "candidate" not in err.split("\n")[0], err)

# ================================================================ 29, 30: the record and the placement
g = Guest()
g.overrides[S._RIB_ARGV] = cp(1, "")
rec, code, err, order = run_apply(g, cand_file(CAND_GEN), node_d())
check("29 failed-apply-record: applied_ok false, exit_code 2, the failure text kept in stderr, the shipped keys",
      code is None and rec["result"] == {"applied_ok": False, "exit_code": 2} and "did not become ready" in rec["stderr"]
      and sorted(rec) == sorted(["node", "node_type", "method", "input", "attempt", "result", "stdout", "stderr",
                                 "post_checks"]))
_blk = _engine_txt[_engine_txt.index("# 2.5) Candidate Config Apply (v1.5)"):_engine_txt.index("# HARD GATE: candidate apply failures")]
check("30 placement: the registry dispatch sits inside the shipped candidate block, ahead of the literal branches",
      _engine_txt.count("# 2.5) Candidate Config Apply (v1.5)") == 1
      and _blk.index("_candidate_apply_via_provider(") < _blk.index('if ntype == "frr"' if 'if ntype == "frr"' in _blk
                                                                  else 'elif ntype == "frr"'))
check("29/14 the dispatch skips a deferred apply leg (FRR, nft-fw keep the literal branches)",
      'getattr(_cand_spec.apply, "cassian_deferred_leg", None) is None' in _blk)

# ================================================================ 31, 33: what the apply never does
_rec_src = ast.get_source_segment((SRC / "cassian_nos_sonic.py").read_text(encoding="utf-8"),
                                  [n for n in _tree.body if isinstance(n, ast.FunctionDef) and n.name == "_reconcile_bgp"][0])
check("31 reconcile-unedited: _reconcile_bgp's source is the shipped one",
      hashlib.sha256(_rec_src.encode("utf-8")).hexdigest() == RECONCILE_SHA256,
      hashlib.sha256(_rec_src.encode("utf-8")).hexdigest())
_ca = [n for n in _tree.body if isinstance(n, ast.FunctionDef) and n.name == "candidate_apply"][0]
check("31 the apply never calls _reconcile_bgp", not any(isinstance(c, ast.Name) and c.id == "_reconcile_bgp"
                                                         for c in ast.walk(_ca)))
_reset = [p.name for p in SRC.glob("*.py") if "reset-failed" in p.read_text(encoding="utf-8")]
check("33 no-reset: no product path resets the bgp unit's start counter", not _reset, _reset)
_limit = [p.name for p in SRC.glob("*.py") if any(t in p.read_text(encoding="utf-8").lower()
                                                  for t in ("apply per guest boot", "apply per boot", "three starts in"))]
check("31 no-per-boot-limit (45F-S1-R1): no product text states a per-boot candidate-apply limit", not _limit, _limit)
for _txt, _want in ((S._B8_REQUIRED, "bring the lab up again"),):
    check("31 no-per-boot-limit: B8's required clause ends at bringing the lab up again", _txt.endswith(_want), _txt)
_rex = [p.name for p in SRC.glob("*.py") if any(t in p.read_text(encoding="utf-8").lower() for t in
        ("port with no link", "no link is not installed", "not installed while the port is down"))]
check("22 no-port-without-link-claim (45F-S1-R5, -R8 (a)): no product text says an address on a port with no link "
      "is not installed or fails the apply", not _rex, _rex)
check("22 B8's third-case detail is the ruled text (45F-S1-R5)",
      S._B8_TEXTS["prefixes_detail"] == "case: a connected prefix the candidate declares is not in the routing table. "
      "The routing daemons answer, but the address is not installed", S._B8_TEXTS["prefixes_detail"])

# ================================================================ 29, 30: a recorded `cassian test <lab> --candidate-config` run
# The operative entry point (§15.1 reachability): the engine's own `cmd_test`, on a lab whose resolved
# topology is one sonic-vm node and one declared route test, against the scripted guest. Only the
# guest and the provisioning facts are fakes; the parse, the registry dispatch, core's send, the
# provider's apply, the hard gate and the test loop are the shipped code.
import argparse  # noqa: E402

import cassian_common as CM  # noqa: E402
import cassian_runtime_container as RCT  # noqa: E402
import yaml  # noqa: E402

ENTRY_TOPO = {
    "name": "p3-entry",
    "nodes": [{"name": "s1", "type": "sonic-vm", "runtime": "vm", "image": "local/sonic-vm:202405",
               "router_id": "192.0.2.72"}],
    "links": [],
    "tests": [{"name": "p3_route_prefix_loopback", "kind": "route_prefix", "src": "s1",
               "prefix": "192.0.2.72/32", "expect": "pass"}],
}
ENTRY_NS = dict(capture_config=False, list_scenarios=False, name=None, kind=None, tag=None, keep_going=False,
                json=False, scenario=None, all_scenarios=False, scenario_verbose=False, precheck_controlplane=False,
                two_run=False)


class EntryGuest(Guest):
    def __init__(self, events, fail_base=(), **kw):
        super().__init__(**kw)
        self.events = events
        self.fail_base = set(fail_base)  # §4.5-g PO-4 (c): these nodes' persisted-base read fails (B7)

    def is_running(self, lab, node):
        return True

    def node_id(self, lab, node):
        return "clab-%s-%s" % (lab, node)

    def exists_id(self, node_id):
        return True

    def container_id(self, lab, node):
        return "id-" + node

    def write_bytes_to_node(self, lab, node, data, dst):
        self.events.append(("write", dst))
        return super().write_bytes_to_node(lab, node, data, dst)

    def exec(self, lab, node, cmd, check=False, capture_output=True, **kw):
        self.events.append(("exec", tuple(cmd)))
        if node in self.fail_base and tuple(cmd) == S._PERSISTED_CONFIG_ARGV:
            return cp(1, "")
        return super().exec(lab, node, cmd, check=check, capture_output=capture_output, **kw)

    def __getattr__(self, name):  # any other runtime verb the run reaches is recorded and answers nothing
        if name.startswith("__"):
            raise AttributeError(name)

        def verb(*a, **k):
            self.events.append(("verb", name))
            return cp(0, "")
        return verb


ENTRY_WORK: list = []  # §4.5-g PO-4: each entry run's work folder, in order


def entry_run(cand_doc, overrides=None, topo=None, real_gen=False, patches=(), ns_extra=None, files=None,
              fail_base=()):
    """One `cassian test <lab> --candidate-config <dir>` run; (exit code, events, results, stderr).

    §4.5-g (PO-1): `topo` replaces ENTRY_TOPO; `real_gen` keeps the shipped `gen_node_config` (the guest's facts
    stay scripted); `patches` are (object, name, value) set for the run; `ns_extra` replaces arguments of the
    run. The events record the EVPN session peers each of the provider's compose and apply was handed.
    §4.5-g (PO-4): `files` maps a path under the candidate folder to its text, in place of s1's file;
    `fail_base` names the nodes whose persisted-base read fails. The run's work folder goes to ENTRY_WORK."""
    events: list = []
    work = Path(tempfile.mkdtemp(prefix="entry-", dir=TMP))
    resolved = M.resolve_topology(json.loads(json.dumps(topo or ENTRY_TOPO)), topo_path=work / "p3-entry.yaml")
    topo_file = work / "topology.resolved.yaml"
    topo_file.write_text(yaml.safe_dump(resolved), encoding="utf-8")
    cand_dir = work / "cand"
    for _rel, _txt in (files or {"sonic/s1.json": json.dumps(cand_doc, indent=2, sort_keys=True) + "\n"}).items():
        (cand_dir / _rel).parent.mkdir(parents=True, exist_ok=True)
        (cand_dir / _rel).write_text(_txt, encoding="utf-8")
    ENTRY_WORK.append(work)
    (work / "labs").mkdir()
    (work / "labs" / "p3-entry.lab-mark.json").write_text(json.dumps(  # the lab's mark, as `up` leaves it
        {"schema": 1, "deployment": {n["name"]: "id-" + n["name"] for n in resolved["nodes"]}, "fault": None}), encoding="utf-8")
    guest = EntryGuest(events, fail_base=fail_base)
    guest.overrides.update(overrides or {})
    spec = S.SONIC_PROVIDER.candidate

    def compose_marked(*a, **k):
        events.append(("compose-peers", (a[3] if len(a) > 3 else {}).get(S._EVPN_SESSION_PEERS_KEY)))
        return spec.compose(*a, **k)

    def apply_marked(*a, **k):
        events.append(("apply-peers", (a[3] if len(a) > 3 else {}).get(S._EVPN_SESSION_PEERS_KEY)))
        events.append(("apply-start",))
        try:
            return spec.apply(*a, **k)
        finally:
            events.append(("apply-end",))
    reg = dict(E.NOS_PROVIDERS)
    reg["sonic-vm"] = dataclasses.replace(S.SONIC_PROVIDER, candidate=dataclasses.replace(spec, apply=apply_marked,
                                                                                       compose=compose_marked))
    probe, gen = gen_fake([], {"INTERFACE": {}, "LOOPBACK_INTERFACE": {"Loopback0|192.0.2.72/32": {}}}, None, guest)
    if real_gen:
        gen = S.gen_node_config
    saved = {m: m.LABS_DIR for m in (CM, A, RCT)}
    saved_e = E.LABS_DIR
    E._bind_workspace_labs_dir(work)
    err = io.StringIO()
    code = None
    ns = argparse.Namespace(lab="p3-entry", candidate_config=str(cand_dir), **dict(ENTRY_NS, **(ns_extra or {})))
    try:
        with patched(E, "topo_path_for_lab", lambda lab: topo_file), patched(E, "get_runtime", lambda *a, **k: guest), \
                patched(E, "verify_lab_ready", lambda rt, topo, lab: events.append(("readiness",))), \
                patched(E, "NOS_PROVIDERS", reg), patched(S, "probe_facts", probe), \
                patched(S, "gen_node_config", gen), patched(S, "time", Clock()), \
                contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()), \
                contextlib.ExitStack() as stack:
            for obj, name, value in patches:
                stack.enter_context(patched(obj, name, value))
            try:
                E.cmd_test(ns)
            except SystemExit as exc:
                code = exc.code
    finally:
        for m, v in saved.items():
            m.LABS_DIR = v
        E.LABS_DIR = saved_e
    found = sorted(work.glob("labs/**/results.json"))
    results = json.loads(found[-1].read_text(encoding="utf-8")) if found else {}
    return code, events, results, err.getvalue()


ENTRY_CAND = {"DEVICE_METADATA": {"localhost": {"hostname": "s1"}},
              "LOOPBACK_INTERFACE": {"Loopback0": {}, "Loopback0|192.0.2.72/32": {}}}
code, ev, res, err = entry_run(ENTRY_CAND)
_kinds = [e[0] for e in ev]
_ca = (res.get("candidate_apply") or {})
check("29 entry: the run reaches SONiC's apply through the registry and passes the gate",
      _ca.get("verdict") == "pass" and _kinds.count("apply-start") == 1, (code, _ca, err[-600:]))
_recs = sorted(TMP.glob("entry-*/labs/**/artifacts/apply/s1.apply.json"))
_names = [p.get("name") for p in json.loads(_recs[-1].read_text(encoding="utf-8"))["post_checks"]] if _recs else []
check("29 record-keys (\u00a77): the written record's post_checks entries are named by the \u00a77 keys, in order",
      _names == ["guest_path", "sent_sha256", "sent_bytes", "composed_path", "sonic_mode", "reload_rc", "readiness",
                 "read_back", "evpn_fragment", "session_step"], _names)
if "apply-start" in _kinds and "readiness" in _kinds:
    _a0, _a1, _r = _kinds.index("apply-start"), _kinds.index("apply-end"), _kinds.index("readiness")
    _send = [i for i, e in enumerate(ev) if e == ("write", GUEST)]
    _reload = [i for i, e in enumerate(ev) if e == ("exec", S._CANDIDATE_RELOAD_ARGV)]
    _after = [e for e in ev[_a1 + 1:] if e[0] in ("exec", "write", "verb")]
    check("30 placement: readiness, then core's send, then the apply, then the first test read, in one recorded run",
          _r < (_send[0] if _send else -1) < _a0 < (_reload[0] if _reload else -1) < _a1
          and _after[:1] == [("exec", S._RIB_ARGV)]
          and [t.get("name") for t in res.get("tests") or []] == ["p3_route_prefix_loopback"], (ev, res.get("tests")))
else:
    check("30 placement: readiness, then core's send, then the apply, then the first test read, in one recorded run",
          False, ev)

code, ev, res, err = entry_run(ENTRY_CAND, overrides={S._RIB_ARGV: cp(1, "")})
_kinds = [e[0] for e in ev]
_ca = (res.get("candidate_apply") or {})
_post = [e for e in ev[_kinds.index("apply-end") + 1:]] if "apply-end" in _kinds else ["no apply"]
check("29 failed-apply-reaches-gate: the failed apply fails the run, exit 1, the verdict fail naming the node",
      code == 1 and res.get("result") == "fail" and _ca.get("verdict") == "fail" and _ca.get("failed_nodes") == ["s1"]
      and "did not become ready" in json.dumps(_ca.get("failed")), (code, res.get("result"), _ca, err[-600:]))
check("29 tests-not-run: no runtime call after the apply; no declared test executed, the gate's record the only one",
      not [e for e in _post if e[0] in ("exec", "write", "verb")]
      and (res.get("summary") or {}).get("tests_executed") == 0
      and [(t.get("name"), t.get("verdict")) for t in res.get("tests") or []] == [("candidate_apply:verdict", "fail")],
      (_post, [(t.get("name"), t.get("verdict")) for t in res.get("tests") or []]))

# ================================================================ 25, 26, 28: a generated EVPN participant, from the entry point (§4.5-g)
# REQ-45G-20 (PO-1; BL-P2-4.5c-305 (1)): through `cmd_test`, core hands the node's EVPN session peers to the
# provider's compose and apply (`_candidate_apply_via_provider`, as `_provision_nos_providers` hands them to
# `provision`); the shipped `gen_node_config` renders the fragment from them; the apply waits for the peer, pushes
# the fragment and reads it back; and B10 refuses, before any write, a candidate that leaves the peer out. Without
# the hand-off the participant's apply would skip all three and pass. The topology is the LD-1 shape (an FRR route
# reflector, the sonic-vm leaf, an FRR leaf with the one host EVPN requires). The run is a one-step scenario run,
# so the global control-plane precheck is not entered (`cmd_test`'s rule for scenarios): its waits are not
# scripted. Scripted: the guest, its facts, the fragment's three guest legs, which record what they are given, and
# the session step's EVPN read.
ENTRY_EVPN_TOPO = {
    "name": "p3-entry",
    "fabric": {"evpn": {"enabled": True, "mode": "vlan-aware", "asn": 65000}},
    "nodes": [{"name": "r1", "type": "frr", "role": "spine", "evpn_rr": True, "router_id": "192.0.2.71"},
              {"name": "s1", "type": "sonic-vm", "runtime": "vm", "image": "local/sonic-vm:202405",
               "router_id": "192.0.2.72",
               "role": "leaf"},
              {"name": "r2", "type": "frr", "role": "leaf", "router_id": "192.0.2.73"},
              {"name": "h2", "type": "host", "attach": "r2", "vlan": 10, "ip": "10.10.10.12/24", "gw": "10.10.10.1",
               "mac": "00:11:22:33:44:66"}],
    "links": [{"endpoints": ["r1:eth1", "s1:eth1"], "ipv4": ["198.51.100.28/31", "198.51.100.29/31"]},
              {"endpoints": ["r1:eth2", "r2:eth1"], "ipv4": ["198.51.100.30/31", "198.51.100.31/31"]},
              {"endpoints": ["h2:eth1", "r2:eth2"]}],
    "vlans": {10: {"vni": 10100}},
    "tests": [{"name": "p3_evpn_route_present", "kind": "invariant", "type": "route_present", "node": "s1",
               "prefix": "192.0.2.72/32", "expect": "pass"}],
    "scenarios": [{"id": "p3_entry_evpn", "description": "P-3 PO-1: one route read after the candidate apply",
                   "steps": [{"run": "p3_evpn_route_present"}]}],
}
EVPN_ENTRY_PEERS = [("r1", "198.51.100.28")]
ENTRY_EVPN_CAND = {"BGP_NEIGHBOR": {"198.51.100.28": {"asn": "65000", "local_addr": "198.51.100.29", "name": "r1"}},
                   "DEVICE_METADATA": {"localhost": {"bgp_asn": "65000", "hostname": "s1"}},
                   "LOOPBACK_INTERFACE": {"Loopback0": {}, "Loopback0|192.0.2.72/32": {}}}


def entry_evpn(cand_doc):
    """One scenario run of ENTRY_EVPN_TOPO with `cand_doc` as s1's candidate; also the fragment legs' record."""
    seq: list = []
    patches = (
        (S, "_await_session_peer_neighbors", lambda rt, lab, node, head, ips: seq.append(("wait", head, list(ips)))),
        (S, "_push_evpn_fragment", lambda rt, lab, node, lines: seq.append(("push", list(lines)))),
        (S, "_read_back_evpn_fragment", lambda rt, lab, node, lines: seq.append(("readback", list(lines)))),
        (S, "_evpn_session_reads", lambda rt, lab, node, ips: ({ip: "Established" for ip in ips},
                                                               {ip: S._EVPN_NEGOTIATED for ip in ips})),
    )
    code, ev, res, err = entry_run(cand_doc, topo=ENTRY_EVPN_TOPO, real_gen=True, patches=patches,
                                   ns_extra={"scenario": "p3_entry_evpn"})
    return code, ev, res, err, seq


_eres = M.resolve_topology(json.loads(json.dumps(ENTRY_EVPN_TOPO)), topo_path=TMP / "p3-entry-evpn.yaml")
_es1 = [n for n in _eres.get("nodes") or [] if n.get("name") == "s1"]
check("25 entry-evpn precondition (PO-1): s1 resolves as a generated sonic-vm node and an EVPN participant whose one "
      "session peer is r1", (M.fabric_evpn_session_set(_eres) or {}).get("s1") == [("r1", "198.51.100.28", False)]
      and [(n.get("type"), str(n.get("sonic_mode") or "generated")) for n in _es1] == [("sonic-vm", "generated")],
      (M.fabric_evpn_session_set(_eres), [(n.get("type"), n.get("sonic_mode")) for n in _es1]))
code, ev, res, err, seq = entry_evpn(ENTRY_EVPN_CAND)
_ca = res.get("candidate_apply") or {}
_handed = [(e[0], [tuple(p) for p in e[1]] if isinstance(e[1], list) else e[1]) for e in ev
           if e[0] in ("compose-peers", "apply-peers")]
check("25/28 entry-evpn (PO-1): core hands r1's session peer to the provider's compose, then to its apply",
      _handed == [("compose-peers", EVPN_ENTRY_PEERS), ("apply-peers", EVPN_ENTRY_PEERS)], _handed)
_frag = seq[1][1] if len(seq) > 1 and seq[1][0] == "push" else []
_steps = [(s.get("ref"), s.get("verdict")) for sc in res.get("scenarios") or [] for s in sc.get("steps") or []]
check("26 entry-evpn (PO-1): the shipped generation renders the fragment; the apply waits for the peer, pushes the "
      "fragment and reads it back; the gate passes, the precheck is not entered, and the scenario's route read passes",
      [s[0] for s in seq] == ["wait", "push", "readback"] and seq[0][2] == ["198.51.100.28"]
      and _frag[:1] == ["router bgp 65000"] and any("198.51.100.28" in ln and "activate" in ln for ln in _frag)
      and seq[2][1] == _frag and _ca.get("verdict") == "pass" and code is None and res.get("result") == "pass"
      and (res.get("summary") or {}).get("precheck_controlplane") is False
      and _steps == [("p3_evpn_route_present", "pass")], (code, seq, _ca, res.get("result"), _steps, err[-600:]))
code, ev, res, err, seq = entry_evpn({k: v for k, v in ENTRY_EVPN_CAND.items() if k != "BGP_NEIGHBOR"})
_ca = res.get("candidate_apply") or {}
check("28 entry-evpn (PO-1): a candidate that leaves the session peer out is refused by B10 before any write; the run "
      "fails, exit 1, naming the node",
      code == 1 and _ca.get("verdict") == "fail" and _ca.get("failed_nodes") == ["s1"]
      and "SONiC candidate leaves out an EVPN session peer the topology declares" in err
      and "BGP_NEIGHBOR has no key for 198.51.100.28" in err and ("write", GUEST) not in ev
      and "apply-start" not in [e[0] for e in ev] and not seq,
      (code, _ca, [e for e in ev if e[0] != "exec"][:12], err[-600:]))

# ================================================================ 23, 8: a refusal before the reload, and every planned node (§4.5-g PO-4)
# REQ-45G-23 (T-8; G-LD-7 (a); BL-P2-4.5c-288): a SONiC candidate the provider refuses before its reload is recorded
# as its failure. The apply record carries the provider's own method, its exit code and the five lines the operator
# was shown; `results.json`'s `candidate_apply.failed[].reason` is their summary line, the first. FRR's and nft-fw's
# records are unchanged (BR-2). REQ-45G-8, S-19 (BR-4, text only): every planned node is attempted, and one failed
# apply fails the run. The pinned text is B10's; it holds the candidate file's path, the one the harness wrote (D07).
PO4_B10 = ("ERROR: SONiC candidate leaves out an EVPN session peer the topology declares\n"
           "node: s1\n"
           "reason: {path}: BGP_NEIGHBOR has no key for 198.51.100.28\n"
           "detail: the EVPN fragment is generated from the topology and activates this neighbour; without the "
           "neighbour in the candidate it cannot be pushed\n"
           "required: keep every EVPN session peer the topology declares in the candidate's BGP_NEIGHBOR table\n")
PO4_KEYS = ["attempt", "input", "method", "node", "node_type", "post_checks", "result", "stderr", "stdout"]


def entry_record(node):
    """The apply record the last entry run wrote for `node`, or {}."""
    found = sorted(ENTRY_WORK[-1].glob("labs/**/artifacts/apply/%s.apply.json" % node)) if ENTRY_WORK else []
    return json.loads(found[-1].read_text(encoding="utf-8")) if found else {}


def but_time(rec):
    out = json.loads(json.dumps(rec))
    for k in ("started_at_epoch_ms", "duration_ms"):
        (out.get("attempt") or {}).pop(k, None)
    return out


code, ev, res, err, seq = entry_evpn({k: v for k, v in ENTRY_EVPN_CAND.items() if k != "BGP_NEIGHBOR"})
_rec = entry_record("s1")
_path = str((ENTRY_WORK[-1] / "cand" / "sonic" / "s1.json").resolve())
_want = PO4_B10.format(path=_path)
_ca = res.get("candidate_apply") or {}
check("23 refusal-record precondition (PO-4 (a)): the refusal is B10's, before any write, and the record names "
      "the candidate file the harness wrote",
      "apply-start" not in [e[0] for e in ev] and ("write", GUEST) not in ev
      and (_rec.get("input") or {}).get("source_path") == _path, (_rec.get("input"), _path))
check("23 refusal-record (PO-4 (a)): the apply record carries the provider's own method, exit code 2 and the five "
      "lines the operator was shown, in the shipped keys",
      _rec.get("method") == "sonic_config_reload" and _rec.get("result") == {"applied_ok": False, "exit_code": 2}
      and _rec.get("stderr") == _want and _want in err and sorted(_rec) == PO4_KEYS, (_rec, err[-600:]))
check("23 refusal-reason (PO-4 (a)): results.json's reason is the summary line, not \"2\"; the run fails, exit 1",
      _ca.get("failed") == [{"node": "s1", "reason": _want.splitlines()[0]}] and code == 1, (_ca.get("failed"), code))

PO4_FRR_TOPO = {"name": "p3-entry", "nodes": [{"name": "r1", "type": "frr", "router_id": "192.0.2.81"}], "links": []}
PO4_NFT_TOPO = {"name": "p3-entry", "nodes": [{"name": "f1", "type": "nft-fw"}], "links": []}
PO4_EXIT = "candidate apply stopped\nsecond line of the stop"


def po4_raise(*a, **k):
    raise SystemExit(PO4_EXIT)


def po4_exception_record(node, ntype, src):
    return {"node": node, "node_type": ntype, "method": "exception",
            "input": {"source_path": src, "sha256": hashlib.sha256(Path(src).read_bytes()).hexdigest()},
            "attempt": {}, "result": {"applied_ok": False, "exit_code": 1}, "stdout": "", "stderr": PO4_EXIT,
            "post_checks": []}


for _topo, _node, _ntype, _rel, _fn in ((PO4_FRR_TOPO, "r1", "frr", "frr/r1.conf", "_candidate_apply_frr_generated_only"),
                                        (PO4_NFT_TOPO, "f1", "nft-fw", "nft/f1.nft", "_candidate_apply_nft")):
    code, ev, res, err = entry_run(None, topo=_topo, files={_rel: "# P-3 PO-4 (b)\n"}, patches=((E, _fn, po4_raise),))
    _rec = entry_record(_node)
    _src = str((ENTRY_WORK[-1] / "cand" / _rel).resolve())
    _ca = res.get("candidate_apply") or {}
    check("23 other-records (PO-4 (b)): a SystemExit from the %s branch keeps the shipped record and reason" % _ntype,
          but_time(_rec) == po4_exception_record(_node, _ntype, _src)
          and _ca.get("failed") == [{"node": _node, "reason": PO4_EXIT}] and code == 1, (_rec, _ca.get("failed"), code))

_frr_pre = {"name": "p3-entry", "nodes": [{"name": "r1", "type": "frr", "router_id": "192.0.2.81",
                                           "frr_mode": "preconfigured"}], "links": []}
code, ev, res, err = entry_run(None, topo=_frr_pre, files={"frr/r1.conf": "# P-3 PO-4 (b)\n"})
_rec = entry_record("r1")
_src = str((ENTRY_WORK[-1] / "cand" / "frr" / "r1.conf").resolve())
_frr_text = ("candidate apply: frr_mode='preconfigured' is unsupported; v1.5 supports candidate apply only for "
             "frr_mode: generated")
check("23 other-records (PO-4 (b)): FRR's own refusal before its reload keeps its record and reason",
      but_time(_rec) == {"node": "r1", "node_type": "frr", "method": "frr_inplace_reload",
                         "input": {"source_path": _src,
                                   "sha256": hashlib.sha256(Path(_src).read_bytes()).hexdigest()},
                         "attempt": {}, "result": {"applied_ok": False, "exit_code": 2}, "stdout": "",
                         "stderr": _frr_text, "post_checks": []}
      and (res.get("candidate_apply") or {}).get("failed") == [{"node": "r1", "reason": _frr_text}],
      (_rec, (res.get("candidate_apply") or {}).get("failed")))

PO4_TWO_TOPO = {"name": "p3-entry", "links": [], "nodes": [
    {"name": "s1", "type": "sonic-vm", "runtime": "vm", "image": "local/sonic-vm:202405", "router_id": "192.0.2.72"},
    {"name": "s2", "type": "sonic-vm", "runtime": "vm", "image": "local/sonic-vm:202405", "router_id": "192.0.2.74"}]}
_two = json.dumps(ENTRY_CAND, indent=2, sort_keys=True) + "\n"
code, ev, res, err = entry_run(None, topo=PO4_TWO_TOPO, files={"sonic/s1.json": _two, "sonic/s2.json": _two},
                               fail_base=("s1",))
_ca = res.get("candidate_apply") or {}
_r1, _r2 = entry_record("s1"), entry_record("s2")
check("8 every-node precondition (PO-4 (c)): two planned nodes, s1 first, and s1 refused before its reload (B7)",
      _ca.get("plan") == ["s1", "s2"] and _r1.get("method") == "sonic_config_reload"
      and (_r1.get("stderr") or "").startswith("ERROR: " + S._B7_SUMMARY + "\n"), (_ca.get("plan"), _r1))
check("8 every-node (PO-4 (c)): after s1's refusal s2 is attempted, has its record and applies; s1 alone fails the run",
      (_r2.get("result") or {}).get("applied_ok") is True and _ca.get("failed_nodes") == ["s1"]
      and _ca.get("failed") == [{"node": "s1", "reason": "ERROR: " + S._B7_SUMMARY}] and code == 1,
      (_r2.get("result"), _ca.get("failed_nodes"), _ca.get("failed"), code))

shutil.rmtree(TMP, ignore_errors=True)
print("P-3 --lab-free: %d passed, %d failed" % (PASSES, len(FAILS)))
if FAILS:
    print("FAILED: " + ", ".join(FAILS))
    sys.exit(1)
print("OK")
