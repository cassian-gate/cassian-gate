#!/usr/bin/env python3
"""§4.5-b REQ-45b-19 — NOS deny-by-default negative proof set, lab-free.

Every leg asserts that a VIOLATION is caught. A leg that passes on the
violation it exists to catch is a failure of the proof, not of the code.

Legs:
  (i)   an unregistered node type at a shipped provider seam fails loud with
        the §6.6 registry-UNSUP shape, exit 2; and a REGISTERED-but-non-capable
        type raises the distinguishable capability deny (B01 / B02)
  (ii)  `cassian vty` non-FRR UNSUP proven byte-exact against §6.6, PRE-dispatch;
        and, on a vm-runtime node, §4.5-g T-1's text (see below)
  (iii) a deliberate leaf-import violation is caught -- delegated to
        nos_leaf_import_proof.py's P-IMP-6, executed here so the leg is
        observable from this proof too
  (iv)  an unregistered new module reds the roster guards (LD-9 leg); asserted
        on the guards' own predicate against a synthetic on-disk set, so the
        mechanism is proven without mutating the tree
  (v)   the CLI reference, the limitations page and the cheatsheet say what each
        command reaches on a vm-runtime node, in the product's words: §4.5-g T-1 and
        T-14 (WI-5, WI-6, WI-7; PO-6; REQ-45G-7, -31; S-16)

EXTENDED POSITIVE LEG (REQ-UNDEF-21). Leg (ii)'s positive half formerly
asserted only that the gate DOES NOT FIRE for an FRR node, because the
downstream path was blocked by pre-existing defect F-45b-E-1 (`vty` called in
`cassian_engine.cmd_vty` but never imported there; every invocation reaching
dispatch raised NameError). That defect is now repaired by the undefined-name
defect-class bounded remediation, so the leg is extended as promised: it runs
the same vtysh command through `cassian vty` and directly through `docker
exec`, and asserts the streams are byte-identical. That tests BR-2's claim
that cmd_vty streams cp.stdout/cp.stderr UNCHANGED -- not merely that dispatch
occurred.

This leg needs a container runtime. It starts the FRR provider's default
image (cassian_nos_frr.FRR_DEFAULT_IMAGE, the image an FRR lab node gets by
default) with a bare `docker run` (no containerlab, no sudo, no netns) and
removes it in a finally.
If docker is absent the leg FAILS with an actionable message; it does not skip.

RESIDUAL, recorded rather than implied: this asserts pass-through of one
command against one image. It does not assert vtysh semantics, nor behaviour
under a lab deployed by containerlab.

§4.5-g T-1 (PO-6; REQ-45G-26). Leg (ii) also runs `cassian vty` on a vm-runtime
node (s1, sonic-vm, runtime vm): the refusal is byte-exact, exits 2 with its text on
stderr, offers no `cassian exec` command, and vty() is never reached (it is replaced
for the leg). Its ssh target is the runtime's node id, the one `cassian up` prints
(a text leg over both call sites). STATED COVERAGE LIMIT (PBE-P2-8): this pins the
text; it does not show that the operator's `ssh` reaches the NOS (S-16 stays OPEN:
the founder, 2026-12-09 16:23; DR-1). PO-6's documentation texts (T-14) are pinned
with the work items that write them (REQ-45G-31): leg (v) pins the CLI reference's
(§4.5-g WI-5), the limitations page's (WI-6) and the cheatsheet's (WI-7).
"""
import argparse
import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
sys.path.insert(0, SRC)
sys.path.insert(0, os.path.join(ROOT, "tests"))

import yaml  # noqa: E402
import cassian_common as CM  # noqa: E402
CM._QUIET_DIE = True
import cassian_engine as E  # noqa: E402
import cassian_nos_frr as F  # noqa: E402
from cassian_nos_types import ObservationRequest  # noqa: E402
from preservation_manifest import MODULE_ROSTER  # noqa: E402

fails = []


def check(cond, msg):
    print(("PASS  " if cond else "FAIL  ") + msg)
    if not cond:
        fails.append(msg)


class _Unreachable:
    def exec(self, *a, **k):
        raise AssertionError("provider must not be reached on a denied dispatch")


print("=" * 60)
print("REQ-45b-19 — NOS deny-by-default negative proof set")
print("=" * 60)

# ---------------------------------------------------------------- leg (i) ---
SEAM = "cmd_test invariant collection"
EXPECTED_REGISTRY_UNSUP = (
    "ERROR: unsupported node type 'sonic' at cmd_test invariant collection: "
    "no NOS provider is registered for it.\n"
    "Supported: frr, nft-fw, sonic-vm.\n"
    "Next:\n"
    "  Extension route: add src/cassian_nos_<token>.py and register it in NOS_PROVIDERS\n"
    "  (see the NOS expansion structure design)."
)

got = None
try:
    E._nos_collect(_Unreachable(), "L", "s1", "sonic",
                   ObservationRequest(kind="bgp_session_up"), SEAM)
except SystemExit as ex:
    got = str(ex.code)
check(got == EXPECTED_REGISTRY_UNSUP,
      "(i) unregistered type -> byte-exact §6.6 registry UNSUP")
check(got is not None, "(i) unregistered type exits (does not fall through)")

denied = None
try:
    E._nos_collect(_Unreachable(), "L", "fw1", "nft-fw",
                   ObservationRequest(kind="bgp_session_up"), SEAM)
except E.NosCapabilityUnsupported as ex:
    denied = ex
check(denied is not None,
      "(i) registered-but-non-capable type raises NosCapabilityUnsupported (B02)")
if denied is not None:
    check(denied.ntype == "nft-fw" and denied.kind == "bgp_session_up",
          "(i) capability deny names the offending (node-type, kind) pair")

# every shipped collect kind must be declared by the FRR provider
undeclared = sorted(k for k in F._COLLECT_HANDLERS if k not in F._FRR_CAPABILITIES)
check(not undeclared,
      f"(i) every shipped collect kind is capability-declared (undeclared: {undeclared})")

# ---------------------------------------------------------------- leg (ii) --
labdir = os.path.join(str(E.LABS_DIR), "clab-nosdenyproof")
os.makedirs(labdir, exist_ok=True)
with open(os.path.join(labdir, "topology.resolved.yaml"), "w", encoding="utf-8") as fh:
    yaml.safe_dump({"name": "nosdenyproof",
                    "nodes": [{"name": "fw1", "type": "nft-fw"},
                              {"name": "r1", "type": "frr"},
                              {"name": "s1", "type": "sonic-vm", "runtime": "vm"}]}, fh)

EXPECTED_VTY_UNSUP = (
    "ERROR: 'cassian vty' is an FRR vtysh shortcut; node 'fw1' is type 'nft-fw', not 'frr'.\n"
    "Supported: frr nodes only.\n"
    "Next:\n"
    '  Run: cassian exec nosdenyproof fw1 "show bgp summary"   (NOS-agnostic, allow-listed)'
)
try:
    vgot = None
    try:
        E.cmd_vty(argparse.Namespace(lab="nosdenyproof", node="fw1",
                                     command="show bgp summary"))
    except SystemExit as ex:
        vgot = str(ex.code)
    check(vgot == EXPECTED_VTY_UNSUP, "(ii) vty non-FRR -> byte-exact §6.6 UNSUP, exit 2")

    # PRE-dispatch: the gate must fire before vty() is reached.
    src_txt = open(os.path.join(SRC, "cassian_engine.py"), encoding="utf-8").read()
    gate_at = src_txt.find("'cassian vty' is an FRR vtysh shortcut")
    disp_at = src_txt.find("cp = vty(rt, lab, node, command)")
    check(0 < gate_at < disp_at, "(ii) gate is PRE-dispatch in cmd_vty source order")

    # §4.5-g T-1 (REQ-45G-26; PO-6): on a vm-runtime node `cassian exec` reaches the
    # launcher container, so the refusal does not offer it; its Next lines name the door
    # to the NOS, in the form `cassian up` prints. A container node's text is the one
    # pinned above, unchanged (BR-5). vty() is replaced for the leg, so reaching dispatch
    # fails it.
    EXPECTED_VTY_VM = (
        "ERROR: 'cassian vty' is an FRR vtysh shortcut; node 's1' is type 'sonic-vm', not 'frr'.\n"
        "Supported: frr nodes only.\n"
        "Next:\n"
        "  s1 is a VM-runtime node: 'cassian exec' reaches its launcher container, not the NOS.\n"
        "  Reach the NOS with: ssh admin@clab-nosdenyproof-s1"
    )
    _VM_ARGS = argparse.Namespace(lab="nosdenyproof", node="s1", command="show bgp summary")
    _vty_disp = E.vty

    def _no_dispatch(*_a, **_k):
        raise AssertionError("vty() reached on a refused vm-runtime node")

    E.vty = _no_dispatch
    try:
        vmgot = None
        try:
            E.cmd_vty(_VM_ARGS)
        except SystemExit as ex:
            vmgot = str(ex.code)
        except AssertionError as ex:
            vmgot = "DISPATCHED: %s" % ex
        check(vmgot == EXPECTED_VTY_VM,
              "(ii) T-1: vty on a vm-runtime node -> byte-exact text, PRE-dispatch (got %r)" % (vmgot,))
        check(vmgot is not None and "Run: cassian exec" not in vmgot,
              "(ii) T-1: the vm-runtime refusal offers no `cassian exec` command (REQ-45G-26)")
        CM._QUIET_DIE = False
        _verr = io.StringIO()
        _vcode = None
        try:
            with contextlib.redirect_stderr(_verr):
                E.cmd_vty(_VM_ARGS)
        except SystemExit as ex:
            _vcode = ex.code
        except AssertionError as ex:
            _vcode = "DISPATCHED: %s" % ex
        finally:
            CM._QUIET_DIE = True
        check(_vcode == 2 and _verr.getvalue() == EXPECTED_VTY_VM + "\n",
              "(ii) T-1: the vm-runtime refusal exits 2, its text on stderr (got %r)" % (_vcode,))
    finally:
        E.vty = _vty_disp
    _ssh_up = 'print(f"  ssh admin@{rt.node_id(lab_name, _vm_node)}")'
    _ssh_vty = 'f"  Reach the NOS with: ssh admin@{rt.node_id(lab, node)}"'
    check(src_txt.count(_ssh_up) == 1 and src_txt.count(_ssh_vty) == 1
          and E.get_runtime().node_id("nosdenyproof", "s1") == "clab-nosdenyproof-s1",
          "(ii) T-1: the refusal's ssh target is the runtime's node id, as `cassian up` prints it (text leg)")

    # EXTENDED positive leg (REQ-UNDEF-21) -- see module docstring.
    # The gate must not fire for an FRR node, AND the command must pass the
    # router's own output back unchanged.
    if shutil.which("docker") is None:
        check(False,
              "(ii) EXTENDED positive leg: docker not found. This leg needs a "
              "container runtime; it fails rather than skipping.")
    else:
        _CN = "clab-nosdenyproof-r1"
        _VCMD = "show version"
        subprocess.run(["docker", "rm", "-f", _CN],
                       capture_output=True, text=True)
        _up = subprocess.run(
            ["docker", "run", "-d", "--name", _CN, F.FRR_DEFAULT_IMAGE],
            capture_output=True, text=True)
        try:
            check(_up.returncode == 0,
                  "(ii) EXTENDED: frrouting/frr container started "
                  "(rc=%d) %s" % (_up.returncode, _up.stderr.strip()[:160]))
            if _up.returncode == 0:
                _direct = None
                for _ in range(30):
                    _direct = subprocess.run(
                        ["docker", "exec", _CN, "vtysh", "-c", _VCMD],
                        capture_output=True, text=True)
                    if _direct.returncode == 0 and _direct.stdout.strip():
                        break
                    time.sleep(1)
                check(_direct is not None and _direct.returncode == 0
                      and bool(_direct.stdout.strip()),
                      "(ii) EXTENDED: vtysh answers in the container "
                      "(rc=%s)" % (None if _direct is None else _direct.returncode))

                if _direct is not None and _direct.returncode == 0:
                    _buf = io.StringIO()
                    _rc = 0
                    _oldq = CM.QUIET_RUN
                    CM.QUIET_RUN = True
                    try:
                        with contextlib.redirect_stdout(_buf):
                            try:
                                E.cmd_vty(argparse.Namespace(
                                    lab="nosdenyproof", node="r1",
                                    command=_VCMD))
                            except SystemExit as ex:
                                _rc = ex.code
                    finally:
                        CM.QUIET_RUN = _oldq

                    check(not (isinstance(_rc, str)
                               and "FRR vtysh shortcut" in _rc),
                          "(ii) EXTENDED: gate does NOT fire for an FRR node")
                    check(_rc == 0,
                          "(ii) EXTENDED: cmd_vty exits 0 on a live FRR node "
                          "(got %r)" % (_rc,))
                    check(_buf.getvalue() == _direct.stdout,
                          "(ii) EXTENDED: cmd_vty stdout is BYTE-IDENTICAL to "
                          "direct `docker exec vtysh -c` (BR-2 pass-through)")
        finally:
            subprocess.run(["docker", "rm", "-f", _CN],
                           capture_output=True, text=True)
finally:
    shutil.rmtree(labdir, ignore_errors=True)

# --------------------------------------------------------------- leg (iii) --
r = subprocess.run([sys.executable, os.path.join(ROOT, "tests", "nos_leaf_import_proof.py")],
                   capture_output=True, text=True,
                   env=dict(os.environ, PYTHONPATH=SRC))
check(r.returncode == 0, "(iii) import-graph proof passes on the shipped graph")
check("P-IMP-6 NON-VACUITY" in r.stdout and "PASS  P-IMP-6" in r.stdout,
      "(iii) import-graph proof's deliberate-violation leg is present and green")

# ---------------------------------------------------------------- leg (iv) --
# The roster guards compute `added = on_disk - MODULE_ROSTER`. Prove the
# predicate reds for an unregistered module, without mutating the tree.
on_disk = {f"src/{n}" for n in os.listdir(SRC) if n.endswith(".py")}
check(not (on_disk - MODULE_ROSTER) and not (MODULE_ROSTER - on_disk),
      "(iv) shipped tree: on-disk src set == MODULE_ROSTER (currently green)")
synthetic = on_disk | {"src/cassian_nos_UNREGISTERED_PROBE.py"}
check(bool(synthetic - MODULE_ROSTER),
      "(iv) NON-VACUITY: an unregistered new module reds the roster predicate (LD-9)")
check(len(MODULE_ROSTER) == 19, f"(iv) roster denominator is 19 (got {len(MODULE_ROSTER)})")

# ---------------------------------------------------------------- leg (v) ---
# §4.5-g WI-5 (PO-6; REQ-45G-7; T-1, T-14): the CLI reference's `cassian exec` and
# `cassian vty` entries, and its section 7, say which layer each command reaches on a
# vm-runtime node, in the product's words. The `vty` entry carries the two Next lines
# the refusal prints (EXPECTED_VTY_VM, pinned and checked against the product in leg
# (ii)), with leg (ii)'s node and node id written as `<node>` and `<node id>`.
# STATED COVERAGE LIMIT (PBE-P2-8): a text leg. It reads the three sections by their
# headings and checks named sentences; it does not see a paraphrase, or a sentence in a
# section that says otherwise. It does not show that the operator's `ssh` reaches the
# NOS (S-16 stays OPEN; DR-1). The limitations page's T-14 texts are pinned below
# (WI-6), and the cheatsheet's after them (WI-7).
_NL = chr(10)
T14_SENT = ("On a vm-runtime node `cassian exec` runs the command in the node's launcher "
            "container, not in the NOS.")
T14_OPER = ("*Operator instruction, not checked by Cassian:* to reach the NOS, use the "
            "`ssh admin@<node id>` line that `cassian up` prints.")
T14_OLD = "bare `exec` / `sh` / `copy_*` reach the **guest NOS**"


def _cli_ref_section(text, head, stops):
    """From the one line that starts with `head` to the next line that starts with one of
    `stops`; None unless exactly one line starts with `head`."""
    lines = text.split(_NL)
    at = [i for i, ln in enumerate(lines) if ln.startswith(head)]
    if len(at) != 1:
        return None
    end = next((j for j in range(at[0] + 1, len(lines)) if lines[j].startswith(stops)), len(lines))
    return _NL.join(lines[at[0]:end])


def _leg_v(text):
    exe = _cli_ref_section(text, "### `cassian exec ", ("## ", "### "))
    vty = _cli_ref_section(text, "### `cassian vty ", ("## ", "### "))
    s7 = _cli_ref_section(text, "## 7) ", ("## ",))
    if exe is None or vty is None or s7 is None:
        return ["a section heading is not found exactly once"]
    bad = []
    for name, sect in (("the exec entry", exe), ("section 7", s7)):
        if T14_SENT not in sect:
            bad.append(name + " lacks T-14's sentence")
        if T14_OPER not in sect:
            bad.append(name + " lacks T-14's operator instruction")
    nxt = (EXPECTED_VTY_VM.split("Next:" + _NL, 1)[1]
           .replace("clab-nosdenyproof-s1", "<node id>").replace("  s1 is ", "  <node> is "))
    if nxt not in vty:
        bad.append("the vty entry lacks the refusal's two Next lines")
    if T14_OLD in text:
        bad.append("the superseded 'guest NOS' line is present")
    return bad


_CLIREF = open(os.path.join(ROOT, "docs", "cli-reference-v1.md"), encoding="utf-8").read()
_bad_v = _leg_v(_CLIREF)
check(not _bad_v, "(v) T-1, T-14: the CLI reference's exec and vty entries and its section 7 say what each "
      "command reaches on a vm-runtime node, in the product's words" + (" -- " + "; ".join(_bad_v) if _bad_v else ""))
check(bool(_leg_v(_CLIREF.replace("* " + T14_SENT, "* On a vm-runtime node `cassian exec` reaches the NOS.", 1))),
      "(v) NON-VACUITY: the leg is red when the exec entry loses T-14's sentence")

# ----------------------------------------------------------- leg (v), page ---
# §4.5-g WI-6 (PO-6; REQ-45G-7; S-16; T-1, T-14): the limitations page's section on which
# command reaches which layer carries the CLI reference's texts: T-14's sentence and its
# instruction, and the refusal's two Next lines with `<node>` and `<node id>`.
# STATED COVERAGE LIMIT (PBE-P2-8): a text leg over the one section found by its heading;
# it does not see a paraphrase elsewhere on the page, and it does not show that the
# operator's `ssh` reaches the NOS (S-16 stays OPEN; DR-1).
T14_PAGE_HEAD = "## Which command reaches which layer"
T14_PAGE_OLD = "Bare verbs reach the NOS"


def _leg_v_page(text):
    sect = _cli_ref_section(text, T14_PAGE_HEAD, ("## ",))
    if sect is None:
        return ["the section heading is not found exactly once"]
    bad = []
    if T14_SENT not in sect:
        bad.append("the section lacks T-14's sentence")
    if T14_OPER not in sect:
        bad.append("the section lacks T-14's operator instruction")
    nxt = (EXPECTED_VTY_VM.split("Next:" + _NL, 1)[1]
           .replace("clab-nosdenyproof-s1", "<node id>").replace("  s1 is ", "  <node> is "))
    if nxt not in sect:
        bad.append("the section lacks the refusal's two Next lines")
    if T14_PAGE_OLD in text or T14_OLD in text:
        bad.append("a superseded line is present")
    return bad


_PAGE = open(os.path.join(ROOT, "docs", "vm-runtime-capabilities.md"), encoding="utf-8").read()
_bad_vp = _leg_v_page(_PAGE)
check(not _bad_vp, "(v) T-1, T-14, S-16: the limitations page says what each command reaches on a "
      "vm-runtime node, in the product's words" + (" -- " + "; ".join(_bad_vp) if _bad_vp else ""))
check(bool(_leg_v_page(_PAGE.replace(T14_SENT, "On a vm-runtime node `cassian exec` reaches the NOS.", 1))),
      "(v) NON-VACUITY: the page leg is red when the section loses T-14's sentence")

# ------------------------------------------------------ leg (v), cheatsheet ---
# §4.5-g WI-7 (PO-6; REQ-45G-31; T-1, T-14): the cheatsheet carries the refusal's two
# Next lines with `<node>` and `<node id>` (its vty passage), and T-14's sentence and its
# instruction (its vm-node boundary), once each; the superseded texts are absent.
# STATED COVERAGE LIMIT (PBE-P2-8): a text leg over the whole cheatsheet; it does not
# see a paraphrase, and it does not show that the operator's `ssh` reaches the NOS
# (S-16 stays OPEN; DR-1).
T14_CHEAT_OLD = ("redirects you to" + _NL + "`cassian exec` (NOS-agnostic, allow-listed).",
                 "# FRR-only; non-FRR redirects to cassian exec")


def _leg_v_cheat(text):
    bad = []
    if text.count(T14_SENT) != 1:
        bad.append("T-14's sentence is not there exactly once")
    if text.count(T14_OPER) != 1:
        bad.append("T-14's operator instruction is not there exactly once")
    nxt = (EXPECTED_VTY_VM.split("Next:" + _NL, 1)[1]
           .replace("clab-nosdenyproof-s1", "<node id>").replace("  s1 is ", "  <node> is "))
    if text.count(nxt) != 1:
        bad.append("the refusal's two Next lines are not there exactly once")
    if T14_OLD in text or any(_o in text for _o in T14_CHEAT_OLD):
        bad.append("a superseded line is present")
    return bad


_CHEAT = open(os.path.join(ROOT, "docs", "cheatsheet.md"), encoding="utf-8").read()
_bad_vc = _leg_v_cheat(_CHEAT)
check(not _bad_vc, "(v) T-1, T-14: the cheatsheet says what each command reaches on a vm-runtime "
      "node, in the product's words" + (" -- " + "; ".join(_bad_vc) if _bad_vc else ""))
check(bool(_leg_v_cheat(_CHEAT.replace(T14_SENT, "On a vm-runtime node `cassian exec` reaches the NOS.", 1))),
      "(v) NON-VACUITY: the cheatsheet leg is red when it loses T-14's sentence")

print("=" * 60)
if fails:
    print(f"RESULT: FAIL -- {len(fails)} check(s): " + "; ".join(fails))
    sys.exit(1)
print("RESULT: PASS -- deny-by-default holds at every shipped seam; "
      "every negative leg catches its violation.")
