#!/usr/bin/env python3
"""
tests/sonic_image_lifecycle_proof.py — §4.5-c WI-4 (B-8) image lifecycle proof.

Req-IDs: REQ-45C-11 (CI resolves via the contrib-owned path; no registry pull)
         REQ-45C-31 (missing image -> §13-grade error, exit 2, elements a/b/c)
         REQ-45C-32 (zero ghcr.io pins under topologies/)
         REQ-45G-30 (doctor checks the SONiC image the product resolves; the line
                     stays advisory) -- §4.5-g WI-4, PO-7, Leg 6

Coverage limit (PBE-P2-8), stated rather than implied:
  This proof CANNOT verify that a locally-present `local/sonic-vm:<v>` tag was
  produced by contrib/sonic-image-build/ rather than by a hand `docker tag`.
  A vrnetlab-built image carries an identical `vrnetlab-version` label under
  either tag, and all tags of one image share an image ID. Provenance of the
  local tag is an operator responsibility. Non-vacuity here rests on the
  REQ-45C-31 negative leg, which is host-independent and cannot pass by
  accident: it asserts a deliberately unresolvable reference is REJECTED with
  the exact required elements.

Lab-free by default; the `req11` subcommand is a (VM) leg on a booted guest.
"""
import io
import os
import re
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
sys.path.insert(0, os.path.join(_ROOT, "src"))

_checks = []


def check(name, ok, detail=""):
    _checks.append((name, bool(ok), detail))


# --- Leg 1 (REQ-45C-32): zero ghcr.io pins under topologies/ ----------------
_topo_dir = os.path.join(_ROOT, "topologies")
_ghcr_hits = []
for _dirpath, _dirnames, _filenames in os.walk(_topo_dir):
    for _fn in _filenames:
        _p = os.path.join(_dirpath, _fn)
        try:
            _txt = io.open(_p, encoding="utf-8", errors="replace").read()
        except Exception:
            continue
        for _i, _line in enumerate(_txt.split("\n"), 1):
            if "ghcr.io" in _line:
                _ghcr_hits.append("%s:%d" % (os.path.relpath(_p, _ROOT), _i))

check("REQ-45C-32 zero ghcr.io pins under topologies/",
      len(_ghcr_hits) == 0,
      "hits: %s" % (_ghcr_hits or "none"))

# Positive control for leg 1: the sweep can find a hit when one exists.
check("REQ-45C-32 sweep non-vacuity (detector fires on a synthetic hit)",
      "ghcr.io" in "image: ghcr.io/example/x:1",
      "control")

# --- Leg 2 (REQ-45C-11): no registry pull remains in the VM CI step ---------
_wf = os.path.join(_ROOT, ".github", "workflows", "cassian.yml")
_wf_txt = io.open(_wf, encoding="utf-8", errors="replace").read()
_pull_lines = [
    "%d" % _i
    for _i, _line in enumerate(_wf_txt.split("\n"), 1)
    if re.search(r"^\s*docker\s+pull\s+ghcr\.io/cassian-gate/sonic-vm", _line)
]
check("REQ-45C-11 no sonic-vm registry pull remains in cassian.yml",
      len(_pull_lines) == 0,
      "lines: %s" % (_pull_lines or "none"))

check("REQ-45C-11 vm-assertion-smoke step still present in cassian.yml",
      "vm-assertion-smoke" in _wf_txt,
      "guards against the step being deleted rather than corrected")

# Positive control for leg 2: the pull detector fires on a synthetic line.
# LD-45C-R34 R3 -- Leg 2 shipped without one while legs 1 and 3 had theirs;
# BL-P2-4.5c-136 records the same shape in sonic_lifecycle_proof.py LEG 2.
check("REQ-45C-11 pull-detector non-vacuity (fires on a synthetic hit)",
      bool(re.search(r"^\s*docker\s+pull\s+ghcr\.io/cassian-gate/sonic-vm",
                     "          docker pull ghcr.io/cassian-gate/sonic-vm:202405")),
      "control")

# --- Leg 3 (REQ-45C-31): missing image -> exit 2 with elements (a)/(b)/(c) ---
import cassian_engine as E  # noqa: E402

check("REQ-45C-31 gate function present", hasattr(E, "_assert_vm_images_present"))

_BOGUS = "local/sonic-vm-does-not-exist-45c:0"
_err = io.StringIO()
_code = None
try:
    _stderr, sys.stderr = sys.stderr, _err
    try:
        E._assert_vm_images_present([{"name": "s1", "image": _BOGUS}])
    finally:
        sys.stderr = _stderr
except SystemExit as _e:
    _code = _e.code
_msg = _err.getvalue()

check("REQ-45C-31 unresolvable image is rejected", _code is not None)
check("REQ-45C-31 exit code is 2 (not 1)", _code == 2, "got: %r" % (_code,))
check("REQ-45C-31 (a) names the unresolved image reference", _BOGUS in _msg)
check("REQ-45C-31 (b) states the contrib-owned-local-path reason",
      "not present at the contrib-owned local path" in _msg)
_INVOCATION_L3 = "./contrib/sonic-image-build/build.sh <your-sonic-vm.qcow2> 0"
check("REQ-45C-31 (c) gives the full build invocation, version rendered from "
      "the declared tag",
      _INVOCATION_L3 in _msg, "expected: %s" % _INVOCATION_L3)
# Session-31 injection, run in-file. The previous predicate was the path
# substring "contrib/sonic-image-build/build.sh", which the bare path alone
# satisfies. The strengthened predicate must reject exactly that.
check("REQ-45C-31 (c) non-vacuity: the strengthened predicate REJECTS the "
      "bare path that the previous substring predicate accepted",
      _INVOCATION_L3 not in "  ./contrib/sonic-image-build/build.sh\n",
      "control")
check("REQ-45C-31 names the offending node", "node: s1" in _msg)

# Non-vacuity control: a node with no image declared must NOT be rejected.
_ok = True
try:
    E._assert_vm_images_present([{"name": "s2", "image": ""}])
except SystemExit:
    _ok = False
check("REQ-45C-31 non-vacuity: imageless node is not rejected", _ok,
      "proves the gate discriminates rather than always failing")

# --- Leg 5 (REQ-45C-11, -31): the two operator-facing surfaces agree --------
# Chat-4 pre-LOCK condition, session 31. The engine's missing-image error text
# and the contrib README must carry the SAME build invocation. A reader who
# follows one and then the other must not be handed two different commands.
#
# BOTH SIDES ARE READ FROM DISK. The engine side is the string the engine
# actually renders, captured from _assert_vm_images_present -- not a constant
# this file owns. The README side is parsed out of the shipped file. Neither is
# a literal maintained here, so a later edit to either surface moves this leg.
#
# STATED COVERAGE LIMIT (PBE-P2-8): agreement is verified AT THE DEFAULT
# VERSION ONLY. cassian_engine.py:703 derives the version field from the
# declared image reference's own tag and falls back to the literal default when
# the reference carries none; the README carries that default as a literal. A
# tagged reference therefore renders its own tag and diverges from the README by
# construction. This leg drives the engine with an UNTAGGED reference so the
# default path is the one compared. The uncovered residual -- agreement at a
# non-default version -- is not defended by this guard's existence. It cannot
# hold, and it is documented here rather than asserted away.
#
# This leg makes divergence DETECTED, not impossible. The stronger fix -- one
# composed string both surfaces read -- needs a generator or templating step and
# is out of scope (Doctrine 1.14). This limit is additive to the file-level
# provenance limit in the module docstring and to the engine's own limit at
# cassian_engine.py:680-684.

_UNTAGGED = "local/sonic-vm-does-not-exist-45c"
_err5 = io.StringIO()
try:
    _stderr5, sys.stderr = sys.stderr, _err5
    try:
        E._assert_vm_images_present([{"name": "s5", "image": _UNTAGGED}])
    finally:
        sys.stderr = _stderr5
except SystemExit:
    pass
_msg5 = _err5.getvalue()


def _invocation_from(text):
    """Return the single line carrying the build-helper invocation, stripped.

    Leading indentation is presentation -- the engine indents its invocation by
    two spaces inside the message body, the README does not -- and is
    normalised. Every other byte is compared. Returns "" when no such line is
    present, which the non-vacuity checks below turn into a failure rather than
    an empty-equals-empty pass.
    """
    for _l in text.split("\n"):
        _s = _l.strip()
        if _s.startswith("./contrib/sonic-image-build/build.sh"):
            return _s
    return ""


_eng_inv = _invocation_from(_msg5)
_readme_path = os.path.join(_ROOT, "contrib", "sonic-image-build", "README.md")
_readme_txt = io.open(_readme_path, encoding="utf-8", errors="replace").read()
_doc_inv = _invocation_from(_readme_txt)

check("(5a) NON-VACUITY: the engine side is non-empty, so an empty-equals-empty "
      "comparison cannot pass", bool(_eng_inv), repr(_eng_inv))
check("(5b) NON-VACUITY: the README side is non-empty", bool(_doc_inv),
      repr(_doc_inv))
check("(5c) an untagged reference renders the DEFAULT version, which is the "
      "only version this leg covers",
      _eng_inv.endswith(" 202405"), repr(_eng_inv))
check("(5d) engine error text and contrib README carry the same build "
      "invocation at the default version",
      bool(_eng_inv) and _eng_inv == _doc_inv,
      "engine=%r readme=%r" % (_eng_inv, _doc_inv))
check("(5e) NON-VACUITY: the equality REDS on a divergent VERSION field",
      _eng_inv != _invocation_from(
          "./contrib/sonic-image-build/build.sh <your-sonic-vm.qcow2> 999999"),
      "control")
check("(5f) NON-VACUITY: the equality REDS on a divergent ARGUMENT field, "
      "which is the field the pre-repair README diverged on",
      _eng_inv != _invocation_from(
          "./contrib/sonic-image-build/build.sh sonic-vm.qcow2 202405"),
      "control")

# --- Leg 4 (REQ-45C-11, (VM)): §15.2 row 11 `:466` ---------------------------
def _leg_req11(topo_path, lab):
    """§15.2 row 11 (`:466`): CI resolves + boots the image via the contrib
    path, with zero registry interaction.

    LIVE DEVICE. Runs only on `ai-netsim-runner`, after `cassian up` has
    deployed the lab. There is no stub anywhere in it.

    WHY THE DEPLOYED IMAGE AND NOT THE DECLARED ONE. Leg 1 already sweeps
    `topologies/` for `ghcr.io` and Leg 2 sweeps the workflow. Reading the
    topology's own `image:` here would re-assert what Leg 1 established and
    would stay green even if the guest had booted from something else. The
    discriminating read is what the RUNNING container reports; it is
    independent of both file sweeps.

    STATED COVERAGE LIMIT (PBE-P2-8): this leg establishes that the reference
    the container actually runs carries no registry host and matches the
    declared local tag. It does NOT observe the network. That no packet
    reached a registry is INFERRED from the reference's shape, not measured.
    The file-level limit above also carries: provenance of the local tag --
    contrib-built versus hand-tagged -- is an operator responsibility.
    """
    import subprocess
    import yaml
    import cassian_runtime_vm as _RV

    print("=== tests/sonic_image_lifecycle_proof.py req11 (§15.2 row 11) ===")
    doc = yaml.safe_load(io.open(topo_path, encoding="utf-8").read()) or {}
    node = None
    for n in doc.get("nodes", []) or []:
        if isinstance(n, dict) and str(n.get("type") or "") == "sonic-vm":
            node = n
            break
    check("(11a) the topology declares a sonic-vm node", node is not None,
          repr([n.get("name") for n in doc.get("nodes", []) or []]))
    if node is None:
        return
    name = str(node.get("name"))
    declared = str(node.get("image") or "")

    rt = _RV.build_runtime(doc)
    try:
        running = rt.is_running(lab, name)
        run_err = ""
    except Exception as exc:  # noqa: BLE001 - a failed read is a result
        running, run_err = False, "%s: %s" % (type(exc).__name__, exc)
    check("(11b) the node is running after `cassian up`", running,
          run_err or "node=%s lab=%s" % (name, lab))

    cid = rt.node_id(lab, name)
    try:
        cp = subprocess.run(
            ["docker", "inspect", "-f", "{{.Config.Image}}", cid],
            check=False, capture_output=True, text=True)
        deployed = cp.stdout.strip()
        insp_err = "" if cp.returncode == 0 else cp.stderr.strip()
    except Exception as exc:  # noqa: BLE001
        deployed, insp_err = "", "%s: %s" % (type(exc).__name__, exc)

    check("(11c) NON-VACUITY: the deployed-image read returned a non-empty "
          "reference, so an empty read cannot pass as a match",
          bool(deployed), insp_err or repr(deployed))

    def _has_registry_host(ref):
        head = ref.split("/")[0]
        return "/" in ref and ("." in head or ":" in head or head == "localhost")

    check("(11d) the DEPLOYED image carries no registry host",
          bool(deployed) and not _has_registry_host(deployed), repr(deployed))
    check("(11e) the deployed image is the declared contrib-owned local tag",
          bool(deployed) and deployed == declared,
          "deployed=%r declared=%r" % (deployed, declared))
    check("(11f) NON-VACUITY: the registry-host detector fires on a synthetic "
          "ghcr.io reference",
          _has_registry_host("ghcr.io/cassian-gate/sonic-vm:202405"), "control")


# --- Leg 6 (REQ-45G-30; §4.5-g WI-4, PO-7): doctor checks the image the product resolves ---
# T-4 (G-LD-8 (a), ruled): doctor's SONiC line names the SONiC provider's default image, read from
# the provider registry as the FRR line's is. That is the reference a sonic-vm node with no `image:`
# resolves to (cassian_model's hard_defaults) and the one the missing-image refusal (Leg 3's gate)
# names for such a node. The line says "present": the product pulls nothing. It stays advisory:
# doctor's exit is decided by its critical checks alone.
#
# METHOD (PBE-1b-8, as tests/h54_doctor_ip_j_probe_proof.py): cmd_doctor and the refusal resolve
# `shutil` and `subprocess` through cassian_engine's namespace, so both are swapped for each run and
# the image store answers as the leg says. No docker, no image store, no lab.
#
# STATED COVERAGE LIMITS (PBE-P2-8): (i) that a node with no `image:` resolves to the provider's
# default is read from cassian_model's source, the hard_defaults entry: a text leg; no topology is
# resolved here. (ii) The runs are driven by stubs: they show what doctor prints and how it exits for
# a given answer of the image store, not what a real store answers. (iii) The documentation that
# quotes the line (REQ-45G-10): legs (6j) and (6k) read the CLI reference's lines that name the
# image (§4.5-g WI-5), and legs (6l) and (6m) the limitations page's (WI-6): text legs.
import argparse as _ap6  # noqa: E402
import contextlib as _cl6  # noqa: E402
import subprocess as _sp6  # noqa: E402
import types as _ty6  # noqa: E402
import cassian_model as _M6  # noqa: E402
import cassian_nos_sonic as _NS6  # noqa: E402

_REF6 = _M6.nos_default_image("sonic-vm")
_LINE6 = "sonic-vm image present (%s)" % _REF6


def _stub6(image_present, criticals_ok=True):
    """shutil and subprocess stand-ins: docker, containerlab and ip present; `docker info` answers
    `criticals_ok`; `docker image inspect` answers `image_present` for the SONiC reference and present
    for every other. Returns (shutil, subprocess, the references inspected)."""
    inspected = []

    def _which(name):
        return ("/usr/bin/" + name) if name in ("docker", "containerlab", "ip") else None

    def _run(cmd, **_kw):
        if cmd[:3] == ["docker", "image", "inspect"]:
            inspected.append(cmd[3])
            return _ty6.SimpleNamespace(returncode=0 if (cmd[3] != _REF6 or image_present) else 1, stdout=b"")
        if cmd == ["docker", "info"]:
            return _ty6.SimpleNamespace(returncode=0 if criticals_ok else 1, stdout=b"")
        if cmd[:2] == ["ip", "-j"]:
            return _ty6.SimpleNamespace(returncode=0, stdout=b"[]")
        return _ty6.SimpleNamespace(returncode=0, stdout=b"")

    return (_ty6.SimpleNamespace(which=_which),
            _ty6.SimpleNamespace(run=_run, PIPE=_sp6.PIPE, DEVNULL=_sp6.DEVNULL), inspected)


def _with6(stubs, fn):
    """Run fn() with cassian_engine's shutil and subprocess swapped; return (stdout, stderr, exit code)."""
    _orig = (E.shutil, E.subprocess)
    E.shutil, E.subprocess = stubs[0], stubs[1]
    _o, _e, _c = io.StringIO(), io.StringIO(), None
    try:
        with _cl6.redirect_stdout(_o), _cl6.redirect_stderr(_e):
            try:
                fn()
            except SystemExit as _x:
                _c = _x.code
    finally:
        E.shutil, E.subprocess = _orig
    return _o.getvalue(), _e.getvalue(), _c


def _sonic_lines6(out):
    return [_l for _l in out.split("\n") if "sonic-vm image" in _l]


check("(6a) the reference is the SONiC provider's declared default image, with no registry host",
      isinstance(_REF6, str) and bool(_REF6) and _REF6 == _NS6.SONIC_DEFAULT_IMAGE
      and not _REF6.startswith("ghcr.io/"), repr(_REF6))
_ORDER6 = ((True, True), (False, True), (True, False), (False, False))
_runs6 = {}
for _k6 in _ORDER6:
    _st6 = _stub6(*_k6)
    _o6, _e6, _c6 = _with6(_st6, lambda: E.cmd_doctor(_ap6.Namespace()))
    _runs6[_k6] = (_o6, _c6, list(_st6[2]))
check("(6b) image present: doctor's SONiC line is the check mark and 'sonic-vm image present (<reference>)', once",
      _sonic_lines6(_runs6[(True, True)][0]) == [" \u2714 " + _LINE6], repr(_sonic_lines6(_runs6[(True, True)][0])))
check("(6c) image absent: the line is advisory (the warning mark, not the critical cross), once, and doctor exits 0",
      _sonic_lines6(_runs6[(False, True)][0]) == [" \u26a0 " + _LINE6] and _runs6[(False, True)][1] == 0,
      "lines=%r exit=%r" % (_sonic_lines6(_runs6[(False, True)][0]), _runs6[(False, True)][1]))
check("(6d) every run inspected the provider's reference for the SONiC line, and no registry reference",
      all(_REF6 in _r[2] and not any(_i.startswith("ghcr.io/cassian-gate/sonic-vm") for _i in _r[2])
          for _r in _runs6.values()), repr({_k: _v[2] for _k, _v in _runs6.items()}))
check("(6e) 'pullable' appears in no doctor output", not any("pullable" in _r[0] for _r in _runs6.values()))
check("(6f) doctor's exit is its critical checks' alone: 0 and 0 with the criticals up, 1 and 1 with the daemon down",
      [_runs6[_k][1] for _k in _ORDER6] == [0, 0, 1, 1], repr([_runs6[_k][1] for _k in _ORDER6]))
_o6, _e6, _c6 = _with6(_stub6(False), lambda: E._assert_vm_images_present([{"name": "s1", "image": _REF6}]))
check("(6g) the missing-image refusal, for a node at that reference, names the same reference, exit 2",
      _c6 == 2 and ("reason: image reference did not resolve: %s\n" % _REF6) in _e6, "exit=%r" % (_c6,))
_m6_src = io.open(os.path.join(_ROOT, "src", "cassian_model.py"), encoding="utf-8").read()
_e6_src = io.open(os.path.join(_ROOT, "src", "cassian_engine.py"), encoding="utf-8").read()
check("(6h) text leg: a sonic-vm node with no image resolves to the provider's default (hard_defaults), the "
      "function doctor reads",
      _m6_src.count('"sonic-vm": nos_default_image("sonic-vm"),') == 1
      and _e6_src.count('_sonic_vm_image = nos_default_image("sonic-vm")') == 1)
check("(6i) NON-VACUITY: the line detector does not accept the superseded line",
      _sonic_lines6(" \u26a0 sonic-vm image present-or-pullable (ghcr.io/cassian-gate/sonic-vm:202405)\n")
      != [" \u26a0 " + _LINE6], "control")


# --- Legs 6j, 6k (REQ-45G-10; §4.5-g WI-5, PO-7): the CLI reference quotes the reference doctor checks ---
# STATED COVERAGE LIMIT (PBE-P2-8): a text leg over the CLI reference's lines that name the SONiC image ("sonic-vm
# image"); it does not see a paraphrase that does not name it. The limitations page's line is read by 6l and 6m.
def _cliref_ok6(text):
    _ls = [_l for _l in text.split(chr(10)) if "sonic-vm image" in _l]
    return (_ls == ["* sonic-vm image present (`%s`)" % _REF6] and "pullable" not in text
            and "ghcr.io/cassian-gate/sonic-vm" not in text), _ls


_cliref6 = io.open(os.path.join(_ROOT, "docs", "cli-reference-v1.md"), encoding="utf-8").read()
_ok6j, _ls6j = _cliref_ok6(_cliref6)
check("(6j) the CLI reference's doctor line quotes the reference doctor checks, once, with no 'pullable' and no "
      "registry reference (REQ-45G-10)", _ok6j, repr(_ls6j))
check("(6k) NON-VACUITY: the CLI reference check is red on the superseded line",
      not _cliref_ok6(_cliref6.replace("* sonic-vm image present (`%s`)" % _REF6,
                                       "* sonic-vm image present-or-pullable (`ghcr.io/cassian-gate/sonic-vm:202405`)"))[0],
      "control")


# --- Legs 6l, 6m (REQ-45G-10; §4.5-g WI-6, PO-7): the limitations page quotes the reference doctor checks ---
# STATED COVERAGE LIMIT (PBE-P2-8): a text leg over the page's lines that name the SONiC image ("sonic-vm image"); it
# does not see a paraphrase that does not name it.
def _page_ok6(text):
    _ls = [_l for _l in text.split(chr(10)) if "sonic-vm image" in _l]
    return (len(_ls) == 1 and ("sonic-vm image present (`%s`)" % _REF6) in _ls[0] and "pullable" not in text
            and "ghcr.io/cassian-gate/sonic-vm" not in text), _ls


_page6 = io.open(os.path.join(_ROOT, "docs", "vm-runtime-capabilities.md"), encoding="utf-8").read()
_ok6l, _ls6l = _page_ok6(_page6)
check("(6l) the limitations page's doctor line quotes the reference doctor checks, once, with no 'pullable' and "
      "no registry reference (REQ-45G-10)", _ok6l, repr(_ls6l))
check("(6m) NON-VACUITY: the limitations page check is red on the superseded line",
      not _page_ok6(_page6.replace("sonic-vm image present (`%s`)" % _REF6, "sonic-vm image present-or-pullable"))[0],
      "control")


# --- Report -----------------------------------------------------------------
def _finish():
    _failed = [c for c in _checks if not c[1]]
    for _name, _ok, _detail in _checks:
        print("%-4s %s%s" % ("PASS" if _ok else "FAIL", _name,
                             ("  [%s]" % _detail) if _detail else ""))
    print("=" * 60)
    print("RESULT: %s -- %d checks (WI-4 image lifecycle, B-8)"
          % ("PASS" if not _failed else "FAIL", len(_checks)))
    return 1 if _failed else 0


if __name__ == "__main__":
    # LD-45C-R34 R2 -- dispatch confined to this block. Legs 1-3 are top-level
    # and have already executed by the time control reaches here, so no argv is
    # today's behaviour byte-for-byte. An unknown subcommand is a usage error,
    # never a silent no-op that would let a mis-wired CI step pass unseen
    # (F-45C-C3-3, via LD-45C-R30 R1).
    _args = sys.argv[1:]
    if not _args:
        sys.exit(_finish())
    elif _args[0] == "req11" and len(_args) == 3:
        _leg_req11(_args[1], _args[2])
        sys.exit(_finish())
    else:
        sys.stderr.write(
            "usage: sonic_image_lifecycle_proof.py [req11 <topology> <lab>]\n")
        sys.exit(2)
