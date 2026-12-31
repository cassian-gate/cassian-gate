#!/usr/bin/env python3
"""P-2 -- SONiC candidate contract proof (phase2 §4.5-f, handover v9-rev3 §15.2).

Owns (handover §6.7.2): Doctrine §1.6, §1.11 -- the candidate contract and the
registry dispatch. Lab-free: no lab, no guest, no runtime call. Extension
model: one table row per NOS with a wired `CandidateSpec`.

Legs landed with WI-2 packet 1 (the contract, the parser, `validate`):
  admit                 REQ-45F-8   a sonic/<node>.json is admitted, both modes
  per-file-checks       REQ-45F-8   nine negatives in the frr/ block's register (B1)
  not-json, not-object  REQ-45F-9   B2, B3
  platform-owned        REQ-45F-10  four negatives (PORT, hwsku, platform, mac), B4
  preconfigured-incomplete REQ-45F-11 two negatives and a complete positive, B5
  routing-mode-key      REQ-45F-58  four negatives (each key, each mode) and a positive, B17
  one-source            REQ-45F-58  `candidate_validate` reads _FORBIDDEN_MODE_KEYS and
                                    holds neither key as a literal of its own
  rejection-parts       REQ-45F-53  each new rejection states what, where and the valid form
  spec-shape, pairing   REQ-45F-16  CandidateSpec's fields; validate_provider's pair rule (BR-17)
  wired-called, deferred-not-called  REQ-45F-14 (the parser's half; BR-16)
  frr-nft-preserved     REQ-45F-15  the parser's plans and messages for FRR and nft-fw,
                                    as the shipped code at 4dc2129 produces them
  plan-order            determinism: the plan is sorted by node name
  first-parse-per-entry-path, resolved-at-every-reachable-site, two-run-resolves-first
                        REQ-45F-12, -13: gate mode (cassian_engine L4088), `cassian test
                        <lab>` (L4535), two-run's pre-validation parse and its change-run
                        parse; a recording runtime sees no runtime call before the first
                        `validate`, and every site hands `validate` a resolved declaration
  texts (src carrier)   REQ-45F-49 §6.6 A2, A3 in src/cassian_candidate.py

Legs landed with WI-7 (docs and operator text; FR-5: the docs carriers join P-2):
  texts (docs carriers) REQ-45F-49, -51, -52: §6.6 A2, A3, A4, A6, A7 and B15 in
                        docs/cheatsheet.md, docs/cli-reference-v1.md,
                        docs/vm-runtime-capabilities.md and contrib/state-profiles/README.md:
                        each superseded sentence absent and each new one present; A7's words
                        as ruling 45F-S5-R1 sets them; A6's example dropped (45F-S5-R3)
  texts (withdrawn)     in the same four files, no per-boot apply limit (45F-S1-R1:
                        REQ-45F-50's sentence is not written) and no claim about an address
                        on a port without a link (45F-S1-R5, -R8)

Legs landed with §4.5-g WI-4 (operator text in src/; PO-17):
  texts (src carrier)   T-3 (BR-6): the support-boundary line names candidate files for generated FRR
                        nodes, for nft-fw nodes and for sonic-vm nodes in either mode; the line it
                        replaces is absent from src/cassian_candidate.py. Its cheatsheet carrier and the
                        cheatsheet leg below change with the cheatsheet's work item (REQ-45G-31)
  docstrings            REQ-45G-29 (DR-6): the candidate parse's contract names every subdir, extension
                        and node type the registry admits, and the rule for a wired validate; cmd_test's
                        docstring says a scenario run replaces the declared steady-state tests. Each old
                        sentence is absent, red if one returns. A text leg (RS-21): it does not show that
                        a docstring describes every behaviour of its function

Legs landed with §4.5-g WI-7 (the cheatsheet; PO-17):
  texts (WI-7)          REQ-45G-8: no candidate description carries "atomic" (T-2); -9: both mode
                        keys in the CLI reference's mode-key table (G-LD-12); -25: the cheatsheet
                        states the failed lists' rule, with no cap (T-9); -28: the cheatsheet's T-3
                        line re-pinned and its old line absent; -31: a `frr_mode` entry. T-1 and
                        T-14 in the cheatsheet are PO-6's (tests/nos_deny_by_default_proof.py).
                        Text legs, with their limits stated in place

Leg landed with Phase 2 pre-main repairs WI-9 (PO-9; REQ-PMR-16, row BL-P2-4.5c-355):
  send-failed           core's own send of a candidate fails, by each of its three checks: the transport, the guest's
                        digest unreadable, the digest another. The apply record's `stderr` and
                        `candidate_apply.failed[].reason` are the words the terminal showed: the node, the
                        destination and the check. The run ends at exit 1 and the rest of the record is the
                        shipped one. Controls: a send that arrives; and, in one run after a failed send, a
                        stop of the provider that says nothing and one of the FRR branch keep the exit code
                        as their record, and a provider's own refusal keeps its five lines (REQ-45G-23)

The engine's apply dispatch (REQ-45F-14's other half, REQ-45F-15's records)
landed with WI-2 packet 2.

Coverage limit (REQ-45G-21; PBE-P2-8 as PBE-P2-14 reads it). The parser legs run the shipped parse and
SONiC's `validate` on fixture directories: they show what that code admits and refuses, not what a guest
does with a candidate (P-3 does). The legs below read a file's text instead of running it, and see only
what they look for. A paraphrase, a split literal, text assembled at run time, or a second sentence that
says otherwise escapes each:
  - one-source: the names and the string constants in `candidate_validate`'s syntax tree; misses a key
    assembled at run time, or spelled in a helper it calls. The routing-mode-key legs show both keys
    refused, by behaviour.
  - texts (src carrier), superseded-absent: named strings in src/cassian_candidate.py; misses the old
    claim in other words, or in another module. The message itself is compared whole, as the parse prints
    it.
  - texts (docs carriers), absent and present: named sentences, byte for byte, each in the document named
    beside it; misses the old claim in other words, and any document but the four read. A present
    sentence is shown to be there, not to be true, and a sentence beside it that contradicts it is not
    seen: one that says the declared tests judge a default-tests run passes, next to REQ-45F-51's own.
  - texts (A7), a bare "never compared": that phrase on one line; misses any other wording.
  - texts (withdrawn), the per-boot apply limit: two patterns; misses any other wording of the limit, such
    as "once after each boot". P-3's leg 31 reads src/*.py for it, with a limit of the same kind.
  - texts (withdrawn), an address on a port without a link: the words "no link"; misses any other wording
    of the claim.
The §4.5-g text legs and the docstring leg state their limits in place, at their code.
  - send-failed: `cassian test <lab>` only, over a stand-in for the node's container; the gate records an apply by
    the same lines of `cmd_test`. That a guest answers as the stand-in does is not shown here.

Exit 0 when every leg passes; 1 on any failure.
"""
from __future__ import annotations

import argparse
import ast
import contextlib
import dataclasses
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
sys.path.insert(0, str(SRC))

import cassian  # noqa: E402  (the facade two-run imports its commands from)
import cassian_artifacts as A  # noqa: E402
import cassian_candidate as C  # noqa: E402
import cassian_common as CM  # noqa: E402
import cassian_engine as E  # noqa: E402
import cassian_model as M  # noqa: E402
import cassian_nos_sonic as S  # noqa: E402
import cassian_nos_types as T  # noqa: E402
import cassian_runtime_container as RCT  # noqa: E402
import cassian_runtime_vm as VM  # noqa: E402
import cassian_two_run as TR  # noqa: E402

FAILS: list[str] = []
PASSES = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASSES
    if cond:
        PASSES += 1
        print("PASS " + name)
    else:
        FAILS.append(name)
        print("FAIL " + name + (": " + detail if detail else ""))


def run_exit(fn, *a, **k):
    """Call fn; return (SystemExit code or None, stderr text, return value)."""
    err = io.StringIO()
    code, ret = None, None
    with contextlib.redirect_stderr(err):
        try:
            ret = fn(*a, **k)
        except SystemExit as e:
            code = e.code
    return code, err.getvalue(), ret


@contextlib.contextmanager
def patched(obj, name, value):
    old = getattr(obj, name)
    setattr(obj, name, value)
    try:
        yield
    finally:
        setattr(obj, name, old)


TMP = Path(tempfile.mkdtemp(prefix="p2-sonic-cand-"))


def cdir(files: dict) -> Path:
    """A candidate directory: relpath -> str/bytes content, or None for a directory."""
    d = Path(tempfile.mkdtemp(prefix="cand-", dir=TMP))
    for rel, content in files.items():
        p = d / rel
        if content is None:
            p.mkdir(parents=True, exist_ok=True)
            continue
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content.encode("utf-8") if isinstance(content, str) else content)
    return d


# The parser's topology: one generated and one preconfigured SONiC node, one
# FRR node, one nft-fw node (declarations as a resolved topology carries them).
TOPO = {"nodes": [
    {"name": "s1", "type": "sonic-vm", "runtime": "vm", "_runtime": "vm", "sonic_mode": "generated"},
    {"name": "s2", "type": "sonic-vm", "runtime": "vm", "_runtime": "vm", "sonic_mode": "preconfigured"},
    {"name": "r1", "type": "frr", "runtime": "container", "_runtime": "container"},
    {"name": "f1", "type": "nft-fw", "runtime": "container", "_runtime": "container"},
]}
NODE = {n["name"]: n for n in TOPO["nodes"]}

# The candidate directories this proof reads (handover §14.2): one valid and
# one rejected file per rule BR-1 to BR-5 and BR-22. Shapes a repository
# cannot hold (an empty directory, a symlink, a two-extension spec) are built
# in a temporary directory below.
FIX = REPO / "tests" / "fixtures" / "sonic-4_5f" / "p2"


def fx(case: str) -> Path:
    return FIX / case


GEN = (fx("valid-generated") / "sonic" / "s1.json").read_text(encoding="utf-8")
PRE = (fx("valid-preconfigured") / "sonic" / "s2.json").read_text(encoding="utf-8")
VALID_DOC = "a SONiC candidate is a config_db.json document: a JSON object keyed by ConfigDB table"
ROUTING_REQUIRED = ("a candidate whose DEVICE_METADATA.localhost sets neither "
                    "docker_routing_config_mode nor frr_mgmt_framework_config")
B4_REQUIRED = "remove it, or set sonic_mode: preconfigured and supply a complete config_db.json"
B5_REQUIRED = ("a preconfigured node's candidate replaces the whole configuration and carries both "
               "PORT and DEVICE_METADATA; or set sonic_mode: generated to apply an overlay")


def parse(topo, d):
    return run_exit(C._candidate_parse_dir_or_die, topo, d)


def misuse_line(msg: str) -> str:
    return "ERROR: " + msg + "\n"


# ---------------------------------------------------------------- admit (REQ-45F-8)
d = fx("valid-generated")
code, err, plan = parse(TOPO, d)
check("admit-generated", code is None and plan == [
    {"node": "s1", "node_type": "sonic-vm", "source_path": str(d / "sonic" / "s1.json")}],
    "code=%r err=%r plan=%r" % (code, err, plan))
d = fx("valid-preconfigured")
code, err, plan = parse(TOPO, d)
check("admit-preconfigured-complete (REQ-45F-11 positive; platform data allowed there)", code is None and plan == [
    {"node": "s2", "node_type": "sonic-vm", "source_path": str(d / "sonic" / "s2.json")}],
    "code=%r err=%r plan=%r" % (code, err, plan))

# ---------------------------------------------------------------- per-file checks, the shipped register (B1)
outside = TMP / "outside.json"
outside.write_text(GEN, encoding="utf-8")


def with_link(files, link_rel):
    dd = cdir(files)
    (dd / link_rel).parent.mkdir(parents=True, exist_ok=True)
    os.symlink(outside, dd / link_rel)
    return dd


CASES = [
    # (leg, sonic candidate dir (a fixture, or files for a temporary one), frr files, expected sonic message)
    ("dir-entry", {"sonic/sub": None}, {"frr/sub": None},
     "--candidate-config: unexpected directory under sonic/: sub"),
    ("extension", fx("br2-extension"), {"frr/r1.txt": "x"},
     "--candidate-config: unsupported file under sonic/: s1.txt (only .json allowed)"),
    ("empty", fx("br1-empty"), {"frr/r1.conf": ""},
     "--candidate-config: empty candidate file: sonic/s1.json"),
    ("unknown-node", fx("br2-unknown-node"), {"frr/zz.conf": "x"},
     "--candidate-config: candidate targets unknown node 'zz' (file: sonic/zz.json)"),
    ("wrong-type", fx("br2-wrong-type"), {"frr/s1.conf": "x"},
     "--candidate-config: sonic/r1.json targets node 'r1' but node.type is not 'sonic-vm'"),
    ("subdir-empty", {"sonic": None}, {"frr": None},
     "--candidate-config: directory 'sonic/' exists but contains no *.json files"),
]
FRR_EXPECT = {
    "dir-entry": "--candidate-config: unexpected directory under frr/: sub",
    "extension": "--candidate-config: unsupported file under frr/: r1.txt (only .conf allowed)",
    "empty": "--candidate-config: empty candidate file: frr/r1.conf",
    "unknown-node": "--candidate-config: candidate targets unknown node 'zz' (file: frr/zz.conf)",
    "wrong-type": "--candidate-config: frr/s1.conf targets node 's1' but node.type is not 'frr'",
    "subdir-empty": "--candidate-config: directory 'frr/' exists but contains no *.conf files",
}
for leg, sfiles, ffiles, want in CASES:
    code, err, _ = parse(TOPO, sfiles if isinstance(sfiles, Path) else cdir(sfiles))
    check("per-file-checks:" + leg, code == 2 and err == misuse_line(want), "code=%r err=%r" % (code, err))
    fcode, ferr, _ = parse(TOPO, cdir(ffiles))
    check("per-file-checks:" + leg + ":frr-register-at-4dc2129",
          fcode == 2 and ferr == misuse_line(FRR_EXPECT[leg]), "code=%r err=%r" % (fcode, ferr))

code, err, _ = parse(TOPO, with_link({"sonic": None}, "sonic/s1.json"))
check("per-file-checks:traversal", code == 2 and err == misuse_line(
    "--candidate-config: path traversal detected for file: sonic/s1.json"), "code=%r err=%r" % (code, err))
code, err, _ = parse(TOPO, with_link({"frr": None}, "frr/r1.conf"))
check("per-file-checks:traversal:frr-register-at-4dc2129", code == 2 and err == misuse_line(
    "--candidate-config: path traversal detected for file: frr/r1.conf"), "code=%r err=%r" % (code, err))

# Duplicate: unreachable with one extension (one file name per node), so a
# two-extension spec in the registry's place exercises the same block.
_sonic_spec = S.SONIC_PROVIDER.candidate
two_ext = dict(M.NOS_PROVIDERS)
two_ext["sonic-vm"] = dataclasses.replace(S.SONIC_PROVIDER, candidate=dataclasses.replace(
    _sonic_spec, extensions=(".json", ".cfg"), validate=lambda f, nd: None))
with patched(C, "NOS_PROVIDERS", two_ext):
    code, err, _ = parse(TOPO, cdir({"sonic/s1.cfg": GEN, "sonic/s1.json": GEN}))
    check("per-file-checks:duplicate (a two-extension spec)", code == 2 and err == misuse_line(
        "--candidate-config: duplicate candidate for node 's1' type 'sonic-vm'"), "code=%r err=%r" % (code, err))
    code, err, _ = parse(TOPO, cdir({"sonic/s1.txt": GEN}))
    check("per-file-checks:extension-list (a two-extension spec, nft-fw's form)", code == 2 and err == misuse_line(
        "--candidate-config: unsupported file under sonic/: s1.txt (only .json or .cfg allowed)"),
        "code=%r err=%r" % (code, err))
    code, err, _ = parse(TOPO, cdir({"sonic": None}))
    check("per-file-checks:subdir-empty-list (a two-extension spec)", code == 2 and err == misuse_line(
        "--candidate-config: directory 'sonic/' exists but contains no *.json or *.cfg files"),
        "code=%r err=%r" % (code, err))

# The ninth text, "expected directory", is unreachable here as in the frr/
# block: the root walk refuses a non-directory entry first, with the
# invalid-structure message. Proved for both.
for sub in ("sonic", "frr"):
    dd = cdir({sub: "not a directory"})
    code, err, _ = parse(TOPO, dd)
    check("per-file-checks:non-directory-%s (root walk refuses first)" % sub,
          code == 2 and err.startswith("ERROR: Candidate config directory structure invalid: %s\n" % dd),
          "code=%r err=%r" % (code, err))


# ---------------------------------------------------------------- validate's refusals (B2 to B5, B17)
def refusal(node: str, case: str):
    dd = fx(case)
    code, err, _ = parse(TOPO, dd)
    return code, err, str(dd / "sonic" / ("%s.json" % node))


def has_parts(err: str, summary: str, node: str, where: str, required: str) -> bool:
    lines = err.splitlines()
    return (len(lines) == 5 and lines[0] == "ERROR: " + summary and lines[1] == "node: " + node
            and lines[2].startswith("reason: ") and where in lines[2] and lines[3].startswith("detail: ")
            and len(lines[3]) > len("detail: ") and lines[4] == "required: " + required)


code, err, path = refusal("s1", "br1-not-json")
check("not-json (B2)", code == 2 and has_parts(err, "SONiC candidate is not valid JSON", "s1", path + ": ",
                                               VALID_DOC), "code=%r err=%r" % (code, err))
code, err, path = refusal("s2", "br3-not-object")
check("not-object (B3, both modes)", code == 2 and has_parts(
    err, "SONiC candidate is not a JSON object", "s2", path + ": the top level is a JSON array", VALID_DOC),
    "code=%r err=%r" % (code, err))
code, err, _ = parse(TOPO, cdir({"sonic/s1.json": '"text"'}))
check("not-object (B3, a JSON string)", code == 2 and "the top level is a JSON string" in err,
      "code=%r err=%r" % (code, err))

for what, case in (
    ("PORT", "br5-port"),
    ("DEVICE_METADATA.localhost.hwsku", "br5-hwsku"),
    ("DEVICE_METADATA.localhost.platform", "br5-platform"),
    ("DEVICE_METADATA.localhost.mac", "br5-mac"),
):
    code, err, path = refusal("s1", case)
    check("platform-owned:%s (B4)" % what, code == 2 and has_parts(
        err, "SONiC candidate carries platform-owned data", "s1", "%s: %s" % (path, what), B4_REQUIRED),
        "code=%r err=%r" % (code, err))

for table in ("PORT", "DEVICE_METADATA"):
    code, err, path = refusal("s2", "br4-no-" + table.lower().replace("_", "-"))
    check("preconfigured-incomplete:no-%s (B5)" % table, code == 2 and has_parts(
        err, "SONiC candidate is not a complete config_db.json", "s2", "%s: no %s table" % (path, table),
        B5_REQUIRED), "code=%r err=%r" % (code, err))

for key in ("docker_routing_config_mode", "frr_mgmt_framework_config"):
    for node in ("s1", "s2"):
        code, err, path = refusal(node, "br22-%s-%s" % (key.replace("_", "-"), NODE[node]["sonic_mode"]))
        check("routing-mode-key:%s:%s (B17)" % (key, NODE[node]["sonic_mode"]), code == 2 and has_parts(
            err, "SONiC candidate sets the routing configuration mode", node,
            "%s: DEVICE_METADATA.localhost.%s" % (path, key), ROUTING_REQUIRED), "code=%r err=%r" % (code, err))
code, err, plan = parse(TOPO, fx("valid-generated"))
check("routing-mode-key:positive (DEVICE_METADATA.localhost without either key)", code is None and len(plan) == 1,
      "code=%r err=%r" % (code, err))

_READ = {"valid-generated", "valid-preconfigured", "br1-empty", "br1-not-json", "br2-extension", "br2-unknown-node",
         "br2-wrong-type", "br3-not-object", "br4-no-port", "br4-no-device-metadata", "br5-port", "br5-hwsku",
         "br5-platform", "br5-mac"} | {"br22-%s-%s" % (k, m) for k in ("docker-routing-config-mode",
                                                                     "frr-mgmt-framework-config")
                                      for m in ("generated", "preconfigured")}
check("fixtures:every-p2-candidate-directory-is-read", sorted(p.name for p in FIX.iterdir()) == sorted(_READ),
      repr(sorted(p.name for p in FIX.iterdir())))

# one source: an AST read of candidate_validate
_tree = ast.parse((SRC / "cassian_nos_sonic.py").read_text(encoding="utf-8"))
_fn = [n for n in _tree.body if isinstance(n, ast.FunctionDef) and n.name == "candidate_validate"]
_names = {n.id for n in ast.walk(_fn[0]) if isinstance(n, ast.Name)} if _fn else set()
_consts = [n.value for n in ast.walk(_fn[0]) if isinstance(n, ast.Constant) and isinstance(n.value, str)] if _fn else []
check("one-source:validate-reads-_FORBIDDEN_MODE_KEYS", bool(_fn) and "_FORBIDDEN_MODE_KEYS" in _names,
      "candidate_validate %s" % ("found" if _fn else "missing"))
check("one-source:no-key-literal-in-validate", bool(_fn) and not any(
    k in c for c in _consts for k in ("docker_routing_config_mode", "frr_mgmt_framework_config")),
    "a routing-mode key is spelled inside candidate_validate")
check("one-source:the-guard-holds-the-keys", tuple(S._FORBIDDEN_MODE_KEYS) == (
    "docker_routing_config_mode", "frr_mgmt_framework_config"), repr(S._FORBIDDEN_MODE_KEYS))

# ---------------------------------------------------------------- spec shape and pairing (REQ-45F-16)
_f = dataclasses.fields(T.CandidateSpec)
check("spec-shape:fields", [x.name for x in _f] == ["subdir", "extensions", "validate", "apply", "compose",
                                                    "guest_path"], repr([x.name for x in _f]))
check("spec-shape:defaults", all(x.default is dataclasses.MISSING for x in _f[:4])
      and _f[4].default is None and _f[5].default is None, "")
_apply_ann = str(T.CandidateSpec.__annotations__.get("apply")).replace('"', "'")
check("spec-shape:apply-parameters (rt, lab, node, node_d, topo, file)",
      _apply_ann == "Callable[['Runtime', str, str, dict, dict, 'Path'], dict]", repr(_apply_ann))
check("spec-shape:sonic", _sonic_spec is not None and _sonic_spec.subdir == "sonic"
      and tuple(_sonic_spec.extensions) == (".json",) and _sonic_spec.validate is S.candidate_validate
      and not T.is_deferred(_sonic_spec.validate) and M.nos_candidate_subdirs().get("sonic") == "sonic-vm",
      repr(_sonic_spec))
for ntype in ("frr", "nft-fw"):
    sp = M.NOS_PROVIDERS[ntype].candidate
    check("spec-shape:%s-unchanged (deferred legs, no compose, no guest_path)" % ntype,
          sp is not None and T.is_deferred(sp.validate) and T.is_deferred(sp.apply)
          and sp.compose is None and sp.guest_path is None, repr(sp))


def _compose(*_a):
    return None


for label, kw, want_fail in (
    ("compose-only", {"compose": _compose}, True),
    ("guest_path-only", {"guest_path": "/tmp/cassian-candidate.json"}, True),
    ("both", {"compose": _compose, "guest_path": "/tmp/cassian-candidate.json"}, False),
    ("neither", {}, False),
):
    _unpaired = dict({"compose": None, "guest_path": None}, **kw)
    prov = dataclasses.replace(S.SONIC_PROVIDER, candidate=dataclasses.replace(_sonic_spec, **_unpaired))
    code, err, _ = run_exit(T.validate_provider, prov)
    if want_fail:
        check("pairing:%s-rejected (BR-17)" % label, code == 2 and
              "candidate.compose and candidate.guest_path must be set together or not at all" in err,
              "code=%r err=%r" % (code, err))
    else:
        check("pairing:%s-accepted" % label, code is None and err == "", "code=%r err=%r" % (code, err))
for ntype, prov in sorted(M.NOS_PROVIDERS.items()):
    code, err, _ = run_exit(T.validate_provider, prov)
    check("pairing:registered-%s-accepted" % ntype, code is None, "code=%r err=%r" % (code, err))

# ---------------------------------------------------------------- the parser's dispatch (REQ-45F-14, BR-16)
calls = []


def rec_validate(f, nd):
    calls.append((Path(f), nd))


reg = dict(M.NOS_PROVIDERS)
reg["sonic-vm"] = dataclasses.replace(S.SONIC_PROVIDER, candidate=dataclasses.replace(_sonic_spec,
                                                                                      validate=rec_validate))
d = cdir({"sonic/s1.json": GEN, "sonic/s2.json": PRE})
with patched(C, "NOS_PROVIDERS", reg):
    code, err, plan = parse(TOPO, d)
check("wired-called (once per file, with the parse site's declaration)", code is None and [
    (str(p), nd is NODE[p.stem]) for p, nd in calls] == [(str(d / "sonic" / "s1.json"), True),
                                                        (str(d / "sonic" / "s2.json"), True)],
    "code=%r err=%r calls=%r" % (code, err, calls))

hits = []


def marked(name):
    def leg(*_a, **_k):
        hits.append(name)
    leg.cassian_deferred_leg = "candidate.validate"
    leg.cassian_owning_handover = "P-2 recorder"
    return leg


reg = dict(M.NOS_PROVIDERS)
for ntype in ("frr", "nft-fw"):
    reg[ntype] = dataclasses.replace(M.NOS_PROVIDERS[ntype], candidate=dataclasses.replace(
        M.NOS_PROVIDERS[ntype].candidate, validate=marked(ntype)))
d = cdir({"frr/r1.conf": "hostname r1\n", "nft/f1.nft": "table inet f {}\n"})
with patched(C, "NOS_PROVIDERS", reg):
    code, err, plan = parse(TOPO, d)
check("deferred-not-called (FRR and nft-fw keep the literal blocks)", T.is_deferred(marked("x")) and code is None
      and hits == [] and [r["node"] for r in plan] == ["f1", "r1"], "code=%r err=%r hits=%r" % (code, err, hits))

# ---------------------------------------------------------------- FRR / nft-fw preserved (REQ-45F-15, parser half)
d = cdir({"frr/r1.conf": "hostname r1\n", "nft/f1.ruleset": "table inet f {}\n"})
code, err, plan = parse(TOPO, d)
check("frr-nft-preserved:plan", code is None and plan == [
    {"node": "f1", "node_type": "nft-fw", "source_path": str(d / "nft" / "f1.ruleset")},
    {"node": "r1", "node_type": "frr", "source_path": str(d / "frr" / "r1.conf")}], repr(plan))
for leg, files, want in (
    ("nft-extension", {"nft/f1.txt": "x"},
     "--candidate-config: unsupported file under nft/: f1.txt (only .nft or .ruleset allowed)"),
    ("nft-wrong-type", {"nft/r1.nft": "x"},
     "--candidate-config: nft/r1.nft targets node 'r1' but node.type is not 'nft-fw'"),
    ("nft-empty-subdir", {"nft": None},
     "--candidate-config: directory 'nft/' exists but contains no *.nft or *.ruleset files"),
    ("nft-wrong-type-beside-frr", {"frr/r1.conf": "x", "nft/r1.nft": "x"},
     "--candidate-config: nft/r1.nft targets node 'r1' but node.type is not 'nft-fw'"),
):
    code, err, _ = parse(TOPO, cdir(files))
    check("frr-nft-preserved:" + leg, code == 2 and err == misuse_line(want), "code=%r err=%r" % (code, err))
d = cdir({})
code, err, _ = parse(TOPO, d)
check("frr-nft-preserved:empty-dir", code == 2 and err == (
    "ERROR: Candidate config directory is empty: %s\nExpected: at least one configuration file inside the "
    "directory.\n" % d), "code=%r err=%r" % (code, err))

# ---------------------------------------------------------------- plan order (determinism)
d = cdir({"sonic/s2.json": PRE, "sonic/s1.json": GEN, "frr/r1.conf": "x", "nft/f1.nft": "x"})
code, err, plan = parse(TOPO, d)
check("plan-order (sorted by node; built r1, f1, s1, s2)", code is None and [r["node"] for r in plan]
      == ["f1", "r1", "s1", "s2"], "code=%r err=%r plan=%r" % (code, err, plan))

# ---------------------------------------------------------------- texts: the src carrier (§6.6 A2, A3)
d = cdir({"zzz": None})
code, err, _ = parse(TOPO, d)
NEW_STRUCT = (
    "ERROR: Candidate config directory structure invalid: %s\n"
    "Meaning: this candidate-config surface is unsupported or malformed for the current command/topology.\n"
    "Expected structure:\n"
    "  <dir>/frr/<node>.conf\n"
    "  <dir>/nft/<node>.nft or <dir>/nft/<node>.ruleset\n"
    "  <dir>/sonic/<node>.json\n"
    "Support boundary:\n"
    "  - supported current surfaces: candidate files for generated FRR nodes, for nft-fw nodes, and for sonic-vm nodes in either mode\n"
    "  - unsupported current surfaces: any other vendor NOS candidate-config input\n"
    "See operator cheat sheet for exact structure.\n" % d)
check("texts:invalid-structure-message (A2, A3)", code == 2 and err == NEW_STRUCT, "code=%r err=%r" % (code, err))
_cand_src = (SRC / "cassian_candidate.py").read_text(encoding="utf-8")
for old in ("vendor NOS / sonic-vm candidate-config input", "generated FRR and nft-fw candidate files only",
            '"    <node-name>/\\n"', '"      <config-files>\\n"',
            "supported current surfaces: generated FRR, nft-fw and sonic-vm candidate files"):  # §4.5-g T-3
    check("texts:superseded-absent-from-src/cassian_candidate.py:%s" % old.strip('"\\n '), old not in _cand_src)

# ---------------------------------------------------------------- entry paths (REQ-45F-12, -13)
TOPO_FILE = REPO / "topologies" / "sonic-bgp-session-live.yaml"
RT_CALLS: list = []
SEEN: list = []


def _no_runtime(name):
    def call(*a, **k):
        RT_CALLS.append(name)
        raise RuntimeError("P-2: a runtime call (%s) was made" % name)
    return call


@contextlib.contextmanager
def recording_runtime():
    saved = {n: getattr(subprocess, n) for n in ("run", "Popen", "call", "check_call", "check_output")}
    saved_sys = os.system
    try:
        for n in saved:
            setattr(subprocess, n, _no_runtime("subprocess." + n))
        os.system = _no_runtime("os.system")
        yield
    finally:
        for n, v in saved.items():
            setattr(subprocess, n, v)
        os.system = saved_sys


def stop_after(n_calls, code):
    def validate(f, nd):
        SEEN.append({"node_d": dict(nd), "rt_before": len(RT_CALLS)})
        if len(SEEN) >= n_calls:
            raise SystemExit(code)
    return validate


def with_validate(fn):
    r = dict(M.NOS_PROVIDERS)
    r["sonic-vm"] = dataclasses.replace(S.SONIC_PROVIDER, candidate=dataclasses.replace(_sonic_spec, validate=fn))
    return r


def resolved(nd):
    return nd.get("_runtime") == "vm" and nd.get("sonic_mode") == "generated"


CAND = cdir({"sonic/s1.json": GEN})
BASE_NS = dict(capture_config=False, list_scenarios=False, name=None, kind=None, tag=None, keep_going=False,
               json=False, scenario=None, all_scenarios=False, scenario_verbose=False, precheck_controlplane=False)

# (1) gate mode: cassian test <topology.yaml> --candidate-config, first parse at L4088
SEEN.clear(); RT_CALLS.clear()
ns = argparse.Namespace(lab=str(TOPO_FILE), candidate_config=str(CAND), two_run=False, **BASE_NS)
with patched(C, "NOS_PROVIDERS", with_validate(stop_after(1, 97))), recording_runtime():
    code, err, _ = run_exit(E.cmd_test, ns)
check("first-parse-per-entry-path:gate-mode", code == 97 and len(SEEN) == 1 and SEEN[0]["rt_before"] == 0
      and RT_CALLS == [], "code=%r seen=%r rt=%r err=%r" % (code, SEEN, RT_CALLS, err[-400:]))
check("resolved-at-every-reachable-site:gate-mode (L4088)", bool(SEEN) and resolved(SEEN[0]["node_d"]),
      repr(SEEN[:1]))

# (2) cassian test <lab>: the lab's resolved topology, parse at L4535
_raw = yaml.safe_load(TOPO_FILE.read_text(encoding="utf-8"))
LAB_RESOLVED = TMP / "lab-topology.resolved.yaml"
LAB_RESOLVED.write_text(yaml.safe_dump(M.resolve_topology(_raw, topo_path=TOPO_FILE)), encoding="utf-8")
SEEN.clear(); RT_CALLS.clear()
ns = argparse.Namespace(lab="p2-lab-mode-entry", candidate_config=str(CAND), two_run=False, **BASE_NS)
with patched(C, "NOS_PROVIDERS", with_validate(stop_after(1, 97))), \
        patched(E, "topo_path_for_lab", lambda lab: LAB_RESOLVED), recording_runtime():
    code, err, _ = run_exit(E.cmd_test, ns)
check("first-parse-per-entry-path:cassian-test-lab", code == 97 and len(SEEN) == 1 and SEEN[0]["rt_before"] == 0
      and RT_CALLS == [], "code=%r seen=%r rt=%r err=%r" % (code, SEEN, RT_CALLS, err[-400:]))
check("resolved-at-every-reachable-site:cassian-test-lab (L4535)", bool(SEEN) and resolved(SEEN[0]["node_d"]),
      repr(SEEN[:1]))

# (3) two-run: the pre-validation parse (L318) gets the resolved topology, before any run
LABS = TMP / "labs"
LABS.mkdir()
UPS: list = []


def fake_up(args):
    topo_path = Path(args.topology)
    raw = yaml.safe_load(topo_path.read_text(encoding="utf-8"))
    rt = M.resolve_topology(raw, topo_path=topo_path)
    for n in rt.get("nodes") or []:
        n["_p2_lab"] = rt["name"]  # marks the declaration as the lab's own resolved topology
    out = LABS / ("clab-" + rt["name"]) / "topology.resolved.yaml"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(yaml.safe_dump(rt), encoding="utf-8")
    UPS.append(rt["name"])


def fake_test(args):
    out = LABS / ("clab-" + args.lab) / "results.json"
    out.write_text(json.dumps({"result": "pass"}), encoding="utf-8")


def _noop(_args):
    return None


SEEN.clear(); RT_CALLS.clear(); UPS.clear()
ns = argparse.Namespace(lab=None, two_run=True, two_run_topology=str(TOPO_FILE), candidate_config=str(CAND),
                        **BASE_NS)
with patched(C, "NOS_PROVIDERS", with_validate(stop_after(1, 97))), patched(TR, "LABS_DIR", LABS), \
        patched(cassian, "cmd_up", fake_up), patched(cassian, "cmd_test", fake_test), \
        patched(cassian, "cmd_collect", _noop), patched(cassian, "cmd_down", _noop), recording_runtime():
    code, err, _ = run_exit(E.cmd_test, ns)
check("first-parse-per-entry-path:two-run", code == 97 and len(SEEN) == 1 and SEEN[0]["rt_before"] == 0
      and RT_CALLS == [] and UPS == [], "code=%r seen=%r rt=%r ups=%r err=%r" % (code, SEEN, RT_CALLS, UPS,
                                                                                 err[-400:]))
check("two-run-resolves-first (L318 receives the resolved topology)", bool(SEEN) and resolved(SEEN[0]["node_d"])
      and "_p2_lab" not in SEEN[0]["node_d"], repr(SEEN[:1]))

# (4) two-run: the change run's parse (L358) gets that lab's resolved topology
SEEN.clear(); RT_CALLS.clear(); UPS.clear()
with patched(C, "NOS_PROVIDERS", with_validate(stop_after(2, 98))), patched(TR, "LABS_DIR", LABS), \
        patched(cassian, "cmd_up", fake_up), patched(cassian, "cmd_test", fake_test), \
        patched(cassian, "cmd_collect", _noop), patched(cassian, "cmd_down", _noop), recording_runtime():
    code, err, _ = run_exit(E.cmd_test, ns)
_lab_change = "sonic-bgp-session-live-change"
check("resolved-at-every-reachable-site:two-run-change-run (L358)", code == 98 and len(SEEN) == 2
      and resolved(SEEN[1]["node_d"]) and SEEN[1]["node_d"].get("_p2_lab") == _lab_change
      and UPS == ["sonic-bgp-session-live-baseline", _lab_change],
      "code=%r seen=%r ups=%r err=%r" % (code, SEEN, UPS, err[-400:]))

# ---------------------------------------------------------------- send-failed (Phase 2 pre-main repairs PO-9; REQ-PMR-16)
GUEST_PATH = _sonic_spec.guest_path
SEND_TOPO = {"name": "p2-send", "links": [],
             "nodes": [{"name": n, "type": "sonic-vm", "runtime": "vm", "image": "local/sonic-vm:202405",
                        "router_id": "192.0.2.%d" % i} for i, n in enumerate(("s1", "s2", "s3"), 1)]
             + [{"name": "z1", "type": "frr", "router_id": "192.0.2.9"}]}


class Container:
    """A node's container for the shipped VmRuntime: it takes the bytes, and answers sha256sum as `ends` says for s1."""

    def __init__(self, ends):
        self.ends, self.sent = ends, {}

    def node_id(self, lab, node):
        return "clab-%s-%s" % (lab, node)

    def exists_id(self, _node_id):
        return True

    def container_id(self, _lab, node):
        return "id-" + node

    def is_running(self, *_a):
        return True

    def exec_stdin(self, _lab, node, _cmd, data, timeout_s=None):
        self.sent[node] = data
        return subprocess.CompletedProcess([], self.ends if node == "s1" and isinstance(self.ends, int) else 0, b"", b"")

    def exec(self, _lab, node, _cmd, **_k):
        said = "%s  %s\n" % (hashlib.sha256(self.sent.get(node, b"")).hexdigest(), GUEST_PATH)
        said = self.ends if node == "s1" and isinstance(self.ends, str) else said
        return subprocess.CompletedProcess([], 0, said, "")


def bare_stop(*_a, **_k):
    raise SystemExit(7)


def run_send(ends, files=("sonic/s1.json",)):
    """`cassian test <lab>` with a candidate for each of `files`; (exit code, stderr, results, {node: record}).

    s1's send ends as `ends`. The provider's `apply` takes s1, stops at s2 with a bare exit code, and refuses s3."""
    def apply(_rt, _lab, node, *_a, **_k):
        if node == "s2":
            bare_stop()
        if node == "s3":
            S._fail("the provider's own summary", node, "a reason", "a detail", "a valid form")
        return {"node": node, "node_type": "sonic-vm", "method": "stand-in", "result": {"applied_ok": True, "exit_code": 0},
                "stdout": "", "stderr": "", "post_checks": []}
    work = Path(tempfile.mkdtemp(prefix="send-", dir=TMP))
    topo_file = work / "topology.resolved.yaml"
    topo_file.write_text(yaml.safe_dump(M.resolve_topology(json.loads(json.dumps(SEND_TOPO)), topo_path=topo_file)), encoding="utf-8")
    cand = cdir({f: GEN if f.startswith("sonic/") else "! a candidate\n" for f in files})
    reg = dict(M.NOS_PROVIDERS)
    reg["sonic-vm"] = dataclasses.replace(S.SONIC_PROVIDER, candidate=dataclasses.replace(_sonic_spec, compose=lambda *_a, **_k: None,
                                                                                         apply=apply))
    rt, saved = VM.VmRuntime(Container(ends)), {m: m.LABS_DIR for m in (CM, A, RCT, E)}
    E._bind_workspace_labs_dir(work)
    (work / "labs").mkdir()
    (work / "labs" / "p2-send.lab-mark.json").write_text(json.dumps(  # the lab's mark, as `up` leaves it
        {"schema": 1, "deployment": {n["name"]: "id-" + n["name"] for n in SEND_TOPO["nodes"]}, "fault": None}), encoding="utf-8")
    try:
        with patched(E, "topo_path_for_lab", lambda _lab: topo_file), patched(E, "get_runtime", lambda *_a, **_k: rt), \
                patched(E, "verify_lab_ready", lambda *_a, **_k: None), patched(E, "NOS_PROVIDERS", reg), \
                patched(E, "_candidate_apply_frr_generated_only", bare_stop), contextlib.redirect_stdout(io.StringIO()):
            code, err, _ = run_exit(E.cmd_test, argparse.Namespace(lab="p2-send", candidate_config=str(cand), two_run=False,
                                                                   **BASE_NS))
    finally:
        for m, v in saved.items():
            m.LABS_DIR = v
    found = sorted(work.glob("labs/**/results.json"))
    return (code, err, json.loads(found[-1].read_text(encoding="utf-8")) if found else {},
            {p.name.split(".")[0]: json.loads(p.read_text(encoding="utf-8")) for p in work.glob("labs/**/artifacts/apply/*.apply.json")})


SEND_FAILS = "runtime.write_bytes_to_node: guest file transfer failed: node 's1', destination %s: " % GUEST_PATH
_sent12 = hashlib.sha256(GEN.encode("utf-8")).hexdigest()[:12]
for _label, _ends, _why in (("the transport fails", 255, "transport exited 255."),
                            ("the guest's digest cannot be read", "sha256sum: no such file\n", "the guest's sha256sum could not be read."),
                            ("the guest's digest is another", "%s  %s\n" % ("0" * 64, GUEST_PATH),
                             "digest mismatch (sent %s, guest 000000000000)." % _sent12)):
    code, err, res, recs = run_send(_ends)
    _rec, _shown = recs.get("s1") or {}, [ln[len("ERROR: "):] for ln in err.splitlines() if ln.startswith("ERROR: " + SEND_FAILS)]
    check("send-failed:%s: the apply record and the run's reason are the words the operator was shown" % _label,
          _shown == [SEND_FAILS + _why] and _rec.get("stderr") == _shown[0]
          and (res.get("candidate_apply") or {}).get("failed") == [{"node": "s1", "reason": _shown[0]}],
          repr((_shown, _rec.get("stderr"), (res.get("candidate_apply") or {}).get("failed"), err[-300:])))
    check("send-failed:%s: the run ends at exit 1 and says so, and the rest of the record is as shipped" % _label,
          code == 1 and (res.get("overall") or {}).get("exit_code") == 1 and res.get("result") == "fail"
          and _rec.get("method") == "exception" and _rec.get("result") == {"applied_ok": False, "exit_code": 1}
          and (_rec.get("stdout"), _rec.get("post_checks")) == ("", []), repr((code, res.get("overall"), _rec)))
code, err, res, recs = run_send(0)
check("send-failed:control: a send that arrives is applied, with no reason", (recs.get("s1") or {}).get("method") == "stand-in"
      and [c.get("name") for c in (recs.get("s1") or {}).get("post_checks") or []] == ["guest_path", "sent_sha256", "sent_bytes"]
      and (res.get("candidate_apply") or {}).get("verdict") == "pass" and (res.get("candidate_apply") or {}).get("failed") == [],
      repr((code, recs, res.get("candidate_apply"), err[-300:])))
code, err, res, recs = run_send(255, files=("sonic/s1.json", "sonic/s2.json", "sonic/s3.json", "frr/z1.conf"))
_why = {f["node"]: f["reason"] for f in (res.get("candidate_apply") or {}).get("failed") or []}
check("send-failed:control: in one run, after a failed send, a stop that said nothing is not given its words, on a provider "
      "and on FRR, and a provider's own refusal keeps its lines",
      code == 1 and (res.get("candidate_apply") or {}).get("plan") == ["s1", "s2", "s3", "z1"]
      and _why == {"s1": SEND_FAILS + "transport exited 255.", "s2": "7", "z1": "7",
                   "s3": "ERROR: the provider's own summary"}
      and {n: r.get("method") for n, r in recs.items()} == {"s1": "exception", "s2": "exception", "z1": "exception",
                                                            "s3": "sonic_config_reload"}
      and (recs.get("s3") or {}).get("stderr") == "ERROR: the provider's own summary\nnode: s3\nreason: a reason\n"
                                                  "detail: a detail\nrequired: a valid form\n", repr((code, _why, recs)))

# ---------------------------------------------------------------- texts: the docs carriers (WI-7)
# REQ-45F-49, -51, -52 (handover 6.6 A2, A3, A4, A6, A7, B15); FR-5. The rulings that change what is true:
# 45F-S1-R1 (no per-boot limit), 45F-S1-R5 and -R8 (no claim about a port without a link), 45F-S5-R1 (A7's
# words), 45F-S5-R3 (A6's negative example dropped). A1 (the help line) is cli_surface_preservation_proof's.
import re  # noqa: E402

DOCS = {
    "cheatsheet": REPO / "docs" / "cheatsheet.md",
    "cli-reference": REPO / "docs" / "cli-reference-v1.md",
    "vm-runtime-capabilities": REPO / "docs" / "vm-runtime-capabilities.md",
    "state-profiles": REPO / "contrib" / "state-profiles" / "README.md",
}
DOC = {k: (p.read_text(encoding="utf-8") if p.is_file() else "") for k, p in DOCS.items()}
for _k, _p in DOCS.items():
    check("texts:docs-carrier-read:%s" % _k, bool(DOC[_k]), str(_p))

DOC_ABSENT = (
    ("A4", "cheatsheet", "guest `copy_*` is UNSUPPORTED (deferred to §4.5-f)"),
    ("A4", "cli-reference", "Guest-file `copy_*` is unsupported (deferred to §4.5-f)"),
    ("A4", "vm-runtime-capabilities", "is UNSUPPORTED on vm-runtime nodes** and is deferred to §4.5-f"),
    ("A2", "cheatsheet", "guest-file `copy_*`, and candidate-config input against `sonic-vm` / NOS VM nodes"),
    ("A2", "cheatsheet", "generated FRR and nft-fw candidate files only"),
    ("A2", "cheatsheet", "vendor NOS / sonic-vm candidate-config input"),
    ("A3", "cheatsheet", "  <node-name>/\n    <config-files>\n"),
    ("A6", "cheatsheet", "is **not currently a supported candidate-config surface**"),
    ("A6", "cheatsheet", "vendor-nos-cand-neg-unsupported"),
    ("-294", "cheatsheet", "- full replacement\n- no merge\n"),
    ("T-3", "cheatsheet", "supported current surfaces: generated FRR, nft-fw and sonic-vm candidate files"),  # §4.5-g
    ("T-2", "cheatsheet", "- atomic apply\n"),  # §4.5-g
    ("T-2", "cli-reference", "(atomic; a failed apply fails the run)"),  # §4.5-g
)
for _tag, _k, _old in DOC_ABSENT:
    check("texts:%s superseded sentence absent from %s: %s" % (_tag, _k, _old.strip().split("\n")[0][:72]),
          _old not in DOC[_k])
for _k in DOCS:
    check("texts:A4 no deferral home in %s" % _k, "deferred to §4.5-f" not in DOC[_k])

_PROFILES = (
    ("sonic-routing-basic", '`vtysh -c "show ip route json"`, `vtysh -c "show ipv6 route json"`'),
    ("sonic-bgp-basic", '`vtysh -c "show bgp summary json"`, `vtysh -c "show bgp ipv4 unicast json"`'),
    ("sonic-interfaces-basic", "`show interfaces status`, `show ip interfaces`"),
)
DOC_PRESENT = [
    ("A4", "cheatsheet", "guest `copy_to_node` works"),
    ("A4", "cheatsheet", "guest `copy_from_node` is not supported"),
    ("A4", "cli-reference", "Guest `copy_to_node` works"),
    ("A4", "cli-reference", "guest `copy_from_node` is not supported"),
    ("A4", "vm-runtime-capabilities", "**`copy_to_node` to the guest NOS works on vm-runtime nodes**"),
    ("A4", "vm-runtime-capabilities", "**`copy_from_node` from the guest NOS is not supported**"),
    ("A2", "cheatsheet", "- supported current surfaces: candidate files for generated FRR nodes, for nft-fw nodes, "
                         "and for sonic-vm nodes in either mode\n"),  # §4.5-g T-3 (REQ-45G-28)
    ("A2", "cheatsheet", "- unsupported current surfaces: any other vendor NOS candidate-config input\n"),
    ("A2", "cheatsheet", "guest `copy_from_node`, and candidate-config input against any other vendor NOS VM node type"),
    ("A3", "cheatsheet", "  sonic/<node>.json\n```"),
    ("6.7.1", "cli-reference",
     "Directory contract: `frr/<node>.conf`, `nft/<node>.nft|.ruleset` and/or `sonic/<node>.json`"),
    ("-294", "cheatsheet", "- FRR and nft-fw candidates: full replacement, no merge\n"),
    ("B15", "cheatsheet", "A `sonic-vm` candidate is `sonic/<node>.json`"),
    ("B15", "cheatsheet", "onto the guest's `/etc/sonic/config_db.json`"),
    ("B15", "cheatsheet", "replaces the running configuration in full (`config reload`)"),
    ("B15", "cheatsheet", "`DEVICE_METADATA.localhost.bgp_asn` (stock `65100`)"),
    ("B15", "cheatsheet", "`hostname` (stock `sonic`)"),
    ("B15", "cheatsheet", "the base's 32 stock BGP neighbours stay"),
    ("B15", "cheatsheet", "Its readiness waits for the routing daemons to answer, not for its prefixes."),
    ("B15", "cheatsheet", "keeps every EVPN session peer the topology declares"),
    ("B15", "cheatsheet", "must equal the ASN the topology declares"),
    ("B15", "cheatsheet", "does not re-apply a candidate"),
    ("-51", "cheatsheet", "- The verdict is still `fail`.\n"),
    ("-51", "cheatsheet", "- The precheck's failure names every declared peer not `Established`.\n"),
    ("-51", "cheatsheet", "the declared tests are recorded `blocked`"),
    ("-51", "cheatsheet", "as `topologies/sonic-bgp-session-live.yaml` does"),
    ("-52", "cheatsheet", "- `config_db.json` in a node's configuration directory, `labs/clab-<lab>/nodes/<node>/`, is a"
                          " generated output: nothing in the product reads it, and an operator does not author it.\n"),
    ("-52", "cheatsheet", "- `frr_evpn_fragment.json` in a node's configuration directory (on an EVPN leaf) is a generated"
                          " output: nothing in the product reads it, and an operator does not author it.\n"),
    ("-52", "cheatsheet", "- `<node>.composed.json` in the apply directory, `labs/clab-<lab>/artifacts/apply/`, is a"
                          " generated output: nothing in the product reads it, and an operator does not author it.\n"),
]
for _k in ("cheatsheet", "cli-reference", "state-profiles"):
    DOC_PRESENT.append(("A7", _k, "evidence only; never compared across runs"))
    DOC_PRESENT.append(("A7", _k, "`--state-capture` with a mode other than `none`, and `--state-profile`"))
for _name, _cmds in _PROFILES:
    DOC_PRESENT.append(("A7", "cheatsheet", "- `%s`: %s\n" % (_name, _cmds)))
    DOC_PRESENT.append(("A7", "cli-reference", "* `%s` — %s" % (_name, _cmds)))
    DOC_PRESENT.append(("A7", "state-profiles", "## %s\n\nCaptures " % _name))
for _tag, _k, _new in DOC_PRESENT:
    check("texts:%s new sentence present in %s: %s" % (_tag, _k, _new.strip().split("\n")[0][:72]),
          _new in DOC[_k])

_BARE = re.compile(r"never compared(?! across runs)", re.I)
_PER_BOOT = re.compile(r"\bone (?:candidate )?apply per (?:guest )?boot\b|\bper[- ]boot\b", re.I)
_NO_LINK = re.compile(r"\bno link\b", re.I)
for _k in DOCS:
    check("texts:A7 no bare 'never compared' in %s (45F-S5-R1)" % _k, not _BARE.search(DOC[_k]))
    check("texts:withdrawn per-boot limit absent from %s (45F-S1-R1)" % _k, not _PER_BOOT.search(DOC[_k]))
    check("texts:withdrawn port-without-a-link claim absent from %s (45F-S1-R5, -R8)" % _k,
          not _NO_LINK.search(DOC[_k]))

# ---------------------------------------------------------------- texts: §4.5-g WI-7 (PO-17)
# REQ-45G-8: no candidate description carries "atomic" (T-2); -9: both mode keys in the CLI reference's mode-key
# table (G-LD-12, ruled); -25: the cheatsheet states the failed lists' rule, with no cap (T-9); -28: T-3's cheatsheet
# line is re-pinned in DOC_PRESENT and its old line is in DOC_ABSENT; -31: the cheatsheet carries a `frr_mode` entry.
# T-1 and T-14 in the cheatsheet are PO-6's (tests/nos_deny_by_default_proof.py, leg (v)).
# STATED COVERAGE LIMIT (PBE-P2-8): text legs. Each checks a named sentence or table row, and none sees a paraphrase
# or a second sentence that says otherwise. The cheatsheet's "atomic" search reads the whole file; the CLI
# reference's is the old clause's absence and the new sentence's presence.
G7_PRESENT = (
    ("T-2", "cheatsheet", "- every planned node is attempted, and one failed apply fails the run\n"),
    ("T-2", "cli-reference", "Every planned node is attempted, and one failed apply fails the run."),
    ("T-9", "cheatsheet", "The `failed_tests:` and `failed_scenarios:` lists name every failed test and every failed "
                          "scenario: neither list is capped, and neither ends in an over-cap line."),
    ("-91", "cheatsheet", "Routing config on `frr` nodes \u2014 two modes, `frr_mode`:\n"),
    ("-91", "cheatsheet", "- `generated` (default): Cassian Gate generates a minimal FRR configuration\n"),
    ("-91", "cheatsheet", "- `preconfigured`: the container image owns `/etc/frr/*`, and Cassian Gate does not bind or "
                          "overwrite it\n"),
    ("G-LD-12", "cli-reference", "| `frr_mode` | `frr` | `generated`, `preconfigured` | `generated` |"),
    ("G-LD-12", "cli-reference", "| `sonic_mode` | `sonic-vm` | `generated`, `preconfigured` | `generated` |"),
)
for _tag, _k, _new in G7_PRESENT:
    check("texts:§4.5-g %s present in %s: %s" % (_tag, _k, _new.strip().split("\n")[0][:72]), _new in DOC[_k])
check("texts:§4.5-g T-2 no 'atomic' in the cheatsheet (REQ-45G-8)", not re.search(r"\batomic\b", DOC["cheatsheet"]))

# ---------------------------------------------------------------- docstrings (§4.5-g WI-4: REQ-45G-29, DR-6)
# The candidate parse's contract and cmd_test's sentence on scenario runs say what the code does. Each old
# sentence is absent, red if one returns; each new one is present. The parse's contract is checked against the
# registry it reads: every subdir and extension the providers' CandidateSpecs admit is named with its node type,
# and the wired-validate rule names exactly the providers whose validate is wired.
# STATED COVERAGE LIMIT (RS-21; PBE-P2-8): a text leg. It reads the two docstrings, whitespace-normalised, and
# checks named sentences; it does not show that a docstring describes every behaviour of its function. What the
# parse does is the legs above.
def _docstring(path, fn):
    for _n in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(_n, ast.FunctionDef) and _n.name == fn:
            return " ".join((ast.get_docstring(_n) or "").split())
    return ""


_PARSE_DOC = _docstring(SRC / "cassian_candidate.py", "_candidate_parse_dir_or_die")
_TEST_DOC = _docstring(SRC / "cassian_engine.py", "cmd_test")
check("docstrings:precondition: both docstrings are read", bool(_PARSE_DOC) and bool(_TEST_DOC))
_WIRED_RULE = ("- a provider whose candidate validate is wired (sonic-vm) has each file checked by that validate, "
               "with the node's declaration, before the file enters the plan")
_wired = []
for _sub, _nt in sorted(M.nos_candidate_subdirs().items()):
    _cspec = M.NOS_PROVIDERS[_nt].candidate
    _exts = tuple(_cspec.extensions)
    for _ext in _exts:
        check("docstrings:parse contract names <dir>/%s/<node>%s" % (_sub, _ext),
              "<dir>/%s/<node>%s" % (_sub, _ext) in _PARSE_DOC)
    _rule = '%s/*%s -> node.type == "%s"' % (
        _sub, _exts[0] if len(_exts) == 1 else ".(%s)" % "|".join(_e[1:] for _e in _exts), _nt)
    check("docstrings:parse type rule present: %s" % _rule, _rule in _PARSE_DOC)
    if not T.is_deferred(_cspec.validate):
        _wired.append(_nt)
check("docstrings:the wired-validate rule names exactly the registry's wired providers (%s)" % ", ".join(_wired),
      _wired == ["sonic-vm"] and _WIRED_RULE in _PARSE_DOC, repr(_wired))
check("docstrings:cmd_test says a scenario run replaces the declared steady-state tests",
      "When a scenario is requested, cmd_test executes the requested scenario(s) in place of the declared "
      "steady-state tests: a declared test runs only when a scenario step names it (`run: <test_name>`), and the "
      "global control-plane precheck runs only with --precheck-controlplane." in _TEST_DOC)
for _where, _doc_text, _old in (
        ("parse", _PARSE_DOC, "<dir>/nft/<node>.ruleset Rules:"),
        ("parse", _PARSE_DOC, 'nft/*.(nft|ruleset) -> node.type == "nft-fw" - duplicates'),
        ("cmd_test", _TEST_DOC, "cmd_test executes declared steady-state tests first, then executes the requested "
                                "scenario(s)."),
        ("cmd_test", _TEST_DOC, "Scenario steps call existing atomic tests via `run: <test_name>`.")):
    check("docstrings:old sentence absent from %s: %s" % (_where, _old[:60]), _old not in _doc_text)

shutil.rmtree(TMP, ignore_errors=True)
print("P-2 (packet 1 and WI-7 legs): %d passed, %d failed" % (PASSES, len(FAILS)))
if FAILS:
    print("FAILED: " + ", ".join(FAILS))
    sys.exit(1)
print("OK")
