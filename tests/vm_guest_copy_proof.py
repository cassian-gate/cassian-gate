#!/usr/bin/env python3
"""tests/vm_guest_copy_proof.py -- P-1, bytes to a vm-runtime guest (REQ-45F-1 to -5, -7).

Lab-free. `subprocess.run` is replaced by a recording stand-in for the duration of
each leg, so every argv the runtime would run is read, none is run, and the guest's
answers are stated by the leg. Legs, by REQ-45F-n (handover §15.2 rows 1 to 5 and 7):

  1  transport: the transfer is `docker exec -i <wrapper> sshpass ... ssh ...
     'cat > <dst>'` with the bytes on stdin, then the guest's `sha256sum <dst>`;
     no other process runs and no host file is written. dispatch: Runtime,
     VmRuntime and NodeDispatchingRuntime each define the verb; a vm node is
     routed to the guest, a container node meets B16's refusal (exit 2).
  2  digest-ok returns the sha256; digest-mismatch, transport-rc and
     digest-unreadable exit 2 with B6's text; stdout-only: a digest printed on
     stderr is never accepted.
  3  payload-not-in-argv; dst-is-constant: an AST read of every
     `write_bytes_to_node` call in src/ (forwarders excepted, by rule below).
  4  copy-to-vm: `copy_to_node` delivers the file's bytes through the verb.
  5  copy-from-refusal: exit 2; the text has neither "4.5-f" nor "guest file
     transfer is not built".
  7  signatures: every `exec` / `substrate_exec` signature and
     `cassian_common.run`'s equal their form at 4dc2129; `exec_stdin` passes
     `input=`; ContainerRuntime.substrate_exec is ContainerRuntime.exec.

COVERAGE LIMIT (PBE-P2-8): the guest is a stand-in. That the bytes reach a real
SONiC guest is proved by the shipped live provisioning steps, which send both
supply lines through this verb (REQ-45F-6). The dst rule reads src/ only: a test
or contrib caller is not a product call site.
"""
import ast
import builtins
import contextlib
import hashlib
import inspect
import io
import os
import subprocess
import sys
import tempfile

_HERE = os.path.dirname(os.path.abspath(__file__))
_SRC = os.path.join(os.path.dirname(_HERE), "src")
sys.path.insert(0, _SRC)

import cassian_common as CM  # noqa: E402
import cassian_runtime_container as RC  # noqa: E402
import cassian_runtime_vm as RV  # noqa: E402

_checks = []


def check(name, ok, detail=""):
    _checks.append((name, bool(ok), detail))


DST = "/tmp/cassian-p1.json"
DATA = b'{"P1-MARKER": "\xc3\xa9 bytes on stdin"}\n'
WANT = hashlib.sha256(DATA).hexdigest()


class _Guest:
    """Stand-in for subprocess.run. `write_rc`: the transfer's exit code.
    `sum_out` / `sum_err` / `sum_rc`: the read-back's stdout, stderr and exit code;
    None for `sum_out` answers the digest of the bytes the transfer received."""

    def __init__(self, write_rc=0, sum_out=None, sum_err="", sum_rc=0):
        self.calls, self.received = [], None
        self.write_rc, self.sum_out, self.sum_err, self.sum_rc = write_rc, sum_out, sum_err, sum_rc

    def __call__(self, argv, **kw):
        self.calls.append((list(argv), dict(kw)))
        remote = argv[-1] if argv else ""
        if "input" in kw:
            self.received = kw["input"]
            return subprocess.CompletedProcess(argv, self.write_rc, stdout=b"",
                                               stderr=b"Warning: Permanently added ...\n")
        if remote.endswith("sha256sum " + DST):
            out = self.sum_out
            if out is None:
                got = hashlib.sha256(self.received or b"").hexdigest()
                out = got + "  " + DST + "\n"
            return subprocess.CompletedProcess(argv, self.sum_rc, stdout=out, stderr=self.sum_err)
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")


@contextlib.contextmanager
def _patched(guest):
    """subprocess.run -> guest; builtins.open watched for writes; stderr captured."""
    real_run, real_open, writes, err = subprocess.run, builtins.open, [], io.StringIO()

    def watch_open(file, mode="r", *a, **kw):
        if any(c in str(mode) for c in "wax+"):
            writes.append(str(file))
        return real_open(file, mode, *a, **kw)

    subprocess.run, builtins.open = guest, watch_open
    old_quiet = CM.QUIET_RUN
    CM.QUIET_RUN = True
    try:
        with contextlib.redirect_stderr(err):
            yield writes, err
    finally:
        subprocess.run, builtins.open = real_run, real_open
        CM.QUIET_RUN = old_quiet


def _run(fn):
    """Call fn(); return (result, exit code or None)."""
    try:
        return fn(), None
    except SystemExit as e:
        return None, e.code


def _transfer(guest, node="s1"):
    with _patched(guest) as (writes, err):
        got, code = _run(lambda: RV.VmRuntime().write_bytes_to_node("lab", node, DATA, DST))
    return got, code, writes, err.getvalue()


# --- REQ-45F-1: transport -----------------------------------------------------
g = _Guest()
got, code, writes, err = _transfer(g)
wrapper = "clab-lab-s1"
expect_write = ["docker", "exec", "-i", wrapper] + RV._vm_ssh_argv(
    wrapper, "LC_ALL=C sh -c 'cat > " + DST + "'")
check("REQ-45F-1 transport: the transfer argv is docker exec -i <wrapper> sshpass ... ssh ... 'cat > <dst>'",
      g.calls and g.calls[0][0] == expect_write, "argv %s" % (g.calls[0][0] if g.calls else None,))
check("REQ-45F-1 transport: the bytes travel on the transfer's stdin, as bytes",
      g.calls and g.calls[0][1].get("input") == DATA and not g.calls[0][1].get("text"))
check("REQ-45F-1 transport: then the guest's sha256sum of <dst>, and no other process",
      len(g.calls) == 2 and g.calls[1][0][-1] == "LC_ALL=C sha256sum " + DST
      and g.calls[1][0][:3] == ["docker", "exec", wrapper],
      "%d calls; last %s" % (len(g.calls), g.calls[-1][0][-1:] if g.calls else None))
check("REQ-45F-1 no host file is written and no wrapper temporary is named",
      writes == [] and not any(p for c in g.calls for p in c[0]
                               if p.startswith("/tmp/") and p != DST and DST not in p),
      "host writes %s" % writes)
check("REQ-45F-2 digest-ok returns the verified sha256", code is None and got == WANT, "got %r" % (got,))

# --- REQ-45F-1: dispatch --------------------------------------------------------
for cls in (RC.Runtime, RV.VmRuntime, RV.NodeDispatchingRuntime):
    check("REQ-45F-1 dispatch: %s defines write_bytes_to_node" % cls.__name__,
          "write_bytes_to_node" in vars(cls))
nd = _Guest()
with _patched(nd) as (_w, nd_err):
    _ndr = RV.NodeDispatchingRuntime({"s1": "vm", "r1": "container"})
    nd_got, nd_code = _run(lambda: _ndr.write_bytes_to_node("lab", "s1", DATA, DST))
    c_got, c_code = _run(lambda: _ndr.write_bytes_to_node("lab", "r1", DATA, DST))
nd_text = nd_err.getvalue()
check("REQ-45F-1 dispatch: a vm node reaches the guest through the wrapper",
      nd_code is None and nd_got == WANT and nd.calls and nd.calls[0][0][:4] == expect_write[:4])
check("REQ-45F-1 B16: a container node is refused, exit 2, naming the verb, the node and its runtime",
      c_code == 2 and "write_bytes_to_node" in nd_text and "'r1'" in nd_text and "'container'" in nd_text
      and "Valid: use copy_to_node for a container node" in nd_text, nd_text[-300:])
check("REQ-45F-1 B16: the refusal runs nothing", len(nd.calls) == 2, "%d calls" % len(nd.calls))

# --- REQ-45F-2: failures ----------------------------------------------------------
_HEAD = "guest file transfer failed"


def _failure(name, guest, phrase):
    _got, code_, _w, text = _transfer(guest)
    check(name, code_ == 2 and _HEAD in text and "'s1'" in text and DST in text and phrase in text,
          "exit %r; %s" % (code_, text.strip()[-200:]))


_failure("REQ-45F-2 transport-rc: a non-zero transport exit fails, exit 2, B6",
         _Guest(write_rc=255), "transport exited 255")
_failure("REQ-45F-2 digest-mismatch fails, exit 2, B6, naming both digests' first 12",
         _Guest(sum_out="0" * 64 + "  " + DST + "\n"),
         "digest mismatch (sent %s, guest %s)" % (WANT[:12], "0" * 12))
_failure("REQ-45F-2 digest-unreadable: nothing printed fails, exit 2, B6",
         _Guest(sum_out=""), "the guest's sha256sum could not be read")
_failure("REQ-45F-2 digest-unreadable: a malformed digest fails, exit 2, B6",
         _Guest(sum_out="not-a-digest  " + DST + "\n"), "the guest's sha256sum could not be read")
_failure("REQ-45F-2 digest-unreadable: a non-zero sha256sum exit fails, exit 2, B6",
         _Guest(sum_out=WANT + "  " + DST + "\n", sum_rc=1), "the guest's sha256sum could not be read")
_failure("REQ-45F-2 stdout-only: the right digest on stderr alone is never accepted",
         _Guest(sum_out="", sum_err=WANT + "  " + DST + "\n"), "the guest's sha256sum could not be read")
_t = _Guest(write_rc=255)
_transfer(_t)
check("REQ-45F-2 a failed transfer is not followed by a read-back", len(_t.calls) == 1, "%d calls" % len(_t.calls))

# --- REQ-45F-3: payload-not-in-argv -----------------------------------------------
_marker = DATA.decode("utf-8")
check("REQ-45F-3 payload-not-in-argv: no argument of any call carries the bytes",
      not any("P1-MARKER" in p for c in g.calls for p in c[0]) and _marker not in " ".join(g.calls[0][0]))


# --- REQ-45F-3: dst-is-constant (AST over src/) -----------------------------------
# A product call passes its dst as a string literal or as a module-level name bound
# to one in the same module. The one exception is a forwarder: a runtime verb in
# cassian_runtime_*.py whose call passes its own `dst` parameter on unchanged.
_FORWARDERS = {"write_bytes_to_node", "copy_to_node"}


def _module_constants(tree):
    out = set()
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) \
                and isinstance(node.value.value, str):
            out.update(t.id for t in node.targets if isinstance(t, ast.Name))
    return out


def _dst_arg(call):
    for kw in call.keywords:
        if kw.arg == "dst":
            return kw.value
    return call.args[3] if len(call.args) >= 4 else None


def dst_calls(path):
    """[(line, verdict, why)] for every write_bytes_to_node call in one source file."""
    src = open(path, encoding="utf-8").read()
    tree = ast.parse(src)
    consts = _module_constants(tree)
    runtime_module = os.path.basename(path).startswith("cassian_runtime_")
    out = []

    def visit(node, fn):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                visit(child, child)
                continue
            if isinstance(child, ast.Call) and getattr(child.func, "attr", None) == "write_bytes_to_node":
                dst = _dst_arg(child)
                if isinstance(dst, ast.Constant) and isinstance(dst.value, str):
                    out.append((child.lineno, "constant", "literal %r" % dst.value))
                elif isinstance(dst, ast.Name) and dst.id in consts:
                    out.append((child.lineno, "constant", "module constant %s" % dst.id))
                elif (os.path.basename(path) == "cassian_engine.py" and isinstance(dst, ast.Attribute)
                      and dst.attr == "guest_path"):
                    # §4.5-f WI-2: core's send of a candidate to its CandidateSpec's guest_path; the
                    # leg below proves every wired guest_path is a provider module constant.
                    out.append((child.lineno, "spec", "a CandidateSpec's guest_path"))
                elif (runtime_module and fn is not None and fn.name in _FORWARDERS
                      and isinstance(dst, ast.Name) and dst.id == "dst"
                      and "dst" in [a.arg for a in fn.args.args]):
                    out.append((child.lineno, "forwarder", "%s passes its dst on" % fn.name))
                else:
                    out.append((child.lineno, "derived", ast.dump(dst) if dst is not None else "no dst"))
            visit(child, fn)

    visit(tree, None)
    return out


_found = []
for _name in sorted(os.listdir(_SRC)):
    if _name.endswith(".py"):
        _found += [(_name,) + c for c in dst_calls(os.path.join(_SRC, _name))]
_product = [c for c in _found if c[2] != "forwarder"]
check("REQ-45F-3 dst-is-constant: every product call in src/ passes a product constant",
      _product and all(c[2] in ("constant", "spec") for c in _product),
      "; ".join("%s:%d %s (%s)" % c for c in _found))
_spec_calls = [c for c in _found if c[2] == "spec"]
check("REQ-45F-3 dst-is-constant: core sends to a CandidateSpec's guest_path at one site, in the engine",
      len(_spec_calls) == 1 and _spec_calls[0][0] == "cassian_engine.py", repr(_spec_calls))
import cassian_model as _M  # noqa: E402
_wired, _bad = [], []
for _t, _p in sorted(_M.NOS_PROVIDERS.items()):
    _c = _p.candidate
    if _c is None or _c.guest_path is None:
        continue
    _mod_tree = ast.parse(open(sys.modules[_c.apply.__module__].__file__, encoding="utf-8").read())
    _vals = {n.value.value for n in _mod_tree.body if isinstance(n, ast.Assign)
             and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str)}
    (_wired if _c.guest_path in _vals else _bad).append(_t)
check("REQ-45F-3 dst-is-constant: every wired CandidateSpec's guest_path is a module-level string constant of "
      "its provider", _wired and not _bad, "wired %r, not constant %r" % (_wired, _bad))
check("REQ-45F-3 dst-is-constant reads the two provisioning supply lines",
      sum(1 for c in _product if c[0] == "cassian_nos_sonic.py") >= 2, "%d" % len(_product))
_syn = ("X = '/tmp/x'\n"
        "def provision(rt, lab, node, d):\n"
        "    rt.write_bytes_to_node(lab, node, b'', X)\n"
        "    rt.write_bytes_to_node(lab, node, b'', d['path'])\n"
        "    rt.write_bytes_to_node(lab, node, b'', dst='/tmp/' + node)\n")
with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as _tf:
    _tf.write(_syn)
try:
    _v = [c[1] for c in dst_calls(_tf.name)]
finally:
    os.unlink(_tf.name)
check("REQ-45F-3 NON-VACUITY: a dst built from input is caught; a constant is not",
      _v == ["constant", "derived", "derived"], "%s" % _v)

# --- REQ-45F-4: copy-to-vm ----------------------------------------------------------
with tempfile.TemporaryDirectory() as _d:
    _src = os.path.join(_d, "payload.json")
    with open(_src, "wb") as _f:
        _f.write(DATA)
    cg = _Guest()
    with _patched(cg) as (_w, _e):
        cp, ccode = _run(lambda: RV.VmRuntime().copy_to_node("lab", "s1", _src, DST))
check("REQ-45F-4 copy-to-vm: copy_to_node delivers the file's bytes through the verb, rc 0",
      ccode is None and cg.received == DATA and getattr(cp, "returncode", None) == 0
      and cg.calls and cg.calls[0][0] == expect_write, "exit %r; received %r" % (ccode, cg.received))

# --- REQ-45F-5: copy-from-refusal ----------------------------------------------------
rg = _Guest()
with _patched(rg) as (_w, rerr):
    _r, rcode = _run(lambda: RV.VmRuntime().copy_from_node("lab", "s1", "/a", "/b"))
rtext = rerr.getvalue()
check("REQ-45F-5 copy-from-refusal: exit 2, and nothing runs", rcode == 2 and rg.calls == [], "exit %r" % (rcode,))
check("REQ-45F-5 copy-from-refusal names no owning item and no unbuilt transfer",
      rtext and "4.5-f" not in rtext and "guest file transfer is not built" not in rtext, rtext.strip())
check("REQ-45F-5 copy-from-refusal says why, and names substrate_copy_from",
      "Reading a guest file back to the host is not built: no product path needs it." in rtext
      and "substrate_copy_from" in rtext and "copying files from the guest NOS" in rtext)

# --- REQ-45F-7: signatures -------------------------------------------------------------
# Measured at d56c330, whose src is 4dc2129's for these modules (bridge package
# 20261207-083051-d6f8a0, str(inspect.signature(...)); all seven exec forms equal).
_SIG_EXEC = ("(self, lab: 'str', node: 'str', cmd: 'list[str]', *, check: 'bool' = False, "
             "capture_output: 'bool' = True, interactive: 'bool' = False, timeout_s: 'float | None' = None) "
             "-> 'subprocess.CompletedProcess'")
_SIG_RUN = ("(cmd: 'list[str]', check: 'bool' = True, capture: 'bool' = False, capture_output: 'bool | None' = None, "
            "text: 'bool' = True, timeout_s: 'float | None' = None) -> 'subprocess.CompletedProcess'")
_sigs = [(name, str(inspect.signature(f))) for name, f in (
    ("Runtime.exec", RC.Runtime.exec), ("Runtime.substrate_exec", RC.Runtime.substrate_exec),
    ("ContainerRuntime.exec", RC.ContainerRuntime.exec),
    ("VmRuntime.exec", RV.VmRuntime.exec), ("VmRuntime.substrate_exec", RV.VmRuntime.substrate_exec),
    ("NodeDispatchingRuntime.exec", RV.NodeDispatchingRuntime.exec),
    ("NodeDispatchingRuntime.substrate_exec", RV.NodeDispatchingRuntime.substrate_exec))]
check("REQ-45F-7 every exec / substrate_exec signature equals its form at 4dc2129",
      all(s == _SIG_EXEC for _n, s in _sigs), "; ".join("%s%s" % x for x in _sigs if x[1] != _SIG_EXEC))
check("REQ-45F-7 cassian_common.run's signature equals its form at 4dc2129",
      str(inspect.signature(CM.run)) == _SIG_RUN, str(inspect.signature(CM.run)))
check("REQ-45F-7 ContainerRuntime.substrate_exec is ContainerRuntime.exec",
      RC.ContainerRuntime.substrate_exec is RC.ContainerRuntime.exec)
check("REQ-45F-7 exec_stdin's signature is (self, lab, node, cmd, data, timeout_s=None)",
      list(inspect.signature(RC.ContainerRuntime.exec_stdin).parameters)
      == ["self", "lab", "node", "cmd", "data", "timeout_s"]
      and inspect.signature(RC.ContainerRuntime.exec_stdin).parameters["timeout_s"].default is None)
xg = _Guest()
with _patched(xg) as (_w, _e):
    RC.ContainerRuntime().exec_stdin("lab", "r1", ["cat"], b"abc", timeout_s=7)
check("REQ-45F-7 exec_stdin: docker exec -i <container> <cmd>, input= the bytes, its timeout",
      xg.calls == [(["docker", "exec", "-i", "clab-lab-r1", "cat"],
                    {"input": b"abc", "capture_output": True, "timeout": 7, "check": False})],
      "%s" % xg.calls)

# --- Report -------------------------------------------------------------------------------
_failed = [c for c in _checks if not c[1]]
for _n, _ok, _d in _checks:
    print("%-4s %s%s" % ("PASS" if _ok else "FAIL", _n, ("  [%s]" % _d) if _d and not _ok else ""))
print("=" * 60)
print("RESULT: %s -- %d checks, %d failed (P-1 bytes to a vm guest)"
      % ("PASS" if not _failed else "FAIL", len(_checks), len(_failed)))
sys.exit(1 if _failed else 0)
