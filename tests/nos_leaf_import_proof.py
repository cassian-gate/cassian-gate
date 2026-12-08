#!/usr/bin/env python3
"""§4.5-b REQ-45b-17 — NOS provider import-graph proof (LD-45b-2), lab-free.

Asserts the ruled acyclic import order (NOS-expansion structure design §3.2:
model -> provider -> common) over **runtime** import sets -- i.e. imports that
actually execute, excluding anything guarded by `if TYPE_CHECKING:`.

Properties:
  P-IMP-1  leaf runtime imports subset of stdlib (+ justified `cassian_common`)
  P-IMP-2  `cassian_runtime_container` NOT in leaf runtime imports
           (`Runtime` is annotation-only, under TYPE_CHECKING)
  P-IMP-3  provider runtime imports subset of stdlib + leaf + `cassian_common`
  P-IMP-4  the justified-common leg is CONCRETE: the provider's admitted
           `cassian_common` symbols are exactly the ruled set
           (A-H3: `_canonical_community_token`, `_BGP_COMMUNITY_CANON`;
            A-H4: `_normalize_prefix`; plus the F-45b-C1-1 NOS-neutral regexes)
  P-IMP-5  no engine import into leaf or provider, and no provider->model import
           (model -> provider IS the sanctioned edge -- REQ-45b-1 requires the
           model-homed registry to import the provider; REQ-45b-17's "in either
           direction" phrasing is imprecise on that point, carried forward)
  P-IMP-6  NON-VACUITY: a deliberately violated graph is caught (REQ-45b-19(iii))
  P-IMP-7  NON-VACUITY of the provider predicate: synthetic providers that break
           P-IMP-3, P-IMP-4 (widened; empty) and P-IMP-5 are each caught

§4.5-f REQ-45F-54 (ruling H1; LD-5, ruled 2026-12-06): P-IMP-3 to P-IMP-5 are ONE
predicate, `provider_import_checks()`, which this proof applies to the FRR
provider and `tests/sonic_leaf_import_proof.py` imports and applies to the SONiC
provider: project imports within {`cassian_nos_types`, `cassian_common`}; the
`cassian_common` symbols within the ruled-admissible set below and not empty;
neither `cassian_engine` nor `cassian_model`. The project modules are every
top-level module in `src/`, derived when the proof runs, not a typed list: a
module added later is inside the domain the day it lands (PBE-P2-14).

Known limit (LD-5): the stdlib is not capped. Neither this proof nor
`tests/sonic_leaf_import_proof.py` stops a provider importing a stdlib module
such as `subprocess`; a provider's reach is held by review and by the `Runtime`
contract, not by these proofs.

Method: AST over source; `if TYPE_CHECKING:` bodies excluded from the runtime
set. Loud-fail, exit 1 on any failure. Importable: the checks run only when this
file is executed, so `tests/sonic_leaf_import_proof.py` can import the predicate.
"""
import ast
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")

LEAF = "cassian_nos_types.py"
PROVIDER = "cassian_nos_frr.py"
COMMON = "cassian_common"
PROVIDER_ALLOWED = {"cassian_nos_types", COMMON}

# The RULED-ADMISSIBLE `cassian_common` symbols for the provider leg
# (REQ-45b-17; A-H3/A-H4; founder ruling A on F-45b-C1-1). The proof asserts
# the provider's actual admissions are a SUBSET of this set and names them --
# any symbol beyond it is a widening that must be ruled, not absorbed.
#
# `_BGP_COMMUNITY_CANON` is ruled-admissible but is NOT in fact imported by the
# provider: it is an implementation detail of `_canonical_community_token`,
# which is itself common-homed (A-H3). Requiring the import would create a dead
# import to satisfy a literal reading of REQ-45b-17's enumeration. Subset, not
# equality, is the correct predicate; the actual set is printed below so the
# instantiation is concrete and reviewable.
RULED_ADMISSIBLE_COMMON = {
    "_canonical_community_token",   # A-H3
    "_BGP_COMMUNITY_CANON",         # A-H3 (table; admissible with its function)
    "_normalize_prefix",            # A-H4
    "_RE_IPV4_PREFIX",              # F-45b-C1-1 (NOS-neutral)
    "_RE_NEIGH_LINE",               # F-45b-C1-1 (NOS-neutral)
}

fails = []


def check(cond, msg):
    print(("PASS  " if cond else "FAIL  ") + msg)
    if not cond:
        fails.append(msg)


def project_modules():
    """Every top-level module in src/ (REQ-45F-54): derived, never a typed list."""
    return {name[:-3] for name in os.listdir(SRC)
            if name.endswith(".py") and name != "__init__.py"}


def _typechecking_spans(tree):
    """Line spans of `if TYPE_CHECKING:` blocks -- excluded from runtime imports."""
    spans = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.If):
            continue
        t = node.test
        name = getattr(t, "id", None) or getattr(t, "attr", None)
        if name == "TYPE_CHECKING":
            spans.append((node.lineno, node.end_lineno))
    return spans


def runtime_imports(path):
    """{module_name: {symbols}} for imports that execute at runtime."""
    src = open(path, encoding="utf-8").read()
    tree = ast.parse(src)
    guarded = _typechecking_spans(tree)

    def is_guarded(node):
        return any(a <= node.lineno <= b for a, b in guarded)

    out = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import) and not is_guarded(node):
            for a in node.names:
                out.setdefault(a.name.split(".")[0], set())
        elif isinstance(node, ast.ImportFrom) and not is_guarded(node):
            if node.level:            # relative import
                continue
            mod = (node.module or "").split(".")[0]
            out.setdefault(mod, set()).update(a.name for a in node.names)
    return out


def guarded_imports(path):
    src = open(path, encoding="utf-8").read()
    tree = ast.parse(src)
    guarded = _typechecking_spans(tree)
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            if any(a <= node.lineno <= b for a, b in guarded):
                mod = getattr(node, "module", None) or (node.names[0].name if node.names else "")
                out.add((mod or "").split(".")[0])
    return out


def project_deps(imports):
    modules = project_modules()
    return {m for m in imports if m in modules}


def provider_import_checks(path):
    """REQ-45F-54: the one predicate both leaf-import proofs enforce on their
    provider. Returns [(ok, message), ...]; prints nothing and exits nothing."""
    rt = runtime_imports(path)
    proj = project_deps(rt)
    admitted = rt.get(COMMON, set())
    widened = sorted(admitted - RULED_ADMISSIBLE_COMMON)
    return [
        (proj <= PROVIDER_ALLOWED,
         f"P-IMP-3 provider runtime project-imports subset of {sorted(PROVIDER_ALLOWED)} (got {sorted(proj)})"),
        (admitted <= RULED_ADMISSIBLE_COMMON,
         "P-IMP-4 justified-common leg subset of the ruled-admissible set"),
        (bool(admitted),
         "P-IMP-4 justified-common leg is concretely instantiated (non-empty; "
         f"admitted {len(admitted)}: {', '.join(sorted(admitted)) or 'none'})"),
        (not widened, f"P-IMP-4 no unruled widening of the common leg (got {widened})"),
        ("cassian_engine" not in rt, "P-IMP-5 no cassian_engine import in the provider"),
        ("cassian_model" not in rt, "P-IMP-5 no provider -> cassian_model import"),
    ]


# P-IMP-7: one synthetic provider per leg, each breaking that leg only where it can.
_SYNTHETIC_PROVIDERS = (
    ("imports cassian_engine", "P-IMP-5",
     "from cassian_common import _normalize_prefix\nimport cassian_engine\n"),
    ("imports a project module outside the floor", "P-IMP-3",
     "from cassian_common import _normalize_prefix\nimport cassian_runtime_vm\n"),
    ("takes an unruled cassian_common symbol", "P-IMP-4",
     "from cassian_common import _normalize_prefix, die\n"),
    ("takes no cassian_common symbol", "P-IMP-4",
     "import json\n"),
)


def provider_predicate_self_test():
    """P-IMP-7 NON-VACUITY: each synthetic provider fails the leg it breaks."""
    out = []
    for what, leg, source in _SYNTHETIC_PROVIDERS:
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as tf:
            tf.write(source)
            vpath = tf.name
        try:
            failed = [msg for ok, msg in provider_import_checks(vpath) if not ok]
        finally:
            os.unlink(vpath)
        out.append((any(m.startswith(leg) for m in failed),
                    f"P-IMP-7 NON-VACUITY: a synthetic provider that {what} fails {leg}"))
    return out


def main():
    print("=" * 60)
    print("REQ-45b-17 / REQ-45F-54 — NOS provider import-graph proof")
    print("=" * 60)

    leaf_rt = runtime_imports(os.path.join(SRC, LEAF))
    leaf_guarded = guarded_imports(os.path.join(SRC, LEAF))

    # ---- P-IMP-1 / P-IMP-2: the leaf ----
    leaf_proj = project_deps(leaf_rt)
    check(leaf_proj <= {COMMON},
          f"P-IMP-1 leaf runtime project-imports subset of {{{COMMON}}} (got {sorted(leaf_proj) or 'stdlib only'})")
    check("cassian_runtime_container" not in leaf_rt,
          "P-IMP-2 cassian_runtime_container NOT a leaf runtime import")
    check("cassian_runtime_container" in leaf_guarded,
          "P-IMP-2 Runtime is annotation-only (TYPE_CHECKING-guarded)")

    # ---- P-IMP-3 to P-IMP-5: the provider, through the one predicate ----
    for ok, msg in provider_import_checks(os.path.join(SRC, PROVIDER)):
        check(ok, msg)

    # ---- P-IMP-5: no engine edge into the leaf ----
    check("cassian_engine" not in leaf_rt, "P-IMP-5 no cassian_engine import in the leaf")

    # ---- P-IMP-6: NON-VACUITY (REQ-45b-19(iii)) ----
    # A deliberately violated graph must be caught. Build a synthetic leaf that
    # imports the runtime at module level and confirm the same predicate reds.
    violation = (
        "from __future__ import annotations\n"
        "from cassian_runtime_container import Runtime  # deliberate violation\n"
    )
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as tf:
        tf.write(violation)
        vpath = tf.name
    try:
        v_rt = runtime_imports(vpath)
        caught = ("cassian_runtime_container" in v_rt) and not (project_deps(v_rt) <= {COMMON})
        check(caught, "P-IMP-6 NON-VACUITY: a deliberate leaf-import violation is caught (REQ-45b-19(iii))")
    finally:
        os.unlink(vpath)

    # ---- P-IMP-7: NON-VACUITY of the provider predicate (REQ-45F-54) ----
    for ok, msg in provider_predicate_self_test():
        check(ok, msg)

    print("=" * 60)
    if fails:
        print(f"RESULT: FAIL -- {len(fails)} check(s): " + "; ".join(fails))
        return 1
    print("RESULT: PASS -- NOS import graph conforms to the ruled acyclic order.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
