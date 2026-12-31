#!/usr/bin/env python3
"""tests/sonic_leaf_import_proof.py — §4.5-c WI-1 import-floor proof.

Extends the `nos_leaf_import_proof` pattern to the SONiC provider (handover §7
P7: "the new provider module import-reached from the registry"). A sibling
rather than an edit: `nos_leaf_import_proof.py` pins `PROVIDER =
"cassian_nos_frr.py"` and is FRR-scoped; §14.4 admits new `tests/sonic_*`.

Asserts, for `src/cassian_nos_sonic.py`:
  * the one provider import predicate both leaf-import proofs enforce
    (§4.5-f REQ-45F-54; ruling H1; LD-5): `provider_import_checks()`, imported
    from `tests/nos_leaf_import_proof.py`, not copied -- project imports within
    {cassian_nos_types, cassian_common}; the cassian_common symbols within the
    ruled-admissible set held there, and not empty; neither cassian_engine nor
    cassian_model. Its legs keep this file's labels: P-SIMP-1 for the engine and
    model legs (P-IMP-5), P-SIMP-2 for the import floor (P-IMP-3, P-IMP-4). The
    predicate's own NON-VACUITY legs (P-IMP-7) run here too.
  * registry-reachable: cassian_model imports it and dispatches on node_type
  * the contract is complete (validate_provider) and the legs the ratified
    design assigns to SONiC are WIRED, not placeholders (NG-9)

Known limit (LD-5, ruled 2026-12-06): the stdlib is not capped. Until §4.5-f
P-SIMP-2 held a closed stdlib list, a drift witness narrower than the ratified
contract (nos-expansion-structure-design-RATIFIED.md:112); ruling H1 drops it.
Neither leaf-import proof now stops a provider importing a stdlib module such as
`subprocess`; a provider's reach is held by review and by the `Runtime`
contract, not by these proofs.

Coverage limit (PBE-P2-8): this proof covers `cassian_nos_sonic.py` only. It is
not a generic sweep over NOS_PROVIDERS; a third provider needs its own sibling
or a generalized proof. Recorded so a later reader does not assume coverage
this file does not give.
"""
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
_SRC = os.path.join(_ROOT, "src")
sys.path.insert(0, _SRC)
sys.path.insert(0, _HERE)

import nos_leaf_import_proof as _P  # noqa: E402  the one predicate (REQ-45F-54)

PROVIDER = "cassian_nos_sonic.py"

# This file's labels for the shared predicate's legs (cited by
# src/cassian_nos_sonic.py and tests/sonic_nos_ready_proof.py as P-SIMP-2).
_LABEL = {"P-IMP-3": "P-SIMP-2", "P-IMP-4": "P-SIMP-2", "P-IMP-5": "P-SIMP-1"}

_checks = []


def check(name, ok, detail=""):
    _checks.append((name, bool(ok), detail))


_ppath = os.path.join(_SRC, PROVIDER)
check("provider module exists at src/ top level (note 4 §1)", os.path.isfile(_ppath))

for _ok, _msg in _P.provider_import_checks(_ppath):
    check("%s (%s)" % (_LABEL[_msg[:7]], _msg), _ok)

for _ok, _msg in _P.provider_predicate_self_test():
    check("P-SIMP NON-VACUITY (%s)" % _msg, _ok)

# --- registry reachability --------------------------------------------------
import cassian_model as M  # noqa: E402
import cassian_nos_sonic as S  # noqa: E402
from cassian_nos_types import is_deferred, validate_provider  # noqa: E402

check("P-SIMP-3 provider is registered in NOS_PROVIDERS",
      M.NOS_PROVIDERS.get("sonic-vm") is S.SONIC_PROVIDER)
check("P-SIMP-3 registry key equals provider.node_type",
      S.SONIC_PROVIDER.node_type == "sonic-vm")
check("P-SIMP-3 default_image is registry-derived",
      M.nos_default_image("sonic-vm") == S.SONIC_DEFAULT_IMAGE,
      S.SONIC_DEFAULT_IMAGE)

_complete = True
try:
    validate_provider(S.SONIC_PROVIDER)
except Exception as _e:  # noqa: BLE001
    _complete = False
    _detail = str(_e)[:120]
check("P-SIMP-4 contract completeness (validate_provider)", _complete)

# --- NG-9: design-assigned legs are WIRED, not placeholders -----------------
for _leg in ("gen_node_config", "provision"):
    check("NG-9 %s is wired (design :240 assigns it to SONiC)" % _leg,
          not is_deferred(getattr(S.SONIC_PROVIDER, _leg)))

# --- NG-9: FRR's placeholders are untouched --------------------------------
import cassian_nos_frr as F  # noqa: E402
for _leg in ("gen_node_config", "provision", "convergence_wait"):
    check("NG-9 FRR's %s placeholder is untouched" % _leg,
          is_deferred(getattr(F.FRR_PROVIDER, _leg)),
          "FRR deferral is provider-scoped, not contract-scoped (HALT-1)")

# --- Report -----------------------------------------------------------------
_failed = [c for c in _checks if not c[1]]
for _name, _ok, _detail in _checks:
    print("%-4s %s%s" % ("PASS" if _ok else "FAIL", _name,
                         ("  [%s]" % _detail) if _detail else ""))
print("=" * 60)
print("RESULT: %s -- %d checks (WI-1 SONiC provider import floor)"
      % ("PASS" if not _failed else "FAIL", len(_checks)))
sys.exit(1 if _failed else 0)
