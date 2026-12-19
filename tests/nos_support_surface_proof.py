#!/usr/bin/env python3
"""Script 2 -- the NOS support surface (phase2 §4.5-g, handover v9-rev3 §15.1: PO-8; PO-9 and PO-20 as their legs land).

DOCTRINE SURFACE THIS SCRIPT OWNS (handover §6.7.2): Doctrine §1.18's documentation surface for a NOS's support
statement. What docs/vm-runtime-capabilities.md and the CLI reference's section 7 say a `sonic-vm` node runs and
refuses is held to the provider's declarations, as `cassian checks --json` prints them (REQ-45G-37; Doctrine §1.11).
Extension model: table-driven by provider and page (PAGE_LISTS, the CLI markers).

Lab-free. It reads the two documents as committed, runs `cassian checks --json`, and runs validate, resolve and the
SONiC provider's config generation in process. It writes nothing.

LEGS (from §4.5-g WI-10)
  P8-CELLS   Precondition: `cassian checks --json` exits 0 and gives every check a `sonic-vm` cell that is
             `implemented` or `not implemented`, both states occurring.
  P8-PAGE    REQ-45G-13, -14, -37: the page's lists "Test kinds it runs", "Invariant types it runs" and "Refused"
             name exactly the checks whose `sonic-vm` cell is implemented (test kinds and invariant types each in
             their own list), resp. not implemented.
  P8-CLI     REQ-45G-6: section 7's paragraph names, before "It refuses ", exactly the implemented checks, and from
             there to "(DC v2.1 §10)" exactly the checks not implemented.
  P8-REFUSE  REQ-45G-16 (PO-8: "a documented refusal is admitted by validate"): for each check the page lists as
             refused, validate refuses a minimal test whose vantage is the `sonic-vm` node and names that node; the
             same test with that node's type set to `frr` is admitted wherever the catalogue's `frr` cell is
             implemented (the controlled difference).
  P8-S11     REQ-45G-16, S-11: the resolved topology of topologies/sonic-preconfigured-boot.yaml holds its
             preconfigured node's `config_db.json` as an absolute path, the file beside the fixture; the page
             states S-11.
  P8-S13     REQ-45G-16, S-13: a `sonic-vm` node that declares `networks` and `bgp.route_maps` passes validate, and
             the configuration the SONiC provider generates for it equals the one generated without them; the page
             states S-13.
  P9-TITLE   REQ-45G-12: the page's title is T-13's, without "(Non-Authoritative)", and the page carries T-13's
             boundary paragraph.
  N-*        Each comparator shown red once, on an in-memory copy (practice 3).

PLACED ELSEWHERE, by the handover and the rulings: PO-8's leg for the `tcp` roles (REQ-45G-15) and PO-20 land with
WI-12 (45G-S4-R1: S-3 with WI-12); PO-9's heading leg (REQ-45G-18) at the closure (45G-S4-R1); PO-9's legs for the
declaration, README and the section 7 heading (REQ-45G-11, -32, -36) with WI-11 (handover §14.0 L1039). The audit's
mechanical half (REQ-45G-35) lands with the audit record, last.

COVERAGE LIMITS (PBE-P2-8, as PBE-P2-14 reads it)
  - The list legs read backticked names inside the page's three labelled list items, and whole-word names inside
    section 7's one paragraph that starts "Supported surfaces on a vm-runtime node:". A check named elsewhere on
    either page, in other words, or split across lines is not read; a paraphrase is not seen.
  - The universe is the catalogue's check ids. A name that is not a check id (a parameter, a key) is not compared.
  - P8-REFUSE builds one minimal test per check, as P10 of tests/checks_catalogue_coherence_proof.py does, on
    topologies/sonic-bgp-session-live.yaml; it proves the refusal for that instance only. That validate and the
    catalogue agree for every check is P10's.
  - P8-S11 reads the resolve. That provisioning reads the file at the resolved path (src/cassian_nos_sonic.py,
    _provision_preconfigured) and that a replay re-runs from the resolved topology (src/cassian_engine.py,
    cmd_replay) are read from the code, not run here.
  - P8-S13 renders a node that is not an EVPN participant, in generated mode. The participant's render is not run
    here.
  - The sentence legs pin S-11's and S-13's text; a sentence restated elsewhere is not read.

Exit 0 when every leg passes; 1 otherwise.
"""
from __future__ import annotations

import contextlib
import copy
import io
import json
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
sys.path.insert(0, str(SRC))

import yaml  # noqa: E402

import cassian_common as cc  # noqa: E402
import cassian_engine as E  # noqa: E402
import cassian_model as M  # noqa: E402
import cassian_nos_sonic as S  # noqa: E402

PAGE = REPO / "docs" / "vm-runtime-capabilities.md"
CLI_REF = REPO / "docs" / "cli-reference-v1.md"
NTYPE = "sonic-vm"
BASE_FX = REPO / "topologies" / "sonic-bgp-session-live.yaml"  # s1 (sonic-vm) -- r1 (frr), directly linked
VANTAGE, OTHER = "s1", "r1"
PRE_FX = REPO / "topologies" / "sonic-preconfigured-boot.yaml"
PRE_FILE = "sonic-preconfigured-boot-config-db.json"
FACTS = {"port_order": ("Ethernet0", "Ethernet4", "Ethernet8")}

PAGE_SECTION = "## What a `sonic-vm` node runs, and what it refuses"
PAGE_LISTS = (  # (label, class, kind): kind "invariant", "test" (any kind but invariant), or None (any)
    ("Test kinds it runs:", "run", "test"),
    ("Invariant types it runs:", "run", "invariant"),
    ("Refused:", "refused", None),
)
CLI_LEAD = "Supported surfaces on a vm-runtime node:"
CLI_REFUSED, CLI_REFUSED_END = "It refuses ", "(DC v2.1 §10)"

T13_TITLE = "# VM Runtime Capabilities"
T13_PARA = ("This page is documentation. It is not an authoritative input in the sense of Design Contract v2.1 §1: "
            "the product does not read it, and it decides no verdict.")
S11_TEXT = ("On a node with `sonic_mode: preconfigured`, the resolved topology holds the absolute path of the "
            "`config_db.json` file that `sonic_config_db` names, and provisioning reads the file at that path. "
            "A replay of the run reads it there again.")
S13_TEXT = ("- **Accepted, and not rendered:** a `sonic-vm` node's `networks` and `bgp.route_maps` keys pass "
            "validation, and Cassian Gate renders neither: the configuration it generates for the node is the "
            "same with or without them.")

# One valid value per type token for the minimal instances, as P10 of tests/checks_catalogue_coherence_proof.py.
VALUES = {
    "as_path_regex": "^65001$", "boolean": True, "cidr": "10.10.10.0/24", "community": "65000:1",
    "community_list": ["65000:1", "65000:2"], "exec_assertion": {"contains": "x"}, "integer": 1,
    "ip": "198.51.100.28", "ipv4": "198.51.100.28", "mac": "00:11:22:33:44:55", "node": OTHER,
    "number": 1.5, "string": "x", "string_list": ["t1"],
}
BY_NAME = {("node", "node"): VANTAGE, ("node", "src"): VANTAGE, ("integer", "port"): 179, ("integer", "vni"): 10100,
           ("integer", "expected"): 100, ("integer", "timeout_s"): 5, ("string", "command"): 'vtysh -c "show version"',
           ("string", "interface"): "eth1"}

FAILS: list = []
PASSES = 0


def check(name, cond, detail=""):
    global PASSES
    if cond:
        PASSES += 1
        print("PASS  " + name)
    else:
        FAILS.append(name)
        print("FAIL  " + name + (("  -- " + str(detail)[:400]) if detail != "" else ""))


# ---------------------------------------------------------------------------------------------------------------
# The provider's declarations, as `cassian checks --json` prints them
# ---------------------------------------------------------------------------------------------------------------

def catalogue():
    r = subprocess.run([sys.executable, "-B", str(SRC / "cassian.py"), "checks", "--json"], cwd=str(REPO),
                       capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        return r.returncode, None
    try:
        return 0, json.loads(r.stdout)
    except ValueError:
        return 0, None


def cells_of(cat, ntype):
    return {c["id"]: (c["kind"], (c.get("status", {}).get(ntype) or {}).get("state")) for c in cat["checks"]}


def wanted(cells, cls, kind):
    return {i for i, (k, s) in cells.items()
            if (s == "implemented") == (cls == "run")
            and (kind is None or (k == "invariant") == (kind == "invariant"))}


# ---------------------------------------------------------------------------------------------------------------
# The two documents
# ---------------------------------------------------------------------------------------------------------------

def section(text, heading_re):
    m = re.search(r"^%s\n(.*?)(?=^## |\Z)" % heading_re, text, flags=re.M | re.S)
    return m.group(1) if m else None


def page_lists(page, universe):
    sec = section(page, re.escape(PAGE_SECTION)) or ""
    out = {}
    for label, _cls, _kind in PAGE_LISTS:
        b = re.search(r"^- \*\*%s\*\*(.*)$" % re.escape(label), sec, flags=re.M)
        out[label] = None if b is None else {t for t in re.findall(r"`([^`]+)`", b.group(1)) if t in universe}
    return out


def page_problems(lists, cells):
    bad = []
    for label, cls, kind in PAGE_LISTS:
        got = lists.get(label)
        if got is None:
            bad.append("no list '%s'" % label)
            continue
        want = wanted(cells, cls, kind)
        if got != want:
            bad.append("%s missing %s, extra %s" % (label, sorted(want - got), sorted(got - want)))
    return bad


def words(text, universe):
    return {u for u in universe if re.search(r"(?<![\w-])%s(?![\w-])" % re.escape(u), text)}


def cli_lists(cli, universe):
    sec = section(cli, r"## 7\) [^\n]*") or ""
    para = next((ln for ln in sec.splitlines() if ln.startswith(CLI_LEAD)), "")
    i = para.find(CLI_REFUSED)
    j = para.find(CLI_REFUSED_END, i) if i >= 0 else -1
    if not para or i < 0 or j < 0:
        return None
    return words(para[:i], universe), words(para[i:j], universe)


def cli_problems(lists, cells):
    if lists is None:
        return ["section 7's paragraph, or its markers, not found"]
    bad = []
    for got, cls in zip(lists, ("run", "refused")):
        want = wanted(cells, cls, None)
        if got != want:
            bad.append("%s missing %s, extra %s" % (cls, sorted(want - got), sorted(got - want)))
    return bad


# ---------------------------------------------------------------------------------------------------------------
# validate, resolve and render, in process
# ---------------------------------------------------------------------------------------------------------------

def load(p):
    return yaml.safe_load(Path(p).read_text(encoding="utf-8"))


def base_topology():
    t = load(BASE_FX)
    t["tests"] = []
    t.pop("scenarios", None)
    return t


def validate(topo):
    prev = cc._QUIET_DIE
    cc._QUIET_DIE = True  # as cmd_validate --json: die() raises SystemExit(<message>)
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            E.ensure_valid_topology(topo)
            resolved = E.resolve_topology(topo, topo_path=None)
            E.validate_scenarios(resolved)
            E.build_coverage_model(resolved, topo_path=None)
        return True, "", resolved
    except SystemExit as e:
        return False, str(e).strip(), None
    finally:
        cc._QUIET_DIE = prev


def value(p):
    tok = p["types"][0]
    if (tok, p["name"]) in BY_NAME:
        return copy.deepcopy(BY_NAME[(tok, p["name"])])
    if tok == "enum":
        return "pass" if "pass" in p["values"] else p["values"][0]
    return copy.deepcopy(VALUES[tok])


def minimal_test(entry):
    spec = entry["parameters"]
    t = {"name": "t_%s" % entry["id"], "kind": entry["kind"]}
    if entry["kind"] == "invariant":
        t["type"] = entry["id"]
    by = {p["name"]: p for p in spec["params"]}
    for p in spec["params"]:
        if p["required"]:
            t[p["name"]] = value(p)
    for c in spec["constraints"]:
        if c["operator"] == "exactly_one_of":
            first = by[c["params"][0]]
            t[first["name"]] = OTHER if "node" in first["types"] else value(first)
    return t


def as_frr(topo, name):
    t = copy.deepcopy(topo)
    for n in t["nodes"]:
        if n.get("name") == name:
            n["type"] = "frr"
            n.pop("runtime", None)
            n.pop("image", None)
    return t


def refusal_problems(refused_ids, cat):
    byid = {c["id"]: c for c in cat["checks"]}
    bad, controls = [], 0
    for i in sorted(refused_ids):
        if i not in byid:
            bad.append("%s: not a catalogue check" % i)
            continue
        topo = base_topology()
        topo["tests"] = [minimal_test(byid[i])]
        ok, msg, _r = validate(topo)
        if ok:
            bad.append("%s: validate admits it with %s as the vantage" % (i, VANTAGE))
        elif "'%s'" % VANTAGE not in msg and " %s " % VANTAGE not in msg:
            bad.append("%s: refused, but the message does not name %s: %s" % (i, VANTAGE, msg[:120]))
        if (byid[i]["status"].get("frr") or {}).get("state") == "implemented":
            controls += 1
            ok2, msg2, _r2 = validate(as_frr(topo, VANTAGE))
            if not ok2:
                bad.append("%s: with %s as an frr node validate still refuses: %s" % (i, VANTAGE, msg2[:120]))
    return bad, controls


def s1_with_keys(topo):
    t = copy.deepcopy(topo)
    s1 = next(n for n in t["nodes"] if n.get("name") == VANTAGE)
    s1["networks"] = ["192.0.2.72/32"]
    s1.setdefault("bgp", {})["route_maps"] = [{"name": "RM-S13", "entries": [{"seq": 10, "action": "permit"}]}]
    return t


def render(topo):
    resolved = M.resolve_topology(copy.deepcopy(topo), topo_path=None)
    node = next(n for n in resolved["nodes"] if n.get("name") == VANTAGE)
    return S.gen_node_config(node, resolved, FACTS)


def preconfigured_paths():
    res = M.resolve_topology(load(PRE_FX), topo_path=PRE_FX)
    return [(n.get("name"), n.get("sonic_config_db")) for n in res["nodes"] if n.get("sonic_mode") == "preconfigured"]


def path_problems(paths):
    want = (PRE_FX.parent / PRE_FILE).resolve()
    if not paths:
        return ["no preconfigured node resolved"]
    bad = []
    for name, v in paths:
        p = Path(str(v or ""))
        if not p.is_absolute() or p != want or not p.is_file():
            bad.append("%s: resolved sonic_config_db %r, want the existing file %s" % (name, v, want))
    return bad


def title_problems(page):
    lines = page.splitlines()
    bad = []
    if not lines or lines[0] != T13_TITLE or "Non-Authoritative" in lines[0]:
        bad.append("title %r" % (lines[0] if lines else None))
    if page.count(T13_PARA) != 1:
        bad.append("T-13's boundary paragraph occurs %d times" % page.count(T13_PARA))
    return bad


# ---------------------------------------------------------------------------------------------------------------

def main():
    page = PAGE.read_text(encoding="utf-8")
    cli = CLI_REF.read_text(encoding="utf-8")

    rc, cat = catalogue()
    cells = cells_of(cat, NTYPE) if cat else {}
    states = {s for _k, s in cells.values()}
    check("P8-CELLS `cassian checks --json` exits 0 and every check has a sonic-vm cell, both states occurring",
          rc == 0 and cells and states == {"implemented", "not implemented"},
          "rc %s, %d checks, states %s" % (rc, len(cells), sorted(map(str, states))))
    if not cells or states != {"implemented", "not implemented"}:
        return  # the precondition failed and is recorded; no leg below can be read against it
    universe = set(cells)

    lists = page_lists(page, universe)
    bad = page_problems(lists, cells)
    check("P8-PAGE the page's three lists equal the sonic-vm cells (REQ-45G-13, -14, -37)", not bad, "; ".join(bad))

    cl = cli_lists(cli, universe)
    bad = cli_problems(cl, cells)
    check("P8-CLI section 7's paragraph names the implemented and the refused checks (REQ-45G-6)", not bad,
          "; ".join(bad))

    refused = lists.get("Refused:") or set()
    bad, controls = refusal_problems(refused, cat)
    check("P8-REFUSE each check the page lists as refused is refused by validate on the sonic-vm vantage, and "
          "admitted with that node as frr (%d refused, %d controls)" % (len(refused), controls),
          refused and controls and not bad, "; ".join(bad))

    bad = path_problems(preconfigured_paths())
    check("P8-S11 the resolved topology holds the preconfigured node's config_db.json as an absolute path",
          not bad, "; ".join(bad))
    check("P8-S11 the page states S-11", page.count(S11_TEXT) == 1, "occurs %d times" % page.count(S11_TEXT))

    base = base_topology()
    ok, msg, _r = validate(s1_with_keys(base))
    check("P8-S13 a sonic-vm node declaring networks and bgp.route_maps passes validate", ok, msg[:200])
    with_keys, without = render(s1_with_keys(base)), render(base)
    check("P8-S13 the configuration generated for it equals the one without them", with_keys == without,
          "with %s / without %s" % (json.dumps(with_keys, sort_keys=True)[:160],
                                    json.dumps(without, sort_keys=True)[:160]))
    check("P8-S13 the page states S-13", page.count(S13_TEXT) == 1, "occurs %d times" % page.count(S13_TEXT))

    bad = title_problems(page)
    check("P9-TITLE the title is T-13's and the boundary paragraph is present (REQ-45G-12)", not bad, "; ".join(bad))

    # Non-vacuity: each comparator, on an in-memory copy, reports a planted difference.
    inv = sorted(wanted(cells, "run", "invariant"))
    if inv:
        m = re.search(r"^- \*\*Invariant types it runs:\*\*.*$", page, flags=re.M)
        line = m.group(0) if m else ""
        planted = page.replace(line, line.replace("`%s`" % inv[0], "`%s-x`" % inv[0], 1), 1) if line else page
        check("N P8-PAGE an invariant dropped from the page's list is reported",
              planted != page and bool(page_problems(page_lists(planted, universe), cells)))
    flipped = dict(cells)
    k0 = sorted(i for i, (_k, s) in cells.items() if s != "implemented")[0]
    flipped[k0] = (cells[k0][0], "implemented")
    check("N P8-PAGE a refused check whose cell reads implemented is reported",
          bool(page_problems(lists, flipped)))
    check("N P8-CLI a refused check whose cell reads implemented is reported", bool(cli_problems(cl, flipped)))
    if cl is not None:
        check("N P8-CLI a check dropped from the paragraph is reported",
              bool(cli_problems((cl[0] - {inv[0]} if inv else cl[0], cl[1]), cells)))
    impl_inv = inv[0] if inv else None
    if impl_inv:
        nb, _c = refusal_problems({impl_inv}, cat)
        check("N P8-REFUSE an implemented check listed as refused is reported (validate admits it)", bool(nb))
    check("N P8-S11 a relative resolved path is reported", bool(path_problems([("s1", PRE_FILE)])))
    check("N P8-S13 a table added to the configuration generated with the keys is reported",
          dict(with_keys or {}, NETWORKS={"192.0.2.72/32": {}}) != without)
    check("N P9-TITLE the old title is reported",
          bool(title_problems(page.replace(T13_TITLE, T13_TITLE + " (Non-Authoritative)", 1))))


if __name__ == "__main__":
    main()
    print("%d passed, %d failed" % (PASSES, len(FAILS)))
    sys.exit(1 if FAILS else 0)
