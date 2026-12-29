---

# Cassian Gate v1.5 Topology Schema Guide — Invariant Tests and observed_state

**Version:** v1.5
**Status:** STABLE (Phase 1a Handover 2 onward)
**Scope:** Invariant test category, supported invariant types, and `observed_state` failure-payload contract
**Audience:** Engineers authoring Cassian Gate topologies that exercise routing, BGP, or EVPN behavior

This document is the v1.5 companion to `docs/topology-schema-v1.md`. It documents the additional surface that `docs/topology-schema-v1.md` §8 explicitly defers to v1.5+: the `kind: invariant` test category, the supported invariant types, and the structured `observed_state` payload that every failed invariant test record carries.

The v1 contract (`ping`, `tcp`, `bgp_neighbor`) is unchanged. Everything in this document is additive on top of v1.

This is a **schema guide**, not a tutorial and not a routing reference.

---

## 1) The `kind: invariant` Test Category

Cassian Gate v1.5 introduces a `kind:` discriminator on test records. The v1.x test types (`ping`, `tcp`, `bgp_neighbor`) continue to be addressed via the `type:` field; v1.5 adds a `kind: invariant` category that addresses control-plane truths beyond raw L3/L4 reachability.

```yaml
tests:
  - name: leaf1_evpn_session_to_spine1
    kind: invariant
    type: evpn_bgp_session_up
    node: leaf1
    peer: spine1
    expect: pass
```

Rules:

* a test with `kind: invariant` MUST also declare `type:` set to one of the supported invariant types listed in §2
* `kind: invariant` and the v1.x test types (`ping`, `tcp`, `bgp_neighbor`) are mutually exclusive on a given test record
* every invariant test MUST declare `expect:` (`pass` or `fail`); the engine's verdict for each test is computed from `observed` versus `expected`, exactly as for v1.x test types
* invariant tests run after the v1.x prerequisite phases (`Resolve` → `Generate` → `Deploy` → `Provision`); they execute during the `Test` phase
* the `kind:` discriminator is required because the `type:` namespace overlaps with v1.x test types only up to the ordinary disambiguation rule (`kind: invariant` selects the invariant evaluator dispatch path)

### 1.1) Verdict contract (four quadrants)

The verdict for every `kind: invariant` test is `pass` when `observed` equals `expected` and `fail` otherwise. Because `expect:` may be declared `pass` or `fail`, this yields four cases:

| `expect:` | predicate | `observed` | `verdict:` |
| --------- | --------- | ---------- | ---------- |
| `pass`    | holds     | `pass`     | `pass`     |
| `pass`    | fails     | `fail`     | `fail`     |
| `fail`    | fails     | `fail`     | `pass`     |
| `fail`    | holds     | `pass`     | `fail`     |

The two `verdict: fail` rows (`expect: pass` over a failing predicate, and `expect: fail` over a holding predicate) each carry the structured `observed_state` payload described in §3; the two `verdict: pass` rows do not.

A structural evaluation error (missing field, probe failure, unparseable output, or unsupported type) forces `verdict: fail` regardless of `expect:` — including `expect: fail` — so an error path never satisfies a negative test; only a genuinely-failing predicate satisfies `expect: fail`.

**In a scenario `wait_for` step.** For the invariant-derived condition types `bgp_session_up`, `route_present`, `evpn_bgp_session_up`, `evpn_vni_route_present` and `evpn_mac_route_present`, a read that gives no answer (the command exits non-zero, or its output is not in the reader's format, empty output included for a JSON reader) fails the step whatever `expect:` says: `wait_for <type>: collection failed on '<node>': <reason>`. For `route_advertised_to`, a JSON reply without a list of advertised routes gives no answer either, unless another address of the peer gives a list, and a read that gives no answer means "not yet": the step reads again at its interval until its timeout, and only an answer can pass it. If its last read gave no answer, it fails with the same text, whatever `expect:` says. With `expect: fail` the step can also read the node's other sessions (section 4.4); a reply without a list from one of those is no answer, unless another read has the route. An answer, an empty table included, is polled as before.

---

## 2) Supported Invariant Types

v1.5 supports the following invariant types. Each type maps to a single deterministic evaluator inside the Cassian Gate engine.

| Type | Category | Required fields (in addition to `kind`, `type`, `name`, `expect`) |
|---|---|---|
| `bgp_session_up` | BGP session | `node`, `neighbor` (IPv4 literal of the BGP neighbor; canonical alias `dst` accepted) |
| `evpn_bgp_session_up` | BGP session | `node`, `peer` (a known node name; `peer` MUST NOT be the test's own `node`) |
| `route_present` | Route | `node`, `prefix` (CIDR) |
| `route_absent` | Route | `node`, `prefix` (CIDR) |
| `route_advertised_to` | BGP policy | `node`, `peer` (a known node name), `prefix` (CIDR) |
| `route_not_advertised_to` | BGP policy | `node`, `peer` (a known node name), `prefix` (CIDR) |
| `bgp_med_equals` | BGP policy | `node`, `prefix` (CIDR), `expected` (integer) |
| `bgp_localpref_equals` | BGP policy | `node`, `prefix` (CIDR), `expected` (integer) |
| `bgp_community` | BGP policy | `node`, `prefix` (CIDR), `expected` (community specifier OR list of specifiers); `match` (`any` or `all`, list-only — required when `expected` is a list, rejected when scalar) |
| `bgp_as_path` | BGP policy | `node` (an `frr` or `sonic-vm` node), `prefix` (CIDR), `as_path` (a regular expression in the FRR-native AS-path idiom; matched against the route's space-separated, path-ordered AS-path; asplain notation) |
| `evpn_vni_route_present` | EVPN | `node`, `vni` (integer) |
| `evpn_mac_route_present` | EVPN | `node`, `mac` (canonical MAC literal), `vni` (integer) |
| `evpn_mac_route_absent` | EVPN | `node`, `mac` (canonical MAC literal), `vni` (integer) |
| `evpn_mac_route_valid` | EVPN | `node`, `mac` (canonical MAC literal), `vni` (integer) |
| `ospf_neighbor_up` | OSPF | `src`, `neighbor` (IPv4 literal of the peer's router-ID); optional `state` (one of the 8 declarable FSM literals; default `Full`) |
| `interface_state` | Linux interface | `node`, `interface` (interface name as seen inside the node namespace, e.g. `eth1`); optional `state` (one of `up`, `down`; default `up` materialised at Resolve) |

Rules:

* `peer` fields MUST reference a node declared in `nodes:`; the engine's blast-radius validator rejects unknown node references with a hard-failure. For `evpn_bgp_session_up`, `peer` MUST NOT be the test's own `node`
* `evpn_bgp_session_up` looks for the session at every address that the topology gives the peer and that a session with the node can use: its IPv4 address on each link between the two nodes, and its `router_id`. With `expect: fail` this check is a must-not: it passes only if every EVPN session that is up on the node is with another node of the topology. A must-not also reads a session at any other address that the topology gives the peer. If none of these is up, it reads each session at an address that the topology gives no node, or under an interface name; if one is up, the check fails and the record names the address. If one of these reads gives no answer, and none of them finds a session that is up, the check has no answer and fails. An address that only a `config_db.json` names counts as an address that the topology gives no node. A must-not that is right can fail because of it; one that is wrong never passes because of it. The way out is to give the node its `router_id` in the topology
* IPv4 literals (`dst` for `bgp_session_up`) bypass the node-name check and pass through verbatim
* `ospf_neighbor_up`'s `neighbor` field MUST be an IPv4 literal of the peer's OSPF router-ID (NOT a node name); the resolver's IPv4-literal validator hard-fails on non-IPv4 input. The `src` field MUST reference a node of `type: frr` declared in `nodes:` (FRR-only NOS-tag enforcement; non-FRR `src` is rejected at validation with a deterministic error)
* `interface_state`'s `interface` field MUST reference an interface present in the referenced node's resolved interface set (its link interfaces, `lo`, and any `interfaces:` declared on the node); a reference to an absent interface is rejected at validation time with a hard-failure (exit code `2`), parallel to the unknown-node reference rejection
* `prefix` fields MUST be canonical CIDR notation (e.g. `10.0.0.0/24`); non-canonical values are rejected at validation time, a missing mask among them: write `192.0.2.0/24`, or `192.0.2.0/32` for that one address, never `192.0.2.0`. An IPv6 prefix (e.g. `2001:db8::/32`) validates. Every invariant type that takes a `prefix` (`route_present`, `route_absent`, `route_advertised_to`, `route_not_advertised_to`, `bgp_med_equals`, `bgp_localpref_equals`, `bgp_community` and `bgp_as_path`) then fails it explicitly on `frr` and on `sonic-vm`, whatever `expect` says, as a collection failure naming IPv6 as unsupported (the reads are IPv4 only), never a pass
* `bgp_community`'s `expected` communities MUST each be a literal `AS:VAL` token (e.g. `65001:100`) or a well-known token (`no-export`, `no-advertise`, `local-AS`, `internet`; `internet` normalises to community `0:0` in FRR JSON form); `match` (`any` or `all`) is REQUIRED when `expected` is a list and REJECTED when `expected` is a scalar
* `bgp_as_path`'s `as_path` MUST be a valid regular expression (compiled after translating the FRR-native `_` word-boundary idiom to a delimiter alternation); it is matched with `re.search` against the canonical space-separated, path-ordered AS-path string (operator `^` / `$` anchors are honoured). The `node` MUST reference a node of `type: frr` or `type: sonic-vm` (a node of any other type, or an unknown `node`, is rejected at validation). AS numbers are read in asplain notation as FRR emits them; BGP AS-confederation handling and 4-byte AS distinctions beyond FRR's native parsing are out of scope
* `mac` fields MUST be canonical lowercase colon-separated form (e.g. `00:11:22:33:44:55`)
* `vni` MUST be a positive integer matching a VNI declared in the topology's `vlans:` map
* `route_absent` and `route_not_advertised_to` and `evpn_mac_route_absent` are the negative complements of their `_present` / `_advertised_to` peers; the verdict semantics flip accordingly (`expect: pass` means the route IS NOT present / IS NOT advertised / the MAC's type-2 route IS NOT in the node's BGP EVPN table)
* In a `fabric.evpn` lab, the EVPN kinds read state only after the control-plane precheck's route poll has accepted (every host declared under `fabric.evpn` present on every EVPN leaf on 3 consecutive polls); the precheck runs for every run without scenarios, and for a scenario run with `--precheck-controlplane`. If the poll does not accept within its bound, the run fails before any test reads state (see `--precheck-controlplane` in `docs/cli-reference-v1.md`)

---

## 2a) The `kind: exec` Test Category — User-Defined Invariants

The built-in invariant catalog (§2) is fixed: an operator can only assert truths the engine already encodes an evaluator for. The `kind: exec` category lifts that ceiling. An `exec` test is a **user-defined invariant** — the operator names a target node, supplies a single **read-only** command, and attaches a **typed assertion** over that command's output. It is authoritative: it produces a four-quadrant verdict and records to `results.json` with the same record structure as a built-in invariant. It is not advisory, and it is not freeform grep.

```yaml
tests:
  - name: bgp_peer_established
    kind: exec
    src: r1
    command: vtysh -c "show bgp summary json"
    assertion:
      field:
        path: [ipv4Unicast, peers, "10.0.0.2", state]
        op: "=="
        value: Established
    expect: pass
```

### 2a.1) Closed key set

An `exec` test declares exactly the keys below; any other key is a hard-failure at validation (exit code `2`), parallel to the unknown-key strictness elsewhere in this schema.

| Key | Meaning |
|---|---|
| `name` | unique test name |
| `kind` | literal `exec` |
| `src` | target node to run on (aliases `node` / `on` / `from`, normalised to `src` at Resolve) |
| `command` | a single read-only command (see §2a.3) |
| `assertion` | exactly one typed predicate (see §2a.4) |
| `expect` | `pass` or `fail` — same four-quadrant contract as §1.1 |

Unlike `kind: invariant`, an `exec` test has no `type:` field, and there is no operator-facing timeout key — invocation is bounded by an internal default.

### 2a.2) Target node and derived type

`src` MUST reference a node declared in `nodes:`. The engine **derives** the node's type from the topology — the operator does not declare it. In v1 the derived type MUST be one of `frr`, `nft-fw` or `sonic-vm`; a target whose derived type is anything else is rejected at validation. The derived type also selects the read-only allow-list.

### 2a.3) Read-only allow-list

Commands are constrained to a node-type-aware read-only allow-list at a single validation site (default-deny). Raw shell (e.g. `sh -lc …`) is never an accepted command form.

| Derived type | Allowed command form |
|---|---|
| `frr` | `vtysh -c "show …"` (read-only `show` commands) |
| `nft-fw` | `nft list …` (e.g. `nft list ruleset`; mutating verbs such as `add` / `delete` / `flush` / `insert` / `replace` are denied) |
| `sonic-vm` | `show …` (SONiC's own read-only `show` commands; refused: show followed by any leading part of "techsupport", from "t" to "techsupport", in any letter case, that is `t`, `te`, `tec`, `tech`, `techs`, `techsu`, `techsup`, `techsupp`, `techsuppo`, `techsuppor` and `techsupport`) or `vtysh -c "show …"` (exactly one `-c` with a `show` payload). The refusal applies to the `show` form, and a `vtysh -c` command is not refused by it. |

A command outside the allow-list for the target's derived type is rejected at validation (exit code `2`) with a deterministic error; it never reaches runtime.

### 2a.4) Typed assertions

The assertion is exactly one typed predicate over the command's captured stdout. Freeform grep is not expressible by construction.

| Operator | YAML shape | Meaning |
|---|---|---|
| `contains` | `contains: <substr>` | case-sensitive substring present in stdout |
| `not_contains` | `not_contains: <substr>` | substring absent |
| `equals` | `equals: <value>` | `stdout.strip() == value`, case-sensitive |
| `matches` | `matches: <regex>` | `re.search(pattern, stdout)`; the pattern MUST compile — an uncompilable pattern is a validation-time rejection |
| `count` | `count: {pattern: <regex>, op: == \| >= \| <=, value: <int>}` | `len(re.findall(pattern, stdout))` compared to `value` |
| `field` | `field: {path: [<seg>, …], op: == \| >= \| <=, value: <value>}` | parse stdout as JSON, walk the literal-key `path`, then compare |

The `field` `path` is an **explicit list of literal key segments** — not a dotted string — so a key that itself contains dots (e.g. a peer address `"10.0.0.2"`) is unambiguous. Traversal descends the parsed JSON one literal key per segment, in order. `==` is **typed**: string↔string, number↔number, bool↔bool; a type mismatch is a deterministic non-match, never a silent coercion. `>=` / `<=` require both operands to be numeric.

Any failure to evaluate — unparseable JSON, a missing path segment, descent into a non-dict, a value type the operator cannot compare, a command timeout, or an exec error — is a deterministic Cassian-owned `observed: fail`. It is never a crash and never a silent pass.

### 2a.5) Verdict, failure rendering, and blast-radius

* **Verdict** uses the canonical four-quadrant contract in §1.1, unchanged: `verdict: pass` iff `observed == expected`. There is no exec-specific verdict path.
* **`observed_state`** — an `exec` record whose `verdict` is `fail` carries an `observed_state` payload (`command`, `returncode`, `stdout_excerpt`) on the same terms as a failed invariant (§3); a passing `exec` record does not.
* **Blast-radius** — in an opt-in `blast_radius.enabled` topology, an `exec` test participates in the coverage graph via its `src` node. It does not crash the coverage build, and it is not silently dropped.

---

## 2b) Test Tags and Selective Execution

Any test record — of any `kind` (`ping`, `tcp`, `bgp_neighbor`, `invariant`, `exec`) — MAY carry an optional `tags:` field: a list of short string labels used to select a subset of declared tests at run time. Tags are selection metadata only; they never change a test's verdict, the gate result, or the artifact schema of an executed test.

```yaml
tests:
  - name: leaf1_evpn_session_to_spine1
    kind: invariant
    type: evpn_bgp_session_up
    src: leaf1
    neighbor: 10.0.0.1
    tags: [evpn, fabric]
```

* `tags:` MUST be a list of strings; each label MUST match `[a-z0-9_-]+` (lowercase alphanumerics, hyphen, underscore). A non-list value, a non-string element, an empty-string element, or a charset violation is rejected at validation time with a deterministic hard-failure (exit code `2`).
* `tags:` is optional and kind-agnostic; tag validation is applied uniformly across `kind: invariant` and `kind: exec` records.
* A test with no `tags:` is selectable only when no tag filter is supplied.

### 2b.1) Selecting tests with `--tag`

`cassian test <topology.yaml> --tag <label>` runs only the tests whose `tags:` include `<label>`. The flag is repeatable (`--tag a --tag b`) and the match is an **OR-union**: a test is selected if its tags intersect the requested set.

* **Explicit non-execution (silence is not pass — Doctrine §1.11).** Every declared test that is *not* selected is recorded explicitly in `results.json` with `verdict: not_executed` and a `meta.not_executed_reason` of `filtered_by_tag` (or `filtered_by_name` / `filtered_by_kind` for those filters, or `fail_fast` when a halting failure drops the remainder). A non-executed test is never silently omitted and never counted as a pass. `not_executed` is a distinct verdict value — neither `pass`, `fail`, nor `skip` — and it never changes the gate result, which is computed from executed failures only.
* **Reconciliation.** The run summary reconciles as `total == executed + not_executed (+ skipped)`, and the operator summary surfaces the non-executed tests and their reasons explicitly.
* **Zero-match is a hard failure.** If `--tag` matches no declared test, the run hard-fails rather than passing with zero executed tests — identical to the existing `--name` / `--kind` zero-match behavior.
* **Mutually exclusive with scenarios.** `--tag` (like `--name` / `--kind`) is rejected together with `--scenario` / `--all-scenarios`, because filtering would skip scenario run steps.

---

## 3) Failure Verdicts and `observed_state`

Every invariant test record that resolves to `verdict: fail` carries a structured `observed_state` payload alongside the existing `observed` string field. The `observed_state` payload is the **deterministic** structured failure-reason artifact.

This payload is added in v1.5 and is the basis of `results.summary.txt`'s `observed:` block under each failed-invariant line.

### 3.1) Where `observed_state` appears

* On records in `results["tests"]` whose `kind == "invariant"` AND `verdict == "fail"`.
* On records in `results["events"]` whose `type == "scenario_test_run"` AND `kind == "invariant"` AND `verdict == "fail"`.
* It does NOT appear on passing-invariant records, on non-invariant test kinds (`ping`, `tcp`, `bgp_neighbor`), on `prereq` failure paths, or on records whose `verdict` is anything other than `fail`.

The presence and absence of `observed_state` is byte-stable across runs given identical input and identical control-plane state.

### 3.2) Determinism contract

Every value in `observed_state` is derived from one of:

* a declared input field of the test (e.g. `prefix`, `peer`, `mac`, `vni`)
* a declared input field of the topology (e.g. host node MAC literals)
* a deterministically-computable scalar from parsed `vtysh` JSON (e.g. BGP session state strings)
* an engine-synthesized deterministic literal string from a closed, documented set (e.g. the `bgp_session_up` evaluator's `state` literals `NotConfigured` / `Unknown` and its `last_error` diagnostic literals; see §4.1)

Environmental nondeterminism (host clock timestamps, container IDs, runtime PIDs, hostnames-of-the-runner, containerlab-allocated veth MAC addresses) MUST NOT enter `observed_state`. Such tokens MAY appear in the existing supporting `evidence` channel, which is explicit non-authoritative supporting evidence and tolerates non-determinism.

In particular, EVPN MAC route lists in `observed_state.evpn_routes` are filtered to MAC literals declared in the topology's host nodes; any environmentally-allocated MAC entries are excluded from `observed_state` (they remain in the `evidence` channel).

### 3.3) Truncation discipline

A single invariant record's `observed_state` payload is bounded by an 8192-byte canonical-JSON ceiling. When a payload would exceed this ceiling, the engine deterministically suffix-drops trailing entries from the longest list field (alphabetical key tie-break) until the payload fits. When truncation occurs, the engine sets `observed_state_truncated: true` on the record. The summary renderer responds by emitting a literal trailing line (`(observed_state truncated; full payload in results.json)`) at 6-space indent in the `observed:` block. The full pre-truncation list remains derivable from the supporting `evidence` channel of the same record.

The 8192-byte ceiling is per-record. Multiple failing invariants in one run each receive their own ceiling.

---

## 4) `observed_state` Schema Per Invariant Type

Every key listed below is REQUIRED on the failed-invariant record's `observed_state`. Keys are documented in canonical-sorted order matching the on-disk JSON.

### 4.1) `bgp_session_up`

```json
{
  "last_error": "<string>",
  "peer": "<IPv4 literal of the configured neighbor>",
  "source_node": "<node where the test runs>",
  "state": "<BGP FSM state string, or 'Unknown' when no neighbor entry exists>",
  "type": "bgp_session_up"
}
```

* `peer` is the test's `dst` field, which is required to be an IPv4 literal. Operators write the user-facing form `neighbor:` (the natural BGP vocabulary); the resolver aliases `neighbor:` to the canonical `dst:` at Resolve, hard-failing if both are declared with disagreeing values.
* `state` reflects the FRR BGP FSM state for the configured neighbor (`Idle`, `Active`, `Connect`, `OpenSent`, `OpenConfirm`, `Established`); the literal `NotConfigured` when vtysh succeeds but the queried peer is not present in FRR's BGP summary; or the literal `Unknown` when vtysh fails, vtysh output cannot be parsed as JSON, or the test's `dst`/`src` input is missing or invalid.
* `last_error` carries the neighbor's `lastResetReason` from FRR when present, or one of a closed set of engine-synthesized deterministic literal strings on the diagnostic paths: `"neighbor not present in summary"` when the queried peer is absent from FRR's BGP summary, `"peers not found in summary"` when FRR's BGP summary contains no peer dictionary at any expected key, `"vtysh command failed"` when the vtysh invocation returns a non-zero exit, `"vtysh output not parseable as JSON"` when vtysh succeeds but its output is not valid JSON, `"dst missing or invalid (expected non-empty IPv4 literal)"` when the test record's `dst` field is absent or not an IPv4 literal, or `"src missing or empty"` when the test record's source node is absent or empty. Empty string when none of these conditions applies.

### 4.2) `evpn_bgp_session_up`

```json
{
  "last_reset_reason": "<string>",
  "peer": "<node name>",
  "source_node": "<node where the test runs>",
  "state": "<BGP EVPN FSM state string, 'NoNeg', or 'Unknown'>",
  "type": "evpn_bgp_session_up"
}
```

* `peer` is the test's `peer` field, a known node name. `peer` MUST NOT be the test's own `node`.
* `state` reflects the EVPN-AFI BGP session state. A session counts only when it is Established with the EVPN family negotiated. On a failed check, `state` reads `NoNeg` for a peer that is Established without the EVPN family negotiated, the FSM state for any other peer the read finds, and `Unknown` for a peer absent from the read.
* `undeclared_address` is in the payload only where the session that is up is at an address that the topology gives no node. It holds that address, or the interface name, and the record's `error` names it too. `state` then speaks of the peer, not of that session.
* Any other address of the peer that the topology also gives to another node counts as that node's, and a must-not does not read a session there.
* `last_reset_reason` carries the most recent reset reason from FRR.

### 4.3) `route_present` and `route_absent`

```json
{
  "prefix": "<CIDR>",
  "routes": [
    {
      "next_hop": "<IPv4>",
      "prefix": "<CIDR>",
      "protocol": "<bgp|connected|static|...>"
    }
  ],
  "source_node": "<node where the test runs>",
  "type": "route_present"
}
```

* `routes` is the deterministic list of route entries observed in the source node's IPv4 routing table that match the queried `prefix`. Empty list `[]` is the explicit empty-set form (R22) when no matching route exists.
* `route_absent` payloads use `"type": "route_absent"`; otherwise the schema is identical.

### 4.4) `route_advertised_to` and `route_not_advertised_to`

```json
{
  "advertised_routes": [
    {
      "as_path": "<string>",
      "metric": <int|null>,
      "next_hop": "<IPv4>",
      "prefix": "<CIDR>",
      "protocol": "<string>"
    }
  ],
  "none_advertised": <bool>,
  "peer": "<node name>",
  "prefix": "<CIDR>",
  "source_node": "<node where the test runs>",
  "type": "route_advertised_to"
}
```

* `advertised_routes` is the full deterministic list of prefixes the source node advertises to the named peer. Each entry includes the queried prefix or any other prefix actually being advertised (the diagnostic intent is to show the operator the actual advertised set when the queried prefix is not in it).
* Every address that the topology gives the peer and that a session with the node can use is read: its IPv4 address on each link between the two nodes, and its `router_id`. `advertised_routes` holds what the node advertises to any of them.
* A must-not is a check that passes only if the route is not advertised: `route_not_advertised_to` with `expect: pass`, or `route_advertised_to` with `expect: fail`. If the route is at none of the addresses above, a must-not looks at the node's other Established sessions of the IPv4 unicast family. A must-not also reads a session at any other address that the topology gives the peer. `advertised_routes` then holds what the node advertises there too. If the route is not there either, it reads each session at an address that the topology gives no node, or under an interface name. If the route goes out on one of these, the check fails. If the list of sessions or one of these reads gives no answer, and no read has the route, the check has no answer and fails.
* `undeclared_address` is in the payload only where the route goes out at an address that the topology gives no node. It holds that address, or the interface name, and the record's `error` names it too. `advertised_routes` does not hold that route, because it is not advertised to an address of the peer.
* An address that only a `config_db.json` names counts as an address that the topology gives no node. A must-not that is right can fail because of it; one that is wrong never passes because of it. The way out is to give the node its `router_id` in the topology. Any other address of the peer that the topology also gives to another node counts as that node's, and a must-not does not read a session there.
* `none_advertised` is `true` when the advertised list is empty, `false` otherwise. This is a redundant boolean for ergonomic summary reading.
* `route_not_advertised_to` payloads use `"type": "route_not_advertised_to"`; otherwise the schema is identical.

### 4.5) `bgp_med_equals` and `bgp_localpref_equals`

```json
{
  "actual": <int|null>,
  "expected": <int>,
  "peer": "<string, or empty when undeclared>",
  "prefix": "<CIDR>",
  "source_node": "<node where the test runs>",
  "type": "bgp_med_equals"
}
```

* `actual` is the integer value observed in the BGP route entry, or `null` when the prefix is not in BGP.
* `expected` is the test's declared `expected` field.
* `peer` carries the test's `peer` if declared; empty string otherwise.
* `bgp_localpref_equals` payloads use `"type": "bgp_localpref_equals"`; otherwise the schema is identical.

### 4.6) `evpn_vni_route_present`

```json
{
  "evpn_routes": [
    {
      "mac": "<MAC literal>",
      "prefix": "<string, often empty>",
      "rd": "<string, often empty>",
      "route_type": <int>,
      "vni": <int>
    }
  ],
  "source_node": "<node where the test runs>",
  "type": "evpn_vni_route_present",
  "vni": <int>
}
```

* `evpn_routes` is the deterministic list of EVPN type-2 / type-5 routes observed for the queried `vni`, filtered to MAC literals declared in the topology's host nodes.
* `route_type` is an integer: `2` for a type-2 route. FRR's collection emits it as an integer from its JSON read, and from the supplementary text read that `evpn_mac_route_present` and `evpn_mac_route_absent` use (§4.7), so a route that both reads see is recorded once.

### 4.7) `evpn_mac_route_present` and `evpn_mac_route_absent`

```json
{
  "evpn_routes": [
    {
      "mac": "<MAC literal>",
      "prefix": "<string, often empty>",
      "rd": "<string, often empty>",
      "route_type": <int>,
      "vni": <int>
    }
  ],
  "mac": "<queried MAC literal>",
  "source_node": "<node where the test runs>",
  "type": "evpn_mac_route_present",
  "vni": <int>
}
```

* `mac` is the test's queried MAC literal (lowercased canonical form).
* `vni` is the test's queried VNI.
* `evpn_routes` is filtered identically to §4.6 (declared host MACs only).
* The record's `evidence.routes` keeps every MAC the read returned, including the MACs the substrate allocates to containers, which differ from run to run. Neither `cassian replay --verify-results` nor two-run reads `evidence`: replay compares each test's name, kind, expected, observed and verdict, and two-run compares expected, observed, verdict and `duration_ms`. `observed_state.evpn_routes` carries the declared host MACs only. A container MAC therefore never changes a compared field.
* `evpn_mac_route_absent` payloads use `"type": "evpn_mac_route_absent"`; otherwise the schema is identical.

#### 4.7.1) `evpn_mac_route_valid`

`evpn_mac_route_valid` passes when the node holds a type-2 route for the test's `mac` and `vni` with at least one path marked valid. It is implemented on FRR; on other node types it is declared not implemented.

```json
{
  "evpn_routes": [
    {
      "mac": "<MAC literal>",
      "prefix": "<string, often empty>",
      "rd": "<string, often empty>",
      "route_type": <int>,
      "vni": <int>
    }
  ],
  "mac": "<queried MAC literal>",
  "source_node": "<node where the test runs>",
  "type": "evpn_mac_route_valid",
  "valid": <bool>,
  "vni": <int>
}
```

* The payload is §4.7's, with `"type": "evpn_mac_route_valid"` and one added key, `valid`: whether a valid path was read.
* It is read in two legs. First, `show bgp l2vpn evpn route json`: a path of a matching type-2 route whose `valid` is `true`. Second, only when that read shows no matching route, `show bgp l2vpn evpn route`: a path line whose first four characters carry `*` (FRR's legend: `* valid`), belonging to a `[2]:[0]:[48]:[<mac>]` prefix with or without an IP suffix. The text leg takes the VNI from the test.
* `evpn_mac_route_present` and `evpn_mac_route_absent` read no validity and their payloads carry no `valid` key.

### 4.8) `ospf_neighbor_up`

```json
{
  "expected_state": "<one of the 8 declarable FSM literals>",
  "last_error": "<string>",
  "neighbor": "<IPv4 literal of the peer's OSPF router-ID>",
  "source_node": "<node where the test runs>",
  "state": "<one of the 10 FSM-literal closed-set members>",
  "type": "ospf_neighbor_up"
}
```

* `neighbor` is the test's `neighbor` field, which is an IPv4 literal of the peer's OSPF router-ID. Unlike `bgp_session_up` (which aliases user-facing `neighbor` to the canonical `dst`), `ospf_neighbor_up` keeps `neighbor` as the canonical field name; there is no aliasing.
* `expected_state` is the test's declared `state` field (one of the 8 declarable FSM literals; default `Full` materialised at Resolve when the test omits the field, visible in `topology.resolved.yaml`).
* `state` reflects the OSPF neighbor FSM state for the configured peer, drawn from a closed set of 10 literal members. The 8 **declarable** literals (any of which may be supplied via the test record's `state` field) reflect FRR's standard OSPF FSM transitions:
  * `Down` — initial state; no Hellos seen yet, or the neighbor went unreachable.
  * `Attempt` — non-broadcast network (NBMA) only; sending Hellos to a configured neighbor that has not yet responded.
  * `Init` — Hellos received from the neighbor but two-way communication has not yet been confirmed (own router-id absent from neighbor's Hello neighbor list).
  * `2-Way` — bidirectional Hello exchange confirmed (own router-id present in neighbor's Hello neighbor list); on broadcast networks, only DR/BDR proceed beyond this state.
  * `ExStart` — beginning of database synchronization; routers negotiate master/slave roles and initial sequence number.
  * `Exchange` — exchanging database description (DBD) packets summarizing each router's link-state database contents.
  * `Loading` — sending link-state requests for any link-state advertisements (LSAs) the neighbor advertised but the local router does not yet have.
  * `Full` — full adjacency formed; link-state databases synchronized; the neighbor is included in the local SPF computation. This is the steady-state value for a healthy OSPF adjacency.
  The 2 **observed-only** literals (engine-synthesized; never declared in test records) signal the diagnostic shape of the failure:
  * `NotConfigured` — vtysh succeeded but the queried neighbor is not present in FRR's `show ip ospf neighbor json` output (e.g. Hellos rejected upstream due to area mismatch, network mismatch, or no OSPF activation on the link interface).
  * `Unknown` — vtysh failed, vtysh output cannot be parsed as JSON, or FRR returned an `nbrState` literal outside the 8 declarable members.
* `last_error` is empty string `""` on the predicate-mismatch path (vtysh succeeded, JSON parsed, neighbor present, but observed FSM state does not match the declared `expected_state`); otherwise one of a closed set of engine-synthesized deterministic literal strings on the diagnostic paths: `"neighbor not present in ospf neighbor table"` when the queried neighbor's router-ID is not a key in FRR's neighbor dictionary; `"ospf neighbor table empty"` when FRR returned a neighbors dictionary that is structurally empty; `"vtysh command failed"` when the vtysh invocation returns a non-zero exit; `"vtysh output not parseable as JSON"` when vtysh succeeds but its output is not valid JSON; `"neighbor missing or invalid (expected non-empty IPv4 router-id literal)"` when the test record's `neighbor` field is absent or not an IPv4 literal (defensive validation at dispatch); `"src missing or empty"` when the test record's source node is absent or empty (defensive validation at dispatch).
* The runtime evaluator strips role-qualifier suffixes from FRR's `nbrState` field before mapping to the closed set: literals like `Full/DR`, `Full/Backup`, `Full/DROther`, `2-Way/DROther` are split on `/` and the leading FSM literal is used.

The retry loop driving `expect: pass` evaluation uses LD-4 defaults: `timeout_s=60`, `retry_interval_s=1.0` (seconds). Both values may be overridden per-test via the test record's `timeout_s` and `retry_interval_s` fields. For `expect: fail`, evaluation is single-attempt (no retry).

The test record additionally carries a `meta` audit-trail dict on every record (PASS or FAIL), with eight keys: `type`, `neighbor`, `expected_state`, `state`, `attempts`, `timeout_s`, `retry_interval_s`, `last_rc`. The `meta` dict is a sibling field of `observed_state` and is NOT subject to the FAIL-only emission gate; it is present on PASS records as well.

OSPF topology declaration (companion schema): each FRR node in the topology may declare an `ospf:` block carrying `area:` (integer ≥ 0, required) and `networks:` (non-empty list of canonical IPv4 CIDR strings, required); no other keys are accepted (Unknown-Key Strictness; timer customization keys such as `hello-interval`, `dead-interval`, `spf-delay` are out of scope and rejected). Declaring `ospf:` requires the node also declare a top-level `router_id` (single-area-per-node only — multi-area is out of scope).

---

### 4.9) `interface_state`

```json
{
  "admin_state": "<one of: up, down, unknown>",
  "carrier": "<one of: present, absent, unknown>",
  "expected_state": "<one of: up, down>",
  "interface": "<interface name, e.g. eth1>",
  "last_error": "<string>",
  "operstate": "<one of the 7 RFC 2863 closed-set literals>",
  "source_node": "<node where the test runs>",
  "type": "interface_state"
}
```

* `interface` is the test's `interface` field, which is the interface name as seen inside the node's network namespace (e.g. `eth1`). Unlike OSPF (`neighbor` is an IPv4 router-ID), this is an OS-level interface identifier.
* `expected_state` is the test's declared `state` field (one of `up` or `down`; default `up` materialised at Resolve when the test omits the field, visible in `topology.resolved.yaml`).
* `source_node` is the user-facing `node` field as declared in the test record; the resolver aliases user-facing `node` to the internal `src` field, and the rendered `source_node` reflects the user-facing value.
* `admin_state` reflects the kernel's administrative interface flag (the presence of the `UP` flag in `ip -j link show <iface>` JSON output), drawn from the closed set `{up, down, unknown}`. `unknown` appears only on diagnostic paths where probe succeeded but flag extraction did not produce a definitive value.
* `operstate` reflects the kernel's operational interface state, drawn from a closed set of 7 RFC 2863 literals: `UP`, `DOWN`, `UNKNOWN`, `LOWERLAYERDOWN`, `NOTPRESENT`, `TESTING`, `DORMANT`. Any value outside this set is mapped to `UNKNOWN` AND triggers `last_error: "ip output structurally unexpected"`.
* `carrier` reflects the kernel's link-layer carrier signal (the presence of the `LOWER_UP` flag in `ip -j link show <iface>` JSON output), drawn from the closed set `{present, absent, unknown}`. `carrier` is reported in `observed_state` for operator diagnosis but does NOT participate in the verdict predicate (see asymmetry note below).
* `last_error` is empty string `""` on the predicate-mismatch path (probe succeeded, JSON parsed, interface present, but observed `admin_state`/`operstate` did not match the declared `expected_state`); otherwise one of a closed set of engine-synthesized deterministic literal strings on the diagnostic paths: `"ip -j flag not supported by node's iproute2"` when the node's `ip` binary does not support the `-j` JSON flag (typically BusyBox `ip`; see iproute2 capability dependency below); `"interface not present"` when `ip` exits non-zero with stderr indicating the interface does not exist; `"ip command failed"` when `ip` exits non-zero for other reasons (permission, namespace error, etc.); `"ip output not parseable as JSON"` when `ip` exits zero but stdout is not valid JSON; `"ip output structurally unexpected"` when the parsed JSON shape is not a list of one dict OR `operstate` is outside the 7-literal closed set; `"interface field missing or empty"` and `"node field missing or empty"` when the dispatch-time defensive checks fire (Resolve enforces both fields; these defensive paths exist for future-regression resilience).

The verdict predicate is **asymmetric** between the two declarable states:

* `state: up` requires `admin_state == "up"` AND `operstate == "UP"` (conjunction; both must hold).
* `state: down` requires `admin_state == "down"` OR `operstate != "UP"` (disjunction; either suffices).

The asymmetry reflects an operator-correctness principle: a confidently-up interface requires both administrative and operational confirmation, while a confidently-down interface need only fail either confirmation. `carrier` is orthogonal to both predicates and is reported in `observed_state` for diagnostic clarity (an admin-up interface with `carrier: absent` is a meaningful operator signal even when the verdict resolves to `pass` via the `state: up` conjunction failing).

The retry loop driving `expect: pass` evaluation uses LD-2 defaults: `timeout_s=10`, `retry_interval_s=0.5` (seconds). Both values may be overridden per-test via the test record's `timeout_s` and `retry_interval_s` fields. For `expect: fail`, evaluation is single-attempt (no retry).

The test record additionally carries a `meta` audit-trail dict on every record (PASS or FAIL), with seven keys: `type`, `interface`, `expected_state`, `attempts`, `timeout_s`, `retry_interval_s`, `last_rc`. The `meta` dict is a sibling field of `observed_state` and is NOT subject to the FAIL-only emission gate; it is present on PASS records as well. Note that `meta` does NOT carry a `state` key — operators read the three orthogonal axes `admin_state`, `operstate`, `carrier` from the FAIL record's `observed_state` instead.

iproute2 capability dependency (companion schema constraint): the runtime probe uses `ip -j link show <iface>` and requires an `ip` binary that supports the `-j` JSON flag. BusyBox `ip` (the default in `alpine:latest`, which is the engine's default image for `host` and `nft-fw` node types) does NOT support `-j` and produces non-JSON help-text output on the unrecognized flag. Topologies exercising `interface_state` on `host` or `nft-fw` nodes MUST pin an image with full iproute2 (e.g. `nicolaka/netshoot:v0.15`) explicitly in the node declaration. FRR's default image (`quay.io/frrouting/frr:10.7.1@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2`) already includes full iproute2 and requires no override. The engine performs a per-(lab, node) capability probe at first use; on capability-probe failure, the per-test record fails with `last_error: "ip -j flag not supported by node's iproute2"` and the operator is directed to pin a compatible image.

### 4.10) `bgp_community`

```json
{
  "actual_communities": [<sorted observed community strings>],
  "expected_communities": [<declared community strings>],
  "match": "<any|all, or empty string when `expected` is scalar>",
  "prefix": "<CIDR>",
  "route_present": <true|false>,
  "source_node": "<node where the test runs>",
  "type": "bgp_community"
}
```

* `actual_communities` is the community set observed on the BGP route, normalised and emitted **sorted** (the route community set is semantically unordered); it is empty when the route carries no communities or when the route is absent.
* `expected_communities` is the test's declared `expected`, always rendered as a list (a scalar `expected` becomes a one-element list).
* `match` carries the declared selector (`any` or `all`) for a list `expected`; it is an empty string for a scalar `expected`.
* `route_present` is `false` when no BGP route exists for `prefix` at the node; a route-absent outcome is rendered as a graceful failure (present-half record), never a silent pass.
* A community specifier is a literal `AS:VAL` token or a well-known token (`no-export`, `no-advertise`, `local-AS`, `internet`); `internet` normalises to community `0:0` in FRR JSON form. Well-known tokens are normalised on both the declared and observed sides before comparison.
* Match semantics: a scalar `expected` passes iff the community is a member of the observed set; a list with `match: any` passes iff the declared and observed sets intersect; a list with `match: all` passes iff the declared set is a subset of the observed set.

### 4.11) `bgp_as_path`

```json
{
  "actual_as_path": "<observed AS-path, space-separated in path order>",
  "expected_pattern": "<declared as_path regular expression>",
  "prefix": "<CIDR>",
  "route_present": <true|false>,
  "source_node": "<node where the test runs>",
  "type": "bgp_as_path"
}
```

* `actual_as_path` is the AS-path attribute observed on the BGP route, normalised to a space-separated string of AS numbers **in path order** (path order is semantically significant and is never sorted); it is empty when the route carries no AS-path or when the route is absent.
* `expected_pattern` is the test's declared `as_path` regular expression, rendered verbatim.
* `route_present` is `false` when no BGP route exists for `prefix` at the node; a route-absent outcome is rendered as a graceful failure (present-half record), never a silent pass.
* The `as_path` value is a regular expression matched with `re.search` against the canonical AS-path string; operator-supplied `^` / `$` anchors are honoured per the BGP-regex idiom. The FRR-native `_` idiom (a path delimiter: start, space, or end) is supported and translated deterministically to a delimiter alternation before compilation.
* AS numbers are read in **asplain** notation as FRR emits them; BGP AS-confederation handling and 4-byte AS distinctions beyond FRR's native parsing are out of scope (the regex matches whatever FRR JSON delivers).
* `parse_error` is included in the payload only when the FRR JSON for the route could not be parsed; it is absent on the normal path.

---

## 5) Summary Rendering

A failed-invariant record's `observed_state` is rendered by the summary renderer as a multi-line `observed:` block immediately under the failed-test line in `results.summary.txt`. The rendering is deterministic and indentation-fixed.

Rendering rules:

* the block header (`observed:`) is at 4-space indent
* each `<key>: <value>` line is at 6-space indent in canonical-sorted key order
* list-bearing keys (`routes`, `advertised_routes`, `evpn_routes`) render multi-line at 8-space indent
* lists render up to 5 entries with a trailing `(+<N> more)` line at 8-space indent when the source list exceeds the cap
* empty lists render inline as `[]`
* when `observed_state_truncated: true`, the renderer emits the trailing line `(observed_state truncated; full payload in results.json)` at 6-space indent (the post-truncation list cap and the truncation marker line can co-occur)

When a failed-invariant record's `observed_state` is absent or non-dict, the present `observed:` block above cannot be rendered; the renderer then emits an explicit **absence indicator** in its place — never silence — so a failed invariant always surfaces an `observed:` block in one of two forms (present payload block, or absence indicator). The absence indicator uses the same `observed:` header at 4-space indent with 6-space `<key>: <value>` lines, carrying, in order: `type:` (the specific invariant type), `target:` (the invariant's source node plus its declaration-derived locator, e.g. `peer=` / `prefix=` / `neighbor=`), `expected:` (the declared expectation), and a literal `detail: (structured failure detail unavailable for this invariant type)` line. Per the §3.2 determinism contract, only declared and declaration-derived locator fields enter `target:`; runtime-variant tokens are excluded, so the indicator is byte-stable across runs.

`results.summary.txt` is human-only and non-authoritative. The structured `observed_state` in `results.json` is the authoritative artifact.

---

## 6) Suppression Rules

The present `observed:` payload block is NEVER rendered on:

* passing-invariant records (`verdict == "pass"`)
* non-invariant test kinds (`ping`, `tcp`, `bgp_neighbor`)
* `prereq` failure paths (those surface as `hard_failure:` in the summary, not as `failed_tests:` entries)

The above rules guarantee that v1.x topologies exercising only `ping` / `tcp` / `bgp_neighbor` produce `results.summary.txt` byte-identical to pre-v1.5 output.

A failed-invariant record with a missing or non-dict `observed_state` field (defensive — should not occur in normal runs) is NOT a suppression case: the present payload block is omitted, but the explicit absence indicator (§5) renders in its place, so a failed invariant never produces a silent `observed:`-less line.

---

## 7) Cross-references

* The supported invariant evaluator dispatch is implemented in `cassian_engine.py` `run_invariant_test`.
* The `exec` user-defined-invariant evaluator dispatch is implemented in `cassian_engine.py` `run_exec_test` and the assertion evaluator `_eval_exec_assertion`; resolve-time validation (closed keys, derived-type allow-list, typed-assertion schema) is in `cassian_model.py`.

* The summary rendering is implemented in `cassian_tests.py` `_format_test_summary` and its `_format_observed_state_*` helpers.
* The truncation discipline is implemented in `cassian_engine.py` `_observed_state_finalize_in_results` and `_observed_state_truncate`.
* The negative-case proof topology exercising one invariant per category lives at `topologies/neg/h2_invariant_observability_demo.yaml`.
* The synthetic large-payload truncation fixture lives at `topologies/neg/h2_truncation_proof.yaml`.
* The positive proof topology exercising `ospf_neighbor_up` end-to-end (area 0 mutual, expect: pass) lives at `topologies/ospf_neighbor_up.yaml`.
* The negative proof topology demonstrating the mismatched-area FAIL pathology and the deterministic six-key `observed_state` payload lives at `topologies/neg/ospf_neighbor_up_mismatched_area.yaml`.

---

## 8) What This Schema Guide Does NOT Do

This document does not:

* enumerate every BGP / EVPN protocol semantic — those are FRR's responsibility
* document scenario actions or fault choreography (see `docs/topology-schema-v1.md` §6)
* document the v1.x test types (`ping`, `tcp`, `bgp_neighbor`) — those remain in `docs/topology-schema-v1.md`
* document Cassian Gate's CLI — see `cassian --help`

---

**End of Cassian Gate v1.5 Topology Schema Guide — Invariant Tests and observed_state**

---
