---

# Cassian Gate v1 CLI Reference

**Version:** v1 / v1.x  
**Status:** STABLE  
**Scope:** CLI surface (commands, flags, semantics)

This document lists supported CLI commands and their semantics in v1 / v1.x.

---

## 1) Core Commands

### `cassian gen <topology.yaml>`

**Purpose:** Generate containerlab artifacts from a topology.

* input: a topology YAML filename under `./topologies` or a full path
* output: generated lab artifacts under `labs/` (non-authoritative)

---

### `cassian validate <topology.yaml> [--json]`

**Purpose:** Validate topology + scenarios without deploying containers.

Flags:

* `--json`  
  Emit machine-readable JSON output (CI-friendly).

---

### `cassian up <topology.yaml> [--reconfigure]`

**Purpose:** Generate and deploy a lab.

Flags:

* `--reconfigure`  
  Destroy the existing lab first, then redeploy.

---

### `cassian down <name>`

**Purpose:** Destroy a deployed lab by name.

Arguments:

* `<name>` is the lab name (topology `name`).

---

### `cassian cleanup --all [--yes]`

**Purpose:** Safely clean up Cassian Gate-owned labs found under `labs/`.

Flags:

* `--all` (required)  
  Only targets Cassian Gate labs that have artifact dirs under `labs/clab-*`.  
  **Never scans Docker globally.**

* `--yes`  
  Actually destroy labs listed in the plan.  
  Artifacts are **not deleted**.

Default behavior:

* dry-run unless `--yes`

---

### `cassian import <source> --out <dir> [--backend <name>]`

**Purpose:** Bootstrap an authoritative pair — a topology plus starter invariants — from committed brownfield sources, fully offline.

Arguments:

* `<source>`  
  Brownfield source directory in one of two layouts. For the default `netbox` backend: a committed NetBox-derived export (`netbox_export.json`), Cassian Gate's **defined input contract** rather than a raw NetBox API dump. For `netbox-dump`: a NetBox dump bundle captured from the REST API (`manifest.json` and four endpoint files). Either may carry rendered FRR configs under `rendered/`. See the [Brownfield Importer](brownfield-importer.md) guide.

Flags:

* `-o`, `--out <dir>` (required)  
  Output directory for the emitted pair: an authoritative `topology.yaml` (with embedded scenario tests) and `tests/starter_invariants.yaml`, whose `needs_device_configuration` section sets aside the `route_present` checks for declared static routes, which pass only where routing comes from device configuration.

* `--backend <name>`  
  Importer backend (default: `netbox`). `netbox` reads Cassian Gate's defined contract (`netbox_export.json`); `netbox-dump` reads a NetBox dump bundle (`manifest.json` and four endpoint files) captured from NetBox 4.6.8 with the `netbox-bgp` plugin 0.19.0. The names `git-ansible`, `cloudvision` and `live-netbox` are reserved for future backends; selecting one is rejected with a corrective message.

Behavior:

* **Offline and deterministic.** No network or live-device access; identical inputs always produce byte-identical output.
* **No synthesis.** Starter invariants are generated only from explicitly declared facts, never inferred or guessed.
* **Fail-closed.** Unsupported or malformed input is rejected with **exit 2** (input/artifact error; see §6) and an actionable message — the importer never emits a partial or invalid pair.

---

## 2) Exec and Inspection Helpers

### `cassian exec <lab> <node> [command...]`

**Purpose:** Execute a command inside a container.

Arguments:

* `<lab>`: lab name (topology `name`)
* `<node>`: node name (e.g., `r1`)
* `[command...]`: remainder arguments executed inside container

Behavior:

* if no command is provided, opens an interactive shell
* On a vm-runtime node `cassian exec` runs the command in the node's launcher container, not in the NOS.
* *Operator instruction, not checked by Cassian:* to reach the NOS, use the `ssh admin@<node id>` line that `cassian up` prints.

---

### `cassian vty <lab> <node> "<vtysh command>"`

**Purpose:** Run a vtysh command on an FRR node.

**FRR-only.** `cassian vty` is a vtysh shortcut. If `<node>` resolves to any
node type other than `frr`, the command exits `2` before running anything. On a
container node it redirects you to `cassian exec <lab> <node> "<command>"`, which
is NOS-agnostic. On a vm-runtime node it does not offer
`cassian exec`, which reaches the node's launcher container, not the NOS; its
`Next:` lines read:

```text
  <node> is a VM-runtime node: 'cassian exec' reaches its launcher container, not the NOS.
  Reach the NOS with: ssh admin@<node id>
```

Arguments:

* `<lab>`: lab name
* `<node>`: FRR node name
* `<vtysh command>`: one string, e.g. `"show bgp summary"`

---

### `cassian status <lab> [flags]`

**Purpose:** Show lab status (containers, plus optional BGP and route information for each node whose NOS provider implements the status legs: today `frr` and `sonic-vm`).

Flags:

* `--bgp`  
  Include `show bgp summary` for `frr` and `sonic-vm` nodes. Expected peers are derived only from links between two `frr` nodes, so a `sonic-vm` node prints `BGP (none)`; its observed sessions are in `--json` and `--bgp-verbose`.

* `--bgp-verbose`  
  Print full `show bgp summary` output.

* `--strict`  
  Exit non-zero if any expected peer (derived from links between two `frr` nodes) is not `Established`.

* `--interfaces`  
  Include `ip -br a` output per node.

* `--summary`  
  Print a one-line summary at the end.

* `--json`  
  Emit machine-readable JSON (no command echo).

* `--routes`  
  Validate expected routes exist (read-only check). Expected routes are derived for `frr` nodes only, so a `sonic-vm` node prints no ROUTES line, and `--strict` cannot fail on its routes.

* `--routes-verbose`  
  Include raw `show ip route` output (human mode).

---

### `cassian collect <lab>`

**Purpose:** Collect runtime artifacts for a lab.

Arguments:

* `<lab>`: lab name

Notes:

* This is an operational helper. The authoritative artifacts remain `results.json` and `topology.resolved.yaml`.

---

## 3) Gate Command

### `cassian test <lab | topology.yaml> [flags]`

**Purpose:** Run declared tests and scenarios. The single positional argument accepts **two forms** with distinct semantics, selected by whether the value is a topology file path:

* **`cassian test <topology.yaml>` (gate mode)** — when the positional ends in `.yaml`/`.yml`, runs an **authoritative clean-state gate** (`up → test → down`) using the topology name (or filename stem). This is the authoritative gate path.
* **`cassian test <lab>` (lab-test mode)** — when the positional is a lab name, runs the declared tests and scenarios against an **existing** `labs/clab-<lab>/` artifact set (no deploy/teardown). This does not perform the clean-state gate cycle.  
  A kept lab gives no further verdict once a scenario has injected a fault, whether the fault is undone or not. Every later `cassian test <lab>` is refused with exit code `2`, and so is `cassian run <topology.yaml> --keep` on a lab that is up, until you rebuild the lab with `cassian up <topology.yaml> --reconfigure`.  
  The file `labs/<lab>.lab-mark.json` says which deployment the lab is and whether a fault was injected. `cassian up` writes it after a deploy. A lab where it is missing, cannot be read or belongs to another deployment is refused in the same way; a lab that an older version brought up has none. Do not edit it. If it cannot be written, `cassian up` fails with exit code `1`, and a scenario's fault is not applied: the scenario fails. The whole reason is in `results.json`; the terminal may cut it, or name only the step.

**Authority:** Gate mode (`<topology.yaml>`) is the authoritative clean-state gate (`up → test → down`); lab-test mode (`<lab>`) runs tests against pre-existing lab artifacts. The contract remains binding in both.

Arguments:

* `<lab | topology.yaml>`: **either** a lab name (e.g. `three-frr-two-hosts-fw-routed`, → lab-test mode) **or** a topology file path ending in `.yaml`/`.yml` (e.g. `topologies/three-frr.yaml`, → authoritative clean-state gate mode). Optional when using `--two-run` (then provide `--two-run-topology`).

Test selection flags:

* `--name <test-name>`  
  Run only the test with this name.

* `--kind ping|tcp`  
  Run only tests of this kind.  
  **Note:** this filter is limited to `ping|tcp` even though v1.x supports `bgp_neighbor` as an atomic test type.

* `--tag <tag>` (repeatable)  
  Run only tests carrying at least one of the supplied tags (OR-union across repeats). Kind-agnostic.  
  Non-matching declared tests are recorded explicitly as `not_executed` (never silently dropped); the gate verdict is computed from executed tests only. A `--tag` selection matching nothing hard-fails, like `--name`/`--kind` zero-match.

* `--keep-going`  
  Run all tests even if one fails (still exits non-zero if any fail).

Output flags:

* `--json`  
  Print `results.json` to stdout in addition to writing the file.

Candidate configuration:

* `--candidate-config <dir>`  
  Apply candidate operational configs from a directory before running tests. Every planned node is attempted, and one failed apply fails the run. Directory contract: `frr/<node>.conf`, `nft/<node>.nft|.ruleset` and/or `sonic/<node>.json`. The rules, the two `sonic_mode` behaviours and their limits are in the operator cheat sheet's Candidate Configuration section.

Scenario flags:

* `--scenario <id>`  
  Run only this scenario ID (`scenarios[*].id`).

* `--all-scenarios`  
  Run all scenarios in place of the declared tests.
  No scenario may come after one that injects a fault, whether the fault is undone or not. Such a run is refused with exit code `2` before any lab is deployed, and the message names both scenarios and the fault. Run those scenarios one by one, each with `--scenario <id>`. The last scenario may inject a fault. Every fault counts except `link_up` and `interface_up`, which only bring something back up.
  The rule is the same for `cassian run`, for a two-run and for `cassian replay --gate`.

* `--scenario-verbose`  
  Print each scenario step as it runs (human-only; does not change artifacts).

Convergence control:

* `--precheck-controlplane`  
  Run the global control-plane precheck before executing scenarios.  
  Default: off when `--scenario` / `--all-scenarios` is used. A run without scenarios always runs it.

Control-plane precheck:

* Runs, when selected, if the topology declares BGP: a node with `asn` or a `bgp` mapping, or `fabric.evpn.enabled: true` (replay labs included).
* Waits for each derived BGP participant's sessions, polling once a second (bound 30 s; 60 s for an EVPN replay lab).
* In a `fabric.evpn` lab, then polls once a second within the same bound until every host declared under `fabric.evpn` has its MAC route on every EVPN leaf on 3 consecutive attempts. Any other lab sleeps a fixed 5 s instead.
* Fails the run before any test reads state, recording every declared test `observed: blocked`, when a session wait fails or times out; when the routes are not present and stable within the bound; when the EVPN declaration names no leaf, no host, or a host without a MAC or VNI; or when nodes declare BGP but no BGP participant at all is derived (no declaring node has a link to a peer that also declares `asn`). A declaring node without such a link, in a lab where other nodes do peer, is not waited on.

Precheck record (`results.json`, `summary.precheck`; the same for the same outcome):

* `entered`: `true` or `false`.
* `not_entered_reason`: `null` when entered; otherwise `"not-selected"`, `"no-bgp-intent"`, or `"not-reached"` (the run ended before the precheck).
* `participants`: sorted node names; `[]` in a `fabric.evpn` lab.
* `session_wait`: one entry per wait the precheck started, in the order it waits (the topology's node order), with `node`, `leg` (`frr` or the NOS type), `bound_s`, `interval_s` and `outcome` (`"established"`, `"timeout"` or `"failed"`). After a failed wait, the remaining participants have no entry.
* `settle`: `null` if not reached. For the route poll: `kind: "evpn-route-poll"`, `leaves`, `declared` (host, MAC, VNI), `k_required`, `bound_s`, `interval_s`, `outcome` (`"accepted"`, `"timeout-absent"` or `"timeout-unstable"`; `null` if the poll did not finish) and `absent_at_last`. Otherwise `kind: "fixed-sleep"` with `seconds`.
* `outcome`: `"passed"`, `"failed"` or `"not-entered"`.
* `failure`: `"bgp-intent-without-participants"`, `"session-timeout"`, `"session-failed"`, `"evpn-route-timeout"` or `"evpn-declaration-incomplete"` when `outcome` is `"failed"`; `null` otherwise, and also when the precheck exited from code it does not classify (`outcome` still reads `"failed"`; the run's error output carries the cause).

Precheck timing (`results.json`, `timing.precheck`; present only when the precheck was entered; varies from run to run, and the tamper digest excludes the `timing` subtree):

* `duration_ms`.
* `session_wait`: per wait, `node`, `elapsed_ms`, `attempts` and `attempts_reported`. For a wait a NOS provider drives, `attempts` is `null` and `attempts_reported` is `false`.
* `settle`: `elapsed_ms`; for the route poll, also `attempts` and `final_consecutive`.

Readiness record (`results.json`; written whenever the run reaches the node-readiness gate, which runs before the precheck whether or not the precheck is selected, on success and on failure):

* `summary.readiness.outcome`: `"ready"` or `"failed"`; the same for the same outcome.
* `timing.readiness.elapsed_ms`: how long the readiness wait took. It varies from run to run, and the tamper digest excludes the `timing` subtree.

Listing:

* `--list-scenarios`  
  List scenarios from `labs/clab-<lab>/topology.resolved.yaml` (no deploy/execute).

State capture flags:

* `--state-capture {none, pre, post, both}`  
  When to run state-capture probes. `none` disables (default), `pre` runs probes before tests, `post` runs after, `both` runs at both points. Captures are written as non-authoritative supporting evidence and never change verdicts, exit codes, or authoritative artifacts.

* `--state-profile <name>` (repeatable)  
  Select which built-in state-capture profile(s) to run. Repeat the flag to run multiple profiles in one invocation. Required when `--state-capture` is not `none`. The built-in profiles are:

    * `frr-routing-basic` — IPv4 and IPv6 routing tables from FRR zebra (`show ip route json`, `show ipv6 route json`).
    * `frr-bgp-basic` — BGP control-plane state from FRR bgpd (summary, neighbors, IPv4-unicast prefixes).
    * `frr-ospf-basic` — OSPFv2 state from FRR ospfd (neighbors, interfaces, LSA database). Requires the topology to declare an `ospf:` block.
    * `frr-interfaces-basic` — interface admin/operational state on FRR nodes via Linux iproute2 `ip -j link show` and `ip -j addr show` (not vtysh). Pairs naturally with the `interface_state` invariant.
    * `frr-comprehensive` — aggregate of the four FRR profiles above (10 commands). OSPF commands included unconditionally; produce empty/non-fatal output on non-OSPF topologies.
    * `linux-net-basic` — basic interface, route, and neighbor state on Linux hosts (`ip addr`, `ip link`, `ip route`, `ip neigh`).
    * `linux-sockets-basic` — listening TCP/UDP sockets on Linux hosts (`ss -tulpn`).
    * `nft-ruleset-basic` — nftables ruleset on nft-fw firewall nodes (`nft list ruleset`).
    * `linux-forwarding-basic` — IP forwarding and rp_filter sysctls on nft-fw nodes (`net.ipv4.ip_forward`, `net.ipv4.conf.all.rp_filter`, `net.ipv4.conf.default.rp_filter`).
    * `sonic-routing-basic` — `vtysh -c "show ip route json"`, `vtysh -c "show ipv6 route json"`: IPv4 and IPv6 routing tables on `sonic-vm` nodes.
    * `sonic-bgp-basic` — `vtysh -c "show bgp summary json"`, `vtysh -c "show bgp ipv4 unicast json"`: BGP state on `sonic-vm` nodes.
    * `sonic-interfaces-basic` — `show interfaces status`, `show ip interfaces`: interface state on `sonic-vm` nodes.

  The three `sonic-*` profiles run on the guest of a `sonic-vm` node. Their output is evidence only; never compared across runs. A capture needs both flags: `--state-capture` with a mode other than `none`, and `--state-profile`.

  Full per-profile descriptions live in `contrib/state-profiles/README.md`.

#### Two-run (`--two-run`)

A two-run has two modes. With `--two-run` alone, one topology builds both runs and `--candidate-config` is the change. With `--two-run-baseline-topology`, the baseline run is built from that file and the change run from `--two-run-topology`.

* `--two-run`  
  Run the authoritative gate twice (baseline then change) and write an evidence-only diff bundle. Requires `--two-run-topology`. With one topology, `--candidate-config` is required and is the change. With `--two-run-baseline-topology`, the baseline run is built from that file and `--candidate-config` is optional.

* `--two-run-topology <topology.yaml>`  
  Topology YAML filename under `./topologies` or a full path (used only with `--two-run`). It builds the change run, and with `--two-run` alone both runs.

* `--two-run-baseline-topology <topology.yaml>`  
  Topology YAML for the baseline run of a two-run: a filename under `./topologies` or a full path (used only with `--two-run`). The two topologies must describe the same logical network: only a node's NOS identity keys may differ, on a proven NOS pair. Only `type`, `runtime`, `_runtime`, `image`, `frr_mode`, `sonic_mode` and `sonic_config_db` may differ, and only on a node whose (baseline type, change type) pair is proven: (`frr`, `sonic-vm`).

With `--two-run` alone, a positional topology or lab name is ignored: both runs are built from `--two-run-topology`.

With `--two-run-baseline-topology`, a refusal exits with code 2. Before any lab is deployed, `cassian test` refuses when `--two-run` or `--two-run-topology` is missing, when a positional argument is given, when either topology file cannot be read or is refused by the validator or the resolver, when `--candidate-config` is refused for the change topology, or when the two topologies are not the same logical network. After the two runs, a mismatch between them is refused too.

In both modes, a topology file with a scenario that is wrong, or that `--all-scenarios` would run after a fault, is refused with exit code `2` before any lab is deployed.

The bundle is written to `labs/clab-<name>/two_run/`, named after the `--two-run-topology` topology, in both modes: `baseline/` and `change/` hold each run's records, and `diff/` the evidence-only diff summary. What the change run's `results.json` records about the comparison is described in [Audit-Grade Evidence](audit-grade-evidence.md).

A two-run given a baseline topology shows whether the declared tests and scenarios give the same results on the change network as on the baseline network; it says nothing about behaviour no test declares.

A test that fails on both networks for different reasons shows no difference, and behaviour no declared test reads is not compared.

---

## 4) One-shot Workflow (Non-authoritative)

### `cassian run <topology.yaml> [flags]`

**Purpose:** Ephemeral workflow: `up → test → collect → down`.

This is explicitly non-authoritative and primarily for exploration / convenience.

Flags:

* `--reconfigure`  
  Destroy the existing lab first, then redeploy.

* `--keep`  
  Do not destroy the lab at the end (useful for debugging failures).

* `--destroy-always`  
  Attempt to destroy the lab even if up/test/collect fails.

* `--no-collect`  
  Skip collect (faster, but no artifacts).

* `--capture-config`  
  Write host-side and live configuration of `frr`, `nft-fw` and `host` nodes to `labs/<lab>/artifacts/capture_config/`, as evidence only. It prints one line for each node it skips, with the reason.

---

## 5) Assistive AI (Advisory Only)

### `cassian ai`

**Purpose:** Optional advisory AI entrypoint.

Behavior:

* explicitly invoked by the operator
* advisory only
* non-authoritative
* never changes verdicts, exit codes, lifecycle execution, or authoritative artifacts

Notes:

* shipped AI behavior must be described only through the `cassian ai` entrypoint
* AI guidance remains outside the authority chain
* absence or unavailability of AI does not weaken deterministic engine behavior

---

## 6) Exit Code Semantics

* `0`  
  Success.

* `2`  
  Usage / input / artifact error (not a gate failure).

* non-zero (other)  
  Hard execution failure (deploy/provision/runtime failure), or strict status failure.
  An FRR node whose generated `daemons` file enables a daemon that vtysh still does not list after 30 s, once the lab is deployed, fails here as a provision failure that names the node and the daemons (`provision: <node>: FRR daemon not running after 30s: <daemon>`).

---

## 7) VM-runtime behaviour

SONiC's support status, what "supported" means, and the limits are stated in [VM Runtime Capabilities](vm-runtime-capabilities.md).

`sonic-vm` nodes run a SONiC guest inside a vrnetlab wrapper, the node's launcher container.

On a vm-runtime node `cassian exec` runs the command in the node's launcher container, not in the NOS. *Operator instruction, not checked by Cassian:* to reach the NOS, use the `ssh admin@<node id>` line that `cassian up` prints.

Supported surfaces on a vm-runtime node: lifecycle (`up` / `status` / `down`), node readiness, **ping tests** (executed against the guest), **`exec` tests** that run a read-only command on the guest (on `sonic-vm`: `show …` or `vtysh -c "show …"`; refused: show followed by any leading part of "techsupport", from "t" to "techsupport", in any letter case, that is `t`, `te`, `tec`, `tech`, `techs`, `techsu`, `techsup`, `techsupp`, `techsuppo`, `techsuppor` and `techsupport`. The refusal applies to the `show` form, and a `vtysh -c` command is not refused by it), and each test kind and invariant type the node's NOS provider declares implemented. The set is **derived**, not maintained by hand: validation reads the provider's capability declarations, and its rejection message lists what the node type refuses. For `sonic-vm` the provider declares implemented the `bgp_neighbor` and `route_prefix` tests, `tcp` tests whose `src` is the node (the connection is attempted from the guest), and the invariant types `bgp_session_up`, `bgp_localpref_equals`, `bgp_med_equals`, `bgp_community`, `bgp_as_path`, `route_present`, `route_absent`, `route_advertised_to`, `route_not_advertised_to`, `evpn_bgp_session_up`, `evpn_vni_route_present`, `evpn_mac_route_present` and `evpn_mac_route_absent`. It refuses `tcp` tests whose `dst` is the node and the invariant types `evpn_mac_route_valid`, `interface_state` and `ospf_neighbor_up` (DC v2.1 §10); they are rejected at validation time with exit code `2`. An `ospf_neighbor_up` invariant whose `src` is a `sonic-vm` node is rejected at validation time with a deterministic unsupported error naming the invariant and the node (exit code `2`): OSPF on SONiC is not supported in this release; point `src` at an `frr` node, or remove the invariant. A `sonic-vm` node declared with an explicit `runtime: container` is rejected at validation time with exit code `2` (set `runtime: vm`, or omit it). Guest `copy_to_node` works (the bytes go to the guest on the remote shell's stdin and are checked against the guest's `sha256sum`); guest `copy_from_node` is not supported, because no product path needs to read a guest file back; `substrate_copy_from` works; `substrate_copy_to` is intentionally absent (demand-led).

On a `sonic-vm` node whose configuration Cassian Gate generates (`sonic_mode: generated`, the default), `bgp.route_maps`, a neighbour's `ipv4_unicast.route_map_in`, `ospf`, `static_routes`, and every `networks` entry other than the node's own loopback (`<router_id>/32`) are rejected at validation time with exit code `2`: Cassian Gate renders none of them on SONiC. The own-loopback entry is accepted, because the guest advertises it by itself. On a preconfigured node (`sonic_mode: preconfigured`) validation accepts these keys, and Cassian Gate generates nothing from them: the `config_db.json` file you supply is the node's configuration. The fault `prefix_blackhole` on a `sonic-vm` node, and a packet capture (`pcap_start`, or a `pcap_stop` that names a target) whose target is a `sonic-vm` node, by name or as either end of a link, are rejected at validation time with exit code `2`. A capture is taken on a `host` node only: the rule is in the [cheatsheet](cheatsheet.md), under "`pcap_start` and `pcap_stop`".

On a `sonic-vm` node that is a leaf of `fabric.evpn`, `bgp.neighbors`, and an `asn` other than `fabric.evpn.asn`, are rejected at validation time with exit code `2`: the leaf's BGP is built from the fabric alone. `sonic_mode: preconfigured` is rejected there too.

Credentials are a boot-time launcher property (`admin` / `admin`; no schema key). See `docs/vm-runtime-capabilities.md` and `contrib/sonic-image-build/`.

### Per-node mode keys

Two node keys say who writes a node's routing configuration: Cassian Gate or you. The rules for each mode are in `docs/topology-schema-v1.md`, under the node type.

| Key | Node type | Values | Default | What each value means |
|---|---|---|---|---|
| `frr_mode` | `frr` | `generated`, `preconfigured` | `generated` | `generated`: Cassian Gate generates a minimal FRR configuration. `preconfigured`: the container image owns `/etc/frr/*`, and Cassian Gate does not bind or overwrite it. |
| `sonic_mode` | `sonic-vm` | `generated`, `preconfigured` | `generated` | `generated`: Cassian Gate generates a `config_db.json` overlay from the topology. `preconfigured`: you supply a complete `config_db.json`, which `sonic_config_db` names. |

## 8) Environment readiness

### `cassian doctor`

Read-only environment readiness checks. Reports gate-critical dependencies (docker, containerlab) and advisory checks. For the VM-runtime path it additionally reports, as advisory:

* sonic-vm image present (`local/sonic-vm:202405`)
* KVM available (`/dev/kvm`)
* containerlab version

A missing advisory prerequisite is reported but does not by itself fail the command; gate-critical failures (docker / containerlab absent) do.

## 9) Capability catalogue

### `cassian checks [--json]`

**Purpose:** Print the catalogue of what this release of Cassian Gate can check: each check with its parameters and its status on each node type, the profiles that ship, and the effects of each command.

Flags:

* `--json`  
  Emit the whole catalogue as JSON on standard output.

* `-h, --help`  
  Show this command's help and exit.

Exit codes:

* `0`  
  The catalogue was printed.

* `1`  
  The catalogue could not be built because the code is internally inconsistent; nothing is written to standard output. This is a defect in Cassian Gate, not in your input.

* `2`  
  Usage error: an unknown option, or any argument.

See [Capability Catalogue](capability-catalogue.md) for the shape, the status values and the effect labels.

---

**End of Cassian Gate v1 CLI Reference**

---