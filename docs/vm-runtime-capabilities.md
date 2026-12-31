# VM Runtime Capabilities

This page is documentation. It is not an authoritative input in the sense of Design Contract v2.1 §1: the product does not read it, and it decides no verdict.

SONiC is a supported NOS in this release on `sonic-vm` nodes, with an image of SONiC 202405 built by `contrib/sonic-image-build/`. Supported means that every item of the checklist below is implemented and proven within the limits this page states, or declared unsupported with a clear message. It does not mean parity with FRR, and no other SONiC version is proven.

## What "supported" means

A NOS is supported when every item below is implemented and proven within the limits this page states, or declared unsupported with a clear message.

- **Lifecycle:** the topology schema recognizes the node type; the lab deploys, is destroyed, and starts clean; provisioning applies interfaces, addresses and routing configuration; Cassian Gate generates the configuration in the NOS's own format, or the documented preconfigured mode takes yours; and a readiness check waits for routing before the tests run. On a `sonic-vm` node with BGP declared, `cassian up` also waits until `bgpd` answers, for at most 30 seconds, and fails by name if it does not.
- **Validation:** `ping` and `tcp` tests work from and through the node; invariant types read the NOS's own state; a failed invariant shows the state that was observed; scenarios work, with faults, waits and grey failures; and your own `exec` checks run on the node.
- **Change workflow:** a candidate configuration in the NOS's format is applied; a two-run comparison runs end to end; state-capture profiles exist for the NOS's own show commands; and a run with the NOS's artifacts replays.
- **Operational:** `cassian status` and `cassian collect` read each node type by its own means; a wait for BGP works on the NOS; and `cassian doctor` checks what the NOS needs on the host.
- **Documentation:** proof topologies and proof recipes exist for the NOS; the CLI reference covers its behaviour; and its limits and unsupported capabilities are stated.

## Requirements (VM runtime)

Supported host requirements:
- Linux host with KVM available and accessible (`/dev/kvm`)
- container runtime and containerlab available per normal Cassian Gate setup

Unsupported:
- WSL2 for VM-runtime execution

If VM runtime prerequisites are not met, Cassian Gate should be expected to reject or fail the VM-runtime path rather than silently approximating it. `cassian doctor` reports the VM-runtime prerequisites (sonic-vm image present (`local/sonic-vm:202405`), `/dev/kvm`, containerlab version) as advisory checks. Neither it nor the build script checks which SONiC version carries that tag.

## Which command reaches which layer

`sonic-vm` nodes run a SONiC guest inside a vrnetlab wrapper, the node's launcher container.

On a vm-runtime node `cassian exec` runs the command in the node's launcher container, not in the NOS.

*Operator instruction, not checked by Cassian:* to reach the NOS, use the `ssh admin@<node id>` line that `cassian up` prints.

`cassian vty` is FRR-only. On a vm-runtime node it exits `2` before running anything and does not offer `cassian exec`; its `Next:` lines read:

```text
  <node> is a VM-runtime node: 'cassian exec' reaches its launcher container, not the NOS.
  Reach the NOS with: ssh admin@<node id>
```

## What a `sonic-vm` node runs, and what it refuses

These lists are the SONiC provider's declarations: validation reads the same declarations, and `cassian checks` prints them.

- **Test kinds it runs:** `ping` with the node as `src` (the ping runs on the guest NOS), `tcp` with the node as `src` (the connection is attempted from the guest NOS), `exec` (a read-only command on the guest: `show …` or `vtysh -c "show …"`), `bgp_neighbor` and `route_prefix`.
- **Invariant types it runs:** `bgp_session_up`, `bgp_localpref_equals`, `bgp_med_equals`, `bgp_community`, `bgp_as_path`, `route_present`, `route_absent`, `route_advertised_to`, `route_not_advertised_to`, `evpn_bgp_session_up`, `evpn_vni_route_present`, `evpn_mac_route_present` and `evpn_mac_route_absent`.
- **IPv6 prefixes:** a test on the node with an IPv6 `prefix` fails when it runs, whatever `expect` says, and names IPv6 as unsupported; a `wait_for` with one is rejected at validation time.
- **Stops without a record:** the run stops at exit `2`, with no failed record, when `bgp_med_equals` or `bgp_localpref_equals` finds the route missing or without the value.
- **Other stops of that kind:** the ones above are not all. For the same two types, and for `bgp_community` and `bgp_as_path`, a command that fails stops the run in the same way. So does a reply that cannot be read, for the first two, and a `peer` that shares no addressed link with the node and has no `router_id`, for `route_advertised_to` and `route_not_advertised_to`. For the four EVPN types, a command that fails, or a reply that is not JSON, can stop the run too. None of these stops, here or above, prints a reason or writes a `results.json`.
- **Known limits:** If no address of the peer gives a JSON reply with a list of advertised routes, as for a peer that is not a BGP neighbour of the node, `route_advertised_to` and `route_not_advertised_to` have no answer. A check that passes only if the route is not advertised has one all the same if the route goes out at an address that the topology gives no node: it fails. Straight after `cassian up`, the read toward a neighbour that is about to come up can give a reply without a list. A `wait_for` on `route_advertised_to` keeps polling through a read that gets no answer, and fails if its last read gets none. A test of `route_advertised_to` or `route_not_advertised_to` that a scenario step runs at that moment fails, with a record.
- **What the image brings:** a generated node keeps the image's own addresses (`10.0.0.0/31` to `10.0.0.62/31` on its ports, `10.1.0.1/32` on its loopback) and its own BGP neighbours beside yours. If a link of the node has no `ipv4`, it gets one from `10.0.0.0/16`, starting at `10.0.0.0`, which the image uses too. The shipped smoke example, `topologies/vm-assertion-smoke.yaml`, uses that range. *Operator instruction, not checked by Cassian:* declare `ipv4` on every link of a `sonic-vm` node, outside `10.0.0.0/24`, and do not copy the smoke example's addresses. A node with `bgp.neighbors` and no `asn` keeps the image's AS number, `65100`. In either `sonic_mode`, `route_absent` on a prefix the image installs is rejected at validation time with exit code `2`.
- **Not checked, or not proven:** a test's `src_if` is not proven on a `sonic-vm` node.
- **Stated elsewhere:** the limits of `cassian status` on a `sonic-vm` node, and the `show` commands an `exec` test refuses, are in the [CLI reference](cli-reference-v1.md). What a candidate must restate, and may not carry, is in the [cheatsheet](cheatsheet.md), under "SONiC (`sonic-vm`) candidates".
- **Refused:** `tcp` tests whose `dst` is the node, and the invariant types `evpn_mac_route_valid`, `interface_state` and `ospf_neighbor_up` (DC v2.1 §10). A `tcp` test whose `dst` is a `sonic-vm` node, or one of these invariant types on a `sonic-vm` node, is rejected at validation time with exit code `2`.
- **Why, in the provider's words** (`cassian checks` gives the same reasons): for `tcp`, "a tcp test runs from a sonic-vm node; only a sonic-vm destination is refused: Cassian starts the test's listener with nc on the destination node, and the SONiC guest has no nc"; for `interface_state`, "the check reads the guest kernel's link state, which does not reflect the port on a sonic-vm node".
- **Through a `sonic-vm` node:** a `ping` test and a `tcp` test whose `src` and `dst` are hosts on either side of the node run and give verdicts; the refusal above is for a `tcp` test whose `dst` is the `sonic-vm` node. A must-not of each kind fails for its declared reason: a closed port, and an address no node holds. The proof pair `contrib/topologies/sonic-proof/` shows it, and the gate runs it (`tests/contrib_sonic_proof.py`).
- **Refused keys on a generated node:** on a `sonic-vm` node whose configuration Cassian Gate generates (`sonic_mode: generated`, the default), `bgp.route_maps`, a neighbour's `ipv4_unicast.route_map_in`, `ospf`, `static_routes`, and every `networks` entry other than the node's own loopback (`<router_id>/32`) are rejected at validation time with exit code `2`: Cassian Gate renders none of them on SONiC. The own-loopback entry is accepted, because the guest advertises it by itself.
- **On a preconfigured node** (`sonic_mode: preconfigured`) validation accepts these keys, and Cassian Gate generates nothing from them: the `config_db.json` file you supply is the node's configuration.
- **Refused in scenarios:** the fault `prefix_blackhole` on a `sonic-vm` node, and a packet capture (`pcap_start`, or a `pcap_stop` that names a target) whose target is a `sonic-vm` node, by name or as either end of a link, are rejected at validation time with exit code `2`. A capture is taken on a `host` node only: the rule is in the [cheatsheet](cheatsheet.md), under "`pcap_start` and `pcap_stop`".
- **Skipped, and said so:** `cassian run --capture-config` captures nothing from a `sonic-vm` node. It prints one line for each node it skips, with the reason; the skip does not change the exit code.

## Candidate apply on `sonic-vm` nodes

A candidate apply (`cassian test --candidate-config`) attempts every planned node, and one failed apply fails the run: it is not atomic. Where BGP is declared on the node, in the topology, in the `config_db.json` it was given or in the candidate, the apply also waits until `bgpd` answers, for at most 30 seconds, and fails by name if it does not.

In either `sonic_mode`, a candidate that sets `docker_routing_config_mode` or `frr_mgmt_framework_config` under `DEVICE_METADATA.localhost` is refused before any lab (exit code `2`). *Operator instruction, not checked by Cassian:* the `config_db.json` file a preconfigured node's `sonic_config_db` names must not set either key.

## Replay of a preconfigured node

On a node with `sonic_mode: preconfigured`, the resolved topology holds the absolute path of the `config_db.json` file that `sonic_config_db` names, and provisioning reads the file at that path. A replay of the run reads it there again.

## The SONiC `bgp` unit's start limit

On a `sonic-vm` node the guest's `bgp` unit allows 3 starts in 20 minutes, from its unit file `/lib/systemd/system/bgp.service`, with no drop-in. The gate reads this limit on the proof pair's guest (`tests/contrib_sonic_proof.py`).

*Measured on 2026-12-18 on `SONiC.202405.1033627-fecd4ec81` (`local/sonic-vm:202405`), not checked by the gate:* a `config reload` on the guest resets the unit's start count.

## File copy on vm-runtime nodes

Cassian places configuration on a guest by provisioning at `cassian up` and by a candidate apply (`cassian test --candidate-config`). The CLI has no command that copies a file to or from a node. The VM runtime's own file copy:

- **`copy_to_node` to the guest NOS works on vm-runtime nodes**: the bytes go to the guest on the remote shell's stdin, through the wrapper, and are checked against the guest's `sha256sum`; a transfer that fails or does not match exits `2`.
- **`copy_from_node` from the guest NOS is not supported**: reading a guest file back to the host is not built, because no product path needs it.
- **`substrate_copy_from` works** — it retrieves a file from the vrnetlab wrapper (the substrate), not the guest.
- **`substrate_copy_to` is intentionally absent** — it is demand-led and not shipped until a concrete need appears.

## Readiness: how the VM-runtime path fails

When a `sonic-vm` node is brought up, Cassian Gate polls the guest for readiness and fails with a §13-grade, direction-accurate message rather than a silent approximation. The window is 300 seconds for each guest, and no setting changes it. The classes are:

- **(a) unreachable** — the SSH transport had never answered, or had stopped answering, by the time the readiness window closed (ssh rc=255): the wrapper and QEMU are up, but nothing is listening on the guest's forwarded SSH port.
- **(b) auth-fail** — the transport answered but authentication failed (sshpass rc=5), and that was still the last result when the readiness window closed. An rc=5 early in boot is expected and is polled through, usually for a single attempt: the launcher sets the guest password over the serial console at every boot, so SSH can answer before the credentials are in place. Wrong credentials are therefore reported when the readiness window closes, not at the first failed attempt; the message names the credential provenance (see below).
- **(c) timeout** — the transport answered but the guest never returned `rc=0` to a trivial command within the readiness window.

(A defensive host-key-unknown class (rc=6) exists but cannot occur under the pinned transport options `StrictHostKeyChecking=no` / `UserKnownHostsFile=/dev/null`; if seen, the transport has been modified.)

## Credentials (boot-time provenance)

The VM transport authenticates to the guest with username `admin` and password `admin`.

These are a **boot-time property of the launcher, not a build-time image constant.** The vrnetlab `launch.py` overwrites the guest password over the serial console at every boot; the guest logs `BAD PASSWORD: shorter than 8 characters` and accepts it anyway. There is **no topology or schema key** for credentials — they are not operator-configurable through YAML. To use an image whose launcher sets different credentials, build it via `contrib/sonic-image-build/` (launcher defaults), or supply an image whose launcher credentials match these constants. See `contrib/sonic-image-build/` for the build path and the credential provenance in full.

## OSPF

OSPF on SONiC is not supported in this release. An `ospf_neighbor_up` invariant whose `src` is a `sonic-vm` node is rejected at validation time (exit code `2`); point `src` at an `frr` node, or remove the invariant.

## SONiC EVPN: what is proven, and its limits (2026-12-03)

SONiC EVPN is proven with one SONiC leaf and FRR peers. A fabric in which two SONiC nodes are EVPN peers of each other is not proven.

- Forwarding through a SONiC VTEP is not asserted.
- A restart of `bgp` removes the EVPN lines until the next `up`. A `cassian test` run started after that fails at the readiness check, which names the FRR route reflector, not the SONiC leaf; run `cassian up` again. A loss during a run is reported by the next EVPN read on the SONiC node.
- After a guest reboot nothing is in force until `up` runs again.
- A host attached to a SONiC EVPN leaf is refused.
- A `sonic-vm` node cannot be an EVPN spine: `role: spine` on one is rejected at validation time with exit code `2`.
- The topology cannot give a SONiC EVPN leaf a BGP session outside the fabric. The leaf's BGP is built from the fabric alone, so on a `sonic-vm` node with `role: leaf` in `fabric.evpn`, `bgp.neighbors`, and an `asn` other than `fabric.evpn.asn`, are rejected at validation time with exit code `2`. Declare that session on a node outside the fabric. The leaf's configuration is always generated: `sonic_mode: preconfigured` is rejected there.

## Two-run with a baseline topology

What a two-run shows when its baseline topology runs a node as `frr` and its change topology runs it as `sonic-vm`, and what it does not show, is stated in the [CLI reference](cli-reference-v1.md), under "Two-run (`--two-run`)".

## Canonical VM topologies

Assertion-leg smoke (single node + directly-connected FRR peer, one ping from the guest):
- `topologies/vm-assertion-smoke.yaml`

Fuller VM proof topology (substrate-era outcomes fixture):
- `topologies/vm-three-nodes-two-hosts-fw-outcomes.yaml`

Validate:

```bash
cassian validate topologies/vm-assertion-smoke.yaml
```

Run the authoritative gate:

```bash
cassian test vm-assertion-smoke
```

Use these commands when you want to validate a declared VM-runtime topology through the normal Cassian Gate operator surface.

## Acquisition (bring-your-own NOS image)

Cassian Gate does not distribute NOS images; you supply a vrnetlab-built container image. A scripted build path, with the honest sourcing caveats, is under `contrib/sonic-image-build/`.

## Boundary reminder

This page does not expand authority.
It does not make VM-runtime guidance authoritative by itself.
For deploy/no-deploy meaning, rely on the authoritative gate path and the generated artifacts from execution.
