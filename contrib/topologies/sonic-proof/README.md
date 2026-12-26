# SONiC proof pair (`sonic-proof`)

A contrib proof pair for a `sonic-vm` node: a passing topology and a failing topology that differ only in one declared fault. Each half runs one SONiC guest (`local/sonic-vm:202405`) with a host on each side of it and an FRR peer, `r1`.

## What the passing half proves

- `ping_through_pass` and `tcp_through_pass`: a `ping` and a `tcp` test from `h1` to `h2` cross `s1`, the `sonic-vm` node, and pass. `h1` and `h2` sit on different links, and `s1` is the only other node on each, so a probe that reaches `h2`'s link crosses `s1`.
- Two must-nots on the same path. Each fails for its declared reason, while the reference test on the same path passes in the same run:
  - `tcp_through_closed_port`: port `8081` on `h2`, where no listener runs (`listener: false`);
  - `ping_through_unanswered`: `198.51.100.77`, an address inside `h2`'s link that no node holds.
- `s1_session_to_r1`: `s1`'s BGP session to `r1` is up.
- `s1_learns_r1_network`: `s1` learns `r1`'s network, `192.0.2.96/32`.
- From `s1`, the `sonic-vm` node: `tcp_from_s1_pass`, a `tcp` test from the guest to `r1`'s BGP port, `179`, passes. Two must-nots on that path fail for their declared reason, while `tcp_from_s1_pass` passes in the same run: `tcp_from_s1_closed_port`, port `8082` on `r1`, where nothing listens, and `tcp_from_s1_unheld`, `198.51.100.77`, the address inside `h2`'s link that no node holds. The three come before `s1_learns_r1_network` in both halves. The scenario `s1_reaches_r1_bgp_port` waits for `r1`'s port `179` from the guest; a run with `--scenario` runs it alone. A `tcp` test or a `wait_for` whose source is a `sonic-vm` node runs on the guest, by the engine's `python3` probe; a `tcp` test whose `dst` is a `sonic-vm` node is refused at validation.
- The built-in pack `sonic-bgp-base` expands ahead of these tests and runs on `s1` (`contrib/packs/README.md`).

A multi-hop `ping` with `expect: pass` is written with `to_ip`: `cassian validate` refuses one written with `dst: <node>`.

## What the failing half proves

`failing/topology.yaml` is the passing half without `r1`'s `networks` entry, the declared fault. Exactly one declared test fails, `s1_learns_r1_network`, and `results.summary.txt` names it under `failed_tests:`.

## Run it

These need a Linux host with `/dev/kvm` and the `local/sonic-vm:202405` image (`docs/vm-runtime-capabilities.md`).

```bash
cassian validate-contrib contrib/topologies/sonic-proof
cassian test contrib/topologies/sonic-proof/passing/topology.yaml   # exits 0
cassian test contrib/topologies/sonic-proof/failing/topology.yaml   # exits 1
```

## State capture recipe

The three built-in SONiC state profiles (`contrib/state-profiles/README.md`) capture on `s1` of the passing half:

```bash
cassian up contrib/topologies/sonic-proof/passing/topology.yaml
cassian test sonic-proof-passing --state-capture post --state-profile sonic-routing-basic --state-profile sonic-bgp-basic --state-profile sonic-interfaces-basic
cassian down sonic-proof-passing
```

The captures are supporting evidence; they change no verdict.
